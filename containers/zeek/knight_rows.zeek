##! Knight's rows of the five Zeek logs its parser reads (src/knight/parse.py zeek_v1): conn, dns, http, ssl and ftp,
##! one JavaScript Object Notation (JSON) object a line on standard output, each naming its log in _path.
##!
##! Zeek's own log writers are off. Each runs on a thread of its own, so five of them on one pipe could tangle two long
##! rows, and a client on the segment chooses how long a URL is. Every row here is written by Zeek's one script thread.
##! A row holds the keys the parser reads and no other. A user name is written as <hidden>, but for a guest name, which
##! names nobody; a password never reaches this script, since Zeek's capture of them stays off below. All of Zeek's
##! base scripts stay loaded, so a connection's service is still named for protocols whose logs are not written.

module KnightRows;

export {
	## The SHA-256 of the capture this run reads, so the command line, and what an approval binds, names it.
	const capture = "" &redef;
	## The most records these rows may give the parser (parse.ZEEK_MAX_RECORDS; a row that names a login gives two), and
	## the most bytes, under the parser's cap and the call's output cap by more than one row.
	const max_records = 100000 &redef;
	const max_bytes = 16000000 &redef;
	## What Zeek exits with once the next row would pass either: the recording holds more than Knight reads. The rows
	## before it are no record of the recording, so the run fails (src/knight/run.py ZEEK_TOO_MUCH_EXIT).
	const too_much_exit = 40 &redef;
	## What Zeek exits with if a connection from inside a tunnel is seen all the same, as a new Zeek with one more tunnel
	## analyzer could show: the run fails before a row of it is written.
	const tunnel_exit = 41 &redef;
	## Raised once Zeek is done with the recording and every other handler of zeek_done has run, so the last row is
	## printed after every row Zeek's own scripts write at the end.
	global finish: event();
}

redef Log::enable_local_logging = F;
redef Log::enable_remote_logging = F;
# Knight fails a call whose Zeek wrote an error (docs/tools/capture.md). Two errors anybody on the segment can cause
# by how a connection ends, so reporter_error below writes them all but those two. What goes wrong before
# zeek_init is done, and a fatal error at any time, Zeek still writes itself.
redef Reporter::errors_to_stderr = F;
redef FTP::default_capture_password = F;
redef HTTP::default_capture_password = F;
redef SOCKS::default_capture_password = F;
# What is inside a tunnel belongs to networks the segment's owner may not own, and names addresses off the segment. So
# every analyzer that opens one is off, and a tunnel is only the packets that carry it. Tunnel::max_depth = 0 does not
# do this in 9.0.2: each analyzer looks at the depth only of a packet already inside a tunnel, so the first one opens.
redef Analyzer::disabled_analyzers += {
	PacketAnalyzer::ANALYZER_GRE,
	PacketAnalyzer::ANALYZER_IPTUNNEL,
	PacketAnalyzer::ANALYZER_AYIYA,
	PacketAnalyzer::ANALYZER_GENEVE,
	PacketAnalyzer::ANALYZER_GTPV1,
	PacketAnalyzer::ANALYZER_TEREDO,
	PacketAnalyzer::ANALYZER_VXLAN,
};

const hidden = "<hidden>";

type ConnRow: record {
	proto: transport_proto;
	service: string &optional;
	duration: interval &optional;
	orig_bytes: count &optional;
	resp_bytes: count &optional;
	conn_state: string &optional;
};

type DnsRow: record {
	proto: transport_proto;
	query: string &optional;
	qtype_name: string &optional;
	rcode_name: string &optional;
};

type HttpRow: record {
	method: string &optional;
	host: string &optional;
	uri: string &optional;
	uri_query: bool &optional;
	status_code: count &optional;
	username: string &optional;
	password: string &optional;
};

type SslRow: record {
	version: string &optional;
	cipher: string &optional;
	server_name: string &optional;
	established: bool;
};

type FtpRow: record {
	user: string &optional;
	password: string &optional;
	command: string &optional;
	reply_code: count &optional;
};

global out: file = open("/dev/stdout");
global err: file = open("/dev/stderr");
global records_given = 0;
global bytes_given = 0;
# The rows begun and the packets read, which the last row states: an answer is whole only with that row, and only when
# its counts are the stream's and the recording's (src/knight/parse.py zeek_v1, src/knight/run.py traffic_held). A row
# is counted on the first line of its handler, not once it is printed, so a handler that fails on the way, which prints
# nothing, still leaves its count, and the stream holds one row fewer than the last row states.
global rows_begun = 0;
global packets_read = 0;
# The protocol violations Zeek met and the gaps in the streams it read, which the last row states too: a
# connection with either was not read whole, so a login on it may be missed. src/knight/parse.py zeek_end takes
# both counts and the run record keeps them. A count names no login, and an insertion under -C, which Zeek reads as a
# whole stream, is counted by neither.
global violations_met = 0;
global gaps_met = 0;

event zeek_init() &priority=10
	{
	# Raw, so a character past ASCII goes out as itself: Zeek would write it as \x and two digits, which is no JSON.
	enable_raw_output(out);
	# Line by line, and each error is one line, so an error is out before anything else can end the run.
	set_buf(err, F);
	}

# Every error Zeek reports once it runs, written to standard error, but two. The first: Zeek hands on the last header
# of a request left unfinished only once the connection is gone, and decode_base64_conn, which Zeek's own HTTP script
# calls for that header too, then finds no such connection. That is no fault of the parse: the decoding gives an empty
# text, Zeek names the user <problem-decoding>, and the row says a login, hidden. The second:
# Zeek's own scripts for mail, SSH and TLS switch their analyzer off, which is an error when it has ended by then, and
# costs no row. Only the words Zeek begins these two with are let go, so in any other wording
# either one fails the call again. An error in a handler that makes a row, the last one too, also leaves the stream a
# row short, whether or not this handler still runs.
event reporter_error(t: time, msg: string, location: string)
	{
	if ( /^connection ID not a known connection/ in msg ||
	     /^connection does not have analyzer specified to disable/ in msg )
		return;
	print err, fmt("error: %s (%s)", msg, location);
	}

event new_connection(c: connection) &priority=10
	{
	if ( c?$tunnel && |c$tunnel| > 0 )
		exit(tunnel_exit);
	}

event tunnel_changed(c: connection, e: EncapsulatingConnVector) &priority=10
	{
	if ( |e| > 0 )
		exit(tunnel_exit);
	}

function put(path: string, ts: time, uid: string, id: conn_id, login: bool, body: any)
	{
	local rest = to_json(body, F, /^_/, T);
	local row = string_cat("{\"_path\":", to_json(path), ",\"ts\":", to_json(ts), ",\"uid\":", to_json(uid),
	                       ",\"id.orig_h\":", to_json(id$orig_h), ",\"id.orig_p\":", cat(port_to_count(id$orig_p)),
	                       ",\"id.resp_h\":", to_json(id$resp_h), ",\"id.resp_p\":", cat(port_to_count(id$resp_p)),
	                       |rest| > 2 ? "," : "", rest[1:], "\n");

	records_given += login ? 2 : 1;
	bytes_given += |row|;

	if ( records_given > max_records || bytes_given > max_bytes )
		exit(too_much_exit);

	print out, row;
	}

event raw_packet(p: raw_pkt_hdr)
	{
	++packets_read;
	}

# The shapes of analyzer_violation_info and content_gap are read in Zeek 9.0.2's source; their
# run is owed at the first probe. Neither handler reads or keeps a byte of the traffic.
event analyzer_violation_info(atype: AllAnalyzers::Tag, info: AnalyzerViolationInfo)
	{
	++violations_met;
	}

event content_gap(c: connection, is_orig: bool, seq: count, length: count)
	{
	++gaps_met;
	}

event zeek_done() &priority=-1000
	{
	event KnightRows::finish();
	}

# The last row: no row is printed after it, so a stream without it, or whose count is another, lost rows.
event KnightRows::finish()
	{
	print out, string_cat("{\"_path\":\"knight_end\",\"rows\":", cat(rows_begun), ",\"packets\":", cat(packets_read),
	                      ",\"violations\":", cat(violations_met), ",\"gaps\":", cat(gaps_met), "}\n");
	}

# A web address as a row may hold it: the part before its first ?. One written with its host, as a call through a web
# proxy is, may hold a user and password before that host. Zeek hands this script the address with its %XX already read,
# so a password that held %2F or %3F shows a / or a ? here, and nothing says any more where it ends. So such an address
# with an @ anywhere in it is hidden whole, and only a path is ever cut.
function web_address(uri: string): string
	{
	if ( /@/ in uri && /^(\/\/|[^\/])/ in uri )
		return hidden;
	local parts = split_string1(uri, /\?/);
	return parts[0];
	}

# A user name as a row may hold it: a guest's, or one that names nobody, as it is, and any other hidden.
function shown(user: string): string
	{
	return user in set("", "-", "<unknown>") || to_lower(user) in FTP::guest_ids ? user : hidden;
	}

event Conn::log_conn(rec: Conn::Info)
	{
	++rows_begun;
	local row = ConnRow($proto=rec$proto);

	if ( rec?$service && |rec$service| > 0 )
		row$service = rec$service;
	if ( rec?$duration )
		row$duration = rec$duration;
	if ( rec?$orig_bytes )
		row$orig_bytes = rec$orig_bytes;
	if ( rec?$resp_bytes )
		row$resp_bytes = rec$resp_bytes;
	if ( rec?$conn_state )
		row$conn_state = rec$conn_state;

	put("conn", rec$ts, rec$uid, rec$id, F, row);
	}

event DNS::log_dns(rec: DNS::Info)
	{
	++rows_begun;
	local row = DnsRow($proto=rec$proto);

	if ( rec?$query )
		row$query = rec$query;
	if ( rec?$qtype_name )
		row$qtype_name = rec$qtype_name;
	if ( rec?$rcode_name )
		row$rcode_name = rec$rcode_name;

	put("dns", rec$ts, rec$uid, rec$id, F, row);
	}

# The requests a Basic Authorization or Proxy-Authorization header carried a password on. With
# Zeek's capture of HTTP passwords off, an http row names a user alone, so a key sent as the password under an empty or
# "-" user name left no login at all. The header is read only to see that a password part is there: neither it nor its
# length nor a hash of it is kept, and the row says <hidden>, as for ftp. A request is its connection's uid and its
# place in that connection, so a later request that sent no such header is no login. Its mark goes once its row is
# made and not when the connection ends: Zeek writes the row of a request it saw no whole answer to only then.
global basic_password: set[string, count];

# Zeek's own handler of this event has priority 5, so c$http is this request's by now. That and the event's shape are
# read in 9.0.2's source; the run is owed at the first probe.
event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string)
	{
	if ( ! is_orig || ! c?$http || (name != "AUTHORIZATION" && name != "PROXY-AUTHORIZATION") )
		return;
	if ( /^[bB][aA][sS][iI][cC][[:blank:]]/ !in value )
		return;
	# decode_base64_conn, as base/protocols/http/main.zeek does: plain decode_base64 sends a broken or unpadded header to
	# Zeek's standard error, which fails the whole call, so one host on the segment could end every
	# parse. The cut takes the word and every blank after it.
	local pair = split_string1(decode_base64_conn(c$id, sub(value, /^[^[:blank:]]+[[:blank:]]+/, "")), /:/);
	if ( |pair| == 2 && |pair[1]| > 0 )
		add basic_password[c$uid, c$http$trans_depth];
	}

event HTTP::log_http(rec: HTTP::Info)
	{
	++rows_begun;
	local row = HttpRow();

	if ( rec?$method )
		row$method = rec$method;
	# A host with no user and password before it, a web address as web_address gives it, and whether a ? stood in it: a
	# password in a query or before a host never leaves Zeek. One in the path itself does, as the path
	# (LIMITATIONS.md). A path that held %3F reads as one with a query, for the same reason.
	if ( rec?$host )
		{
		local hosts = split_string(rec$host, /@/);
		row$host = hosts[|hosts| - 1];
		}
	if ( rec?$uri )
		{
		row$uri = web_address(rec$uri);
		row$uri_query = /\?/ in rec$uri;
		}
	if ( rec?$status_code )
		row$status_code = rec$status_code;
	if ( rec?$username )
		row$username = rec$username in set("", "-", "<unknown>") ? rec$username : hidden;
	local sent_password = rec?$password || [rec$uid, rec$trans_depth] in basic_password;
	if ( sent_password )
		row$password = hidden;
	delete basic_password[rec$uid, rec$trans_depth];

	put("http", rec$ts, rec$uid, rec$id, rec?$username || sent_password, row);
	}

event SSL::log_ssl(rec: SSL::Info)
	{
	++rows_begun;
	local row = SslRow($established=rec$established);

	if ( rec?$version )
		row$version = rec$version;
	if ( rec?$cipher )
		row$cipher = rec$cipher;
	if ( rec?$server_name )
		row$server_name = rec$server_name;

	put("ssl", rec$ts, rec$uid, rec$id, F, row);
	}

event FTP::log_ftp(rec: FTP::Info)
	{
	++rows_begun;
	local row = FtpRow($user=shown(rec$user));

	if ( rec?$password )
		row$password = hidden;
	if ( rec?$command )
		row$command = rec$command;
	if ( rec?$reply_code )
		row$reply_code = rec$reply_code;

	put("ftp", rec$ts, rec$uid, rec$id, T, row);
	}
