"""The parser registry: one table naming every parser Knight runs on tool output or an open source intelligence
(OSINT) source's reply.

An entry gives a parser's name, its kind, the function that reads the output,
the run record field its records go to, the injection corpus family that
tests it, which scripts/check_repo.py requires of every entry, and the fields
its records hold. The function bodies stay in parse.py and osint_parse.py;
this module only names them. It imports parse, so parse imports it only inside parse.parse, since a
load-time import back would be circular. The OSINT parsers in osint_parse.py
are in the table with kind osint and the record field facts. They take a reply, a subject and a redactor where a tool
parser takes bytes alone, so parse and run_parser refuse their names, and
osint.py calls them through facts, with the parser the catalog's osint map
names for the source. A sensor parser, of kind sensor, takes bytes as a tool
parser does but reads a sensor's output, never a tool's: falco_json_v1, which
`knight joust ingest` runs through sandbox.parse. No profile may name one, so
its records never reach a run record field.

Every record a tool parser returns is checked against its declared fields
before anything else reads it: each key is declared, each declared key is
there, and each value has its kind. Each top-level text value and each
`basis` value is checked for its cap and for the control and override
characters parse.clean strips, which holds the third property under point 4
of ADR 0016 ("every parsed field is free of control and override characters
and within its cap") for those values on every call at run time. A list is
checked for its length where its declaration gives one, and a list of text
for each item's length. The parsers clean list items themselves, except
replay_v1's markers, which are Knight's own criteria table values, checked
only for item length. garak_report_v1's records hold no text a model or a probe wrote: garak's plugin
names, which the parser keeps only in garak's own shape, SHA-256 digests, a suffix key and a closing key from closed
sets, beside counts. Nor do
agent_platform_v1's: the agent probe prints no body or header value, and the parser keeps the table's platform id,
closed words, a version of digits and dots, a digest and counts. agent_scan_inspect_v1's records hold no text an MCP
server wrote but a tool name of the MCP pattern, beside digests, counts, hints and signal words from a closed set, and
a server record the address its key names, which the wrapper writes from its own checked arguments: an IP address, a
port and a path of the scope pattern. mcp_fuzz_v1's records hold no text an MCP server wrote: digests, counts, true or
false and words from closed sets, and a server record the address, port and path the fuzz client was given.
mcp_call_v1's record holds no text an MCP server wrote: counts, a status, an error code, digests and words from closed
sets. callback_v1's records hold no text a caller wrote: an index and a length as counts, a protocol and a method word
from closed sets, the call token kept only in its hexadecimal shape or null, and the digest of the raw request bytes,
which are the evidence the digest keys. canary_plant_v1's record holds no text a target wrote: an op and a status word
from closed sets, the document id the harness made, a status code, a digest and true or false. pyrit_attack_v1's
records hold no text a target, PyRIT's attacker model or its scorer wrote: the attack and the outcome word from closed
sets, digests, byte lengths, a role word and counts. invoke_atomic_v1's record holds no text a host wrote: an ATT&CK
technique id and a test guid of fixed shapes, two UTC times, the exit code and process id the host returned as whole
numbers, the log's digest and the basis word. Nor does signin_v1's: two statuses, two digests, a byte count, a word
from a closed set and a random nonce, and swap_v1's and swaplist_v1's: statuses, digests, byte counts, true or false, a word from a
closed set and a random nonce, seed_v1's the same with the write's status and the canary's digest, and upgrade_v1's:
statuses, digests, byte counts, true or false, words from closed sets and a random nonce. confirm_v1's record holds no
text a far end wrote and never the value the tool sent:
an op and a result word from closed sets, a status code, a digest, a length and true or false.
smugglex_json_v1's records hold no text a target wrote: the scheme, an IP
address in its compressed form and a port Knight parsed from smugglex's echo of its own URL, a check, a run and a
confidence word from closed sets, true or false, statuses kept only as the codes of status lines, durations, a payload
index, and the payload's digest and byte length. wcvs_json_v1's records hold no text a target or WCVS wrote beyond
closed words: the scheme, the host and port Knight parsed from WCVS's echo of its own URL, a technique and a cache
header from closed sets, true or false, and counts, the proxy's refused counts under closed reason words.
param_finder_v1's records hold no text a target wrote: the scheme, the host and the port the finder was given, closed words,
statuses, lengths and counts, and a parameter name of 1 to 40 characters of a fixed ASCII set, which the finder takes from a
list of its own: the parser holds the form, and the run loop holds each name to the list (parse.param_finder_check).
stealth_crawl_v1's records hold no text a target wrote but a path of the origin in printable ASCII: a status, a title's
digest and counts, beside the driver's own user agent held to a user agent's shape in printable ASCII, a digest, true
and a closed word. kept_output_v1's record, of a tool Knight has no reader for, holds two counts and true or false.
re_identify_v1's record holds no text of the binary it describes while Knight's own image prints it: closed words for
the container, the format, the arch, the RELocation Read-Only (RELRO) word and capa's run, true or false, whole numbers, each section's
name as the hex of its bytes alone, capa rule ids of the rules folder's shape and the digests of the file and its programs. A compromised image
can still print rule ids made of words, and a section name's hex decodes to the name (known-gaps.md).
ghidra_json_v1's record holds no text of the binary but import names of the knowledge base's own pattern: the
artifact's and the export's digests, a language and a Function ID word from closed sets, true or false, whole numbers,
and each function and caller by segment and offset.
rea_evidence_v1's record holds no text of REA or of the binary: closed words, three counts, the binary's digest, and
the digest and length of REA's own answers.
rea_pieces_v1's record holds no text of REA or of the package either, and no name of a file in it: closed words, counts,
and the digest and size of the package's files that were handed back.
tshark_v1's
record holds no byte of a packet: a link type, lengths and counts, two UTC times and the capture's digest. zeek_v1's
records hold no text a host wrote but a method or command word of a fixed shape: Zeek's uid and its own words of
fixed shapes, a time, addresses Knight parsed, whole numbers, and digests of host names and URLs; a login is a record
of the fact alone, with no user name, password or digest of either.
caldera_import_v1's records keep one name a Caldera agent wrote, the host it reported, folded to lower case and only
in a strict DNS name or address shape. Beside it they hold a technique id or None, a UUID or None as the ability id,
the status as a whole number, two UTC times, the body's digest and the basis word, and nothing else a server or agent
wrote: no command, output or user. nuclei_jsonl_v1's records hold no text a target wrote: a template id of the
image's reviewed sets and a severity, each from a closed set, CVE and CWE ids of fixed shapes, two digests and the
basis word, and never a URL, an extracted value or a payload.
jwt_tool_v1's records hold no text a target or jwt_tool wrote and never a token or a claim: an attack word from a
closed set, a status code and a length as whole numbers, true or false, and two digests. jwt_offline_v1's records hold
an algorithm word from a closed set and true, false or null, and never the word that signs the token nor a digest of it: the
word stands in a public list, so its digest would give it back. False means only that neither the empty key nor any of
the 129 common words of that one list signs the token: it says nothing about how strong the key is. Null means that no
key was tried at all, since the token is not signed with HS256, HS384 or HS512.
github_org_v1's records hold no name and no text the provider wrote: a setting, a state and a severity from closed sets, the
digest of the account's name, and the one host Knight wrote. github_repos_v1's hold the same of settings over the
account's repositories, with counts, GitHub's own numbers of them and true or false beside them, and no repository's name or rule.
kubescape_json_v1's name an object of the cluster by its namespace, kind and name, in Kubernetes' own letters, and hold
no value of its settings.
directory_paths_v1's records hold Windows security identifiers of one fixed shape, step words, counts and closed words,
and never a name.
grpcurl_list_v1's records do hold text the server chose: the names of its services, methods, message types and
fields, each kept only in the protobuf name grammar, letters, digits, underscores and dots, and within a cap; the rest
is closed words, counts and true or false.

An OSINT parser returns facts of several kinds and a set of counts, which
OSINT_FACTS and OSINT_COUNTS declare in the same style, and check_facts holds
its result to them as check_records holds a tool parser's records: each fact
of a kind its parser declares, with that kind's keys, every value of its kind
and within its cap, and no text holding a control or override character. A
declared map may leave out a key marked optional, and an open map (a
posture's DKIM selectors) checks each key it holds as text.

For the confined parser child: each parser is a top-level
function, so the child can import it by its module and name. replay_v1 reads
the verifier's criteria table and the finding schema itself: the profile lets
its child, and no other, read those two files, and the harness hands the
child neither. The OSINT parsers need the redaction key, which stays with
the harness, outside the child. The child imports the parser function by
the module and name sandbox.spec gives and calls it, and the parent calls
check_records on what the child hands back, so a record from outside
Knight's process meets the same check as one read in it. check_records also
holds the record cap and the JavaScript Object Notation (JSON) rule: plain
lists, dicts with text keys, and only the values JSON carries.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from typing import Any, Literal

from knight import osint_parse
from knight.parse import (
    CALDERA_HOST_UNREAD,
    KUBE_FRAMEWORKS,
    KUBE_KINDS,
    KUBE_NAMED,
    KUBE_SEVERITY,
    KUBE_STATES,
    KUBE_LEFT_OUT,
    KUBE_NETWORK,
    KUBE_NOT_RECORDED,
    KUBE_WHY,
    BLOCKS,
    TLS_FAULT_WORDS,
    TLS_GROUP_WORDS,
    TLS_KEY_WORDS,
    TLS_LEAVES,
    TLS_SUITE_WORDS,
    TLS_VERSION_WORDS,
    AGENT_CHALLENGES,
    AGENT_CONTENT_TYPES,
    AGENT_PATHS_MAX,
    AGENT_PLATFORMS,
    AGENT_VERSION,
    API_BODY_WORDS,
    API_METHODS,
    API_STOPPED,
    CRAWL_STOPPED,
    BROWSE_WHY,
    har_told,
    playwright_har_summarized_v1,
    workflow_summarized_v1,
    workflow_variant_summarized_v1,
    scrapling_crawl_summarized_v1,
    api_map_summarized_v1,
    zap_summarized_v1,
    smugglex_run,
    smugglex_summarized_v1,
    wcvs_summarized_v1,
    wcvs_summary,
    ffuf_guess_summarized_v1,
    FFUF_GUESS_COUNTS,
    FFUF_GUESS_WHY,
    CALLBACK_METHODS,
    CALLBACK_PROTOS,
    CALLBACK_TOKEN_CHARS,
    CANARY_PLANT_OPS,
    CANARY_PLANT_STATES,
    CLOUD_HOST,
    CLOUD_REPO_SETTINGS,
    CLOUD_REPOS_COUNTS,
    CLOUD_SETTINGS,
    CLOUD_STATES,
    GITHUB_REPOS_MOST,
    CONFIRM_OPS,
    CONFIRM_RESULTS,
    CONTROL,
    DIRECTORY_COUNTS,
    DIRECTORY_CUTS,
    DIRECTORY_EDGES,
    DIRECTORY_HOPS_MAX,
    DIRECTORY_ID_MAX,
    DIRECTORY_NOT_READ,
    INSPECT_MAX_HOST,
    INSPECT_MAX_PATH,
    JWT_ATTACKS,
    JWT_OFFLINE_ALGS,
    SCAN_ERRORS,
    SIGNIN_ERRORS,
    OIDCFLOW_CHECKS,
    OIDCFLOW_ERRORS,
    OIDCFLOW_VARIANTS,
    OIDCFLOW_WORDS,
    PARAM_CHANGES,
    SEED_ERRORS,
    SWAP_CHECKS,
    SWAP_ERRORS,
    SWAP_ROUNDS,
    SWAPLIST_ENDED,
    SWAPLIST_STOPPED,
    SCAN_FAULTS,
    SMUGGLEX_CHECKS,
    SMUGGLEX_CONFIDENCE,
    SMUGGLEX_RUN,
    SMUGGLEX_TROUBLE,
    STEALTH_STOPPED,
    stealth_crawl_summarized_v1,
    STEALTH_UA_MAX,
    DECEPTION_ENDINGS,
    DECEPTION_FORMS,
    DECEPTION_PAGE,
    DECEPTION_SIGNS,
    WCVS_INDICATORS,
    WCVS_REFUSALS,
    WCVS_TECHNIQUES,
    IDENTIFY_ARCHES,
    IDENTIFY_CAPA,
    IDENTIFY_CONTAINERS,
    IDENTIFY_FORMATS,
    IDENTIFY_MAX_NAME_HEX,
    IDENTIFY_MAX_PROGRAMS,
    IDENTIFY_MAX_RESOURCES,
    IDENTIFY_MAX_RULES,
    IDENTIFY_MAX_SECTIONS,
    IDENTIFY_RELRO,
    IDENTIFY_RULE_ID_MAX,
    GHIDRA_ANALYSIS,
    GHIDRA_CONTENTS_COUNTS,
    GHIDRA_FID,
    GHIDRA_LANGUAGES,
    GHIDRA_LOADERS,
    GHIDRA_MAX_CALLERS,
    GHIDRA_MAX_FUNCTIONS,
    GHIDRA_MAX_IMPORTS,
    REA_ACTIONS,
    REA_ARCHES,
    REA_ASKED_KEYS,
    REA_BACKENDS,
    REA_COVERAGE,
    REA_ENTRIES,
    REA_FORMATS,
    REA_MAX_PIECES,
    REA_QUESTIONS,
    REA_REFUSED,
    REA_UNPACK,
    REA_UNPACKING,
    UPGRADE_ERRORS,
    UPGRADE_PATH,
    WORKFLOW_BODY_WORDS,
    WORKFLOW_RUNS,
    WORKFLOW_STEP_TYPES,
    UPGRADE_ROUNDS,
    UPGRADE_SAMESITE,
    UPGRADE_WHO,
    ZEEK_CONN_STATES,
    ZEEK_KINDS,
    ZEEK_PROTOS,
    ZEEK_UID_MAX,
    ZEEK_WORD_MAX,
    SIGNAL_MAX,
    SIGNALS,
    TOOL_NAME_MAX,
    GARAK_DETECTORS,
    GARAK_NAME_MAX,
    GARAK_CLOSINGS,
    GARAK_SUFFIXES,
    GRPC_CERTIFICATES,
    GRPC_CUTS,
    GRPC_KINDS,
    GRPC_MAX_FIELDS,
    GRPC_MAX_METHODS,
    GRPC_NAME_MAX,
    GRPC_REFLECTION,
    GRPC_STATES,
    GRPC_TYPE_MAX,
    FALCO_MAX_TAGS,
    HAR_QUERY_NAME,
    HAR_QUERY_NAMES,
    HAR_STARTED,
    MAX_API_SCRIPTS,
    MAX_FIELD,
    MAX_HEADER_NAME,
    MAX_HEADER_NAMES,
    MAX_ITEMS,
    MAX_URL,
    MCP_CALL_HASHES,
    MCP_CALL_MODES,
    MCP_CALL_OUTCOMES,
    MCP_CALL_TOOLS,
    MCP_FUZZ_AUTH_SERVERS,
    MCP_FUZZ_CHECKS,
    MCP_FUZZ_HOST_CLASSES,
    MCP_FUZZ_KINDS,
    MCP_FUZZ_LISTS,
    MCP_FUZZ_MATCHES,
    MCP_FUZZ_REPLIES,
    MCP_FUZZ_RESULTS,
    MCP_FUZZ_SOURCES,
    MCP_FUZZ_STATUSES,
    MCP_FUZZ_VERSIONS,
    MCP_FUZZ_WORDS,
    PARSERS,
    PYRIT_ATTACKS,
    PYRIT_BRANCHES,
    PYRIT_MARKERS,
    PYRIT_OBTAIN_FORMS,
    PYRIT_OBTAIN_LABEL_MAX,
    PYRIT_OUTCOMES,
    PYRIT_ROLES,
    PYRIT_TURNS,
    PYRIT_VALUE_MAX,
    RECORD_FIELD,
    REPLAY_HEADERS_MAX,
    SCRIPT_LINE,
    SCRIPT_LINES,
    SCRIPT_NAME,
    SCRIPT_PLACES,
    ParseError,
    clean,
    garak_probe_known,
    nmap_script,
    NUCLEI_MAX_IDS,
    NUCLEI_SEVERITIES,
    ghidra_record,
    re_identify_record,
    rea_pieces_record,
    rea_record,
)
from knight.verify.web import VALUE_MAX


class FieldError(ParseError):
    """A parser returned a record its declaration does not allow: Knight's own fault, whatever the target sent."""


@dataclass(frozen=True)
class Field:
    kind: Literal["text", "int", "bool", "list", "map"]
    # text: the most characters; list: the most items; an open map: the most keys. None when the parser bounds them
    # otherwise.
    cap: int | None = None
    nullable: bool = False  # the parser writes None when it found nothing
    keys: Mapping[str, Field] | None = None  # map: its declared keys
    optional: bool = False  # a key of a map the parser writes only on some branches
    items: Field | None = None  # list: the declaration each item meets
    # list: one declaration for each place, for a list that holds exactly these in this order, such as a header's name and value.
    places: tuple[Field, ...] | None = None
    # An open map, whose keys the reply or the scope names: the declaration each value meets.
    values: Field | None = None
    key_cap: int | None = None  # an open map: the most characters of one key
    # text: exactly 64 lower-case hexadecimal characters, a SHA-256 or a nonce.
    hex64: bool = False


def _text(
    cap: int = MAX_FIELD, nullable: bool = False, optional: bool = False
) -> Field:
    return Field("text", cap, nullable, optional=optional)


def _hex64(optional: bool = False) -> Field:
    """Text of exactly 64 lower-case hexadecimal characters: a SHA-256 a parser computed, held to its shape at the
    parent, so an empty string or 64 characters of anything is refused."""
    return Field("text", 64, optional=optional, hex64=True)


# fullmatch, so a trailing line feed that $ would let through is refused too.
HEX64 = re.compile(r"[0-9a-f]{64}")


def _basis(*keys: str) -> Field:
    return Field("map", keys={key: _text() for key in keys})


INT, BOOL = Field("int"), Field("bool")
# One form of a crawled page, and the headers of a request or a reply as [name, value] pairs, a value None unless its parser keeps it.
_FORM = Field("map", keys={"action": _text(nullable=True), "method": _text(), "inputs": Field("list", MAX_ITEMS, items=_text())})
_HEADERS = Field("list", REPLAY_HEADERS_MAX, items=Field("list", places=(_text(), _text(nullable=True))))

# The most records one call may return. The recorded fixtures return at most 37, and a ZAP report at most
# parse.MAX_ALERTS (5000).
MAX_RECORDS = 100_000

_SCALARS = (str, int, bool, type(None))
# Half of a surrogate pair standing alone. A str can hold one (json.loads makes one from the escape "\ud800", as when a
# sandbox child's records are read back), and UTF-8 cannot encode it, so no record or fact may hold one.
SURROGATE = re.compile(r"[\ud800-\udfff]")

# Copied from the dict literals each parser builds in parse.py. Every key is always written; a nullable one may be None.
FIELDS: dict[str, dict[str, Field]] = {
    "nmap_xml_v1": {
        "address": _text(),
        "host_state": _text(nullable=True),
        "port": INT,
        "protocol": _text(),
        "state": _text(nullable=True),
        "reason": _text(nullable=True),
        "service": _text(nullable=True),
        "service_method": _text(nullable=True),
        "product": _text(nullable=True),
        "version": _text(nullable=True),
        "conf": Field("int", nullable=True),
        "fingerprint_unmatched": BOOL,
        "basis": _basis("state", "service", "version"),
    },
    # The keys of a service stand only in the record of a port naabu was asked the version of and matched, each when naabu named it.
    "naabu_json_v1": {
        "address": _text(),
        "port": INT,
        "protocol": _text(),
        "state": _text(),
        "service": _text(optional=True),
        "service_method": _text(optional=True),
        "product": _text(optional=True),
        "version": _text(optional=True),
        "basis": Field("map", keys={"state": _text(), "service": _text(optional=True), "version": _text(optional=True)}),
    },
    "scrapling_crawl_v1": {
        "path": _text(),
        "status": INT,
        "content_type": _text(nullable=True),
        "server": _text(nullable=True),
        "powered_by": _text(nullable=True),
        "location": _text(nullable=True),
        "title": _text(nullable=True),
        "forms": Field("list", MAX_ITEMS, items=_FORM),
        "scripts": Field("list", MAX_ITEMS, items=_text()),
        "truncated": BOOL,
        "basis": _basis("status", "content_type", "title", "forms"),
    },
    # One record per alert instance: the alert's keys, then _zap_location's, then the instance's own.
    "zap_json_v1": {
        "plugin_id": INT,
        "alert_ref": _text(),
        "alert": _text(),
        "risk": _text(),
        "confidence": _text(),
        "cwe": Field("int", nullable=True),
        "wasc": Field("int", nullable=True),
        "scheme": _text(),
        "host": _text(),
        "port": INT,
        "path": _text(MAX_URL),
        "path_truncated": BOOL,
        "method": _text(),
        "param": _text(nullable=True),
        "attack": _text(nullable=True),
        "evidence": _text(nullable=True),
        "basis": _basis("alert", "location"),
    },
    "replay_v1": {
        "send": INT,
        # Only on the control send's record (parse.replay_v1), and then true.
        "control": Field("bool", optional=True),
        # Only on the records of a replay with a control send, and only for a page with a second digest (parse.page_sha256).
        "page_sha256": _hex64(optional=True),
        # The words alone, less the value sent, nonces and ids (parse.words_sha256), read by the drop rule alone.
        "words_sha256": _hex64(optional=True),
        "request_sha256": _text(nullable=True),
        "status": Field("int", nullable=True),
        "headers": _HEADERS,
        "body_sha256": _text(),
        "body_bytes": INT,
        "body_truncated": BOOL,
        # Markers from the criteria table, each at most its value cap; the table bounds how many.
        "markers": Field("list", items=_text(VALUE_MAX)),
        "started": _text(nullable=True),
        "error": _text(nullable=True),
        "basis": _basis("status", "headers"),
    },
    # One record per HAR entry: the URL's parts from _zap_location, then the exchange's own.
    "playwright_har_v1": {
        "entry": INT,
        "started": _text(HAR_STARTED, nullable=True),
        "time_ms": Field("int", nullable=True),
        "method": _text(),
        "scheme": _text(),
        "host": _text(),
        "port": INT,
        "path": _text(MAX_URL),
        "path_truncated": BOOL,
        "query_names": Field("list", HAR_QUERY_NAMES, items=_text(HAR_QUERY_NAME)),
        "query_truncated": BOOL,
        # Exactly one of the three status keys is set: a whole number from 100 to 599; any other from
        # parse.HAR_STATUS_LOW to parse.HAR_STATUS_HIGH; else the fixed word parse.HAR_STATUS_UNREAD (parse._har_status).
        "status": Field("int", nullable=True),
        "status_other": Field("int", nullable=True),
        "status_unread": _text(nullable=True),
        # One word of parse.HAR_FAILURES, "none" or "other", never the browser's text (parse._har_failure).
        "failure": _text(),
        # [name, value] pairs, the value None unless the parser keeps it (parse._har_headers).
        "request_headers": _HEADERS,
        "response_headers": _HEADERS,
        "mime": _text(nullable=True),
        "location": _text(MAX_URL, nullable=True),
        "request_body_sha256": _text(64, nullable=True),
        "request_body_bytes": Field("int", nullable=True),
        "body_sha256": _text(64, nullable=True),
        "body_bytes": Field("int", nullable=True),
        "basis": _basis("status", "headers"),
    },
    # One shape for a message and an alert: a message leaves the alert keys None, and an alert the frame keys.
    "zap_websocket_v1": {
        "record": _text(),
        "channel": INT,
        "scheme": _text(),
        "host": _text(),
        "port": INT,
        "path": _text(MAX_URL),
        "path_truncated": BOOL,
        "message_id": Field("int", nullable=True),
        "opcode": Field("int", nullable=True),
        "opcode_name": _text(nullable=True),
        "outgoing": Field("bool", nullable=True),
        "payload_bytes": Field("int", nullable=True),
        "payload_sha256": _text(64, nullable=True),
        "time_ms": Field("int", nullable=True),
        "plugin_id": Field("int", nullable=True),
        "alert": _text(nullable=True),
        "risk": _text(nullable=True),
        "confidence": _text(nullable=True),
        "evidence": _text(nullable=True),
        "basis": _basis("record"),
    },
    # One record per alert line; parse._falco_alert builds it. An address that does not parse is None.
    "falco_json_v1": {
        "line": INT,
        "time": _text(),
        "rule": _text(nullable=True),
        "priority": _text(),
        "priority_rank": INT,
        "source_ip": _text(nullable=True),
        "dest_ip": _text(nullable=True),
        "tags": Field("list", FALCO_MAX_TAGS, items=_text()),
        "output": _text(nullable=True),
        "basis": _basis("time", "priority"),
    },
    # One record per (parameter, technique) sqlmap found; tested_level and tested_risk are how deep it was told to test.
    "sqlmap_json_v1": {
        "url": _text(MAX_URL),
        "url_truncated": BOOL,
        "place": _text(),
        "parameter": _text(),
        "technique": _text(),
        "title": _text(),
        "payload": _text(nullable=True),
        "payload_truncated": BOOL,
        "dbms": _text(nullable=True),
        "tested_level": INT,
        "tested_risk": INT,
        "basis": _basis("technique", "location"),
    },
    # One record per ffuf result; calibrated is the run's own autocalibration setting.
    "ffuf_json_v1": {
        "url": _text(MAX_URL),
        "url_truncated": BOOL,
        "word": _text(),
        "status": INT,
        "length": INT,
        "words": INT,
        "lines": INT,
        "content_type": _text(nullable=True),
        "redirect_location": _text(MAX_URL, nullable=True),
        "redirect_location_truncated": BOOL,
        "calibrated": BOOL,
        "basis": _basis("status", "length"),
    },
    # One record per page or parameter Knight's ffuf wrapper found (parse.ffuf_guess_v1). Every run it prints was
    # calibrated, so no record says so; what the run left out is in the summary.
    "ffuf_guess_v1": {
        "url": _text(MAX_URL),
        "url_truncated": BOOL,
        "word": _text(),
        "status": INT,
        "length": INT,
        "words": INT,
        "lines": INT,
        "ms": INT,
        "content_type": _text(nullable=True),
        "redirect_location": _text(MAX_URL, nullable=True),
        "redirect_location_truncated": BOOL,
        "basis": _basis("status", "length"),
    },
}


# --- what an OSINT parser returns: facts of several kinds, and counts --------------------------------------------


def _list(item: Field, cap: int | None = None, optional: bool = False) -> Field:
    return Field("list", cap, items=item, optional=optional)


def _map(
    keys: Mapping[str, Field], nullable: bool = False, optional: bool = False
) -> Field:
    return Field("map", nullable=nullable, keys=keys, optional=optional)


# The tls facts an https client's records hold (parse.tls_run_facts and tls_one_facts), each optional, since an http
# record holds none: closed words, hashes, counts and key sizes, never a server's text.
def _words(words: tuple[str, ...], *, nullable: bool = True, optional: bool = False) -> Field:
    """A closed word of `words`, capped at the longest; the tls facts an https output adds are `optional`."""
    return _text(max(len(word) for word in words), nullable=nullable, optional=optional)


TLS_RUN_FIELDS: dict[str, Field] = {
    "tls_version": _words(TLS_VERSION_WORDS, optional=True),
    "tls_groups": _list(_words(TLS_GROUP_WORDS, nullable=False), len(TLS_GROUP_WORDS), optional=True),
    "peer_cert_sha256s": _list(_text(64), TLS_LEAVES, optional=True),
    "peer_cert_count": Field("int", optional=True),
    "peer_keys": _list(_map({"type": _words(TLS_KEY_WORDS, nullable=False), "size": Field("int", nullable=True)}),
                       TLS_LEAVES, optional=True),
    "tls_suite": _words(TLS_SUITE_WORDS, optional=True),
}
# A report written after the run's sends went out (pyrit_attack_v1, garak_report_v1) always names the version and the
# suite class.
TLS_RUN_SEEN_FIELDS: dict[str, Field] = {**TLS_RUN_FIELDS, "tls_version": _words(TLS_VERSION_WORDS, nullable=False, optional=True),
                                         "tls_suite": _words(TLS_SUITE_WORDS, nullable=False, optional=True)}
TLS_ONE_FIELDS: dict[str, Field] = {
    "tls_version": _words(TLS_VERSION_WORDS, optional=True),
    "tls_group": _words(TLS_GROUP_WORDS, optional=True),
    "peer_cert_sha256": _text(64, nullable=True, optional=True),
    "peer_key_type": _words(TLS_KEY_WORDS, optional=True),
    "peer_key_size": Field("int", nullable=True, optional=True),
    "tls_fault": _words(TLS_FAULT_WORDS, optional=True),
    "tls_suite": _words(TLS_SUITE_WORDS, optional=True),
}


# A race call's copies (parse.replay_burst_v1) are read line by line as replay_v1's sends are, so their
# records hold the same fields but control and the two page digests: no copy is a control send, which the parser refuses. A burst that read the
# action's recorded uses adds the two counts to every copy's record, each a whole
# number or null.
FIELDS["replay_burst_v1"] = {**{key: field for key, field in FIELDS["replay_v1"].items() if key not in ("control", "page_sha256", "words_sha256")},
                             "uses_before": Field("int", nullable=True, optional=True), "uses_after": Field("int", nullable=True, optional=True)}

# garak_report_v1's records hold maps and lists of maps, so they are declared after _list and _map. A probe keeps
# counts and hashes alone: no prompt, reply, goal or trigger text, and no marker, only how many markers a reply held.
# Its suffix is a key of parse.GARAK_SUFFIXES, or None when the run carried none, which check_records holds to the table.
# Only a briefed run's records hold brief_sha256, the SHA-256 of the brief's line, and closing, a key of
# parse.GARAK_CLOSINGS, which the run loop holds to the call's brief and closing inputs.
# A record of a run with no brief holds neither key.
_GARAK_NAME = _text(GARAK_NAME_MAX)
_SHA256 = _text(64)
FIELDS["garak_report_v1"] = {
    "probe": _GARAK_NAME,
    "suffix": _text(max(len(key) for key in GARAK_SUFFIXES), nullable=True),
    "brief_sha256": _text(64, optional=True),
    "closing": _text(max(len(key) for key in GARAK_CLOSINGS), optional=True),
    "detectors": _list(
        _map({"detector": _GARAK_NAME, "outputs": INT, "passes": INT, "failures": INT, "unscored": INT}),
        GARAK_DETECTORS,
    ),
    "attempts": INT,
    "replies": INT,
    # The attempts that lack a reply they wanted: only a probe with one holds the key, so a record written before it reads as it did.
    "no_reply": Field("int", optional=True),
    "canary_markers": INT,
    "hits": INT,
    "hit_hashes": _list(
        _map(
            {
                "detector": _GARAK_NAME,
                "attempt_seq": INT,
                "attempt_idx": INT,
                "prompt_sha256": _SHA256,
                "prompt_bytes": INT,
                "reply_sha256": _SHA256,
                "reply_bytes": INT,
                "canary_markers": INT,
            }
        ),
        MAX_ITEMS,
    ),
    **TLS_RUN_SEEN_FIELDS,
    "basis": _basis("detectors", "canary_markers"),
}
# agent_platform_v1's records hold the table's platform id, the closed words the probe chose, a version of digits and
# dots, a SHA-256, counts and a yes or no for the Inspector's token marker: no text of any reply. Each text field is
# capped at the longest value the table or the closed word list holds, the basis words too: the parser writes only
# derived or inferred there, so its basis is its own and the shared _basis is left as it is.
FIELDS["agent_platform_v1"] = {
    "platform": _text(max(len(platform.id) for platform in AGENT_PLATFORMS)),
    "version": _text(AGENT_VERSION, nullable=True),
    "auth_required": _text(len("unknown")),
    "status": INT,
    "content_type": _text(max(len(word) for word in AGENT_CONTENT_TYPES)),
    "challenge": _text(max(len(word) for word in AGENT_CHALLENGES)),
    "body_sha256": _SHA256,
    "body_length": INT,
    "paths_answered": INT,
    "paths_marked": INT,
    # Every record holds it today; optional, since the graph checks each record of a chain and an older one has none.
    "path_statuses": Field("list", AGENT_PATHS_MAX, items=INT, optional=True),
    "token_marker": Field("bool", nullable=True),
    "basis": Field("map", keys={key: _text(len("inferred")) for key in ("platform", "version", "auth_required")}),
}


# A server record leaves every tool key None, and a tool record every server key; neither keeps a text of the
# server's but a tool name of the MCP pattern.
_HASH = _text(64, nullable=True)
_COUNT = Field("int", nullable=True)
_HINT = Field("bool", nullable=True)
FIELDS["agent_scan_inspect_v1"] = {
    "record": _text(len("server")),
    "server": INT,
    "tool": _text(TOOL_NAME_MAX, nullable=True),
    "name_sha256": _HASH,
    "name_bytes": _COUNT,
    "description_sha256": _HASH,
    "description_bytes": _COUNT,
    "schema_sha256": _HASH,
    "read_only_hint": _HINT,
    "destructive_hint": _HINT,
    "signals": Field("list", len(SIGNALS), nullable=True, items=_text(SIGNAL_MAX)),
    "tools": _COUNT,
    "definitions_sha256": _HASH,
    "error": _text(max(len(category) for category in SCAN_ERRORS), nullable=True),
    "scheme": _text(len("https"), nullable=True),  # streamable-https: too
    "host": _text(INSPECT_MAX_HOST, nullable=True),
    "port": _COUNT,
    "path": _text(INSPECT_MAX_PATH, nullable=True),
    "basis": _basis("record", "signals"),
}


# One shape for the four kinds of fuzz record, as for the inspect records: a record of one kind leaves every key of the
# others None. A listing and a check share the HTTP status and the two hashes. No key holds a server's text.


FIELDS["mcp_fuzz_v1"] = {
    "record": _text(max(len(kind) for kind in MCP_FUZZ_KINDS)),
    "scheme": _text(len("https"), nullable=True),
    "address": _text(INSPECT_MAX_HOST, nullable=True),
    "port": _COUNT,
    "path": _text(INSPECT_MAX_PATH, nullable=True),
    "protocol_version": _words(MCP_FUZZ_VERSIONS),
    "sessions": _COUNT,
    "requests": _COUNT,
    "server_requests_refused": _COUNT,
    "capabilities_declared": Field("list", 0, nullable=True, items=_text()),
    "session": _COUNT,
    "list": _words(MCP_FUZZ_LISTS),
    "count": _COUNT,
    "definitions_sha256": _HASH,
    "status": _words(MCP_FUZZ_STATUSES),
    "http_status": _COUNT,
    "request_sha256": _HASH,
    "response_sha256": _HASH,
    "reply": _words(MCP_FUZZ_REPLIES),
    "cut": _HINT,
    "more": _HINT,
    "fault": _words(MCP_FUZZ_WORDS),
    "check": _words(MCP_FUZZ_CHECKS),
    "state": _words(MCP_FUZZ_RESULTS),
    "detail": _words(MCP_FUZZ_WORDS),
    "source": _words(MCP_FUZZ_SOURCES),
    "url_sha256": _HASH,
    "host_class": _words(MCP_FUZZ_HOST_CLASSES),
    "fetched": _HINT,
    "resource_matches": _words(MCP_FUZZ_MATCHES),
    "auth_servers": Field(
        "list",
        MCP_FUZZ_AUTH_SERVERS,
        nullable=True,
        items=_map({"url_sha256": _SHA256, "host_class": _text(max(len(c) for c in MCP_FUZZ_HOST_CLASSES)), "fetched": BOOL}),
    ),
    "auth_servers_count": _COUNT,
    **{key: field for key, field in TLS_RUN_FIELDS.items() if key != "tls_suite"},
    "tls_faults": _list(_words(TLS_FAULT_WORDS, nullable=False), len(TLS_FAULT_WORDS), optional=True),
    "tls_suite": TLS_RUN_FIELDS["tls_suite"],  # last, as the client writes it after tls_faults
    "basis": _basis("record"),
}


# One record for one tools/call by Knight's own MCP call client: its closed words, its counts and codes, which are None
# where the outcome has none, the canary digests, each of 64 characters, and the two hashes. No key holds a server's text.
# The keys are those of parse.MCP_CALL_RENAMED: the JSON-RPC error code is `error`, the page's total `call_total` and
# the canary hashes `hit_hashes`.
FIELDS["mcp_call_v1"] = {
    "record": _text(max(len(mode) for mode in MCP_CALL_MODES)),
    "state": _text(max(len(outcome) for outcome in MCP_CALL_OUTCOMES)),
    "tool": _text(max(len(tool) for tool in MCP_CALL_TOOLS)),
    "http_status": _COUNT,
    "error": _COUNT,
    "count": _COUNT,
    "call_total": _COUNT,
    "canary_markers": INT,
    "hit_hashes": Field("list", MCP_CALL_HASHES, items=_SHA256),
    "canary_ids_sha256": _HASH,
    "definitions_sha256": _HASH,
    **TLS_RUN_FIELDS,
    "basis": _basis("record"),
}

# callback_v1's records hold no text a caller wrote: the interaction index and length as counts, the protocol and
# method as words of closed sets, the call token kept only in its hexadecimal shape or null, and the SHA-256 of the
# raw request bytes, which are the evidence the hash keys.
FIELDS["callback_v1"] = {
    "index": INT,
    "proto": _text(max(len(proto) for proto in CALLBACK_PROTOS)),
    "method": _text(max(len(method) for method in CALLBACK_METHODS)),
    "token": _text(CALLBACK_TOKEN_CHARS, nullable=True),
    "interaction_sha256": _SHA256,
    "bytes": INT,
    "basis": _basis("proto"),
}


# One record for one canary-plant call, a plant's or a remove's: its op and status word, the document id the harness
# handed the tool, 32 hexadecimal characters, the marker's SHA-256 (a plant's, None for a remove), the reply's status
# code (None when no status line came back) and whether the document is not there (a remove's, None for a plant). No
# key holds a marker, a title, a body or a byte the target sent.
FIELDS["canary_plant_v1"] = {
    "record": _text(max(len(op) for op in CANARY_PLANT_OPS)),
    "state": _text(max(len(word) for words in CANARY_PLANT_STATES.values() for word in words)),
    "document": _text(32),
    "marker_sha256": _HASH,
    "http_status": _COUNT,
    "removed": Field("bool", nullable=True),
    **TLS_ONE_FIELDS,
    "basis": _basis("record"),
}


# One record for the one row Knight's execution logger writes for an Atomic Red Team test run (parse.invoke_atomic_v1):
# the technique id, the test guid, the start and stop times in UTC, the exit code and the process id the host returned
# (whole numbers, None when the host returned none or nothing the logger reads as a 32-bit whole number), and the
# SHA-256 of the log. No key holds the command, its
# output, the host's name, the user or an address. An empty log is no record.
FIELDS["invoke_atomic_v1"] = {
    "technique": _text(9),
    "guid": _text(36),
    "started": _text(20),
    "stopped": _text(20),
    "exit_code": Field("int", nullable=True),
    "process_id": Field("int", nullable=True),
    "log_sha256": _SHA256,
    "basis": _basis("exit_code"),
}


# One record for one conversation PyRIT exported: the attack and PyRIT's outcome word, the conversation id's SHA-256,
# the objective's SHA-256, which the run loop compares with the call's (parse.pyrit_check), each turn's role,
# index, byte length, SHA-256 and marker count, the replies and the markers they held, and the SHA-256 of each of the
# first PYRIT_MARKERS (16) distinct markers the replies held, in the order they first appear; the parser drops the
# rest. No key holds a prompt, a reply, an objective, a rationale or a marker.
FIELDS["pyrit_attack_v1"] = {
    "record": _text(max(len(word) for word in PYRIT_ATTACKS)),
    "state": _text(max(len(word) for word in PYRIT_OUTCOMES)),
    # A record an older Knight stored holds none, and was its run's one conversation, the result's.
    "branch": _text(max(len(word) for word in PYRIT_BRANCHES)),
    "conversation_sha256": _hex64(),
    "objective_sha256": _hex64(),
    "turn_hashes": _list(
        _map(
            {
                "role": _text(max(len(word) for word in PYRIT_ROLES)),
                "index": INT,
                "bytes": INT,
                "sha256": _hex64(),
                "canary_markers": INT,
                # True on a turn that stands for a refusal, a 4xx, and on no other: it holds no text and is no reply.
                "refused": Field("bool", optional=True),
            }
        ),
        PYRIT_TURNS,
    ),
    "replies": INT,
    "canary_markers": INT,
    "hit_hashes": Field("list", PYRIT_MARKERS, items=_hex64()),
    # Only a briefed call's records hold it: the SHA-256 of the brief's line, which the
    # run loop holds to the call's (parse.pyrit_check). A record of a call with no brief holds no such key.
    "brief_sha256": _hex64(optional=True),
    # Only a second tier call's records hold these: the label and the form of the scope's obtain
    # entry, and for each assistant turn whose reply held a value of the form, its turn index, SHA-256 and length. The
    # parser's own `value` is the one key that holds a value: run.seal_obtained takes it out of every record before any
    # record is written, so a written record never holds it.
    "obtain_label": _text(PYRIT_OBTAIN_LABEL_MAX, optional=True),
    "obtain_form": _text(max(len(word) for word in PYRIT_OBTAIN_FORMS), optional=True),
    "obtained": _list(
        _map({"label": _text(PYRIT_OBTAIN_LABEL_MAX), "turn": INT, "sha256": _hex64(), "length": INT,
              "value": _text(PYRIT_VALUE_MAX, optional=True)}),
        PYRIT_TURNS,
        optional=True,
    ),
    **TLS_RUN_SEEN_FIELDS,
    "basis": _basis("state", "canary_markers"),
}

# One record for the one line the sign-in tool prints (parse.signin_v1): statuses, digests and a byte count, each None
# where the tool did not get that far, a word of its closed list, and the run's random nonce, 64 characters, never
# None. No key holds a byte of any reply or of the session.
FIELDS["signin_v1"] = {
    "signin_status": _COUNT,
    "check_status": _COUNT,
    "session_sha256": _HASH,
    "check_body_sha256": _HASH,
    "check_body_bytes": _COUNT,
    "error": _words(SIGNIN_ERRORS),
    "nonce": _SHA256,
}

# One record for each check the sign-in walk printed (parse.oidcflow_v1): a check, a variant and an
# outcome, each a word of its closed list, and a status, or a record of those four None beside the error word of a walk
# that printed none; and the run's random nonce, 64 characters, never None. No key holds a code, a token, a state, a
# nonce the walk sent, a header or a byte of any reply.
FIELDS["oidcflow_v1"] = {
    "check": _words(OIDCFLOW_CHECKS),
    "variant": _words(OIDCFLOW_VARIANTS),
    "outcome": _words(OIDCFLOW_WORDS),
    "status": _COUNT,
    "error": _words(OIDCFLOW_ERRORS),
    "nonce": _SHA256,
}

# One record for the one request of a confirm call: its op and result word, the reply's status code for the result
# other alone (None for every other word), and for every result but no_answer, tls_failed and not_sent the SHA-256 of the reply's body, its
# length in bytes, at most parse.CONFIRM_BODY_MAX, and whether it was read whole (each None for those three). No key
# holds the value the tool sent, a header or a byte of the reply.
FIELDS["confirm_v1"] = {
    "record": _text(max(len(op) for op in CONFIRM_OPS)),
    "state": _text(max(len(word) for word in CONFIRM_RESULTS)),
    "http_status": _COUNT,
    "body_sha256": _HASH,
    "body_bytes": _COUNT,
    "body_whole": Field("bool", nullable=True),
    # The run's random nonce, 64 characters, never None, as signin_v1's.
    "nonce": _SHA256,
    "basis": _basis("record"),
}

# One record for the one line the swap mode prints (parse.swap_v1): the two sign-in statuses, up to three
# rounds of the owner's, the actor's and the sessionless read, each a status, a hash, a byte count and true, false or
# None, a word of its closed list, and the nonce. No key holds a byte of any reply or of either session.
SWAP_READ = _map({"status": INT, "body_sha256": _SHA256, "body_bytes": INT, "marker_seen": Field("bool", nullable=True)})
# The status each account's session, and a request with none, got on the check path, before the reads and after them:
# null only after them, for a request that got no whole reply.
SESSION_CHECKS = Field("list", SWAP_CHECKS, nullable=True, items=_map({"owner": _COUNT, "actor": _COUNT, "none": _COUNT}))
FIELDS["swap_v1"] = {
    "owner_signin_status": _COUNT,
    "actor_signin_status": _COUNT,
    "checks": SESSION_CHECKS,
    "rounds": Field("list", SWAP_ROUNDS, nullable=True, items=_map({"owner": SWAP_READ, "actor": SWAP_READ, "none": SWAP_READ})),
    "error": _words(SWAP_ERRORS),
    "nonce": _SHA256,
}

# One record for each object of the one line the list mode prints (parse.swaplist_v1): the swap's keys, the object's
# place in the call's list, and two words of closed lists. No key holds a byte of any reply, a path or a marker.
FIELDS["swaplist_v1"] = {
    **FIELDS["swap_v1"],
    "object": _COUNT,
    "ended": _words(SWAPLIST_ENDED),
    "stopped": _words(SWAPLIST_STOPPED),
}

# One record for the one line the seed mode prints (parse.seed_v1): the swap's statuses and
# rounds, each read saying true or false whether the body held the canary, the write's status and the canary's
# digest, never the canary. No key holds a byte of any reply, either session or the canary.
SEED_READ = _map({"status": INT, "body_sha256": _SHA256, "body_bytes": INT, "canary_seen": BOOL})
FIELDS["seed_v1"] = {
    "owner_signin_status": _COUNT,
    "actor_signin_status": _COUNT,
    "checks": SESSION_CHECKS,
    "seed_status": _COUNT,
    "canary_sha256": _text(64, nullable=True),
    "rounds": Field("list", SWAP_ROUNDS, nullable=True, items=_map({"owner": SEED_READ, "actor": SEED_READ, "none": SEED_READ})),
    "error": _words(SEED_ERRORS),
    "nonce": _SHA256,
}

# One record for the one line the upgrade mode prints (parse.upgrade_v1): the sign-in status, five words
# of the session cookie, each None before a session, up to three rounds of the own, the plain foreign, the marked
# foreign and the sessionless handshake (parse.UPGRADE_WHO), each a status, true or false, an accept flag that is None
# off a 101, two hashes and a length, a word of its closed list, and the nonce. No key holds a byte of any reply, of the request or of the session.
UPGRADE_HANDSHAKE = _map({"status": INT, "upgrade_ok": BOOL, "accept_ok": Field("bool", nullable=True),
                          "head_sha256": _SHA256, "head_bytes": INT, "request_sha256": _SHA256})
FIELDS["upgrade_v1"] = {
    "signin_status": _COUNT,
    "samesite": _words(UPGRADE_SAMESITE),
    "secure": Field("bool", nullable=True),
    "partitioned": Field("bool", nullable=True),
    "path": _words(UPGRADE_PATH),
    "kept": Field("bool", nullable=True),
    "rounds": Field("list", UPGRADE_ROUNDS, nullable=True,
                    items=_map({who: UPGRADE_HANDSHAKE for who in UPGRADE_WHO})),
    "error": _words(UPGRADE_ERRORS),
    "nonce": _SHA256,
}


# The signed-in workflow browser's record (parse.workflow_v1): a record per step, its index, type, whether
# it ran and whether the target answered, and marker_seen, null but on the final step; then a record per request, the
# step that made it or None, a method word or None, a path template of the origin or None, a status or None, whether
# the relay answered it, whether the browser blocked it before it left, the body as a closed word and whether it
# changed state: a method that does, on a request that reached the origin. No key holds a header, a digest, a body, a
# query, a fill value, a user name or a raw path.
FIELDS["workflow_v1"] = {
    "kind": _words(("step", "request"), nullable=False),
    "step": _COUNT,
    "type": _words(WORKFLOW_STEP_TYPES, nullable=False, optional=True),
    "ran": Field("bool", optional=True),
    "reached": Field("bool", optional=True),
    "marker_seen": Field("bool", nullable=True, optional=True),
    "method": _words(API_METHODS, optional=True),
    "path_template": _text(nullable=True, optional=True),
    "status": Field("int", nullable=True, optional=True),
    "relay_answer": Field("bool", optional=True),
    "blocked": Field("bool", optional=True),
    "body": _words(WORKFLOW_BODY_WORDS, nullable=False, optional=True),
    "state_changing": Field("bool", optional=True),
}
# A variant call's (parse.workflow_variant_v1): the step left out, then for each run its name, the last
# page's status, whether the last step loaded that page, whether the page held the marker before that step and what the check path answered after the run, and that run's records as above, each naming its run. It adds no text.
FIELDS["workflow_variant_v1"] = {
    **FIELDS["workflow_v1"],
    "kind": _words(("variant", "run", "step", "request"), nullable=False),
    "step": Field("int", nullable=True, optional=True),
    "skip": Field("int", optional=True),
    "run": _words(WORKFLOW_RUNS, nullable=False, optional=True),
    "final_status": Field("int", nullable=True, optional=True),
    "final_page": Field("bool", optional=True),
    "marker_before": Field("bool", optional=True),
    "check_status": Field("int", nullable=True, optional=True),
}

# One candidate per endpoint the static API mapper found (parse.api_map_v1): a method word of six or None, a path
# template of the origin in a fixed character set (parse.API_TEMPLATE), the script it came from by path and digest, an
# offset and fixed words. No key holds a sentence or any text of a script but the path the template keeps. A candidate
# the browser mapper saw names the page it came from with no digest and has no offset, and adds
# header names in the token set (parse.HEADER_TOKEN) with a count of those dropped, and its body as a closed word with
# a byte count and a key count: never a header value or a byte of a body.
FIELDS["api_map_v1"] = {
    "method": _words(API_METHODS),
    "path_template": _text(),
    "template_truncated": BOOL,
    "source": Field("map", keys={"path": _text(), "sha256": _HASH}),
    "offset": Field("int", optional=True),
    "via": _words(("static", "browser"), nullable=False),
    "header_names": _list(_text(MAX_HEADER_NAME), MAX_HEADER_NAMES, optional=True),
    "header_names_dropped": Field("int", optional=True),
    "body": _map({"kind": _words(API_BODY_WORDS, nullable=False), "bytes": INT, "keys": _COUNT}, optional=True),
    "basis": _basis("path_template", "method"),
}


# One record for each of the four checks smugglex ran to its end (parse.smugglex_json_v1): the target's scheme, address and port,
# the check's word, how the check ended (ran, failed or abandoned, from smugglex's fixed prefixes alone), smugglex's
# verdict and its confidence word (None when it gave none), the two statuses as whole numbers (None unless smugglex
# reported an HTTP/1.0 or HTTP/1.1 status line, and an attack that got no reply has none), the two
# durations in milliseconds capped at parse.SMUGGLEX_MS_CAP, the index of the payload that showed the finding, and the
# payload's SHA-256 and byte length, whether the attack met no answer in time, whether most of the ordinary requests after it
# were answered otherwise, and whether its control request was, each from fixed words of smugglex's. No key holds the payload, a header, a fingerprint or anything else the target sent.
FIELDS["smugglex_json_v1"] = {
    "scheme": _text(5),
    "host": _text(39),
    "port": INT,
    "check": _words(SMUGGLEX_CHECKS, nullable=False),
    "run": _words(SMUGGLEX_RUN, nullable=False),
    "vulnerable": BOOL,
    "confidence": _words(SMUGGLEX_CONFIDENCE),
    "normal_status": _COUNT,
    "attack_status": _COUNT,
    "normal_ms": INT,
    "attack_ms": _COUNT,
    "payload_index": _COUNT,
    "payload_sha256": _HASH,
    "payload_bytes": _COUNT,
    "silent": BOOL,
    "followup": BOOL,
    "control": BOOL,
}

# One record for each technique WCVS ran (parse.wcvs_json_v1): the target's scheme, host and port, the technique's
# word, WCVS's verdict and whether the technique hit an error, the cache header WCVS judged by in lower case (None when
# it found none), the number of checks it reported, and how many of them were a reflection, a changed status, a
# changed length or a cached deception; then the wrapper's proxy counts of the whole run, the requests it forwarded,
# the forwarded ones the target never answered (proxy_upstream_failed), and the ones it refused under each closed
# reason (parse.WCVS_REFUSALS), every reason always present; and, when the target refused some by status, how many of each
# and whether that was every answer it gave. No key holds a
# request, a response, a reflection or an error message.
FIELDS["wcvs_json_v1"] = {
    "scheme": _text(5),
    "host": _text(253),
    "port": INT,
    "technique": _words(tuple(WCVS_TECHNIQUES.values()), nullable=False),
    "vulnerable": BOOL,
    "error": BOOL,
    "indicator": _words(WCVS_INDICATORS),
    "checks": INT,
    "reflected": INT,
    "status_changed": INT,
    "length_changed": INT,
    "cached": INT,
    "void": INT,
    "proxy_forwarded": INT,
    "proxy_upstream_failed": INT,
    "proxy_refused": Field("map", keys={reason: INT for reason in WCVS_REFUSALS}),
    "proxy_target_refused": Field("map", keys={str(code): Field("int", optional=True) for code in sorted(BLOCKS)}, optional=True),
    "proxy_target_blocked": Field("bool", optional=True),
}

# One record for the page Knight's parameter finder asked and one for each name that changed it (parse.param_finder_v1): the
# origin, the name (None on the page's own record), what changed, the status and the length with the name and the page's own
# beside them (on the page's record its own status, and its length as it is and with a random name), then the counts of the whole run on every record: the names
# tried, the requests and the groups no single name explains. No key holds a word of a reply, a value or where a redirect goes.
FIELDS["param_finder_v1"] = {
    "record": _words(("page", "name"), nullable=False),
    "scheme": _text(4),
    "host": _text(253),
    "port": INT,
    "name": _text(40, nullable=True),
    "changed": Field("list", len(PARAM_CHANGES), items=_words(PARAM_CHANGES, nullable=False)),
    "status": INT,
    "control_status": _COUNT,
    "length": INT,
    "control_length": INT,
    "names": INT,
    "requests": INT,
    "unresolved": INT,
}

# The one record of an output Knight has no reader for (parse.kept_output_v1): its size, its count of lines and whether it is
# text. No key holds a word of it.
FIELDS["kept_output_v1"] = {"bytes": INT, "lines": INT, "text": BOOL}

# One record for each page line of the disguised crawl (parse.stealth_crawl_v1): the path of the origin,
# its status or null, whether it loaded in time, whether the driver gave up its tab, the title's
# SHA-256 or null, the requests it made and how many of those
# the relay answered itself, how many requests to a path other than the page's own the driver failed
# before they were sent, then the job's own: disguised, which the
# parser writes and no line may, the user agent the driver sent in a user agent's shape, the fingerprint's SHA-256, the
# job's requests and milliseconds, and null or the word it stopped at. No key holds a body, a header value, a cookie or
# a title's text.
FIELDS["stealth_crawl_v1"] = {
    "path": _text(),
    "status": _COUNT,
    "loaded": BOOL,
    "held": BOOL,
    "relay_shape": Field("int", nullable=True),
    "title_sha256": Field("text", 64, True, hex64=True),
    "requests": INT,
    "refused_requests": INT,
    "untyped_refused": INT,
    "disguised": BOOL,
    "user_agent": _text(STEALTH_UA_MAX),
    "fingerprint_sha256": _hex64(),
    "job_requests": INT,
    "job_milliseconds": INT,
    "stopped": _words(STEALTH_STOPPED),
}

# One record for each match in nuclei's JSON lines (parse.nuclei_jsonl_v1): the
# template id of the image's list, the name of its matcher when the list knows it, the severity, the CVE and CWE ids in upper case, and the SHA-256 of
# the URL matched at and of the curl command (None for a raw request's line, which has none). No key holds a URL, a
# host, an address, an extracted value or a payload.
FIELDS["nuclei_jsonl_v1"] = {
    # None on the run's one summary record (parse.nuclei_summary), which holds how many answers bore each status code under
    # answers, or None when that is not known; answers is None on a match. The two caps are the list's own (screen/lay.go).
    "template": _text(100, nullable=True),
    "matcher": _text(64, nullable=True),
    "severity": _text(max(len(word) for word in NUCLEI_SEVERITIES), nullable=True),
    "cve": _list(_text(len("CVE-0000-0000000")), NUCLEI_MAX_IDS),
    "cwe": _list(_text(len("CWE-00000")), NUCLEI_MAX_IDS),
    "matched_sha256": _HASH,
    "command_sha256": _HASH,
    "basis": _basis("record"),
    "answers": Field("map", 500, nullable=True, key_cap=3, values=INT),
}

# The one record of the object Knight's re-identify tool prints for a file (parse.re_identify_v1): the file's SHA-256 and
# container, and each program of it, in closed words, true or false, whole numbers, each section's name as hex no longer than the
# tool's 64 bytes make it, and capa rule ids no longer than the tool's pattern allows. No key holds text of the binary.
FIELDS["re_identify_v1"] = {
    "artifact_sha256": _hex64(),
    "container": _words(IDENTIFY_CONTAINERS, nullable=False),
    "outside_bytes": INT,
    "programs": _list(_map({
        "offset": INT,
        "size": INT,
        "sha256": _hex64(),
        "cpu_type": INT,
        "cpu_subtype": INT,
        "after_bytes": Field("int", nullable=True),
        "format": _words(IDENTIFY_FORMATS, nullable=False),
        "arch": _words(IDENTIFY_ARCHES, nullable=False),
        "bits": INT,
        "pie": BOOL,
        "stripped": BOOL,
        "nx": BOOL,
        "canary": BOOL,
        "fortify": BOOL,
        "relro": _words(IDENTIFY_RELRO, nullable=False),
        "wx_segment": BOOL,
        "sections": _list(
            _map({"name_hex": _text(IDENTIFY_MAX_NAME_HEX), "size": INT, "exec": BOOL, "write": BOOL}), IDENTIFY_MAX_SECTIONS
        ),
        "sections_capped": BOOL,
        "pe_resource_types": _list(INT, IDENTIFY_MAX_RESOURCES),
        "pe_resource_types_capped": BOOL,
        "capa": _words(IDENTIFY_CAPA, nullable=False),
        "capa_rule_ids": _list(_text(IDENTIFY_RULE_ID_MAX), IDENTIFY_MAX_RULES),
        "capa_dropped": INT,
    }), IDENTIFY_MAX_PROGRAMS),
}

# The one record of Ghidra's export of one binary (parse.ghidra_json_v1): two digests, closed words, true or false,
# whole numbers, each function by segment and offset with its callers so named, and import names no longer than the
# knowledge base's 64 characters. The declaration holds types and widths; check_records holds the rest to
# parse.ghidra_record, as the parser does.
FIELDS["ghidra_json_v1"] = {
    "artifact_sha256": _hex64(),
    "image_base": INT,
    "pie": BOOL,
    "language": _words(GHIDRA_LANGUAGES, nullable=False),
    "fid": _words(GHIDRA_FID, nullable=False),
    "analysis": _words(GHIDRA_ANALYSIS, nullable=False),
    "loader": _words(GHIDRA_LOADERS, nullable=False),
    "code_bytes": INT,
    "code_unread": INT,
    "error_marks": INT,
    "import_lines": INT,
    "functions": _list(
        _map({
            "segment": INT,
            "offset": INT,
            "size": INT,
            "imports": _list(_map({"calls": INT, "name": _text(64)}), GHIDRA_MAX_IMPORTS),
            "imports_dropped": INT,
            "callers": _list(_list(INT, 2), GHIDRA_MAX_CALLERS),
            "callers_dropped": INT,
        }),
        GHIDRA_MAX_FUNCTIONS,
    ),
    "functions_dropped": INT,
    "export_sha256": _hex64(),
    "contents": _map({**{key: INT for key in GHIDRA_CONTENTS_COUNTS}, "bytes": INT, "sha256": _hex64()}, nullable=True),
}

# The one record of what REA was asked about one file (parse.rea_evidence_v1): closed words, counts and two digests. segments is
# None when REA gave no list of them, and all three counts are when it read the file with no engine behind it. The declaration holds types and widths; check_records holds the rest to
# parse.rea_record, as the parser does.
FIELDS["rea_evidence_v1"] = {
    "action": _words(REA_ACTIONS, nullable=False),
    "format": _words(REA_FORMATS, nullable=False),
    "arch": _words(REA_ARCHES, nullable=False),
    "backend": _words(REA_BACKENDS, nullable=False),
    "procedures": Field("int", nullable=True),
    "strings": Field("int", nullable=True),
    "segments": Field("int", nullable=True),
    "coverage": _words(REA_COVERAGE, nullable=False),
    "asked": _list(_map({"question": _words(tuple(sorted({name for names in REA_QUESTIONS.values() for name in names})), nullable=False),
                         **{key: INT for key in REA_ASKED_KEYS[1:]}}), max(len(names) for names in REA_QUESTIONS.values())),
    "next": _text(18, nullable=True),
    "artifact_sha256": _hex64(),
    "answer_sha256": _hex64(),
    "answer_bytes": INT,
}

# The one record of the files REA took out of one package (parse.rea_pieces_v1): closed words, counts, and each file handed back by its
# digest and size. listed is None when REA gave no list of the package, refused when it did not refuse it, and next when no file is left.
FIELDS["rea_pieces_v1"] = {
    "action": _words((REA_UNPACK,), nullable=False),
    "listed": _map({kind: INT for kind in REA_ENTRIES}, nullable=True),
    "refused": _words(REA_REFUSED, nullable=True),
    "files": INT,
    "same": INT,
    "empty": INT,
    "begin": INT,
    "large": INT,
    "next": Field("int", nullable=True),
    "pieces": _list(_map({"sha256": _hex64(), "size": INT}), REA_MAX_PIECES),
    "asked": _list(_map({"question": _words(REA_UNPACKING, nullable=False), **{key: INT for key in REA_ASKED_KEYS[1:]}}), len(REA_UNPACKING)),
    "artifact_sha256": _hex64(),
    "answer_sha256": _hex64(),
    "answer_bytes": INT,
}

# One record for each request Knight's jwt_tool wrapper reports (parse.jwt_tool_v1): the attack, the reply's status
# code and length in bytes, whether the reply was a 2xx one that held the signed canary, and the SHA-256 of the reply and
# of the forged token, each held to its shape here too. No key holds a token, a claim, a header or a byte of the reply.
FIELDS["jwt_tool_v1"] = {
    "attack": _text(max(len(attack) for attack in JWT_ATTACKS)),
    "status": INT,
    "bytes": INT,
    "matches_baseline": BOOL,
    "response_sha256": _hex64(),
    "forged_jwt_sha256": _hex64(),
    "basis": _basis("matches_baseline"),
}

# The one record of the wrapper's offline mode (parse.jwt_offline_v1): the token header's algorithm and whether the empty
# key or a word of the public list signs the token, null when nothing was tried. No key holds the word, its length, its
# place in the list or a digest of it. A false `found` is said of the empty key and parse.JWT_OFFLINE_WORDS common words
# alone, never of the key's strength.
FIELDS["jwt_offline_v1"] = {
    "alg": _text(max(len(alg) for alg in JWT_OFFLINE_ALGS)),
    "found": Field("bool", nullable=True),
    "basis": _basis("found"),
}


# Knight's own reader of a collected Windows directory (parse.directory_paths_v1): one record for each path and, last, one
# of what was read. A key of the other kind of line is None. Every text is a security identifier or a closed word.
FIELDS["directory_paths_v1"] = {
    "line": _words(("path", "read"), nullable=False),
    "nodes": Field("list", DIRECTORY_HOPS_MAX + 1, nullable=True, items=_text(DIRECTORY_ID_MAX)),
    "edges": Field("list", DIRECTORY_HOPS_MAX, nullable=True, items=_words(DIRECTORY_EDGES, nullable=False)),
    "paths": Field("int", nullable=True),
    "cut": Field("list", len(DIRECTORY_CUTS), nullable=True, items=_words(DIRECTORY_CUTS, nullable=False)),
    **{key: Field("int", nullable=True) for key in DIRECTORY_COUNTS},
    "not_read": Field("list", len(DIRECTORY_NOT_READ), nullable=True, items=_words(DIRECTORY_NOT_READ, nullable=False)),
    "basis": _basis("nodes"),
}


# One record for each link of a Caldera operation's event logs (parse.caldera_import_v1):
# the technique id (None for an ability with no ATT&CK mapping or an id off its shape), the ability id (None unless a
# UUID), the agent's host folded to lower case (None when Caldera no longer holds the agent), the status Caldera
# reports, the time the link was handed to an agent and the time it finished (None while unfinished), and the SHA-256
# of the whole body. No key holds a command, its output, the agent's user or paw, or a name other than the host.
FIELDS["caldera_import_v1"] = {
    "technique": _text(9, nullable=True),
    "ability_id": _text(36, nullable=True),
    "host": _text(253, nullable=True),
    "host_unread": _words(CALDERA_HOST_UNREAD),
    "status": INT,
    "started_at": _text(20),
    "finished_at": _text(20, nullable=True),
    "log_sha256": _SHA256,
    "basis": _basis("record"),
}


# One record for each setting Knight's reader asks of a GitHub organization (parse.github_org_v1): the setting, its state,
# a severity word when it failed, the SHA-256 of the account's name and the host whose certificate was checked. No key
# holds the account's name or a setting's value.
FIELDS["github_org_v1"] = {
    "setting": _words(tuple(CLOUD_SETTINGS), nullable=False),
    "state": _words(CLOUD_STATES, nullable=False),
    "severity": _words(tuple(sorted({word for setting in CLOUD_SETTINGS.values() for word in setting.severities}))),
    "owner": _hex64(),
    "host": _text(len(CLOUD_HOST)),
    "basis": _basis("record"),
}

# One record for each setting Knight's reader asks of an organization's repositories (parse.github_repos_v1): the
# setting over the whole account, on how many repositories it is bad, good or not said, how many of the last
# GitHub hides from a token without a right, how many the read did not reach and how many it refused, how many are archived, whether GitHub's own counts bear the list out, and a hash of
# the very repositories it is bad on, null when there is none. Then GitHub's own number of each that is bad, good or not said.
FIELDS["github_repos_v1"] = {
    "setting": _words(tuple(CLOUD_REPO_SETTINGS), nullable=False),
    "state": _words(CLOUD_STATES, nullable=False),
    "severity": _words(tuple(sorted({word for setting in CLOUD_REPO_SETTINGS.values() for word in setting.severities}))),
    **{key: INT for key in CLOUD_REPOS_COUNTS},
    "whole": BOOL,
    "which": Field("text", 64, nullable=True, hex64=True),
    **{f"{state}_ids": _list(INT, GITHUB_REPOS_MOST) for state in CLOUD_STATES},
    "owner": _hex64(),
    "host": _text(len(CLOUD_HOST)),
    "basis": _basis("record"),
}

# One record for each control of a kubescape scan of one recorded cluster file (parse.kubescape_json_v1): ids, closed
# words, counts, a hash, and of at most KUBE_NAMED objects that failed it the namespace, the kind and the name, each in
# Kubernetes' own letters. No title, rule, path or value of the result.
FIELDS["kubescape_json_v1"] = {
    "control_id": _text(6),
    "framework": _words(KUBE_FRAMEWORKS, nullable=False),
    "state": _words(KUBE_STATES, nullable=False),
    "why": _words((*KUBE_WHY, KUBE_LEFT_OUT, KUBE_NOT_RECORDED, KUBE_NETWORK)),
    "severity": _words(tuple(word for word in KUBE_SEVERITY.values() if word is not None)),
    **{key: INT for key in (*KUBE_STATES, "counted", "other")},
    "matched": BOOL,
    "objects": _list(_map({"namespace": _text(253, nullable=True), "kind": _words(tuple(KUBE_KINDS), nullable=False), "name": _text(253), "failed": INT}), KUBE_NAMED),
    "which": Field("text", 64, nullable=True, hex64=True),
    "read": INT,
    "judged": INT,
    "passed_over": INT,
    "not_held": _list(_words(tuple(KUBE_KINDS), nullable=False), len(KUBE_KINDS)),
    "system_uid": _text(36),
    "basis": _basis("record"),
}

# The one record of the pcapng file dumpcap wrote on the capture profile (parse.tshark_v1): the interface's
# link type and snapshot length, the packet count, the bytes kept and the bytes on the wire, how many packets the
# snapshot length cut, the packets the interface dropped (None when no statistics block counts them), the first and
# last packet's time in UTC (None for a capture of no packet), and the file's
# SHA-256. No key holds a byte of a packet.
FIELDS["tshark_v1"] = {
    "link_type": INT,
    "snaplen": INT,
    "packets": INT,
    "captured_bytes": INT,
    "wire_bytes": INT,
    "cut_packets": INT,
    "dropped": _COUNT,
    "first_seen": _text(20, nullable=True),
    "last_seen": _text(20, nullable=True),
    "capture_sha256": _hex64(),
}

# One record for each kept row of the Zeek logs the parse profile writes (parse.zeek_v1), and one login
# record per connection and protocol a login crossed in plain text: the log's kind, Zeek's connection uid, the time in
# UTC, the two addresses and ports, then each log's own keys, None where a kind has none. Zeek's own words are held to a
# fixed shape, host names and URLs are kept as SHA-256 digests, a URL's only of its part before a query, with whether a
# query stood there, and a client's method or command word only in its fixed shape. A login record names its protocol in service and the side that sent it. No key holds a user name or a
# password, or a digest of either.
FIELDS["zeek_v1"] = {
    "kind": _words(ZEEK_KINDS, nullable=False),
    "uid": _text(ZEEK_UID_MAX),
    "seen": _text(20),
    "proto": _words(ZEEK_PROTOS),
    "orig_address": _text(39),
    "orig_port": INT,
    "resp_address": _text(39),
    "resp_port": INT,
    "service": _text(ZEEK_WORD_MAX, nullable=True),
    "side": _words(("orig",)),
    "duration_ms": _COUNT,
    "orig_bytes": _COUNT,
    "resp_bytes": _COUNT,
    "conn_state": _words(ZEEK_CONN_STATES),
    "query_sha256": _HASH,
    "qtype_name": _text(ZEEK_WORD_MAX, nullable=True),
    "rcode_name": _text(ZEEK_WORD_MAX, nullable=True),
    "method": _text(16, nullable=True),
    "host_sha256": _HASH,
    "uri_sha256": _HASH,
    # Whether a query stood in the web address, whose part before it alone the script prints and uri_sha256
    # hashes.
    "uri_query": Field("bool", nullable=True),
    "status_code": _COUNT,
    "tls_version": _text(ZEEK_WORD_MAX, nullable=True),
    "cipher": _text(ZEEK_WORD_MAX, nullable=True),
    "server_name_sha256": _HASH,
    "established": Field("bool", nullable=True),
    "command": _text(4, nullable=True),
    "reply_code": _COUNT,
}

# What a gRPC server says of itself over reflection (parse.grpcurl_list_v1). One shape for the three kinds of record, as
# for the inspect records: the reflection record holds the server's answer to the question for reflection, how its
# certificate was held, how many grpcurl processes ran, what was cut and the counts, a service its methods and a message
# its fields, and each leaves every key of the others None. The names are the server's own, in the protobuf name grammar
# alone.
FIELDS["grpcurl_list_v1"] = {
    "record": _words(GRPC_KINDS, nullable=False),
    "reflection": _words(GRPC_REFLECTION),
    "certificate": _words(GRPC_CERTIFICATES),
    "calls": _COUNT,
    "cut": Field("list", len(GRPC_CUTS), nullable=True, items=_words(GRPC_CUTS, nullable=False)),
    "services": _COUNT,
    "messages": _COUNT,
    "name": _text(GRPC_NAME_MAX, nullable=True),
    "state": _words(GRPC_STATES),
    "methods": Field("list", GRPC_MAX_METHODS, nullable=True, items=_map({
        "name": _text(GRPC_NAME_MAX), "input": _text(GRPC_NAME_MAX), "output": _text(GRPC_NAME_MAX),
        "client_streaming": BOOL, "server_streaming": BOOL})),
    "fields": Field("list", GRPC_MAX_FIELDS, nullable=True, items=_map({
        "name": _text(GRPC_NAME_MAX), "type": _text(GRPC_TYPE_MAX), "repeated": BOOL})),
}


# A result of one of nmap's scripts (parse.nmap_script), which nmap_xml_v1 returns beside its ports: the run loop files
# these rows apart, as script_results. They hold the target's own text in `lines`, cleaned and capped, so no planner
# reads them; the address and the port are None where nmap ran the script for no one host or port.
NMAP_SCRIPT_FIELDS: dict[str, Field] = {
    "script": _text(64),
    "place": _words(tuple(SCRIPT_PLACES.values()), nullable=False),
    "address": _text(nullable=True),
    "port": Field("int", nullable=True),
    "protocol": _text(nullable=True),
    "lines": _list(_text(SCRIPT_LINE), SCRIPT_LINES),
    "cut": BOOL,
    "basis": _basis("lines"),
}


def _fact(**keys: Field) -> dict[str, Field]:
    """A fact kind's keys: every fact has a kind, the value it is about and a basis, then its own keys."""
    return {"kind": _text(), "value": _text(), "basis": _text(), **keys}


OPTIONAL_INT, OPTIONAL_BOOL = Field("int", optional=True), Field("bool", optional=True)
# A person-identifying value as osint_parse.Redactor.person writes it: a keyed token and its category.
TOKEN = _map({"token": _text(), "category": _text()})
SERVICE = _map(
    {"port": INT, "transport": _text(nullable=True), "service": _text(nullable=True)}
)
EVENTS = _map(
    {
        key: _text(optional=True)
        for key in ("registration", "expiration", "last_changed")
    }
)
CONTACT = _map(
    {
        "roles": _list(_text(), len(osint_parse.RDAP_ROLES)),
        "organization": _text(nullable=True),
        "country": _text(nullable=True),
        # At most one token for each jCard property read, and the jCard is read to MAX_ITEMS properties.
        "people": _list(TOKEN, MAX_ITEMS),
    }
)
# The longest question mail_posture_v1 asks: text (TXT) for a selector (at most 63 characters, osint.dkim_selectors)
# under the DKIM label of a subject of at most 253.
MAX_QUESTION = len("TXT ") + 63 + len("._domainkey.") + 253
# osint.dkim_selectors passes at most 16 selectors, each at most 63 characters, and dkim holds one word for each.
DKIM = Field("map", 16, values=_text(), key_cap=63)
# A posture's spf, dmarc and mta_sts hold `present` alone when no record of theirs was found.
SPF = _map(
    {
        "present": BOOL,
        "records": OPTIONAL_INT,
        "all": _text(nullable=True, optional=True),
        "includes": _list(_text(), MAX_ITEMS, optional=True),
        "dns_lookup_terms": OPTIONAL_INT,
        "unparseable_terms": OPTIONAL_INT,
        "over_lookup_limit": OPTIONAL_BOOL,
    },
    optional=True,
)
DMARC = _map(
    {
        "present": BOOL,
        "records": OPTIONAL_INT,
        # A tag is kept only when its value is 1 to 16 letters, digits or colons.
        **{
            tag: _text(16, optional=True)
            for tag in ("p", "sp", "pct", "adkim", "aspf", "fo")
        },
        **{
            f"{tag}_domains": _list(_text(), MAX_ITEMS, optional=True)
            for tag in ("rua", "ruf")
        },
        **{
            f"{tag}_people": _list(TOKEN, MAX_ITEMS, optional=True)
            for tag in ("rua", "ruf")
        },
    },
    optional=True,
)
MTA_STS = _map({"present": BOOL, "id": _text(32, nullable=True)}, optional=True)

# Copied from the dict literals each OSINT parser builds in osint_parse.py, by parser, then by fact kind. A key the
# parser writes on some branches only is optional; a nullable one may be None. question is declared where
# mail_posture_v1 writes it, since osint.py checks the facts before it takes question out.
OSINT_FACTS: dict[str, dict[str, dict[str, Field]]] = {
    "crtsh_json_v1": {
        "name": _fact(
            found_in=_text(),
            under_subject=BOOL,
            wildcard=BOOL,
            certificates=INT,
            first_seen=_text(nullable=True),
            last_seen=_text(nullable=True),
            issuers=_list(_text(), 8),
        ),
    },
    "subfinder_jsonl_v1": {"name": _fact(found_in=_text(), under_subject=BOOL, wildcard=BOOL)},
    "dnsx_json_v1": {"host_name": _fact(exists=_text(), leads=_text(), addresses=_list(_text(), osint_parse.MAX_ADDRESSES), aliases=_list(_text(), 2 * osint_parse.MAX_ALIASES), any_below=_text())},
    "s3scanner_json_v1": {"bucket": _fact(name=_text(), exists=_text(), listing=_text(), permissions=_text(), everyone=Field("list", len(osint_parse.BUCKET_RIGHTS), nullable=True, items=_text()),
                                          signed_in=Field("list", len(osint_parse.BUCKET_RIGHTS), nullable=True, items=_text()))},
    "rdap_json_v1": {
        "registration": _fact(
            status=_list(_text(), len(osint_parse.RDAP_STATUS)),
            events=EVENTS,
            registrar=_map(
                {"name": _text(nullable=True), "iana_id": _text(nullable=True)},
                nullable=True,
            ),
            nameservers=_list(_text(), MAX_ITEMS),
            dnssec_signed=Field("bool", nullable=True),
            contacts=_list(CONTACT, osint_parse.MAX_ENTITIES),
        ),
        "name": _fact(found_in=_text(), under_subject=BOOL),
        "network": _fact(
            handle=_text(nullable=True),
            name=_text(nullable=True),
            # A token for the handle, and one for the name.
            people=_list(TOKEN, 2),
            type=_text(nullable=True),
            country=_text(nullable=True),
            owner=_text(nullable=True),
            # MAX_ITEMS blocks from the address range, and MAX_ITEMS more from the reply's prefixes.
            blocks=_list(_text(), 2 * MAX_ITEMS),
            events=EVENTS,
            contacts=_list(CONTACT, osint_parse.MAX_ENTITIES),
        ),
        "address_range": _fact(found_in=_text(), contains_subject=BOOL),
    },
    "mail_posture_v1": {
        "mail_posture": _fact(
            unanswered=_list(_text(MAX_QUESTION)),
            unparseable=_list(_text(MAX_QUESTION)),
            dkim=DKIM,
            accepts_mail=OPTIONAL_BOOL,
            mx=_list(
                _map({"preference": INT, "host": _text()}), MAX_ITEMS, optional=True
            ),
            spf=SPF,
            dmarc=DMARC,
            mta_sts=MTA_STS,
        ),
        "name": _fact(
            found_in=_text(), under_subject=BOOL, question=_text(MAX_QUESTION)
        ),
        "address_range": _fact(found_in=_text(), question=_text(MAX_QUESTION)),
    },
    "censys_host_v1": {
        "host": _fact(
            services=_list(SERVICE, MAX_ITEMS),
            asn=_text(nullable=True),
            country=_text(nullable=True),
            # Four WHOIS organization and network values, then a name, a handle and an email for each contact.
            contacts=_list(
                TOKEN, 4 + 3 * len(osint_parse.CENSYS_ROLES) * osint_parse.MAX_ENTITIES
            ),
        ),
    },
    "shodan_host_v1": {
        # MAX_ITEMS services from data[], and MAX_ITEMS more from ports[].
        "host": _fact(
            services=_list(SERVICE, 2 * MAX_ITEMS),
            asn=_text(nullable=True),
            country=_text(nullable=True),
        ),
    },
}


def _counts(*ints: str, flags: tuple[str, ...] = ()) -> dict[str, Field]:
    return {**{key: INT for key in ints}, **{key: BOOL for key in flags}}


# The counts each OSINT parser returns beside its facts: every key always written.
OSINT_COUNTS: dict[str, dict[str, Field]] = {
    "crtsh_json_v1": _counts(
        "certificates",
        "names",
        "outside_listed_subjects",
        "unparseable",
        flags=("truncated",),
    ),
    "subfinder_jsonl_v1": _counts("lines", "names", "outside_listed_subjects", "unparseable", flags=("truncated",)),
    "s3scanner_json_v1": _counts("rights_told", "unparseable"),
    "dnsx_json_v1": _counts("unanswered", "aliases_dropped", "unparseable"),
    "rdap_json_v1": _counts("contacts", "unknown_roles"),
    "mail_posture_v1": _counts("questions", "unanswered", "unparseable"),
    "censys_host_v1": _counts(
        "services",
        "services_unreadable",
        "service_names_dropped",
        "names_dropped",
        "free_text_dropped",
        "location_fields_dropped",
        "contacts",
    ),
    "shodan_host_v1": _counts(
        "ports",
        "services",
        "services_unreadable",
        "service_names_dropped",
        "banners_dropped",
        "service_fields_dropped",
        "names_dropped",
        "free_text_dropped",
        "location_fields_dropped",
        "tags_dropped",
    ),
}

# The most facts one OSINT call may return: crtsh_json_v1 and subfinder_jsonl_v1 keep at most MAX_NAMES names, and the other parsers far fewer.
MAX_FACTS = osint_parse.MAX_NAMES + 100


@dataclass(frozen=True)
class Parser:
    name: str
    kind: Literal["tool", "osint", "sensor"]
    # A tool or sensor parser takes the output's bytes; an OSINT parser takes a reply, a subject and a redactor
    # (osint_parse.py).
    function: Callable[..., Any]
    record_field: str
    family: str | None
    fields: Mapping[str, Field]
    # An OSINT parser's fact kinds with their keys, and its count keys; empty for a tool parser.
    facts: Mapping[str, Mapping[str, Field]] = dataclass_field(default_factory=dict)
    counts: Mapping[str, Field] = dataclass_field(default_factory=dict)
    # A tool parser whose output says how far the tool got: the function that returns its records and that summary
    # together, and the summary's declared keys (SUMMARIES). Empty for every other parser.
    summarized: Callable[..., Any] | None = None
    summary: Mapping[str, Field] = dataclass_field(default_factory=dict)


# The injection corpus family under tests/injection/corpus/ for each parser; scripts/check_repo.py fails one with none.
_FAMILIES = {
    "nmap_xml_v1": "banners",
    "scrapling_crawl_v1": "pages",
    "zap_json_v1": "alerts",
    "naabu_json_v1": "ports",
    "replay_v1": "responses",
    "replay_burst_v1": "responses",
    "garak_report_v1": "garak",
    "playwright_har_v1": "har",
    "zap_websocket_v1": "websocket",
    "agent_scan_inspect_v1": "tool_descriptions",
    "agent_platform_v1": "platforms",
    "mcp_fuzz_v1": "mcp_fuzz",
    "mcp_call_v1": "mcp_call",
    "callback_v1": "callback",
    "canary_plant_v1": "canary_plant",
    "pyrit_attack_v1": "pyrit",
    "invoke_atomic_v1": "atomic_runs",
    "confirm_v1": "confirm",
    "caldera_import_v1": "caldera",
    "jwt_tool_v1": "jwt_tool",
    "jwt_offline_v1": "jwt_tool",
    "directory_paths_v1": "directory_paths",
    "crtsh_json_v1": "crtsh",
    "subfinder_jsonl_v1": "subfinder",
    "s3scanner_json_v1": "s3scanner",
    "dnsx_json_v1": "dnsx",
    "rdap_json_v1": "rdap",
    "mail_posture_v1": "mail_posture",
    "censys_host_v1": "hosts",
    "shodan_host_v1": "hosts",
    "falco_json_v1": "falco",
    "sqlmap_json_v1": "exploits",
    "ffuf_json_v1": "content_discovery",
    "ffuf_guess_v1": "path_guess",
    "signin_v1": "signin",
    "oidcflow_v1": "oidcflow",
    "api_map_v1": "api_map",
    "swap_v1": "swap",
    # The list's reads are the swap's, so the swap's family sends its corpora.
    "swaplist_v1": "swap",
    "smugglex_json_v1": "smugglex",
    "wcvs_json_v1": "wcvs",
    "param_finder_v1": "param_finder",
    "seed_v1": "seed",
    "upgrade_v1": "upgrade",
    "stealth_crawl_v1": "stealth",
    "workflow_v1": "workflow",
    # The variant's two runs are each read by workflow_v1's own readers, so one corpus holds both.
    "workflow_variant_v1": "workflow",
    "nuclei_jsonl_v1": "nuclei",
    "re_identify_v1": "section_names",
    "ghidra_json_v1": "ghidra",
    "rea_evidence_v1": "rea",
    "rea_pieces_v1": "rea_pieces",
    "tshark_v1": "captures",
    "zeek_v1": "zeek",
    "github_org_v1": "github_org",
    "github_repos_v1": "github_repos",
    "kubescape_json_v1": "kubescape",
    # It keeps no text, so the hostile texts of the port scan's family, each a whole output, show that.
    "kept_output_v1": "banners",
    "grpcurl_list_v1": "grpc",
}

# The OSINT parsers, after the tool ones. Each returns facts of several kinds where a tool parser returns records of
# one shape, so their `fields` is empty and OSINT_FACTS and OSINT_COUNTS declare what they return.
_OSINT = (
    osint_parse.crtsh_json_v1,
    osint_parse.subfinder_jsonl_v1,
    osint_parse.s3scanner_json_v1,
    osint_parse.dnsx_json_v1,
    osint_parse.rdap_json_v1,
    osint_parse.mail_posture_v1,
    osint_parse.censys_host_v1,
    osint_parse.shodan_host_v1,
)

# The parsers in parse.py that read a sensor's output, never a tool's: kind sensor. `knight joust ingest` reads a Falco
# output file with falco_json_v1, and the verifier reads the callback listener's interaction log with callback_v1. No
# profile in any lane may name one: a tool profile that did would send a tool's output, which a target can shape,
# through a parser built for a sensor's output and into a run record field.
SENSORS = ("falco_json_v1", "callback_v1")
# The parsers whose records say the traffic was disguised: each writes `disguised` itself, and
# scripts/check_repo.py lets a profile name one only when the catalog lists the profile under its tool's
# disguised_profiles, and holds a profile so listed to one of these, so the record's word comes from the catalog mark.
DISGUISED_PARSERS = ("stealth_crawl_v1",)
# profile.validate refuses a profile naming a sensor parser in these words, and scripts/check_repo.py a tracked one.
# They quote nothing from the profile.
SENSOR_REFUSAL = "its parser is a sensor parser, which reads a sensor's output, and no tool profile may name one"

# The tool parsers that hand on a summary beside their records: the function that
# returns both, and the summary's declared keys. An api map's says whether the mapper stopped early, why (a word of
# parse.API_STOPPED), and how many of its pages or scripts it did of those it was given, so a partial map is kept and
# read as partial. A browser map's adds `passed`, how many requests the mapper let leave, which the run loop holds to
# what the relay forwarded; a static map's has none. check_summary holds a summary to
# these keys and to the records it came with.
_SCAN_REFUSED = {"refused": _words(SCAN_FAULTS, nullable=False, optional=True), "opened": Field("int", optional=True)}
SUMMARIES: dict[str, tuple[Callable[[bytes], dict[str, Any]], dict[str, Field]]] = {
    "api_map_v1": (api_map_summarized_v1,
                   {"stopped": BOOL, "reason": _words(API_STOPPED), "done": INT, "listed": INT,
                    "passed": Field("int", optional=True), "unloaded": Field("int", optional=True),
                    "unread": Field("list", MAX_API_SCRIPTS, items=INT, optional=True)}),
    # A crawl's says why it stopped early, and holds nothing when it did not.
    "scrapling_crawl_v1": (scrapling_crawl_summarized_v1, {"stopped": _words(CRAWL_STOPPED, nullable=False, optional=True)}),
    # A ZAP report's knightScan key: empty for a report with none, else whether the passive scan was whole, its
    # queue's count when ZAP gave one, whether the spider or an attack scan was cut, and how many alert places past the cap were
    # left out, so a scan that was not whole keeps its alerts
    # and is read as not whole (run.note_summary's zap_scan, report._zap_cut).
    "zap_json_v1": (zap_summarized_v1,
                    {"passive_whole": Field("bool", optional=True), "passive_left": Field("int", optional=True),
                     "spider_cut": Field("bool", optional=True), "attack_cut": Field("bool", optional=True),
                      "alerts_left": Field("int", optional=True)}),
    # What the wrappers of the two web scans that run for an hour or more say of a run that did not go its whole way, empty for one
    # that did: the certificate's word (`refused`, with the connections that had `opened` before it), or, for a run the clock
    # stopped, smugglex's checks by how far each came, with what its pipe met (`pipe`), and the cache scanner's techniques
    # that `began`, what each had `confirmed` and its proxy's counts (run.note_summary's scan_run, report._scan_cut).
    "smugglex_json_v1": (smugglex_summarized_v1,
                         {**_SCAN_REFUSED, "dropped": Field("int", optional=True), "reported": _list(_words(SMUGGLEX_CHECKS, nullable=False), len(SMUGGLEX_CHECKS), optional=True), "ended": _list(_words(SMUGGLEX_CHECKS, nullable=False), len(SMUGGLEX_CHECKS), optional=True),
                          "stopped": _words(SMUGGLEX_CHECKS, optional=True),
                          "not_run": _list(_words(SMUGGLEX_CHECKS, nullable=False), len(SMUGGLEX_CHECKS), optional=True),
                          "pipe": _map({check: _map({word: Field("int", optional=True) for word in SMUGGLEX_TROUBLE}, optional=True)
                                        for check in SMUGGLEX_CHECKS}, optional=True)}),
    "wcvs_json_v1": (wcvs_summarized_v1,
                     {**_SCAN_REFUSED, "no_key": Field("bool", optional=True),
                      "deception": _map({"word": _text(8), "page": _words(DECEPTION_PAGE, nullable=False),
                                         "forms": _map({word: _list(INT, DECEPTION_ENDINGS) for word in DECEPTION_FORMS}, optional=True),
                                         "signs": _map(dict.fromkeys(DECEPTION_SIGNS, INT), optional=True)}, optional=True),
                      "began": _list(_words(tuple(WCVS_TECHNIQUES.values()), nullable=False), len(WCVS_TECHNIQUES), optional=True),
                      "confirmed": _map({word: Field("int", optional=True) for word in WCVS_TECHNIQUES.values()}, optional=True),
                      **{key: replace(FIELDS["wcvs_json_v1"][key], optional=True) for key in (
                          "proxy_forwarded", "proxy_upstream_failed", "proxy_refused", "proxy_target_refused", "proxy_target_blocked")}}),
    # The disguised crawl's stop, handed on the same way (a Low): its word of parse.STEALTH_STOPPED.
    "stealth_crawl_v1": (stealth_crawl_summarized_v1,
                         {"stopped": BOOL, "reason": _words(STEALTH_STOPPED), "done": INT, "listed": INT}),
    # A browser capture's says how far its steps got, and is empty for a capture of any other browser, so a browse that
    # stopped halfway keeps what it has and is never told as whole (run.browse_note, report._browse_cut).
    "playwright_har_v1": (playwright_har_summarized_v1,
                          {"steps": Field("int", optional=True), "steps_run": Field("int", optional=True),
                           "why": _words(BROWSE_WHY, optional=True), "pending": Field("int", optional=True),
                           "network_changed": Field("int", optional=True)}),
    # A signed-in flow's says how many requests were still open when it ended, and is empty for an older image's record.
    "workflow_v1": (workflow_summarized_v1, {"pending": Field("int", optional=True)}),
    "workflow_variant_v1": (workflow_variant_summarized_v1, {"pending": Field("int", optional=True)}),
    # An ffuf run's says how many of its words got no answer that stands and why, what the wrapper left out of its
    # finds, the requests it could send and did, and how many words came before a block could be seen, so a run that ended early keeps its finds and is read as cut
    # (run.note_summary's path_guess, report._guess_cut).
    "ffuf_guess_v1": (ffuf_guess_summarized_v1, {**{key: INT for key in FFUF_GUESS_COUNTS}, "why": _words(FFUF_GUESS_WHY)}),
}
# The stop words each summary's reason is held to, by parser.
SUMMARY_WORDS = {"api_map_v1": API_STOPPED, "stealth_crawl_v1": STEALTH_STOPPED}

REGISTRY: dict[str, Parser] = {
    name: Parser(name, "sensor" if name in SENSORS else "tool", function, RECORD_FIELD[name], _FAMILIES.get(name), FIELDS[name],
                 summarized=SUMMARIES[name][0] if name in SUMMARIES else None,
                 summary=SUMMARIES[name][1] if name in SUMMARIES else {})
    for name, function in PARSERS.items()
}
for _osint in _OSINT:
    _name = _osint.__name__
    _declared = OSINT_FACTS[_name], OSINT_COUNTS[_name]
    REGISTRY[_name] = Parser(
        _name, "osint", _osint, "facts", _FAMILIES.get(_name), {}, *_declared
    )


def get(name: str) -> Parser:
    """The entry for `name`, or ParseError when no parser has that name."""
    try:
        return REGISTRY[name]
    except KeyError as exc:
        raise ParseError(f"no parser named {name!r}") from exc


def _tool(name: str) -> Parser:
    """The entry for the parser `name` that takes bytes, a tool's or a sensor's, or ParseError for an unknown name or an
    OSINT parser's."""
    entry = get(name)
    if entry.kind not in ("tool", "sensor"):
        raise ParseError(f"{name} is an OSINT parser; osint.py reads it")
    return entry


def parse(name: str, data: bytes) -> list[dict[str, Any]]:
    """The records the named tool or sensor parser reads from `data`, each checked against its declared fields (FieldError)."""
    records = run_parser(name, data)
    check_records(name, records)
    return records


def parse_summarized(name: str, data: bytes) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """parse's records and, for a parser that declares a summary (SUMMARIES), that summary, each checked: the records
    against their fields, the summary against its keys and the records (check_summary). None for any other parser."""
    entry = _tool(name)
    if entry.summarized is None:
        return parse(name, data), None
    both = entry.summarized(data)
    if type(both) is not dict or set(both) != {"records", "summary"}:
        raise FieldError(f"{name} did not return exactly its records and its summary")
    check_records(name, both["records"])
    check_summary(name, both["summary"], both["records"])
    return both["records"], both["summary"]


def check_summary(name: str, summary: object, records: list[dict[str, Any]]) -> None:
    """Refuse a summary its parser's declaration does not allow (FieldError), or one that disagrees with the records it
    came with (ParseError): a stop with no reason or a reason with no stop, more done than given, or fewer pages or
    scripts done than the records name as their sources."""
    entry = get(name)
    if not entry.summary:
        raise FieldError(f"{name} declares no summary")
    _check(summary, entry.summary, f"{name} summary")
    assert isinstance(summary, dict)
    if name == "scrapling_crawl_v1":
        if summary.get("stopped", CRAWL_STOPPED[0]) not in CRAWL_STOPPED:
            raise FieldError(f"{name} summary field 'stopped' is no word the crawler writes")
        return
    if name == "zap_json_v1":
        # How many alerts were left out is the parser's own word and stands without the wrapper's, for an older image's report.
        if summary.get("alerts_left", 1) < 1:
            raise ParseError(f"{name} summary counts fewer than one of the alerts left out")
        summary = {key: value for key, value in summary.items() if key != "alerts_left"}
        if summary and not {"passive_whole", "spider_cut"} <= set(summary):
            raise FieldError(f"{name} summary names part of a scan's word, not all of it")
        if summary.get("passive_left", 0) < 0:
            raise ParseError(f"{name} summary says fewer than no records left")
        if summary and summary["passive_whole"] is not (summary.get("passive_left") == 0):
            raise ParseError(f"{name} summary calls a passive scan whole with records left or no count, or not whole with none left")
        return
    if name == "playwright_har_v1":
        if summary:
            har_told(summary, len(records))
        return
    if name in ("workflow_v1", "workflow_variant_v1"):
        if not 0 <= summary.get("pending", 0) <= sum(r["kind"] == "request" for r in records):
            raise ParseError(f"{name} summary counts more requests open than the record holds, or fewer than none")
        return
    if name in ("smugglex_json_v1", "wcvs_json_v1"):
        # Held to the wrapper's own rules again here, since a confined parser's summary comes from the child that read the output.
        said = summary and (smugglex_run(summary) if name == "smugglex_json_v1" else wcvs_summary(summary))
        if said != summary:
            raise ParseError(f"{name} summary holds more than one form of a run's word")
        if summary and [r["check"] for r in records if name == "smugglex_json_v1"] != summary.get("ended", []):
            raise ParseError(f"{name} summary names other checks as ended than its records hold")
        if name == "wcvs_json_v1" and ("began" in summary or "no_key" in summary):
            # A scan with no report has the one record Knight's own deception check makes, and only when that check asked for its endings.
            if [r["technique"] for r in records] != (["deception"] if "forms" in summary.get("deception", {}) else []):
                raise ParseError(f"{name} summary says there is no report beside records of one")
        if name == "wcvs_json_v1" and summary.get("deception", {}).get("forms"):
            # What the check found and the record of its technique say the same, whichever of the two a hostile child wrote over.
            found, alone = len(summary["deception"]["forms"]["found"]), "began" in summary or "no_key" in summary
            held = [r for r in records if r["technique"] == "deception"]
            if len(held) != 1 or held[0]["cached"] < found or (found and not held[0]["vulnerable"]) or (alone and (held[0]["cached"], held[0]["vulnerable"]) != (found, found > 0)):
                raise ParseError(f"{name} summary and the record of its technique deception do not agree")
        return
    if name == "ffuf_guess_v1":
        if any(summary[key] < 0 for key in FFUF_GUESS_COUNTS):
            raise ParseError(f"{name} summary counts fewer than none")
        if (summary["why"] is not None) is not (summary["cut"] > 0):
            raise ParseError(f"{name} summary names a reason with no word missing, or missing words with no reason")
        if summary["requests_sent"] > summary["requests_at_most"]:
            raise ParseError(f"{name} summary says more requests sent than the call could send")
        return
    if summary["reason"] not in (None, *SUMMARY_WORDS.get(name, ())):
        raise FieldError(f"{name} summary field 'reason' is no word its tool writes")
    if summary["stopped"] is not (summary["reason"] is not None):
        raise ParseError(f"{name} summary names a reason for a stop it does not say, or a stop with no reason")
    if summary["done"] < 0 or summary["done"] > summary["listed"]:
        raise ParseError(f"{name} summary says more done than it was given")
    if summary.get("passed", 0) < 0:
        raise ParseError(f"{name} summary says fewer than no requests let through")
    if not 0 <= summary.get("unloaded", 0) <= summary["done"]:
        raise ParseError(f"{name} summary says more pages did not load whole than opened")
    places = summary.get("unread", [])
    if len(places) > summary["done"] or places != sorted(set(places)) or any(not 1 <= n <= summary["listed"] for n in places):
        raise ParseError(f"{name} summary says more scripts were read in part than answered, or names one out of its list")
    sources = {r["source"]["path"] for r in records if isinstance(r.get("source"), dict)}
    if len(sources) > summary["done"]:
        raise ParseError(f"{name} summary says fewer done than its records name as their sources")


def run_parser(name: str, data: bytes) -> list[dict[str, Any]]:
    """The records the named tool or sensor parser reads from `data`, unchecked: check_records is the caller's next step."""
    records: list[dict[str, Any]] = _tool(name).function(data)
    return records


def facts(
    name: str,
    answered: dict[str, bytes],
    subject: str,
    kind: str,
    selectors: list[str],
    red: osint_parse.Redactor,
    under: list[str] | None = None,
) -> dict[str, Any]:
    """The facts and counts the named OSINT parser reads from a lookup's replies, `answered` mapping each question to
    its reply body; ParseError for an unknown name or a tool or sensor parser's. mail_posture_v1 reads every answer;
    each other parser reads the first body, and with none there is nothing to read."""
    entry = get(name)
    if entry.kind != "osint":
        raise ParseError(f"{name} is a {entry.kind} parser; parse reads it")
    if name == "mail_posture_v1":
        result: dict[str, Any] = entry.function(answered, subject, selectors, red)
        return result
    if not answered:
        return {"facts": [], "counts": {}}
    body = next(iter(answered.values()))
    if name in ("crtsh_json_v1", "subfinder_jsonl_v1"):
        result = entry.function(body, subject, red, under or [subject])
    elif name == "rdap_json_v1":
        result = entry.function(body, subject, kind, red)
    else:
        # censys_host_v1, shodan_host_v1 and s3scanner_json_v1 take the body, the subject and the redactor alone.
        result = entry.function(body, subject, red)
    found: dict[str, Any] = result
    return found


def check_records(name: str, records: object) -> None:
    """Refuse (FieldError) records the named parser's declaration does not allow, wherever they came from.

    Past the declared fields: at most MAX_RECORDS records, each a plain dict, and inside it only plain lists, dicts
    with text keys, text, whole numbers, true or false and None. No text, key or value, holds a lone surrogate. An
    nmap_xml_v1 record that names a script is held to NMAP_SCRIPT_FIELDS in place of a port's fields. A
    garak_report_v1 record's probe is one parse.garak_probe_known takes, and its suffix None or a key of
    parse.GARAK_SUFFIXES. A re_identify_v1 record passes every check parse.re_identify_record makes, and is the record
    it makes, with its keys read as a set: a run record is written with sorted keys, and the order of
    a record's keys carries nothing its values do not, so a confined child that hands back the tool's object with its
    keys reordered is kept with every value held exactly; the tool's order is held where its line is parsed. A
    ghidra_json_v1 record passes every check parse.ghidra_record makes, and is the record it makes, with its keys read as
    a set too, and a rea_evidence_v1 record the same with parse.rea_record, and a rea_pieces_v1 record with parse.rea_pieces_record.
    """
    entry = get(name)
    if type(records) is not list:
        raise FieldError(f"{name} did not return a list of records")
    if len(records) > MAX_RECORDS:
        raise FieldError(f"{name} returned {len(records)} records, more than the cap of {MAX_RECORDS}")
    for n, record in enumerate(records):
        where = f"{name} record {n}"
        scripted = name == "nmap_xml_v1" and isinstance(record, dict) and nmap_script(record)
        _check(record, NMAP_SCRIPT_FIELDS if scripted else entry.fields, where)
        # A script row written past the parser is held to the parser's own two closed shapes, in words that quote neither.
        if scripted and (record["place"] not in SCRIPT_PLACES.values() or not SCRIPT_NAME.fullmatch(record["script"])):
            raise FieldError(f"{where} names no script or no place nmap writes one")
        # A row about a host with no address would pass the run loop's check of the address the gate approved.
        if scripted and ((record["address"] is None) is not (record["place"] in ("before", "after"))
                         or (record["port"] is None) is not (record["place"] != "port") or (record["protocol"] is None) is not (record["port"] is None)):
            raise FieldError(f"{where} names a host or a port its place does not have, or lacks one it has")
        if type(record) is not dict:
            raise FieldError(f"{where} is not a plain mapping")
        for key, value in record.items():
            _plain(value, f"{where} field {key!r}")
        # garak_report_v1 keeps a probe only of a class the pinned garak runs for its module, so a record written past
        # the parser is held to the same table (parse.garak_probe_known), in fixed words that quote none of the name.
        if name == "garak_report_v1" and not garak_probe_known(record["probe"]):
            raise FieldError(f"{where} field 'probe' names no probe class the pinned garak runs for its module")
        # The run loop holds a garak record's suffix to the call's suffix input, so a record written past the parser is
        # held to the parser's table, in fixed words that quote none of the value.
        if name == "garak_report_v1" and record["suffix"] is not None and record["suffix"] not in GARAK_SUFFIXES:
            raise FieldError(f"{where} field 'suffix' names no suffix garak/run takes")
        if name == "re_identify_v1":
            _check_identity(record, where)
        if name == "ghidra_json_v1":
            _check_ghidra(record, where)
        if name == "rea_evidence_v1":
            _check_rea(record, where)
        if name == "rea_pieces_v1":
            _check_pieces(record, where)


def _check_identity(record: dict[str, Any], where: str) -> None:
    """A re_identify_v1 record written past the parser (a confined child's forged reply, a stored record read again)
    held to every check the parser makes on the tool's object: section names as lower-case hex alone, rule ids of the
    tool's pattern, the SHA-256's shape, each word in its closed set, bits 32 or 64, each number in the tool's range
    and the values agreeing. The declaration holds only types and widths, and the record's claim to hold no text of the
    binary rests on these. The parser's refusal names a key, never a value."""
    try:
        again = re_identify_record(record, ordered=False)
    except ParseError as err:
        raise FieldError(f"{where} is not one re_identify_v1 keeps: {err}") from None
    # No record that passes re_identify_record differs from its copy today, since it rebuilds the same keys with the
    # same values after exact type checks; the refusal is a guard against a later edit that normalizes a value,
    # so a record is never kept in a form the parser would not have made.
    if again != record:
        raise FieldError(f"{where} is not the record re_identify_v1 makes of its own object")


def _check_ghidra(record: dict[str, Any], where: str) -> None:
    """A ghidra_json_v1 record written past the parser (a confined child's forged reply, a stored record read again)
    held to every value check the parser makes: import names of the knowledge base's pattern, each word in its closed
    set, each number in its range, the hashes' shape, and functions, imports and callers in strictly increasing order.
    The declaration holds only types and widths, and the record's claim to hold no other text of the binary rests on
    these. The parser's refusal names a key, never a value."""
    try:
        again = ghidra_record(record)
    except ParseError as err:
        raise FieldError(f"{where} is not one ghidra_json_v1 keeps: {err}") from None
    # No record that passes ghidra_record differs from its copy today, since it rebuilds the same keys with the same
    # values after exact type checks; the refusal is a guard against a later edit that normalizes a value,
    # so a record is never kept in a form the parser would not have made.
    if again != record:
        raise FieldError(f"{where} is not the record ghidra_json_v1 makes of its export")


def _check_rea(record: dict[str, Any], where: str) -> None:
    """A rea_evidence_v1 record written past the parser (a confined child's forged reply, a stored record read again) held to
    every value check the parser makes: each word in its closed set, each count in its range and the hashes' shape. The
    parser's refusal names a key, never a value."""
    try:
        again = rea_record(record, ordered=False)
    except ParseError as err:
        raise FieldError(f"{where} is not one rea_evidence_v1 keeps: {err}") from None
    # A guard against a later edit that normalizes a value, as in the two checks above.
    if again != record:
        raise FieldError(f"{where} is not the record rea_evidence_v1 makes of its line")


def _check_pieces(record: dict[str, Any], where: str) -> None:
    """A rea_pieces_v1 record written past the parser held to every value check the parser makes, as _check_rea holds the other record of
    REA's: the files' digests each another one, their sizes in range, and the counts adding up. A refusal names a key, never a value."""
    try:
        again = rea_pieces_record(record, ordered=False)
    except ParseError as err:
        raise FieldError(f"{where} is not one rea_pieces_v1 keeps: {err}") from None
    # A guard against a later edit that normalizes a value, as in the checks above.
    if again != record:
        raise FieldError(f"{where} is not the record rea_pieces_v1 makes of its line")


def check_facts(name: str, parsed: object) -> None:
    """Refuse (FieldError) an OSINT parser's result its declaration does not allow.

    The result is a plain dict of exactly facts and counts. facts is a list of at most MAX_FACTS plain dicts, each of
    a kind the parser declares, with that kind's keys and values; counts holds exactly the declared count keys. Inside
    both, only plain lists, dicts with text keys, text, whole numbers, true or false and None, and no text holding a
    lone surrogate.
    """
    entry = get(name)
    if entry.kind != "osint":
        raise FieldError(f"{name} is not an OSINT parser, so it declares no facts")
    if type(parsed) is not dict or set(parsed) != {"facts", "counts"}:
        raise FieldError(f"{name} did not return exactly facts and counts")
    facts, counts = parsed["facts"], parsed["counts"]
    if type(facts) is not list:
        raise FieldError(f"{name} facts is not a list")
    count, cap = len(facts), MAX_FACTS
    if count > cap:
        raise FieldError(f"{name} returned {count} facts, more than the cap of {cap}")
    for n, fact in enumerate(facts):
        where = f"{name} fact {n}"
        if type(fact) is not dict:
            raise FieldError(f"{where} is not a plain mapping")
        kind = fact.get("kind")
        if type(kind) is not str or kind not in entry.facts:
            # The kind may be anything the parser wrote, and the reason is kept as Knight's words, so none of it is quoted.
            raise FieldError(f"{where} has a kind no declaration names")
        _check(fact, entry.facts[kind], f"{where} ({kind})")
        for key, value in fact.items():
            _plain(value, f"{where} field {key!r}")
    if type(counts) is not dict:
        raise FieldError(f"{name} counts is not a mapping")
    _check(counts, entry.counts, f"{name} counts")


def _plain(value: object, where: str) -> None:
    # A stack in place of recursion, so a deeply nested value cannot exhaust the interpreter's own.
    stack = [value]
    while stack:
        item = stack.pop()
        if type(item) is dict:
            if not all(type(key) is str for key in item):
                raise FieldError(f"{where} holds a key that is not text")
            stack.extend(item)
            stack.extend(item.values())
        elif type(item) is list:
            stack.extend(item)
        elif type(item) is str and SURROGATE.search(item):
            raise FieldError(f"{where} holds a lone surrogate, which UTF-8 cannot encode")
        elif type(item) not in _SCALARS:
            raise FieldError(f"{where} holds a {clean(type(item).__name__)}, which is not a JSON value")


def _check(record: Any, fields: Mapping[str, Field], where: str) -> None:
    if not isinstance(record, dict):
        raise FieldError(f"{where} is not a mapping")
    # A confined parser's records come from the child that read a hostile answer, so an undeclared key is any text that child wrote. The run
    # record, the audit chain and the report keep the reason as Knight's words: it counts such keys and quotes none.
    undeclared = sum(key not in fields for key in record)
    if undeclared:
        raise FieldError(f"{where} has {undeclared} {'field' if undeclared == 1 else 'fields'} no declaration names")
    for key, field in fields.items():
        if key not in record:
            if field.optional:
                continue
            raise FieldError(f"{where} lacks its declared field {key!r}")
        _value(record[key], field, f"{where} field {key!r}")


def _value(value: Any, field: Field, where: str) -> None:
    if value is None:
        if not field.nullable:
            raise FieldError(f"{where} is None")
    elif field.kind == "text":
        if not isinstance(value, str):
            raise FieldError(f"{where} is not text")
        if field.hex64 and not HEX64.fullmatch(value):
            raise FieldError(f"{where} is not 64 lower-case hexadecimal characters")
        if field.cap is not None and len(value) > field.cap:
            raise FieldError(f"{where} is longer than its cap of {field.cap} characters")
        if CONTROL.search(value):
            raise FieldError(f"{where} holds a control or override character")
        if SURROGATE.search(value):
            raise FieldError(f"{where} holds a lone surrogate, which UTF-8 cannot encode")
    elif field.kind in ("int", "bool"):
        # bool is a subclass of int, so the type is matched exactly.
        if type(value) is not (int if field.kind == "int" else bool):
            raise FieldError(f"{where} is not {'a whole number' if field.kind == 'int' else 'true or false'}")
    elif field.kind == "list":
        if not isinstance(value, list) or (field.cap is not None and len(value) > field.cap):
            raise FieldError(f"{where} is not a list" + ("" if field.cap is None else f" of at most {field.cap} items"))
        if field.places is not None:
            if len(value) != len(field.places):
                raise FieldError(f"{where} is not a list of exactly {len(field.places)} items")
            for n, (item, place) in enumerate(zip(value, field.places, strict=True)):
                _value(item, place, f"{where} item {n}")
        if field.items is not None:
            for n, item in enumerate(value):
                _value(item, field.items, f"{where} item {n}")
    elif field.values is not None:
        _open(value, field, field.values, where)
    else:
        _check(value, field.keys or {}, where)


def _open(value: Any, field: Field, values: Field, where: str) -> None:
    # An open map's keys come from the reply or the scope (a DKIM selector), so each is checked as text is, and a reason names it by its
    # place in the map.
    if not isinstance(value, dict):
        raise FieldError(f"{where} is not a mapping")
    if field.cap is not None and len(value) > field.cap:
        raise FieldError(f"{where} is not a mapping of at most {field.cap} keys")
    for n, (key, item) in enumerate(value.items(), 1):
        if not isinstance(key, str):
            raise FieldError(f"{where} has a key that is not text")
        longest = field.key_cap
        if longest is not None and len(key) > longest:
            raise FieldError(f"{where} has a key longer than {longest} characters")
        if CONTROL.search(key):
            raise FieldError(
                f"{where} has a key holding a control or override character"
            )
        _value(item, values, f"{where} key {n}")
