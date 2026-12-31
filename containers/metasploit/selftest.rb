# frozen_string_literal: true

# The build-time self-test of Knight's Metasploit driver. The Docker build runs it as
# the image's own user with no network; any failed check fails the build.
#
# It sends requests through the driver's one RPC function, KnightDriver.rpc: module.execute and other methods off the
# closed list are refused before a connection, held against a live loopback listener that saw none, while a listed
# method does reach that listener, so the refusal cannot pass because nothing could connect. It also holds the one
# module.check per container, the request's deadline, closed key set and shapes, the allowlist's shape and its closed
# family set, the image's module and RPC files against their hashes at the upstream tag, the RPC port checks, and the
# verdict line's two keys. Last, it drives KnightDriver.check and KnightDriver.main end to end against a fake msfrpcd
# that a forked child of this process plays on 127.0.0.1, with only msfrpcd's start stubbed.

require 'digest'
require 'json'
require 'msgpack'
require 'socket'
require 'stringio'
require_relative 'driver'

@count = 0

def check(name)
  ok = begin
    yield
  rescue StandardError
    false
  end
  unless ok
    warn "knight-selftest: failed: #{name}"
    exit 1
  end
  @count += 1
end

# The unpacked MessagePack message of one HTTP request on `client`.
def read_message(client)
  head = String.new(encoding: Encoding::BINARY)
  head << client.readpartial(4096) until head.include?("\r\n\r\n")
  header, body = head.split("\r\n\r\n", 2)
  length = header[/^content-length:\s*(\d+)/i, 1].to_i
  body << client.readpartial(4096) while body.bytesize < length
  MessagePack.unpack(body)
end

# Answers `client` with `reply` packed as MessagePack, and closes it.
def write_reply(client, reply)
  payload = MessagePack.pack(reply)
  client.write("HTTP/1.1 200 OK\r\nContent-Type: binary/message-pack\r\nContent-Length: #{payload.bytesize}\r\n" \
               "Connection: close\r\n\r\n")
  client.write(payload)
  client.close
end

# Answers one HTTP request on `server` with `reply`, and returns the request's unpacked message.
def serve_one(server, reply)
  Thread.new do
    client = server.accept
    message = read_message(client)
    write_reply(client, reply)
    message
  end
end

# Whether `method` is refused by the driver's one RPC function before anything reaches the listener on `server`.
def refused_before_connecting(method, server, session, *args)
  outcome = nil
  sender = Thread.new do
    KnightDriver.rpc(session, method, *args)
    outcome = :sent
  rescue KnightDriver::Refused
    outcome = :refused
  rescue StandardError
    outcome = :other
  end
  finished = sender.join(10)
  sender.kill unless finished
  finished && outcome == :refused && server.accept_nonblock(exception: false) == :wait_readable
end

server = TCPServer.new(KnightDriver::LOOPBACK, 0)
port = server.addr[1]
session = KnightDriver.new_session(port)
ref = 'exploit/multi/http/apache_couchdb_erlang_rce'

# --- the closed method list and the one send function ------------------------------------------------------------------

check('the method list is the closed list, frozen') do
  KnightDriver::METHODS == %w[auth.login module.check module.results module.ack auth.logout] &&
    KnightDriver::METHODS.frozen? && KnightDriver::METHODS.all?(&:frozen?)
end
check('a listed method reaches the loopback listener') do
  served = serve_one(server, { 'result' => 'success', 'token' => 'TEMPselftest' })
  reply = KnightDriver.rpc(session, 'auth.login', 'selftest-user', 'selftest-pass')
  message = served.value
  reply == { 'result' => 'success', 'token' => 'TEMPselftest' } && message == %w[auth.login selftest-user selftest-pass]
end
check('module.execute is refused before a connection') do
  refused_before_connecting('module.execute', server, session, 'exploit', ref.split('/', 2)[1],
                            { 'RHOSTS' => '192.0.2.10', 'RPORT' => 4369, 'PAYLOAD' => 'cmd/unix/generic' })
end
check('an unlisted method is refused before a connection') do
  refused_before_connecting('console.write', server, session, '1', "id\n")
end
['session.shell_write', 'module.execute ', 'Module.Check', 'auth.token_add', 'job.stop', "module.check\n"].each do |method|
  check("#{method.inspect} is refused before a connection") do
    refused_before_connecting(method, server, session)
  end
end
check('a module.check goes once per container') do
  session.token = 'TEMPselftest'
  served = serve_one(server, { 'job_id' => 1, 'uuid' => 'selftestuuid' })
  first = KnightDriver.rpc(session, 'module.check', 'exploit', ref.split('/', 2)[1], { 'RHOSTS' => '192.0.2.10', 'RPORT' => 4369 })
  message = served.value
  first == { 'job_id' => 1, 'uuid' => 'selftestuuid' } &&
    message == ['module.check', 'TEMPselftest', 'exploit', ref.split('/', 2)[1], { 'RHOSTS' => '192.0.2.10', 'RPORT' => 4369 }] &&
    refused_before_connecting('module.check', server, session, 'exploit', ref.split('/', 2)[1], {})
end
check('msfrpcd is started on loopback alone with no credential on its command line') do
  argv = KnightDriver::MSFRPCD_ARGV
  argv.each_cons(2).include?(['-a', '127.0.0.1']) && !argv.include?('-P') && !argv.include?('-U') && argv.frozen?
end

# --- the request ------------------------------------------------------------------------------------------------------

listed = KnightDriver.allowlist
good = { 'module' => ref, 'rhosts' => '192.0.2.10', 'rport' => 4369, 'dist_port' => 9100 }
check('a request of the closed key set is taken') do
  KnightDriver.request(JSON.generate(good), listed) == good
end
[
  ['an extra key', good.merge('PAYLOAD' => 'cmd/unix/generic')],
  ['a missing key', good.except('dist_port')],
  ['an unlisted module', good.merge('module' => 'exploit/multi/http/struts2_content_type_ognl')],
  ['the exploit path spelled differently', good.merge('module' => "#{ref}/")],
  ['two addresses', good.merge('rhosts' => '192.0.2.10 192.0.2.11')],
  ['a range', good.merge('rhosts' => '192.0.2.0/24')],
  ['a host name', good.merge('rhosts' => 'couchdb.lab')],
  ['an address with a line feed', good.merge('rhosts' => "192.0.2.10\n")],
  ['an octet past 255', good.merge('rhosts' => '192.0.2.256')],
  ['a leading zero', good.merge('rhosts' => '192.0.2.010')],
  ['an IPv6 address', good.merge('rhosts' => '2001:db8::10')],
  ['the unspecified address', good.merge('rhosts' => '0.0.0.0')],
  ['a loopback address', good.merge('rhosts' => '127.0.0.1')],
  ['the link-local metadata address', good.merge('rhosts' => '169.254.169.254')],
  ['a multicast address', good.merge('rhosts' => '224.0.0.1')],
  ['the last address of 224/8, still multicast', good.merge('rhosts' => '224.255.255.255')],
  ['the broadcast address', good.merge('rhosts' => '255.255.255.255')],
  ['a port as text', good.merge('rport' => '4369')],
  ['port zero', good.merge('rport' => 0)],
  ['a port past 65535', good.merge('dist_port' => 65_536)],
  ['a port as a boolean', good.merge('dist_port' => true)],
  ['a port as a float', good.merge('rport' => 4369.0)],
  ['a nested value', good.merge('rhosts' => ['192.0.2.10'])]
].each do |name, bad|
  check("a request with #{name} is refused") do
    KnightDriver.request(JSON.generate(bad), listed)
    false
  rescue KnightDriver::Refused
    true
  end
end
['', 'null', '[]', '"x"', "#{JSON.generate(good)} {}", ' ' * (KnightDriver::MAX_REQUEST + 1)].each do |raw|
  check("the request #{raw[0, 20].inspect} is refused") do
    KnightDriver.request(raw, listed)
    false
  rescue KnightDriver::Refused
    true
  end
end

def pipe_with(text, close: true)
  reader, writer = IO.pipe
  writer.write(text)
  writer.close if close
  [reader, writer]
end

check('a request read from a closed stdin is its whole text') do
  reader, = pipe_with(JSON.generate(good))
  KnightDriver.read_request(reader, 5) == JSON.generate(good)
end
check('a request that never ends is refused at its deadline') do
  reader, writer = pipe_with('{"module"', close: false)
  started = KnightDriver.monotonic
  begin
    KnightDriver.read_request(reader, 1)
    false
  rescue KnightDriver::Refused
    KnightDriver.monotonic - started < 5
  ensure
    writer.close
  end
end
check('a request past its bound stops one byte over it') do
  reader, writer = pipe_with('x' * (KnightDriver::MAX_REQUEST * 2), close: false)
  read = KnightDriver.read_request(reader, 5)
  writer.close
  read.bytesize == KnightDriver::MAX_REQUEST + 1
end

# --- the allowlist and the module ------------------------------------------------------------------------------------

check('the allowlist holds one module, check only, in the closed family set') do
  data = YAML.safe_load(File.read(KnightDriver::ALLOWLIST, encoding: 'UTF-8'))
  entry = data['modules'].first
  KnightDriver.allowlist_problems(data).empty? && data['families'] == %w[default_credential] &&
    data['modules'].size == 1 && listed.keys == [ref] && entry['mode'] == 'check' &&
    entry['family'] == 'default_credential'
end
base = YAML.safe_load(File.read(KnightDriver::ALLOWLIST, encoding: 'UTF-8'))
[
  ['a second family', ->(d) { d['families'] = %w[default_credential remote_code] }],
  ['a module in exploit mode', ->(d) { d['modules'][0]['mode'] = 'exploit' }],
  ['a module of a family off the set', ->(d) { d['modules'][0]['family'] = 'remote_code' }],
  ['a module with no reviewer', ->(d) { d['modules'][0]['reviewer'] = ' ' }],
  ['a module with an extra key', ->(d) { d['modules'][0]['payload'] = 'cmd/unix/generic' }],
  ['a module with one port', ->(d) { d['modules'][0]['ports'].delete('dist_port') }],
  ['a module listed twice', ->(d) { d['modules'] << d['modules'][0].dup }],
  ['no module', ->(d) { d['modules'] = [] }],
  ['another format', ->(d) { d['format'] = 'knight-metasploit-allowlist/2' }]
].each do |name, change|
  check("an allowlist with #{name} breaks its shape") do
    data = Marshal.load(Marshal.dump(base))
    change.call(data)
    !KnightDriver.allowlist_problems(data).empty?
  end
end
check("the module's source is the one its reviewer read") do
  File.readable?(KnightDriver.module_path(ref)) && KnightDriver.source_held?(listed.fetch(ref))
end

# The SHA-256 of each file at the upstream release tag, pinned in the folder (upstream.sha256): a doctored image fails
# its build here.
sums = begin
  File.readlines(KnightDriver::UPSTREAM_SUMS, chomp: true).to_h do |line|
    digest, path = line.split('  ', 2)
    [path, digest]
  end
rescue StandardError
  {}
end
module_file = KnightDriver.module_path(ref).delete_prefix("#{KnightDriver::APP_HOME}/")
check('the upstream pins name the module, the two RPC files, msfrpcd and the msgrpc plugin') do
  sums.keys == [module_file, 'lib/msf/core/rpc/v10/rpc_module.rb', 'lib/msf/core/rpc/v10/service.rb', 'msfrpcd',
                'plugins/msgrpc.rb'] &&
    sums.values.all? { |digest| KnightDriver::SHA256.match?(digest) }
end
check('the allowlisted module is pinned at the upstream tag') do
  sums.fetch(module_file) == listed.fetch(ref)['source_sha256']
end
sums.each do |path, digest|
  check("the image's #{path} is the file at the upstream tag") do
    Digest::SHA256.file(File.join(KnightDriver::APP_HOME, path)).hexdigest == digest
  end
end
check('msfrpcd is readable by the image user') do
  File.readable?(File.join(KnightDriver::APP_HOME, 'msfrpcd'))
end

# --- the verdict --------------------------------------------------------------------------------------------------------

check('the verdict line carries the check code and the module alone') do
  JSON.parse(KnightDriver.verdict_line('vulnerable', ref)) == { 'code' => 'vulnerable', 'module' => ref }
end
check('a check code is read from each form module.results gives') do
  KnightDriver.check_code({ 'code' => 'safe', 'message' => 'x', 'reason' => nil, 'details' => {} }) == 'safe' &&
    KnightDriver.check_code({ 'json_class' => 'Msf::Exploit::CheckCode', 'v' => ['vulnerable', 'x'] }) == 'vulnerable' &&
    KnightDriver.check_code('appears') == 'appears' &&
    KnightDriver.check_code('#<struct Msf::Exploit::CheckCode code="vulnerable", message="Successfully connected to ' \
                            'the Erlang Server with cookie: \\"monster\\"", reason=nil, details={}>') == 'vulnerable'
end
check('a result with no known check code is a failure') do
  KnightDriver.check_code({ 'code' => 'owned' })
  false
rescue KnightDriver::Failed
  true
end

server.close

# --- the RPC port --------------------------------------------------------------------------------------------------------

check('the RPC port refuses before msfrpcd starts') do
  KnightDriver.port_refuses?(KnightDriver::RPC_PORT) && KnightDriver.listeners(KnightDriver::RPC_PORT).empty?
end
# Another process, forked before the listener opens so it holds no copy of the listener's socket.
other = fork do
  sleep 30
  exit!(0)
end
probe = TCPServer.new(KnightDriver::LOOPBACK, 0)
probe_port = probe.addr[1]
check('a port with a listener does not refuse') do
  !KnightDriver.port_refuses?(probe_port)
end
check('a listener this process holds is owned by it') do
  KnightDriver.listeners(probe_port).size == 1 && KnightDriver.listener_owned?(probe_port, Process.pid)
end
check('a listener is not owned by another process') do
  !KnightDriver.listener_owned?(probe_port, other)
end
wide = TCPServer.new('0.0.0.0', 0)
check('a listener bound to every address is not owned, even by this process') do
  !KnightDriver.listener_owned?(wide.addr[1], Process.pid)
end
wide.close
Process.kill('KILL', other)
Process.waitpid(other)
probe.close

# --- the whole call path, against a fake msfrpcd ---------------------------------------------------------------------------
# Only msfrpcd's start is stubbed: a forked child of this process plays msfrpcd on 127.0.0.1 at the RPC port, answers
# each listed method as msfrpcd does, and logs every message it gets to a pipe. The driver's port check, its wait for a
# listener it owns, the login, the polling, the release, the logout and the stop all run as they do in a call.

FAKE = { code: nil, pid: nil, log: nil, credentials: nil }
TOKEN = 'TEMPselftest'

def fake_msfrpcd(log, code, user, password)
  results = [{ 'status' => 'running' },
             { 'status' => 'completed', 'result' => { 'code' => code, 'message' => 'x', 'reason' => nil, 'details' => {} } }]
  server = TCPServer.new(KnightDriver::LOOPBACK, KnightDriver::RPC_PORT)
  loop do
    client = server.accept
    message = read_message(client)
    log.puts(JSON.generate(message))
    log.flush
    reply = case message.first
            when 'auth.login'
              message[1..] == [user, password] ? { 'result' => 'success', 'token' => TOKEN } : { 'error' => true }
            when 'module.check' then { 'job_id' => 7, 'uuid' => 'selftestuuid' }
            when 'module.results' then results.shift || { 'status' => 'errored' }
            when 'module.ack', 'auth.logout' then { 'result' => 'success' }
            else { 'error' => true, 'error_class' => 'Msf::RPC::Exception' }
            end
    write_reply(client, reply)
    break if message.first == 'auth.logout'
  end
end

def KnightDriver.spawn_msfrpcd(user, password, _home)
  reader, writer = IO.pipe
  code = FAKE[:code]
  pid = fork do
    reader.close
    fake_msfrpcd(writer, code, user, password)
  ensure
    exit!(0)
  end
  writer.close
  FAKE.update(pid: pid, log: reader, credentials: [user, password])
  pid
end

# Whether `pid` is gone and reaped.
def reaped?(pid)
  Process.kill(0, pid)
  false
rescue Errno::ESRCH
  true
end

call = { 'module' => ref, 'rhosts' => '192.0.2.10', 'rport' => 4369, 'dist_port' => 9100 }
FAKE[:code] = 'vulnerable'
returned = begin
  KnightDriver.check(call)
rescue StandardError => e
  e
end
sent = FAKE[:log] ? FAKE[:log].each_line.map { |line| JSON.parse(line) } : []
check('the call sends auth.login, module.check, module.results until done, module.ack and auth.logout') do
  sent.map(&:first) == %w[auth.login module.check module.results module.results module.ack auth.logout] &&
    sent.first == ['auth.login', *FAKE[:credentials]] && sent.drop(1).all? { |message| message[1] == TOKEN } &&
    sent[2..3].all? { |message| message[2] == 'selftestuuid' } && sent[4] == ['module.ack', TOKEN, 'selftestuuid'] &&
    sent[5] == ['auth.logout', TOKEN, TOKEN]
end
check('module.check carries exactly RHOSTS and RPORT with the typed values') do
  sent[1] == ['module.check', TOKEN, 'exploit', 'multi/http/apache_couchdb_erlang_rce',
              { 'RHOSTS' => '192.0.2.10', 'RPORT' => 4369 }]
end
check('the call returns the check code and stops the msfrpcd it started') do
  returned == 'vulnerable' && reaped?(FAKE[:pid])
end
FAKE[:log]&.close

FAKE[:code] = 'safe'
stdin, = pipe_with(JSON.generate(call))
printed = StringIO.new
saved = [$stdin, $stdout]
status = begin
  $stdin = stdin
  $stdout = printed
  KnightDriver.main
ensure
  $stdin, $stdout = saved
end
check('main prints the verdict line alone and exits 0') do
  status.zero? && printed.string == "#{JSON.generate({ 'code' => 'safe', 'module' => ref })}\n" && reaped?(FAKE[:pid])
end
FAKE[:log]&.close

puts "knight-selftest: ok, #{@count} checks"
