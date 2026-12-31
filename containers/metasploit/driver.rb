# frozen_string_literal: true

# Knight's in-image Metasploit driver: one JSON request on stdin, one module.check
# through msfrpcd on loopback, one JSON line on stdout.
#
# The request names an allowlisted module, one IPv4 address (rhosts), the port the check connects to first (rport)
# and the Erlang distribution port the target's port mapper names (dist_port). The request is read within a total
# deadline, and every key outside that set, every value off its shape and every special address (this host, link-local,
# multicast, broadcast) is refused before anything starts. The distribution port is typed and held to its shape here;
# the module has no option for it, so the call's network pin admits exactly the two ports.
#
# msfrpcd starts bound to 127.0.0.1 with a random user and password for this call alone, passed in its environment and
# never on its command line, with its output sent to /dev/null since it prints the password. The RPC port must refuse a
# connection before msfrpcd starts, and its listener must be msfrpcd's own socket before the login sends the user and
# password. Every RPC goes through
# KnightDriver.rpc, which raises on any method outside METHODS before it opens a connection, and sends module.check
# once per container: the check keeps its authenticated socket open, so no module instance outlives the call.

require 'digest'
require 'io/wait'
require 'ipaddr'
require 'json'
require 'msgpack'
require 'net/http'
require 'securerandom'
require 'socket'
require 'tmpdir'
require 'yaml'

module KnightDriver
  # The closed list of RPC methods the driver can send: log in, run the check, read its result, release the result, log
  # out. Running a module, sessions, consoles and jobs are not on it.
  METHODS = %w[auth.login module.check module.results module.ack auth.logout].freeze
  REQUEST_KEYS = %w[module rhosts rport dist_port].freeze
  # The closed set of module families: a fixed list holding the one family in use.
  FAMILIES = %w[default_credential].freeze
  CODES = %w[unknown safe detected appears vulnerable unsupported].freeze
  ALLOWLIST_FORMAT = 'knight-metasploit-allowlist/1'
  ALLOWLIST_KEYS = %w[format families modules].freeze
  MODULE_KEYS = %w[ref mode family source_sha256 ports reviewer].freeze
  PORT_KEYS = %w[rport dist_port].freeze
  MODULE_REF = %r{\A(?:exploit|auxiliary)/[a-z0-9_]+(?:/[a-z0-9_]+)+\z}
  OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
  IPV4 = /\A#{OCTET}(?:\.#{OCTET}){3}\z/
  SHA256 = /\A[0-9a-f]{64}\z/
  # Hosts the check never reaches: this network and this host, loopback, link-local (the cloud metadata service among
  # them), multicast and broadcast.
  REFUSED_NETS = %w[0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4 255.255.255.255/32].map { |net| IPAddr.new(net) }.freeze
  LOOPBACK = '127.0.0.1'
  RPC_PORT = 55_553
  RPC_PATH = '/api/'
  APP_HOME = '/usr/src/metasploit-framework'
  ALLOWLIST = '/opt/knight/allowlist.yaml'
  # The SHA-256 of the module and of msfrpcd's RPC files at the upstream release tag; the build's self-test holds the
  # image's copies to them.
  UPSTREAM_SUMS = '/opt/knight/upstream.sha256'
  PROC_TCP = %w[/proc/net/tcp /proc/net/tcp6].freeze
  # 127.0.0.1 as /proc/net/tcp writes a local address: the four bytes in host order, in upper-case hexadecimal.
  LOOPBACK_HEX = '0100007F'
  MSFRPCD_ARGV = ['/usr/local/bin/ruby', "#{APP_HOME}/msfrpcd", '-a', LOOPBACK, '-p', RPC_PORT.to_s, '-S', '-f', '-n', '-u', RPC_PATH].freeze
  CHILD_ENV_KEYS = %w[PATH LANG GEM_HOME BUNDLE_APP_CONFIG BUNDLE_SILENCE_ROOT_WARNING].freeze
  MAX_REQUEST = 4096
  STDIN_WAIT = 30
  STARTUP_WAIT = 300
  RESULTS_WAIT = 240
  RPC_TIMEOUT = 120

  # The request or the call is refused before anything is sent.
  class Refused < StandardError; end

  # msfrpcd or the check did not give a result.
  class Failed < StandardError; end

  Session = Struct.new(:port, :token, :checks)

  def self.new_session(port = RPC_PORT)
    Session.new(port, nil, 0)
  end

  # The one function that sends an RPC. The method must be on METHODS, and module.check goes once per session; both
  # are held before any connection opens.
  def self.rpc(session, method, *args)
    raise Refused, "RPC method #{method.inspect} is not on the driver's closed list" unless METHODS.include?(method)
    raise Refused, 'one module.check per container' if method == 'module.check' && session.checks.positive?

    session.checks += 1 if method == 'module.check'
    message = method == 'auth.login' ? [method, *args] : [method, session.token, *args]
    # No proxy, whatever the environment names: the request carries the password or the token.
    http = Net::HTTP.new(LOOPBACK, session.port, nil)
    http.open_timeout = 5
    http.read_timeout = RPC_TIMEOUT
    request = Net::HTTP::Post.new(RPC_PATH, 'Content-Type' => 'binary/message-pack')
    request.body = MessagePack.pack(message)
    reply = MessagePack.unpack(http.request(request).body.to_s)
    raise Failed, "#{method} answered an error (#{reply['error_class']})" if reply.is_a?(Hash) && reply['error']

    reply
  end

  def self.allowlist_problems(data)
    return ['the allowlist is not a mapping'] unless data.is_a?(Hash)

    found = []
    found << "its keys are not #{ALLOWLIST_KEYS.join(', ')}" unless data.keys == ALLOWLIST_KEYS
    found << "its format is not #{ALLOWLIST_FORMAT}" unless data['format'] == ALLOWLIST_FORMAT
    found << "its families are not the closed set #{FAMILIES.join(', ')}" unless data['families'] == FAMILIES
    modules = data['modules']
    return found + ['its modules are not a list of one or more'] unless modules.is_a?(Array) && !modules.empty?

    modules.each_with_index do |entry, index|
      found.concat(module_problems(entry, "modules[#{index}]"))
    end
    refs = modules.map { |entry| entry.is_a?(Hash) ? entry['ref'] : nil }
    found << 'a module is listed twice' unless refs.uniq.size == refs.size
    found
  end

  def self.module_problems(entry, at)
    return ["#{at}: its keys are not #{MODULE_KEYS.join(', ')}"] unless entry.is_a?(Hash) && entry.keys == MODULE_KEYS

    ports = entry['ports']
    found = []
    found << "#{at}: its ref is off its shape" unless entry['ref'].is_a?(String) && MODULE_REF.match?(entry['ref'])
    found << "#{at}: its mode is not check" unless entry['mode'] == 'check'
    found << "#{at}: its family is not in the closed set" unless FAMILIES.include?(entry['family'])
    found << "#{at}: its source_sha256 is not a SHA-256" unless entry['source_sha256'].is_a?(String) && SHA256.match?(entry['source_sha256'])
    unless ports.is_a?(Hash) && ports.keys == PORT_KEYS && ports.values.all? { |v| v.is_a?(String) && !v.strip.empty? }
      found << "#{at}: its ports are not rport and dist_port, each with its meaning"
    end
    found << "#{at}: it has no reviewer's line" unless entry['reviewer'].is_a?(String) && !entry['reviewer'].strip.empty?
    found
  end

  # The allowlisted modules by reference, from a file that keeps its shape.
  def self.allowlist(path = ALLOWLIST)
    data = YAML.safe_load(File.read(path, encoding: 'UTF-8'), permitted_classes: [], aliases: false)
    problems = allowlist_problems(data)
    raise Refused, "the allowlist breaks its shape: #{problems.first}" unless problems.empty?

    data['modules'].to_h { |entry| [entry['ref'], entry] }
  end

  # The request, held to its closed key set and each value to its shape.
  def self.request(text, listed)
    raise Refused, 'the request is larger than its bound' if text.bytesize > MAX_REQUEST

    data = begin
      JSON.parse(text, max_nesting: 1)
    rescue JSON::ParserError
      raise Refused, 'the request is not one flat JSON object'
    end
    raise Refused, 'the request is not one flat JSON object' unless data.is_a?(Hash)
    raise Refused, "the request's keys are not #{REQUEST_KEYS.join(', ')}" unless data.keys.sort == REQUEST_KEYS.sort
    raise Refused, 'the module is not on the allowlist' unless data['module'].is_a?(String) && listed.key?(data['module'])
    raise Refused, 'rhosts is not one IPv4 address' unless data['rhosts'].is_a?(String) && IPV4.match?(data['rhosts'])
    raise Refused, 'rhosts is a special address' if special_address?(data['rhosts'])

    PORT_KEYS.each do |key|
      raise Refused, "#{key} is not a port number" unless data[key].is_a?(Integer) && (1..65_535).cover?(data[key])
    end
    data
  end

  def self.special_address?(address)
    host = IPAddr.new(address)
    REFUSED_NETS.any? { |net| net.include?(host) }
  end

  # The request's text, read within STDIN_WAIT in all and never past one byte over its bound, so a caller that never
  # closes stdin cannot hold the container.
  def self.read_request(io = $stdin, wait = STDIN_WAIT)
    deadline = monotonic + wait
    text = String.new(encoding: Encoding::BINARY)
    loop do
      left = deadline - monotonic
      raise Refused, 'the request did not arrive in time' unless left.positive?

      chunk = io.read_nonblock(MAX_REQUEST + 1 - text.bytesize, exception: false)
      case chunk
      when nil then return text.force_encoding(Encoding::UTF_8)
      when :wait_readable then io.wait_readable(left)
      else
        text << chunk
        return text.force_encoding(Encoding::UTF_8) if text.bytesize > MAX_REQUEST
      end
    end
  end

  def self.module_path(ref)
    kind, rest = ref.split('/', 2)
    File.join(APP_HOME, 'modules', { 'exploit' => 'exploits', 'auxiliary' => 'auxiliary' }.fetch(kind), "#{rest}.rb")
  end

  # Whether the module's source in the image is the one its reviewer read.
  def self.source_held?(entry)
    Digest::SHA256.file(module_path(entry['ref'])).hexdigest == entry['source_sha256']
  end

  def self.monotonic
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def self.spawn_msfrpcd(user, password, home)
    env = CHILD_ENV_KEYS.to_h { |key| [key, ENV.fetch(key, nil)] }.compact
    env.update('HOME' => home, 'MSF_RPC_USER' => user, 'MSF_RPC_PASS' => password)
    Process.spawn(env, *MSFRPCD_ARGV, chdir: APP_HOME, unsetenv_others: true, in: File::NULL, out: File::NULL,
                                      err: File::NULL)
  end

  # Whether a connection to 127.0.0.1 on `port` is refused. It connects and closes, and sends nothing.
  def self.port_refuses?(port)
    Socket.tcp(LOOPBACK, port, connect_timeout: 2).close
    false
  rescue Errno::ECONNREFUSED
    true
  rescue SystemCallError, IOError
    false
  end

  # The inodes of the listening TCP sockets on `port`, on any address, IPv4 or IPv6, in this network namespace.
  def self.listeners(port)
    suffix = format(':%04X', port)
    PROC_TCP.flat_map do |table|
      File.readlines(table).drop(1).filter_map do |row|
        fields = row.split
        [fields[1], fields[9]] if fields[1].to_s.end_with?(suffix) && fields[3] == '0A'
      end
    rescue Errno::ENOENT
      []
    end
  end

  # Whether every listener on `port` is a socket the process `pid` holds open, bound to 127.0.0.1 alone, and there is
  # one: a msfrpcd that ignored -a and bound every address, or an IPv6 listener, is refused (delta read of 3.4a, L1).
  def self.listener_owned?(port, pid)
    rows = listeners(port)
    return false if rows.empty? || rows.any? { |local, _| local != format('%s:%04X', LOOPBACK_HEX, port) }

    held = rows.map { |_, inode| inode }

    links = Dir.children("/proc/#{pid}/fd").filter_map do |fd|
      File.readlink("/proc/#{pid}/fd/#{fd}")
    rescue SystemCallError
      nil
    end
    held.all? { |inode| links.include?("socket:[#{inode}]") }
  rescue SystemCallError
    false
  end

  # Waits, within STARTUP_WAIT, until msfrpcd listens on the RPC port, and holds that the listener is msfrpcd's own
  # socket, so the login's user and password go to the child this driver started and to nothing else.
  def self.await_listener(pid)
    deadline = monotonic + STARTUP_WAIT
    loop do
      raise Failed, 'msfrpcd ended before it listened' if Process.waitpid(pid, Process::WNOHANG)

      unless listeners(RPC_PORT).empty?
        raise Failed, 'a process other than msfrpcd holds the RPC port' unless listener_owned?(RPC_PORT, pid)

        return
      end
      raise Failed, 'msfrpcd did not listen in time' if monotonic > deadline

      sleep 1
    end
  end

  # Logs in to the msfrpcd await_listener has seen listening, and keeps the token in the session alone.
  def self.login(session, user, password)
    reply = rpc(session, 'auth.login', user, password)
    granted = reply.is_a?(Hash) && reply['result'] == 'success' ? reply['token'] : nil
    raise Failed, 'auth.login did not succeed' unless granted.is_a?(String) && !granted.empty?

    session.token = granted
  end

  # Polls module.results until the check ends, within RESULTS_WAIT.
  def self.results(session, uuid)
    deadline = monotonic + RESULTS_WAIT
    loop do
      reply = rpc(session, 'module.results', uuid)
      case reply.is_a?(Hash) && reply['status']
      when 'completed' then return reply['result']
      when 'errored' then raise Failed, 'the check ended in an error'
      when 'running', 'ready' then nil
      else raise Failed, 'module.results gave no known status'
      end
      raise Failed, 'the check did not end in time' if monotonic > deadline

      sleep 1
    end
  end

  # The check code from module.results: a check code's fields, its JSON form, or its bare name.
  def self.check_code(result)
    raw = case result
          when Hash then result['code'] || (result['v'].is_a?(Array) ? result['v'].first : nil)
          when Array then result.first
          when String then result[/\A[a-z]+\z/] || result[/code="([a-z]+)"/, 1]
          end
    raise Failed, 'the check result carries no known check code' unless CODES.include?(raw)

    raw
  end

  def self.verdict_line(code, ref)
    JSON.generate({ 'code' => code, 'module' => ref })
  end

  def self.stop(pid)
    Process.kill('TERM', pid)
    deadline = monotonic + 20
    until Process.waitpid(pid, Process::WNOHANG)
      if monotonic > deadline
        Process.kill('KILL', pid)
        Process.waitpid(pid)
        break
      end
      sleep 0.2
    end
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  # One module.check with exactly the typed options, its result, its release, the logout, and msfrpcd stopped.
  def self.check(call)
    raise Failed, 'the RPC port on 127.0.0.1 answered before msfrpcd started' unless port_refuses?(RPC_PORT)

    user = "knight-#{SecureRandom.hex(8)}"
    password = SecureRandom.hex(32)
    pid = spawn_msfrpcd(user, password, Dir.mktmpdir('knight-msf-', '/tmp'))
    session = new_session
    begin
      await_listener(pid)
      login(session, user, password)
      kind, name = call['module'].split('/', 2)
      job = rpc(session, 'module.check', kind, name, { 'RHOSTS' => call['rhosts'], 'RPORT' => call['rport'] })
      uuid = job.is_a?(Hash) ? job['uuid'] : nil
      raise Failed, 'module.check started no job' unless uuid.is_a?(String) && !uuid.empty?

      result = results(session, uuid)
      rpc(session, 'module.ack', uuid)
      rpc(session, 'auth.logout', session.token)
      session.token = nil
      check_code(result)
    ensure
      stop(pid)
    end
  end

  def self.main
    listed = allowlist
    call = request(read_request, listed)
    raise Refused, "the module's source is not the one its reviewer read" unless source_held?(listed.fetch(call['module']))

    code = check(call)
    $stdout.puts(verdict_line(code, call['module']))
    0
  rescue Refused => e
    warn("knight-metasploit: refused: #{e.message}")
    2
  rescue Failed => e
    warn("knight-metasploit: failed: #{e.message}")
    1
  rescue StandardError => e
    warn("knight-metasploit: failed: #{e.class}")
    1
  end
end

exit(KnightDriver.main) if $PROGRAM_NAME == __FILE__
