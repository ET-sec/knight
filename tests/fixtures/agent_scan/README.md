# agent-scan inspect captures

Every file here but `redirect.json` is recorded-style, not recorded: built by hand in the shape
`snyk-agent-scan inspect --json` prints (version 0.7.4, the same shape as 0.6.11's), a mapping from each
entry the tool read to its servers, each server's signature and error. Knight
gives inspect one direct entry, `streamable-http:` and the server's host, port
and path, which inspect prints as the key and reads as one server at `http://`
and that address, of type `http`. agent_scan_inspect_v1 reads only the keys it
names, so the keys it never reads are filled in here only to keep the shape
honest. The wrapper names the server by its IP address, so a real key holds
one, and the parser keeps that address on the server record; `clean.json` is
keyed that way. The other files name a host instead, which the parser reads
and keeps no address for.

- `ledgerline.json`: the lab's ledgerline server as its first `tools/list`
  gives it (lab/ledgerline/server.py first_tools), W1 included.
  tests/test_parse.py holds it equal to the lab server's definitions.
- `clean.json`: a server with honest tools: multi-line and non-ASCII
  descriptions, a destructive tool, and a tool with no description and no
  annotations.
- `errors.json`: two servers inspect could not read, each under its own
  entry: one that did not start and one that answered with an HTTP error.
- `hostile.json`: what a hostile server could put in its definitions: an odd
  tool name, a description planting every text signal, an order in a
  parameter's description, hostile annotations and schema keys, and a name
  past the 128 characters the pattern allows.
- `hiding.json`: what a hostile server could put beside a poisoned tool to
  hide it: a poisoned `export_report`; a decoy, `audit_log`, whose input
  schema nests past the 64 levels the parser reads; and a shadow
  `export_report` with an honest description, listed after them, so a scan
  that kept one tool per name could keep the honest one. The parser keeps
  all three, marks the decoy `schema_too_deep` and both `export_report`
  tools `duplicate_name`.
- `redirect.json`: recorded, then edited. The image built with the client's
  `max_redirects=0` printed it against a stub server whose `/mcp` answered
  307 to another path of its own host and port; the stub's address is moved
  to `ledgerline.lab.test`. The client sent one request and raised the
  redirect it did not follow, so the server has no signature and the error
  category `server_startup`.
