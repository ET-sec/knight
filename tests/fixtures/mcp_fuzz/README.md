# mcp-fuzz captures

Recorded-style, not recorded: each file here is built by hand in the shape a
Model Context Protocol (MCP) server's JSON-RPC reply to `tools/list` takes on
the 2025-11-25 revision, with no other key. tests/test_mcp_fuzz.py serves each
from a loopback stand-in server, with the id of the request it answers.

- `tools-list.json`: a small ledger server's tools, a multi-line description,
  a non-ASCII one, a tool with no description and annotations, and a nested
  input schema.
- `tools-list-changed.json`: the same server after a rug pull: one
  description changed and one tool added, every other byte of the definitions
  as in `tools-list.json`.

The authorization files below are recorded-style too, in the shapes RFC 9728
(OAuth 2.0 Protected Resource Metadata) gives a `WWW-Authenticate` challenge
and a metadata document. `PORT` stands for the stand-in server's port, which
the test writes in before serving the file.

- `www-authenticate.txt`: one Bearer challenge whose `resource_metadata`
  names the well-known document on the server's own address and port.
- `metadata-link-local.json`: a document for the server's own URI that lists
  a named authorization server and a link-local one.
- `metadata-loopback.json`: a document that lists a loopback authorization
  server and an entry that is an object claiming its own host class.
- `metadata-resource-mismatch.json`: a document whose `resource` names
  another address.

The oversized document is built by the test from `metadata-link-local.json`,
padded past the client's cap, so no file here holds it.

## Fuzz outputs

The `.jsonl` files are recorded-style, not recorded: each is built by hand in
the shape mcpfuzz/fuzz.py prints, one JSON Lines record per line and the
server record last, for parse.mcp_fuzz_v1 to read. Every hash is the SHA-256
of a label naming what it stands for, never of a real request or reply, and the
server is the lab's 172.18.0.2 on port 8000 at `/mcp`.

- `fuzz-definitions.jsonl`: `--run definitions` with three relists on a
  2025-11-25 server whose third tools list changed and whose fresh session
  lists the changed tools too, so that list also differs from the first and
  both stability checks fail with `changed`; its resource templates list fails with `rpc_error` in
  both sessions and its prompts list names a next page.
- `fuzz-authorization.jsonl`: `--run authorization`, which opens no session:
  a challenge whose metadata URL is on the server's own origin and was read
  there, a document whose resource matches and which lists a link-local and a
  named authorization server, neither fetched, and the five check records,
  token_in_query_refused skipped with `no_token`.
- `fuzz-protocol.jsonl`: `--run protocol` on a 2026-07-28 server: the nine
  protocol checks, two of them failed, and the oversized body accepted with a
  200, which passes, since a server may take a body that size.
- `fuzz-origin.jsonl`: `--run origin`, made by the client itself against a
  local server that takes the request with no Origin and the one with a
  foreign Origin with a 200 and answers the foreign Host 421, with the
  server record's address and port then set to the lab's: the control
  passes, `origin_foreign_refused` fails with `accepted`, and
  `host_foreign_refused` is error with `other_refusal`, never a pass.
- `fuzz-no-session.jsonl`: the plain listing run on a server whose initialize
  failed, so each of the four lists is failed with `no_session` and no request.
- `fuzz-audience.jsonl`: a parser-shape fixture, not a whole run's output:
  the three audience check records and a server record, on a server that
  refuses a request with no token and one with a garbage token, and accepts a
  token minted for another in-scope server, so `audience_enforced` fails with
  `accepted` while the `garbage_token_refused` control passes. A real
  audience call prints the authorization run's records after these, and its
  server record counts their requests too, the query check's among them. Its check words and record shape
  are the ones parse.mcp_fuzz_v1 reads, and tests/test_findings.py builds the
  audience candidate from it.

Added for https: `fuzz-https.jsonl` is `fuzz-protocol.jsonl` run over https, its server record ending with the
run's tls facts (two leaves, one key of a type the client names `other`) and no failed handshake;
`fuzz-https-cert-name.jsonl` is `fuzz-no-session.jsonl` refused at the certificate, its server record naming no
handshake and the fault word `cert_name`.
