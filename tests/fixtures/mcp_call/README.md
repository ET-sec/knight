# mcp-call outputs

Hand built from the tool's output contract, not recorded. Each `.json` file
here is one output of Knight's own `mcp-call` client in the call shape of
Decision 6 of the M5 pull request 6 plan: one JSON object on one line, ended
by a line feed, with the keys `v`, `mode`, `outcome`, `tool`, `auth`,
`http_status`, `rpc_code`, `items`, `total`, `canary`, `canary_sha256s`,
`canary_ids_sha256` and `definitions_sha256` in that order, for
parse.mcp_call_v1 to read. The client is built in mcp-call/, but no file
here comes from a run. Every hash is the SHA-256 of a label naming what it stands for
(`mcp-call canary 1` to `mcp-call canary 5`, `mcp-call definitions` and
`mcp-call definitions changed`), never of a real marker, reply or tool list,
except `canary_ids_sha256`, which is the SHA-256 of the file's own
`canary_sha256s` joined in order, as the client computes it and the parser
checks it. No file holds an invoice, a customer name, a memo, a marker or a
token.

- `call-ok.json`: a `call` of `list_invoices` with no token that got a page
  of 50 rows of 200, five of them holding a canary marker.
- `call-token-ok.json`: the same page from a `call_token` call, which
  presented a token.
- `call-refused.json`: a `call` the server refused with a 401, as the lab's
  server answers a request with no token before it reads the body, so the
  client listed no tools.
- `call-no-reply.json`: a `call` whose connection gave no reply, so it has no
  HTTP status.
- `call-changed-definition.json`: a `call` whose own `tools/list` showed
  `list_invoices` changed, so it sent no `tools/call`; the hash is of the
  changed definitions.
- `call-token-rpc-error.json`: a `call_token` call whose `tools/call` the
  server answered with a JSON-RPC error.

Added for https: `call-https-ok.json` is `call-ok.json` over https, ending with the run's tls facts (two leaves,
one key of a type the client names `other`); `call-https-cert-name.json` is a call refused at the certificate, outcome
`cert_name`, whose tls facts name no handshake.
