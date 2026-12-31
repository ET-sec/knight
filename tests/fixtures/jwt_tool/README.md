# jwt_tool fixtures

These files hold the record Knight's jwt_tool wrapper writes, one JSON object per request, in the form
`knight-jwt/1` that `parse.jwt_tool_v1` reads. The wrapper comes with the jwt_tool profiles, so these
were **written by hand** to that form, not recorded from a run: each hash is the SHA-256 of a short label, not of a
real reply or token. A recorded run against the lab's identity provider replaces `written.jsonl` once the wrapper runs.

- `written.jsonl`: the four requests of an `alg_none` attack (jwt_tool sends `alg` as `none`, `None`, `NONE` and `nOnE`). The
  first was accepted (the canary was in the reply) and the other three refused.
- `malformed.jsonl`: one request whose status is written as text.
- `oversized.jsonl`: seventeen requests, one past the parser's cap of sixteen.
