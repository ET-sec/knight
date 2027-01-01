# confirm outputs

Recorded-style, not recorded: each `.json` file here is hand built from the
output contract of Knight's own `confirm` tool (confirm/confirm.py), one JSON
object on one line as the tool prints it with Python's `json.dumps` and no
spaces, ended by a line feed, for parse.confirm_v1 to read. No file comes from a
run. The keys are `tool`, `op`, `result`, `http_status`, `body_sha256`,
`body_bytes`, `body_whole` and `nonce`, in that order. A body hash is the SHA-256 of the
label `confirm body`, or of no bytes for an empty body, never of a real reply. A
nonce, which the tool makes at random each run (the M5 close read, C-L1), is here
the SHA-256 of the label `confirm nonce <file name>`, so each file holds its own.
No file holds a value, a header or a byte of a reply.

- `accepted.json`: a request the system answered with a 2xx, so `accepted`, with
  no status code and the body read whole.
- `refused.json`: a request the system answered 401 or 403, so `refused`, with
  a body cut at its deadline, so not whole.
- `other-302.json`: a request the system answered 302, so `other` with its code
  and an empty body; no redirect was followed.
- `tls-failed.json`: a run whose secure connection did not hold, so `tls_failed`,
  with the value not sent and every body key null.
- `not-sent.json`: a run whose tool could not make itself ready, so `not_sent`,
  with no connection made and every body key null.
- `no-answer.json`: a request that got no status line, so `no_answer`, with
  every body key null.
