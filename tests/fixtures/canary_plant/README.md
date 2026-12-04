# canary-plant outputs

Recorded-style, not recorded: each `.json` file here is hand built from the
output contract of Knight's own `canary-plant` tool (canary/canary_plant.py),
one JSON object on one line as the tool prints it with Python's `json.dumps`,
ended by a line feed, for parse.canary_plant_v1 to read. No file comes from a
run. A plant's keys are `tool`, `op`, `marker_sha256`, `status`, `document`
and `http_status`, in that order; a remove's are `tool`, `op`, `status`,
`document`, `http_status` and `removed`. The document id is the first 32
hexadecimal digits of the SHA-256 of the label `canary-plant document`, and
the marker hash is the SHA-256 of the label `canary-plant marker`, never of a
real marker. No file holds a marker, a title or a body.

- `plant-planted.json`: a plant the target answered 201, so `planted`.
- `plant-failed.json`: a plant the target answered 500, so `failed`; the
  tool exits 1 for it, so the run loop never parses it.
- `plant-no-reply.json`: a plant that got no status line in time, so
  `failed` with a null status code; the tool exits 1 for it too.
- `remove-removed.json`: a remove the target answered 204, so `removed`.
- `remove-gone.json`: a remove the target answered 404, so `gone`, with
  `removed` true, since the document is not there either way.
- `remove-failed.json`: a remove the target answered 500, so `failed`, with
  `removed` false; the tool exits 1 for it.

Added for https: `plant-https-planted.json` is a plant over https that ended with TLS 1.2 and a Rivest Shamir Adleman (RSA) 2048 leaf;
`plant-https-cert-expired.json` is a plant refused at the certificate, `tls_fault` `cert_expired` and no other tls fact.
