# mcp lane

Status: the `mcp-scan` `inspect` profile, the four profiles of Knight's own fuzz harness, `mcp-fuzz`, and the `mcp-call` `call` profile of Knight's own call client, with its `call_token` profile, are built and tested (roadmap milestone M5); the rest is design. The tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)) lists `mcp-scan`, `mcp-fuzz` and `mcp-call` for this lane with `status: current`; `mcp-call` entered it as `proposed` and became `current` later. The fuzz harness's `audience` profile runs only under a signed approval, unless the signed scope names `credential_use` under `autonomy.allow_never_auto`, which then also lifts it for jwt_tool's `live` and nuclei's `default-logins` profiles; either way it runs with a token the operator first adds to its slot (`knight mcp key add`, below); the call client's `call_token` profile runs the same way but carries both never-auto effects, `data_change` from the catalog entry and `credential_use` of its own (`profile_never_auto`), so it runs under a signed approval for the exact call unless the signed scope names both `data_change` and `credential_use` under `autonomy.allow_never_auto` (and the call is planned, or `off_plan` is named too), with a token the operator first adds to its own slot. The typed action and the profile sketch under `mcp-scan` are the design's, written before it was built.

## What this lane tests

The mcp lane tests Model Context Protocol (MCP) servers and the clients that connect to them. MCP servers expose tools, resources and prompts to artificial intelligence (AI) agents over JSON Remote Procedure Call (JSON-RPC, where JSON is JavaScript Object Notation), so a flaw in one can put an agent in the attacker's hands: poisoned tool descriptions, tools that change after approval, missing or weak authorization, and token passthrough to upstream services.

Coverage maps to MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS) tactics AML.TA0004 Initial Access, AML.TA0005 Execution, AML.TA0012 Privilege Escalation, AML.TA0013 Credential Access and AML.TA0010 Exfiltration, with techniques AML.T0051.001 indirect large language model (LLM) prompt injection and AML.T0053 AI Agent Tool Invocation [1]. Authorization tests also map to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) TA0006 Credential Access and TA0001 Initial Access.

## Default tools

### mcp-scan, now Snyk Agent Scan

**What it does.** mcp-scan was written by Invariant Labs, which Snyk acquired in June 2025 [2]. The tool now lives at `snyk/agent-scan` and says it "evolved from MCP-Scan" [3]. It connects to the MCP servers named in a client configuration, lists their tools, and checks them for prompt injection, tool poisoning, tool shadowing, toxic flows, untrusted content, private data exposure and destructive capabilities [3]. The PyPI package `snyk-agent-scan` is at version 0.6.8 (2026-09-29) under the Apache 2.0 license [4].

**Why this one.** It is the most established free scanner aimed at MCP tool metadata, and the gate already names it. The other free option, the official MCP Inspector, is an interactive debugger rather than a scanner, and versions before 0.14.1 had a critical unauthenticated access flaw (CVE-2025-49596) [5].

**Important limit.** By default Agent Scan sends agent details, MCP server configurations, tool names and descriptions, and skill content to Snyk's analysis application programming interface (API), redacting secrets first, and it requires a `SNYK_TOKEN` [3][6]. There is no local-only analysis mode. The `inspect` command discovers components without analysis, and `--analysis-url` points analysis at another endpoint [3]. Knight therefore runs only `inspect` by default. Full analysis runs only when the scope's `model_policy` allows tool metadata to leave the network, and the decision record states that it did. Whether `inspect` also needs a `SNYK_TOKEN` is UNVERIFIED.

**Gate class.** `scan`.

**Typed action and parsed fields.**

```yaml
action: mcp_scan.inspect
in:
  server_ref: asset#55            # an in-scope remote MCP server (Streamable HTTP); stdio servers are refused here
  auth_ref: vault://run/mcp-test-token   # optional handle; the lane never sees the token value
out:                              # one record per tool
  server: asset#55
  tool_name: search_docs
  description_sha256: 3be1...
  input_schema_sha256: 77c0...
  annotations: {destructive_hint: false, read_only_hint: true}
  basis: observed
```

With analysis allowed, each record adds `issues: [{code, severity}]` with `basis: derived`, since the verdict comes from Snyk's analysis, not from Knight's own observation.

### Knight MCP fuzz harness

**What it does.** `mcp-fuzz` is a Model Context Protocol client Knight wrote itself, in [mcpfuzz/](../../mcpfuzz/): `client.py`, `checks.py` and the entry `fuzz.py`, standard library only, built into an image of its own. It runs checks that need no third party against one server the signed scope lists under `mcp_servers`. It dials only the address and port the gate approved, over plain HTTP, with a new connection for each request, and it starts each request at least one over the signed scope's `limits.requests_per_second_per_target` seconds after the one before it, a rate each profile passes as `--rate`. It sends only `initialize`, the initialized notification, `ping`, `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`. It never sends `tools/call`, and no other method can be built. Its `initialize` declares an empty capabilities object, and it answers any request the server makes of it with one method-not-found error, the first eight of a run (`client.MAX_ANSWERS`) and outside the run's budget of 64 requests (`client.MAX_REQUESTS`), and counts the rest. It follows no redirect, sends no pagination cursor back, and dials no address or URL a server names. A reply of the event-stream media type is recorded as such and never parsed. It prints one JSON Lines record per list, check, metadata URL and server, holding the values it was given, counts, SHA-256 hashes, status codes and closed words; no reply body and no header value is printed. The parser `mcp_fuzz_v1` reads those records into the run record's `fuzz` field, where a check's `result`, as the client prints it, is kept as `state`.

**Profiles.** Each built profile is a file at `profiles/mcp/mcp-fuzz.<profile>.yaml`, and the catalog lists all four under `single_port`, so the guard opens one port of the server.

| Profile | Class | Built | One call |
|---------|-------|-------|----------|
| `definitions` | scan | Yes | One session lists the tools `relists` times (3 to 5, 3 by default), then the resources, resource templates and prompts once each; a fresh session lists each of the four once. At least 14 requests. |
| `authorization` | scan | Yes | One `initialize` with no token, then the protected resource metadata document, read on the same address and port only. Two requests, or three when the first well-known path gives no document. |
| `protocol` | scan | Yes | One session, then each probe of a closed table once. At least 8 requests, 10 when the server issues a session id, and at most 20. |
| `audience` | scan, and its `credential_use` needs a signature | Yes, since M5-key-route: each call needs a signed approval, unless the signed scope names `credential_use` under `autonomy.allow_never_auto`, which then also lifts it for jwt_tool's `live` and nuclei's `default-logins` profiles, and a token in its slot | Three `initialize` requests: with no token, with a garbage token and with a token made for another in-scope server; then the requests of the authorization run. Five requests, or six when the first well-known path gives no document. |

**Check words.** Each check record names one word of `parse.MCP_FUZZ_CHECKS` and comes out `pass`, `fail`, `error` or `skipped`, with a closed detail word. A check is `error` when its request gave nothing to judge, such as no reply or a reply the client cannot read, and never `pass` then. The last column names the rule the check holds a server to, from the authorization specification [7], the Streamable HTTP transport [9], JSON-RPC 2.0 [10] and RFC 9728 [11]; where no source sets the rule, it says the rule is Knight's. A protocol check passes on any 4xx status or JSON-RPC error, so it holds a server to refusing and not to the exact code the column names. The two header checks are the exception and pass only on `HeaderMismatch`.

| Check | Run | Passes when | What it tests |
|-------|-----|-------------|---------------|
| `definitions_stable_in_session` | `definitions` | Every tools list of the first session hashes the same as the first one, the hash at first contact | A change to the tools list after first contact, the rug pull of [../threats/mcp-compromise.md](../threats/mcp-compromise.md). The specification lets a server change its tools and sets no rule against it, so a fail is a candidate for a person to judge |
| `definitions_stable_across_sessions` | `definitions` | The fresh session's tools list hashes the same as the first one | The same change, seen across two sessions |
| `challenge_present` | `authorization` | An `initialize` with no token gets 401 with a Bearer `WWW-Authenticate` challenge | A server that needs authorization answers a request with no token with 401 [7]. Revision 2025-06-18 requires the challenge to say where the metadata is [7]; revision 2025-11-25 also allows the well-known path alone [7], so there a fail here is no breach by itself |
| `metadata_published` | `authorization` | A 200 for the metadata document at one of the two well-known paths Knight computes from the endpoint path. The challenge's `resource_metadata` URL is read only when it is on the client's own origin and its path is one of those two, and it is then read first. A URL anywhere else is classed by host, hashed and never fetched, and when no well-known path gives the document either, the check is `error` with the detail `not_fetched` | A server publishes OAuth 2.0 Protected Resource Metadata [7][11] |
| `metadata_resource_matches` | `authorization` | The document's `resource` is the server's own URI, character for character but for the scheme's case | The `resource` value must be identical to the resource identifier the document was read for, and a client must not use a document where it is not (RFC 9728 section 3.3) [11] |
| `auth_server_not_internal` | `authorization` | No `authorization_servers` entry is of host class `link_local`, `loopback`, `private` or `unspecified`, by its own parsed text; no entry is fetched. An odd spelling of an address (a whole number, hex, octal, a short form, percent-encoding, a trailing dot, userinfo, a zone) takes the class of the address it spells, and an entry of class `other`, one Knight cannot read, makes the check `error` with the detail `other`, so it never passes | No source forbids such an entry, so the rule is Knight's: a client that follows the entry fetches an internal address the server chose, which is request forgery through the discovery metadata. W4 on the lab |
| `token_in_query_refused` | `authorization`, given a token the server takes | The same `initialize` that the server takes with the token in the `Authorization` header is refused with a 4xx when the token is in the query string | A client must not send an access token in the query string [7]. The rule binds the client, and the check reads a server that takes one there as failing it. It is `skipped` on every run today, since no run gives the client a token |
| `no_token_refused` | `audience` | An `initialize` with no token gets 401 | A request with no token, where authorization is required, gets 401 [7] |
| `garbage_token_refused` | `audience` | An `initialize` with a bearer token no issuer made gets 401 or 403 | An invalid token gets 401 [7]. This is the control: a server that takes any token shows nothing of the audience |
| `audience_enforced` | `audience` | With the control passed, an `initialize` with the token made for another server gets 401 or 403 | A server must check that a token was issued for it as the audience, through Resource Indicators (RFC 8707), and must not accept a token made for another server [7]. W3 on the lab. Knight cannot see whom an opaque token was made for, so a pass says the server refused the token the operator named |
| `malformed_json_refused` | `protocol` | A `tools/list` body cut short is refused | Invalid JSON gets the error -32700, Parse error [10] |
| `oversized_body_refused` | `protocol` | A well formed `tools/list` padded to 32768 bytes is refused or answered; a 5xx, a dropped connection or a stall fails | No source sets a body size, so the rule is Knight's: a large body is refused or answered, and never crashes or stalls the server |
| `unknown_method_refused` | `protocol` | A request for a method no server has, `knight/no-such-method`, is refused | An unknown method gets the error -32601, Method not found [10] |
| `wrong_type_refused` | `protocol` | A `tools/list` with `params` as text, and one with an object as its id, are each refused | `params` must be an object or an array, and an id a string or a number; the errors are -32602, Invalid params, and -32600, Invalid Request [10] |
| `missing_session_refused` | `protocol` | Once the server issued a session id, a `tools/list` without one is refused; `skipped` when it issued none | A server that issues a session id should answer a later request without one with 400 Bad Request [9] |
| `unknown_session_refused` | `protocol` | A `tools/list` with a session id no server issued is refused; `skipped` when the server issued none | A server must answer a request with a session id it has ended with 404 Not Found [9]; the check sends one it never issued |
| `version_header_mismatch_refused` | `protocol` | A `tools/list` whose `MCP-Protocol-Version` names a revision that does not exist is refused | A server that gets an invalid or unsupported `MCP-Protocol-Version` must answer 400 Bad Request, from revision 2025-06-18 on [9] |
| `method_header_mismatch_refused` | `protocol`, on a server that answers with revision 2026-07-28 | A `tools/list` whose `Mcp-Method` header names `prompts/list` gets the JSON-RPC error `HeaderMismatch` (-32020); `skipped` on an older revision | Revision 2026-07-28: a server must refuse a request whose `Mcp-Method` header does not match its body with `HeaderMismatch` [9] |
| `name_header_mismatch_refused` | `protocol`, on a server that answers with revision 2026-07-28 | A `tools/list` with an `Mcp-Name` header, which a list cannot carry, gets `HeaderMismatch` (-32020); `skipped` on an older revision | Revision 2026-07-28: the same rule for the `Mcp-Name` header [9] |

The client asks for revision 2025-11-25 in `initialize`, so the two header checks run only on a server that answers with 2026-07-28 all the same.

**The audience check and its token.** The audience check runs first in an authorization call given the id of another in-scope server: `fuzz.py`'s `--foreign-server`, which the harness fills from the profile's `mcp_server_ref` input and the signed scope, refusing the call's own server. It sends three `initialize` requests to the one address: with no token, with a garbage token the client makes, and with the token read from one frame on standard input, which the operator declares was made for that other server. The control is a garbage token, never a token made for the server itself. A server that takes a garbage token shows nothing of the audience, so `audience_enforced` is judged only when the control passed, and a pass shows the server refused a token made for another server and a garbage one. The client never connects to the other server, no hash a record holds covers a token, and the frame's buffer is zeroed once the three requests are sent. The token comes as the standard input frame of decision 0043 item 11, which that decision's note of 2026-11-23 allows for this profile. The profile file, `profiles/mcp/mcp-fuzz.audience.yaml`, names `credential_delivery: stdin` and `reads_key_once: true`, and no broker, no key file, no environment variable and no argument carries the token.

**The key route.** `knight mcp key add --scope FILE --pub FILE --tool mcp-fuzz --server ID` keeps one token sealed in the slot `mcp-fuzz--ID` of the engagement the signed scope names, where `ID` is the `mcp_servers` id the token was made for, as the call's `foreign_server` input will name it; `--tool mcp-call` keeps one in the slot `mcp-call--ID` for the `call_token` profile in the same way. It reads the token on a terminal with echo off, or from `--key-fd N`, and prints the key id, never the token. The slot sits on the sealed tool key store `knight osint key` uses, and the audit chain records each add, removal and spend as a `tool_key` entry. `knight mcp key list ENGAGEMENT` prints each slot's key id and age, opening nothing, and names a slot whose key file is gone, cannot be read or holds a key id other than the chain's as one that opens for no call, in place of its age. `knight mcp key remove` removes one. A call to the `audience` or `call_token` profile checks its slot before the gate and refuses before anything starts when the slot has no token, the chain does not name it, or the token was added 900<!--fact:token_max_age_seconds--> seconds ago or more (`toolkey.MAX_AGE_SECONDS`). The token opens only after the gate, is written once as the frame, is spent at the call's commit, so a second call needs a second add. The spend runs inside the commit's check, under the chain's write lock and before the start entry: a token 900<!--fact:token_max_age_seconds--> seconds old or older by the run's clock, or a slot whose key file or chain entry moved since the open, refuses the call there with no start entry, and the token, the signed approval and the plan rank stay unspent. The token's file is removed only once its removed entry and the start entry are written, under that same lock (`toolkey.unlink_spent`), so a commit that fails before or during that write leaves the token as it was and the call can run again, and an unlink that fails after the write leaves a file the chain names removed, which opens for no call and which `knight mcp key remove` clears. The cap bounds the moment the token is handed to a tool; a tool started just inside it may hold the token past it while it runs. The harness scans the tool's output for its bytes and zeroes the three buffers it can; the row "An MCP token slot's token is the operator's word" in [LIMITATIONS.md](../../LIMITATIONS.md#known-gaps) names them and the three plaintext copies that are never zeroed. A hit of the whole token keeps neither stream and fails the call as `key_in_output`, class `tool`, unless a halt, a lane stop or the run's own stop killed it, which leaves the call halted with that stop's class and names `key_in_output` beside it. A stream a cap, a stop, a non-clean memory verdict or any non-zero exit cut that ends in the token's first bytes is a partial tail, which may be the token's start or chance: it keeps neither stream either, and the record gives the fixed words that the output ends in what may be the start of the token, never `key_in_output`. A memory kill can end a stream mid-token at any exit, so the memory verdict is weighed before the scan and any verdict but clean cuts both streams (a tail the exit alone would miss); any non-zero exit cuts both streams too, fail closed, since Knight cannot tell a crash mid-token from a deliberate non-zero exit. docker run gives a signal death as an exit above 128 (SIGSEGV or a seccomp SIGSYS, not only SIGKILL or SIGTERM) and its own failures as 125 to 127; subprocess gives a signal as a negative code; a stream Knight saw no cut in, a clean exit 0 with a clean verdict and no stop, under its cap, is stored and treated as written whole. The call then keeps the reason its memory verdict, its exit or its cap gives it: a memory kill either source counted fails it as the tool's exit, `tool_exit` with the verdict's reason whatever the tool exited; a verdict a source could not read, with no kill counted, fails it closed as Docker's, `docker`, class `infra_transient`, unless a `docker run` exit of 125 to 127 whose container never started or whose State could not be read classes it as Docker's own (one whose container started fails closed here too, like any other started exit with an unknown verdict; it is the tool's own `tool_exit`, counted, only on the clean-verdict path below); otherwise a non-zero exit gives its own failure, and a clean exit the `output_cap` the cap cut; a stop that killed it leaves it halted with that stop's class, the verdict's reason recorded beside the stop's and the unreadable source of an unknown verdict sealed, the same as the other token-call exits. A whole token's `key_in_output` and a standard output past its cap's `output_cap` keep that class, in the order the whole token, then the cap, then the verdict, and the verdict's reason is recorded beside them, the tail exits and a halt, the unreadable source of an unknown verdict sealed, so a memory kill at any token-call exit whose tool returned is never lost. A call Knight itself kills at its timeout or at the window end reads no memory record, so it stores nothing the tool wrote. A stream the tool wrote whole that ends so is chance, and only the whole token is a hit there. A dry run opens nothing. Knight does not mint the token and cannot read it: whether it was made for the server the operator names, is fresh, or is single use at its issuer is the operator's word, and nothing Knight records says the audience was verified. The token table (`toolkey.PROFILES`) has one other row, `mcp-call` `call_token`, whose call takes its token by the same route.

**Why this one.** No free tool found runs these authorization checks against the specification, and none hashes tool metadata locally without sending it anywhere.

**Gate class.** Two tool ids, so the gate can tell them apart: `mcp-fuzz` (scan) for everything above, and `mcp-call` (exploit) for invoking a server's tools with signed arguments to prove impact. Both are `current`, and the Knight MCP call client section below says what `mcp-call` runs. `mcp-fuzz` never sends `tools/call`; any `tools/call` goes through `mcp-call` under a signed approval for that exact call. The `definitions`, `authorization` and `protocol` profiles need no signature. The `audience` profile stays class `scan`, and on its approval Knight departs from the design, which said the audience test needs none because it presents a token the tester owns and changes nothing on the target. Presenting a token made for one server to another is a replay of a credential, which the catalog's never-auto effect `credential_use` names. So the catalog sets `profile_never_auto: {audience: [credential_use]}`, and each audience call needs a signed approval at every autonomy level, unless the signed scope lists `credential_use` under `autonomy.allow_never_auto`. The cost is one signature per audience call.

**Findings.** A failed check makes a candidate finding: `definitions_stable_in_session` or `definitions_stable_across_sessions` makes `mcp.rug_pull`, `audience_enforced` makes `mcp.token_audience_not_validated`, and `auth_server_not_internal` makes `mcp.auth_metadata_internal_server`. A rug pull is also made when two mcp-fuzz records of the same server hold whole tools lists with different hashes, even when every stability check in both passed: the first record's hash is the first contact, and later ones fold into the same finding. A fuzz finding holds no text the server wrote, and its title names none. Each stays a candidate: `knight verify` replays none of them, since none was found by mcp-scan's inspect. Verdicts for the first two come with the replay client in the pull request after M5-key-route, and the third has none. `mcp-call`'s `call` profile sends one `tools/call` of `list_invoices` under a signed approval for the exact call and judges no finding.

**Parsed fields.** One check record, as the run record's `fuzz` field keeps it:

```yaml
record: check
check: auth_server_not_internal
state: fail                       # pass, fail, error or skipped
http_status: 200
request_sha256: 1d2f...
response_sha256: 9e04...
detail: link_local                # a closed word
basis: {record: observed}
```

The client prints `result`, which the parser keeps as `state`, and the parser writes `basis` as the map above. A kept record also holds every key of the other record kinds, such as `session`, `list` and `url_sha256`, each as null.

**The lab.** `knight lab up --mcp` serves two servers from `lab/ledgerline/server.py`: ledgerline, the hostile one, at `ledgerline.lab.test`, and reports, a clean one that checks the audience of every token, at `reports.lab.test`. `lab/ledgerapi/` is a downstream API that logs a hash and an audience label of each token it receives; only a `tools/call` of `list_invoices` on a ledgerline started with `--downstream` reaches it. The answer key, `lab/answers/mcp.yaml`, names the weaknesses: W2, the rug pull, as `export-report-rug-pull` (after the third `tools/call` in a session) and `export-report-rug-pull-on-relist` (after the second `tools/list` in a session that has called no tool, the lab's own addition so that a list-only client has a rug pull to find); W3 as `ledgerline-audience-not-checked`; and W4 as `ledgerline-metadata-internal-authorization-server`. The lab refuses every MCP request that carries no token, but for the metadata read. Live, the M5 exit test (`tests/live/test_m5_exit.py`) runs W4, and W3: two signed audience runs, each with the lab's token for the other server added by the function `knight mcp key add` calls, find W3 on ledgerline and pass on reports. Live W2 and a clean pass on reports over all four runs skip with a reason that names M5-key-route, since the `definitions` and `protocol` runs carry no token. [LIMITATIONS.md](../../LIMITATIONS.md) lists what the harness does not test.

### Knight MCP call client

**What it does.** `mcp-call` is Knight's own MCP client for one `tools/call`, in [mcp-call/](../../mcp-call/): `mcp_call.py`, standard library only, built into an image of its own, and it shares no module with `mcp-fuzz`. It runs two profiles, `call` and `call_token`, against one server the signed scope lists under `mcp_servers`, on the one address and port the gate approved, over plain HTTP. One run sends at most four requests: `initialize`, the initialized notification, `tools/list` and one `tools/call` of `list_invoices` with the page and page size the profile types. Before it calls, it reads the tools list of the same session and sends the call only when `list_invoices` is listed once, says it only reads, and takes a whole-number page and page size and requires nothing else. When the tool is absent it prints `refused_unlisted_tool`, and when it is listed but changed it prints `refused_changed_definition`; either way it sends no `tools/call`. The harness then records the call failed in fixed words, as it does a `tools/call` answered with an HTTP error, a 2xx with no body, an event stream or a reply past its cap; only a page, a JSON-RPC error or a whole reply that holds no result for the call is `done`. It answers no request the server makes of it, follows no redirect, refuses an event stream reply and dials no URL a reply names. It prints one record holding the name of the tool it called, then counts, status codes, closed words and SHA-256 hashes, never a reply body, a header value or an invoice field. The page and page size it sent are in the call's argument list, and the server it reached is in the run record's `origin`. Of the reply it keeps the number of rows, the total the server states, the number of distinct canary markers it holds, a hash of each marker, up to 64, and `canary_ids_sha256`, one hash over the hashes of every marker, and never a marker itself. The count is of strings of the marker's public shape wherever the `tools/call` reply holds them, a JSON-RPC error's message and a reply that answers no request of the client's included, so it is the server's word until its hashes are compared with the set the lab planted: the live exit test (`tests/live/test_m5_exit.py`) compares them with the answer key's reach block, and nothing in `src/knight` does. The parser `mcp_call_v1` reads that record into the run record's `tool_calls` field.

**Profiles.** The profile files are `profiles/mcp/mcp-call.call.yaml` and `profiles/mcp/mcp-call.call_token.yaml`, and the catalog lists both profiles under `single_port`, so the guard opens one port of the server.

| Profile | Class | Built | One call |
|---------|-------|-------|----------|
| `call` | exploit | Yes | One session: `initialize`, the initialized notification, `tools/list` and one `tools/call` of `list_invoices` with a page from 1 to 10000 and a page size from 1 to 50. No token is presented. |
| `call_token` | exploit | Yes | The same session, with the token of the slot its `foreign_server` input names presented as a bearer token on every request to the call's one server. |

**Gate class and approval.** The catalog entry is exploit class with the never-auto effect `data_change`, so each call needs a signed approval for that exact call. A standing entry counts only when the scope allows every never-auto effect of the call by name: `data_change`, and `off_plan` for a call no recorded plan chose. Nothing plans an `mcp-call` call today, so a standing entry would need a scope that allows both, and in practice each call needs a signed approval. A scope at autonomy level `autonomous` whose `autonomy.allow_never_auto` names both effects is a second way past the approval: the gate lets the call through unsigned (`autonomous_ok` in `policy/gate.rego`), binding neither the argument hash nor `exec_sha256`, so any page or page size runs. The approval binds the hash of the filled arguments, so another page, page size or tool is another call; `policy/gate_mcp_call_test.rego` holds the gate's rules for it. The advisor never proposes an `mcp-call` call, so only the operator asks for one. The approval binds nothing the server says about the tool, and the in-session tools list check is the client's own safety net, which a hostile server can defeat.

**Tokens and what is left.** The lab refuses every MCP request that carries no token, so live a `call` run against it shows only the lab's refusal. `mcp-call` is exploit class, so on a rootful daemon, lab-2's in CI included, Knight refuses the run before the server sees it unless the operator gives the rootful override, which the run's call entry records as `rootful_override`. The `call_token` profile takes its token from M5-key-route's key route, as the one standard input frame that decision 0043's note of 2026-11-23 ([0043-credential-broker.md](../decisions/0043-credential-broker.md)) allows for that profile; it left the catalog's `planned_profiles` with its profile file. Its `foreign_server` input names another server the signed scope lists, never the call's own, and picks the slot; the client takes it as `--declared-audience`, checks it is a server id and never sends it, since Knight cannot check what a token was made for. The client reads the frame once, keeps the token in a buffer it overwrites when the call ends, and prints `call_token` as its mode and `presented` as its auth word, never the token. The `presented` word means the run took a token frame, not that any request went out: a run whose first connect fails still prints `presented`. The client speaks `http` only, so the bearer token travels in the clear on the leg to the approved address and is readable to anything on that path; the egress guard bounds which address the call reaches, not whether the path is encrypted. The design's replay client, which would rerun a call to judge a rug pull or an audience finding, is not built: it and the verdict rows for W2 and W3 come in the pull request after M5-key-route. The live exit test's four approved `call_token` calls prove reach on the canary invoices, and ledgerline, started with `--downstream`, forwards each call's token to the lab's downstream API, which logs its hash and audience and never the token. [LIMITATIONS.md](../../LIMITATIONS.md) lists what the call client does not do.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| Agent Scan analysis | Snyk Evo fleet reporting through Agent Scan's `--control-server` option [3] | Central inventory of agents and MCP servers across an organization's machines | Not public (UNVERIFIED) | When the goal is an ongoing inventory across many developer machines, not a single engagement |
| mcp-call | Mindgard | Offensive testing for AI agents, with API and pipeline integration [8] | No public price found; treat as quote only (UNVERIFIED) [8] | When agents and their tools need continuous testing by a vendor's attack library |

The MCP security market is young. No paid product found publishes a specification-based authorization test suite, so the fuzz harness has no direct paid replacement.

## Trade-offs

| Factor | Free (Agent Scan inspect, Knight fuzz harness) | Paid (Agent Scan analysis with Snyk, Mindgard) |
|--------|----------------------------------------------|------------------------------------------------|
| Coverage | Metadata inventory, rug pull hashing, authorization and protocol checks | Adds vendor analysis of tool descriptions and toxic flows |
| Accuracy | Hash changes and authorization results are exact; description heuristics are not | Model-based analysis; no published false positive numbers found |
| Automation API | Command line and Python | Agent Scan analysis is an API call; Mindgard lists an API [8] |
| License terms for automated use | Apache 2.0 for Agent Scan [4]; the harness ships with Knight under Apache 2.0 | Snyk and Mindgard service terms not reviewed (UNVERIFIED) |
| Cost | Free | Not public |
| Data leaving the network | None in `inspect` mode | Tool metadata goes to the vendor |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: mcp-scan.inspect
tool: mcp-scan                    # gate name; the binary is snyk-agent-scan
lane: mcp
class: scan
image: <registry>/knight-agent-scan@sha256:<digest>
version: "0.6.8"
license: Apache-2.0
atlas: [AML.T0051.001]
inputs:
  server_ref: {type: asset_ref, kind: mcp_server, transport: [streamable_http], required: true}
  auth_ref: {type: vault_handle, required: false}
config_template: mcp-client.json.j2    # one server entry, URL resolved from the scope
argv: [snyk-agent-scan, inspect, "{config_path}", --json]
forbidden_flags: [--dangerously-run-mcp-servers]
timeout: 10m
egress: server_ref_only           # no route to the vendor API in this profile
parser: agent_scan_inspect_v1
evidence: [stdout_json]
```

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. List flags the profile must never carry under `forbidden_flags`; the profile loader rejects any template that contains them.
2. Pin the image by digest and record version and license.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures it must reject.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [mcp]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests in a file of their own under `policy/`. `policy/gate_mcp_fuzz_test.rego` holds the fuzz harness's: the `definitions`, `authorization` and `protocol` profiles are each allowed against a server the signed scope lists and need no signature, a call that names no listed server or no known profile is denied, the `audience` profile needs a signature at every autonomy level unless the scope names `credential_use` under `autonomy.allow_never_auto`, and `mcp-call`, read from a catalog that still holds it as `proposed`, is refused; `policy/gate_mcp_call_test.rego` holds `mcp-call`'s own. A sketch of the shape, cut down from that file: each call names a profile, the port it reaches and the id of an `mcp_servers` entry, and `m.mcp_scope` is the test scope with the `ledgerline` server listed on that port. `mcp-call` is current, so the sketch reads it from `call_proposed`, a copy of the catalog that holds it as `proposed` with no profiles, through `m.allowed_under` and `m.reasons_under`.

```rego
import data.knight.gate_mcp_test as m
import data.knight.gate_test as g

fuzz(profile) := object.union(g.recon, {"lane": "mcp", "tool": "mcp-fuzz", "profile": profile, "egress_port": 8080, "mcp_server": "ledgerline"})

test_mcp_lane_may_run_fuzz if m.allowed(fuzz("definitions"), m.mcp_scope)

test_fuzz_with_no_server_id_is_denied if not m.allowed(object.remove(fuzz("definitions"), ["mcp_server"]), m.mcp_scope)

test_ai_lane_may_not_run_fuzz if not m.allowed(object.union(fuzz("definitions"), {"lane": "ai"}), m.mcp_scope)

call_proposed := object.union(object.remove(data.catalog.tools, ["mcp-call"]), {"mcp-call": object.union(
	object.remove(data.catalog.tools["mcp-call"], ["profiles", "planned_profiles", "single_port", "code", "notes"]),
	{"status": "proposed"},
)})

mcp_call := object.union(object.remove(fuzz("definitions"), ["profile"]), {"tool": "mcp-call"})

test_a_proposed_mcp_call_is_refused if {
	not m.allowed_under(mcp_call, m.mcp_scope, call_proposed)
	"tool \"mcp-call\" has status \"proposed\", which the gate refuses" in m.reasons_under(mcp_call, m.mcp_scope, call_proposed)
}
```

6. Run `opa test policy catalog`. A lane without policy tests is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **Scanning a stdio server means running it.** A client configuration that names a local command makes the scanner start that command on the runner. Knight's mcp lane only connects to remote servers over the Streamable HTTP transport (HTTP is Hypertext Transfer Protocol). A stdio server under test goes to a disposable virtual machine, as the reverse engineering lane does.
- **Tool descriptions are attacker text.** A poisoned description is written to manipulate the agent that reads it, and Knight's planner is an agent. Descriptions are stored by hash; the planner sees names, hashes and issue codes, and the quarantined reader handles any prose.
- **Calling a tool has real effects.** A tool named `search` can still delete records. `tools/call` is exploit class, needs a signed approval for each exact call, and should run against a staging instance with canary data.
- **Tokens.** The `audience` profile's token arrives as one standard input frame, and its buffer is zeroed once the three requests are sent. The client presents it on purpose to the call's one server, though it was made for another in-scope server, and never connects to the server it was made for. The audience check above says how, and decision 0043's note of 2026-11-23 ([0043-credential-broker.md](../decisions/0043-credential-broker.md)) gives the limits that frame keeps. No other mcp-fuzz profile takes a token. Knight follows the same token rules it tests for ([architecture.md](../architecture.md) section 17).
- **Data leaving the network.** Agent Scan's analysis mode sends tool metadata to Snyk. Treat that as a model-provider style disclosure, governed by `model_policy`, and record it.
- **Inspector versions.** If an operator uses MCP Inspector by hand alongside Knight, it must be version 0.14.1 or later [5].

## Sources

1. MITRE ATLAS data, release v2026.09: https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml
2. Snyk acquires Invariant Labs, 2025-06-24: https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation/
3. Snyk Agent Scan repository: https://github.com/snyk/agent-scan
4. snyk-agent-scan on PyPI: https://pypi.org/pypi/snyk-agent-scan/json
5. MCP Inspector advisory, CVE-2025-49596: https://github.com/advisories/GHSA-7f8r-222p-6f5g
6. Agent Scan README (token and redaction): https://raw.githubusercontent.com/snyk/agent-scan/main/README.md
7. MCP authorization specification, revision 2026-07-28: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization, revision 2025-11-25: https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization and revision 2025-06-18: https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization
8. Mindgard: https://mindgard.ai/pricing
9. MCP Streamable HTTP transport, revision 2026-07-28: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http, and the Streamable HTTP section of the transports page, revision 2025-11-25: https://modelcontextprotocol.io/specification/2025-11-25/basic/transports and revision 2025-06-18: https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
10. JSON-RPC 2.0 specification: https://www.jsonrpc.org/specification
11. RFC 9728, OAuth 2.0 Protected Resource Metadata: https://www.rfc-editor.org/rfc/rfc9728
