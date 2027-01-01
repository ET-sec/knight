# Data map

Every kind of file Knight writes, one row each: its class, where it lives, what it holds, what bounds it, how it ends,
and the functions that write it. This page is printed from `src/knight/datamap.py` by `scripts/make_data_map.py`;
edit the table there and run the script, never this page. `scripts/check_repo.py` `check_data_map` fails when a
function in `src/knight` writes a file and no row lists it, when two rows list one function, when a row lists a
function that writes nothing, and when this page differs from what the script prints. The check proves that every
writer is listed. It does not prove that a row's class is right.

Three short words stand in the rows below. OSINT is open source intelligence, what public sources show of an
organization. ML-DSA, the module lattice digital signature algorithm, is the second of the two signatures an operator's
key makes. SARIF is a file of results that code hosts can read.

In a path, H is the Knight home (`$KNIGHT_HOME`, by default `.knight` in the user's home folder). `operator path` is a path the operator
names, and `temp` a folder in the system's temporary folder. A row whose place starts `not a file` or `not a write` is
a call the check counts as a write that keeps nothing on disk: a pipe, a request that leaves the machine, or a read
whose flags the check cannot read. It is listed so that nothing is skipped in silence.

A gap written `method N` is gap N in the data method's list of gaps, the planning note this map came from; a gap
written `known-gaps:` names a row of [known-gaps.md](engineering/known-gaps.md). A row of class A, C or D with no cap, or
one that is kept, names its gap.

Class F rows are the writes the check finds that send data off the machine. They are not the list of what leaves the
machine: the data handling form, [templates/data-handling.md](../templates/data-handling.md), names what goes where, and
the test traffic to the targets themselves is never a row.

## What the check does not cover

The check reads the Python modules under `src/knight` and nothing else:

- Tests, scripts and the advisor evaluations in `evals/` are not checked.
- The broker in `sandbox/broker/`, the egress proxy in `sandbox/egress/`, the in-image wrappers in `sandbox/wrapper/` and the bundled lab in
  `lab/` are not checked.
- The guard, the crawler and the osint images write only inside their containers, which run with `--rm` and
  `--read-only`.
- The knight-re virtual machine's disk is the guest's own; close prints a manual step for it.
- A core dump is written by the operating system, never by Knight, and a collector may keep one.
- A write made by a program Knight starts, such as Docker, OPA, gpgv, ssh-keygen or tmutil, is that program's.
- A write made inside a C extension is not seen: the journal files SQLite keeps beside a database, and the socket files
  a bind makes, `run/knightd.sock` and `run/control.sock`.
- Files the operator writes by hand and Knight only reads are not rows: `knight.toml`, `alerts.toml`, image waivers in
  `H/waivers/` and passkey attestation roots in `H/attestation-roots/`.

## A. Client content

### sealed-store-folders

- Where: `folders under H/engagements/<engagement>.noindex/, below the engagement's own folder`
- Holds: no content of its own: the owner-only folder levels a seal is written into, never the engagement's folder itself
- Cap: folders only; the files in them are bounded by their own rows
- Lifetime: destroyed at close with the sealed store; a seal after close is refused and makes nothing
- Written by: `src/knight/records.py` `_leaf`

### sealed-evidence

- Where: `H/engagements/<engagement>.noindex/evidence/<keyed name>, with .stream.*.part files beside it while a stream is written`
- Holds: tool output and standard error, framed members, the egress proxy's decrypted exchange log, ingested sensor alert files, the artifacts knight artifact add takes and the files knight artifact take brings in, OSINT detail, callback personal fields and filled process checks, which name the people interviewed, sealed to the engagement's key
- Cap: container.MAX_OUTPUT per call for tool output, and the profile's proxy max_log_bytes (egress.MAX_LOG_BYTES at most) for a proxied call's exchange log, which bounds the framed Q and A bytes but not the 5 bytes of framing the Handle keeps per chunk, so the sealed object can run a few KiB over it; no total
- Lifetime: destroyed at close with the sealed store
- Gap: method 5
- Written by: `src/knight/records.py` `store_evidence`, `src/knight/records.py` `store_stream`, `src/knight/records.py` `stage_stream`, `src/knight/records.py` `link_staged`

### sealed-run-records

- Where: `H/engagements/<engagement>.noindex/runs/<run id>/<stamp>-<tool>-<status>.json`
- Holds: the call, reasons, argument vector, parsed assets, what the nmap scripts printed (text of the target, in capped lines), pages, alerts, replay replies (a proxied replay from the bytes the proxy framed, parsed in the harness by egress_reply_v1, which the record names in reply_parser with reply_parser_sandbox none), injection points (sqlmap payloads included) and discovered paths, and detail that quotes tool output, sealed
- Cap: none
- Lifetime: destroyed at close with the sealed store
- Gap: method 5
- Written by: `src/knight/records.py` `write_run_record`

### osint-records

- Where: `H/engagements/<engagement>.noindex/osint/records/<time>-<source>.json`
- Holds: registry and search data about the client organization from public sources, person fields tokenised or dropped, sealed
- Cap: osint.OSINT_PARSE_ANSWER_BYTES per answer
- Lifetime: destroyed at close with the sealed store
- Written by: `src/knight/records.py` `write_osint_record`, `src/knight/osint.py` `engagement_dir`

### osint-raw-replies

- Where: `H/engagements/<engagement>.noindex/osint/raw/<keyed name>, only when the scope sets keep_raw`
- Holds: raw replies from public sources, sealed
- Cap: broker.MAX_REPLY per reply
- Lifetime: destroyed at close with the sealed store
- Written by: `src/knight/records.py` `keep_sealed`

### loot

- Where: `H/engagements/<engagement>.noindex/loot/<keyed name>`
- Holds: credentials moved out of parsed alerts and crawl pages: cookies, tokens, keys and passwords, sealed
- Cap: none
- Lifetime: destroyed at close with the loot store
- Gap: method 5
- Written by: `src/knight/records.py` `write_loot`

### sealed-plans

- Where: `H/engagements/<engagement>.noindex/plans/<plan hash>-<hex>.plan, and the owner-only folders on the way to it, to the tool keys and to the notebook`
- Holds: the recorded scope, the attack graph with service, product and version strings a target sent, and the advisor's raw reply, sealed
- Cap: none
- Lifetime: destroyed at close with the sealed store
- Gap: method 5
- Written by: `src/knight/records.py` `_open_folder`, `src/knight/records.py` `write_plan`

### notebook-slots

- Where: `H/engagements/<engagement>.noindex/notebook/<slot>.note, the slot a hash of the endpoint and objective ids, the signed endpoint entry and the objective text`
- Holds: the attacker model's last note for one endpoint and objective of a PyRIT call given the notebook, sealed
- Cap: records.NOTE_MAX characters per slot, one slot per endpoint entry and objective text the signed scope gives the ids
- Lifetime: every slot removed at close just before its engagement_closed entry, with a notebook_closed entry that counts them, with any staging or taken name a crash left, then the folder with the sealed store; taken by one rename, then opened and removed, when the tool's command line of the next call given the notebook on its endpoint and objective starts, before Docker has made a container, whose entry's note_in_sha256 and note_in_length name the note handed to the tool's command line when it starts, not a note a started tool is known to have read; a rename that fails leaves the slot as it was, and a taken note that does not open is lost, the entry saying note_in_dropped unreadable for either; filled again only when that call ended done: its note sealed to a staging name before its entry and moved onto the slot after it; a move that fails after the entry, which `knight run` prints beneath the call as unwritten, or a crash between the two, leaves the slot empty, the only cases where the entry names a note the slot does not hold; a notebook folder that cannot be opened refuses every take and every seal
- Written by: `src/knight/records.py` `_notebook_folder`, `src/knight/records.py` `stage_note`, `src/knight/records.py` `place_note`, `src/knight/records.py` `take_note`

### migrated-seals

- Where: `H/engagements/<engagement>.noindex, under the name of each kind a plaintext file from before sealing becomes`
- Holds: a plaintext evidence, run, facts or loot file of an older layout, sealed by knight evidence migrate
- Cap: none
- Lifetime: destroyed at close with the sealed store
- Gap: method 5
- Written by: `src/knight/records.py` `seal_plaintext`

### knightd-queue

- Where: `H/queue/queue.db`
- Holds: queued call documents sealed under a payload key, a keyed target alias, the deduplication key, state, class and cost
- Cap: admission.QUEUE_CAP unfinished rows per engagement
- Lifetime: a document is dropped when its call ends; close deletes the engagement's rows
- Written by: `src/knight/queuestore.py` `SqliteQueue._open_writer`, `src/knight/queuestore.py` `SqliteQueue._open_reader`

### gate-input

- Where: `temp: scope.json, input.json and tools.yaml in an owner-only folder: of the system temp folder for a call run in the foreground; under knightd, of the user's own temp folder on macOS, on disk, and of H/tmp elsewhere, on disk in the Knight home`
- Holds: the verified scope and one call with its targets and inputs, in plaintext, for the gate to read
- Cap: none
- Lifetime: removed when the gate answers; a kill or a power loss during the question leaves the files, and nothing sweeps them
- Gap: method 12; known-gaps: The gate's question is written in plaintext to a temporary folder
- Written by: `src/knight/gate.py` `_evaluate`

### parser-pipes

- Where: `not a file: a pipe to or from a parser child process`
- Holds: tool output on its way to the parser, or a parsed answer on its way back, kept nowhere
- Cap: nothing kept
- Lifetime: nothing kept
- Written by: `src/knight/sandbox.py` `_Child.feed`, `src/knight/osint.py` `_write_all`

### input-members

- Where: `H/inputs/<sha256>`
- Holds: files a call hands its tool by a sha256 input, such as a client's API definition or a replay body, named by their hash
- Cap: profile.MAX_INPUT_BYTES per file
- Lifetime: kept; nothing deletes them, and close does not reach them
- Gap: known-gaps: Input members are plaintext and outlive the engagement
- Written by: `src/knight/cli.py` `_input_add`

## B. Proof record

### audit-chain

- Where: `H/audit/<engagement>.jsonl`
- Holds: one hash-linked entry per event: targets, addresses, hashes, who approved what, and fixed words
- Cap: none
- Lifetime: kept after close, by design
- Gap: known-gaps: The audit chain names the evidence after the evidence is destroyed
- Written by: `src/knight/audit.py` `append`, `src/knight/audit.py` `_open_chain`, `src/knight/audit.py` `_write_entry`, `src/knight/audit.py` `repair`

### tools-chain

- Where: `H/tools/chain.jsonl`
- Holds: one hash-linked entry per tool install, with hashes and versions, and each distinct thing each release host's TLS links agreed, in tlsfacts' words
- Cap: none
- Lifetime: kept
- Written by: `src/knight/supply.py` `_tools_append`, `src/knight/supply.py` `_open_tools_chain`

### approvals-ledger

- Where: `H/approvals.db`
- Holds: each spent approval nonce, with the engagement, run id and time
- Cap: none
- Lifetime: kept; nothing deletes a row
- Gap: method 1
- Written by: `src/knight/approval.py` `Ledger.__init__`

### approval-files

- Where: `operator path, from knight approve --out`
- Holds: a signed approval for one call
- Cap: none
- Lifetime: kept by the operator; it stops counting when it expires
- Written by: `src/knight/cli.py` `_approve`

### scope-signatures

- Where: `operator path, beside the scope; a temp copy of the scope in a knight-sign- folder while it is signed`
- Holds: the scope's signature and its signed assertion
- Cap: none
- Lifetime: kept by the operator; the temp copy is removed when signing ends
- Written by: `src/knight/cli.py` `_sign_checked`, `src/knight/scope.py` `sign`

### scope-files

- Where: `operator path`
- Holds: the scope with an approver added, or the scope as it was when adding one fails
- Cap: none
- Lifetime: kept by the operator
- Written by: `src/knight/scope.py` `add_approver`, `src/knight/cli.py` `_approver_add`

### authorization-summary

- Where: `operator path, from --summary-out`
- Holds: the summary of a recorded proof of authorization
- Cap: none
- Lifetime: kept by the operator
- Written by: `src/knight/cli.py` `_authorize_record`

### report-signatures

- Where: `H/reports/<engagement>/<report>.sig.json, beside each tier`
- Holds: the tester's signature over one rendered tier
- Cap: none
- Lifetime: kept after close, as the reports are
- Written by: `src/knight/report.py` `sign`

## C. Deliverables

### reports

- Where: `H/reports/<engagement>/at<head>-<tier>-<hex>.md`
- Holds: rendered reports; the full tier holds targets, addresses, ports and excerpts a target wrote
- Cap: none
- Lifetime: kept after close; no code deletes them
- Gap: method 3
- Written by: `src/knight/records.py` `write_report`

### report-copies

- Where: `operator path, from knight report render -o`
- Holds: a copy of each rendered tier
- Cap: none
- Lifetime: kept by the operator; close cannot reach it
- Gap: method 11
- Written by: `src/knight/report.py` `write`

### sarif-file

- Where: `operator path, outside the Knight home (ci.artifact_refusal)`
- Holds: rule ids, fixed messages, the finding's target and cut path, and hashes; ci.write_bytes, its writer, also writes the activity log, the ATT&CK Navigator layer and the coverage map (rows activity-log-csv, navigator-layer and coverage-map)
- Cap: none
- Lifetime: kept by the operator; close cannot reach it
- Gap: method 11
- Written by: `src/knight/ci.py` `write_bytes`

### activity-log-csv

- Where: `operator path, outside the Knight home, from knight audit attempts --format csv --out`
- Holds: one row per call entry of the verified audit chain up to the pinned entry: time, lane, tool, profile, target, resolved and source address, technique ids, status, failure class, verdict and cloud subject, in plaintext
- Cap: none
- Lifetime: kept by the operator; close cannot reach it
- Gap: method 11
- Written by: `src/knight/cli.py` `_audit_attempts_csv`

### navigator-layer

- Where: `operator path, outside the Knight home, from knight joust navigator --out`
- Holds: an ATT&CK Navigator layer: one technique per id the steps name, colored by its least detected status; no host, address or engagement id
- Cap: none
- Lifetime: kept by the operator; close cannot reach it
- Gap: method 11
- Written by: `src/knight/cli.py` `_joust_navigator`

### coverage-map

- Where: `operator path, outside the Knight home, from knight report coverage --out`
- Holds: the scope's targets, the addresses, ports and service names Knight met, the tools that ran, counts of findings and section 7's lines, in plaintext; the sanitized tier holds a handle for each target and no address, port or service
- Cap: none
- Lifetime: kept by the operator; close cannot reach it
- Gap: method 11
- Written by: `src/knight/cli.py` `_report_coverage`

### calls-out

- Where: `operator path, from knight plan --calls-out`
- Holds: the calls a plan proposes, with their targets, in plaintext
- Cap: none
- Lifetime: kept by the operator; close cannot reach it
- Gap: method 11
- Written by: `src/knight/cli.py` `_plan`

### campaign-calls

- Where: `H/campaign/<engagement>/<loop id>/, owner-only: the turn calls files the campaign loop hands its plan and run children`
- Holds: the calls a turn's plan proposes, with their targets, in plaintext, and those of the ranks the turn reserved
- Cap: none
- Lifetime: each file removed once its turn end is written, the folder when the loop stops; a turn whose end could not be written leaves its files and the folder for the operator to see
- Gap: method 11
- Written by: `src/knight/campaign.py` `Supervisor.start`, `src/knight/campaign.py` `Supervisor.run_step`

### demo-output

- Where: `operator path, the knight demo output folder, and work copies in the demo's temp home`
- Holds: both tiers of the demo report, their signatures and metrics.json, from the recorded lab engagement
- Cap: none
- Lifetime: kept by the operator; the temp home is removed when the demo ends
- Gap: method 1
- Written by: `src/knight/demo.py` `_replay`

## D. Operations and debug

### knightd-log

- Where: `H/run/knightd.log`
- Holds: warnings, one refusal detail line per refusal that can quote a line of a file the client named, hold names and stack dumps
- Cap: none
- Lifetime: kept after close
- Gap: method 4
- Written by: `src/knight/cli.py` `_start_knightd`

### event-logs

- Where: `H/events/knightd.jsonl and H/events/engagements/<engagement>/ events.jsonl, audit.jsonl and audit.cursor, each with one .1 file`
- Holds: events in closed-list words, fixed-form ids and hashes, and real engagement ids
- Cap: eventlog.MAX_FILE_BYTES per file, then one rotation
- Lifetime: kept after close; rotation drops the older half
- Gap: known-gaps: An event log is cut by size and outlives its engagement
- Written by: `src/knight/eventlog.py` `_folder`, `src/knight/eventlog.py` `_append`, `src/knight/eventlog.py` `_set_cursor`

### sched-journal

- Where: `H/queue/sched/<hash>.block and <hash>.frame`
- Holds: compressed scheduling snapshots: ordinals and call ids
- Cap: none
- Lifetime: kept; nothing purges it
- Gap: known-gaps: The scheduler journal is plaintext and never purged
- Written by: `src/knight/schedjournal.py` `Journal.__init__`, `src/knight/schedjournal.py` `Journal._put`

### halt-file

- Where: `H/halt/<engagement>.json, and H/halt/.<engagement>.json.lifting while a resume compares it`
- Holds: the halt's reason, who halted and when
- Cap: fixed fields and the operator's reason
- Lifetime: removed by a signed resume
- Written by: `src/knight/audit.py` `halt`, `src/knight/audit.py` `_lift_file`, `src/knight/audit.py` `_stand_again`

### closed-marker

- Where: `H/closed/<engagement>`
- Holds: the engagement id and that it is closed
- Cap: fixed fields
- Lifetime: kept, so a closed engagement stays halted
- Gap: method 1
- Written by: `src/knight/close.py` `_mark`

### pause-flag

- Where: `H/pause/<engagement>.json`
- Holds: the pause, who set it and why
- Cap: control.FLAG_MAX
- Lifetime: kept after close
- Gap: known-gaps: Close purges the queue rows and leaves knightd's other files
- Written by: `src/knight/control.py` `write_pause`

### lane-flag

- Where: `H/lanestop/<engagement>.json`
- Holds: the lanes stopped for an engagement
- Cap: control.FLAG_MAX
- Lifetime: kept after close
- Gap: known-gaps: Close purges the queue rows and leaves knightd's other files
- Written by: `src/knight/control.py` `write_lanes`

### call-leases

- Where: `H/leases/<engagement>/<call id>`
- Holds: the process that holds a call
- Cap: fixed fields
- Lifetime: removed when the call returns; one a killed process left, by the call's next attempt, by reconcile's orphan pass or by close
- Written by: `src/knight/reconcile.py` `_take`, `src/knight/reconcile.py` `lease`, `src/knight/reconcile.py` `try_lease`

### campaign-loop-lock

- Where: `H/leases/<engagement>/loop`
- Holds: the process id and loop id of the supervisor that took the engagement's loop lock; after it is killed outright a child it started may still hold the lock under that id
- Cap: fixed fields
- Lifetime: overwritten by the next loop that takes the lock and never removed, so a file replaced under a held lock is seen
- Written by: `src/knight/campaign.py` `LoopLock.take`

### knightd-pid

- Where: `H/run/knightd.pid, in the owner-only run folder`
- Holds: knightd's pid and start time, and the file's own device and inode numbers, under its lock
- Cap: fixed fields
- Lifetime: emptied when knightd lets the lock go
- Written by: `src/knight/knightd.py` `run_dir`, `src/knight/knightd.py` `lock`, `src/knight/knightd.py` `Lock.release`

### knightd-tmp

- Where: `H/tmp`
- Holds: knightd's temporary folder where the user's own one cannot be had, on every system but macOS; the gate's question (row gate-input) lands here for each call knightd runs
- Cap: none
- Lifetime: the folder stays; what is put in it is removed by what put it there
- Gap: method 1
- Written by: `src/knight/knightd.py` `_tmpdir`

### inflight-records

- Where: `H/run/inflight/<call id>.json`
- Holds: the stage of each running call, in fixed labels
- Cap: observe.MAX_BYTES
- Lifetime: removed when the call's block ends
- Written by: `src/knight/observe.py` `folder`, `src/knight/observe.py` `_write`

### pump-record

- Where: `H/run/pump.json`
- Holds: the pump's pid and stop time
- Cap: observe.MAX_BYTES
- Lifetime: replaced on each stop
- Written by: `src/knight/observe.py` `pump_stopped`

### heartbeat

- Where: `H/run/heartbeat.json`
- Holds: knightd's pid and last beat
- Cap: observe.MAX_BYTES
- Lifetime: replaced on each beat
- Written by: `src/knight/observe.py` `heartbeat`

### chain-locks

- Where: `H/run/locks/<engagement>.json`
- Holds: the holder of an engagement's chain lock, by pid
- Cap: observe.MAX_BYTES
- Lifetime: replaced by the next holder
- Written by: `src/knight/observe.py` `hold_chain`

### deadman-state

- Where: `H/run/deadman.json`
- Holds: the dead man's switch state, pid and start time, and what the last ping's TLS link agreed in tlsfacts' words
- Cap: deadman.MAX_BYTES
- Lifetime: replaced on each change
- Written by: `src/knight/deadman.py` `record_state`

### osint-source-locks

- Where: `H/osint-locks/<tool>.lock`
- Holds: the time of the last question sent to one source
- Cap: fixed fields
- Lifetime: kept, one per source
- Gap: method 1
- Written by: `src/knight/osint.py` `source_lock`, `src/knight/osint.py` `SourceLock.sent`

### passkey-counters

- Where: `H/passkey-counters.json`
- Holds: the signature counter of each passkey
- Cap: none
- Lifetime: kept; nothing deletes it
- Gap: method 1
- Written by: `src/knight/passkey.py` `note_counter`

### tool-locks

- Where: `H/tools/lock.json, manifest.json and install.json`
- Holds: the machine lock, the built tools' manifest and the install record; a manifest row also holds each distinct thing each release host's TLS links agreed (at most 8), in tlsfacts' words
- Cap: supply.MAX_MACHINE_LOCK
- Lifetime: replaced on each install; install.json goes once the tools chain holds the row
- Written by: `src/knight/supply.py` `write_machine_lock`, `src/knight/supply.py` `_write_files`, `src/knight/supply.py` `_record`, `src/knight/supply.py` `_restore`

### tool-artifacts

- Where: `H/tools/artifacts/<sha256>`
- Holds: verified tool downloads, named by their hash
- Cap: supply.MAX_ARTIFACT per file
- Lifetime: kept; nothing deletes them
- Gap: method 1
- Written by: `src/knight/supply.py` `_verified`, `src/knight/supply.py` `_download_file`, `src/knight/supply.py` `fetch.owner_only`

### install-lock

- Where: `H/tools/install.lock`
- Holds: nothing; it is a lock
- Cap: empty
- Lifetime: left in place, empty
- Written by: `src/knight/supply.py` `_open_install_lock`

### opa-binary

- Where: `H/bin/opa-<version>`
- Holds: the pinned OPA release
- Cap: opa.MAX_BINARY
- Lifetime: kept; nothing deletes it
- Gap: method 1
- Written by: `src/knight/opa.py` `install`

### grype-and-scans

- Where: `H/tools/grype-<version>/ and H/freshness/<hex>.json`
- Holds: the pinned Grype archive and binary, and each image's newest scan
- Cap: imagescan.MAX_ARCHIVE
- Lifetime: kept; a scan replaces the last one of its image
- Gap: method 1
- Written by: `src/knight/imagescan.py` `_write`

### grype-home

- Where: `H/grype/: db/ and one run-<random>/ folder per Grype run`
- Holds: Grype's vulnerability database, which Grype fetches and updates itself, and each run's empty working folder, HOME, temporary folder and the config Knight writes
- Cap: none
- Lifetime: kept: the database stays for the next scan; each run folder is removed when its run ends
- Gap: method 1
- Written by: `src/knight/imagescan.py` `scanner_home`

### build-contexts

- Where: `temp: knight-build-, knight-bake-, knight-lab- and knight-scan- folders, and the build context a caller names`
- Holds: copies of the image build folders, their tool.lock and verified artifacts, and for an installed Knight the lab's folder for one docker compose call
- Cap: supply.MAX_ARTIFACT per artifact
- Lifetime: removed when the build, the scan or the docker compose call ends
- Written by: `src/knight/images.py` `stage_wrapper`, `src/knight/images.py` `_build`, `src/knight/images.py` `_place_artifacts`, `src/knight/packed.py` `copy`, `src/knight/packed.py` `write`, `src/knight/packed.py` `scratch`, `src/knight/imagescan.py` `scan`, `src/knight/supply.py` `stage`, `src/knight/supply.py` `stage.fresh`

### gpgv-temp

- Where: `temp: a knight-gpgv- folder`
- Holds: a pinned keyring and a detached signature, or a signed hash list and its text, for gpgv
- Cap: supply.MAX_ARTIFACT
- Lifetime: removed when the check ends
- Written by: `src/knight/supply.py` `verify_openpgp`, `src/knight/supply.py` `verify_openpgp_list`

### ssh-verify-temp

- Where: `temp: a folder of the system temp folder`
- Holds: an allowed signers file of public keys for ssh-keygen
- Cap: fixed fields
- Lifetime: removed when the check ends
- Written by: `src/knight/authorize.py` `ssh_verify`

### doctor-gate-tests

- Where: `temp: a folder of the system temp folder`
- Holds: what the gate's own tests need while knight doctor runs them
- Cap: fixed fields
- Lifetime: removed when the tests end
- Written by: `src/knight/doctor.py` `gate_tests`

### docker-config-temp

- Where: `temp: a knight-re-docker- folder`
- Holds: a docker client config with one placeholder auth entry and no credential
- Cap: fixed fields
- Lifetime: removed when the process exits
- Written by: `src/knight/confine.py` `_empty_docker_config`

### egress-trust-temp

- Where: `temp: a knight-egress-trust- folder`
- Holds: a proxied call's trust file: its signing authority's public certificate alone, mounted read-only into the tool's container
- Cap: one certificate, checked before it is written
- Lifetime: removed when the call ends
- Written by: `src/knight/container.py` `Docker._run`, `src/knight/container.py` `trust_file`

### lab-bundle-temp

- Where: `temp: a knight-lab-bundle- folder`
- Holds: a lab call's bundle file: the pinned Mozilla bundle byte for byte, then the lab authority's public certificate, 0444, mounted read-only over the tool image's pinned bundle on the lab network alone
- Cap: the pinned bundle and one certificate, checked before it is written
- Lifetime: removed when the call ends
- Written by: `src/knight/container.py` `bundle_mount`, `src/knight/container.py` `bundle_file`

### falco-alerts-temp

- Where: `temp: a knight-falco- folder, then the path lab.alerts is given, written owner only`
- Holds: the lab's Falco alert file, copied out of its container: one record for each TCP connection a server on the lanes daemon's kernel accepted on a port its five rules watch, 3000 (Juice Shop), 22 (the emulate host's and the Docker host's own SSH server's among them), 3301 and 3302 (the two Grafanas) and 4369, 9100 and 5984 (CouchDB), with both addresses and the port, in plaintext
- Cap: none on the temp copy, which docker compose cp writes whole before its size is checked; then parse.FALCO_MAX_INPUT at the given path
- Lifetime: the temp folder is removed when the copy ends; the copy at the given path is the caller's to remove
- Gap: known-gaps: The lab's Falco alert file lands whole before its size is checked
- Written by: `src/knight/lab.py` `alerts`

### sandbox-canaries

- Where: `temp: knight-canary- folders, and the one that holds the self test's path socket in /tmp`
- Holds: canary files and an application bundle the parser sandbox self test must not reach
- Cap: fixed fields
- Lifetime: removed when the self test ends
- Written by: `src/knight/sandbox.py` `_bundle`, `src/knight/sandbox.py` `_selftest`, `src/knight/parserchild.py` `_write`

### demo-home

- Where: `temp: a knight-demo- folder, the demo's own Knight home`
- Holds: a copy of the recorded lab engagement, its settings and work copies
- Cap: demo.MAX_BYTES
- Lifetime: removed when the demo ends
- Written by: `src/knight/demo.py` `_copy`, `src/knight/demo.py` `run`

### knight-net-stamps

- Where: `H/knight-net/daemon-<daemon id>.json, one per knight-net daemon a call has used, and H/knight-net/lab-subnets-<generation>.json, the lab subnets knight lab up --net pinned; an older Knight also wrote H/knight-net/generation-<generation>.spent and .touched here, which are still read and no longer written`
- Holds: the engagement knight-net's daemon serves, and whether it is spent and the first reason it was spent for; for a lab pin, the subnets as a sorted JSON list
- Cap: run.NET_STAMP_MAX
- Lifetime: kept: a recreate of knight-net gives a new daemon id, a new generation and a new stamp, and nothing removes the old one
- Gap: method 1
- Written by: `src/knight/run.py` `bind_net_stamp`, `src/knight/run.py` `mark_net_spent`, `src/knight/run.py` `pin_net_lab_subnets`

### knight-net-shared

- Where: `~/.knight/knight-net/ whatever KNIGHT_HOME names (paths.net_shared_dir), beside the generation sandbox/vm/knight-net.sh create writes: generation-<generation>.spent, written once, when an exploit class call is about to open a route off the lab, when a call may still run, and when confinement rows failed; generation-<generation>.touched, one line appended per off-lab route about to open on that generation; generation-<generation>.engagement, the engagement the generation first served; and route.lock, the one route lock; the folder itself is held owner-only (daemons.net_shared_private)`
- Holds: for a spent mark, the first reason; for a touched mark, one line per route naming its call; for the engagement mark, one engagement id; the route lock holds nothing
- Cap: run.NET_STAMP_MAX for what is read; the touched mark has no bound on what is appended, one line per off-lab route, and a mark too long to read whole is never a call's own
- Lifetime: kept: a recreate of knight-net gives a new generation, and nothing removes the old generation's marks; the route lock is kept and held only while a route is open
- Gap: method 1
- Written by: `src/knight/run.py` `mark_generation_spent`, `src/knight/run.py` `mark_generation_touched`, `src/knight/run.py` `bind_net_generation`, `src/knight/daemons.py` `route_lock`, `src/knight/daemons.py` `net_shared_private`

### knight-re-stamps

- Where: `H/knight-re/served.<generation>.json, one per knight-re instance a call has used, always under the default H, whatever KNIGHT_HOME names`
- Holds: the engagement the instance serves, its daemon's id, and whether it is spent and the first reason it was spent for
- Cap: vmstamp.STAMP_MAX
- Lifetime: kept: a recreate of knight-re gives a new generation and a new stamp, and nothing removes the old one
- Gap: method 1
- Written by: `src/knight/vmstamp.py` `bind`, `src/knight/vmstamp.py` `mark_spent`

### vm-image-export

- Where: `operator path: the folder knight net images export or knight re images export names, by default knight-net-images or knight-re-images beside LIMA_HOME`
- Holds: one docker save tar of each image knight-net or knight-re runs, and the manifest the VM wrapper's load checks them against
- Cap: none
- Lifetime: kept: each export replaces the tars it saves and then the manifest
- Gap: method 1
- Written by: `src/knight/images.py` `_export_images`

### read-only-opens

- Where: `not a write: reads a file through os.open flags held in a name, which the check counts as a write`
- Holds: nothing written; each site only reads
- Cap: nothing written
- Lifetime: nothing written
- Written by: `src/knight/admission.py` `file_problem`, `src/knight/artifacts.py` `read_file`, `src/knight/control.py` `_flag_bytes`, `src/knight/deadman.py` `read_state`, `src/knight/eventlog.py` `_cursor`, `src/knight/eventlog.py` `behind`, `src/knight/eventlog.py` `export_chain`, `src/knight/observe.py` `_read_one`, `src/knight/observe.py` `_read_record`, `src/knight/run.py` `_read_mark`, `src/knight/run.py` `read_net_stamp`, `src/knight/schedjournal.py` `_unpacked`, `src/knight/trust.py` `_read`, `src/knight/vmstamp.py` `_read`

### not-a-file

- Where: `not a file: the null device, or a parser sandbox session`
- Holds: nothing kept
- Cap: nothing kept
- Lifetime: nothing kept
- Written by: `src/knight/cli.py` `_quiet_stdout`, `src/knight/modelpipe.py` `decoded`, `src/knight/counting.py` `_read`, `src/knight/parserchild.py` `canary_shut_in`, `src/knight/reader.py` `decoded`, `src/knight/sandbox.py` `parse`

### bundle-witness-temp

- Where: `temp: a folder of the system temp folder`
- Holds: an allowed signers file with the client's public key line, and a copy of the client's signature over a bundle's manifest, for ssh-keygen
- Cap: fixed fields, and the 64 KiB a witness file may hold
- Lifetime: removed when the check ends
- Written by: `src/knight/bundle.py` `_ssh_verify`

### seccomp-copy

- Where: `H/seccomp/<SHA-256>.json, in an owner-only seccomp folder of this user`
- Holds: the bytes of the seccomp profile a profile names (a repository file under sandbox/seccomp/), copied so Docker reads them for an exploit class call; no client content
- Cap: one file per distinct seccomp profile; the repository holds a fixed, small set
- Lifetime: a checked copy made before each exploit class call and read by Docker; reused and overwritten, not destroyed at close
- Written by: `src/knight/container.py` `_seccomp_copy`

### emit-calls-files

- Where: `the folder knight verify --emit-calls names, one file per replay call (the group lowest finding id and the ordinal)`
- Holds: the replay calls of exploit-source groups and the fresh audience run of an mcp-fuzz audience finding, each the call inputs and its argument hash, for knight approve --call; no client content, no evidence and no secret
- Cap: three files per exploit-source finding group, one per audience finding group
- Lifetime: the operator's, in a folder the operator names outside the Knight home; Knight makes them and never removes them
- Written by: `src/knight/verifier.py` `emit_calls`

## E. Keys and secrets

### lab-tls-pair

- Where: `key.pem and cert.pem, 0400, in the Docker volume knight-lab-tls (lab.TLS_VOLUME_NAME), a folder on the lanes daemon host's disk that the tls-pair filler writes from the pipe _start_tls gives it; and H/lab-tls/cert.pem, in an owner-only folder`
- Holds: the lab TLS responder's private key and self-signed certificate, made at knight lab up --tls; the Knight home holds the certificate alone, never the key
- Cap: lab.TLS_CERT_MAX for the host copy; lab/lure/server.py PAIR_MAX for the pair
- Lifetime: removed by knight lab down, and by a knight lab up --tls whose filler or responder fails (lab._drop_tls); replaced at each knight lab up --tls
- Written by: `src/knight/lab.py` `_start_tls`

### lab-https-pairs

- Where: `key.pem and cert.pem, 0400, in a folder per pair of the Docker volume knight-lab-https (lab.HTTPS_VOLUME_NAME), a folder on the lanes daemon host's disk that the https-pair filler writes from the pipe _start_https gives it; and H/lab-tls/authority.pem, in an owner-only folder`
- Holds: the private keys and certificates of the lab's https leaves (ledgerline, reports, the assistant, idp, the gRPC server, tlsbad's cases and the staging edge's three), made at knight lab up --https under a lab authority whose own key is dropped once they are signed; the Knight home holds the authority's certificate alone, never a key
- Cap: lab.TLS_CERT_MAX for the host copy; lab/lure/server.py HTTPS_PAIRS_MAX for the pairs
- Lifetime: removed by knight lab down, and by a knight lab up --https whose filler or services fail (lab._drop_https); replaced at each knight lab up --https
- Written by: `src/knight/lab.py` `_start_https`

### lab-emulate-keys

- Where: `ssh_host_ed25519_key and authorized_keys, 0600, in the Docker volume knight-lab-emulate (lab.EMULATE_VOLUME_NAME), a folder on the lanes daemon host's disk that the emulate-keys filler writes from the pipe _start_emulate gives it; and H/lab-emulate/id_ed25519 and host_ed25519.pub, 0600, in an owner-only folder`
- Holds: the lab emulate host's Ed25519 host key and the one authorized key line, made at knight lab up --emulate or a live test's lab.up(emulate=True), and the client's private key that line lets in with the host's public key line; lab keys only, for a test host that lets in no other key
- Cap: one Ed25519 key in OpenSSH form and one key line each; lab/emulate-host/keys.sh reads 4096 bytes at most
- Lifetime: removed by knight lab down --emulate (lab.stop_emulate) and by knight lab down, and by a start whose filler or host fails or is interrupted (lab._drop_emulate); replaced at each start
- Written by: `src/knight/lab.py` `_start_emulate`

### kek-file

- Where: `H/kek.file`
- Holds: the key that wraps each engagement's root under file custody
- Cap: 32 bytes
- Lifetime: kept at close; only knight ci removes its own
- Gap: method 6
- Written by: `src/knight/keystore.py` `_create_whole`, `src/knight/keystore.py` `FileCustody._kek`

### engagement-keys

- Where: `H/engagements/<engagement>.noindex/keys/root.wrapped and writer.json`
- Holds: the wrapped root of the engagement and the writer card
- Cap: fixed size
- Lifetime: destroyed at close
- Written by: `src/knight/keystore.py` `create`, `src/knight/keystore.py` `create.install`

### engagement-keys-set-aside

- Where: `H/engagements/<engagement>.noindex/keys/root.wrapped.set-aside-<time> and writer.json.set-aside-<time>`
- Holds: the key files a creation cut short left, moved aside under a dated name before a new key is made
- Cap: fixed size
- Lifetime: destroyed at close
- Written by: `src/knight/keystore.py` `_set_aside`, `src/knight/keystore.py` `create.clear`

### demo-keys

- Where: `H/engagements/<engagement>.noindex/keys/ in the demo's temp home`
- Holds: the demo engagement's wrapped root and writer card, from a public seed
- Cap: fixed size
- Lifetime: removed with the demo's temp home
- Written by: `src/knight/demo.py` `make_keys`

### tool-keys

- Where: `H/engagements/<engagement>.noindex/toolkeys/<source>.key`
- Holds: a source's API key, a test account's password, a cloud provider's token, an agent server's token or a credential an AI endpoint returned, sealed under a key the writer card in the same store gives, so a copy of the store opens it without the passphrase
- Cap: fixed size
- Lifetime: destroyed at close; replaced by the next key of the source
- Written by: `src/knight/records.py` `_tool_key_folder`, `src/knight/records.py` `write_tool_key`

### operator-token

- Where: `H/run/operator.token`
- Holds: knightd's operator token
- Cap: tokens.TOKEN_BYTES
- Lifetime: replaced each epoch; removed when knightd stops
- Written by: `src/knight/tokens.py` `Tokens.__init__`

### operator-signing-keys

- Where: `operator path`
- Holds: the signer pair with no passphrase, an Ed25519 and an ML-DSA-65 private key in one file, and its two public keys in another
- Cap: fixed size
- Lifetime: kept by the operator; no Knight command removes it, and close does not reach it
- Written by: `src/knight/scope.py` `generate_key`, `src/knight/scope.py` `_replace`

### approvers-pin

- Where: `H/approvers.pin`
- Holds: the credential ids, public keys and names of the approvers Knight trusts
- Cap: none
- Lifetime: kept across engagements; close does not reach it, and it holds no secret
- Written by: `src/knight/passkey.py` `write_pin`

### broker-key-frame

- Where: `not a file: the standard input pipe of the broker, the workflow relay or a tool`
- Holds: one API key, or a signed-in workflow call's own key for its relay, in one frame, zeroed after
- Cap: nothing kept
- Lifetime: nothing kept
- Written by: `src/knight/broker.py` `write_frame`, `src/knight/relaycall.py` `_write_key`

## F. Leaves the machine

### deadman-ping

- Where: `not a file: the owner's receiver URL in alerts.toml`
- Holds: a fixed alive or end body
- Cap: fixed fields
- Lifetime: nothing kept
- Written by: `src/knight/deadman.py` `https_sender.send`

### doh-queries

- Where: `not a file: public resolvers over HTTPS`
- Holds: owner-proof names and target names to resolve
- Cap: nothing kept
- Lifetime: nothing kept
- Written by: `src/knight/doh.py` `_request`

### tool-downloads

- Where: `not a file: the pinned hosts of each tool, OPA and Grype`
- Holds: requests for pinned release files
- Cap: nothing kept
- Lifetime: nothing kept
- Written by: `src/knight/supply.py` `_open`

### engagement-bundle

- Where: `the folder knight bundle export --out names, new or empty, outside the Knight home, handed to the client`
- Holds: the engagement's whole audit chain (every target, address and refusal reason), the signed scope and its canonical bytes, the full tier and its signature file, the notes, the operator's public key, the checker, a page on how to run it, the manifest and the operator's signature over it, and later the client's signature over the manifest and the client's public key line
- Cap: the checker's caps: 64 MiB for the chain, 4 MiB for each other file, 64 files
- Lifetime: kept by the operator and the client; Knight reads it again only in knight bundle witness, which reads manifest.json and adds witness/, and runs Knight's own checker on it in each of the two commands, never the copy in it; it never removes it
- Written by: `src/knight/bundle.py` `write`, `src/knight/bundle.py` `witness`
