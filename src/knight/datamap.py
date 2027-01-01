"""The data map: one row for each kind of file Knight writes, with its class, where it lives, what it holds, what
bounds it and how it ends.

This module is data only. It reads and writes nothing. scripts/check_repo.py `check_data_map` reads it from its source,
without importing it, and fails when a write site in src/knight is in no row, is in two rows, or a row names a site
that no longer writes. scripts/make_data_map.py prints docs/data-map.md from it.

A write site is a function, named by its module and its qualified name (`Class.method`, `outer.inner`), or `<module>`
for code at the top of a module, that calls one of the writes the check knows. A function that writes two kinds of
file is listed once, in the row for the file that matters most, and the other file is named in that row's `holds`.

Each field of a row is a literal, so the check can read it from the source:

- `id`: a short fixed name.
- `cls`: the class, one of the keys of CLASSES.
- `where`: the path shape, with H for the Knight home, or `operator path`, `temp` or `not a file`.
- `holds`: one plain line on what is in it.
- `cap`: the constant that bounds it, by module and name, or `none`.
- `lifetime`: how it ends: a close step, rotation, a removal, or `kept`.
- `gap`: required when the class is A, C or D and `cap` is `none` or `lifetime` starts with `kept`: the gap of the data
  method it falls under, as `method N`, or the docs/engineering/known-gaps.md entry that names it.
- `sites`: the (module, function) pairs that write it.
"""

from dataclasses import dataclass

CLASSES = {
    "A": "Client content",
    "B": "Proof record",
    "C": "Deliverables",
    "D": "Operations and debug",
    "E": "Keys and secrets",
    "F": "Leaves the machine",
}


@dataclass(frozen=True, kw_only=True)
class Row:
    id: str
    cls: str
    where: str
    holds: str
    cap: str
    lifetime: str
    gap: str = ""
    sites: tuple[tuple[str, str], ...]


ROWS: tuple[Row, ...] = (
    Row(
        id='sealed-store-folders',
        cls='A',
        where="folders under H/engagements/<engagement>.noindex/, below the engagement's own folder",
        holds="no content of its own: the owner-only folder levels a seal is written into, never the engagement's folder itself",
        cap='folders only; the files in them are bounded by their own rows',
        lifetime='destroyed at close with the sealed store; a seal after close is refused and makes nothing',
        gap='',
        sites=(
            ('src/knight/records.py', '_leaf'),
        ),
    ),
    Row(
        id='sealed-evidence',
        cls='A',
        where='H/engagements/<engagement>.noindex/evidence/<keyed name>, with .stream.*.part files beside it while a stream is written',
        holds="tool output and standard error, framed members, the egress proxy's decrypted exchange log, ingested sensor alert files, the artifacts knight artifact add takes and the files knight artifact take brings in, OSINT detail, callback personal fields and filled process checks, which name the people interviewed, sealed to the engagement's key",
        cap="container.MAX_OUTPUT per call for tool output, and the profile's proxy max_log_bytes (egress.MAX_LOG_BYTES at most) for a proxied call's exchange log, which bounds the framed Q and A bytes but not the 5 bytes of framing the Handle keeps per chunk, so the sealed object can run a few KiB over it; no total",
        lifetime='destroyed at close with the sealed store',
        gap='method 5',
        sites=(
            ('src/knight/records.py', 'store_evidence'),
            ('src/knight/records.py', 'store_stream'),
            ('src/knight/records.py', 'stage_stream'),
            ('src/knight/records.py', 'link_staged'),
        ),
    ),
    Row(
        id='sealed-run-records',
        cls='A',
        where='H/engagements/<engagement>.noindex/runs/<run id>/<stamp>-<tool>-<status>.json',
        holds='the call, reasons, argument vector, parsed assets, what the nmap scripts printed (text of the target, in capped lines), pages, alerts, replay replies (a proxied replay from the bytes the proxy framed, parsed in the harness by egress_reply_v1, which the record names in reply_parser with reply_parser_sandbox none), injection points (sqlmap payloads included) and discovered paths, and detail that quotes tool output, sealed',
        cap='none',
        lifetime='destroyed at close with the sealed store',
        gap='method 5',
        sites=(
            ('src/knight/records.py', 'write_run_record'),
        ),
    ),
    Row(
        id='osint-records',
        cls='A',
        where='H/engagements/<engagement>.noindex/osint/records/<time>-<source>.json',
        holds='registry and search data about the client organization from public sources, person fields tokenised or dropped, sealed',
        cap='osint.OSINT_PARSE_ANSWER_BYTES per answer',
        lifetime='destroyed at close with the sealed store',
        sites=(
            ('src/knight/records.py', 'write_osint_record'),
            ('src/knight/osint.py', 'engagement_dir'),
        ),
    ),
    Row(
        id='osint-raw-replies',
        cls='A',
        where='H/engagements/<engagement>.noindex/osint/raw/<keyed name>, only when the scope sets keep_raw',
        holds='raw replies from public sources, sealed',
        cap='broker.MAX_REPLY per reply',
        lifetime='destroyed at close with the sealed store',
        sites=(
            ('src/knight/records.py', 'keep_sealed'),
        ),
    ),
    Row(
        id='loot',
        cls='A',
        where='H/engagements/<engagement>.noindex/loot/<keyed name>',
        holds='credentials moved out of parsed alerts and crawl pages: cookies, tokens, keys and passwords, sealed',
        cap='none',
        lifetime='destroyed at close with the loot store',
        gap='method 5',
        sites=(
            ('src/knight/records.py', 'write_loot'),
        ),
    ),
    Row(
        id='sealed-plans',
        cls='A',
        where='H/engagements/<engagement>.noindex/plans/<plan hash>-<hex>.plan, and the owner-only folders on the way to it, to the tool keys and to the notebook',
        holds="the recorded scope, the attack graph with service, product and version strings a target sent, and the advisor's raw reply, sealed",
        cap='none',
        lifetime='destroyed at close with the sealed store',
        gap='method 5',
        sites=(
            ('src/knight/records.py', '_open_folder'),
            ('src/knight/records.py', 'write_plan'),
        ),
    ),
    Row(
        id='notebook-slots',
        cls='A',
        where='H/engagements/<engagement>.noindex/notebook/<slot>.note, the slot a hash of the endpoint and objective ids, '
              'the signed endpoint entry and the objective text',
        holds="the attacker model's last note for one endpoint and objective of a PyRIT call given the notebook, sealed",
        cap='records.NOTE_MAX characters per slot, one slot per endpoint entry and objective text the signed scope gives the ids',
        lifetime=("every slot removed at close just before its engagement_closed entry, with a notebook_closed entry that "
                  "counts them, with any staging or taken name a crash left, then the folder with the sealed store; taken "
                  "by one rename, then opened and removed, when the tool's command line of the next call given the "
                  "notebook on its endpoint and objective starts, before Docker has made a container, whose entry's "
                  "note_in_sha256 and note_in_length name the note handed to the tool's command line when it starts, not "
                  "a note a started tool is known to have read; a rename that fails leaves the slot as it was, and a taken note that does not open is lost, "
                  "the entry saying note_in_dropped unreadable for either; filled again only when that call ended done: "
                  "its note sealed to a staging name before its entry and moved onto the slot after it; a move that fails "
                  "after the entry, which `knight run` prints beneath the call as unwritten, or a crash between the two, "
                  "leaves the slot empty, the only cases where the entry names a note the slot does not hold; a notebook "
                  "folder that cannot be opened refuses every take and every seal"),
        sites=(
            ('src/knight/records.py', '_notebook_folder'),
            ('src/knight/records.py', 'stage_note'),
            ('src/knight/records.py', 'place_note'),
            ('src/knight/records.py', 'take_note'),
        ),
    ),
    Row(
        id='migrated-seals',
        cls='A',
        where='H/engagements/<engagement>.noindex, under the name of each kind a plaintext file from before sealing becomes',
        holds='a plaintext evidence, run, facts or loot file of an older layout, sealed by knight evidence migrate',
        cap='none',
        lifetime='destroyed at close with the sealed store',
        gap='method 5',
        sites=(
            ('src/knight/records.py', 'seal_plaintext'),
        ),
    ),
    Row(
        id='knightd-queue',
        cls='A',
        where='H/queue/queue.db',
        holds='queued call documents sealed under a payload key, a keyed target alias, the deduplication key, state, class and cost',
        cap='admission.QUEUE_CAP unfinished rows per engagement',
        lifetime="a document is dropped when its call ends; close deletes the engagement's rows",
        sites=(
            ('src/knight/queuestore.py', 'SqliteQueue._open_writer'),
            ('src/knight/queuestore.py', 'SqliteQueue._open_reader'),
        ),
    ),
    Row(
        id='gate-input',
        cls='A',
        where=('temp: scope.json, input.json and tools.yaml in an owner-only folder: of the system temp folder for a call'
               ' run in the foreground; under knightd, of the user\'s own temp folder on macOS, on disk, and of H/tmp'
               ' elsewhere, on disk in the Knight home'),
        holds='the verified scope and one call with its targets and inputs, in plaintext, for the gate to read',
        cap='none',
        lifetime='removed when the gate answers; a kill or a power loss during the question leaves the files, and nothing'
                 ' sweeps them',
        gap="method 12; known-gaps: The gate's question is written in plaintext to a temporary folder",
        sites=(
            ('src/knight/gate.py', '_evaluate'),
        ),
    ),
    Row(
        id='parser-pipes',
        cls='A',
        where='not a file: a pipe to or from a parser child process',
        holds='tool output on its way to the parser, or a parsed answer on its way back, kept nowhere',
        cap='nothing kept',
        lifetime='nothing kept',
        sites=(
            ('src/knight/sandbox.py', '_Child.feed'),
            ('src/knight/osint.py', '_write_all'),
        ),
    ),
    Row(
        id='audit-chain',
        cls='B',
        where='H/audit/<engagement>.jsonl',
        holds='one hash-linked entry per event: targets, addresses, hashes, who approved what, and fixed words',
        cap='none',
        lifetime='kept after close, by design',
        gap='known-gaps: The audit chain names the evidence after the evidence is destroyed',
        sites=(
            ('src/knight/audit.py', 'append'),
            ('src/knight/audit.py', '_open_chain'),
            ('src/knight/audit.py', '_write_entry'),
            ('src/knight/audit.py', 'repair'),
        ),
    ),
    Row(
        id='tools-chain',
        cls='B',
        where='H/tools/chain.jsonl',
        holds="one hash-linked entry per tool install, with hashes and versions, and each distinct thing each release host's TLS links agreed, in tlsfacts' words",
        cap='none',
        lifetime='kept',
        sites=(
            ('src/knight/supply.py', '_tools_append'),
            ('src/knight/supply.py', '_open_tools_chain'),
        ),
    ),
    Row(
        id='approvals-ledger',
        cls='B',
        where='H/approvals.db',
        holds='each spent approval nonce, with the engagement, run id and time',
        cap='none',
        lifetime='kept; nothing deletes a row',
        gap='method 1',
        sites=(
            ('src/knight/approval.py', 'Ledger.__init__'),
        ),
    ),
    Row(
        id='approval-files',
        cls='B',
        where='operator path, from knight approve --out',
        holds='a signed approval for one call',
        cap='none',
        lifetime='kept by the operator; it stops counting when it expires',
        sites=(
            ('src/knight/cli.py', '_approve'),
        ),
    ),
    Row(
        id='scope-signatures',
        cls='B',
        where='operator path, beside the scope; a temp copy of the scope in a knight-sign- folder while it is signed',
        holds="the scope's signature and its signed assertion",
        cap='none',
        lifetime='kept by the operator; the temp copy is removed when signing ends',
        sites=(
            ('src/knight/cli.py', '_sign_checked'),
            ('src/knight/scope.py', 'sign'),
        ),
    ),
    Row(
        id='scope-files',
        cls='B',
        where='operator path',
        holds='the scope with an approver added, or the scope as it was when adding one fails',
        cap='none',
        lifetime='kept by the operator',
        sites=(
            ('src/knight/scope.py', 'add_approver'),
            ('src/knight/cli.py', '_approver_add'),
        ),
    ),
    Row(
        id='authorization-summary',
        cls='B',
        where='operator path, from --summary-out',
        holds='the summary of a recorded proof of authorization',
        cap='none',
        lifetime='kept by the operator',
        sites=(
            ('src/knight/cli.py', '_authorize_record'),
        ),
    ),
    Row(
        id='report-signatures',
        cls='B',
        where='H/reports/<engagement>/<report>.sig.json, beside each tier',
        holds="the tester's signature over one rendered tier",
        cap='none',
        lifetime='kept after close, as the reports are',
        sites=(
            ('src/knight/report.py', 'sign'),
        ),
    ),
    Row(
        id='reports',
        cls='C',
        where='H/reports/<engagement>/at<head>-<tier>-<hex>.md',
        holds='rendered reports; the full tier holds targets, addresses, ports and excerpts a target wrote',
        cap='none',
        lifetime='kept after close; no code deletes them',
        gap='method 3',
        sites=(
            ('src/knight/records.py', 'write_report'),
        ),
    ),
    Row(
        id='report-copies',
        cls='C',
        where='operator path, from knight report render -o',
        holds='a copy of each rendered tier',
        cap='none',
        lifetime='kept by the operator; close cannot reach it',
        gap='method 11',
        sites=(
            ('src/knight/report.py', 'write'),
        ),
    ),
    Row(
        id='sarif-file',
        cls='C',
        where='operator path, outside the Knight home (ci.artifact_refusal)',
        holds=("rule ids, fixed messages, the finding's target and cut path, and hashes; ci.write_bytes, its writer, also"
               " writes the activity log, the ATT&CK Navigator layer and the coverage map (rows activity-log-csv, navigator-layer and"
               " coverage-map)"),
        cap='none',
        lifetime='kept by the operator; close cannot reach it',
        gap='method 11',
        sites=(
            ('src/knight/ci.py', 'write_bytes'),
        ),
    ),
    Row(
        id='activity-log-csv',
        cls='C',
        where='operator path, outside the Knight home, from knight audit attempts --format csv --out',
        holds=('one row per call entry of the verified audit chain up to the pinned entry: time, lane, tool, profile,'
               ' target, resolved and source address, technique ids, status, failure class, verdict and cloud subject, in plaintext'),
        cap='none',
        lifetime='kept by the operator; close cannot reach it',
        gap='method 11',
        sites=(
            ('src/knight/cli.py', '_audit_attempts_csv'),
        ),
    ),
    Row(
        id='navigator-layer',
        cls='C',
        where='operator path, outside the Knight home, from knight joust navigator --out',
        holds=('an ATT&CK Navigator layer: one technique per id the steps name, colored by its least detected status;'
               ' no host, address or engagement id'),
        cap='none',
        lifetime='kept by the operator; close cannot reach it',
        gap='method 11',
        sites=(
            ('src/knight/cli.py', '_joust_navigator'),
        ),
    ),
    Row(
        id='coverage-map',
        cls='C',
        where='operator path, outside the Knight home, from knight report coverage --out',
        holds=("the scope's targets, the addresses, ports and service names Knight met, the tools that ran, counts of findings and"
               " section 7's lines, in plaintext; the sanitized tier holds a handle for each target and no"
               " address, port or service"),
        cap='none',
        lifetime='kept by the operator; close cannot reach it',
        gap='method 11',
        sites=(
            ('src/knight/cli.py', '_report_coverage'),
        ),
    ),
    Row(
        id='calls-out',
        cls='C',
        where='operator path, from knight plan --calls-out',
        holds='the calls a plan proposes, with their targets, in plaintext',
        cap='none',
        lifetime='kept by the operator; close cannot reach it',
        gap='method 11',
        sites=(
            ('src/knight/cli.py', '_plan'),
        ),
    ),
    Row(
        id='campaign-calls',
        cls='C',
        where='H/campaign/<engagement>/<loop id>/, owner-only: the turn calls files the campaign loop hands its plan and run children',
        holds="the calls a turn's plan proposes, with their targets, in plaintext, and those of the ranks the turn reserved",
        cap='none',
        lifetime='each file removed once its turn end is written, the folder when the loop stops; a turn whose end could not be written leaves its files and the folder for the operator to see',
        gap='method 11',
        sites=(
            ('src/knight/campaign.py', 'Supervisor.start'),
            ('src/knight/campaign.py', 'Supervisor.run_step'),
        ),
    ),
    Row(
        id='demo-output',
        cls='C',
        where="operator path, the knight demo output folder, and work copies in the demo's temp home",
        holds='both tiers of the demo report, their signatures and metrics.json, from the recorded lab engagement',
        cap='none',
        lifetime='kept by the operator; the temp home is removed when the demo ends',
        gap='method 1',
        sites=(
            ('src/knight/demo.py', '_replay'),
        ),
    ),
    Row(
        id='knightd-log',
        cls='D',
        where='H/run/knightd.log',
        holds='warnings, one refusal detail line per refusal that can quote a line of a file the client named, hold names and stack dumps',
        cap='none',
        lifetime='kept after close',
        gap='method 4',
        sites=(
            ('src/knight/cli.py', '_start_knightd'),
        ),
    ),
    Row(
        id='event-logs',
        cls='D',
        where='H/events/knightd.jsonl and H/events/engagements/<engagement>/ events.jsonl, audit.jsonl and audit.cursor, each with one .1 file',
        holds='events in closed-list words, fixed-form ids and hashes, and real engagement ids',
        cap='eventlog.MAX_FILE_BYTES per file, then one rotation',
        lifetime='kept after close; rotation drops the older half',
        gap='known-gaps: An event log is cut by size and outlives its engagement',
        sites=(
            ('src/knight/eventlog.py', '_folder'),
            ('src/knight/eventlog.py', '_append'),
            ('src/knight/eventlog.py', '_set_cursor'),
        ),
    ),
    Row(
        id='sched-journal',
        cls='D',
        where='H/queue/sched/<hash>.block and <hash>.frame',
        holds='compressed scheduling snapshots: ordinals and call ids',
        cap='none',
        lifetime='kept; nothing purges it',
        gap='known-gaps: The scheduler journal is plaintext and never purged',
        sites=(
            ('src/knight/schedjournal.py', 'Journal.__init__'),
            ('src/knight/schedjournal.py', 'Journal._put'),
        ),
    ),
    Row(
        id='halt-file',
        cls='D',
        where='H/halt/<engagement>.json, and H/halt/.<engagement>.json.lifting while a resume compares it',
        holds="the halt's reason, who halted and when",
        cap="fixed fields and the operator's reason",
        lifetime='removed by a signed resume',
        sites=(
            ('src/knight/audit.py', 'halt'),
            ('src/knight/audit.py', '_lift_file'),
            ('src/knight/audit.py', '_stand_again'),
        ),
    ),
    Row(
        id='closed-marker',
        cls='D',
        where='H/closed/<engagement>',
        holds='the engagement id and that it is closed',
        cap='fixed fields',
        lifetime='kept, so a closed engagement stays halted',
        gap='method 1',
        sites=(
            ('src/knight/close.py', '_mark'),
        ),
    ),
    Row(
        id='pause-flag',
        cls='D',
        where='H/pause/<engagement>.json',
        holds='the pause, who set it and why',
        cap='control.FLAG_MAX',
        lifetime='kept after close',
        gap="known-gaps: Close purges the queue rows and leaves knightd's other files",
        sites=(
            ('src/knight/control.py', 'write_pause'),
        ),
    ),
    Row(
        id='lane-flag',
        cls='D',
        where='H/lanestop/<engagement>.json',
        holds='the lanes stopped for an engagement',
        cap='control.FLAG_MAX',
        lifetime='kept after close',
        gap="known-gaps: Close purges the queue rows and leaves knightd's other files",
        sites=(
            ('src/knight/control.py', 'write_lanes'),
        ),
    ),
    Row(
        id='call-leases',
        cls='D',
        where='H/leases/<engagement>/<call id>',
        holds='the process that holds a call',
        cap='fixed fields',
        lifetime="removed when the call returns; one a killed process left, by the call's next attempt, by reconcile's orphan pass or by close",
        sites=(
            ('src/knight/reconcile.py', '_take'),
            ('src/knight/reconcile.py', 'lease'),
            ('src/knight/reconcile.py', 'try_lease'),
        ),
    ),
    Row(
        id='campaign-loop-lock',
        cls='D',
        where='H/leases/<engagement>/loop',
        holds='the process id and loop id of the supervisor that took the engagement\'s loop lock; after it is killed outright a child it started may still hold the lock under that id',
        cap='fixed fields',
        lifetime='overwritten by the next loop that takes the lock and never removed, so a file replaced under a held lock is seen',
        sites=(
            ('src/knight/campaign.py', 'LoopLock.take'),
        ),
    ),
    Row(
        id='knightd-pid',
        cls='D',
        where='H/run/knightd.pid, in the owner-only run folder',
        holds="knightd's pid and start time, and the file's own device and inode numbers, under its lock",
        cap='fixed fields',
        lifetime='emptied when knightd lets the lock go',
        sites=(
            ('src/knight/knightd.py', 'run_dir'),
            ('src/knight/knightd.py', 'lock'),
            ('src/knight/knightd.py', 'Lock.release'),
        ),
    ),
    Row(
        id='knightd-tmp',
        cls='D',
        where='H/tmp',
        holds=("knightd's temporary folder where the user's own one cannot be had, on every system but macOS; the gate's"
               " question (row gate-input) lands here for each call knightd runs"),
        cap='none',
        lifetime='the folder stays; what is put in it is removed by what put it there',
        gap='method 1',
        sites=(
            ('src/knight/knightd.py', '_tmpdir'),
        ),
    ),
    Row(
        id='inflight-records',
        cls='D',
        where='H/run/inflight/<call id>.json',
        holds='the stage of each running call, in fixed labels',
        cap='observe.MAX_BYTES',
        lifetime="removed when the call's block ends",
        sites=(
            ('src/knight/observe.py', 'folder'),
            ('src/knight/observe.py', '_write'),
        ),
    ),
    Row(
        id='pump-record',
        cls='D',
        where='H/run/pump.json',
        holds="the pump's pid and stop time",
        cap='observe.MAX_BYTES',
        lifetime='replaced on each stop',
        sites=(
            ('src/knight/observe.py', 'pump_stopped'),
        ),
    ),
    Row(
        id='heartbeat',
        cls='D',
        where='H/run/heartbeat.json',
        holds="knightd's pid and last beat",
        cap='observe.MAX_BYTES',
        lifetime='replaced on each beat',
        sites=(
            ('src/knight/observe.py', 'heartbeat'),
        ),
    ),
    Row(
        id='chain-locks',
        cls='D',
        where='H/run/locks/<engagement>.json',
        holds="the holder of an engagement's chain lock, by pid",
        cap='observe.MAX_BYTES',
        lifetime='replaced by the next holder',
        sites=(
            ('src/knight/observe.py', 'hold_chain'),
        ),
    ),
    Row(
        id='deadman-state',
        cls='D',
        where='H/run/deadman.json',
        holds="the dead man's switch state, pid and start time, and what the last ping's TLS link agreed in tlsfacts' words",
        cap='deadman.MAX_BYTES',
        lifetime='replaced on each change',
        sites=(
            ('src/knight/deadman.py', 'record_state'),
        ),
    ),
    Row(
        id='osint-source-locks',
        cls='D',
        where='H/osint-locks/<tool>.lock',
        holds='the time of the last question sent to one source',
        cap='fixed fields',
        lifetime='kept, one per source',
        gap='method 1',
        sites=(
            ('src/knight/osint.py', 'source_lock'),
            ('src/knight/osint.py', 'SourceLock.sent'),
        ),
    ),
    Row(
        id='passkey-counters',
        cls='D',
        where='H/passkey-counters.json',
        holds='the signature counter of each passkey',
        cap='none',
        lifetime='kept; nothing deletes it',
        gap='method 1',
        sites=(
            ('src/knight/passkey.py', 'note_counter'),
        ),
    ),
    Row(
        id='tool-locks',
        cls='D',
        where='H/tools/lock.json, manifest.json and install.json',
        holds="the machine lock, the built tools' manifest and the install record; a manifest row also holds each distinct thing each release host's TLS links agreed (at most 8), in tlsfacts' words",
        cap='supply.MAX_MACHINE_LOCK',
        lifetime='replaced on each install; install.json goes once the tools chain holds the row',
        sites=(
            ('src/knight/supply.py', 'write_machine_lock'),
            ('src/knight/supply.py', '_write_files'),
            ('src/knight/supply.py', '_record'),
            ('src/knight/supply.py', '_restore'),
        ),
    ),
    Row(
        id='input-members',
        cls='A',
        where='H/inputs/<sha256>',
        holds="files a call hands its tool by a sha256 input, such as a client's API definition or a replay body, named by their hash",
        cap='profile.MAX_INPUT_BYTES per file',
        lifetime='kept; nothing deletes them, and close does not reach them',
        gap='known-gaps: Input members are plaintext and outlive the engagement',
        sites=(
            ('src/knight/cli.py', '_input_add'),
        ),
    ),
    Row(
        id='tool-artifacts',
        cls='D',
        where='H/tools/artifacts/<sha256>',
        holds='verified tool downloads, named by their hash',
        cap='supply.MAX_ARTIFACT per file',
        lifetime='kept; nothing deletes them',
        gap='method 1',
        sites=(
            ('src/knight/supply.py', '_verified'),
            ('src/knight/supply.py', '_download_file'),
            ('src/knight/supply.py', 'fetch.owner_only'),
        ),
    ),
    Row(
        id='install-lock',
        cls='D',
        where='H/tools/install.lock',
        holds='nothing; it is a lock',
        cap='empty',
        lifetime='left in place, empty',
        sites=(
            ('src/knight/supply.py', '_open_install_lock'),
        ),
    ),
    Row(
        id='opa-binary',
        cls='D',
        where='H/bin/opa-<version>',
        holds='the pinned OPA release',
        cap='opa.MAX_BINARY',
        lifetime='kept; nothing deletes it',
        gap='method 1',
        sites=(
            ('src/knight/opa.py', 'install'),
        ),
    ),
    Row(
        id='grype-and-scans',
        cls='D',
        where='H/tools/grype-<version>/ and H/freshness/<hex>.json',
        holds="the pinned Grype archive and binary, and each image's newest scan",
        cap='imagescan.MAX_ARCHIVE',
        lifetime='kept; a scan replaces the last one of its image',
        gap='method 1',
        sites=(
            ('src/knight/imagescan.py', '_write'),
        ),
    ),
    Row(
        id='grype-home',
        cls='D',
        where='H/grype/: db/ and one run-<random>/ folder per Grype run',
        holds="Grype's vulnerability database, which Grype fetches and updates itself, and each run's empty working folder, HOME, temporary folder and the config Knight writes",
        cap='none',
        lifetime='kept: the database stays for the next scan; each run folder is removed when its run ends',
        gap='method 1',
        sites=(
            ('src/knight/imagescan.py', 'scanner_home'),
        ),
    ),
    Row(
        id='build-contexts',
        cls='D',
        where='temp: knight-build-, knight-bake-, knight-lab- and knight-scan- folders, and the build context a caller names',
        holds="copies of the image build folders, their tool.lock and verified artifacts, and for an installed Knight the lab's folder for one docker compose call",
        cap='supply.MAX_ARTIFACT per artifact',
        lifetime='removed when the build, the scan or the docker compose call ends',
        sites=(
            ('src/knight/images.py', 'stage_wrapper'),
            ('src/knight/images.py', '_build'),
            ('src/knight/images.py', '_place_artifacts'),
            ('src/knight/packed.py', 'copy'),
            ('src/knight/packed.py', 'write'),
            ('src/knight/packed.py', 'scratch'),
            ('src/knight/imagescan.py', 'scan'),
            ('src/knight/supply.py', 'stage'),
            ('src/knight/supply.py', 'stage.fresh'),
        ),
    ),
    Row(
        id='gpgv-temp',
        cls='D',
        where='temp: a knight-gpgv- folder',
        holds='a pinned keyring and a detached signature, or a signed hash list and its text, for gpgv',
        cap='supply.MAX_ARTIFACT',
        lifetime='removed when the check ends',
        sites=(
            ('src/knight/supply.py', 'verify_openpgp'),
            ('src/knight/supply.py', 'verify_openpgp_list'),
        ),
    ),
    Row(
        id='ssh-verify-temp',
        cls='D',
        where='temp: a folder of the system temp folder',
        holds='an allowed signers file of public keys for ssh-keygen',
        cap='fixed fields',
        lifetime='removed when the check ends',
        sites=(
            ('src/knight/authorize.py', 'ssh_verify'),
        ),
    ),
    Row(
        id='doctor-gate-tests',
        cls='D',
        where='temp: a folder of the system temp folder',
        holds="what the gate's own tests need while knight doctor runs them",
        cap='fixed fields',
        lifetime='removed when the tests end',
        sites=(
            ('src/knight/doctor.py', 'gate_tests'),
        ),
    ),
    Row(
        id='docker-config-temp',
        cls='D',
        where='temp: a knight-re-docker- folder',
        holds='a docker client config with one placeholder auth entry and no credential',
        cap='fixed fields',
        lifetime='removed when the process exits',
        sites=(
            ('src/knight/confine.py', '_empty_docker_config'),
        ),
    ),
    Row(
        id='egress-trust-temp',
        cls='D',
        where='temp: a knight-egress-trust- folder',
        holds="a proxied call's trust file: its signing authority's public certificate alone, mounted read-only into the tool's container",
        cap='one certificate, checked before it is written',
        lifetime='removed when the call ends',
        sites=(
            ('src/knight/container.py', 'Docker._run'),
            ('src/knight/container.py', 'trust_file'),
        ),
    ),
    Row(
        id='lab-bundle-temp',
        cls='D',
        where='temp: a knight-lab-bundle- folder',
        holds="a lab call's bundle file: the pinned Mozilla bundle byte for byte, then the lab authority's public certificate, 0444, mounted read-only over the tool image's pinned bundle on the lab network alone",
        cap='the pinned bundle and one certificate, checked before it is written',
        lifetime='removed when the call ends',
        sites=(
            ('src/knight/container.py', 'bundle_mount'),
            ('src/knight/container.py', 'bundle_file'),
        ),
    ),
    Row(
        id='falco-alerts-temp',
        cls='D',
        where='temp: a knight-falco- folder, then the path lab.alerts is given, written owner only',
        holds=("the lab's Falco alert file, copied out of its container: one record for each TCP connection a server on the lanes"
               " daemon's kernel accepted on a port its five rules watch, 3000 (Juice Shop), 22 (the emulate host's and the Docker"
               " host's own SSH server's among them), 3301 and 3302 (the two Grafanas) and 4369, 9100 and 5984 (CouchDB), with both"
               " addresses and the port, in plaintext"),
        cap=('none on the temp copy, which docker compose cp writes whole before its size is checked; then'
             ' parse.FALCO_MAX_INPUT at the given path'),
        lifetime='the temp folder is removed when the copy ends; the copy at the given path is the caller\'s to remove',
        gap="known-gaps: The lab's Falco alert file lands whole before its size is checked",
        sites=(
            ('src/knight/lab.py', 'alerts'),
        ),
    ),
    Row(
        id='sandbox-canaries',
        cls='D',
        where='temp: knight-canary- folders, and the one that holds the self test\'s path socket in /tmp',
        holds='canary files and an application bundle the parser sandbox self test must not reach',
        cap='fixed fields',
        lifetime='removed when the self test ends',
        sites=(
            ('src/knight/sandbox.py', '_bundle'),
            ('src/knight/sandbox.py', '_selftest'),
            ('src/knight/parserchild.py', '_write'),
        ),
    ),
    Row(
        id='demo-home',
        cls='D',
        where="temp: a knight-demo- folder, the demo's own Knight home",
        holds='a copy of the recorded lab engagement, its settings and work copies',
        cap='demo.MAX_BYTES',
        lifetime='removed when the demo ends',
        sites=(
            ('src/knight/demo.py', '_copy'),
            ('src/knight/demo.py', 'run'),
        ),
    ),
    Row(
        id='knight-net-stamps',
        cls='D',
        where=('H/knight-net/daemon-<daemon id>.json, one per knight-net daemon a call has used, and '
               'H/knight-net/lab-subnets-<generation>.json, the lab subnets knight lab up --net pinned; an older Knight '
               'also wrote H/knight-net/generation-<generation>.spent and .touched here, which are still read and no longer written'),
        holds=("the engagement knight-net's daemon serves, and whether it is spent and the first reason it was spent for; "
               "for a lab pin, the subnets as a sorted JSON list"),
        cap='run.NET_STAMP_MAX',
        lifetime=('kept: a recreate of knight-net gives a new daemon id, a new generation and a new stamp, and nothing '
                  'removes the old one'),
        gap='method 1',
        sites=(
            ('src/knight/run.py', 'bind_net_stamp'),
            ('src/knight/run.py', 'mark_net_spent'),
            ('src/knight/run.py', 'pin_net_lab_subnets'),
        ),
    ),
    Row(
        id='knight-net-shared',
        cls='D',
        where=('~/.knight/knight-net/ whatever KNIGHT_HOME names (paths.net_shared_dir), beside the generation sandbox/vm/knight-net.sh create writes: '
               'generation-<generation>.spent, written once, when an exploit class call is about to open a route off the lab, when a call '
               'may still run, and when confinement rows failed; generation-<generation>.touched, one line appended per off-lab route about '
               'to open on that generation; generation-<generation>.engagement, the engagement the generation first served; and route.lock, '
               'the one route lock; the folder itself is held owner-only (daemons.net_shared_private)'),
        holds=("for a spent mark, the first reason; for a touched mark, one line per route naming its call; for the engagement mark, "
               "one engagement id; the route lock holds nothing"),
        cap=('run.NET_STAMP_MAX for what is read; the touched mark has no bound on what is appended, one line per off-lab route, '
             'and a mark too long to read whole is never a call\'s own'),
        lifetime=('kept: a recreate of knight-net gives a new generation, and nothing removes the old generation\'s marks; the '
                  'route lock is kept and held only while a route is open'),
        gap='method 1',
        sites=(
            ('src/knight/run.py', 'mark_generation_spent'),
            ('src/knight/run.py', 'mark_generation_touched'),
            ('src/knight/run.py', 'bind_net_generation'),
            ('src/knight/daemons.py', 'route_lock'),
            ('src/knight/daemons.py', 'net_shared_private'),
        ),
    ),
    Row(
        id='knight-re-stamps',
        cls='D',
        where='H/knight-re/served.<generation>.json, one per knight-re instance a call has used, always under the default H, whatever KNIGHT_HOME names',
        holds="the engagement the instance serves, its daemon's id, and whether it is spent and the first reason it was spent for",
        cap='vmstamp.STAMP_MAX',
        lifetime='kept: a recreate of knight-re gives a new generation and a new stamp, and nothing removes the old one',
        gap='method 1',
        sites=(
            ('src/knight/vmstamp.py', 'bind'),
            ('src/knight/vmstamp.py', 'mark_spent'),
        ),
    ),
    Row(
        id='vm-image-export',
        cls='D',
        where='operator path: the folder knight net images export or knight re images export names, by default knight-net-images or knight-re-images beside LIMA_HOME',
        holds='one docker save tar of each image knight-net or knight-re runs, and the manifest the VM wrapper\'s load checks them against',
        cap='none',
        lifetime='kept: each export replaces the tars it saves and then the manifest',
        gap='method 1',
        sites=(
            ('src/knight/images.py', '_export_images'),
        ),
    ),
    Row(
        id='read-only-opens',
        cls='D',
        where='not a write: reads a file through os.open flags held in a name, which the check counts as a write',
        holds='nothing written; each site only reads',
        cap='nothing written',
        lifetime='nothing written',
        sites=(
            ('src/knight/admission.py', 'file_problem'),
            ('src/knight/artifacts.py', 'read_file'),
            ('src/knight/control.py', '_flag_bytes'),
            ('src/knight/deadman.py', 'read_state'),
            ('src/knight/eventlog.py', '_cursor'),
            ('src/knight/eventlog.py', 'behind'),
            ('src/knight/eventlog.py', 'export_chain'),
            ('src/knight/observe.py', '_read_one'),
            ('src/knight/observe.py', '_read_record'),
            ('src/knight/run.py', '_read_mark'),
            ('src/knight/run.py', 'read_net_stamp'),
            ('src/knight/schedjournal.py', '_unpacked'),
            ('src/knight/trust.py', '_read'),
            ('src/knight/vmstamp.py', '_read'),
        ),
    ),
    Row(
        id='not-a-file',
        cls='D',
        where='not a file: the null device, or a parser sandbox session',
        holds='nothing kept',
        cap='nothing kept',
        lifetime='nothing kept',
        sites=(
            ('src/knight/cli.py', '_quiet_stdout'),
            ('src/knight/modelpipe.py', 'decoded'),
            ('src/knight/counting.py', '_read'),
            ('src/knight/parserchild.py', 'canary_shut_in'),
            ('src/knight/reader.py', 'decoded'),
            ('src/knight/sandbox.py', 'parse'),
        ),
    ),
    Row(
        id='lab-tls-pair',
        cls='E',
        where="key.pem and cert.pem, 0400, in the Docker volume knight-lab-tls (lab.TLS_VOLUME_NAME), a folder on the lanes daemon host's disk that the tls-pair filler writes from the pipe _start_tls gives it; and H/lab-tls/cert.pem, in an owner-only folder",
        holds="the lab TLS responder's private key and self-signed certificate, made at knight lab up --tls; the Knight home holds the certificate alone, never the key",
        cap='lab.TLS_CERT_MAX for the host copy; lab/lure/server.py PAIR_MAX for the pair',
        lifetime='removed by knight lab down, and by a knight lab up --tls whose filler or responder fails (lab._drop_tls); replaced at each knight lab up --tls',
        sites=(
            ('src/knight/lab.py', '_start_tls'),
        ),
    ),
    Row(
        id='lab-https-pairs',
        cls='E',
        where="key.pem and cert.pem, 0400, in a folder per pair of the Docker volume knight-lab-https (lab.HTTPS_VOLUME_NAME), a folder on the lanes daemon host's disk that the https-pair filler writes from the pipe _start_https gives it; and H/lab-tls/authority.pem, in an owner-only folder",
        holds="the private keys and certificates of the lab's https leaves (ledgerline, reports, the assistant, idp, the gRPC server, tlsbad's cases and the staging edge's three), made at knight lab up --https under a lab authority whose own key is dropped once they are signed; the Knight home holds the authority's certificate alone, never a key",
        cap='lab.TLS_CERT_MAX for the host copy; lab/lure/server.py HTTPS_PAIRS_MAX for the pairs',
        lifetime='removed by knight lab down, and by a knight lab up --https whose filler or services fail (lab._drop_https); replaced at each knight lab up --https',
        sites=(
            ('src/knight/lab.py', '_start_https'),
        ),
    ),
    Row(
        id='lab-emulate-keys',
        cls='E',
        where="ssh_host_ed25519_key and authorized_keys, 0600, in the Docker volume knight-lab-emulate (lab.EMULATE_VOLUME_NAME), a folder on the lanes daemon host's disk that the emulate-keys filler writes from the pipe _start_emulate gives it; and H/lab-emulate/id_ed25519 and host_ed25519.pub, 0600, in an owner-only folder",
        holds="the lab emulate host's Ed25519 host key and the one authorized key line, made at knight lab up --emulate or a live test's lab.up(emulate=True), and the client's private key that line lets in with the host's public key line; lab keys only, for a test host that lets in no other key",
        cap="one Ed25519 key in OpenSSH form and one key line each; lab/emulate-host/keys.sh reads 4096 bytes at most",
        lifetime="removed by knight lab down --emulate (lab.stop_emulate) and by knight lab down, and by a start whose filler or host fails or is interrupted (lab._drop_emulate); replaced at each start",
        sites=(
            ('src/knight/lab.py', '_start_emulate'),
        ),
    ),
    Row(
        id='kek-file',
        cls='E',
        where='H/kek.file',
        holds="the key that wraps each engagement's root under file custody",
        cap='32 bytes',
        lifetime='kept at close; only knight ci removes its own',
        gap='method 6',
        sites=(
            ('src/knight/keystore.py', '_create_whole'),
            ('src/knight/keystore.py', 'FileCustody._kek'),
        ),
    ),
    Row(
        id='engagement-keys',
        cls='E',
        where='H/engagements/<engagement>.noindex/keys/root.wrapped and writer.json',
        holds='the wrapped root of the engagement and the writer card',
        cap='fixed size',
        lifetime='destroyed at close',
        sites=(
            ('src/knight/keystore.py', 'create'),
            ('src/knight/keystore.py', 'create.install'),
        ),
    ),
    Row(
        id='engagement-keys-set-aside',
        cls='E',
        where='H/engagements/<engagement>.noindex/keys/root.wrapped.set-aside-<time> and writer.json.set-aside-<time>',
        holds='the key files a creation cut short left, moved aside under a dated name before a new key is made',
        cap='fixed size',
        lifetime='destroyed at close',
        sites=(
            ('src/knight/keystore.py', '_set_aside'),
            ('src/knight/keystore.py', 'create.clear'),
        ),
    ),
    Row(
        id='demo-keys',
        cls='E',
        where="H/engagements/<engagement>.noindex/keys/ in the demo's temp home",
        holds="the demo engagement's wrapped root and writer card, from a public seed",
        cap='fixed size',
        lifetime="removed with the demo's temp home",
        sites=(
            ('src/knight/demo.py', 'make_keys'),
        ),
    ),
    Row(
        id='tool-keys',
        cls='E',
        where='H/engagements/<engagement>.noindex/toolkeys/<source>.key',
        holds="a source's API key, a test account's password, a cloud provider's token, an agent server's token or a credential an AI endpoint returned, sealed under a key the writer card in the same store gives, so a copy of the store opens it without the passphrase",
        cap='fixed size',
        lifetime='destroyed at close; replaced by the next key of the source',
        sites=(
            ('src/knight/records.py', '_tool_key_folder'),
            ('src/knight/records.py', 'write_tool_key'),
        ),
    ),
    Row(
        id='operator-token',
        cls='E',
        where='H/run/operator.token',
        holds="knightd's operator token",
        cap='tokens.TOKEN_BYTES',
        lifetime='replaced each epoch; removed when knightd stops',
        sites=(
            ('src/knight/tokens.py', 'Tokens.__init__'),
        ),
    ),
    Row(
        id='operator-signing-keys',
        cls='E',
        where='operator path',
        holds='the signer pair with no passphrase, an Ed25519 and an ML-DSA-65 private key in one file, and its two public keys in another',
        cap='fixed size',
        lifetime='kept by the operator; no Knight command removes it, and close does not reach it',
        sites=(
            ('src/knight/scope.py', 'generate_key'),
            ('src/knight/scope.py', '_replace'),
        ),
    ),
    Row(
        id='approvers-pin',
        cls='E',
        where='H/approvers.pin',
        holds='the credential ids, public keys and names of the approvers Knight trusts',
        cap='none',
        lifetime='kept across engagements; close does not reach it, and it holds no secret',
        sites=(
            ('src/knight/passkey.py', 'write_pin'),
        ),
    ),
    Row(
        id='broker-key-frame',
        cls='E',
        where='not a file: the standard input pipe of the broker, the workflow relay or a tool',
        holds="one API key, or a signed-in workflow call's own key for its relay, in one frame, zeroed after",
        cap='nothing kept',
        lifetime='nothing kept',
        sites=(
            ('src/knight/broker.py', 'write_frame'),
            ('src/knight/relaycall.py', '_write_key'),
        ),
    ),
    Row(
        id='deadman-ping',
        cls='F',
        where="not a file: the owner's receiver URL in alerts.toml",
        holds='a fixed alive or end body',
        cap='fixed fields',
        lifetime='nothing kept',
        sites=(
            ('src/knight/deadman.py', 'https_sender.send'),
        ),
    ),
    Row(
        id='doh-queries',
        cls='F',
        where='not a file: public resolvers over HTTPS',
        holds='owner-proof names and target names to resolve',
        cap='nothing kept',
        lifetime='nothing kept',
        sites=(
            ('src/knight/doh.py', '_request'),
        ),
    ),
    Row(
        id='tool-downloads',
        cls='F',
        where='not a file: the pinned hosts of each tool, OPA and Grype',
        holds='requests for pinned release files',
        cap='nothing kept',
        lifetime='nothing kept',
        sites=(
            ('src/knight/supply.py', '_open'),
        ),
    ),
    Row(
        id='engagement-bundle',
        cls='F',
        where='the folder knight bundle export --out names, new or empty, outside the Knight home, handed to the client',
        holds="the engagement's whole audit chain (every target, address and refusal reason), the signed scope and its canonical bytes, the full tier and its signature file, the notes, the operator's public key, the checker, a page on how to run it, the manifest and the operator's signature over it, and later the client's signature over the manifest and the client's public key line",
        cap="the checker's caps: 64 MiB for the chain, 4 MiB for each other file, 64 files",
        lifetime="kept by the operator and the client; Knight reads it again only in knight bundle witness, which reads manifest.json and adds witness/, and runs Knight's own checker on it in each of the two commands, never the copy in it; it never removes it",
        sites=(
            ('src/knight/bundle.py', 'write'),
            ('src/knight/bundle.py', 'witness'),
        ),
    ),
    Row(
        id='bundle-witness-temp',
        cls='D',
        where='temp: a folder of the system temp folder',
        holds="an allowed signers file with the client's public key line, and a copy of the client's signature over a bundle's manifest, for ssh-keygen",
        cap='fixed fields, and the 64 KiB a witness file may hold',
        lifetime='removed when the check ends',
        sites=(
            ('src/knight/bundle.py', '_ssh_verify'),
        ),
    ),
    Row(
        id='seccomp-copy',
        cls='D',
        where='H/seccomp/<SHA-256>.json, in an owner-only seccomp folder of this user',
        holds="the bytes of the seccomp profile a profile names (a repository file under sandbox/seccomp/), copied so Docker reads them for an exploit class call; no client content",
        cap='one file per distinct seccomp profile; the repository holds a fixed, small set',
        lifetime='a checked copy made before each exploit class call and read by Docker; reused and overwritten, not destroyed at close',
        gap='',
        sites=(
            ('src/knight/container.py', '_seccomp_copy'),
        ),
    ),
    Row(
        id='emit-calls-files',
        cls='D',
        where='the folder knight verify --emit-calls names, one file per replay call (the group lowest finding id and the ordinal)',
        holds="the replay calls of exploit-source groups and the fresh audience run of an mcp-fuzz audience finding, each the call inputs and its argument hash, for knight approve --call; no client content, no evidence and no secret",
        cap='three files per exploit-source finding group, one per audience finding group',
        lifetime="the operator's, in a folder the operator names outside the Knight home; Knight makes them and never removes them",
        gap='',
        sites=(
            ('src/knight/verifier.py', 'emit_calls'),
        ),
    ),
)
