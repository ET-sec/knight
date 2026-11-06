# Events

Status: built. Knight logs what `knightd` and a few commands do as events: lines of JSON a person can read with `tail` and a log collector can take as they are. The audit chain stays the record of what Knight did; an event log is a copy for reading and is never evidence. What the logs leave open is in the Known gaps of [LIMITATIONS.md](../LIMITATIONS.md).

## Where the logs are

- `$KNIGHT_HOME/events/knightd.jsonl` holds the events that belong to no engagement: `knightd`'s heartbeat and capacity, the state of its dead man's switch as it starts, a pump that stopped, and each tool `knight tools install` installed.
- `$KNIGHT_HOME/events/engagements/<engagement>/events.jsonl` holds one engagement's events: a run started or ended under `knightd`, an engagement the pump held for a fault (`scope_invalid`, `scope_unrecorded`, `file_refused`, `setup_failed`, `dispatch_failed`, `payload_unreadable` or `sched_unwritten`). A hold `knightd` places as it starts or for a hold flag it cannot read, and a lane hold, logs no event.
- `$KNIGHT_HOME/events/engagements/<engagement>/audit.jsonl` holds the mirror of the engagement's audit chain, its `chain_entry` events alone. It is a file of its own, so an export of the chain from its start never pushes the engagement's other events out.

The folders are owner-only and each file is mode 0600. Each is opened one level at a time from the Knight home without following a link, so a link planted below the home is never followed and anything that is not a folder or a regular file of this user is refused. One event is one write of one line, so lines from two writers never mix. A file that would grow past 8<!--fact:event_log_mib--> MiB with its next line is first renamed to its name with `.1` added, which replaces the older copy, so each of the files above keeps two at most. Nothing is flushed to the drive, so a crash may lose the last lines or leave the last one torn; the next event then starts on a line of its own. A reader skips a line that does not parse. `knight engagement close` leaves an engagement's log in place.

An event that does not fit the schema, or a write that fails, never stops what logged it: the line is dropped, and the first time each of the two happens one `knightd: warning:` line on standard error says so, naming neither the value nor the path.

## The schema

Every line is one JSON object with the same nine fields, each always present and `null` where it does not apply: the schema's name and version, the time in Coordinated Universal Time (UTC) as RFC 3339 with six fractional digits, the category, the severity, the kind, the engagement id, the call id, the version of Knight that wrote it, and a flat `data` object. The schema is `knight.event/1`; its number rises only when a field is removed, renamed, retyped or changes meaning, or a category or a severity changes meaning, and a new key in `data` or a new kind never raises it.

The category is one of six: `audit`, what Knight did, mirrored from the chain; `finding`; `error`, always with the failure class and a reason code, never null; `alert`; `health`, that `knightd` is alive and has room; and `notice`, routine operation. No kind of `finding` or `alert` exists yet. The severity is its own field, an integer on the syslog scale of RFC 5424, 0 the most urgent to 7 debug.

The values in `data` are booleans, numbers, or strings from a closed list, such as an error's reason code, or a fixed form, such as a call id or a hash. A fixed form bounds a string's length and alphabet, so no target, address, tool argument, call document, error text or secret fits one. A string of the lowercase name or tool name form is one of Knight's own words, a chain entry's kind or an installed tool's name, because the code that logs it passes nothing else; the schema checks the form alone.

The fields, the categories and the severities each allows, every kind with its data keys, and the map to the Open Cybersecurity Schema Framework (OCSF) are in one place, [src/knight/events.py](../src/knight/events.py). This page copies none of them; read them there.

## The heartbeat

On each pass of its loop whose read of the queue answered and whose pump thread is alive, `knightd` writes `run/heartbeat.json` every 5<!--fact:heartbeat_seconds--> seconds and logs a `heartbeat` and a `capacity` event every 60<!--fact:heartbeat_event_seconds--> seconds. A loop that is stuck, a queue it cannot read or a lost pump thread leaves both old. `knight status` prints the heartbeat's age, or that the record is stale when it is not the running `knightd`'s. `knightd` removes the file as it starts and as it closes.

## The audit export

`knightd` mirrors each engagement's audit chain into the engagement's `audit.jsonl`, no more often than every 5<!--fact:event_export_seconds--> seconds, for the engagements it read with unfinished calls. Each whole entry becomes one `chain_entry` event that carries the entry's sequence number, hash, kind and time and nothing else of it. `knightd` reads the chain without its lock and never writes it, and keeps how far it has read in `audit.cursor` in the engagement's folder of the log. Each pass takes a bounded part of each chain, and once it has mirrored one chain's bound of entries in all it takes up no further engagement: the next pass starts with the first one it did not reach. So a long chain, one exported again from its start, or many chains behind at once, are mirrored over several passes and never hold up `knightd`'s heartbeat or its dead man's switch. A chain still behind when `knightd` exits is taken up by the next `knightd` as it starts: it exports each engagement whose `audit.cursor` stops short of the chain's end. `audit.cursor` holds the byte offset read to and where the last line read starts, with that line's SHA-256, and each pass first checks the chain still holds that line there. The newest whole entry waits a pass while it is less than 2<!--fact:event_settle_seconds--> seconds old, since the audit code writes an entry before it flushes it and cuts it back when the flush fails. A lost or bad cursor, or one whose last line the chain no longer holds, as after such a cut, exports the chain again from its start, so the mirror may repeat an entry or lag the chain. A reader that wants each entry once keeps the last `chain_entry` event per engagement and sequence number: an export from the start is the newer one, and it matches the chain. It is never evidence: to know what Knight did, verify the chain.

## Reading the logs

Same-user code can write, edit or remove any line, so read the logs as an operator's view and never as proof. A collector can read each line as JSON and route it by `category` and `severity`; it needs no other parser, since every event of every kind has the same nine fields.
