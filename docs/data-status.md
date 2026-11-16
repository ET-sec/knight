# Data status

Acronyms: JavaScript Object Notation (JSON), Static Analysis Results Interchange Format (SARIF), Structured Query
Language (SQL).

`knight data status` says, per engagement and per data class, how much Knight keeps on this machine and where. It
reports and judges nothing: it deletes no file, runs no tool, reaches no network and asks `knightd` nothing. The
classes are the six of [the data map](data-map.md); five of them are files, and class F, what leaves the machine, is
none.

```sh
knight data status [--engagement ENGAGEMENT] [--json]
```

- With no option it counts every engagement the Knight home names: a folder in `engagements/`, a chain in `audit/`,
  a folder in `reports/` or a folder in `events/engagements/`.
- `--engagement` counts that engagement only. A name that cannot be an engagement id is refused with exit 2; a
  name with no files counts zero.
- `--json` prints the same facts as one JSON object on one line, schema `knight.data-status/1`, described in
  [schemas/data-status.schema.json](../schemas/data-status.schema.json).
- It exits 0 in every other case.

## How it reads

- **By stat alone.** It lists folders and reads each file's size and time, and never follows a symbolic link: a
  symbolic link is listed as a link and its target is never counted or walked.
- **Nothing under the sealed store or the keys folder is opened.** No key is unwrapped and no writer card is read.
  A test makes every way of opening a file refuse those two folders and checks the numbers stay the same.
- **Two files are opened, both to read.** The audit chain, through the chain's own reader, for the state; and
  `queue.db`, opened read only, for the engagement's queue rows. A read only open of the queue's SQL database can
  leave `queue.db-shm` and an empty `queue.db-wal` beside it.
  Neither is opened when it, or a folder between the Knight home and it, is a symbolic link: the state is then
  `unknown` with the note "the audit chain is a symbolic link; not read", and the queue says "queue.db is a symbolic
  link; not read". A hard link cannot be told from the file it names, so a hard link of a key file put in the chain's
  place is still read; nothing of it is shown.
- **The class of each file comes from the data map.** Each file found is counted in the class of the row whose `H/`
  path matches it, the deepest match winning, so a new writer is counted once it has a row. A file no row matches is
  listed as unclassed with its size, and is never dropped.
- **Every name read from the disk is cleaned.** An engagement read from a folder name, a link and an unclassed file
  are shown as Knight's output layer shows any untrusted text: a control character or an escape sequence prints as a
  visible escape.
- **The numbers carry the time they were read.** `knightd` may write while they are read.

## Per engagement

Each engagement's files are looked for in four places: its sealed store (`H/engagements/<engagement>.noindex`), its
audit chain (`H/audit/<engagement>.jsonl`), its report folder (`H/reports/<engagement>`) and its event log folder
(`H/events/engagements/<engagement>`).

| Field | What it says |
|---|---|
| `engagement` | The engagement id |
| `state` | `closed` when the chain holds `engagement_closed` or the closed marker is there; else `halted` when its halt file is there; else `on hold` when a legal hold trigger stands; else `open`. `unknown` when the chain cannot be read, does not verify, or is a link |
| `state_note` | Why: the entry that closed it, the entry that set the hold, why the chain cannot be read, or `no audit chain` |
| `age_days` | Whole days since the chain's first entry, or null with no chain |
| `classes` | For each class A to E: files, bytes, and the oldest and newest file time. Class A also has `queue_rows`, the engagement's rows in `queue.db`, null when there is no `queue.db` or it could not be read |
| `places` | Files and bytes in each of the four places, whatever their class |
| `links` | Each link found, never followed |
| `unclassed` | Each file no row of the data map matches, with its size |
| `unreadable` | Each folder that could not be listed |
| `close_due` | `not set: no retention period (DM3)`, until a retention period is set from the signed scope |
| `after_close` | For a closed engagement, the bytes close left in its reports, its chain and its event log; null otherwise |

The hold is read without the operator's key, so a release the operator signed is not counted: an engagement whose hold
was released still shows `on hold`. `knight engagement hold release` is where a release is checked.

In practice:

- **Class A** is the whole sealed store, less the keys folder and the tool keys, which the data map puts in class E.
- **Class B** is the chain file and the signature files beside each report.
- **Class C** is the rendered reports.
- **Class D** is the event log folder.
- **Class E** is the keys folder and the tool keys.

A closed engagement shows no class A and no class E, since close removes the sealed store with its keys, and
`after_close` says what is still on the machine.

## Machine wide

| Field | What it says |
|---|---|
| `knightd_log` | `H/run/knightd.log` |
| `event_logs` | Everything under `H/events`, every engagement's event log included |
| `sched_journal` | The scheduler's journal, `H/queue/sched` |
| `approvals_db` | `H/approvals.db` |
| `kek_file` | Whether `H/kek.file` is there; it is never opened |
| `queue` | Whether `queue.db` is there, and why it could not be read |

The top level also has `schema`, `read_at`, `home`, `engagements`, `machine`, `unclassed` (entries of the four
folders engagements are found in that can name no engagement, such as a folder whose name is no engagement id) and
`not_counted`.

## What it does not see

`not_counted` lists, on every run, what close cannot reach (`close.UNREACHED` in `src/knight/close.py`: backups,
snapshots, transcripts, copies made by hand, and the event log close leaves in place) and every row of the data map
whose place is an operator path: report copies written with `-o`, SARIF files, `--calls-out` files, scope files and
their summaries and signatures, approval files and the operator's signing keys. Knight keeps no record of where those
went, so the count cannot find them.
