# Caldera event logs

Written from the source shape, not recorded: `event-logs.json` is hand built
from Apache Caldera 5.3.0's source for the body of
`POST /api/v2/operations/{id}/event-logs` with `{"enable_agent_output": false}`,
for parse.caldera_import_v1 to read. No file here comes from a live server or a
real operation. The body is one JSON array on one line, as the server's
`json_response` writes it with Python's `json.dumps` defaults, and each entry
holds the keys the handler writes for one link: `command`,
`plaintext_command`, `delegated_timestamp`, `collected_timestamp`,
`finished_timestamp`, `status`, `platform`, `executor`, `pid`,
`agent_metadata`, `ability_metadata`, `operation_metadata`,
`attack_metadata` and, for a link the agent answered, `agent_reported_time`.
Commands are base64 as the server keeps them. Every host is a made-up lab
name and every ability id a made-up UUID.

- Step 1: technique `T1033`, status 0 (success), finished.
- Step 2: sub-technique `T1003.001`, status 1 (error), finished, on a Windows
  agent whose host name is in capitals (`EMU-WIN-01`), as Go's
  `os.Hostname()` returns it to Sandcat and Caldera keeps it.
- Step 3: an ability with no ATT&CK mapping, so a null technique, and status
  -3 (execute): handed to the agent, never collected, so a null finish time.
- Step 4: a manual command, for which Caldera writes `auto-generated` as the
  technique id, the technique name and the tactic, and a fresh version 4 UUID
  as the ability id. Status 0, finished.
