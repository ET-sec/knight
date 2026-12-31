# The identity lab's BloodHound-shaped dataset

A small Active Directory as BloodHound's collector, SharpHound, writes it: one file per kind of object (`domains.json`, `users.json`, `groups.json`, `computers.json`), each a `data` list and a `meta` block that names the kind, the count and the format version.

It holds one domain, `lab.test`, three users, three groups and two computers, and exactly one attack path:

- the user `svc-backup@lab.test` is a member of the group `backup operators@lab.test`;
- that group is a local admin of the computer `dc01.lab.test`, an `AdminTo` edge.

No other user reaches a computer as its admin, directly or through a group. `lab/answers/identity.yaml` names the path with `basis: derived`: a path is a candidate, not a finding, until an edge is proven (`docs/tools/identity.md`).

SharpHound writes names in capitals. Here they are in lower case, so the repository's address check reads a name such as `svc-backup@lab.test` as a test address on a reserved domain.

The files are in the repository and in no image; the tests read them (`tests/test_lab.py`). Knight's own reader (`containers/directory-paths/`) reads them, zipped, and finds the one path. That reader is not BloodHound, which does not run here. The format is Predicted until a collector's own output is read: the field names follow SharpHound's version 5 output as BloodHound's documentation describes it, and nothing here was written by SharpHound or loaded into BloodHound.
