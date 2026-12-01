# Callback listener fixtures

`lab-callback.jsonl` is a hand-built interaction log of Knight's own callback
listener (`oast/listener.py`), not recorded from a live run. Its four lines
cover what `callback_v1` must read: a token both set (a UUID of 8-4-4-4-12
lowercase hexadecimal characters joined by hyphens) and null, the methods kept as themselves and the closed
word `other`, each line a fixed record with the raw bytes' hash and length. The
digests are stand-ins of the right shape; they open nothing and are not the hash
of any real bytes. `tests/test_parser_registry.py` holds the listener's declared
fields to what this fixture emits, so every nullable field is seen both empty and
set.
