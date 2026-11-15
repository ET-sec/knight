# The frozen demo bundle

This folder is a byte copy of the demo bundle and its two report goldens as main recorded them before call entries carried `source_address` and `attack_ids`. It keeps a chain of the older shape, so a test can show that Knight at head still reads it.

- `bundle/`: the demo bundle, the 68-entry chain of `lab-001` with its sealed store, scope, notes and manifest.
- `golden-demo-full.md` and `golden-demo-sanitized.md`: the two tiers of the report main rendered from that bundle.

No script writes it. `scripts/make_demo.py` writes `demo/` and `tests/fixtures/demo/` only. `tests/test_demo.py` holds the copy by fixed Secure Hash Algorithm 256 (SHA-256) values: the hash of the bundle's manifest, which lists the hash of every other bundle file, and the hash of each golden. It does not check the copy by rebuilding it.

The bundle's own `README.md` describes the original bundle, not this copy: what it says about how the bundle is made and checked holds for `demo/` alone. This file sits outside the bundle, so no manifest hash covers it.

Never re-record or edit any file in this folder. A changed byte in the bundle or a golden fails the test, and the copy then no longer shows that an older chain is still read.
