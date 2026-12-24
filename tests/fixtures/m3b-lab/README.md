# The M3b lab chain is hand-built

The golden M3b lab reports, `tests/fixtures/report/golden-m3b-lab-full.md` and `golden-m3b-lab-sanitized.md`, are
rendered from an audit chain that `tests/test_report.py` (`m3b_lab_engagement`) builds by hand. Its scans, replays,
sign-in reads, socket checks and change log entries are written with the helpers the run loop's and `knight verify`'s
own tests write entries with, under a held clock, not by a recorded run of the lab. `knight verify` judges the blind
probe and the three record-judged candidates on that chain itself.

By design, the inputs are hand-built and named so, and a recorded run replaces them later.
No file in this folder is read by a test; this one says what the chain is.

Every record holds only the fields its parser writes from the evidence the run loop kept. The
values the sanitized tier must hide are lab values: the test account ids and the seeded read's member. Knight keeps no
canary and no accept value, only the canary's SHA-256 and each handshake's accept check and head SHA-256, and the golden
test holds both tiers clear of those and of the session cookie's words. None is a secret.
