# The recorded demo bundle

This folder holds one recorded engagement of the bundled lab, `lab-001`, frozen so that a demo can render, sign and lint a report from it without running any tool. It is for a demo only.

- `home/audit/lab-001.jsonl`: the hash-chained audit chain of the engagement.
- `home/engagements/lab-001.noindex/`: the engagement's sealed store, without its keys folder.
- `scope.yaml`: the lab scope the engagement ran under, unsigned; the same data as `examples/scope/lab.yaml`, with one block more, `joust`, which names the alert priority the recorded verdicts were judged at.
- `falco-alerts.jsonl`: four sensor alerts in the JSON output shape of Falco. They are hand-written sample data in a recorded style. No sensor recorded them, and they say nothing about what a real sensor would see. `tests/fixtures/falco/demo-alerts.jsonl` holds the same bytes.
- `notes.yaml`: the tester's notes for the demo report. The tester is fictional.
- `manifest.json`: the engagement, the chain's entry count and head, the Secure Hash Algorithm 256 (SHA-256) hash of every other file here, and `"demo_only": true`.

## No key is here

The demo's keys are generated at run time from a public seed and protect nothing.

The seed is a plain phrase in `src/knight/demo.py` (`SEED`), and the engagement's root key is its SHA-256 hash. When the bundle is installed in a fresh Knight home, Knight's own key code wraps that root under a new key encryption key, derives the evidence key pair and the writer card from it, and checks both against the `evidence_key` entry the recorded chain holds, which refuses a root made from any other phrase. Anyone can open the sealed demo evidence. The sealing shows the format of Knight's evidence store and keeps nothing confidential. Never use these files, or a seed like this one, for a real engagement.

No operator key is here either. The key that signed the scope and the reports during the build was made in the build's own temporary folder and was not copied.

## How it was made

`tests/demo_build.py` runs the bundled lab's engagement of `tests/test_report.py` on the fake container backend from the recorded nmap, naabu and Zed Attack Proxy (ZAP) output, with the engagement's root drawn from the seed, and replays the candidates with `knight verify` on the same fake backend. It then judges `falco-alerts.jsonl` against the chain through the functions `knight joust ingest` calls, which seals the file into the store and appends one verdict entry per judged step. `knight demo` judges nothing: it holds the alert file to the hash those verdict entries name and prints them. It copies the chain and the sealed store here, leaving the key files behind, and then renders, signs and lints both report tiers with `notes.yaml` in the build's home, so the copied chain ends at the head the reports are pinned at. `tests/test_demo.py` checks the bundle on every run and rebuilds it into a temporary folder to compare.

To rebuild it after a change that moves what the engagement records, run `python scripts/make_demo.py` from the repository root on a developer's machine, with `KNIGHT_TEST_OPA` naming an Open Policy Agent (OPA) release binary, and review the diff. The script refuses while `CI` is set.
