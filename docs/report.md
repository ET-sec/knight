# The findings report

Status: built for milestone M3 as `knight report render`, `lint` and `sign`, tested by the unit suite (`tests/test_report.py`, `tests/test_report_lint.py`); the live exit test, `tests/test_m3_exit.py` `test_a_lab_report_lints`, runs in the continuous integration (CI) `lab` job. The code is `src/knight/report.py`, whose module docstring holds the full rules.

Acronyms: Secure Hash Algorithm 256 (SHA-256), JavaScript Object Notation (JSON), open source intelligence (OSINT), Uniform Resource Locator (URL), HyperText Markup Language (HTML), Portable Document Format (PDF), Content Security Policy (CSP), Zed Attack Proxy (ZAP), YAML Ain't Markup Language (YAML), Static Analysis Results Interchange Format (SARIF).

Knight writes the findings report from the engagement's audit chain and the run records, OSINT records and evidence the chain vouches for, and from nothing else. A report is pinned at one chain entry, its head: later scans and verdicts change nothing in it, and the same head, scope, notes file, renderer, tool catalog risk classes and verifier criteria table give the same bytes. The last two come from the tree rather than the chain, and step 3 below explains how lint names a change to either. The report never reads the clock; every time it shows is a chain entry's. Its sections follow the [findings report template](../templates/findings-report.md).

## The steps

1. `knight verify` replays each candidate finding with a second tool ([tools/web.md](tools/web.md#free-verification-replay)). Only the verifier moves a finding to verified.
2. The tester of record reads the findings and drops any they do not stand behind, one at a time, each with a signed entry:

   ```sh
   knight findings reject <engagement> <finding id> --reason "<why>" --scope <signed scope> --key <operator key> --pub <operator public key>
   ```

   The rejection is signed as a pause acknowledgement is: with the operator's key, and when the scope lists passkey approvers, with a passkey too, held to the scope's `approval_signers` ([passkeys.md](passkeys.md)). `--no-passkey` signs with the key file alone and works only when `approval_signers` includes `ed25519`. The finding becomes `dropped` with the result `rejected`, and no entry reopens it. Tests: `test_a_signed_rejection_drops_the_finding_with_its_reason`, `test_a_rejection_with_the_key_file_alone_is_refused_when_approvers_are_pinned`.
3. The tester writes the notes file (below) and renders both tiers:

   ```sh
   knight report render <engagement> --scope <signed scope> --pub <operator public key> --notes <notes file> [--at SEQ] [--tier full|sanitized|both] [-o DIR]
   ```

   `--at` pins the report at an earlier entry; the default is the current head. Both tiers come from one model and are rendered before either is written. Each file is kept owner only as `$KNIGHT_HOME/reports/<engagement>/at<head>-<tier>-<start of its SHA-256>.md`, and `-o` writes a copy into another folder, which must be one only you can write. `knight report sign` refuses a report in a folder other users can write, and every copy and signature file is written through a new temp file with a name nobody can predict, so a link planted beside it is never followed. Each write appends a `report_rendered` entry naming the tier, the head, the file's SHA-256, the renderer, and the SHA-256 of the notes file, of the scope's signed fields, of the by-design table, of the risk classes section 9 read from the tool catalog and of the verifier's criteria table when section 6 printed it. Those last two come from the tree rather than the chain, so lint names a change to either after rendering instead of reporting a line that differs. That entry changes no fact a plan rests on, so it makes no plan stale.
4. Lint each file:

   ```sh
   knight report lint <file> --engagement <engagement> --scope <signed scope> --pub <operator public key> --notes <notes file> [--signed]
   ```

   It exits 0 when every rule below holds, 1 with the problems listed, and 2 when the file, the chain, the notes file or the scope cannot be read.
5. Sign both tiers in one step:

   ```sh
   knight report sign <engagement> --full <full tier> --sanitized <sanitized tier> --notes <notes file> --scope <signed scope> --key <operator key> --pub <operator public key> [--no-passkey]
   ```

   [Signing](#signing) below says what it checks and signs. Then `knight report lint <file> ... --signed` checks each tier against its signature.

The golden lab reports, `tests/fixtures/report/golden-lab-full.md` and `golden-lab-sanitized.md`, are both tiers of the report of the bundled lab, rendered from the recorded nmap, naabu and ZAP output and the replays `knight verify` makes on the fake container backend. `test_the_golden_lab_reports_match` renders, signs and lints both tiers as signed before it compares their bytes with the committed pair, and it holds the clock, so each run gives the same bytes. A change to the verifier's criteria table, the tool catalog's risk classes, a chain entry on the lab path or any report line moves the pair. To regenerate it:

1. Start from a green tree with `KNIGHT_PARITY_WRITE` and `CI` unset. The test refuses to write a golden while `CI` is set.
2. Write the failing tests first and see them fail against the old pair.
3. Run `KNIGHT_PARITY_WRITE=1 KNIGHT_TEST_OPA=<a release binary> PYTHONPATH=src python -m pytest tests/test_report.py::test_the_golden_lab_reports_match -q -x`.
4. Run the same test without the variable and see it pass.
5. Review `git diff tests/fixtures/report/` against the changes the commit says it makes, and nothing else.
6. Commit the pair with the code change. Never edit a golden by hand: the chain behind it is hash linked, so a hand edit cannot match a render.

Four more fixtures in the same folder are compared by the `golden` helper in `tests/test_report.py` and are never regenerated: `report-1-one-entry-full.md`, `report-1-one-entry-sanitized.md`, `report-1-three-entries-full.md` and `report-1-three-entries-sanitized.md`. They hold the bytes main rendered for two chains before the `knight.report/2` renderer existed, which is what `knight.report/1` must still render, and they never move. It compares them even with `KNIGHT_PARITY_WRITE=1` set and never writes them, so a run with the variable over the whole file still leaves them as they are; a change that makes `knight.report/1` render other bytes fails their tests.

## The demo report

`knight demo --out DIR` makes this report from a recorded engagement of the bundled lab, `lab-001` under `demo/`, and runs no tool (`src/knight/demo.py`). It copies the recorded chain and sealed store into a temporary Knight home, verifies the chain and holds its head to the bundle's manifest, signs a copy of the lab scope with a throwaway operator key made for the run, renders both tiers at that head with `demo/notes.yaml`, signs them and lints each as signed, through the same functions `knight report render`, `sign` and `lint` call. The notes file names a fictional tester, and its summary says the engagement is a recorded replay and that the evidence key comes from a public seed. `DIR` then holds both tiers, their `.sig.json` files and `metrics.json`; the temporary home, with the throwaway key, is removed. The demo refuses to run on a machine with the root-owned anchor installed ([LIMITATIONS.md](../LIMITATIONS.md)).

`metrics.json` is a `knight.metrics/1` document from `src/knight/metrics.py`, counted from the same chain at the same head: verified, dropped and candidate findings as `knight report sign` counts the lists it signs, false positives, and coverage of the open services and ZAP rules the lab answer key, `lab/answer-key.yaml`, lists, each as found over expected in whole numbers. It names the head and the SHA-256 of the key. It is unsigned, and no claim in the report cites it. The key lists only what the recorded scans show, so it is a regression key for this lab. The demo's goldens are `tests/fixtures/demo/golden-demo-full.md`, `golden-demo-sanitized.md` and `golden-metrics.json`, compared by `test_the_demo_reports_equal_their_goldens_byte_for_byte` and `test_the_demo_metrics_equal_their_golden` in `tests/test_demo.py`; `scripts/make_demo.py` rebuilds the bundle and them ([demo/README.md](../demo/README.md)).

## Two tiers from one model

`report.build` reads the chain once, up to the head, and makes one model: every line of the report with its values, each value keeping its kind (host, address, path, parameter, URL, free text). `report.sanitize` turns that model into the sanitized tier's model, line for line, so a claim has one id in both tiers.

| Tier | Holds | Drops |
|------|-------|-------|
| Full | Everything below, for the engagement's own people: targets, addresses, ports, image digests, the scanner's evidence excerpts and attacks, each verified finding's reproduce block and criteria, the OSINT records and section 10 | Nothing |
| Sanitized | The same sections and claim ids. Hosts, addresses and the scope's targets become `H-` and `A-` handles, paths and parameter names `P-` handles, and URLs are rebuilt from the handles with only the scheme and port kept. The scope's targets and excluded entries appear as a count | Evidence excerpts and attacks, reproduce blocks and their criteria, image digests, scope entries, resolved addresses and open ports, OSINT records and their names (section 1 keeps their count), and all of section 10 |

A handle's digits are the ones `loot.handle` gives under the engagement's own key for the kind `host`, `address` or `path`. The same host gets the same handle in every report of one engagement and a different one in the next engagement. Handles are made again at each render and never stored, and the report never reads a loot value file or turns a handle back into a value. A loot handle in free text, `{loot:<kind>:L-<hexadecimal digits>}`, is cut to `{loot:<kind>}`. Free text (gate reasons, plan notes, failure text, verdict reasons and the tester's prose) passes an exact token replacement built from the model's own host, address, path and parameter values, longest first, ignoring case and in percent encoded form. What Knight makes itself (SHA-256 values, record file names and chain times) holds no target value and passes unchanged, and so do the names Knight, the catalog or the operator write, such as a lane, tool, profile, ZAP risk, result or basis. A finding id is a plain hash of the engagement, target, scheme, port, method, path, parameter and rule, so a reader who sees the rest could confirm a guess of the target and path against it; the sanitized tier and the signed statement give each finding a keyed id instead, `F-` and 24 hexadecimal digits of a hash-based message authentication code under the same engagement key. Knight records no command line in a report, so neither tier holds one.

The sanitized tier is a smaller copy for wider sharing, and the owner decides who receives it. Its free text is replaced where it matches a value the model holds, on a line or among the target side values the chain holds up to the head (each call's target and resolved address, each proof's entry and name, each OSINT query's subject, each lane stop's target and the scope's entries), and then wherever it reads as an address or a dotted host name. A path or other value Knight never parsed out of the target's output, and that has no host's shape, stays as written; lint rule 7 below checks for the values the model holds and for any address or host name left as text. M3 has no per item client approval of what the sanitized tier keeps.

**Not yet safe to forward.** The sanitized tier is known to print some target values that lint does not catch, so a sanitized report must not be forwarded outside the engagement until row X-sanitized-tier closes; see the LIMITATIONS row "The sanitized tier still prints some target values" ([LIMITATIONS.md](../LIMITATIONS.md)). `knight report render` says so on standard error each time it writes the sanitized tier, and `knight report sign` each time it signs one.

Tests: `test_the_sanitized_tier_holds_no_host_address_path_or_session_value`, `test_a_loot_handle_becomes_its_kind_only`, `test_one_host_gets_one_handle_per_engagement_and_another_in_the_next`, `test_both_tiers_share_claim_ids`.

## What each section holds

- **Header.** The engagement, the tier, the renderer, and the head: "As of audit chain entry N, hash H". A fixed sentence says the head has no outside anchor and the report is self attested ([LIMITATIONS.md](../LIMITATIONS.md)).
- **Claims.** Every line that states a fact ends with a marker, `<!--claim:cN-->`, which a Markdown viewer does not show. The evidence index at the end lists each claim: its kind, the chain entries it rests on with their hashes, and the record, evidence or scope SHA-256 it names. A count rests on every entry it counted.
- **Section 4, findings.** Only findings `findings.collect` gives as verified at the head and no `finding_rejected` entry names. A candidate never appears there. Each shows ZAP's risk and confidence as ZAP reported them, and the tester's severity with its reason from the notes beside them. A verified finding cites each replay entry its verdict rests on, from the finding's `reproduce.replays`: its "Reproduced by" claim and its "Verified" line name every one, and with more than one entry the full tier gives each its own "Replay k of n" line, whose claim names that entry's record and evidence, so lint rehashes each. A report rendered as `knight.report/1` names only the last replay entry of a verdict, and lint renders it again that way.
- **Section 6, attempts that did not produce a finding.** Every other finding: a dropped one with the verifier's reason or the tester's, and a candidate with its latest inconclusive verdict, a drop a later scan reported again with the drop and that scan, its replay with no verdict, or what the verifier would do with it. A dropped finding cites every replay entry its verdict rests on, an inconclusive verdict cites its `replay_entries`, and a replay with no verdict cites each replay call that names the finding. A report rendered as `knight.report/1` cites only the verdict's `replay_entry` when it names one, or the last replay call when no verdict was recorded. Only a report rendered as `knight.report/3`, the renderer new reports take, reads a verifier's drop a later scan reported again as a candidate; one rendered as `knight.report/1` or `knight.report/2` was written while a drop was final, so it reads the chain that way, lists such a finding as "Dropped" with the verifier's reason as it did, and lints clean. `knight report sign` lists the dropped and candidate ids as the pair's renderer read them. This is the "not verified and why" of [decision 0019](decisions/0019-finding-record.md).
- **Section 7, not tested and why.** Every scope target no call finished on; refused, failed and stopped calls and OSINT queries grouped by target, lane, tool and reason with their failure class ("unclassified" when the entry records no failure class); what the latest plan skipped; the tester's own rows from the notes; and what Knight does not test by design. The by-design rows come from one constant table, rest on no entry and so carry no claim; the table's SHA-256 is printed and recorded.
- **Section 8, stops and incidents.** Every halt, resume, lane stop, injection pause and its acknowledgement, credential revocation, revoked authorization, failed credential renewal, stopped OSINT source and chain repair, and the calls a stop ended.
- **Section 11, tester of record.** The tester's name, organization, qualifications and independence statement from the notes file.

Every line goes through `knight.output`: a value a target or a record could have written is one inert code span (`markdown_code`, and `markdown_cell` in a table), so it renders no link, image or HTML, and Knight's own text goes through `markdown_text`.

## The notes file

The tester of record writes one YAML file, checked against [schemas/report-notes.schema.json](../schemas/report-notes.schema.json):

- `tester`: `name`, `organization`, `qualifications` and `independence`.
- `summary`: the tester's summary for section 1.
- `findings`: per verified finding id, `why` it matters, how to `fix` it, and an optional `severity` with a `level` and a `reason`.
- `not_tested`: extra rows for section 7, each an `area` and a `reason`.

Every string in it is the tester's prose and renders only inside a fenced `tester-prose` block, so a reader and the linter can tell it apart from what Knight states. The prose may name only hosts, addresses, URLs and paths some claim holds (lint rule 6). The file's SHA-256 is recorded with each render and covered by the signature, so the tester named in a signed report is the one this file names. `tests/fixtures/report/notes-lab.yaml` is a filled example for the bundled lab.

## What lint checks

`knight report lint` checks one file against the chain:

1. The header names the engagement, the tier, the head and a renderer this version still renders, and a `report_rendered` entry names the file's SHA-256 with the same tier, head, renderer and hashes.
2. The chain verifies, and the head the report names is in it with the hash the report gives.
3. Rendered again from the chain at that head, with the notes file and scope whose SHA-256 the entry recorded and the same risk classes and criteria table, every line outside the `tester-prose` blocks is byte equal. A hand edited value fails here.
4. Every fact line carries a claim the evidence index lists; every entry a claim names is in the chain at the head with its hash; every SHA-256 a claim names is one its entries hold; and every run record, OSINT record and evidence file those entries name is read and hashed again. One flipped evidence byte fails here.
5. Section 4 holds only findings verified at the head that no rejection names, so a candidate there fails. The sanitized tier is checked by keyed ids. Each rejection up to the head carries a signature that verifies with the operator's public key, by a signer the scope's signer policy takes; `knight findings` cannot check that, since it holds no public key, so lint and sign do.
6. The tester's prose names no host, address, URL or path that no claim holds, and in the sanitized tier none at all except handles.
7. In the sanitized tier only: no target written value or tester prose holds a host, address, path or parameter name of the full model, no value a target or Knight's free text wrote holds an address or a dotted host name that is not a handle, no line holds a loot handle, a raw finding id or a link to a host that is not a handle, and no line holds the text of a scanner's evidence excerpt or attack, found whole: a short excerpt counts only as a whole value, so it is not found inside a hash or a word.
8. With `--signed`: a `report_signed` entry names the file's SHA-256 for its tier, and every one that does carries a statement naming this report, a signature that verifies with the operator's public key, a signer the scope's signer policy takes, as its verified set the findings section 4 holds, and as its not tested list the SHA-256 of section 7 of the sanitized tier. Both tiers come from one model, so that digest pins the same list as the full tier's section 7, and the signature file beside the sanitized tier holds no digest of text that tier hides.

A problem under rule 6 or 7 names the line and the kind of value it found, never the value. Lint runs where the engagement's chain lives; a recipient without that chain cannot run it.

Tests: `test_the_rendered_lab_report_lints` (the unit form of the M3 exit), `test_a_fact_line_with_no_claim_fails`, `test_a_claim_naming_a_missing_entry_fails`, `test_one_flipped_evidence_byte_fails`, `test_a_hand_edited_value_fails_the_rerender`, `test_tester_prose_naming_an_unclaimed_host_fails`, `test_a_candidate_in_section_4_fails`, `test_a_sanitized_report_holding_a_target_fails`, `test_lint_signed_fails_a_file_no_signature_names`.

## Signing

`knight report sign` is the tester of record's one signed step over a report. Both files must lint and be the full and the sanitized tier of one render, at one head with one notes file and scope. It prints what will be signed: the head, the verified findings with their titles, the dropped and candidate ids, the rows of section 7, both tiers' SHA-256 and the tester's name. Then it signs one canonical JSON statement over the engagement, the head, the renderer, both tiers' SHA-256, the keyed ids of the findings verified, dropped and still candidates at the head, the SHA-256 of the sanitized tier's section 7, the notes file's SHA-256, the tester's name and organization, the operator and the time.

The signer policy is the scope's, as for approvals: the operator's key, and when the scope lists passkey approvers, a passkey over the same statement under `approval_signers`. In solo mode the operator is the tester of record. The command appends a `report_signed` entry, which makes no plan stale, and writes `<file>.sig.json` beside each tier with the statement, the signature in hexadecimal and the signer. Signing moves no finding: the verified set is what the chain holds at the head, and a finding the tester does not stand behind is rejected first. Candidates may remain at sign time; the statement lists them, and section 4 never holds them.

In M3 a recipient checks a `.sig.json` by hand: the Ed25519 signature verifies over the statement's bytes with the operator's public key, and the statement's SHA-256 for the tier equals the received file's.

Tests: `test_sign_records_report_signed_with_both_hashes_and_the_set`, `test_sign_refuses_a_report_that_does_not_lint`, `test_report_signed_stales_no_plan`, `test_sign_follows_the_scope_signer_policy`, and for the bundled lab `test_the_golden_lab_reports_match`, which renders, signs and lints both tiers and compares them with `tests/fixtures/report/golden-lab-full.md` and `golden-lab-sanitized.md`.

## Limits

- The head behind a report, signed or not, is not anchored outside the machine that wrote the chain, so the report is self attested: someone who can rewrite the chain there can change what a new render says. A report for a real client waits for the outside anchor ([LIMITATIONS.md](../LIMITATIONS.md)).
- Report files stay plaintext and owner only under `$KNIGHT_HOME/reports/<engagement>/`, by design for now ([decision 0033](decisions/0033-legal-hold-close-and-backups.md), [LIMITATIONS.md](../LIMITATIONS.md)). `knight engagement close` leaves them and names the folder, and sealing reports is not yet scheduled. A copy written with `-o` is the owner's to protect.
- Any change to the rendered bytes takes a new renderer version, and the old renderer stays so older reports still lint. `knight.report/3` (2026-11-05) is the first change to what the report reads rather than how it cites: it reads a drop a later scan reported again as reopened ([decision 0019](decisions/0019-finding-record.md)), and `knight.report/1` and `knight.report/2` keep every drop final.

## SARIF export

`knight report sarif` and `knight ci` write the same findings and coverage this report holds as a SARIF 2.1.0<!--fact:sarif_version--> document, built from the full model at one head by `sarif.document` ([ci.md](ci.md)). A finding section 4 lists is a `fail` result at a level by ZAP's risk, a candidate whose latest verdict is inconclusive is an `open` result, each fact line of section 7 is an `open` or `notApplicable` coverage result carrying the chain entries its claim names, and each by-design row is a `notApplicable` result carrying the by-design table's SHA-256; dropped findings, other candidates and the tester's own rows are left out. The document holds metadata and hashes only: Knight's own rule ids, fixed messages, the finding's target and its own path cut before any query, fragment, path parameter or loot placeholder, fingerprints, and the record, evidence and chain entry hashes, never an evidence excerpt, an attack, a title, a reason, a loot handle or the tester's prose. The rest of the path is kept as the crawl found it, so a value carried in a path segment can reach the document ([LIMITATIONS.md](../LIMITATIONS.md)). Writing it appends nothing to the chain and changes no rendered report or signature.

## HTML and PDF, named and not built

Markdown is the only rendered format today. The two formats below are a plan, with no code behind them:

- **HTML.** An `output.html` encoder escaping `& < > " '` and the characters `terminal` escapes, rendered from the same model and never by converting the Markdown, so no Markdown engine sees target text. A CSP meta element of `default-src 'none'; style-src 'unsafe-inline'`, no script and no remote font or image; links only to the evidence index anchors; claims as `data-claim` attributes, so lint's re-render compares the same model output; and one more format value in `report_rendered`.
- **PDF.** Made from the HTML by a renderer pinned by digest in a container with no network (headless Chromium or WeasyPrint), as PDF/A for retention, with the source HTML's SHA-256 in the PDF metadata. Lint and the signature stay on the source bytes; a signature inside the PDF is a later choice. The renderer needs a catalog entry and an image, as every other tool does.
