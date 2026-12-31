# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/18`\.

As of audit chain entry 11\, hash `6e8dfeb6175ab45f9fc1278411c5d49dcf9d0d92175052a9d921afb7fd347f3c`\. That entry was written `2027-12-30T10:00:00.013000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `1fedd7ab6267ca8d2be59df0b346d311edfb87fd19f0bc79585da8b382815c2b`\, scope SHA\-256 `b428baeb02072a0a183b6348a1c3c1f6be2688253bf204dd765d7e28a8b4e60c`\.

## 1\. Summary

```tester-prose
One small profile of discovery techniques was planned, signed once and run on the lab's own emulation host, and the lab's sensor file was read afterwards. The profile names no threat group.
```

- Finished calls\: 2\, on 1 target\. <!--claim:c1-->
- Verified findings\: 0\. <!--claim:c2-->
- Candidate findings no second tool has reproduced\: 0\. <!--claim:c2-->
- OSINT facts records\: 0\. <!--claim:c3-->
- Checks of the owner\'s proof\: 0\. <!--claim:c4-->

## 2\. Scope and authorization

- Scope SHA\-256 `b428baeb02072a0a183b6348a1c3c1f6be2688253bf204dd765d7e28a8b4e60c`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c5-->
- Authorization mode\: `self_owned`\. <!--claim:c5-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c5-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c5-->
- Target in scope\: `172.18.0.2`\. <!--claim:c5-->

## 3\. Methodology

- Lane `emulate`\, tool `invoke-atomic`\, profile `run`\: 2 finished calls\. <!--claim:c1-->
- Tool `invoke-atomic` ran from image `knight-invoke-atomic:fake`\. <!--claim:c1-->
- Approval basis `batch`\: 2 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c6-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

No finding was verified as of audit chain entry 11\.

## 5\. Detection results

The Joust judged each step below against Falco alerts Knight read from a file\. Each verdict entry names that file by its SHA\-256\, which the evidence index gives\. An alert matches a step by its time and its two addresses\. A step is `alerted` when an alert that matched it is at or above the threshold the signed scope names\, `logged_silent` when every alert that matched it is below that threshold\, and `invisible` when no alert matched it\. Fidelity names how a step\'s traffic was made\, and each fidelity is counted apart\. This report holds no text an alert carried\.

- Run `m6-exit`\, tool `invoke-atomic`\, profile `run`\, target `172.18.0.2`\, source address `172.18.0.250`\: `alerted`\, highest priority `Notice`\, threshold `Notice`\, fidelity `tool_signature`\, ATT\&CK techniques `T1082`\. <!--claim:c7-->
- Run `m6-exit`\, tool `invoke-atomic`\, profile `run`\, target `172.18.0.2`\, source address `172.18.0.250`\: `alerted`\, highest priority `Notice`\, threshold `Notice`\, fidelity `tool_signature`\, ATT\&CK techniques `T1087.001`\. <!--claim:c8-->
- Fidelity `tool_signature`\, 2 steps\: `alerted` 2\, `logged_silent` 0\, `invisible` 0\. <!--claim:c9-->
- Steps the Joust judges that no verdict entry names\: 0\. A call the Joust does not judge is not counted here\. <!--claim:c9-->
- Adversary profile `lab-discovery`\: the plan names 7 techniques\. 2 with a verdict\, 5 with none\, and 0 that Knight never runs\. <!--claim:c10-->
- Adversary profile `lab-discovery`\, technique `T1082`\, 1 step\: `alerted` 1\. <!--claim:c7-->
- Adversary profile `lab-discovery`\, technique `T1087.001`\, 1 step\: `alerted` 1\. <!--claim:c8-->
- Adversary profile `lab-discovery`\, ran\, and no verdict names it\: none\. <!--claim:c10-->
- Adversary profile `lab-discovery`\, called\, and not shown to have run\: none\. <!--claim:c10-->
- Adversary profile `lab-discovery`\, no call\'s outcome names it\: `T1135`\, `T1069`\, `T1018`\, `T1049`\, `T1033`\. <!--claim:c10-->
- Adversary profile `lab-discovery`\, steps of other plans that name one of these techniques\, not counted\: 0\. <!--claim:c10-->

A verdict speaks of a step\'s traffic\: alerted says that an alert matched the step by its time and its two addresses\, and not that the technique was recognized\. A score is no test of the group a profile is named for\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

No finding was reported as of audit chain entry 11\.

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Skipped by the planner at audit chain entry 2\: `172.18.0.2`\: `unknown: step 3 (T1135) names no Atomic test, so it is not planned`\. <!--claim:c10-->
- Skipped by the planner at audit chain entry 2\: `172.18.0.2`\: `unknown: step 4 (T1069) names no Atomic test, so it is not planned`\. <!--claim:c10-->
- Skipped by the planner at audit chain entry 2\: `172.18.0.2`\: `unknown: step 5 (T1018) names no Atomic test, so it is not planned`\. <!--claim:c10-->
- Skipped by the planner at audit chain entry 2\: `172.18.0.2`\: `unknown: step 6 (T1049) names no Atomic test, so it is not planned`\. <!--claim:c10-->
- Skipped by the planner at audit chain entry 2\: `172.18.0.2`\: `unknown: step 7 (T1033) names no Atomic test, so it is not planned`\. <!--claim:c10-->

```tester-prose
Area: The five techniques of the profile with no test in the image
Reason: The plan names each and makes no call for it.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `add80e9d45115f535fd3792ca19cf403bfb5dc1fdf507fa95162c27ee36e34bb`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan runs\, under a signed approval\, in knight\-net\: a virtual machine of Knight\'s own\, confined from the host\'s side\, where each call runs under runc behind its own guard and records its isolation basis\. It does not run under gVisor\; decision 0020 records why\, and the risks that remain\. Out of band callbacks\, the two account replayer and the browser crawl come later in milestone M3b\.

By design\: Authenticated testing\: This version of Knight holds no account on a target\; every web call ran without logging in\.

By design\: Mobile applications\: Knight has no lane for mobile applications\.

By design\: MCP servers run as a local program \(stdio\)\: Knight refuses a stdio server in this version\. Starting one would run untrusted code on Knight\'s own machine\, which only a later virtual machine path may do\. Servers reached over the network are tested\.

By design\: Hosted AI models\: Knight\'s attacker and scorer models run on a local runner only in this version\, so no hosted model was used for them\: a hosted model would carry planted canary text off the machine\.

- Adversary profile `lab-discovery`\: 5 of the 7 techniques it names have no verdict in this engagement\. Section 5 lists each\. <!--claim:c10-->

## 8\. Stops and incidents

No stop or incident was recorded as of audit chain entry 11\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: exploit\. <!--claim:c1-->
- Tool `invoke-atomic`\, profile `run`\: risk class exploit\, 2 runs\. <!--claim:c1-->

Changes the change log records\, one line each\. Each row\'s undo word says what would undo that change\.

- Change started at audit chain entry 5\: kind `emulate`\, tool `invoke-atomic`\, profile `run`\, target `172.18.0.2`\, scheme (empty)\, port `22`\, undo `see_evidence`\; not known whether it was sent\: treat the target as changed\, no status recorded\; it holds fields this renderer does not print\. <!--claim:c11-->
- Change started at audit chain entry 7\: kind `emulate`\, tool `invoke-atomic`\, profile `run`\, target `172.18.0.2`\, scheme (empty)\, port `22`\, undo `see_evidence`\; not known whether it was sent\: treat the target as changed\, no status recorded\; it holds fields this renderer does not print\. <!--claim:c12-->

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Run `m6-exit`\, record `20271230T100000006000Z-invoke-atomic-done.json`\: lane `emulate`\, tool `invoke-atomic`\, profile `run` on `172.18.0.2` at `172.18.0.2`\: no parsed results\. <!--claim:c13-->
- Run `m6-exit`\, record `20271230T100000008000Z-invoke-atomic-done.json`\: lane `emulate`\, tool `invoke-atomic`\, profile `run` on `172.18.0.2` at `172.18.0.2`\: no parsed results\. <!--claim:c14-->

## 11\. Tester of record

I reviewed every finding in section 4\, and I am the tester of record for this report\.

```tester-prose
Name: Avery Example
Organization: Example Testing Ltd
Qualifications: Ten years of testing what a sensor sees
Independence: Independent of the people who run the tested systems
```

Signature\: the `report_signed` entry that names this file\'s SHA\-256\.

## Evidence index

Each claim\, the audit chain entries it rests on with their hashes\, and the record\, evidence or scope SHA\-256 it names\.

| Claim | Kind | Chain entries | Entry hashes | SHA\-256 |
|---|---|---|---|---|
| c1 | `call` | 6\, 8 | `abb89285e237461c81f6346158d9b4ecfca3c07c9bdac9b30e1d545fc82ac259`\, `b2dbd23af645e02a14c112d6b177919821fa94b234a0cbcbeea07c65ed749c20` | `505bb5e2cafcb833c7d793accbfd679e557b4c172d4eb8de04da81cc75e14bb7`\, `d22265452623e58a285348a398c4233e0e8966ec08ee31d24a891181e8c6f4b4` |
| c2 | `finding` | 11 | `6e8dfeb6175ab45f9fc1278411c5d49dcf9d0d92175052a9d921afb7fd347f3c` | none |
| c3 | `osint_facts` | 11 | `6e8dfeb6175ab45f9fc1278411c5d49dcf9d0d92175052a9d921afb7fd347f3c` | none |
| c4 | `authorization_check` | 11 | `6e8dfeb6175ab45f9fc1278411c5d49dcf9d0d92175052a9d921afb7fd347f3c` | none |
| c5 | `scope` | none | none | `b428baeb02072a0a183b6348a1c3c1f6be2688253bf204dd765d7e28a8b4e60c` |
| c6 | `plan` | 11 | `6e8dfeb6175ab45f9fc1278411c5d49dcf9d0d92175052a9d921afb7fd347f3c` | none |
| c7 | `joust_verdict` | 6\, 10 | `abb89285e237461c81f6346158d9b4ecfca3c07c9bdac9b30e1d545fc82ac259`\, `2930bb359d1ca9672e6f1b02a068e3b3ee1820b219caa3c0ed6e4defcb30126a` | `03f861114a403ac69d16ea6946053b27c17a739ff897160d4daf1e19286d4203` |
| c8 | `joust_verdict` | 8\, 11 | `b2dbd23af645e02a14c112d6b177919821fa94b234a0cbcbeea07c65ed749c20`\, `6e8dfeb6175ab45f9fc1278411c5d49dcf9d0d92175052a9d921afb7fd347f3c` | `03f861114a403ac69d16ea6946053b27c17a739ff897160d4daf1e19286d4203` |
| c9 | `joust_verdict` | 6\, 8\, 10\, 11 | `abb89285e237461c81f6346158d9b4ecfca3c07c9bdac9b30e1d545fc82ac259`\, `b2dbd23af645e02a14c112d6b177919821fa94b234a0cbcbeea07c65ed749c20`\, `2930bb359d1ca9672e6f1b02a068e3b3ee1820b219caa3c0ed6e4defcb30126a`\, `6e8dfeb6175ab45f9fc1278411c5d49dcf9d0d92175052a9d921afb7fd347f3c` | `03f861114a403ac69d16ea6946053b27c17a739ff897160d4daf1e19286d4203` |
| c10 | `plan` | 2 | `ef247031245218734abaa93d46edaa41e0a7f7fd668f7a4580650cdb2d79d017` | none |
| c11 | `call` | 5\, 6 | `c633670f73a5cf76be02552948f79dff674caf06e0c99f357e4607e8204112cc`\, `abb89285e237461c81f6346158d9b4ecfca3c07c9bdac9b30e1d545fc82ac259` | `505bb5e2cafcb833c7d793accbfd679e557b4c172d4eb8de04da81cc75e14bb7` |
| c12 | `call` | 7\, 8 | `3d2ad409dfb20eb0bc0ff00d6df4e70ec5cf5b09e0760cb3c80c37618208de05`\, `b2dbd23af645e02a14c112d6b177919821fa94b234a0cbcbeea07c65ed749c20` | `d22265452623e58a285348a398c4233e0e8966ec08ee31d24a891181e8c6f4b4` |
| c13 | `call` | 6 | `abb89285e237461c81f6346158d9b4ecfca3c07c9bdac9b30e1d545fc82ac259` | `505bb5e2cafcb833c7d793accbfd679e557b4c172d4eb8de04da81cc75e14bb7`\, `551a0036da9f47193e1ba6f80e4dd87a2165da88e287d3546ee9c3de91e2a33a` |
| c14 | `call` | 8 | `b2dbd23af645e02a14c112d6b177919821fa94b234a0cbcbeea07c65ed749c20` | `d22265452623e58a285348a398c4233e0e8966ec08ee31d24a891181e8c6f4b4`\, `ec83c361b5ae7cc61e978864edb7ed52b55f2565e5ab8048678e56121400c14a` |
