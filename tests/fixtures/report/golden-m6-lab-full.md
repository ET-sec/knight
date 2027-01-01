# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/20`\.

As of audit chain entry 11\, hash `b4bf6a9ed0628b5e3fdf539365da5b3c2f7b4450ae0ee3b481e4db1b2bb0af00`\. That entry was written `2027-12-30T10:00:00.013000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `1fedd7ab6267ca8d2be59df0b346d311edfb87fd19f0bc79585da8b382815c2b`\, scope SHA\-256 `b428baeb02072a0a183b6348a1c3c1f6be2688253bf204dd765d7e28a8b4e60c`\.

## 1\. Summary

```tester-prose
One small profile of discovery techniques was planned, signed once and run on the lab's own emulation host, and the lab's sensor file was read afterwards. The profile names no threat group.
```

- Finished calls\: 2\, on 1 target\. <!--claim:c1-->
- Verified findings\: 0\. <!--claim:c2-->
- Candidate findings Knight\'s verifier has not confirmed\: 0\. <!--claim:c2-->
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

Not tested by design\, from Knight\'s fixed table with SHA\-256 `550347477c47dadc9d5090cd2d89c4330f64df066d533a1ca120b32dad6e509e`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan runs\, under a signed approval\, in knight\-net\: a virtual machine of Knight\'s own\, confined from the host\'s side\, where each call runs under runc behind its own guard and records its isolation basis\. It does not run under gVisor\; decision 0020 records why\, and the risks that remain\. Exploit class web work that no signed approval named did not run\. Knight reads callbacks from its own listener alone\, so a blind weakness on a target that cannot reach that listener is not shown\.

By design\: Authenticated testing\: Knight signs in only with a test account the signed scope names\, in a call that names it\. ZAP\'s scans and the crawls run without signing in\, so what only a signed\-in user sees is not scanned there\.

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

- Change started at audit chain entry 5\: kind `emulate`\, tool `invoke-atomic`\, profile `run`\, target `172.18.0.2`\, scheme (empty)\, port `22`\; Atomic test `cccb070c-df86-4216-a5bc-9fb60c74e27c` of technique `T1082`\, signed in as account `atomic`\, undo `see_evidence`\; not known whether it was sent\: treat the target as changed\, no status recorded\. <!--claim:c11-->
- Change started at audit chain entry 7\: kind `emulate`\, tool `invoke-atomic`\, profile `run`\, target `172.18.0.2`\, scheme (empty)\, port `22`\; Atomic test `f8aab3dd-5990-4bf8-b8ab-2226c951696f` of technique `T1087.001`\, signed in as account `atomic`\, undo `see_evidence`\; not known whether it was sent\: treat the target as changed\, no status recorded\. <!--claim:c12-->

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Run `m6-exit`\, record `20271230T100000006000Z-invoke-atomic-done.json`\: lane `emulate`\, tool `invoke-atomic`\, profile `run` on `172.18.0.2` at `172.18.0.2`\: 1 other result\. <!--claim:c13-->
- Run `m6-exit`\, record `20271230T100000008000Z-invoke-atomic-done.json`\: lane `emulate`\, tool `invoke-atomic`\, profile `run` on `172.18.0.2` at `172.18.0.2`\: 1 other result\. <!--claim:c14-->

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
| c1 | `call` | 6\, 8 | `e8f9221fd39db6f20abde1e8ffe8cfd450d13f008b1ce9aebb1bd5a09ae6d244`\, `3663cb17f0e412869e3bb2ac5a57355038464ed1835c75fca6dff654cd0ba913` | `6c27f9a4782d8730ef6196bd34ddb4b209cb1ec6e9396cf6c9ec30e7cde5decf`\, `15fb963c2ac524bc27a0d0a949177fb496c1551bb64fe364d151518320c88c7b` |
| c2 | `finding` | 11 | `b4bf6a9ed0628b5e3fdf539365da5b3c2f7b4450ae0ee3b481e4db1b2bb0af00` | none |
| c3 | `osint_facts` | 11 | `b4bf6a9ed0628b5e3fdf539365da5b3c2f7b4450ae0ee3b481e4db1b2bb0af00` | none |
| c4 | `authorization_check` | 11 | `b4bf6a9ed0628b5e3fdf539365da5b3c2f7b4450ae0ee3b481e4db1b2bb0af00` | none |
| c5 | `scope` | none | none | `b428baeb02072a0a183b6348a1c3c1f6be2688253bf204dd765d7e28a8b4e60c` |
| c6 | `plan` | 11 | `b4bf6a9ed0628b5e3fdf539365da5b3c2f7b4450ae0ee3b481e4db1b2bb0af00` | none |
| c7 | `joust_verdict` | 6\, 10 | `e8f9221fd39db6f20abde1e8ffe8cfd450d13f008b1ce9aebb1bd5a09ae6d244`\, `a4d77d67994e10f09301208c430f8f4c9f1b4254d78df58c79236e1ad849d626` | `03f861114a403ac69d16ea6946053b27c17a739ff897160d4daf1e19286d4203` |
| c8 | `joust_verdict` | 8\, 11 | `3663cb17f0e412869e3bb2ac5a57355038464ed1835c75fca6dff654cd0ba913`\, `b4bf6a9ed0628b5e3fdf539365da5b3c2f7b4450ae0ee3b481e4db1b2bb0af00` | `03f861114a403ac69d16ea6946053b27c17a739ff897160d4daf1e19286d4203` |
| c9 | `joust_verdict` | 6\, 8\, 10\, 11 | `e8f9221fd39db6f20abde1e8ffe8cfd450d13f008b1ce9aebb1bd5a09ae6d244`\, `3663cb17f0e412869e3bb2ac5a57355038464ed1835c75fca6dff654cd0ba913`\, `a4d77d67994e10f09301208c430f8f4c9f1b4254d78df58c79236e1ad849d626`\, `b4bf6a9ed0628b5e3fdf539365da5b3c2f7b4450ae0ee3b481e4db1b2bb0af00` | `03f861114a403ac69d16ea6946053b27c17a739ff897160d4daf1e19286d4203` |
| c10 | `plan` | 2 | `baf9d1c3851b8138be685e343906b0ac7632ffac87a5aedbab86e1f4bf584815` | none |
| c11 | `call` | 5\, 6 | `4efccd89adea7cd2479a8c7074236024b837f47502ca44e90b4bf3dd1e99fa87`\, `e8f9221fd39db6f20abde1e8ffe8cfd450d13f008b1ce9aebb1bd5a09ae6d244` | `6c27f9a4782d8730ef6196bd34ddb4b209cb1ec6e9396cf6c9ec30e7cde5decf` |
| c12 | `call` | 7\, 8 | `9340638d88bb02b12f160e471075ab3331bd878ae6dea9d158ba9c793ad5bce3`\, `3663cb17f0e412869e3bb2ac5a57355038464ed1835c75fca6dff654cd0ba913` | `15fb963c2ac524bc27a0d0a949177fb496c1551bb64fe364d151518320c88c7b` |
| c13 | `call` | 6 | `e8f9221fd39db6f20abde1e8ffe8cfd450d13f008b1ce9aebb1bd5a09ae6d244` | `6c27f9a4782d8730ef6196bd34ddb4b209cb1ec6e9396cf6c9ec30e7cde5decf`\, `551a0036da9f47193e1ba6f80e4dd87a2165da88e287d3546ee9c3de91e2a33a` |
| c14 | `call` | 8 | `3663cb17f0e412869e3bb2ac5a57355038464ed1835c75fca6dff654cd0ba913` | `15fb963c2ac524bc27a0d0a949177fb496c1551bb64fe364d151518320c88c7b`\, `ec83c361b5ae7cc61e978864edb7ed52b55f2565e5ab8048678e56121400c14a` |
