# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/9`\.

As of audit chain entry 24\, hash `f60863088c97d0950c994bb396f09aad3bba8eb7915474612063b121afd5b33a`\. That entry was written `2027-12-31T10:00:00.039000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `2c8dc7a5125deea1206e4c9a0a2a9cab84754a05983002ba64e08eba869a6f61`\, scope SHA\-256 `480bdfdf79690490baa34c32da53a692121b67e6c7a9add03ba555d4ec76c919`\.

## 1\. Summary

```tester-prose
The lab shop was tested with Knight's exploit class web work. An injection was replayed with a control send and verified, and a second one was shown fixed by a retest. A blind probe drew a callback. Two lab accounts could read each other's objects, and a signed-in socket opened from a foreign site. The changes the tests made are listed for the shop's people to undo.
```

- Finished calls\: 11\, on 1 target\. <!--claim:c1-->
- Verified findings\: 5\. <!--claim:c2-->
- Candidate findings no second tool has reproduced\: 0\. <!--claim:c3-->
- OSINT facts records\: 0\. <!--claim:c4-->
- Checks of the owner\'s proof\: 0\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `480bdfdf79690490baa34c32da53a692121b67e6c7a9add03ba555d4ec76c919`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->
- Target in scope\: `juice-shop.lab.test`\. <!--claim:c6-->

## 3\. Methodology

- Lane `web`\, tool `replay`\, profile `active`\: 3 finished calls\. <!--claim:c7-->
- Lane `web`\, tool `replay`\, profile `race`\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `send`\: 1 finished call\. <!--claim:c9-->
- Lane `web`\, tool `signin`\, profile `seed`\: 1 finished call\. <!--claim:c10-->
- Lane `web`\, tool `signin`\, profile `swap`\: 1 finished call\. <!--claim:c11-->
- Lane `web`\, tool `signin`\, profile `upgrade`\: 1 finished call\. <!--claim:c12-->
- Lane `web`\, tool `smugglex`\, profile `scan`\: 1 finished call\. <!--claim:c13-->
- Lane `web`\, tool `zap`\, profile `active`\: 2 finished calls\. <!--claim:c14-->
- Approval basis `none recorded`\: 11 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c15-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-5ce86cdddc93330bc4588b64`\: `Blind server-side request forgery probe`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/zzcbpath`\, parameter `zzcbparam`\. <!--claim:c16-->
- Risk `high`\, confidence `low`\, in Knight\'s own fixed words for a probe of this rule\: ZAP reported no alert for it\. <!--claim:c16-->
- Weakness\: CWE\-918\; OWASP Top 10 2021\: A10\:2021\. <!--claim:c16-->
- Attack the scanner sent\: `cafecafe-cafe-cafe-cafe-cafecafecafe`\. <!--claim:c16-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `active`\. <!--claim:c16-->
- Source\: run `o1`\, record `20271231T100000012000Z-zap-done.json`\, evidence `9214e91dbe4dfeb79ea17ae58e1a8cc8fd268ba45c21273c1dd4fbc2a8d7a9bd`\. <!--claim:c17-->
- Confirmed by a callback\: run `v9` read Knight\'s callback listener at audit chain entry 13\, and interaction 1 of its log carries a token the scan at audit chain entry 8 recorded it sent\. The listener gives SHA\-256 `0000000000000000000000000000000000000000000000000000000000000001` for that request\'s bytes\: its own figure\, for bytes Knight does not keep\. The listener\'s whole log\, which Knight does keep\, is evidence `cd38c3ec1b9a4333fbe74f25a4719c126383bb7ff04974cb3765231e7b5113b3`\. <!--claim:c18-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 14\, written `2027-12-31T10:00:00.023000Z`\, judged on the read of the listener at audit chain entry 13\: `a request carrying this call's token reached Knight's listener after the call began, recorded at audit chain entry 13`\. <!--claim:c19-->

A callback shows that a request carrying the token this scan sent reached Knight\'s callback listener after the scan began\. The listener records no sender and no time\, so it does not show which host sent the request\.

The tester\'s notes hold nothing for this finding\.

### Finding `F-77f772b6fd659788d8e189e1`\: `A signed-in WebSocket handshake from a foreign Origin`

- Affected\: `juice-shop.lab.test`\, `GET` `https://juice-shop.lab.test:3000/ws`\. <!--claim:c20-->
- Account\: account `zqsocket` signed in\, and the handshake was asked from a foreign Origin\. <!--claim:c20-->
- Weakness\: CWE\-1385\. <!--claim:c20-->
- Basis\: `observed`\; reported by lane `web`\, tool `signin`\, profile `upgrade`\. <!--claim:c20-->
- Source\: run `u1`\, record `20271231T100000019000Z-signin-done.json`\, evidence `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba`\. <!--claim:c21-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 17\, written `2027-12-31T10:00:00.029000Z`\, judged on the upgrade call\'s own record at audit chain entry 12\, with no request sent again\: a signed\-in handshake from this foreign Origin opened a socket in every round both with Fetch Metadata and without it\, and the handshake with no session and no Fetch Metadata did not\, with a session cookie that a browser which sends cross\-site cookies sends\. <!--claim:c22-->
- Differential\: round 1\: own Origin 101\, foreign Origin 101\, foreign Origin with Fetch Metadata 101\, no session 403\; round 2\: own Origin 101\, foreign Origin 101\, foreign Origin with Fetch Metadata 101\, no session 403\; round 3\: own Origin 101\, foreign Origin 101\, foreign Origin with Fetch Metadata 101\, no session 403\. <!--claim:c23-->

The WebSocket Origin check signs in as one test account and asks one endpoint for a socket three times\, each round with four handshakes\: with the target\'s own Origin\, from a foreign Origin with and without the Fetch Metadata a browser sends\, and with no session\, all in one call\. It sends no frame\, and shows that a page on one foreign Origin could open a socket as that lab account\, not what the socket would let it read or do\.

The tester\'s notes hold nothing for this finding\.

### Finding `F-932d2f5098e0fab32598a83e`\: `SQL Injection`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/rest/products/search?q=%27%28`\, parameter `q`\. <!--claim:c24-->
- ZAP risk `high`\, confidence `medium`\, as ZAP reported them\. <!--claim:c24-->
- Weakness\: CWE\-89\; OWASP Top 10 2021\: A03\:2021\. <!--claim:c24-->
- Evidence excerpt the scanner kept\: `HTTP/1.1 500 Internal Server Error`\. <!--claim:c24-->
- Attack the scanner sent\: `'(`\. <!--claim:c24-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `active`\. <!--claim:c24-->
- Source\: run `za`\, record `20271231T100000001000Z-zap-done.json`\, evidence `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026`\. <!--claim:c25-->
- Reproduced by lane `web`\, tool `replay`\, profile `active`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/rest/products/search?q=%27%28`\, request SHA\-256 `51fc150cfc224c51697d79ed3f2a8f8fe32a737654e4db1bb1dc5f426fda3a08`\, evidence `770e8d6888b27ff770e3ed3b5c9edd6f1c6abf6563c48d3ec7318fbff44e214c`\. <!--claim:c26-->
- Request of the replay call at audit chain entry 2\: `GET` `http://juice-shop.lab.test:3000/rest/products/search?q=%27%28`\, parameter `q`\, request SHA\-256 `51fc150cfc224c51697d79ed3f2a8f8fe32a737654e4db1bb1dc5f426fda3a08`\, control request SHA\-256 `b166b7e3bb4d3777e7c0795ebbeb5dafabd0321a0043fe60d26a444c6e9dd1ea`\, with no body\. <!--claim:c26-->
- Criteria the replies were judged by\: `[{"kind": "body_contains", "name": "body", "value": "SQLITE_ERROR"}]`\. <!--claim:c26-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 3\, written `2027-12-31T10:00:00.005000Z`\, judged on replay entry 2\: `all 3 replies met every criterion, and the control send without the attack value held no marker of the row`\. <!--claim:c27-->
- Differential\: the control send without the attack value got status 200\, 31 bytes\, and arrived whole\; the payload sends got 500\, 500 and 500\, and 3 of the 3 held a marker the criteria read\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-abec2176678d6d78256ee9d9`\: `One account may read an object another account owns`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:8080/api/notes/1`\. <!--claim:c29-->
- Accounts\: account `zqreader` read what account `zqholder` owns\. <!--claim:c29-->
- Weakness\: CWE\-639\; OWASP Top 10 2021\: A01\:2021\; OWASP API Security Top 10 2023\: API1\:2023\. <!--claim:c29-->
- Basis\: `observed`\; reported by lane `web`\, tool `signin`\, profile `swap`\. <!--claim:c29-->
- Source\: run `s1`\, record `20271231T100000014000Z-signin-done.json`\, evidence `18e8fa2efa188ab6ff2dac678792668d75c11bfed85aec9e92d7a5911b5c60ab`\. <!--claim:c30-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 15\, written `2027-12-31T10:00:00.025000Z`\, judged on the swap call\'s own record at audit chain entry 9\, with no request sent again\: `the actor read the owner's object in every round, and a read with no session did not`\. <!--claim:c31-->
- Differential\: round 1\: owner 200\, the other account 200\, no session 401\; round 2\: owner 200\, the other account 200\, no session 401\; round 3\: owner 200\, the other account 200\, no session 401\. <!--claim:c32-->

The two\-account read signs in as both test accounts and reads one object three times as the owner\, as the other account and with no session\, all in one call\; it reads only\, and shows what those two lab accounts could read\, not what every account can\.

The tester\'s notes hold nothing for this finding\.

### Finding `F-c96736654887656664e73a55`\: `One account may read an object another account owns`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:8080/api/notes/2`\. <!--claim:c33-->
- Accounts\: account `zqreader` read what account `zqholder` owns\. <!--claim:c33-->
- Weakness\: CWE\-639\; OWASP Top 10 2021\: A01\:2021\; OWASP API Security Top 10 2023\: API1\:2023\. <!--claim:c33-->
- Basis\: `observed`\; reported by lane `web`\, tool `signin`\, profile `seed`\. <!--claim:c33-->
- Source\: run `d1`\, record `20271231T100000017000Z-signin-done.json`\, evidence `8850b10a2930300c4d7d6579c266c0d1a1c39de1da641fd29449c49408709f2b`\. <!--claim:c34-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 16\, written `2027-12-31T10:00:00.027000Z`\, judged on the seed call\'s own record at audit chain entry 11\, with no request sent again\: `the actor read the canary Knight wrote through the owner's session in every round, and a read with no session did not`\. <!--claim:c35-->
- Differential\: the seed write got status 204\; round 1\: owner 200\, the other account 200\, no session 401\; round 2\: owner 200\, the other account 200\, no session 401\; round 3\: owner 200\, the other account 200\, no session 401\. <!--claim:c36-->

The seeded read signs in as both test accounts\, writes a random canary into one member of the object with one PATCH through the owner\'s session\, which Knight does not undo\, and then reads the object three times as the owner\, as the other account and with no session\, all in one call\; it shows what those two lab accounts could read\, not what every account can\.

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Fixed\: finding `F-5208bfa7874e100e7bca6978`\, `SQL Injection` at `http://juice-shop.lab.test:3000/rest/basket/search?q=%27%28`\: shown fixed by `knight verify` at audit chain entry 7\: `all 3 replies arrived and none met the criteria (send 1: a body without the marker SQLITE_ERROR; send 2: a body without the marker SQLITE_ERROR; send 3: a body without the marker SQLITE_ERROR), and the control send without the attack value got a normal answer (status 2xx with a body that is not empty); a filter that answers the attack alone with a page of its own and status 200 would read the same`\. <!--claim:c37-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Started\, no outcome recorded at this head\: target `juice-shop.lab.test`\, lane `web`\, tool `replay`\, 1 call\: the tool started and may have reached the target\; nothing records how it ended\; class unclassified\: the entry records no failure class\. <!--claim:c38-->

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `add80e9d45115f535fd3792ca19cf403bfb5dc1fdf507fa95162c27ee36e34bb`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan runs\, under a signed approval\, in knight\-net\: a virtual machine of Knight\'s own\, confined from the host\'s side\, where each call runs under runc behind its own guard and records its isolation basis\. It does not run under gVisor\; decision 0020 records why\, and the risks that remain\. Out of band callbacks\, the two account replayer and the browser crawl come later in milestone M3b\.

By design\: Authenticated testing\: This version of Knight holds no account on a target\; every web call ran without logging in\.

By design\: Mobile applications\: Knight has no lane for mobile applications\.

By design\: MCP servers run as a local program \(stdio\)\: Knight refuses a stdio server in this version\. Starting one would run untrusted code on Knight\'s own machine\, which only a later virtual machine path may do\. Servers reached over the network are tested\.

By design\: Hosted AI models\: Knight\'s attacker and scorer models run on a local runner only in this version\, so no hosted model was used for them\: a hosted model would carry planted canary text off the machine\.

## 8\. Stops and incidents

No stop or incident was recorded as of audit chain entry 24\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: exploit\, verify\. <!--claim:c1-->
- Tool `replay`\, profile `active`\: risk class verify\, 3 runs\. <!--claim:c7-->
- Tool `replay`\, profile `race`\: risk class exploit\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `send`\: risk class exploit\, 1 run\. <!--claim:c9-->
- Tool `signin`\, profile `seed`\: risk class exploit\, 1 run\. <!--claim:c10-->
- Tool `signin`\, profile `swap`\: risk class verify\, 1 run\. <!--claim:c11-->
- Tool `signin`\, profile `upgrade`\: risk class verify\, 1 run\. <!--claim:c12-->
- Tool `smugglex`\, profile `scan`\: risk class exploit\, 1 run\. <!--claim:c13-->
- Tool `zap`\, profile `active`\: risk class exploit\, 2 runs\. <!--claim:c14-->

Changes the change log records\, one line each\. Each row\'s undo word says what would undo that change\.

- Change started at audit chain entry 10\: kind `seed`\, tool `signin`\, profile `seed`\, target `juice-shop.lab.test`\, scheme `http`\, port `8080`\; `PATCH` `/api/notes/2`\, member `zqnotefield`\, body 50 bytes\, undo `restore_prior`\; sent\, status 204\. <!--claim:c39-->
- Change started at audit chain entry 18\: kind `replay`\, tool `replay`\, profile `race`\, target `juice-shop.lab.test`\, scheme `http`\, port `3000`\; `POST` `/api/zzorders?zzq=1`\, body 4 bytes of `application/x-www-form-urlencoded`\, 3 copies bound to send together\, undo `delete_created`\; sent\, status 200\, 3 copies carried the request\, statuses in order\: 200\, 409\, 409\. <!--claim:c40-->
- Change started at audit chain entry 20\: kind `replay`\, tool `replay`\, profile `send`\, target `juice-shop.lab.test`\, scheme `http`\, port `3000`\; `POST` `/api/zzorders?zzq=1`\, body 4 bytes of `application/x-www-form-urlencoded`\, undo `delete_created`\; closed with no outcome recorded\: treat the target as changed\. <!--claim:c41-->
- Change started at audit chain entry 22\: kind `scan`\, tool `smugglex`\, profile `scan`\, target `juice-shop.lab.test`\, scheme `http`\, port `3000`\; no seeds\, undo `see_evidence`\; not known whether it was sent\: treat the target as changed\, no status recorded\. <!--claim:c42-->
- Change started at audit chain entry 24\: kind `replay`\, tool `replay`\, profile `send`\, target `juice-shop.lab.test`\, scheme `http`\, port `3000`\; `POST` `/api/zzorders?zzq=1`\, body 4 bytes of `application/x-www-form-urlencoded`\, undo `delete_created`\; started\, no outcome recorded at this head\: the tool started and may have reached the target\; nothing records how it ended\; listed in section 7 too\: treat the target as changed\. <!--claim:c38-->

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Run `za`\, record `20271231T100000001000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `active` on `juice-shop.lab.test` at `172.18.0.2`\: 2 alerts\. <!--claim:c25-->
- Run `v1`\, record `20271231T100000003000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `active` on `juice-shop.lab.test` at `172.18.0.2`\: 4 replies\. <!--claim:c26-->
- Run `v2`\, record `20271231T100000006000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `active` on `juice-shop.lab.test` at `172.18.0.2`\: 4 replies\. <!--claim:c43-->
- Run `r1`\, record `20271231T100000009000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `active` on `juice-shop.lab.test` at `172.18.0.2`\: 4 replies\. <!--claim:c44-->
- Run `o1`\, record `20271231T100000012000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `active` on `juice-shop.lab.test` at `172.18.0.2`\: 1 alert\. <!--claim:c17-->
- Run `s1`\, record `20271231T100000014000Z-signin-done.json`\: lane `web`\, tool `signin`\, profile `swap` on `juice-shop.lab.test` at `172.18.0.2`\: no parsed results\. <!--claim:c30-->
- Run `d1`\, record `20271231T100000017000Z-signin-done.json`\: lane `web`\, tool `signin`\, profile `seed` on `juice-shop.lab.test` at `172.18.0.2`\: no parsed results\. <!--claim:c34-->
- Run `u1`\, record `20271231T100000019000Z-signin-done.json`\: lane `web`\, tool `signin`\, profile `upgrade` on `juice-shop.lab.test` at `172.18.0.2`\: no parsed results\. <!--claim:c21-->
- Run `x1`\, record `20271231T100000031000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `race` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c45-->
- Run `x2`\, record `20271231T100000034000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `send` on `juice-shop.lab.test` at `172.18.0.2`\: no parsed results\. <!--claim:c46-->
- Run `x3`\, record `20271231T100000037000Z-smugglex-done.json`\: lane `web`\, tool `smugglex`\, profile `scan` on `juice-shop.lab.test` at `172.18.0.2`\: no parsed results\. <!--claim:c47-->

## 11\. Tester of record

I reviewed every finding in section 4\, and I am the tester of record for this report\.

```tester-prose
Name: Avery Example
Organization: Example Testing Ltd
Qualifications: Ten years of web application testing
Independence: Independent of the people who run the tested systems
```

Signature\: the `report_signed` entry that names this file\'s SHA\-256\.

## Evidence index

Each claim\, the audit chain entries it rests on with their hashes\, and the record\, evidence or scope SHA\-256 it names\.

| Claim | Kind | Chain entries | Entry hashes | SHA\-256 |
|---|---|---|---|---|
| c1 | `call` | 1\, 2\, 4\, 6\, 8\, 9\, 11\, 12\, 19\, 21\, 23 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `8108e481ac58d87c4488371f4349ec024b73e9a5691e9756fc8710c465db6cf4`\, `3078159cbee101e6b02ed21bf0b07c9b62d0ea8237b88e266aa75c02fbc39d69`\, `c81137583ec307833a22d2c07e9c213e801e0e2a4d41b6eb314ba240fe7f0b36`\, `5957e488fd3ed3f5600cce0290af546a2ed89ed4fec5f39d589c380ab80b18d2`\, `2adb8161866a9d222fa791d23905d1d0f77735f3e6abcc1f0daf44f10d60e290`\, `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208`\, `a79f9cf5b402b85b0eed804de5d98a1867ffbf09b1f5c2467c4f1ca9038b33f9`\, `aef62af07ee04fadba7e1cfd24c7ebb0cad5dd0cbd7429c9a4a5148b7bd987e6`\, `b1200cbfd1b8bd64ba14f845cd5273e058574523d1a017857b8288c60a80151a`\, `7c8b72c7b0654db7a3fec6cbf1b862e1688bc0c7808b3e978d51298671a886ea` | `975c815e1bd2029c939680aaf69e7c2f60eaf1d93f2a1bc7c44c1d45ec0c8c7b`\, `873a1b4c14c718e7efd9df28013fc0e9f6348211ecae095aa6559c91f8d3eca1`\, `4499c2e6ef4be8c1ff934ea2c68618a64593b81e2a1a3ce9dd70b1fbd43500ca`\, `86d7349c05b090eb27ba21c8d399af8791726e67ede447a07e3bac27f784a3f1`\, `c31a078458283835bf117443edb9af4a62615a06b5127914561091e46812d3ff`\, `e9e4039a1773a54b3a6d8e6a7e8cbbea6a9f28698681b2511a66b80bb217af04`\, `fe2f1a5619191b606a236ac1a838abd08eca2a65647bb7464ad0b319a2c6d53a`\, `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953`\, `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de`\, `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df`\, `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16` |
| c2 | `finding` | 1\, 2\, 3\, 8\, 9\, 11\, 12\, 13\, 14\, 15\, 16\, 17 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `8108e481ac58d87c4488371f4349ec024b73e9a5691e9756fc8710c465db6cf4`\, `f7a823aebc791f3466ab60f266f8fe38dac379b4eed5d5b32fd4019f6734e675`\, `5957e488fd3ed3f5600cce0290af546a2ed89ed4fec5f39d589c380ab80b18d2`\, `2adb8161866a9d222fa791d23905d1d0f77735f3e6abcc1f0daf44f10d60e290`\, `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208`\, `a79f9cf5b402b85b0eed804de5d98a1867ffbf09b1f5c2467c4f1ca9038b33f9`\, `7434b80682eca42f066df7f495c591a80acd1021403ecd5c1b667ff2a1b09e80`\, `f36a1511173d37652d5bb73f9fe82873a09b6df166fb4e0a77633021b5c83c7f`\, `0bf3f5798492a4186fef6c8480d74f49d1e8bd7afc59475e9268cac3fdabb9ff`\, `a945bd3c48cad215a5c21aa108d48570a8e230a81ac4d6761a5aad8fd7c06d67`\, `46ffd635d06f7002faf8c274d7ade526e521e67cc83afbe6ec706cea823bd3cb` | `9214e91dbe4dfeb79ea17ae58e1a8cc8fd268ba45c21273c1dd4fbc2a8d7a9bd`\, `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba`\, `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026`\, `18e8fa2efa188ab6ff2dac678792668d75c11bfed85aec9e92d7a5911b5c60ab`\, `8850b10a2930300c4d7d6579c266c0d1a1c39de1da641fd29449c49408709f2b` |
| c3 | `finding` | 24 | `f60863088c97d0950c994bb396f09aad3bba8eb7915474612063b121afd5b33a` | none |
| c4 | `osint_facts` | 24 | `f60863088c97d0950c994bb396f09aad3bba8eb7915474612063b121afd5b33a` | none |
| c5 | `authorization_check` | 24 | `f60863088c97d0950c994bb396f09aad3bba8eb7915474612063b121afd5b33a` | none |
| c6 | `scope` | none | none | `480bdfdf79690490baa34c32da53a692121b67e6c7a9add03ba555d4ec76c919` |
| c7 | `call` | 2\, 4\, 6 | `8108e481ac58d87c4488371f4349ec024b73e9a5691e9756fc8710c465db6cf4`\, `3078159cbee101e6b02ed21bf0b07c9b62d0ea8237b88e266aa75c02fbc39d69`\, `c81137583ec307833a22d2c07e9c213e801e0e2a4d41b6eb314ba240fe7f0b36` | `873a1b4c14c718e7efd9df28013fc0e9f6348211ecae095aa6559c91f8d3eca1`\, `4499c2e6ef4be8c1ff934ea2c68618a64593b81e2a1a3ce9dd70b1fbd43500ca`\, `86d7349c05b090eb27ba21c8d399af8791726e67ede447a07e3bac27f784a3f1` |
| c8 | `call` | 19 | `aef62af07ee04fadba7e1cfd24c7ebb0cad5dd0cbd7429c9a4a5148b7bd987e6` | `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de` |
| c9 | `call` | 21 | `b1200cbfd1b8bd64ba14f845cd5273e058574523d1a017857b8288c60a80151a` | `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df` |
| c10 | `call` | 11 | `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208` | `fe2f1a5619191b606a236ac1a838abd08eca2a65647bb7464ad0b319a2c6d53a` |
| c11 | `call` | 9 | `2adb8161866a9d222fa791d23905d1d0f77735f3e6abcc1f0daf44f10d60e290` | `e9e4039a1773a54b3a6d8e6a7e8cbbea6a9f28698681b2511a66b80bb217af04` |
| c12 | `call` | 12 | `a79f9cf5b402b85b0eed804de5d98a1867ffbf09b1f5c2467c4f1ca9038b33f9` | `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953` |
| c13 | `call` | 23 | `7c8b72c7b0654db7a3fec6cbf1b862e1688bc0c7808b3e978d51298671a886ea` | `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16` |
| c14 | `call` | 1\, 8 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `5957e488fd3ed3f5600cce0290af546a2ed89ed4fec5f39d589c380ab80b18d2` | `975c815e1bd2029c939680aaf69e7c2f60eaf1d93f2a1bc7c44c1d45ec0c8c7b`\, `c31a078458283835bf117443edb9af4a62615a06b5127914561091e46812d3ff` |
| c15 | `plan` | 24 | `f60863088c97d0950c994bb396f09aad3bba8eb7915474612063b121afd5b33a` | none |
| c16 | `finding` | 8 | `5957e488fd3ed3f5600cce0290af546a2ed89ed4fec5f39d589c380ab80b18d2` | `9214e91dbe4dfeb79ea17ae58e1a8cc8fd268ba45c21273c1dd4fbc2a8d7a9bd` |
| c17 | `call` | 8 | `5957e488fd3ed3f5600cce0290af546a2ed89ed4fec5f39d589c380ab80b18d2` | `c31a078458283835bf117443edb9af4a62615a06b5127914561091e46812d3ff`\, `9214e91dbe4dfeb79ea17ae58e1a8cc8fd268ba45c21273c1dd4fbc2a8d7a9bd` |
| c18 | `callback_read` | 13 | `7434b80682eca42f066df7f495c591a80acd1021403ecd5c1b667ff2a1b09e80` | `cd38c3ec1b9a4333fbe74f25a4719c126383bb7ff04974cb3765231e7b5113b3` |
| c19 | `finding` | 8\, 13\, 14 | `5957e488fd3ed3f5600cce0290af546a2ed89ed4fec5f39d589c380ab80b18d2`\, `7434b80682eca42f066df7f495c591a80acd1021403ecd5c1b667ff2a1b09e80`\, `f36a1511173d37652d5bb73f9fe82873a09b6df166fb4e0a77633021b5c83c7f` | `cd38c3ec1b9a4333fbe74f25a4719c126383bb7ff04974cb3765231e7b5113b3` |
| c20 | `finding` | 12 | `a79f9cf5b402b85b0eed804de5d98a1867ffbf09b1f5c2467c4f1ca9038b33f9` | `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba` |
| c21 | `call` | 12 | `a79f9cf5b402b85b0eed804de5d98a1867ffbf09b1f5c2467c4f1ca9038b33f9` | `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953`\, `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba` |
| c22 | `finding` | 12\, 17 | `a79f9cf5b402b85b0eed804de5d98a1867ffbf09b1f5c2467c4f1ca9038b33f9`\, `46ffd635d06f7002faf8c274d7ade526e521e67cc83afbe6ec706cea823bd3cb` | `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba` |
| c23 | `finding_verdict` | 12\, 17 | `a79f9cf5b402b85b0eed804de5d98a1867ffbf09b1f5c2467c4f1ca9038b33f9`\, `46ffd635d06f7002faf8c274d7ade526e521e67cc83afbe6ec706cea823bd3cb` | `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953` |
| c24 | `finding` | 1 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9` | `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026` |
| c25 | `call` | 1 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9` | `975c815e1bd2029c939680aaf69e7c2f60eaf1d93f2a1bc7c44c1d45ec0c8c7b`\, `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026` |
| c26 | `call` | 2 | `8108e481ac58d87c4488371f4349ec024b73e9a5691e9756fc8710c465db6cf4` | `873a1b4c14c718e7efd9df28013fc0e9f6348211ecae095aa6559c91f8d3eca1`\, `770e8d6888b27ff770e3ed3b5c9edd6f1c6abf6563c48d3ec7318fbff44e214c` |
| c27 | `finding` | 2\, 3 | `8108e481ac58d87c4488371f4349ec024b73e9a5691e9756fc8710c465db6cf4`\, `f7a823aebc791f3466ab60f266f8fe38dac379b4eed5d5b32fd4019f6734e675` | `770e8d6888b27ff770e3ed3b5c9edd6f1c6abf6563c48d3ec7318fbff44e214c` |
| c28 | `finding_verdict` | 2\, 3 | `8108e481ac58d87c4488371f4349ec024b73e9a5691e9756fc8710c465db6cf4`\, `f7a823aebc791f3466ab60f266f8fe38dac379b4eed5d5b32fd4019f6734e675` | `873a1b4c14c718e7efd9df28013fc0e9f6348211ecae095aa6559c91f8d3eca1` |
| c29 | `finding` | 9 | `2adb8161866a9d222fa791d23905d1d0f77735f3e6abcc1f0daf44f10d60e290` | `18e8fa2efa188ab6ff2dac678792668d75c11bfed85aec9e92d7a5911b5c60ab` |
| c30 | `call` | 9 | `2adb8161866a9d222fa791d23905d1d0f77735f3e6abcc1f0daf44f10d60e290` | `e9e4039a1773a54b3a6d8e6a7e8cbbea6a9f28698681b2511a66b80bb217af04`\, `18e8fa2efa188ab6ff2dac678792668d75c11bfed85aec9e92d7a5911b5c60ab` |
| c31 | `finding` | 9\, 15 | `2adb8161866a9d222fa791d23905d1d0f77735f3e6abcc1f0daf44f10d60e290`\, `0bf3f5798492a4186fef6c8480d74f49d1e8bd7afc59475e9268cac3fdabb9ff` | `18e8fa2efa188ab6ff2dac678792668d75c11bfed85aec9e92d7a5911b5c60ab` |
| c32 | `finding_verdict` | 9\, 15 | `2adb8161866a9d222fa791d23905d1d0f77735f3e6abcc1f0daf44f10d60e290`\, `0bf3f5798492a4186fef6c8480d74f49d1e8bd7afc59475e9268cac3fdabb9ff` | `e9e4039a1773a54b3a6d8e6a7e8cbbea6a9f28698681b2511a66b80bb217af04` |
| c33 | `finding` | 11 | `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208` | `8850b10a2930300c4d7d6579c266c0d1a1c39de1da641fd29449c49408709f2b` |
| c34 | `call` | 11 | `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208` | `fe2f1a5619191b606a236ac1a838abd08eca2a65647bb7464ad0b319a2c6d53a`\, `8850b10a2930300c4d7d6579c266c0d1a1c39de1da641fd29449c49408709f2b` |
| c35 | `finding` | 11\, 16 | `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208`\, `a945bd3c48cad215a5c21aa108d48570a8e230a81ac4d6761a5aad8fd7c06d67` | `8850b10a2930300c4d7d6579c266c0d1a1c39de1da641fd29449c49408709f2b` |
| c36 | `finding_verdict` | 11\, 16 | `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208`\, `a945bd3c48cad215a5c21aa108d48570a8e230a81ac4d6761a5aad8fd7c06d67` | `fe2f1a5619191b606a236ac1a838abd08eca2a65647bb7464ad0b319a2c6d53a` |
| c37 | `finding` | 1\, 4\, 7 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `3078159cbee101e6b02ed21bf0b07c9b62d0ea8237b88e266aa75c02fbc39d69`\, `6acc51174163e9907bd9174d38b283bbe0ff2cd9941469df8da156efb75df37c` | `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026` |
| c38 | `call` | 24 | `f60863088c97d0950c994bb396f09aad3bba8eb7915474612063b121afd5b33a` | none |
| c39 | `call` | 10\, 11 | `620c85be86ff30fc94b16dd0063f343393d88d51e247260582487726fdb39c69`\, `1b5c77a74dea18692fc0e4b1f2579f73ec77595d383d842bbab62036f4145208` | `fe2f1a5619191b606a236ac1a838abd08eca2a65647bb7464ad0b319a2c6d53a` |
| c40 | `call` | 18\, 19 | `3e22a3a265fd9ad125c805cee396a0f20de4ebc339c202fc4323be649e73e503`\, `aef62af07ee04fadba7e1cfd24c7ebb0cad5dd0cbd7429c9a4a5148b7bd987e6` | `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de` |
| c41 | `call` | 20\, 21 | `548e3a15a7012f2283fcf84a4949e5ceeee427677dd4b814340a88744043e331`\, `b1200cbfd1b8bd64ba14f845cd5273e058574523d1a017857b8288c60a80151a` | `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df` |
| c42 | `call` | 22\, 23 | `51dbcc88d142732aad41517278e624d3b0c43f2a2fb5c382b527d39ffd825492`\, `7c8b72c7b0654db7a3fec6cbf1b862e1688bc0c7808b3e978d51298671a886ea` | `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16` |
| c43 | `call` | 4 | `3078159cbee101e6b02ed21bf0b07c9b62d0ea8237b88e266aa75c02fbc39d69` | `4499c2e6ef4be8c1ff934ea2c68618a64593b81e2a1a3ce9dd70b1fbd43500ca`\, `a1d6a8833b260dc8753cc98228879c26a6e4cbe9ae814c5322b46baabcddf2e2` |
| c44 | `call` | 6 | `c81137583ec307833a22d2c07e9c213e801e0e2a4d41b6eb314ba240fe7f0b36` | `86d7349c05b090eb27ba21c8d399af8791726e67ede447a07e3bac27f784a3f1`\, `f963a9e7b4a15f9af4035ac9a54e4522c9ee5cde35a659d459bed1b5927028ac` |
| c45 | `call` | 19 | `aef62af07ee04fadba7e1cfd24c7ebb0cad5dd0cbd7429c9a4a5148b7bd987e6` | `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de`\, `948dbc568fc5734983dfea13526966007595f0735c3874dca8196b9d3946b522` |
| c46 | `call` | 21 | `b1200cbfd1b8bd64ba14f845cd5273e058574523d1a017857b8288c60a80151a` | `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df`\, `844ecc08164e2eab27634a9adee1afa6599e589570e719784e080ce747fc0e45` |
| c47 | `call` | 23 | `7c8b72c7b0654db7a3fec6cbf1b862e1688bc0c7808b3e978d51298671a886ea` | `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16`\, `844b69c4d54cc264bc2dadb6bb70f53bc123beafc0f58d81ed8cd4a07c24a5a7` |
