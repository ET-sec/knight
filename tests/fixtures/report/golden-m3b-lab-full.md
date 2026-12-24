# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/9`\.

As of audit chain entry 24\, hash `9f935090f250b66d44e5a5a34547e8a01c2f97af46cb2fb5e690c0f145b2c471`\. That entry was written `2027-12-31T10:00:00.039000Z`\.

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
- Source\: run `s1`\, record `20271231T100000014000Z-signin-done.json`\, evidence `289d7d645786552451a9a2cbbcd5ebc31c99421c83bbdfffb0bbb6f1bbbf3954`\. <!--claim:c30-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 15\, written `2027-12-31T10:00:00.025000Z`\, judged on the swap call\'s own record at audit chain entry 9\, with no request sent again\: `the actor read the owner's object in every round, and a read with no session did not`\. <!--claim:c31-->
- Differential\: round 1\: owner 200\, the other account 200\, no session 401\; round 2\: owner 200\, the other account 200\, no session 401\; round 3\: owner 200\, the other account 200\, no session 401\. <!--claim:c32-->

The two\-account read signs in as both test accounts and reads one object three times as the owner\, as the other account and with no session\, all in one call\; it reads only\, and shows what those two lab accounts could read\, not what every account can\.

The tester\'s notes hold nothing for this finding\.

### Finding `F-c96736654887656664e73a55`\: `One account may read an object another account owns`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:8080/api/notes/2`\. <!--claim:c33-->
- Accounts\: account `zqreader` read what account `zqholder` owns\. <!--claim:c33-->
- Weakness\: CWE\-639\; OWASP Top 10 2021\: A01\:2021\; OWASP API Security Top 10 2023\: API1\:2023\. <!--claim:c33-->
- Basis\: `observed`\; reported by lane `web`\, tool `signin`\, profile `seed`\. <!--claim:c33-->
- Source\: run `d1`\, record `20271231T100000017000Z-signin-done.json`\, evidence `5e8eccc9add8056f3d53654841ac65e201c77963349141ac99ba0f57c2e24d97`\. <!--claim:c34-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 16\, written `2027-12-31T10:00:00.027000Z`\, judged on the seed call\'s own record at audit chain entry 11\, with no request sent again\: `the actor read the canary Knight wrote through the owner's session in every round, and a read with no session did not`\. <!--claim:c35-->
- Differential\: the seed write got status 204\; round 1\: owner 200\, the other account 200\, no session 401\; round 2\: owner 200\, the other account 200\, no session 401\; round 3\: owner 200\, the other account 200\, no session 401\. <!--claim:c36-->

The seeded read signs in as both test accounts\, writes a random canary into one member of the object with one PATCH through the owner\'s session\, which Knight does not undo\, and then reads the object three times as the owner\, as the other account and with no session\, all in one call\; it shows what those two lab accounts could read\, not what every account can\.

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Fixed\: finding `F-5208bfa7874e100e7bca6978`\, `SQL Injection` at `http://juice-shop.lab.test:3000/rest/basket/search?q=%27%28`\: shown fixed by `knight verify` at audit chain entry 7\: `all 3 replies arrived and none met the criteria (send 1: a body without the marker SQLITE_ERROR; send 2: a body without the marker SQLITE_ERROR; send 3: a body without the marker SQLITE_ERROR), and the control send without the attack value got a normal answer (status 2xx with a body that is not empty)`\. <!--claim:c37-->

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
| c1 | `call` | 1\, 2\, 4\, 6\, 8\, 9\, 11\, 12\, 19\, 21\, 23 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `5f2f2d77ccaadd94a990df52a03d03ac1c1e05a7c0eb22448df2245af90e1292`\, `1d118cefbd20b3762956b838eb134fce46c34516d0714f8f9ce7a9614085faa1`\, `82651827e6aa1df0435ffcaa27e036300af2d9fc194dbcf0417014f2c3ea5463`\, `4ec99c61cbe40c6e906591e83917b7947952872868a329b0fd67cf595e2924fa`\, `19e8629ce9ac7fb2e72790ef8ddf914fb701f80e81e1cba1dc2c48d5b754587a`\, `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018`\, `357ced39bef6b31ecfd4b900aae3a947f57c84115148db516257e493483f8b4d`\, `bf3cbee4478bbb92c953831eae32db85ff7b947125484f34c019a6842f9205f0`\, `8dcb7e134b69293741ca0579e8d80356ad2c7f18cdea1fc577145f7d704714be`\, `3e5a7453ce5143888e5eb36b17f521fa3e232a2f13799daad84ee2136c56bd86` | `975c815e1bd2029c939680aaf69e7c2f60eaf1d93f2a1bc7c44c1d45ec0c8c7b`\, `6949a9632d43e24b939cf9f61f2a6dc71c1944e309c3a0d4237c5e75dce66daf`\, `1d55faa0a942a5fe9b1379312964dd5146030c9e003a527bc1fb7f909373bf4f`\, `35a819131ba261d03fc9aeadd82bb34f102bd98cb419cba01f8d7a238e40148c`\, `c31a078458283835bf117443edb9af4a62615a06b5127914561091e46812d3ff`\, `2cc5d9790776fd3c025230ed493cc7f7a7e94ba13e9a3e141f3586fd2d39af5b`\, `b6cc8774440920f2d05c2e8025f5dfa6f16d75a338be8dd5a13b0cca225ccfba`\, `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953`\, `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de`\, `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df`\, `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16` |
| c2 | `finding` | 1\, 2\, 3\, 8\, 9\, 11\, 12\, 13\, 14\, 15\, 16\, 17 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `5f2f2d77ccaadd94a990df52a03d03ac1c1e05a7c0eb22448df2245af90e1292`\, `9f51366afac4501b6f28d02d725f2869013ed520ba2c553417937a07a308a534`\, `4ec99c61cbe40c6e906591e83917b7947952872868a329b0fd67cf595e2924fa`\, `19e8629ce9ac7fb2e72790ef8ddf914fb701f80e81e1cba1dc2c48d5b754587a`\, `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018`\, `357ced39bef6b31ecfd4b900aae3a947f57c84115148db516257e493483f8b4d`\, `ab0e2fc7ca6330e70ddafd5f2c5f8f49a716f88b55c7043d7a9e19b79f7ee5fc`\, `5538fcdb05c3d6b3e18bd69e91802158323553d096b3f37d7c5c82bffef816a7`\, `915c4394cb5b2598a65a9543a14d141ba38ac40a2c568f15686a80339550c4b9`\, `d4f47488dc17e575a0994a98eced890b5ffc2e2ae9bccbe319a796755683ea9f`\, `3774b4779b5f95f761c339fe66bf98029b5dfadf6ec8806ab40f3f26a8e84d0f` | `9214e91dbe4dfeb79ea17ae58e1a8cc8fd268ba45c21273c1dd4fbc2a8d7a9bd`\, `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba`\, `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026`\, `289d7d645786552451a9a2cbbcd5ebc31c99421c83bbdfffb0bbb6f1bbbf3954`\, `5e8eccc9add8056f3d53654841ac65e201c77963349141ac99ba0f57c2e24d97` |
| c3 | `finding` | 24 | `9f935090f250b66d44e5a5a34547e8a01c2f97af46cb2fb5e690c0f145b2c471` | none |
| c4 | `osint_facts` | 24 | `9f935090f250b66d44e5a5a34547e8a01c2f97af46cb2fb5e690c0f145b2c471` | none |
| c5 | `authorization_check` | 24 | `9f935090f250b66d44e5a5a34547e8a01c2f97af46cb2fb5e690c0f145b2c471` | none |
| c6 | `scope` | none | none | `480bdfdf79690490baa34c32da53a692121b67e6c7a9add03ba555d4ec76c919` |
| c7 | `call` | 2\, 4\, 6 | `5f2f2d77ccaadd94a990df52a03d03ac1c1e05a7c0eb22448df2245af90e1292`\, `1d118cefbd20b3762956b838eb134fce46c34516d0714f8f9ce7a9614085faa1`\, `82651827e6aa1df0435ffcaa27e036300af2d9fc194dbcf0417014f2c3ea5463` | `6949a9632d43e24b939cf9f61f2a6dc71c1944e309c3a0d4237c5e75dce66daf`\, `1d55faa0a942a5fe9b1379312964dd5146030c9e003a527bc1fb7f909373bf4f`\, `35a819131ba261d03fc9aeadd82bb34f102bd98cb419cba01f8d7a238e40148c` |
| c8 | `call` | 19 | `bf3cbee4478bbb92c953831eae32db85ff7b947125484f34c019a6842f9205f0` | `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de` |
| c9 | `call` | 21 | `8dcb7e134b69293741ca0579e8d80356ad2c7f18cdea1fc577145f7d704714be` | `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df` |
| c10 | `call` | 11 | `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018` | `b6cc8774440920f2d05c2e8025f5dfa6f16d75a338be8dd5a13b0cca225ccfba` |
| c11 | `call` | 9 | `19e8629ce9ac7fb2e72790ef8ddf914fb701f80e81e1cba1dc2c48d5b754587a` | `2cc5d9790776fd3c025230ed493cc7f7a7e94ba13e9a3e141f3586fd2d39af5b` |
| c12 | `call` | 12 | `357ced39bef6b31ecfd4b900aae3a947f57c84115148db516257e493483f8b4d` | `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953` |
| c13 | `call` | 23 | `3e5a7453ce5143888e5eb36b17f521fa3e232a2f13799daad84ee2136c56bd86` | `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16` |
| c14 | `call` | 1\, 8 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `4ec99c61cbe40c6e906591e83917b7947952872868a329b0fd67cf595e2924fa` | `975c815e1bd2029c939680aaf69e7c2f60eaf1d93f2a1bc7c44c1d45ec0c8c7b`\, `c31a078458283835bf117443edb9af4a62615a06b5127914561091e46812d3ff` |
| c15 | `plan` | 24 | `9f935090f250b66d44e5a5a34547e8a01c2f97af46cb2fb5e690c0f145b2c471` | none |
| c16 | `finding` | 8 | `4ec99c61cbe40c6e906591e83917b7947952872868a329b0fd67cf595e2924fa` | `9214e91dbe4dfeb79ea17ae58e1a8cc8fd268ba45c21273c1dd4fbc2a8d7a9bd` |
| c17 | `call` | 8 | `4ec99c61cbe40c6e906591e83917b7947952872868a329b0fd67cf595e2924fa` | `c31a078458283835bf117443edb9af4a62615a06b5127914561091e46812d3ff`\, `9214e91dbe4dfeb79ea17ae58e1a8cc8fd268ba45c21273c1dd4fbc2a8d7a9bd` |
| c18 | `callback_read` | 13 | `ab0e2fc7ca6330e70ddafd5f2c5f8f49a716f88b55c7043d7a9e19b79f7ee5fc` | `cd38c3ec1b9a4333fbe74f25a4719c126383bb7ff04974cb3765231e7b5113b3` |
| c19 | `finding` | 8\, 13\, 14 | `4ec99c61cbe40c6e906591e83917b7947952872868a329b0fd67cf595e2924fa`\, `ab0e2fc7ca6330e70ddafd5f2c5f8f49a716f88b55c7043d7a9e19b79f7ee5fc`\, `5538fcdb05c3d6b3e18bd69e91802158323553d096b3f37d7c5c82bffef816a7` | `cd38c3ec1b9a4333fbe74f25a4719c126383bb7ff04974cb3765231e7b5113b3` |
| c20 | `finding` | 12 | `357ced39bef6b31ecfd4b900aae3a947f57c84115148db516257e493483f8b4d` | `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba` |
| c21 | `call` | 12 | `357ced39bef6b31ecfd4b900aae3a947f57c84115148db516257e493483f8b4d` | `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953`\, `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba` |
| c22 | `finding` | 12\, 17 | `357ced39bef6b31ecfd4b900aae3a947f57c84115148db516257e493483f8b4d`\, `3774b4779b5f95f761c339fe66bf98029b5dfadf6ec8806ab40f3f26a8e84d0f` | `753822166de6957d62e21bac424f0992127c6fcbeb7d2b0ef13513eda1067fba` |
| c23 | `finding_verdict` | 12\, 17 | `357ced39bef6b31ecfd4b900aae3a947f57c84115148db516257e493483f8b4d`\, `3774b4779b5f95f761c339fe66bf98029b5dfadf6ec8806ab40f3f26a8e84d0f` | `c894f4244172b39ea5e439bddf0781968d8617e1cbb824bf8889c321cd12c953` |
| c24 | `finding` | 1 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9` | `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026` |
| c25 | `call` | 1 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9` | `975c815e1bd2029c939680aaf69e7c2f60eaf1d93f2a1bc7c44c1d45ec0c8c7b`\, `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026` |
| c26 | `call` | 2 | `5f2f2d77ccaadd94a990df52a03d03ac1c1e05a7c0eb22448df2245af90e1292` | `6949a9632d43e24b939cf9f61f2a6dc71c1944e309c3a0d4237c5e75dce66daf`\, `770e8d6888b27ff770e3ed3b5c9edd6f1c6abf6563c48d3ec7318fbff44e214c` |
| c27 | `finding` | 2\, 3 | `5f2f2d77ccaadd94a990df52a03d03ac1c1e05a7c0eb22448df2245af90e1292`\, `9f51366afac4501b6f28d02d725f2869013ed520ba2c553417937a07a308a534` | `770e8d6888b27ff770e3ed3b5c9edd6f1c6abf6563c48d3ec7318fbff44e214c` |
| c28 | `finding_verdict` | 2\, 3 | `5f2f2d77ccaadd94a990df52a03d03ac1c1e05a7c0eb22448df2245af90e1292`\, `9f51366afac4501b6f28d02d725f2869013ed520ba2c553417937a07a308a534` | `6949a9632d43e24b939cf9f61f2a6dc71c1944e309c3a0d4237c5e75dce66daf` |
| c29 | `finding` | 9 | `19e8629ce9ac7fb2e72790ef8ddf914fb701f80e81e1cba1dc2c48d5b754587a` | `289d7d645786552451a9a2cbbcd5ebc31c99421c83bbdfffb0bbb6f1bbbf3954` |
| c30 | `call` | 9 | `19e8629ce9ac7fb2e72790ef8ddf914fb701f80e81e1cba1dc2c48d5b754587a` | `2cc5d9790776fd3c025230ed493cc7f7a7e94ba13e9a3e141f3586fd2d39af5b`\, `289d7d645786552451a9a2cbbcd5ebc31c99421c83bbdfffb0bbb6f1bbbf3954` |
| c31 | `finding` | 9\, 15 | `19e8629ce9ac7fb2e72790ef8ddf914fb701f80e81e1cba1dc2c48d5b754587a`\, `915c4394cb5b2598a65a9543a14d141ba38ac40a2c568f15686a80339550c4b9` | `289d7d645786552451a9a2cbbcd5ebc31c99421c83bbdfffb0bbb6f1bbbf3954` |
| c32 | `finding_verdict` | 9\, 15 | `19e8629ce9ac7fb2e72790ef8ddf914fb701f80e81e1cba1dc2c48d5b754587a`\, `915c4394cb5b2598a65a9543a14d141ba38ac40a2c568f15686a80339550c4b9` | `2cc5d9790776fd3c025230ed493cc7f7a7e94ba13e9a3e141f3586fd2d39af5b` |
| c33 | `finding` | 11 | `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018` | `5e8eccc9add8056f3d53654841ac65e201c77963349141ac99ba0f57c2e24d97` |
| c34 | `call` | 11 | `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018` | `b6cc8774440920f2d05c2e8025f5dfa6f16d75a338be8dd5a13b0cca225ccfba`\, `5e8eccc9add8056f3d53654841ac65e201c77963349141ac99ba0f57c2e24d97` |
| c35 | `finding` | 11\, 16 | `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018`\, `d4f47488dc17e575a0994a98eced890b5ffc2e2ae9bccbe319a796755683ea9f` | `5e8eccc9add8056f3d53654841ac65e201c77963349141ac99ba0f57c2e24d97` |
| c36 | `finding_verdict` | 11\, 16 | `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018`\, `d4f47488dc17e575a0994a98eced890b5ffc2e2ae9bccbe319a796755683ea9f` | `b6cc8774440920f2d05c2e8025f5dfa6f16d75a338be8dd5a13b0cca225ccfba` |
| c37 | `finding` | 1\, 4\, 7 | `e760bb35afc55af2ed6be021c14e8a23a21208dca0366ba3196c8ad4a7472ec9`\, `1d118cefbd20b3762956b838eb134fce46c34516d0714f8f9ce7a9614085faa1`\, `6a1276efc855d7f86ad0a0a046cc7d1d22edf965991a09f26fd9d9853bb9d310` | `4a58712ecd1c969c40958fced7ec59570cb886e1655f834db6a8773eb168e026` |
| c38 | `call` | 24 | `9f935090f250b66d44e5a5a34547e8a01c2f97af46cb2fb5e690c0f145b2c471` | none |
| c39 | `call` | 10\, 11 | `3778a1a733c44d9aa059f9291b8e6bfe6afcbcb515675a57e5a3e724f730fee0`\, `74b21fc750dc47286ce459d4e50ed697ff4c99d3afbbdc665a7247fbcdeb9018` | `b6cc8774440920f2d05c2e8025f5dfa6f16d75a338be8dd5a13b0cca225ccfba` |
| c40 | `call` | 18\, 19 | `1cb9bf93daafb444f0fd20d2b37a375ced7048885887e0d4be857c3c5a2eb3f1`\, `bf3cbee4478bbb92c953831eae32db85ff7b947125484f34c019a6842f9205f0` | `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de` |
| c41 | `call` | 20\, 21 | `00d6ff88c918720e86f677a9de0da831201a469abaa5373bf0fdbb5df681a5b4`\, `8dcb7e134b69293741ca0579e8d80356ad2c7f18cdea1fc577145f7d704714be` | `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df` |
| c42 | `call` | 22\, 23 | `82c28c89382ef3b8f26a9f23e47bce4fafbe59c57ddcbc5f4258a65eabf9103d`\, `3e5a7453ce5143888e5eb36b17f521fa3e232a2f13799daad84ee2136c56bd86` | `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16` |
| c43 | `call` | 4 | `1d118cefbd20b3762956b838eb134fce46c34516d0714f8f9ce7a9614085faa1` | `1d55faa0a942a5fe9b1379312964dd5146030c9e003a527bc1fb7f909373bf4f`\, `a1d6a8833b260dc8753cc98228879c26a6e4cbe9ae814c5322b46baabcddf2e2` |
| c44 | `call` | 6 | `82651827e6aa1df0435ffcaa27e036300af2d9fc194dbcf0417014f2c3ea5463` | `35a819131ba261d03fc9aeadd82bb34f102bd98cb419cba01f8d7a238e40148c`\, `007f692bee008548792fc7bb7246a6498a8c6af1a82f9ae4dd7d209bf9aa2e93` |
| c45 | `call` | 19 | `bf3cbee4478bbb92c953831eae32db85ff7b947125484f34c019a6842f9205f0` | `62c221b8b7a896d67871697fd3e1c644fc487ab3bda577db28a7d574328aa6de`\, `948dbc568fc5734983dfea13526966007595f0735c3874dca8196b9d3946b522` |
| c46 | `call` | 21 | `8dcb7e134b69293741ca0579e8d80356ad2c7f18cdea1fc577145f7d704714be` | `e0105a286eb0eee0365e0ffa795cd3b50ae5834946fa796c796dda15ac7831df`\, `844ecc08164e2eab27634a9adee1afa6599e589570e719784e080ce747fc0e45` |
| c47 | `call` | 23 | `3e5a7453ce5143888e5eb36b17f521fa3e232a2f13799daad84ee2136c56bd86` | `7be3064fdba443f2e5c45c7369fe1dd4eef0a708c112f0ac61920ece07de0c16`\, `844b69c4d54cc264bc2dadb6bb70f53bc123beafc0f58d81ed8cd4a07c24a5a7` |
