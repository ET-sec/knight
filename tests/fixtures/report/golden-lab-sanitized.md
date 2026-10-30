# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 32\, hash `5ac8d39fbfda5ff434e6393651c19b5575c46a2a9df4df65de7d83e4153668df`\. That entry was written `2026-10-29T10:00:00.212000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 11\, on 1 target\. <!--claim:c1-->
- Verified findings\: 10\. <!--claim:c2-->
- Candidate findings no second tool has reproduced\: 5\. <!--claim:c3-->
- OSINT facts records\: 0\. <!--claim:c4-->
- Checks of the owner\'s proof\: 0\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->

## 3\. Methodology

- Lane `scout`\, tool `naabu`\, profile (empty)\: 1 finished call\. <!--claim:c7-->
- Lane `scout`\, tool `nmap`\, profile (empty)\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `request`\: 8 finished calls\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Approval basis `none`\: 11 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-2edf676fe3c46cc870dff677`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-98945eb727af`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 23\, written `2026-10-29T10:00:00.194000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c14-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The application holds no payment data, so the tester keeps the scanner's medium.
```

### Finding `F-8fa9e9ccc7bafa14b9733742`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-64c9ec1a1dfb`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 25\, written `2026-10-29T10:00:00.198000Z`\, judged on replay entry 10\: `all 3 replies met every criterion`\. <!--claim:c16-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ef0b5f3e378d506cd0a9bd19`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-323c596168cb`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 26\, written `2026-10-29T10:00:00.200000Z`\, judged on replay entry 12\: `all 3 replies met every criterion`\. <!--claim:c18-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9789ed4269b52df67fa15f55`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-73682013d1c5`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 27\, written `2026-10-29T10:00:00.202000Z`\, judged on replay entry 14\: `all 3 replies met every criterion`\. <!--claim:c20-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ca69f98f44e41ca60ef47948`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-7b2f65518f4a`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 28\, written `2026-10-29T10:00:00.204000Z`\, judged on replay entry 16\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-29eeba619d14f022ca48b5bc`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-48cb598a12b2`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 29\, written `2026-10-29T10:00:00.206000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c24-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f34fc77b7386774ddf02ae30`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-aee26089e9d6`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 31\, written `2026-10-29T10:00:00.210000Z`\, judged on replay entry 20\: `all 3 replies met every criterion`\. <!--claim:c26-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-26cb874697ba1c843b7bdb06`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-967fb2eb2ed1`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 32\, written `2026-10-29T10:00:00.212000Z`\, judged on replay entry 22\: `all 3 replies met every criterion`\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f6ee1d11e42565258cf5c5b4`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-48cb598a12b2`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 30\, written `2026-10-29T10:00:00.208000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c29-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-a4cf6c5ab04b5393daa55eb1`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-98945eb727af`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 24\, written `2026-10-29T10:00:00.196000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c30-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-396055b82fa8cf74e6e9feb0`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-72d553389d24`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-f439967054e71150a1dcc6d8`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-48cb598a12b2`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-e0671647d56fd874917368e5`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-dfdc044a9591`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-9f7b3e453065402f2291cd44`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-35f77d2bec9f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-46e0966e4627b63a587d7b30`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-98945eb727af`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `276769b57ba4114260c2978d708c0423ea1b11d529178cb278cc09b9409ab9d1`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan\, out of band callbacks\, the two account replayer and the browser crawl come in milestone M3b\; this version runs ZAP\'s passive baseline only\.

By design\: Authenticated testing\: This version of Knight holds no account on a target\; every web call ran without logging in\.

By design\: Mobile applications\: Knight has no lane for mobile applications\.

## 8\. Stops and incidents

No stop or incident was recorded as of audit chain entry 32\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: recon\, scan\, verify\. <!--claim:c1-->
- Tool `naabu`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c7-->
- Tool `nmap`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `request`\: risk class verify\, 8 runs\. <!--claim:c9-->
- Tool `zap`\, profile `baseline`\: risk class scan\, 1 run\. <!--claim:c10-->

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
| c1 | `call` | 1\, 3\, 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `be45a39755c4920d8db3152a3a5f155396294c448806b0c1a8d949c0db06fee1`\, `3742f4de11bb3b5f93d8efedd5b381ae0a55086e0194abf18a310e738ab05c45`\, `431927d981d2300a3ecfe4f48625ddebfd526ef8b1b560e3f0d53a30139d2059`\, `5aa9c8367007c9cf4d0316e5834feb15f225531bc94b1d11e93e2153f680a0d8`\, `82186d0398eba441a3d2b2e9d502ebfb1f3b87ab551136d49ac9a6ae38876cf4`\, `38921dee3bec988bfa4819df2958a3bc3a42af5e505b107d56c368a7c626d593`\, `79c300a00716457fa8526404b1a2e4b587afc8edd624d98722878c24d14c8d69`\, `f13160295223fb2447edd8fb54130bebde4efb2cfe92fa3d84af6bff0f0da2ae`\, `db835ce6cc1a22ba04fdd1418dbcf03ce8a57a284931d566f32178719a272583`\, `f412ce0a92d709275bad926dd08e632ee1703f62f2bcc69dea81ee682c11a084`\, `c605bde9db32d075fd079b4865e43dcefa40c6734b334c3f8a3610acd76c4eec` | `b43625c6944a49193f2caa01f53e53b1408923c50d0ce3c203e160d96d089608`\, `8ede7e6b13b45e5dec7c1e308825288b5802ebb39d2b93ff97b50012aa952249`\, `4a0e9640eea72cef404081384b31d54d9a8aa7b3301ced0da886ec32901bff11`\, `ba643ed2714ad8904cf3347d2550f483e14114e79b6bb21bd194e59461382100`\, `388de2b9f60c8defbfd58b4e811e3017430a3f5a235cfbadac7976cbc9bc9066`\, `bcf9be7e2356a837f30d2c4639650ffa5045b1d418203a4f7a46d26bd3b7c7b5`\, `123947d90f614f0dfc534c930e786859d5d45565dbf65d46988995f0f14831f5`\, `4008d10a6cca285c2490ca6d87d43285d2b6cde4e779506d85906620d987b9da`\, `ec9fddade4c01e3ef93d0fa98fa27e0ca4b1ce6be117898f5b266df3440d8ce5`\, `0622bd8b0d66cc5267c2c840d9f1327bc63b71ff7396e007c0e6847190a977b8`\, `4cd4a07d76dc820e49ccea5f28a64f8a23d8491f99185041fe54e0740a91af43` |
| c2 | `finding` | 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32 | `431927d981d2300a3ecfe4f48625ddebfd526ef8b1b560e3f0d53a30139d2059`\, `5aa9c8367007c9cf4d0316e5834feb15f225531bc94b1d11e93e2153f680a0d8`\, `82186d0398eba441a3d2b2e9d502ebfb1f3b87ab551136d49ac9a6ae38876cf4`\, `38921dee3bec988bfa4819df2958a3bc3a42af5e505b107d56c368a7c626d593`\, `79c300a00716457fa8526404b1a2e4b587afc8edd624d98722878c24d14c8d69`\, `f13160295223fb2447edd8fb54130bebde4efb2cfe92fa3d84af6bff0f0da2ae`\, `db835ce6cc1a22ba04fdd1418dbcf03ce8a57a284931d566f32178719a272583`\, `f412ce0a92d709275bad926dd08e632ee1703f62f2bcc69dea81ee682c11a084`\, `c605bde9db32d075fd079b4865e43dcefa40c6734b334c3f8a3610acd76c4eec`\, `69e91dd98162c14efd83b292a8368240e139af1a96df8bd3c4e1772b4ea46fbd`\, `f53734fb8422ce7135798e6ff13d971a340d8309843d847ec44ed21e7ea64351`\, `2ecd671bef1d216529089d4614be75b7d588d1d307e8c717981907849effab40`\, `f4afca4225f1679dbfdb3e3731c768d31f773a11e56559ca50ad97334a61985f`\, `8b5b77e6e3ee83dc793f7b3f165397059f82ad8a7dadc78b91b0f56b34313218`\, `1f8648f3f5007a875df6835f0aefe0d10be085b60d12fcfc53b165c06dff2bea`\, `5c6036c1df1f2f3671ecef1e6123af23a75306a3849b4b11ee63f3e1a68e83d0`\, `f3ec6ca61bc640569ddc77f4c1bb19fb47e49a8695aa2506c93db90ddb05ad2e`\, `ee52f9dac36cf2eb47a47ea959f050a84d74e8f1b5a5be4ba1209fb956dd1128`\, `5ac8d39fbfda5ff434e6393651c19b5575c46a2a9df4df65de7d83e4153668df` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 5 | `431927d981d2300a3ecfe4f48625ddebfd526ef8b1b560e3f0d53a30139d2059` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 32 | `5ac8d39fbfda5ff434e6393651c19b5575c46a2a9df4df65de7d83e4153668df` | none |
| c5 | `authorization_check` | 32 | `5ac8d39fbfda5ff434e6393651c19b5575c46a2a9df4df65de7d83e4153668df` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 3 | `3742f4de11bb3b5f93d8efedd5b381ae0a55086e0194abf18a310e738ab05c45` | `8ede7e6b13b45e5dec7c1e308825288b5802ebb39d2b93ff97b50012aa952249` |
| c8 | `call` | 1 | `be45a39755c4920d8db3152a3a5f155396294c448806b0c1a8d949c0db06fee1` | `b43625c6944a49193f2caa01f53e53b1408923c50d0ce3c203e160d96d089608` |
| c9 | `call` | 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `5aa9c8367007c9cf4d0316e5834feb15f225531bc94b1d11e93e2153f680a0d8`\, `82186d0398eba441a3d2b2e9d502ebfb1f3b87ab551136d49ac9a6ae38876cf4`\, `38921dee3bec988bfa4819df2958a3bc3a42af5e505b107d56c368a7c626d593`\, `79c300a00716457fa8526404b1a2e4b587afc8edd624d98722878c24d14c8d69`\, `f13160295223fb2447edd8fb54130bebde4efb2cfe92fa3d84af6bff0f0da2ae`\, `db835ce6cc1a22ba04fdd1418dbcf03ce8a57a284931d566f32178719a272583`\, `f412ce0a92d709275bad926dd08e632ee1703f62f2bcc69dea81ee682c11a084`\, `c605bde9db32d075fd079b4865e43dcefa40c6734b334c3f8a3610acd76c4eec` | `ba643ed2714ad8904cf3347d2550f483e14114e79b6bb21bd194e59461382100`\, `388de2b9f60c8defbfd58b4e811e3017430a3f5a235cfbadac7976cbc9bc9066`\, `bcf9be7e2356a837f30d2c4639650ffa5045b1d418203a4f7a46d26bd3b7c7b5`\, `123947d90f614f0dfc534c930e786859d5d45565dbf65d46988995f0f14831f5`\, `4008d10a6cca285c2490ca6d87d43285d2b6cde4e779506d85906620d987b9da`\, `ec9fddade4c01e3ef93d0fa98fa27e0ca4b1ce6be117898f5b266df3440d8ce5`\, `0622bd8b0d66cc5267c2c840d9f1327bc63b71ff7396e007c0e6847190a977b8`\, `4cd4a07d76dc820e49ccea5f28a64f8a23d8491f99185041fe54e0740a91af43` |
| c10 | `call` | 5 | `431927d981d2300a3ecfe4f48625ddebfd526ef8b1b560e3f0d53a30139d2059` | `4a0e9640eea72cef404081384b31d54d9a8aa7b3301ced0da886ec32901bff11` |
| c11 | `plan` | 32 | `5ac8d39fbfda5ff434e6393651c19b5575c46a2a9df4df65de7d83e4153668df` | none |
| c12 | `call` | 5 | `431927d981d2300a3ecfe4f48625ddebfd526ef8b1b560e3f0d53a30139d2059` | `4a0e9640eea72cef404081384b31d54d9a8aa7b3301ced0da886ec32901bff11`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c14 | `finding` | 8\, 23 | `5aa9c8367007c9cf4d0316e5834feb15f225531bc94b1d11e93e2153f680a0d8`\, `69e91dd98162c14efd83b292a8368240e139af1a96df8bd3c4e1772b4ea46fbd` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c16 | `finding` | 10\, 25 | `82186d0398eba441a3d2b2e9d502ebfb1f3b87ab551136d49ac9a6ae38876cf4`\, `2ecd671bef1d216529089d4614be75b7d588d1d307e8c717981907849effab40` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c18 | `finding` | 12\, 26 | `38921dee3bec988bfa4819df2958a3bc3a42af5e505b107d56c368a7c626d593`\, `f4afca4225f1679dbfdb3e3731c768d31f773a11e56559ca50ad97334a61985f` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c20 | `finding` | 14\, 27 | `79c300a00716457fa8526404b1a2e4b587afc8edd624d98722878c24d14c8d69`\, `8b5b77e6e3ee83dc793f7b3f165397059f82ad8a7dadc78b91b0f56b34313218` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c22 | `finding` | 16\, 28 | `f13160295223fb2447edd8fb54130bebde4efb2cfe92fa3d84af6bff0f0da2ae`\, `1f8648f3f5007a875df6835f0aefe0d10be085b60d12fcfc53b165c06dff2bea` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c24 | `finding` | 18\, 29 | `db835ce6cc1a22ba04fdd1418dbcf03ce8a57a284931d566f32178719a272583`\, `5c6036c1df1f2f3671ecef1e6123af23a75306a3849b4b11ee63f3e1a68e83d0` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c26 | `finding` | 20\, 31 | `f412ce0a92d709275bad926dd08e632ee1703f62f2bcc69dea81ee682c11a084`\, `ee52f9dac36cf2eb47a47ea959f050a84d74e8f1b5a5be4ba1209fb956dd1128` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c28 | `finding` | 22\, 32 | `c605bde9db32d075fd079b4865e43dcefa40c6734b334c3f8a3610acd76c4eec`\, `5ac8d39fbfda5ff434e6393651c19b5575c46a2a9df4df65de7d83e4153668df` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 18\, 30 | `db835ce6cc1a22ba04fdd1418dbcf03ce8a57a284931d566f32178719a272583`\, `f3ec6ca61bc640569ddc77f4c1bb19fb47e49a8695aa2506c93db90ddb05ad2e` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 8\, 24 | `5aa9c8367007c9cf4d0316e5834feb15f225531bc94b1d11e93e2153f680a0d8`\, `f53734fb8422ce7135798e6ff13d971a340d8309843d847ec44ed21e7ea64351` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
