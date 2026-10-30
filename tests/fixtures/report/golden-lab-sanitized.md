# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 32\, hash `ad707ce7cb81c83dae8f76ccb9b369e24fea3a7aca75ca92d4b053ba703aab17`\. That entry was written `2026-10-29T10:00:00.212000Z`\.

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
| c1 | `call` | 1\, 3\, 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `0081471eec1d58961d34083766b80d594e5875ff5fa8242e0bd352f292b974f5`\, `1234ef71423713e2e81845964c6a89d70aa1e410ef4425d3fa48b735e290cd6c`\, `96467074f6e3e2a218a96996a932d8416f9ca660abfd7ffc176b84dd46a6de34`\, `af3572b677545f15be4d8ebfe13108a2e71321a3f2d90a11f8af4859f6d2bf93`\, `960dfb9a0a3cac87365f63582cfcba7a631166a5576b5da06dbf85d9df8e900a`\, `4b511871a22fcf3da65b9fa8100c24614355680215d5a15e0174ea149c82dfc5`\, `31f7f2dcb3c76e01d0736e727ac0d154c0fbd2da2b81092cbb43290c8cbf6417`\, `eeeacf57eb13f206ea22683e6d645e1004fa57437748c44eb8277f75d730b3a2`\, `df695bcb8919b64967e577f319ac8e3d6361b979be23e28ea78e62c8f9e9f8dd`\, `32ca74e0c2d7378ce1797849336e1ddcc246434b7d5741c947b90a88ade00422`\, `7b05a2b89b733d4ce480f5f43a1620d75da759f90dea9b73a00576d979b4ff91` | `f79d5d41e5d10da039554bbfca5499c772f9d3a6f3aad6a0af906c9fdb0cff6b`\, `b1b896484da44adcd06798aa42b2945758d91700de4cb2fa89bf195cdf96678e`\, `d03639519b603d983aac128e27581fdb9fd589c96525cc7dfa4c36569ead3464`\, `b8cbf64a895b2f88d6f9e25e978d027834b7ada06334820f5f6c948d7821cbae`\, `54d3b3811e511610f45d4571d6da02c6bd61443c1c8813bf3baf8562d859fe92`\, `feefe52efaf7a37a4966fd30f1ee1f36b253f431491841839fbf1e2c32e216c9`\, `3b220ffe4b3efa6ad7b19d2bdd74b66ebb2fa6d31f14b470941651ba2844d50b`\, `a94e2514ba30fbd03c54059ef0b1624a6481413bbb0962c463d0e75faf3eb5e0`\, `e58b66684bd4f57f930237c1fed224d07f967464d0e72b4f2266206c49d12f20`\, `601de4bf6bdc824f147b3002468c707b70bf180384bb3ce3e095e2e31d9e82ad`\, `899d67c8fa0b8e1d988942880183dce9c844e3c0b2d1d50c2a1f417899db1eb6` |
| c2 | `finding` | 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32 | `96467074f6e3e2a218a96996a932d8416f9ca660abfd7ffc176b84dd46a6de34`\, `af3572b677545f15be4d8ebfe13108a2e71321a3f2d90a11f8af4859f6d2bf93`\, `960dfb9a0a3cac87365f63582cfcba7a631166a5576b5da06dbf85d9df8e900a`\, `4b511871a22fcf3da65b9fa8100c24614355680215d5a15e0174ea149c82dfc5`\, `31f7f2dcb3c76e01d0736e727ac0d154c0fbd2da2b81092cbb43290c8cbf6417`\, `eeeacf57eb13f206ea22683e6d645e1004fa57437748c44eb8277f75d730b3a2`\, `df695bcb8919b64967e577f319ac8e3d6361b979be23e28ea78e62c8f9e9f8dd`\, `32ca74e0c2d7378ce1797849336e1ddcc246434b7d5741c947b90a88ade00422`\, `7b05a2b89b733d4ce480f5f43a1620d75da759f90dea9b73a00576d979b4ff91`\, `5aa4b4a7c36d112df92265096694f46134ac5161da46b6eb7cc259873aeef16c`\, `83ae509fb07936b0e5b31203e2037e5d3a031700727a7c24603350526964a9f6`\, `5cd19a5873ffd347710c753fdade6a952a055864f8bab4941b600c152d51122a`\, `b554b6e64ffe4b1f328b8dcb4e2679f3f2a5354caab7c23e4a85c735a0cc493c`\, `35efa5310bd3560e42fd4a3a37550c8e1235349210636fbdde3c4b2f5f0f7c94`\, `6f5663e62671c59d6d45a638968837d8bbf9d762fc7d5877d0eb5dbdcbee4737`\, `bd1fe9f0543b0adf8f5c90e483165a65651b07c5ffe05a8f13b21220c3c9bf2a`\, `6e9f38dde0fb114d305a57dbe65b4312c153b09efbc835b719651486bd39b2ca`\, `f4a5595f683ddae7a8201afcd2b1eb14d2cee9be44d1f990e723db4d0798bcf9`\, `ad707ce7cb81c83dae8f76ccb9b369e24fea3a7aca75ca92d4b053ba703aab17` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 5 | `96467074f6e3e2a218a96996a932d8416f9ca660abfd7ffc176b84dd46a6de34` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 32 | `ad707ce7cb81c83dae8f76ccb9b369e24fea3a7aca75ca92d4b053ba703aab17` | none |
| c5 | `authorization_check` | 32 | `ad707ce7cb81c83dae8f76ccb9b369e24fea3a7aca75ca92d4b053ba703aab17` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 3 | `1234ef71423713e2e81845964c6a89d70aa1e410ef4425d3fa48b735e290cd6c` | `b1b896484da44adcd06798aa42b2945758d91700de4cb2fa89bf195cdf96678e` |
| c8 | `call` | 1 | `0081471eec1d58961d34083766b80d594e5875ff5fa8242e0bd352f292b974f5` | `f79d5d41e5d10da039554bbfca5499c772f9d3a6f3aad6a0af906c9fdb0cff6b` |
| c9 | `call` | 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `af3572b677545f15be4d8ebfe13108a2e71321a3f2d90a11f8af4859f6d2bf93`\, `960dfb9a0a3cac87365f63582cfcba7a631166a5576b5da06dbf85d9df8e900a`\, `4b511871a22fcf3da65b9fa8100c24614355680215d5a15e0174ea149c82dfc5`\, `31f7f2dcb3c76e01d0736e727ac0d154c0fbd2da2b81092cbb43290c8cbf6417`\, `eeeacf57eb13f206ea22683e6d645e1004fa57437748c44eb8277f75d730b3a2`\, `df695bcb8919b64967e577f319ac8e3d6361b979be23e28ea78e62c8f9e9f8dd`\, `32ca74e0c2d7378ce1797849336e1ddcc246434b7d5741c947b90a88ade00422`\, `7b05a2b89b733d4ce480f5f43a1620d75da759f90dea9b73a00576d979b4ff91` | `b8cbf64a895b2f88d6f9e25e978d027834b7ada06334820f5f6c948d7821cbae`\, `54d3b3811e511610f45d4571d6da02c6bd61443c1c8813bf3baf8562d859fe92`\, `feefe52efaf7a37a4966fd30f1ee1f36b253f431491841839fbf1e2c32e216c9`\, `3b220ffe4b3efa6ad7b19d2bdd74b66ebb2fa6d31f14b470941651ba2844d50b`\, `a94e2514ba30fbd03c54059ef0b1624a6481413bbb0962c463d0e75faf3eb5e0`\, `e58b66684bd4f57f930237c1fed224d07f967464d0e72b4f2266206c49d12f20`\, `601de4bf6bdc824f147b3002468c707b70bf180384bb3ce3e095e2e31d9e82ad`\, `899d67c8fa0b8e1d988942880183dce9c844e3c0b2d1d50c2a1f417899db1eb6` |
| c10 | `call` | 5 | `96467074f6e3e2a218a96996a932d8416f9ca660abfd7ffc176b84dd46a6de34` | `d03639519b603d983aac128e27581fdb9fd589c96525cc7dfa4c36569ead3464` |
| c11 | `plan` | 32 | `ad707ce7cb81c83dae8f76ccb9b369e24fea3a7aca75ca92d4b053ba703aab17` | none |
| c12 | `call` | 5 | `96467074f6e3e2a218a96996a932d8416f9ca660abfd7ffc176b84dd46a6de34` | `d03639519b603d983aac128e27581fdb9fd589c96525cc7dfa4c36569ead3464`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c14 | `finding` | 8\, 23 | `af3572b677545f15be4d8ebfe13108a2e71321a3f2d90a11f8af4859f6d2bf93`\, `5aa4b4a7c36d112df92265096694f46134ac5161da46b6eb7cc259873aeef16c` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c16 | `finding` | 10\, 25 | `960dfb9a0a3cac87365f63582cfcba7a631166a5576b5da06dbf85d9df8e900a`\, `5cd19a5873ffd347710c753fdade6a952a055864f8bab4941b600c152d51122a` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c18 | `finding` | 12\, 26 | `4b511871a22fcf3da65b9fa8100c24614355680215d5a15e0174ea149c82dfc5`\, `b554b6e64ffe4b1f328b8dcb4e2679f3f2a5354caab7c23e4a85c735a0cc493c` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c20 | `finding` | 14\, 27 | `31f7f2dcb3c76e01d0736e727ac0d154c0fbd2da2b81092cbb43290c8cbf6417`\, `35efa5310bd3560e42fd4a3a37550c8e1235349210636fbdde3c4b2f5f0f7c94` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c22 | `finding` | 16\, 28 | `eeeacf57eb13f206ea22683e6d645e1004fa57437748c44eb8277f75d730b3a2`\, `6f5663e62671c59d6d45a638968837d8bbf9d762fc7d5877d0eb5dbdcbee4737` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c24 | `finding` | 18\, 29 | `df695bcb8919b64967e577f319ac8e3d6361b979be23e28ea78e62c8f9e9f8dd`\, `bd1fe9f0543b0adf8f5c90e483165a65651b07c5ffe05a8f13b21220c3c9bf2a` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c26 | `finding` | 20\, 31 | `32ca74e0c2d7378ce1797849336e1ddcc246434b7d5741c947b90a88ade00422`\, `f4a5595f683ddae7a8201afcd2b1eb14d2cee9be44d1f990e723db4d0798bcf9` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c28 | `finding` | 22\, 32 | `7b05a2b89b733d4ce480f5f43a1620d75da759f90dea9b73a00576d979b4ff91`\, `ad707ce7cb81c83dae8f76ccb9b369e24fea3a7aca75ca92d4b053ba703aab17` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 18\, 30 | `df695bcb8919b64967e577f319ac8e3d6361b979be23e28ea78e62c8f9e9f8dd`\, `6e9f38dde0fb114d305a57dbe65b4312c153b09efbc835b719651486bd39b2ca` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 8\, 24 | `af3572b677545f15be4d8ebfe13108a2e71321a3f2d90a11f8af4859f6d2bf93`\, `83ae509fb07936b0e5b31203e2037e5d3a031700727a7c24603350526964a9f6` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
