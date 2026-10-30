# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 33\, hash `1ed9649089105b9b9bcbf0ce842d2273f001c9d5755056eca7b947d2937c5efd`\. That entry was written `2026-10-29T10:00:00.213000Z`\.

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

### Finding `F-6d824f115fe44484c6722306`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 24\, written `2026-10-29T10:00:00.195000Z`\, judged on replay entry 9\: `all 3 replies met every criterion`\. <!--claim:c14-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The application holds no payment data, so the tester keeps the scanner's medium.
```

### Finding `F-b2b7b0b4917a1c649b664e44`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-13b73ea28500`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 26\, written `2026-10-29T10:00:00.199000Z`\, judged on replay entry 11\: `all 3 replies met every criterion`\. <!--claim:c16-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b3755bca448d7990575e0765`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-d39c7f64c183`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 27\, written `2026-10-29T10:00:00.201000Z`\, judged on replay entry 13\: `all 3 replies met every criterion`\. <!--claim:c18-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-3f32f1159768dd51b810f05b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-3343db3bc85f`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 28\, written `2026-10-29T10:00:00.203000Z`\, judged on replay entry 15\: `all 3 replies met every criterion`\. <!--claim:c20-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e6a797ae28d75e83709e9624`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4d6d473b9832`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 29\, written `2026-10-29T10:00:00.205000Z`\, judged on replay entry 17\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ad67e2b31c28fa192f225868`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 30\, written `2026-10-29T10:00:00.207000Z`\, judged on replay entry 19\: `all 3 replies met every criterion`\. <!--claim:c24-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-83e6f9fc3ac29d2441e62a5a`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4c728c8254df`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 32\, written `2026-10-29T10:00:00.211000Z`\, judged on replay entry 21\: `all 3 replies met every criterion`\. <!--claim:c26-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5200f1ebd9c4e27ff8f6fb49`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-19d81cb92db8`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 33\, written `2026-10-29T10:00:00.213000Z`\, judged on replay entry 23\: `all 3 replies met every criterion`\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-243fffda0fc1cd3814c0e603`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 31\, written `2026-10-29T10:00:00.209000Z`\, judged on replay entry 19\: `all 3 replies met every criterion`\. <!--claim:c29-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-28554002a036a37115316604`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 25\, written `2026-10-29T10:00:00.197000Z`\, judged on replay entry 9\: `all 3 replies met every criterion`\. <!--claim:c30-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-826be858f7e41acd87147637`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-36ef04ad990e`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-d8bfcdb3925a3020cd5bba3e`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-dca9b45652457a452b0d5331`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-15b39859eab3`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-5f7d33d1d0d70efc10e3736a`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-0fc38132370f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-23312dc9891e9e2e9c20cb7f`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-498280293afd`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->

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

No stop or incident was recorded as of audit chain entry 33\.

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
| c1 | `call` | 2\, 4\, 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `827206e8cfbdfb0a51970f73e934d05ca67f6b2e2b081c0a14a75c38c5a2c7d2`\, `a329cb97fc92eab66590b8a9b0a0c994224b66f063b8407c7a89df4f239a7ee3`\, `700aab0fe84a01587a1ed0ebcb6976ee68d19caa60e3780b0d261785e85452e0`\, `b607b1bb6ed61687faba58a25229f585ca155975956c0eaf4aac119b500d6a61`\, `6b95529018fabf1b1b39e74d9f13493e6143284436d92cd893d59c65807ec56e`\, `06c6e2958a6ee1aa9049da338c625bc8fb726f8dadaa607263fd448732043fe6`\, `85ec7c125ea6b39389651ae4b281b2312c2a338fe9ebd3e6ffd07881f5de7fd6`\, `9cf26ee4636fc84e1ef229aa134fed2f2c2390fb9e6e4c3efa99f21bb23955cd`\, `babe1793f41e25e6ba2674f47e90d11105c840b06a9628c418408525a8cc72d4`\, `c8461c256d6daf27fed1d5f7d109388bdf0b269f3c91bbcffe6ea0e4cb9ee8e5`\, `648ce3eb64b1dc50befcf08f7314afc0e386d5d2432245b0f316f30a39f5ff2b` | `f56efdfac0651e7a8f561bfc8d9268bbf278da247759f0335cb705ac0b99c9ac`\, `007f50626f44bf1cb3b8dc3149237173cca17ac57cedcadfb29ac43a882b8dac`\, `4532ac753c6ae54572595b821975f62613a5fad54985d296bba31755a04865a8`\, `b29c61ed42c17383e6fbb60a57e6ce5dd8bb091cda6d9e6f77005fc8358f1524`\, `30b797620f667119c45391d3453177cca5efa12f9dcf9f5f1de2093b6daa29e0`\, `5ba3b821fa987680c61814b01ee713b9afbe0ae351eb7464c4a0653ece5d7dc3`\, `fb2474079118bfd48848db292f93c78acbddc24cdecbc39ffb7e2fde4dc89ffc`\, `b6e490259a9fa24b26fe236a83f9302552de287bbbcacd97fa45e3f53113bab5`\, `b25e7fbd3fe727bb6648257a902d4ea8f2560d65d83ceabb4be3f65cc7b4c16a`\, `97ba5ade8485ef8328b0c6c2f5a9d7cf265cccc54c1c3cf2366a32fa2687df2b`\, `29de815dc1f2b166673eaee201181376f59c5e160ff198597fe3fc98ae5341c9` |
| c2 | `finding` | 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32\, 33 | `700aab0fe84a01587a1ed0ebcb6976ee68d19caa60e3780b0d261785e85452e0`\, `b607b1bb6ed61687faba58a25229f585ca155975956c0eaf4aac119b500d6a61`\, `6b95529018fabf1b1b39e74d9f13493e6143284436d92cd893d59c65807ec56e`\, `06c6e2958a6ee1aa9049da338c625bc8fb726f8dadaa607263fd448732043fe6`\, `85ec7c125ea6b39389651ae4b281b2312c2a338fe9ebd3e6ffd07881f5de7fd6`\, `9cf26ee4636fc84e1ef229aa134fed2f2c2390fb9e6e4c3efa99f21bb23955cd`\, `babe1793f41e25e6ba2674f47e90d11105c840b06a9628c418408525a8cc72d4`\, `c8461c256d6daf27fed1d5f7d109388bdf0b269f3c91bbcffe6ea0e4cb9ee8e5`\, `648ce3eb64b1dc50befcf08f7314afc0e386d5d2432245b0f316f30a39f5ff2b`\, `8ea34ef9422465d2555a1a4f02c9dbc15e000c46a6a6693fd795ffb5a8e08bf1`\, `533617a2e52ace96b6eb188a8bf1689c84a101f65bc8397fd913e68601ffcd50`\, `31b51544890f94f6272792f7e995cc8f00c328d0b4055aab61c20e88dd17159c`\, `ea0a0d07e10042d2343b10237e2cdb8ff4b1bb6069599a372d847a2780064931`\, `9a059f5d310e32aa5ee002be4b2b4369afda76553dbaf115f535bdc6aad037f5`\, `c2ceea84c0d1161680079e7e8cae95206ce032d36b863449984e8cfc5e38a3b4`\, `01e72f3d22e8c1447e2d95d0fcc484fb8d804f8731bb9a57342ef1e7d26e7476`\, `abc40b3843ec9d0641ea1a17c5209e0fd8e0697ca0a126306609ec7387a21067`\, `1e92505a3b87b264458e088903660b47ef8f088c4dc755db8650d5b5642c5572`\, `1ed9649089105b9b9bcbf0ce842d2273f001c9d5755056eca7b947d2937c5efd` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 6 | `700aab0fe84a01587a1ed0ebcb6976ee68d19caa60e3780b0d261785e85452e0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 33 | `1ed9649089105b9b9bcbf0ce842d2273f001c9d5755056eca7b947d2937c5efd` | none |
| c5 | `authorization_check` | 33 | `1ed9649089105b9b9bcbf0ce842d2273f001c9d5755056eca7b947d2937c5efd` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 4 | `a329cb97fc92eab66590b8a9b0a0c994224b66f063b8407c7a89df4f239a7ee3` | `007f50626f44bf1cb3b8dc3149237173cca17ac57cedcadfb29ac43a882b8dac` |
| c8 | `call` | 2 | `827206e8cfbdfb0a51970f73e934d05ca67f6b2e2b081c0a14a75c38c5a2c7d2` | `f56efdfac0651e7a8f561bfc8d9268bbf278da247759f0335cb705ac0b99c9ac` |
| c9 | `call` | 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `b607b1bb6ed61687faba58a25229f585ca155975956c0eaf4aac119b500d6a61`\, `6b95529018fabf1b1b39e74d9f13493e6143284436d92cd893d59c65807ec56e`\, `06c6e2958a6ee1aa9049da338c625bc8fb726f8dadaa607263fd448732043fe6`\, `85ec7c125ea6b39389651ae4b281b2312c2a338fe9ebd3e6ffd07881f5de7fd6`\, `9cf26ee4636fc84e1ef229aa134fed2f2c2390fb9e6e4c3efa99f21bb23955cd`\, `babe1793f41e25e6ba2674f47e90d11105c840b06a9628c418408525a8cc72d4`\, `c8461c256d6daf27fed1d5f7d109388bdf0b269f3c91bbcffe6ea0e4cb9ee8e5`\, `648ce3eb64b1dc50befcf08f7314afc0e386d5d2432245b0f316f30a39f5ff2b` | `b29c61ed42c17383e6fbb60a57e6ce5dd8bb091cda6d9e6f77005fc8358f1524`\, `30b797620f667119c45391d3453177cca5efa12f9dcf9f5f1de2093b6daa29e0`\, `5ba3b821fa987680c61814b01ee713b9afbe0ae351eb7464c4a0653ece5d7dc3`\, `fb2474079118bfd48848db292f93c78acbddc24cdecbc39ffb7e2fde4dc89ffc`\, `b6e490259a9fa24b26fe236a83f9302552de287bbbcacd97fa45e3f53113bab5`\, `b25e7fbd3fe727bb6648257a902d4ea8f2560d65d83ceabb4be3f65cc7b4c16a`\, `97ba5ade8485ef8328b0c6c2f5a9d7cf265cccc54c1c3cf2366a32fa2687df2b`\, `29de815dc1f2b166673eaee201181376f59c5e160ff198597fe3fc98ae5341c9` |
| c10 | `call` | 6 | `700aab0fe84a01587a1ed0ebcb6976ee68d19caa60e3780b0d261785e85452e0` | `4532ac753c6ae54572595b821975f62613a5fad54985d296bba31755a04865a8` |
| c11 | `plan` | 33 | `1ed9649089105b9b9bcbf0ce842d2273f001c9d5755056eca7b947d2937c5efd` | none |
| c12 | `call` | 6 | `700aab0fe84a01587a1ed0ebcb6976ee68d19caa60e3780b0d261785e85452e0` | `4532ac753c6ae54572595b821975f62613a5fad54985d296bba31755a04865a8`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c14 | `finding` | 9\, 24 | `b607b1bb6ed61687faba58a25229f585ca155975956c0eaf4aac119b500d6a61`\, `8ea34ef9422465d2555a1a4f02c9dbc15e000c46a6a6693fd795ffb5a8e08bf1` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c16 | `finding` | 11\, 26 | `6b95529018fabf1b1b39e74d9f13493e6143284436d92cd893d59c65807ec56e`\, `31b51544890f94f6272792f7e995cc8f00c328d0b4055aab61c20e88dd17159c` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c18 | `finding` | 13\, 27 | `06c6e2958a6ee1aa9049da338c625bc8fb726f8dadaa607263fd448732043fe6`\, `ea0a0d07e10042d2343b10237e2cdb8ff4b1bb6069599a372d847a2780064931` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c20 | `finding` | 15\, 28 | `85ec7c125ea6b39389651ae4b281b2312c2a338fe9ebd3e6ffd07881f5de7fd6`\, `9a059f5d310e32aa5ee002be4b2b4369afda76553dbaf115f535bdc6aad037f5` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c22 | `finding` | 17\, 29 | `9cf26ee4636fc84e1ef229aa134fed2f2c2390fb9e6e4c3efa99f21bb23955cd`\, `c2ceea84c0d1161680079e7e8cae95206ce032d36b863449984e8cfc5e38a3b4` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c24 | `finding` | 19\, 30 | `babe1793f41e25e6ba2674f47e90d11105c840b06a9628c418408525a8cc72d4`\, `01e72f3d22e8c1447e2d95d0fcc484fb8d804f8731bb9a57342ef1e7d26e7476` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c26 | `finding` | 21\, 32 | `c8461c256d6daf27fed1d5f7d109388bdf0b269f3c91bbcffe6ea0e4cb9ee8e5`\, `1e92505a3b87b264458e088903660b47ef8f088c4dc755db8650d5b5642c5572` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c28 | `finding` | 23\, 33 | `648ce3eb64b1dc50befcf08f7314afc0e386d5d2432245b0f316f30a39f5ff2b`\, `1ed9649089105b9b9bcbf0ce842d2273f001c9d5755056eca7b947d2937c5efd` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 19\, 31 | `babe1793f41e25e6ba2674f47e90d11105c840b06a9628c418408525a8cc72d4`\, `abc40b3843ec9d0641ea1a17c5209e0fd8e0697ca0a126306609ec7387a21067` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 9\, 25 | `b607b1bb6ed61687faba58a25229f585ca155975956c0eaf4aac119b500d6a61`\, `533617a2e52ace96b6eb188a8bf1689c84a101f65bc8397fd913e68601ffcd50` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
