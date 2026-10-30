# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 33\, hash `ed7aa4d49c66586ebab1a30c7741bc4efd1721786cf785389d8913b65c9bb8b0`\. That entry was written `2026-10-29T10:00:00.213000Z`\.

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
| c1 | `call` | 2\, 4\, 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `22da10ecc45c1adbbd8327457cf3d666168fbd81142a370456073aeb1275b115`\, `5a771bb5a4e51a5329a6aac26f93d8052edc5841185ce5aabf9fb0611a08e1a3`\, `11305ae99ac53fe84eaba810ad3c1d33e78cdb1f28fd432a830b0c1a83700a00`\, `e6200c727ef15ea8be78dafa2e9842fae61597d7f477e1a1008300075e625d19`\, `dc6b8de8568f213b515ef29873821dcf72d7526f9e53c506b7bf72af2ac00570`\, `182684c02fc1b4f257c36461cf407f4c313f1e319ce1f36cd9d94474eafa4d15`\, `ee1dd7839c9ebfdad426c3cbdd8ecd0ecf07c813bd2af052f90d418230967518`\, `0bb63e911414d3c6f64a4b3bfceb55839c638d8189d75cfe09607ef8fdf3e512`\, `aa494641153b2152c732efafcc3ad81159958a3e5b7f5d565dbe37ee26754a32`\, `c9dee5b1cd566676f47fe1157ea08ca385f3b7ea1278f695ca27eeb30e74be37`\, `53053e0ae87fe7ea115926b79cc5a43f770e52ab437955bb0894295a53edc27e` | `029e2d4e64563c9d408ee5d1a731145d974e705a5e67f7fa656bbd1d45131b58`\, `99dac8cb0a8231d2430d18f9e605c7b3dfc968926aa908619eda503694dbc31c`\, `2824d38b667f84e35248817bd7e9beef36594be83ed5064484ea1308b4219a9c`\, `16bd37a0898ee2a2a9c5ae7be710dcbf92c33fae1484b81a835165ea73f7839e`\, `b1a9b060aa0d39ed916f1fa366632effd3533f48bfc4d996c049f80abd9ef825`\, `9b73a1a4f2c9cbdeec5cabf7963b4a3fe9f0969557b0f15fe2b75899c300c77f`\, `6ba2febf32eb3ccd05ee849bb42a3e616dad18cb3698068e31718b42dc1896ef`\, `473f1cbc20f0128dec86d4dbdb2782e994e84f138c5c61b0a9543d21409ebfab`\, `3b5b1de308c67306bd83becee7b0be1f962f92b48c5f544a366572cdc02d2266`\, `88303cdff753a48c6e93a4dcc993a9293d7ef9fc2210bf7049a6977f6f1a5334`\, `848a434e255d587a55ed1194764d63c127a483f46509c1fac3951634dc066d67` |
| c2 | `finding` | 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32\, 33 | `11305ae99ac53fe84eaba810ad3c1d33e78cdb1f28fd432a830b0c1a83700a00`\, `e6200c727ef15ea8be78dafa2e9842fae61597d7f477e1a1008300075e625d19`\, `dc6b8de8568f213b515ef29873821dcf72d7526f9e53c506b7bf72af2ac00570`\, `182684c02fc1b4f257c36461cf407f4c313f1e319ce1f36cd9d94474eafa4d15`\, `ee1dd7839c9ebfdad426c3cbdd8ecd0ecf07c813bd2af052f90d418230967518`\, `0bb63e911414d3c6f64a4b3bfceb55839c638d8189d75cfe09607ef8fdf3e512`\, `aa494641153b2152c732efafcc3ad81159958a3e5b7f5d565dbe37ee26754a32`\, `c9dee5b1cd566676f47fe1157ea08ca385f3b7ea1278f695ca27eeb30e74be37`\, `53053e0ae87fe7ea115926b79cc5a43f770e52ab437955bb0894295a53edc27e`\, `2c069dcdb8907faa8f7fbf0c4fd157394be23cbe3339ed65b15de278a9fbea55`\, `f1727cfc46d188a6f08b1c768614e9cc9f152c84aa783fa4c7dee93ee35eb076`\, `e568e8851eb5b8c52ba786cc84d2793ff4f5e45011c830861ae861693952a913`\, `77cac4ce63f4610f602027c9b177bcb72b500952eddfa41912bd97777546edff`\, `261cdbf75246fbffbbca0152d4dbea8fbbd84efa875b44fab8e3a89b8fc38a77`\, `2015f6cd41fe3e5a9d38b24a155273e408c2d6b4bfee9071ca59aa3b8ad34fae`\, `439191e54a80272d65e6d490e95dee707ff3597d3ab09a6089767af44cb45e05`\, `3803ace13f10642c881da1ec56474e4350a79dbbba8e03939cd5fe82b01a4b74`\, `19f8ebe6de7b67ea8bb40e35998f9ca69b67c56e94a601b097d5c065558d8d49`\, `ed7aa4d49c66586ebab1a30c7741bc4efd1721786cf785389d8913b65c9bb8b0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 6 | `11305ae99ac53fe84eaba810ad3c1d33e78cdb1f28fd432a830b0c1a83700a00` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 33 | `ed7aa4d49c66586ebab1a30c7741bc4efd1721786cf785389d8913b65c9bb8b0` | none |
| c5 | `authorization_check` | 33 | `ed7aa4d49c66586ebab1a30c7741bc4efd1721786cf785389d8913b65c9bb8b0` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 4 | `5a771bb5a4e51a5329a6aac26f93d8052edc5841185ce5aabf9fb0611a08e1a3` | `99dac8cb0a8231d2430d18f9e605c7b3dfc968926aa908619eda503694dbc31c` |
| c8 | `call` | 2 | `22da10ecc45c1adbbd8327457cf3d666168fbd81142a370456073aeb1275b115` | `029e2d4e64563c9d408ee5d1a731145d974e705a5e67f7fa656bbd1d45131b58` |
| c9 | `call` | 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `e6200c727ef15ea8be78dafa2e9842fae61597d7f477e1a1008300075e625d19`\, `dc6b8de8568f213b515ef29873821dcf72d7526f9e53c506b7bf72af2ac00570`\, `182684c02fc1b4f257c36461cf407f4c313f1e319ce1f36cd9d94474eafa4d15`\, `ee1dd7839c9ebfdad426c3cbdd8ecd0ecf07c813bd2af052f90d418230967518`\, `0bb63e911414d3c6f64a4b3bfceb55839c638d8189d75cfe09607ef8fdf3e512`\, `aa494641153b2152c732efafcc3ad81159958a3e5b7f5d565dbe37ee26754a32`\, `c9dee5b1cd566676f47fe1157ea08ca385f3b7ea1278f695ca27eeb30e74be37`\, `53053e0ae87fe7ea115926b79cc5a43f770e52ab437955bb0894295a53edc27e` | `16bd37a0898ee2a2a9c5ae7be710dcbf92c33fae1484b81a835165ea73f7839e`\, `b1a9b060aa0d39ed916f1fa366632effd3533f48bfc4d996c049f80abd9ef825`\, `9b73a1a4f2c9cbdeec5cabf7963b4a3fe9f0969557b0f15fe2b75899c300c77f`\, `6ba2febf32eb3ccd05ee849bb42a3e616dad18cb3698068e31718b42dc1896ef`\, `473f1cbc20f0128dec86d4dbdb2782e994e84f138c5c61b0a9543d21409ebfab`\, `3b5b1de308c67306bd83becee7b0be1f962f92b48c5f544a366572cdc02d2266`\, `88303cdff753a48c6e93a4dcc993a9293d7ef9fc2210bf7049a6977f6f1a5334`\, `848a434e255d587a55ed1194764d63c127a483f46509c1fac3951634dc066d67` |
| c10 | `call` | 6 | `11305ae99ac53fe84eaba810ad3c1d33e78cdb1f28fd432a830b0c1a83700a00` | `2824d38b667f84e35248817bd7e9beef36594be83ed5064484ea1308b4219a9c` |
| c11 | `plan` | 33 | `ed7aa4d49c66586ebab1a30c7741bc4efd1721786cf785389d8913b65c9bb8b0` | none |
| c12 | `call` | 6 | `11305ae99ac53fe84eaba810ad3c1d33e78cdb1f28fd432a830b0c1a83700a00` | `2824d38b667f84e35248817bd7e9beef36594be83ed5064484ea1308b4219a9c`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c14 | `finding` | 9\, 24 | `e6200c727ef15ea8be78dafa2e9842fae61597d7f477e1a1008300075e625d19`\, `2c069dcdb8907faa8f7fbf0c4fd157394be23cbe3339ed65b15de278a9fbea55` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c16 | `finding` | 11\, 26 | `dc6b8de8568f213b515ef29873821dcf72d7526f9e53c506b7bf72af2ac00570`\, `e568e8851eb5b8c52ba786cc84d2793ff4f5e45011c830861ae861693952a913` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c18 | `finding` | 13\, 27 | `182684c02fc1b4f257c36461cf407f4c313f1e319ce1f36cd9d94474eafa4d15`\, `77cac4ce63f4610f602027c9b177bcb72b500952eddfa41912bd97777546edff` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c20 | `finding` | 15\, 28 | `ee1dd7839c9ebfdad426c3cbdd8ecd0ecf07c813bd2af052f90d418230967518`\, `261cdbf75246fbffbbca0152d4dbea8fbbd84efa875b44fab8e3a89b8fc38a77` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c22 | `finding` | 17\, 29 | `0bb63e911414d3c6f64a4b3bfceb55839c638d8189d75cfe09607ef8fdf3e512`\, `2015f6cd41fe3e5a9d38b24a155273e408c2d6b4bfee9071ca59aa3b8ad34fae` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c24 | `finding` | 19\, 30 | `aa494641153b2152c732efafcc3ad81159958a3e5b7f5d565dbe37ee26754a32`\, `439191e54a80272d65e6d490e95dee707ff3597d3ab09a6089767af44cb45e05` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c26 | `finding` | 21\, 32 | `c9dee5b1cd566676f47fe1157ea08ca385f3b7ea1278f695ca27eeb30e74be37`\, `19f8ebe6de7b67ea8bb40e35998f9ca69b67c56e94a601b097d5c065558d8d49` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c28 | `finding` | 23\, 33 | `53053e0ae87fe7ea115926b79cc5a43f770e52ab437955bb0894295a53edc27e`\, `ed7aa4d49c66586ebab1a30c7741bc4efd1721786cf785389d8913b65c9bb8b0` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 19\, 31 | `aa494641153b2152c732efafcc3ad81159958a3e5b7f5d565dbe37ee26754a32`\, `3803ace13f10642c881da1ec56474e4350a79dbbba8e03939cd5fe82b01a4b74` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 9\, 25 | `e6200c727ef15ea8be78dafa2e9842fae61597d7f477e1a1008300075e625d19`\, `f1727cfc46d188a6f08b1c768614e9cc9f152c84aa783fa4c7dee93ee35eb076` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
