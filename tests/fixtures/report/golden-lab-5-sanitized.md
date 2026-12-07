# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/5`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 67\, hash `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102`\. That entry was written `2026-10-29T10:00:00.677000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 27\, on 1 target\. <!--claim:c1-->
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
- Lane `web`\, tool `replay`\, profile `request`\: 24 finished calls\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Approval basis `none`\: 27 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-6d824f115fe44484c6722306`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.659000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.663000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b3755bca448d7990575e0765`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-d39c7f64c183`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.665000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-3f32f1159768dd51b810f05b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-3343db3bc85f`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.667000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e6a797ae28d75e83709e9624`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4d6d473b9832`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.669000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ad67e2b31c28fa192f225868`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.671000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-83e6f9fc3ac29d2441e62a5a`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4c728c8254df`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.675000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5200f1ebd9c4e27ff8f6fb49`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-19d81cb92db8`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.677000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-243fffda0fc1cd3814c0e603`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.673000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-28554002a036a37115316604`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.661000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-826be858f7e41acd87147637`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-36ef04ad990e`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-d8bfcdb3925a3020cd5bba3e`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-dca9b45652457a452b0d5331`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-15b39859eab3`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-5f7d33d1d0d70efc10e3736a`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-0fc38132370f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-23312dc9891e9e2e9c20cb7f`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-498280293afd`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `83042cf7012f961267107b6271fc22698bfa1b80137dfe9f1c4b0dda986d9f94`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan runs\, under a signed approval\, in knight\-net\: a virtual machine of Knight\'s own\, confined from the host\'s side\, where each call runs under runc behind its own guard and records its isolation basis\. It does not run under gVisor\; decision 0020 records why\, and the risks that remain\. Out of band callbacks\, the two account replayer and the browser crawl come later in milestone M3b\.

By design\: Authenticated testing\: This version of Knight holds no account on a target\; every web call ran without logging in\.

By design\: Mobile applications\: Knight has no lane for mobile applications\.

## 8\. Stops and incidents

No stop or incident was recorded as of audit chain entry 67\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: recon\, scan\, verify\. <!--claim:c1-->
- Tool `naabu`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c7-->
- Tool `nmap`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `request`\: risk class verify\, 24 runs\. <!--claim:c9-->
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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `0dd8233df47267e58abc2e512bc4e4b00b675d9ef1d328ea28c94f63ca54c2dd`\, `aa5f2ac3e20eeca39420dc58f56bad033f97e11f4388bbe968e5b86b7da55da7`\, `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1`\, `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1`\, `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453`\, `8f79875d74b54741c9a2bc731daecec68bb99e6496cd09682d38a990f51e0867`\, `852163393b6d15f803ad5fd097be9cc76f8de2c1c5991a68e8b7bb7912ca9d56`\, `bd171cb56642e2cdeab590fc35f6ee38d5905027cb5a4896ab56a0ac45990318`\, `13dca320498f1fe25384d9126a6e183a1eac746a73e615781b621ac43b749720`\, `3b08ed2b410f6679541dc378bcc019d882c653d935d08fadbae51c862e8895cb`\, `ffbf3795def71ab6a6927e495ce14ad58445dfd67fc00a5768a1084284629b2f`\, `e37f26c1c45bb3891ed14c5a40ff8b71d599297fd985293781eb0f146c240527`\, `a34d4021ae13bd07c5d528688afd74359a086813c1df9b7de2f38f1ec90756bd`\, `c0ed3b3c2285fa5a56bf1cd061a25116b4d70de6e46d484bf3e08d27e928288a`\, `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 67 | `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102` | none |
| c5 | `authorization_check` | 67 | `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `aa5f2ac3e20eeca39420dc58f56bad033f97e11f4388bbe968e5b86b7da55da7` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `0dd8233df47267e58abc2e512bc4e4b00b675d9ef1d328ea28c94f63ca54c2dd` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 67 | `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102` | none |
| c12 | `call` | 7 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `8f79875d74b54741c9a2bc731daecec68bb99e6496cd09682d38a990f51e0867` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `bd171cb56642e2cdeab590fc35f6ee38d5905027cb5a4896ab56a0ac45990318` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `13dca320498f1fe25384d9126a6e183a1eac746a73e615781b621ac43b749720` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `3b08ed2b410f6679541dc378bcc019d882c653d935d08fadbae51c862e8895cb` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `ffbf3795def71ab6a6927e495ce14ad58445dfd67fc00a5768a1084284629b2f` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `e37f26c1c45bb3891ed14c5a40ff8b71d599297fd985293781eb0f146c240527` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `c0ed3b3c2285fa5a56bf1cd061a25116b4d70de6e46d484bf3e08d27e928288a` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453`\, `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `a34d4021ae13bd07c5d528688afd74359a086813c1df9b7de2f38f1ec90756bd` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `852163393b6d15f803ad5fd097be9cc76f8de2c1c5991a68e8b7bb7912ca9d56` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
