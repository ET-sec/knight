# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/2`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 67\, hash `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77`\. That entry was written `2026-10-29T10:00:00.554000Z`\.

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
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.536000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.540000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b3755bca448d7990575e0765`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-d39c7f64c183`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.542000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-3f32f1159768dd51b810f05b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-3343db3bc85f`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.544000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e6a797ae28d75e83709e9624`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4d6d473b9832`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.546000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ad67e2b31c28fa192f225868`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.548000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-83e6f9fc3ac29d2441e62a5a`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4c728c8254df`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.552000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5200f1ebd9c4e27ff8f6fb49`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-19d81cb92db8`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.554000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-243fffda0fc1cd3814c0e603`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.550000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-28554002a036a37115316604`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.538000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `c53d1d46b5f742b5be46aef95df13b83e30012c4d9f54aeb8a7b1b9871d02caf`\, `261e426ff3aa020c4649d5cf5f6bd721218c2eff74a19a4e7748b2eab0ef017a`\, `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a`\, `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e` | `dbe5f0e11801d7feaad7c8c42fcd5d660ee5eeeba0746da5a6af4fdcd0882780`\, `c15b79e005204f140bf309e8f09d83dcc75601e5052ab7f62ec1e896b5e78fdd`\, `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a`\, `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e`\, `33337861c0e740647e7c484cba6dd3cd22b92695223fde79406836229363234d`\, `67adf276539f18950bfaf72265b2b707c8a666fb487d9e3da2fdc48941061ad5`\, `85e0a7bd55fbbb32f43f516f58ff7c90fe70b8a1c29f30d961460d266a889353`\, `122057733f934005e9e2a83e72c94cfe36dd43ef03ac2a819491dd80479bf720`\, `7299afa3ebdcc19b50cdce3d3f6cbd69c864a3f9f4dde624601722dfa40c8a02`\, `85034351c003b65ced8936d62474bec9d6278332e2b2f53d1f1a57524d4c7ca6`\, `52bb2f92190dcfbeacfaf65a3693cb994a6b1bc1967709b02e61221e3160c210`\, `844f839ec425183b86b61bcc87ac480e83ee3e4a2d39681fc46e24d0c62ffaa6`\, `80e490c3e1304cca1b033e6a80eb899742b377cd7aae9dc62f29e02a081565d8`\, `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 67 | `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | none |
| c5 | `authorization_check` | 67 | `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `261e426ff3aa020c4649d5cf5f6bd721218c2eff74a19a4e7748b2eab0ef017a` | `c15b79e005204f140bf309e8f09d83dcc75601e5052ab7f62ec1e896b5e78fdd` |
| c8 | `call` | 3 | `c53d1d46b5f742b5be46aef95df13b83e30012c4d9f54aeb8a7b1b9871d02caf` | `dbe5f0e11801d7feaad7c8c42fcd5d660ee5eeeba0746da5a6af4fdcd0882780` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e` | `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c10 | `call` | 7 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0` |
| c11 | `plan` | 67 | `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | none |
| c12 | `call` | 7 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `33337861c0e740647e7c484cba6dd3cd22b92695223fde79406836229363234d` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `85e0a7bd55fbbb32f43f516f58ff7c90fe70b8a1c29f30d961460d266a889353` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `122057733f934005e9e2a83e72c94cfe36dd43ef03ac2a819491dd80479bf720` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `7299afa3ebdcc19b50cdce3d3f6cbd69c864a3f9f4dde624601722dfa40c8a02` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `85034351c003b65ced8936d62474bec9d6278332e2b2f53d1f1a57524d4c7ca6` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `52bb2f92190dcfbeacfaf65a3693cb994a6b1bc1967709b02e61221e3160c210` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `80e490c3e1304cca1b033e6a80eb899742b377cd7aae9dc62f29e02a081565d8` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e`\, `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `844f839ec425183b86b61bcc87ac480e83ee3e4a2d39681fc46e24d0c62ffaa6` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `67adf276539f18950bfaf72265b2b707c8a666fb487d9e3da2fdc48941061ad5` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
