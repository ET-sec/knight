# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/3`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 67\, hash `276054415e855b4e1cec07143d450c2ebd5229378a93bc116e5068c05700e8cb`\. That entry was written `2026-10-29T10:00:00.554000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `ddc16f1be479a17342d7bfb89c29d5e4b3a0b1a065bbe9286f7db65723c1423f`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
This is a recorded demo. The engagement is a replay of recorded lab tool output on a fake container backend: one web application in the lab was scanned with nmap, naabu and a passive baseline, and both the missing content security policy header and the cross-domain misconfiguration were replayed and verified. No tool ran while this report was made. The demo's evidence key is made from a public seed, so anyone can open the sealed demo evidence: the sealing shows the format and keeps nothing confidential.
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

### Finding `F-4027126afb2f35f6d27d51ab`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-3f33091233fa`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.536000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The lab application holds no real data, so the tester keeps the scanner's medium.
```

### Finding `F-df3d49a01a727bad12239476`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-7e6eef718b21`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.540000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-33b957005921535a7243fc50`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-1d76223f26f7`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.542000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ebd7ac923bab410e60b2a2c2`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b18f2db4b9c1`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.544000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-806f7736d81e45413c5141a7`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-5084f34ca6e5`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.546000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b94fcd1693f102ea409cf415`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b13bb2e94026`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.548000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5e35bb7ce59dbee33a90d471`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-f3c2bfc52acb`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.552000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f4fbdbcc6e7cfbd013c3eed8`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-fd0700223c13`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.554000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b37a1e6bb4301680184ad5b8`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b13bb2e94026`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.550000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f22720c926bbe7e215973a3b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-3f33091233fa`\. <!--claim:c3-->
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

- Not verified\: finding `F-e400906ca7b1198ba8d7a54b`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-5e8b547bceb8`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-713eb166a82ba7b134bedd4f`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-b13bb2e94026`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-d463526455adfdab3fff57fe`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-0403397de48f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-35d8c32ebfb25e27e7e5e4be`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-1b27e892fab7`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-a99e8b1035946133b51307e9`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-3f33091233fa`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

```tester-prose
Area: Anything outside the bundled lab
Reason: The demo replays one recorded engagement of the bundled lab and reaches no other system.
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
Name: Demo Tester, a fictional person
Organization: The Knight demo, a recorded lab engagement
Qualifications: None; this tester is fictional and stands in for the person who signs a real report
Independence: The demo has no client; it tests the bundled lab, which ships with Knight
```

Signature\: the `report_signed` entry that names this file\'s SHA\-256\.

## Evidence index

Each claim\, the audit chain entries it rests on with their hashes\, and the record\, evidence or scope SHA\-256 it names\.

| Claim | Kind | Chain entries | Entry hashes | SHA\-256 |
|---|---|---|---|---|
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `0b65cfd4a11fae9098649544f853e1ca4f938d1e893a8f3dc990fec298ae26ea`\, `cc47539189dee86c088dca173a7c3bf3d234b776576c05d2b4081607d25e5305`\, `313c0b057281b7c8b8da689a74543fb02096e11b6317e23ac780e3a1203e05b8`\, `bc2505163592cf9478963214b03c2c148d38128231801c959be976c6f67595ca`\, `377072a99df5b3ce01c677a5d5b5854871b5240dac12107a39e58683e2de833a`\, `c3d04bebe19b4a70d6f73b036905df9b9ca66ce6cd506f942b8acf4bdb84e949`\, `b9ceff8b5ad444333be83dc74b97a7f49128616a6072f601e0c4da6985038255`\, `9ca96251417a228ad76eef8f3394a020f93d06c4ddfa4f3be5d43bb14894b3d7`\, `a681db914e17d066680821849bfd881f1512225fe139bf95b2e70397f1d4b513`\, `66f774d57e4d435f251ee5d18439ad3fde1f8b58f92d4e78ada823f4383d79ac`\, `9d5f9e163b4ce7ec72ffc021e6d287efc31ae1e5f8fff3d818b400a915641726`\, `76eb4707511fb83c2b0848b8f0e1c00f87d33d8a45dbc245ec96c65f10295048`\, `01e3b1e72f9430b6bf2c78586067b9019aaecae9f1ed0eda76e2d4fc9ffba5da`\, `90bd1a3895339c60e1bc16f3661be718aa156c57aff75e33fda15d9dbf9f501d`\, `1325de8a7df7a2609e4f5acb145c79c334b56776bf7864a0eef99f1a7dd38709`\, `273a11c4af0cbacc18c3bc6c1cc2138a680d41ae67fb0b105fdae8d558e4a69a`\, `35ce963bce70b86415f25976e4bdf77bad0f47dbe3b1d125b843677df3f6b631`\, `8a138b271239e6de8eef775f66e15195a95f7148e08f52f661c5052c5025c202`\, `ea088a358ad2c277ea4f92a8e4c970d6eeca2abc70e6ef99ea2b7628c9d5705d`\, `4a09391a84bf4ecc43547e245035f226e9f87f2df2625ecdfc02fb7691da138e`\, `242c46c4b41efdaff0bff425b537b7b1e914bcb5005ab8ed16acbd5aa68d4806`\, `3e4d3d6983750a56f601f142f7d6b0e5a449b1b83cb171e704c2a83d4c188ed2`\, `34c468a8fc6bf753ed9cc82dd47fc6d4058d0599064f9825a67da74ccf15dd22`\, `9778ff7b781f2eff67fd532a938b753be58e2a89303676ed72084b669d544eea`\, `7fa3660d91c11001da97dfcc65f53c3028808c559e64ffcb737aae638ed22123`\, `ebed3d6d3f1242bb013d95319b5be33288631ed4fdd0f6c18d208ea81e12fbda`\, `2398bd1b180f0056ea41dd08c98e0d21add1fad9fc06c13930162c65c10eed52` | `e791274b79e3d265aad07a63461019b489c2e925b0cab52ed0a5e39074ce639b`\, `085365462c9ec1537d9e83b1f06d87345bc08e1f7ea2e2d4819a245bef745be4`\, `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `313c0b057281b7c8b8da689a74543fb02096e11b6317e23ac780e3a1203e05b8`\, `bc2505163592cf9478963214b03c2c148d38128231801c959be976c6f67595ca`\, `377072a99df5b3ce01c677a5d5b5854871b5240dac12107a39e58683e2de833a`\, `c3d04bebe19b4a70d6f73b036905df9b9ca66ce6cd506f942b8acf4bdb84e949`\, `b9ceff8b5ad444333be83dc74b97a7f49128616a6072f601e0c4da6985038255`\, `9ca96251417a228ad76eef8f3394a020f93d06c4ddfa4f3be5d43bb14894b3d7`\, `a681db914e17d066680821849bfd881f1512225fe139bf95b2e70397f1d4b513`\, `66f774d57e4d435f251ee5d18439ad3fde1f8b58f92d4e78ada823f4383d79ac`\, `9d5f9e163b4ce7ec72ffc021e6d287efc31ae1e5f8fff3d818b400a915641726`\, `76eb4707511fb83c2b0848b8f0e1c00f87d33d8a45dbc245ec96c65f10295048`\, `01e3b1e72f9430b6bf2c78586067b9019aaecae9f1ed0eda76e2d4fc9ffba5da`\, `90bd1a3895339c60e1bc16f3661be718aa156c57aff75e33fda15d9dbf9f501d`\, `1325de8a7df7a2609e4f5acb145c79c334b56776bf7864a0eef99f1a7dd38709`\, `273a11c4af0cbacc18c3bc6c1cc2138a680d41ae67fb0b105fdae8d558e4a69a`\, `35ce963bce70b86415f25976e4bdf77bad0f47dbe3b1d125b843677df3f6b631`\, `8a138b271239e6de8eef775f66e15195a95f7148e08f52f661c5052c5025c202`\, `ea088a358ad2c277ea4f92a8e4c970d6eeca2abc70e6ef99ea2b7628c9d5705d`\, `4a09391a84bf4ecc43547e245035f226e9f87f2df2625ecdfc02fb7691da138e`\, `242c46c4b41efdaff0bff425b537b7b1e914bcb5005ab8ed16acbd5aa68d4806`\, `3e4d3d6983750a56f601f142f7d6b0e5a449b1b83cb171e704c2a83d4c188ed2`\, `34c468a8fc6bf753ed9cc82dd47fc6d4058d0599064f9825a67da74ccf15dd22`\, `9778ff7b781f2eff67fd532a938b753be58e2a89303676ed72084b669d544eea`\, `7fa3660d91c11001da97dfcc65f53c3028808c559e64ffcb737aae638ed22123`\, `ebed3d6d3f1242bb013d95319b5be33288631ed4fdd0f6c18d208ea81e12fbda`\, `2398bd1b180f0056ea41dd08c98e0d21add1fad9fc06c13930162c65c10eed52`\, `5aefef0c913affa8f3f48baa171e3e706aa2f52232fd9a9f5ec2930cea9b22a6`\, `85137c1bb610bdc8540da3b7b019af20c184cefc8ff5a568ecba5a96f8126e7b`\, `cb01a2caf31022403405b86667a0e68dc89c5a78aca2b3f05a8573b338a647da`\, `059dc13a7511279d7a56f77a939c7833c649765031adbc9e386544531a91e92d`\, `126b14424e0f88b93fd5e3fe0b79cca367797d5b1883f1e24a77a23139f615d1`\, `da404ff86965bb6618f3245b1b66f5c805f43f22756da8afb83397d6a669f4d9`\, `9909ed83c042e7022bb6bb9e9f4d62ff3f2b8e80977d3e21f8f6f12f12772a85`\, `8a384e62d09d57e3d03d3770e3da91eaa49f4742bb6b1f585639d28a9fb13825`\, `b80cd4a86311642ad1aa167615de003db1f564e96fd6a323c0e839b840afa109`\, `276054415e855b4e1cec07143d450c2ebd5229378a93bc116e5068c05700e8cb` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `313c0b057281b7c8b8da689a74543fb02096e11b6317e23ac780e3a1203e05b8` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 67 | `276054415e855b4e1cec07143d450c2ebd5229378a93bc116e5068c05700e8cb` | none |
| c5 | `authorization_check` | 67 | `276054415e855b4e1cec07143d450c2ebd5229378a93bc116e5068c05700e8cb` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `cc47539189dee86c088dca173a7c3bf3d234b776576c05d2b4081607d25e5305` | `085365462c9ec1537d9e83b1f06d87345bc08e1f7ea2e2d4819a245bef745be4` |
| c8 | `call` | 3 | `0b65cfd4a11fae9098649544f853e1ca4f938d1e893a8f3dc990fec298ae26ea` | `e791274b79e3d265aad07a63461019b489c2e925b0cab52ed0a5e39074ce639b` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `bc2505163592cf9478963214b03c2c148d38128231801c959be976c6f67595ca`\, `377072a99df5b3ce01c677a5d5b5854871b5240dac12107a39e58683e2de833a`\, `c3d04bebe19b4a70d6f73b036905df9b9ca66ce6cd506f942b8acf4bdb84e949`\, `b9ceff8b5ad444333be83dc74b97a7f49128616a6072f601e0c4da6985038255`\, `9ca96251417a228ad76eef8f3394a020f93d06c4ddfa4f3be5d43bb14894b3d7`\, `a681db914e17d066680821849bfd881f1512225fe139bf95b2e70397f1d4b513`\, `66f774d57e4d435f251ee5d18439ad3fde1f8b58f92d4e78ada823f4383d79ac`\, `9d5f9e163b4ce7ec72ffc021e6d287efc31ae1e5f8fff3d818b400a915641726`\, `76eb4707511fb83c2b0848b8f0e1c00f87d33d8a45dbc245ec96c65f10295048`\, `01e3b1e72f9430b6bf2c78586067b9019aaecae9f1ed0eda76e2d4fc9ffba5da`\, `90bd1a3895339c60e1bc16f3661be718aa156c57aff75e33fda15d9dbf9f501d`\, `1325de8a7df7a2609e4f5acb145c79c334b56776bf7864a0eef99f1a7dd38709`\, `273a11c4af0cbacc18c3bc6c1cc2138a680d41ae67fb0b105fdae8d558e4a69a`\, `35ce963bce70b86415f25976e4bdf77bad0f47dbe3b1d125b843677df3f6b631`\, `8a138b271239e6de8eef775f66e15195a95f7148e08f52f661c5052c5025c202`\, `ea088a358ad2c277ea4f92a8e4c970d6eeca2abc70e6ef99ea2b7628c9d5705d`\, `4a09391a84bf4ecc43547e245035f226e9f87f2df2625ecdfc02fb7691da138e`\, `242c46c4b41efdaff0bff425b537b7b1e914bcb5005ab8ed16acbd5aa68d4806`\, `3e4d3d6983750a56f601f142f7d6b0e5a449b1b83cb171e704c2a83d4c188ed2`\, `34c468a8fc6bf753ed9cc82dd47fc6d4058d0599064f9825a67da74ccf15dd22`\, `9778ff7b781f2eff67fd532a938b753be58e2a89303676ed72084b669d544eea`\, `7fa3660d91c11001da97dfcc65f53c3028808c559e64ffcb737aae638ed22123`\, `ebed3d6d3f1242bb013d95319b5be33288631ed4fdd0f6c18d208ea81e12fbda`\, `2398bd1b180f0056ea41dd08c98e0d21add1fad9fc06c13930162c65c10eed52` | `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c10 | `call` | 7 | `313c0b057281b7c8b8da689a74543fb02096e11b6317e23ac780e3a1203e05b8` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0` |
| c11 | `plan` | 67 | `276054415e855b4e1cec07143d450c2ebd5229378a93bc116e5068c05700e8cb` | none |
| c12 | `call` | 7 | `313c0b057281b7c8b8da689a74543fb02096e11b6317e23ac780e3a1203e05b8` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `bc2505163592cf9478963214b03c2c148d38128231801c959be976c6f67595ca`\, `76eb4707511fb83c2b0848b8f0e1c00f87d33d8a45dbc245ec96c65f10295048`\, `01e3b1e72f9430b6bf2c78586067b9019aaecae9f1ed0eda76e2d4fc9ffba5da`\, `5aefef0c913affa8f3f48baa171e3e706aa2f52232fd9a9f5ec2930cea9b22a6` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `377072a99df5b3ce01c677a5d5b5854871b5240dac12107a39e58683e2de833a`\, `90bd1a3895339c60e1bc16f3661be718aa156c57aff75e33fda15d9dbf9f501d`\, `1325de8a7df7a2609e4f5acb145c79c334b56776bf7864a0eef99f1a7dd38709`\, `cb01a2caf31022403405b86667a0e68dc89c5a78aca2b3f05a8573b338a647da` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `c3d04bebe19b4a70d6f73b036905df9b9ca66ce6cd506f942b8acf4bdb84e949`\, `273a11c4af0cbacc18c3bc6c1cc2138a680d41ae67fb0b105fdae8d558e4a69a`\, `35ce963bce70b86415f25976e4bdf77bad0f47dbe3b1d125b843677df3f6b631`\, `059dc13a7511279d7a56f77a939c7833c649765031adbc9e386544531a91e92d` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `b9ceff8b5ad444333be83dc74b97a7f49128616a6072f601e0c4da6985038255`\, `8a138b271239e6de8eef775f66e15195a95f7148e08f52f661c5052c5025c202`\, `ea088a358ad2c277ea4f92a8e4c970d6eeca2abc70e6ef99ea2b7628c9d5705d`\, `126b14424e0f88b93fd5e3fe0b79cca367797d5b1883f1e24a77a23139f615d1` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `9ca96251417a228ad76eef8f3394a020f93d06c4ddfa4f3be5d43bb14894b3d7`\, `4a09391a84bf4ecc43547e245035f226e9f87f2df2625ecdfc02fb7691da138e`\, `242c46c4b41efdaff0bff425b537b7b1e914bcb5005ab8ed16acbd5aa68d4806`\, `da404ff86965bb6618f3245b1b66f5c805f43f22756da8afb83397d6a669f4d9` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `a681db914e17d066680821849bfd881f1512225fe139bf95b2e70397f1d4b513`\, `3e4d3d6983750a56f601f142f7d6b0e5a449b1b83cb171e704c2a83d4c188ed2`\, `34c468a8fc6bf753ed9cc82dd47fc6d4058d0599064f9825a67da74ccf15dd22`\, `9909ed83c042e7022bb6bb9e9f4d62ff3f2b8e80977d3e21f8f6f12f12772a85` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `66f774d57e4d435f251ee5d18439ad3fde1f8b58f92d4e78ada823f4383d79ac`\, `9778ff7b781f2eff67fd532a938b753be58e2a89303676ed72084b669d544eea`\, `7fa3660d91c11001da97dfcc65f53c3028808c559e64ffcb737aae638ed22123`\, `b80cd4a86311642ad1aa167615de003db1f564e96fd6a323c0e839b840afa109` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `9d5f9e163b4ce7ec72ffc021e6d287efc31ae1e5f8fff3d818b400a915641726`\, `ebed3d6d3f1242bb013d95319b5be33288631ed4fdd0f6c18d208ea81e12fbda`\, `2398bd1b180f0056ea41dd08c98e0d21add1fad9fc06c13930162c65c10eed52`\, `276054415e855b4e1cec07143d450c2ebd5229378a93bc116e5068c05700e8cb` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `a681db914e17d066680821849bfd881f1512225fe139bf95b2e70397f1d4b513`\, `3e4d3d6983750a56f601f142f7d6b0e5a449b1b83cb171e704c2a83d4c188ed2`\, `34c468a8fc6bf753ed9cc82dd47fc6d4058d0599064f9825a67da74ccf15dd22`\, `8a384e62d09d57e3d03d3770e3da91eaa49f4742bb6b1f585639d28a9fb13825` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `bc2505163592cf9478963214b03c2c148d38128231801c959be976c6f67595ca`\, `76eb4707511fb83c2b0848b8f0e1c00f87d33d8a45dbc245ec96c65f10295048`\, `01e3b1e72f9430b6bf2c78586067b9019aaecae9f1ed0eda76e2d4fc9ffba5da`\, `85137c1bb610bdc8540da3b7b019af20c184cefc8ff5a568ecba5a96f8126e7b` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
