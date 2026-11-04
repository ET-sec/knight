# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/2`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 67\, hash `e535893ee295d7253e08a5c2e16758564fe4b47e215e6980d75899d5a20a74d0`\. That entry was written `2026-10-29T10:00:00.554000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `1fe153b539beb60879e40ae52e57f4fe1d1782db6399370629e0533619de860a`\, `211847ad1face45c812149a9403c53ec85a167ecf1aac5079826cfef8bff8bc1`\, `7d1dcde4998dc22f9c2323fd6c75708d8bf351b62db0deebf59f06a15101adfc`\, `0aedbb729793e0741c2606bec05a4ada490b8a2f9ecfe0eeb5cdb4011a0f426c`\, `0c61aca3107fa862f267c1cd9d3145b28a48d71b8f92023eb512aed477d20c4b`\, `79f01ba1d4fc415dd3bdc8ba52ecd1ca7a16fbc3301a4aa0e7d1833342913f5a`\, `3b33eb56aa9e6dff989f11837fa069eb94c8a0fb43de8aaa49a011037509359a`\, `2e6c12437f48508b7239980315e5222c878362c3b06b1f846393a75fff8e4b6e`\, `7bf9cd0fbbcfc0dac31c2c48aeb4f928097f7c490c08543cfc322693bca99f6e`\, `a3c5a46e3989a8d78d173ab301eb1fc5d2e9713abced05cf9224da26a07fcbc8`\, `549ee2fbe40f944cb34b6717d3a301895418975037808f39082f69a0ed07292f`\, `b6630acd5483dedab934703e24f8bd5f8c661947f4d1e9325aacba8aee1a1202`\, `33e94b490b559afbeb8db27cd62e58bc77167e20a6701590417b6a83cf3b05c3`\, `9856004dd10d686586086b27be418f4a79820c1daee7c978dbffe3c9b74b8452`\, `a60091649d5265b3439317681ba629b807400310dfadb4f04e9fba28ece2b80f`\, `9678067db8f51513f8bbfc2df6fe8abbc29e21b3aaf525f4cb4b8c3ea938a920`\, `e31ea144e8e5b1b23f21303f53e184975aeac339a3d79ef6fdbbf22a01d93882`\, `d358dfebc526d5b5f4c1cc4136cd03c22938d3a37ebcb56c384a977ba4093ebb`\, `29883d9142e0ccb8d860a8753db125073b438b8f53e63ac437cd63c4707c8e98`\, `48679b0cc28c7bd3d97c7734c2549ebee1bc304e9ba867f1eedcf749d7e36882`\, `0d62f129c18c0c51abe8b740949fb56f6ddfeac1f32dc12139f3d4a2f8016921`\, `8dbd584d4d96c84193180491dbe3c87848fd3c60adb2abfe34c134868b883964`\, `51ace9d85061b9b4b54af5d29682571aeb6e5d1cf4f7ee4defa725b5c5021f86`\, `b628db75eeecaaca7433b83dbe59dda0cf7398cf40fade1f9f8c7ae56bbdde32`\, `ad44cbecb0b3496a4351e07245d6cb490d53c5556326aa1b68b306588af53ef6`\, `aaa26485c07b6d61c0c2288763e38bf4560650163566bf0a95076258307ee413`\, `5a5a2ac1d1c851fbbef264bdc552e302dea61547047a20f03c432726242db3c7` | `e791274b79e3d265aad07a63461019b489c2e925b0cab52ed0a5e39074ce639b`\, `085365462c9ec1537d9e83b1f06d87345bc08e1f7ea2e2d4819a245bef745be4`\, `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `7d1dcde4998dc22f9c2323fd6c75708d8bf351b62db0deebf59f06a15101adfc`\, `0aedbb729793e0741c2606bec05a4ada490b8a2f9ecfe0eeb5cdb4011a0f426c`\, `0c61aca3107fa862f267c1cd9d3145b28a48d71b8f92023eb512aed477d20c4b`\, `79f01ba1d4fc415dd3bdc8ba52ecd1ca7a16fbc3301a4aa0e7d1833342913f5a`\, `3b33eb56aa9e6dff989f11837fa069eb94c8a0fb43de8aaa49a011037509359a`\, `2e6c12437f48508b7239980315e5222c878362c3b06b1f846393a75fff8e4b6e`\, `7bf9cd0fbbcfc0dac31c2c48aeb4f928097f7c490c08543cfc322693bca99f6e`\, `a3c5a46e3989a8d78d173ab301eb1fc5d2e9713abced05cf9224da26a07fcbc8`\, `549ee2fbe40f944cb34b6717d3a301895418975037808f39082f69a0ed07292f`\, `b6630acd5483dedab934703e24f8bd5f8c661947f4d1e9325aacba8aee1a1202`\, `33e94b490b559afbeb8db27cd62e58bc77167e20a6701590417b6a83cf3b05c3`\, `9856004dd10d686586086b27be418f4a79820c1daee7c978dbffe3c9b74b8452`\, `a60091649d5265b3439317681ba629b807400310dfadb4f04e9fba28ece2b80f`\, `9678067db8f51513f8bbfc2df6fe8abbc29e21b3aaf525f4cb4b8c3ea938a920`\, `e31ea144e8e5b1b23f21303f53e184975aeac339a3d79ef6fdbbf22a01d93882`\, `d358dfebc526d5b5f4c1cc4136cd03c22938d3a37ebcb56c384a977ba4093ebb`\, `29883d9142e0ccb8d860a8753db125073b438b8f53e63ac437cd63c4707c8e98`\, `48679b0cc28c7bd3d97c7734c2549ebee1bc304e9ba867f1eedcf749d7e36882`\, `0d62f129c18c0c51abe8b740949fb56f6ddfeac1f32dc12139f3d4a2f8016921`\, `8dbd584d4d96c84193180491dbe3c87848fd3c60adb2abfe34c134868b883964`\, `51ace9d85061b9b4b54af5d29682571aeb6e5d1cf4f7ee4defa725b5c5021f86`\, `b628db75eeecaaca7433b83dbe59dda0cf7398cf40fade1f9f8c7ae56bbdde32`\, `ad44cbecb0b3496a4351e07245d6cb490d53c5556326aa1b68b306588af53ef6`\, `aaa26485c07b6d61c0c2288763e38bf4560650163566bf0a95076258307ee413`\, `5a5a2ac1d1c851fbbef264bdc552e302dea61547047a20f03c432726242db3c7`\, `982566110c8b1b693988e977d584b989cec3220437627b6032a9f98ffb2a1aba`\, `f9b8011cdf69520165213f4a0f3da82d6e37dee70396600d7c11eef102c39bc3`\, `34b3cd7faef32b77b96409c7802f83bfc0731ffcdbb924e78a9b5b513298c314`\, `f294067f99a2293c7575c918258ae2ab4d4fed8f551867472e9a6c6e1be45070`\, `ecdee2c6ba78501e6a1342771520b530bbdc97634a8047aed783a50ee2c2bd27`\, `36eb5083431f2e9623d0a36ca70c1835c5d967cab1330e453ca48ac101fa0d55`\, `57029a8c6a5b0e28303073ae7396328086d2596e1b1d4df97209bf4688196544`\, `48b43b0c1748e58ebc6b7d38b6d3a4d035ef53245547df85efd2f54ae0388a92`\, `1f2e5fe922571fdcbb76fe175b28ad936365ccdb78acf28c1234969704bf2fb7`\, `e535893ee295d7253e08a5c2e16758564fe4b47e215e6980d75899d5a20a74d0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `7d1dcde4998dc22f9c2323fd6c75708d8bf351b62db0deebf59f06a15101adfc` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 67 | `e535893ee295d7253e08a5c2e16758564fe4b47e215e6980d75899d5a20a74d0` | none |
| c5 | `authorization_check` | 67 | `e535893ee295d7253e08a5c2e16758564fe4b47e215e6980d75899d5a20a74d0` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `211847ad1face45c812149a9403c53ec85a167ecf1aac5079826cfef8bff8bc1` | `085365462c9ec1537d9e83b1f06d87345bc08e1f7ea2e2d4819a245bef745be4` |
| c8 | `call` | 3 | `1fe153b539beb60879e40ae52e57f4fe1d1782db6399370629e0533619de860a` | `e791274b79e3d265aad07a63461019b489c2e925b0cab52ed0a5e39074ce639b` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `0aedbb729793e0741c2606bec05a4ada490b8a2f9ecfe0eeb5cdb4011a0f426c`\, `0c61aca3107fa862f267c1cd9d3145b28a48d71b8f92023eb512aed477d20c4b`\, `79f01ba1d4fc415dd3bdc8ba52ecd1ca7a16fbc3301a4aa0e7d1833342913f5a`\, `3b33eb56aa9e6dff989f11837fa069eb94c8a0fb43de8aaa49a011037509359a`\, `2e6c12437f48508b7239980315e5222c878362c3b06b1f846393a75fff8e4b6e`\, `7bf9cd0fbbcfc0dac31c2c48aeb4f928097f7c490c08543cfc322693bca99f6e`\, `a3c5a46e3989a8d78d173ab301eb1fc5d2e9713abced05cf9224da26a07fcbc8`\, `549ee2fbe40f944cb34b6717d3a301895418975037808f39082f69a0ed07292f`\, `b6630acd5483dedab934703e24f8bd5f8c661947f4d1e9325aacba8aee1a1202`\, `33e94b490b559afbeb8db27cd62e58bc77167e20a6701590417b6a83cf3b05c3`\, `9856004dd10d686586086b27be418f4a79820c1daee7c978dbffe3c9b74b8452`\, `a60091649d5265b3439317681ba629b807400310dfadb4f04e9fba28ece2b80f`\, `9678067db8f51513f8bbfc2df6fe8abbc29e21b3aaf525f4cb4b8c3ea938a920`\, `e31ea144e8e5b1b23f21303f53e184975aeac339a3d79ef6fdbbf22a01d93882`\, `d358dfebc526d5b5f4c1cc4136cd03c22938d3a37ebcb56c384a977ba4093ebb`\, `29883d9142e0ccb8d860a8753db125073b438b8f53e63ac437cd63c4707c8e98`\, `48679b0cc28c7bd3d97c7734c2549ebee1bc304e9ba867f1eedcf749d7e36882`\, `0d62f129c18c0c51abe8b740949fb56f6ddfeac1f32dc12139f3d4a2f8016921`\, `8dbd584d4d96c84193180491dbe3c87848fd3c60adb2abfe34c134868b883964`\, `51ace9d85061b9b4b54af5d29682571aeb6e5d1cf4f7ee4defa725b5c5021f86`\, `b628db75eeecaaca7433b83dbe59dda0cf7398cf40fade1f9f8c7ae56bbdde32`\, `ad44cbecb0b3496a4351e07245d6cb490d53c5556326aa1b68b306588af53ef6`\, `aaa26485c07b6d61c0c2288763e38bf4560650163566bf0a95076258307ee413`\, `5a5a2ac1d1c851fbbef264bdc552e302dea61547047a20f03c432726242db3c7` | `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c10 | `call` | 7 | `7d1dcde4998dc22f9c2323fd6c75708d8bf351b62db0deebf59f06a15101adfc` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0` |
| c11 | `plan` | 67 | `e535893ee295d7253e08a5c2e16758564fe4b47e215e6980d75899d5a20a74d0` | none |
| c12 | `call` | 7 | `7d1dcde4998dc22f9c2323fd6c75708d8bf351b62db0deebf59f06a15101adfc` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `0aedbb729793e0741c2606bec05a4ada490b8a2f9ecfe0eeb5cdb4011a0f426c`\, `b6630acd5483dedab934703e24f8bd5f8c661947f4d1e9325aacba8aee1a1202`\, `33e94b490b559afbeb8db27cd62e58bc77167e20a6701590417b6a83cf3b05c3`\, `982566110c8b1b693988e977d584b989cec3220437627b6032a9f98ffb2a1aba` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `0c61aca3107fa862f267c1cd9d3145b28a48d71b8f92023eb512aed477d20c4b`\, `9856004dd10d686586086b27be418f4a79820c1daee7c978dbffe3c9b74b8452`\, `a60091649d5265b3439317681ba629b807400310dfadb4f04e9fba28ece2b80f`\, `34b3cd7faef32b77b96409c7802f83bfc0731ffcdbb924e78a9b5b513298c314` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `79f01ba1d4fc415dd3bdc8ba52ecd1ca7a16fbc3301a4aa0e7d1833342913f5a`\, `9678067db8f51513f8bbfc2df6fe8abbc29e21b3aaf525f4cb4b8c3ea938a920`\, `e31ea144e8e5b1b23f21303f53e184975aeac339a3d79ef6fdbbf22a01d93882`\, `f294067f99a2293c7575c918258ae2ab4d4fed8f551867472e9a6c6e1be45070` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `3b33eb56aa9e6dff989f11837fa069eb94c8a0fb43de8aaa49a011037509359a`\, `d358dfebc526d5b5f4c1cc4136cd03c22938d3a37ebcb56c384a977ba4093ebb`\, `29883d9142e0ccb8d860a8753db125073b438b8f53e63ac437cd63c4707c8e98`\, `ecdee2c6ba78501e6a1342771520b530bbdc97634a8047aed783a50ee2c2bd27` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `2e6c12437f48508b7239980315e5222c878362c3b06b1f846393a75fff8e4b6e`\, `48679b0cc28c7bd3d97c7734c2549ebee1bc304e9ba867f1eedcf749d7e36882`\, `0d62f129c18c0c51abe8b740949fb56f6ddfeac1f32dc12139f3d4a2f8016921`\, `36eb5083431f2e9623d0a36ca70c1835c5d967cab1330e453ca48ac101fa0d55` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `7bf9cd0fbbcfc0dac31c2c48aeb4f928097f7c490c08543cfc322693bca99f6e`\, `8dbd584d4d96c84193180491dbe3c87848fd3c60adb2abfe34c134868b883964`\, `51ace9d85061b9b4b54af5d29682571aeb6e5d1cf4f7ee4defa725b5c5021f86`\, `57029a8c6a5b0e28303073ae7396328086d2596e1b1d4df97209bf4688196544` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `a3c5a46e3989a8d78d173ab301eb1fc5d2e9713abced05cf9224da26a07fcbc8`\, `b628db75eeecaaca7433b83dbe59dda0cf7398cf40fade1f9f8c7ae56bbdde32`\, `ad44cbecb0b3496a4351e07245d6cb490d53c5556326aa1b68b306588af53ef6`\, `1f2e5fe922571fdcbb76fe175b28ad936365ccdb78acf28c1234969704bf2fb7` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `549ee2fbe40f944cb34b6717d3a301895418975037808f39082f69a0ed07292f`\, `aaa26485c07b6d61c0c2288763e38bf4560650163566bf0a95076258307ee413`\, `5a5a2ac1d1c851fbbef264bdc552e302dea61547047a20f03c432726242db3c7`\, `e535893ee295d7253e08a5c2e16758564fe4b47e215e6980d75899d5a20a74d0` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `7bf9cd0fbbcfc0dac31c2c48aeb4f928097f7c490c08543cfc322693bca99f6e`\, `8dbd584d4d96c84193180491dbe3c87848fd3c60adb2abfe34c134868b883964`\, `51ace9d85061b9b4b54af5d29682571aeb6e5d1cf4f7ee4defa725b5c5021f86`\, `48b43b0c1748e58ebc6b7d38b6d3a4d035ef53245547df85efd2f54ae0388a92` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `0aedbb729793e0741c2606bec05a4ada490b8a2f9ecfe0eeb5cdb4011a0f426c`\, `b6630acd5483dedab934703e24f8bd5f8c661947f4d1e9325aacba8aee1a1202`\, `33e94b490b559afbeb8db27cd62e58bc77167e20a6701590417b6a83cf3b05c3`\, `f9b8011cdf69520165213f4a0f3da82d6e37dee70396600d7c11eef102c39bc3` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
