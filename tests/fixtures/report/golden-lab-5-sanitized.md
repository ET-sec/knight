# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/5`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 67\, hash `fa5e69536c6a80f9a17f44b5df821ab93b4721e56e5c2396277d4c7fdc03565e`\. That entry was written `2026-10-29T10:00:00.725000Z`\.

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.707000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.711000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b3755bca448d7990575e0765`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-d39c7f64c183`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.713000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-3f32f1159768dd51b810f05b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-3343db3bc85f`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.715000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e6a797ae28d75e83709e9624`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4d6d473b9832`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.717000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ad67e2b31c28fa192f225868`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.719000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-83e6f9fc3ac29d2441e62a5a`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4c728c8254df`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.723000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5200f1ebd9c4e27ff8f6fb49`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-19d81cb92db8`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.725000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-243fffda0fc1cd3814c0e603`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.721000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-28554002a036a37115316604`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.709000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd`\, `773a0bf019aed76dd7aaab0029e3a03e613754b3a3d385da2597989deaf89e1c`\, `404ca0407998a36909ea9f347d80a72d620a3de856d8d8fd906505a7edc07bbf`\, `f9e1381438a574f490f433b989ffd2d51905fa8d575dd717464aa9c6efe87c9c`\, `6fb23a0969c7416594a45cf5bab00ad507690e41964d3d8513e9ca3a8c5f810f`\, `03ff2b5d16f8d057626b880f2fe9192eabab1bc8bff2ff3ca6048b39e7715702`\, `38bac15fe68eae484447b36af53c83df5d0fb7d60ca1846b0c2ed824ae9b4a5f`\, `94eb67c3c042e96da90525b5d01d44f54a4c66afe8f9866bd40953eb1f7d28a3`\, `d28fd2eb84e7180743b25b1a9fc80a27d14986f0382868477fc81c3b43eddf4c`\, `cf6c840fa7db37c2f4f58539a21b9633bb8ca72d737f311d3d731c0b824809b1`\, `a527541f9874dc938e8493b933c3bd90ebf0414689fc9cca7a927d7528a9c27e`\, `90519425609535ac547cddbf1ab14715521dd74f8639014857fe133012e35634`\, `f3820abe161314779dbd2c9609e1eaa0feb38c89a43820fdee7fc9168ce77891`\, `ea87ae98b3acc410321d00f197d7c844949a42205ee52e68798725d03c47bcac`\, `7da2f38b99c610409f4258380e2b24b8b45b2a205003afbf45fcfa2df3179c11`\, `d783c2354d781c3b36114898f258b8ccf7a57bbcc31ea510008133d86121bf0f`\, `f07eacdb727e56ff70280d952aaabe779182c9d4f32d041825da9d2876d41e16`\, `03b56eded40bfce4aceb83945242e27d7ddce3478aacfa2167ca426e4d999da7`\, `21ba1fbac7dbf3b004e2bf506ecc47bdde0677915f4929704c7012179d41b4a5`\, `89ff7fbea0a98d29097dc1163ac180bca9dd48c0742decf94d10bf658a7ed280`\, `808b81347f11d66b17a71c27b59dada3776dc5962c23414773120ef5519b30fa`\, `60029a512af0ed5976c1d3f2d212bd9b0420468acde24da5d91505cf9ab18932`\, `6f4acb95bf7f7e71d547f6d1baa2adf9e195357d3a7e27e40972e215a1f08426`\, `85d4fb183e4e9766c9bc40a076eeca0e7e79e21446b36fdb705185e71299194a`\, `c360cf5aa9026604c39d61e31da870444c94b5adfe927e6333a0e394f2b4a7e0`\, `376559ba3a76ffaf75dc74d4147169da296561759abc306fb0b503b0b3b52eed`\, `578949276e5dc9459fa46a71f8a4ccf411c39477d0e10fd3a6c2df6cd3837c24` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `404ca0407998a36909ea9f347d80a72d620a3de856d8d8fd906505a7edc07bbf`\, `f9e1381438a574f490f433b989ffd2d51905fa8d575dd717464aa9c6efe87c9c`\, `6fb23a0969c7416594a45cf5bab00ad507690e41964d3d8513e9ca3a8c5f810f`\, `03ff2b5d16f8d057626b880f2fe9192eabab1bc8bff2ff3ca6048b39e7715702`\, `38bac15fe68eae484447b36af53c83df5d0fb7d60ca1846b0c2ed824ae9b4a5f`\, `94eb67c3c042e96da90525b5d01d44f54a4c66afe8f9866bd40953eb1f7d28a3`\, `d28fd2eb84e7180743b25b1a9fc80a27d14986f0382868477fc81c3b43eddf4c`\, `cf6c840fa7db37c2f4f58539a21b9633bb8ca72d737f311d3d731c0b824809b1`\, `a527541f9874dc938e8493b933c3bd90ebf0414689fc9cca7a927d7528a9c27e`\, `90519425609535ac547cddbf1ab14715521dd74f8639014857fe133012e35634`\, `f3820abe161314779dbd2c9609e1eaa0feb38c89a43820fdee7fc9168ce77891`\, `ea87ae98b3acc410321d00f197d7c844949a42205ee52e68798725d03c47bcac`\, `7da2f38b99c610409f4258380e2b24b8b45b2a205003afbf45fcfa2df3179c11`\, `d783c2354d781c3b36114898f258b8ccf7a57bbcc31ea510008133d86121bf0f`\, `f07eacdb727e56ff70280d952aaabe779182c9d4f32d041825da9d2876d41e16`\, `03b56eded40bfce4aceb83945242e27d7ddce3478aacfa2167ca426e4d999da7`\, `21ba1fbac7dbf3b004e2bf506ecc47bdde0677915f4929704c7012179d41b4a5`\, `89ff7fbea0a98d29097dc1163ac180bca9dd48c0742decf94d10bf658a7ed280`\, `808b81347f11d66b17a71c27b59dada3776dc5962c23414773120ef5519b30fa`\, `60029a512af0ed5976c1d3f2d212bd9b0420468acde24da5d91505cf9ab18932`\, `6f4acb95bf7f7e71d547f6d1baa2adf9e195357d3a7e27e40972e215a1f08426`\, `85d4fb183e4e9766c9bc40a076eeca0e7e79e21446b36fdb705185e71299194a`\, `c360cf5aa9026604c39d61e31da870444c94b5adfe927e6333a0e394f2b4a7e0`\, `376559ba3a76ffaf75dc74d4147169da296561759abc306fb0b503b0b3b52eed`\, `578949276e5dc9459fa46a71f8a4ccf411c39477d0e10fd3a6c2df6cd3837c24`\, `1264324cb1900f6d9c31a9e5fad60186084457643efa15ea8692e0ed4fc67f51`\, `c9b051ba11472728ef2c52e2edb5c77dce08988fb3c82ea5fcdcc515f116e769`\, `ec8c0004feca68eebd9b164e1be6d57c518e7286838697515b257631a363c48c`\, `ed064bb4df5628ad729ec40390def7df5c18050defebb654db6be600cbcf67a9`\, `cd3f2e3b57a08ba758392cf596a84c4cd5acade7c216c77fffa66fa0568d6da0`\, `326a363f0f9f4a7248b81527c2479c7a45636a810c2529c7dbbbf5ec045c0bf7`\, `a8a92794b0aa502ca3b60785c254afe44e46ec99201d9000a67ee20717872a1e`\, `bd38ad90734fa66f08ac90808ce6d6f20c5294c0abdcaec8b12803b2feeb79c3`\, `902988354bc2e94f027226de0e97f26b634afa427c29ab1a0759995bf16be93e`\, `fa5e69536c6a80f9a17f44b5df821ab93b4721e56e5c2396277d4c7fdc03565e` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `404ca0407998a36909ea9f347d80a72d620a3de856d8d8fd906505a7edc07bbf` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 67 | `fa5e69536c6a80f9a17f44b5df821ab93b4721e56e5c2396277d4c7fdc03565e` | none |
| c5 | `authorization_check` | 67 | `fa5e69536c6a80f9a17f44b5df821ab93b4721e56e5c2396277d4c7fdc03565e` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `773a0bf019aed76dd7aaab0029e3a03e613754b3a3d385da2597989deaf89e1c` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc` |
| c8 | `call` | 3 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `f9e1381438a574f490f433b989ffd2d51905fa8d575dd717464aa9c6efe87c9c`\, `6fb23a0969c7416594a45cf5bab00ad507690e41964d3d8513e9ca3a8c5f810f`\, `03ff2b5d16f8d057626b880f2fe9192eabab1bc8bff2ff3ca6048b39e7715702`\, `38bac15fe68eae484447b36af53c83df5d0fb7d60ca1846b0c2ed824ae9b4a5f`\, `94eb67c3c042e96da90525b5d01d44f54a4c66afe8f9866bd40953eb1f7d28a3`\, `d28fd2eb84e7180743b25b1a9fc80a27d14986f0382868477fc81c3b43eddf4c`\, `cf6c840fa7db37c2f4f58539a21b9633bb8ca72d737f311d3d731c0b824809b1`\, `a527541f9874dc938e8493b933c3bd90ebf0414689fc9cca7a927d7528a9c27e`\, `90519425609535ac547cddbf1ab14715521dd74f8639014857fe133012e35634`\, `f3820abe161314779dbd2c9609e1eaa0feb38c89a43820fdee7fc9168ce77891`\, `ea87ae98b3acc410321d00f197d7c844949a42205ee52e68798725d03c47bcac`\, `7da2f38b99c610409f4258380e2b24b8b45b2a205003afbf45fcfa2df3179c11`\, `d783c2354d781c3b36114898f258b8ccf7a57bbcc31ea510008133d86121bf0f`\, `f07eacdb727e56ff70280d952aaabe779182c9d4f32d041825da9d2876d41e16`\, `03b56eded40bfce4aceb83945242e27d7ddce3478aacfa2167ca426e4d999da7`\, `21ba1fbac7dbf3b004e2bf506ecc47bdde0677915f4929704c7012179d41b4a5`\, `89ff7fbea0a98d29097dc1163ac180bca9dd48c0742decf94d10bf658a7ed280`\, `808b81347f11d66b17a71c27b59dada3776dc5962c23414773120ef5519b30fa`\, `60029a512af0ed5976c1d3f2d212bd9b0420468acde24da5d91505cf9ab18932`\, `6f4acb95bf7f7e71d547f6d1baa2adf9e195357d3a7e27e40972e215a1f08426`\, `85d4fb183e4e9766c9bc40a076eeca0e7e79e21446b36fdb705185e71299194a`\, `c360cf5aa9026604c39d61e31da870444c94b5adfe927e6333a0e394f2b4a7e0`\, `376559ba3a76ffaf75dc74d4147169da296561759abc306fb0b503b0b3b52eed`\, `578949276e5dc9459fa46a71f8a4ccf411c39477d0e10fd3a6c2df6cd3837c24` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `404ca0407998a36909ea9f347d80a72d620a3de856d8d8fd906505a7edc07bbf` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b` |
| c11 | `plan` | 67 | `fa5e69536c6a80f9a17f44b5df821ab93b4721e56e5c2396277d4c7fdc03565e` | none |
| c12 | `call` | 7 | `404ca0407998a36909ea9f347d80a72d620a3de856d8d8fd906505a7edc07bbf` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `f9e1381438a574f490f433b989ffd2d51905fa8d575dd717464aa9c6efe87c9c`\, `90519425609535ac547cddbf1ab14715521dd74f8639014857fe133012e35634`\, `f3820abe161314779dbd2c9609e1eaa0feb38c89a43820fdee7fc9168ce77891`\, `1264324cb1900f6d9c31a9e5fad60186084457643efa15ea8692e0ed4fc67f51` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `6fb23a0969c7416594a45cf5bab00ad507690e41964d3d8513e9ca3a8c5f810f`\, `ea87ae98b3acc410321d00f197d7c844949a42205ee52e68798725d03c47bcac`\, `7da2f38b99c610409f4258380e2b24b8b45b2a205003afbf45fcfa2df3179c11`\, `ec8c0004feca68eebd9b164e1be6d57c518e7286838697515b257631a363c48c` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `03ff2b5d16f8d057626b880f2fe9192eabab1bc8bff2ff3ca6048b39e7715702`\, `d783c2354d781c3b36114898f258b8ccf7a57bbcc31ea510008133d86121bf0f`\, `f07eacdb727e56ff70280d952aaabe779182c9d4f32d041825da9d2876d41e16`\, `ed064bb4df5628ad729ec40390def7df5c18050defebb654db6be600cbcf67a9` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `38bac15fe68eae484447b36af53c83df5d0fb7d60ca1846b0c2ed824ae9b4a5f`\, `03b56eded40bfce4aceb83945242e27d7ddce3478aacfa2167ca426e4d999da7`\, `21ba1fbac7dbf3b004e2bf506ecc47bdde0677915f4929704c7012179d41b4a5`\, `cd3f2e3b57a08ba758392cf596a84c4cd5acade7c216c77fffa66fa0568d6da0` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `94eb67c3c042e96da90525b5d01d44f54a4c66afe8f9866bd40953eb1f7d28a3`\, `89ff7fbea0a98d29097dc1163ac180bca9dd48c0742decf94d10bf658a7ed280`\, `808b81347f11d66b17a71c27b59dada3776dc5962c23414773120ef5519b30fa`\, `326a363f0f9f4a7248b81527c2479c7a45636a810c2529c7dbbbf5ec045c0bf7` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `d28fd2eb84e7180743b25b1a9fc80a27d14986f0382868477fc81c3b43eddf4c`\, `60029a512af0ed5976c1d3f2d212bd9b0420468acde24da5d91505cf9ab18932`\, `6f4acb95bf7f7e71d547f6d1baa2adf9e195357d3a7e27e40972e215a1f08426`\, `a8a92794b0aa502ca3b60785c254afe44e46ec99201d9000a67ee20717872a1e` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `cf6c840fa7db37c2f4f58539a21b9633bb8ca72d737f311d3d731c0b824809b1`\, `85d4fb183e4e9766c9bc40a076eeca0e7e79e21446b36fdb705185e71299194a`\, `c360cf5aa9026604c39d61e31da870444c94b5adfe927e6333a0e394f2b4a7e0`\, `902988354bc2e94f027226de0e97f26b634afa427c29ab1a0759995bf16be93e` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `a527541f9874dc938e8493b933c3bd90ebf0414689fc9cca7a927d7528a9c27e`\, `376559ba3a76ffaf75dc74d4147169da296561759abc306fb0b503b0b3b52eed`\, `578949276e5dc9459fa46a71f8a4ccf411c39477d0e10fd3a6c2df6cd3837c24`\, `fa5e69536c6a80f9a17f44b5df821ab93b4721e56e5c2396277d4c7fdc03565e` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `d28fd2eb84e7180743b25b1a9fc80a27d14986f0382868477fc81c3b43eddf4c`\, `60029a512af0ed5976c1d3f2d212bd9b0420468acde24da5d91505cf9ab18932`\, `6f4acb95bf7f7e71d547f6d1baa2adf9e195357d3a7e27e40972e215a1f08426`\, `bd38ad90734fa66f08ac90808ce6d6f20c5294c0abdcaec8b12803b2feeb79c3` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `f9e1381438a574f490f433b989ffd2d51905fa8d575dd717464aa9c6efe87c9c`\, `90519425609535ac547cddbf1ab14715521dd74f8639014857fe133012e35634`\, `f3820abe161314779dbd2c9609e1eaa0feb38c89a43820fdee7fc9168ce77891`\, `c9b051ba11472728ef2c52e2edb5c77dce08988fb3c82ea5fcdcc515f116e769` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
