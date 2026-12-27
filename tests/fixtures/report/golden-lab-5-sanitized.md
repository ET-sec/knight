# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/5`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 67\, hash `0173b15d70f5f9246465c8e8a82940e22763e1d2a454ed03c2297fbd15bd60cb`\. That entry was written `2026-10-29T10:00:00.725000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd`\, `f81bd0beccff618f2cebc19cc78c739fa96186ed0b4d5c36f18ce0b44a10a068`\, `8ea2c112093fdf65685e08d6ee3eb27be660b0fc2629fabeb49070189e3780d8`\, `64d5c0f22ec669ddb9a2c165093f5e728e26ae48b11716c58a0f7a0f8757b08b`\, `64233caa837a10e09e586f1c7544e745a1c2be364b98bde798a0ee386a7dffff`\, `055b1c842c41193c400f9786458ad4fa9101adae6eb15bb8bb9a2dd47cf94468`\, `ab1201f1ca7baef9326d9173f5067237d112fef9276a3cfd73f1f37e1e59fddf`\, `6d0530e6242a2f00d27564172a97d0582c2de551bb2c5f5b8abe54fbce6f2dac`\, `8c5a9c95db67b870a3206064888e6a9a734052d56d444d0367d1ae0245357a3b`\, `ee91ba6f26f21b367cbada0dc50a6c9353bb5534d3f25b9d6da1d48a698b26f7`\, `4c70680b86d9ef2e5a6a5a3a69c6132d55d53b037d36c377e001913e2ce22504`\, `181ab6161a29d2bb95d469d53ae251c697518fd82a44e8b524dfb67e9a104219`\, `c8995717325d167d352b2d978fde1740dee27ff71844df24167c150174995ddd`\, `277ff08c4c29b2bd82fd472517f8337b4d9eeaa8869fa5eb328c08ef804a416f`\, `dbe33ace74d60332c71cf96516e1e71429b2e8b0fb9b2527b6bff8a55f281b65`\, `e5e3d53524e77217fb8da669fc443458a33f98916efb472ce2f9f36898b7eb1c`\, `c85205b179e9cf696f7104d56cad8dacfddf74a9e0e8db55426c7fc22b683ead`\, `16530242247ac83bd52e36be1cbd27ef79d19818b51570a78a0f884fa645cce1`\, `dec9cc966493b37711304a42d767fa6f36f1e1469b2e2e15ae37343ce4886398`\, `3f1ad62060d1da55fa02703d4b498544ba2e62df3882a6f6d3c626638e477b34`\, `09067336d60480ddecbc3796ccb7eeea4348a49090eba35137e3efdd561940e0`\, `dfccb759479bd78c50717f016641e0a4dfe1351faf349ed7152ebdbc6129e335`\, `84a63984865218a6ad35bc6df137bd47cf32fb2820c93470ffbf6a1c247ccaa0`\, `ab1ded9457b098aa6c5f6445532ba30682b54687fcab613bc0ce473b39944a61`\, `ab1be8c51862af4988a690f584a3f06421db30076ba388dc248c2be74e69532d`\, `b743fa6ce4430d40fd9e95932fe357ff9017dad7a2b93fea6961721e9af8b73d`\, `f74180b90a2e58827a690e6662c954a9e983ce6dddde3351442130e790ad7175` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `8ea2c112093fdf65685e08d6ee3eb27be660b0fc2629fabeb49070189e3780d8`\, `64d5c0f22ec669ddb9a2c165093f5e728e26ae48b11716c58a0f7a0f8757b08b`\, `64233caa837a10e09e586f1c7544e745a1c2be364b98bde798a0ee386a7dffff`\, `055b1c842c41193c400f9786458ad4fa9101adae6eb15bb8bb9a2dd47cf94468`\, `ab1201f1ca7baef9326d9173f5067237d112fef9276a3cfd73f1f37e1e59fddf`\, `6d0530e6242a2f00d27564172a97d0582c2de551bb2c5f5b8abe54fbce6f2dac`\, `8c5a9c95db67b870a3206064888e6a9a734052d56d444d0367d1ae0245357a3b`\, `ee91ba6f26f21b367cbada0dc50a6c9353bb5534d3f25b9d6da1d48a698b26f7`\, `4c70680b86d9ef2e5a6a5a3a69c6132d55d53b037d36c377e001913e2ce22504`\, `181ab6161a29d2bb95d469d53ae251c697518fd82a44e8b524dfb67e9a104219`\, `c8995717325d167d352b2d978fde1740dee27ff71844df24167c150174995ddd`\, `277ff08c4c29b2bd82fd472517f8337b4d9eeaa8869fa5eb328c08ef804a416f`\, `dbe33ace74d60332c71cf96516e1e71429b2e8b0fb9b2527b6bff8a55f281b65`\, `e5e3d53524e77217fb8da669fc443458a33f98916efb472ce2f9f36898b7eb1c`\, `c85205b179e9cf696f7104d56cad8dacfddf74a9e0e8db55426c7fc22b683ead`\, `16530242247ac83bd52e36be1cbd27ef79d19818b51570a78a0f884fa645cce1`\, `dec9cc966493b37711304a42d767fa6f36f1e1469b2e2e15ae37343ce4886398`\, `3f1ad62060d1da55fa02703d4b498544ba2e62df3882a6f6d3c626638e477b34`\, `09067336d60480ddecbc3796ccb7eeea4348a49090eba35137e3efdd561940e0`\, `dfccb759479bd78c50717f016641e0a4dfe1351faf349ed7152ebdbc6129e335`\, `84a63984865218a6ad35bc6df137bd47cf32fb2820c93470ffbf6a1c247ccaa0`\, `ab1ded9457b098aa6c5f6445532ba30682b54687fcab613bc0ce473b39944a61`\, `ab1be8c51862af4988a690f584a3f06421db30076ba388dc248c2be74e69532d`\, `b743fa6ce4430d40fd9e95932fe357ff9017dad7a2b93fea6961721e9af8b73d`\, `f74180b90a2e58827a690e6662c954a9e983ce6dddde3351442130e790ad7175`\, `b2162df9f3f74627101bb1c2daa975a9be0845b1730105c8830d0a507c047e66`\, `c3c435f1dd46e4fc1b2c95838ba78cd767f11b5ee0674c3b9d3091c195cb583e`\, `3e3519da4b1b25925a503814feed3022545358e4bbc873751f9269ee2a168f46`\, `78a37132c3c292b8dec0794bc18b50799f3941b24c95b16de2e05941c3a49875`\, `82043be978ff5b842f00acbad01077280884456a8721c074c4690b918aa59098`\, `bb226738fb3b32a88ac1c1df0c8a2be1023f023f11b1bfb1a3b4a55d4b48f9ee`\, `24c2d6fd5decb90e665faa2152c65709b875b4d14992930bcabacd23883b3f89`\, `c98462f7bb3366353905f413929d7afd3e657310c9b95d85a42f1a57ad7a57d2`\, `e67f0b368d149731905e43e679378503648b90ffc01a07b56e0b0e24b935b46d`\, `0173b15d70f5f9246465c8e8a82940e22763e1d2a454ed03c2297fbd15bd60cb` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `8ea2c112093fdf65685e08d6ee3eb27be660b0fc2629fabeb49070189e3780d8` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 67 | `0173b15d70f5f9246465c8e8a82940e22763e1d2a454ed03c2297fbd15bd60cb` | none |
| c5 | `authorization_check` | 67 | `0173b15d70f5f9246465c8e8a82940e22763e1d2a454ed03c2297fbd15bd60cb` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `f81bd0beccff618f2cebc19cc78c739fa96186ed0b4d5c36f18ce0b44a10a068` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `64d5c0f22ec669ddb9a2c165093f5e728e26ae48b11716c58a0f7a0f8757b08b`\, `64233caa837a10e09e586f1c7544e745a1c2be364b98bde798a0ee386a7dffff`\, `055b1c842c41193c400f9786458ad4fa9101adae6eb15bb8bb9a2dd47cf94468`\, `ab1201f1ca7baef9326d9173f5067237d112fef9276a3cfd73f1f37e1e59fddf`\, `6d0530e6242a2f00d27564172a97d0582c2de551bb2c5f5b8abe54fbce6f2dac`\, `8c5a9c95db67b870a3206064888e6a9a734052d56d444d0367d1ae0245357a3b`\, `ee91ba6f26f21b367cbada0dc50a6c9353bb5534d3f25b9d6da1d48a698b26f7`\, `4c70680b86d9ef2e5a6a5a3a69c6132d55d53b037d36c377e001913e2ce22504`\, `181ab6161a29d2bb95d469d53ae251c697518fd82a44e8b524dfb67e9a104219`\, `c8995717325d167d352b2d978fde1740dee27ff71844df24167c150174995ddd`\, `277ff08c4c29b2bd82fd472517f8337b4d9eeaa8869fa5eb328c08ef804a416f`\, `dbe33ace74d60332c71cf96516e1e71429b2e8b0fb9b2527b6bff8a55f281b65`\, `e5e3d53524e77217fb8da669fc443458a33f98916efb472ce2f9f36898b7eb1c`\, `c85205b179e9cf696f7104d56cad8dacfddf74a9e0e8db55426c7fc22b683ead`\, `16530242247ac83bd52e36be1cbd27ef79d19818b51570a78a0f884fa645cce1`\, `dec9cc966493b37711304a42d767fa6f36f1e1469b2e2e15ae37343ce4886398`\, `3f1ad62060d1da55fa02703d4b498544ba2e62df3882a6f6d3c626638e477b34`\, `09067336d60480ddecbc3796ccb7eeea4348a49090eba35137e3efdd561940e0`\, `dfccb759479bd78c50717f016641e0a4dfe1351faf349ed7152ebdbc6129e335`\, `84a63984865218a6ad35bc6df137bd47cf32fb2820c93470ffbf6a1c247ccaa0`\, `ab1ded9457b098aa6c5f6445532ba30682b54687fcab613bc0ce473b39944a61`\, `ab1be8c51862af4988a690f584a3f06421db30076ba388dc248c2be74e69532d`\, `b743fa6ce4430d40fd9e95932fe357ff9017dad7a2b93fea6961721e9af8b73d`\, `f74180b90a2e58827a690e6662c954a9e983ce6dddde3351442130e790ad7175` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `8ea2c112093fdf65685e08d6ee3eb27be660b0fc2629fabeb49070189e3780d8` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b` |
| c11 | `plan` | 67 | `0173b15d70f5f9246465c8e8a82940e22763e1d2a454ed03c2297fbd15bd60cb` | none |
| c12 | `call` | 7 | `8ea2c112093fdf65685e08d6ee3eb27be660b0fc2629fabeb49070189e3780d8` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `64d5c0f22ec669ddb9a2c165093f5e728e26ae48b11716c58a0f7a0f8757b08b`\, `181ab6161a29d2bb95d469d53ae251c697518fd82a44e8b524dfb67e9a104219`\, `c8995717325d167d352b2d978fde1740dee27ff71844df24167c150174995ddd`\, `b2162df9f3f74627101bb1c2daa975a9be0845b1730105c8830d0a507c047e66` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `64233caa837a10e09e586f1c7544e745a1c2be364b98bde798a0ee386a7dffff`\, `277ff08c4c29b2bd82fd472517f8337b4d9eeaa8869fa5eb328c08ef804a416f`\, `dbe33ace74d60332c71cf96516e1e71429b2e8b0fb9b2527b6bff8a55f281b65`\, `3e3519da4b1b25925a503814feed3022545358e4bbc873751f9269ee2a168f46` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `055b1c842c41193c400f9786458ad4fa9101adae6eb15bb8bb9a2dd47cf94468`\, `e5e3d53524e77217fb8da669fc443458a33f98916efb472ce2f9f36898b7eb1c`\, `c85205b179e9cf696f7104d56cad8dacfddf74a9e0e8db55426c7fc22b683ead`\, `78a37132c3c292b8dec0794bc18b50799f3941b24c95b16de2e05941c3a49875` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `ab1201f1ca7baef9326d9173f5067237d112fef9276a3cfd73f1f37e1e59fddf`\, `16530242247ac83bd52e36be1cbd27ef79d19818b51570a78a0f884fa645cce1`\, `dec9cc966493b37711304a42d767fa6f36f1e1469b2e2e15ae37343ce4886398`\, `82043be978ff5b842f00acbad01077280884456a8721c074c4690b918aa59098` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `6d0530e6242a2f00d27564172a97d0582c2de551bb2c5f5b8abe54fbce6f2dac`\, `3f1ad62060d1da55fa02703d4b498544ba2e62df3882a6f6d3c626638e477b34`\, `09067336d60480ddecbc3796ccb7eeea4348a49090eba35137e3efdd561940e0`\, `bb226738fb3b32a88ac1c1df0c8a2be1023f023f11b1bfb1a3b4a55d4b48f9ee` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `8c5a9c95db67b870a3206064888e6a9a734052d56d444d0367d1ae0245357a3b`\, `dfccb759479bd78c50717f016641e0a4dfe1351faf349ed7152ebdbc6129e335`\, `84a63984865218a6ad35bc6df137bd47cf32fb2820c93470ffbf6a1c247ccaa0`\, `24c2d6fd5decb90e665faa2152c65709b875b4d14992930bcabacd23883b3f89` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `ee91ba6f26f21b367cbada0dc50a6c9353bb5534d3f25b9d6da1d48a698b26f7`\, `ab1ded9457b098aa6c5f6445532ba30682b54687fcab613bc0ce473b39944a61`\, `ab1be8c51862af4988a690f584a3f06421db30076ba388dc248c2be74e69532d`\, `e67f0b368d149731905e43e679378503648b90ffc01a07b56e0b0e24b935b46d` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `4c70680b86d9ef2e5a6a5a3a69c6132d55d53b037d36c377e001913e2ce22504`\, `b743fa6ce4430d40fd9e95932fe357ff9017dad7a2b93fea6961721e9af8b73d`\, `f74180b90a2e58827a690e6662c954a9e983ce6dddde3351442130e790ad7175`\, `0173b15d70f5f9246465c8e8a82940e22763e1d2a454ed03c2297fbd15bd60cb` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `8c5a9c95db67b870a3206064888e6a9a734052d56d444d0367d1ae0245357a3b`\, `dfccb759479bd78c50717f016641e0a4dfe1351faf349ed7152ebdbc6129e335`\, `84a63984865218a6ad35bc6df137bd47cf32fb2820c93470ffbf6a1c247ccaa0`\, `c98462f7bb3366353905f413929d7afd3e657310c9b95d85a42f1a57ad7a57d2` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `64d5c0f22ec669ddb9a2c165093f5e728e26ae48b11716c58a0f7a0f8757b08b`\, `181ab6161a29d2bb95d469d53ae251c697518fd82a44e8b524dfb67e9a104219`\, `c8995717325d167d352b2d978fde1740dee27ff71844df24167c150174995ddd`\, `c3c435f1dd46e4fc1b2c95838ba78cd767f11b5ee0674c3b9d3091c195cb583e` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
