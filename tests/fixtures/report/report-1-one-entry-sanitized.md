# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 3\, hash `fca1ecb523a1fb219f590d596b51b5aec4a632d9bbae146c466a5c36fa55a601`\. That entry was written `2026-10-29T10:00:00.005000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 2\, on 1 target\. <!--claim:c1-->
- Verified findings\: 1\. <!--claim:c2-->
- Candidate findings no second tool has reproduced\: 14\. <!--claim:c3-->
- OSINT facts records\: 0\. <!--claim:c4-->
- Checks of the owner\'s proof\: 0\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->

## 3\. Methodology

- Lane `web`\, tool `replay`\, profile `request`\: 1 finished call\. <!--claim:c7-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c8-->
- Approval basis `none recorded`\: 2 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c9-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-6d824f115fe44484c6722306`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000001000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c10-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 3\, written `2026-10-29T10:00:00.005000Z`\, judged on replay entry 2\: `all 3 replies met every criterion`\. <!--claim:c12-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The application holds no payment data, so the tester keeps the scanner's medium.
```

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-b2b7b0b4917a1c649b664e44`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-13b73ea28500`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-826be858f7e41acd87147637`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-36ef04ad990e`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-b3755bca448d7990575e0765`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-d39c7f64c183`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-3f32f1159768dd51b810f05b`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-3343db3bc85f`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-d8bfcdb3925a3020cd5bba3e`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-dca9b45652457a452b0d5331`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-15b39859eab3`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-5f7d33d1d0d70efc10e3736a`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-0fc38132370f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-e6a797ae28d75e83709e9624`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-4d6d473b9832`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-23312dc9891e9e2e9c20cb7f`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-498280293afd`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-ad67e2b31c28fa192f225868`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-83e6f9fc3ac29d2441e62a5a`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-4c728c8254df`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-5200f1ebd9c4e27ff8f6fb49`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-19d81cb92db8`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-243fffda0fc1cd3814c0e603`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-28554002a036a37115316604`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-498280293afd`\: not replayed by the verifier as of audit chain entry 3\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->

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

No stop or incident was recorded as of audit chain entry 3\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: scan\, verify\. <!--claim:c1-->
- Tool `replay`\, profile `request`\: risk class verify\, 1 run\. <!--claim:c7-->
- Tool `zap`\, profile `baseline`\: risk class scan\, 1 run\. <!--claim:c8-->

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
| c1 | `call` | 1\, 2 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c`\, `e259dc0f30d4edcf10f1aa5b859902e0d55e694ada7de7e20651edb300b7dbeb` | `154217611d2d2feb5bf5ea986075f5293a0fbe06824c93498cd6e5bac6aeb545`\, `f5146de575aba464aa10a5a3e5d13246dec993780b613b6f85c5b198debe08ea` |
| c2 | `finding` | 1\, 2\, 3 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c`\, `e259dc0f30d4edcf10f1aa5b859902e0d55e694ada7de7e20651edb300b7dbeb`\, `fca1ecb523a1fb219f590d596b51b5aec4a632d9bbae146c466a5c36fa55a601` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 1 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 3 | `fca1ecb523a1fb219f590d596b51b5aec4a632d9bbae146c466a5c36fa55a601` | none |
| c5 | `authorization_check` | 3 | `fca1ecb523a1fb219f590d596b51b5aec4a632d9bbae146c466a5c36fa55a601` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 2 | `e259dc0f30d4edcf10f1aa5b859902e0d55e694ada7de7e20651edb300b7dbeb` | `f5146de575aba464aa10a5a3e5d13246dec993780b613b6f85c5b198debe08ea` |
| c8 | `call` | 1 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c` | `154217611d2d2feb5bf5ea986075f5293a0fbe06824c93498cd6e5bac6aeb545` |
| c9 | `plan` | 3 | `fca1ecb523a1fb219f590d596b51b5aec4a632d9bbae146c466a5c36fa55a601` | none |
| c10 | `call` | 1 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c` | `154217611d2d2feb5bf5ea986075f5293a0fbe06824c93498cd6e5bac6aeb545`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c12 | `finding` | 2\, 3 | `e259dc0f30d4edcf10f1aa5b859902e0d55e694ada7de7e20651edb300b7dbeb`\, `fca1ecb523a1fb219f590d596b51b5aec4a632d9bbae146c466a5c36fa55a601` | `baff673ca9f6b506a7e64b7989b2c67f69c72c9c84017fba9fc651bdd53e9274` |
