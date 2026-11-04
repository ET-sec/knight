# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 13\, hash `8fa49c9682c69a39e909940c206116291fe0b8aa5ebe2d2386064ec3be5101b4`\. That entry was written `2026-10-29T10:00:00.023000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 9\, on 1 target\. <!--claim:c1-->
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

- Lane `web`\, tool `replay`\, profile `request`\: 8 finished calls\. <!--claim:c7-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c8-->
- Approval basis `none recorded`\: 9 calls\. <!--claim:c1-->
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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 5\, written `2026-10-29T10:00:00.009000Z`\, judged on replay entry 4\: `all 3 replies met every criterion`\. <!--claim:c12-->
- Reproduced again\: verdict at audit chain entry 9\, judged on replay entry 8\, result `reproduced`\. <!--claim:c13-->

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

- Not verified\: finding `F-b2b7b0b4917a1c649b664e44`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-13b73ea28500`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-826be858f7e41acd87147637`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-36ef04ad990e`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-b3755bca448d7990575e0765`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-d39c7f64c183`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-3f32f1159768dd51b810f05b`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-3343db3bc85f`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-d8bfcdb3925a3020cd5bba3e`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-dca9b45652457a452b0d5331`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-15b39859eab3`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-5f7d33d1d0d70efc10e3736a`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-0fc38132370f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-e6a797ae28d75e83709e9624`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-4d6d473b9832`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-23312dc9891e9e2e9c20cb7f`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-498280293afd`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-ad67e2b31c28fa192f225868`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-83e6f9fc3ac29d2441e62a5a`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-4c728c8254df`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-5200f1ebd9c4e27ff8f6fb49`\, `Content Security Policy (CSP) Header Not Set` at `http://H-30ada0aebf60:3000/P-19d81cb92db8`\: the verifier could not decide at audit chain entry 13\: `replay call 3 of 3 failed, so it gave no replies to judge: tool`\. <!--claim:c14-->
- Not verified\: finding `F-243fffda0fc1cd3814c0e603`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-28554002a036a37115316604`\, `Cross-Domain Misconfiguration` at `http://H-30ada0aebf60:3000/P-498280293afd`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Failed\: target `H-30ada0aebf60`\, lane `web`\, tool `replay`\, profile `request`\, 1 call\: failure `not named`\; class unclassified\: the entry records no failure class\. <!--claim:c15-->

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

No stop or incident was recorded as of audit chain entry 13\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: scan\, verify\. <!--claim:c1-->
- Tool `replay`\, profile `request`\: risk class verify\, 8 runs\. <!--claim:c7-->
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
| c1 | `call` | 1\, 2\, 3\, 4\, 6\, 7\, 8\, 10\, 11 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c`\, `f049cef00eceddad886667a23bb988abaaffd024070877cb305b13a1dfe0d659`\, `f3d9c65729c3ec9940657ef6ca13761c48756d3727c72103875cc4f735f000d3`\, `79c630822d2b87a87983285b61919ec66dae75af6b75419fd6a3c9e12db536b5`\, `4605e87fb2fc4e6c151227d72c1415ec09d86b15e9f3049e29e856f679307b37`\, `0e80c415dab81a096c081354631d39d36e93d3212efa7ef1a435c165ca6a5065`\, `c52a3c2442dabb29578e7bccb054f76b496f5230ef35090746a002dbf6b4c20b`\, `ab4a03ad36a5676ce42bdbdfe055612342b94093267b1704dffee90ad6c367b6`\, `4799021916e228c5844bab0c6613c2a1f5b1be700e1c022c24b82ef1a6a4245d` | `154217611d2d2feb5bf5ea986075f5293a0fbe06824c93498cd6e5bac6aeb545`\, `5e5ba5cb3cef734e63274c19ad612156ea8ad8ba219ad5ed95120958289b2685`\, `8d369faaa8fca74de9f1e8a253b2c58878da6e1dbc3270898eb2a2b5ff53a152`\, `586eccbdd522b11c52e86478099b475329df82d23e863d26dc32379aad39d8b1`\, `22a3eae09bba1956eb66255423e05565c0773521cf07ef38f499d9ac14069490`\, `460bd95ae814a687f71950f6cb58c8e74b8db086b9fd0c48af24b0143b40682a`\, `462959b70ec322996d89488f08edb1b31a35c2356e4ca556f01ae58a426d1630`\, `24ea64806547f2276e82631db8a9fd8d6887481ed9b0e44b94545e1981dff3d5`\, `61c82d521e1b65ac8bc148567cec9328351a47f97d5263ce96e908df5b776f2b` |
| c2 | `finding` | 1\, 4\, 5 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c`\, `79c630822d2b87a87983285b61919ec66dae75af6b75419fd6a3c9e12db536b5`\, `5c56728f570963edfd3b62b3fa27389704abd39d959bee8bae457c98598ad88d` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 1 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 13 | `8fa49c9682c69a39e909940c206116291fe0b8aa5ebe2d2386064ec3be5101b4` | none |
| c5 | `authorization_check` | 13 | `8fa49c9682c69a39e909940c206116291fe0b8aa5ebe2d2386064ec3be5101b4` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 2\, 3\, 4\, 6\, 7\, 8\, 10\, 11 | `f049cef00eceddad886667a23bb988abaaffd024070877cb305b13a1dfe0d659`\, `f3d9c65729c3ec9940657ef6ca13761c48756d3727c72103875cc4f735f000d3`\, `79c630822d2b87a87983285b61919ec66dae75af6b75419fd6a3c9e12db536b5`\, `4605e87fb2fc4e6c151227d72c1415ec09d86b15e9f3049e29e856f679307b37`\, `0e80c415dab81a096c081354631d39d36e93d3212efa7ef1a435c165ca6a5065`\, `c52a3c2442dabb29578e7bccb054f76b496f5230ef35090746a002dbf6b4c20b`\, `ab4a03ad36a5676ce42bdbdfe055612342b94093267b1704dffee90ad6c367b6`\, `4799021916e228c5844bab0c6613c2a1f5b1be700e1c022c24b82ef1a6a4245d` | `5e5ba5cb3cef734e63274c19ad612156ea8ad8ba219ad5ed95120958289b2685`\, `8d369faaa8fca74de9f1e8a253b2c58878da6e1dbc3270898eb2a2b5ff53a152`\, `586eccbdd522b11c52e86478099b475329df82d23e863d26dc32379aad39d8b1`\, `22a3eae09bba1956eb66255423e05565c0773521cf07ef38f499d9ac14069490`\, `460bd95ae814a687f71950f6cb58c8e74b8db086b9fd0c48af24b0143b40682a`\, `462959b70ec322996d89488f08edb1b31a35c2356e4ca556f01ae58a426d1630`\, `24ea64806547f2276e82631db8a9fd8d6887481ed9b0e44b94545e1981dff3d5`\, `61c82d521e1b65ac8bc148567cec9328351a47f97d5263ce96e908df5b776f2b` |
| c8 | `call` | 1 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c` | `154217611d2d2feb5bf5ea986075f5293a0fbe06824c93498cd6e5bac6aeb545` |
| c9 | `plan` | 13 | `8fa49c9682c69a39e909940c206116291fe0b8aa5ebe2d2386064ec3be5101b4` | none |
| c10 | `call` | 1 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c` | `154217611d2d2feb5bf5ea986075f5293a0fbe06824c93498cd6e5bac6aeb545`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c12 | `finding` | 4\, 5 | `79c630822d2b87a87983285b61919ec66dae75af6b75419fd6a3c9e12db536b5`\, `5c56728f570963edfd3b62b3fa27389704abd39d959bee8bae457c98598ad88d` | `a3c0c3a45d7cfc7f9c898b114a11864f9faa98dd86103603cabdd00feea4d222` |
| c13 | `finding` | 8\, 9 | `c52a3c2442dabb29578e7bccb054f76b496f5230ef35090746a002dbf6b4c20b`\, `e667642fa902913ce46e004d4326b05a5ea2d40f64aa0dcd9f0119a52b799c64` | `a3c0c3a45d7cfc7f9c898b114a11864f9faa98dd86103603cabdd00feea4d222` |
| c14 | `finding` | 1\, 12\, 13 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c`\, `9cc945e37d06c4d213997c428b49a32f42be2476b10a344f251a9342acdffc38`\, `8fa49c9682c69a39e909940c206116291fe0b8aa5ebe2d2386064ec3be5101b4` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c15 | `call` | 12 | `9cc945e37d06c4d213997c428b49a32f42be2476b10a344f251a9342acdffc38` | `70a7fb3814186c05eba54ec3589ad56792625b1f7b4ea758f56b03a494322f1e` |
