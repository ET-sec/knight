# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/1`\.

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
- Target in scope\: `juice-shop.lab.test`\. <!--claim:c6-->

## 3\. Methodology

- Lane `web`\, tool `replay`\, profile `request`\: 8 finished calls\. <!--claim:c7-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c8-->
- Approval basis `none recorded`\: 9 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c9-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-0e6e1e0e138feb62a11c7b8b`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000001000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c10-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v3`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `a3c0c3a45d7cfc7f9c898b114a11864f9faa98dd86103603cabdd00feea4d222`\. <!--claim:c11-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c11-->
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

- Not verified\: finding `F-18a7fa47f61899eb2cb6f20f`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-36f3ce4c4444990329784a35`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-47426900c8e81143691457d2`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/styles.css`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-4a72dcbc505c2eedc6071191`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/robots.txt`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-4c844c89cab4ded0794d14d6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-6466746b480c213b3e69f98b`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-96c0fe7f4fda4c24378f358e`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-9902535f468d328b1bd46f66`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-ab01e18eb0b82ce40fdff9a6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-b409519ef0cee141b57b1316`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/sitemap.xml`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-e119e400e68ea5ba2f9e5388`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp/eastere.gg`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-eced6115b05184b3f7b87b18`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp`\: the verifier could not decide at audit chain entry 13\: `replay call 3 of 3 failed, so it gave no replies to judge: tool`\. <!--claim:c14-->
- Not verified\: finding `F-f0ceacf0966df9640c87281d`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/sitemap.xml`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-fd336b06541a3f8e5663f986`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/`\: not replayed by the verifier as of audit chain entry 13\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737` can judge it\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Failed\: target `juice-shop.lab.test`\, lane `web`\, tool `replay`\, profile `request`\, 1 call\: failure `not named`\; class unclassified\: the entry records no failure class\. <!--claim:c15-->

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

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Candidate `F-18a7fa47f61899eb2cb6f20f`\: `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\, ZAP risk `medium`\, 1 source\, excerpt `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Candidate `F-36f3ce4c4444990329784a35`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-47426900c8e81143691457d2`\: `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/styles.css`\, ZAP risk `medium`\, 1 source\, excerpt `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Candidate `F-4a72dcbc505c2eedc6071191`\: `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/robots.txt`\, ZAP risk `medium`\, 1 source\, excerpt `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Candidate `F-4c844c89cab4ded0794d14d6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-6466746b480c213b3e69f98b`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-96c0fe7f4fda4c24378f358e`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-9902535f468d328b1bd46f66`\: `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\, ZAP risk `medium`\, 1 source\. <!--claim:c3-->
- Candidate `F-ab01e18eb0b82ce40fdff9a6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-b409519ef0cee141b57b1316`\: `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/sitemap.xml`\, ZAP risk `medium`\, 1 source\. <!--claim:c3-->
- Candidate `F-e119e400e68ea5ba2f9e5388`\: `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp/eastere.gg`\, ZAP risk `medium`\, 1 source\. <!--claim:c3-->
- Candidate `F-eced6115b05184b3f7b87b18`\: `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp`\, ZAP risk `medium`\, 1 source\. <!--claim:c3-->
- Candidate `F-f0ceacf0966df9640c87281d`\: `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/sitemap.xml`\, ZAP risk `medium`\, 1 source\, excerpt `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Candidate `F-fd336b06541a3f8e5663f986`\: `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/`\, ZAP risk `medium`\, 1 source\, excerpt `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Run `z1`\, record `20261029T100000001000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c10-->
- Run `v1`\, record `20261029T100000003000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c16-->
- Run `v2`\, record `20261029T100000005000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c17-->
- Run `v3`\, record `20261029T100000007000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c11-->
- Run `w1`\, record `20261029T100000010000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c18-->
- Run `w2`\, record `20261029T100000012000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c19-->
- Run `w3`\, record `20261029T100000014000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c20-->
- Run `x1`\, record `20261029T100000017000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c21-->
- Run `x2`\, record `20261029T100000019000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c22-->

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
| c11 | `call` | 4 | `79c630822d2b87a87983285b61919ec66dae75af6b75419fd6a3c9e12db536b5` | `586eccbdd522b11c52e86478099b475329df82d23e863d26dc32379aad39d8b1`\, `a3c0c3a45d7cfc7f9c898b114a11864f9faa98dd86103603cabdd00feea4d222` |
| c12 | `finding` | 4\, 5 | `79c630822d2b87a87983285b61919ec66dae75af6b75419fd6a3c9e12db536b5`\, `5c56728f570963edfd3b62b3fa27389704abd39d959bee8bae457c98598ad88d` | `a3c0c3a45d7cfc7f9c898b114a11864f9faa98dd86103603cabdd00feea4d222` |
| c13 | `finding` | 8\, 9 | `c52a3c2442dabb29578e7bccb054f76b496f5230ef35090746a002dbf6b4c20b`\, `e667642fa902913ce46e004d4326b05a5ea2d40f64aa0dcd9f0119a52b799c64` | `a3c0c3a45d7cfc7f9c898b114a11864f9faa98dd86103603cabdd00feea4d222` |
| c14 | `finding` | 1\, 12\, 13 | `09fff3a066395e6ddca60f1d01e323c0f82c623dc7e3ec3a144174282fbb9a2c`\, `9cc945e37d06c4d213997c428b49a32f42be2476b10a344f251a9342acdffc38`\, `8fa49c9682c69a39e909940c206116291fe0b8aa5ebe2d2386064ec3be5101b4` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c15 | `call` | 12 | `9cc945e37d06c4d213997c428b49a32f42be2476b10a344f251a9342acdffc38` | `70a7fb3814186c05eba54ec3589ad56792625b1f7b4ea758f56b03a494322f1e` |
| c16 | `call` | 2 | `f049cef00eceddad886667a23bb988abaaffd024070877cb305b13a1dfe0d659` | `5e5ba5cb3cef734e63274c19ad612156ea8ad8ba219ad5ed95120958289b2685`\, `e44772e994904d72fd41f6eabb6d288175dc577423a8bb2e19e9f829093ddca2` |
| c17 | `call` | 3 | `f3d9c65729c3ec9940657ef6ca13761c48756d3727c72103875cc4f735f000d3` | `8d369faaa8fca74de9f1e8a253b2c58878da6e1dbc3270898eb2a2b5ff53a152`\, `54d0fcef5aefde5421dddb0a77796e34f7c297b0aaff29fcdb9929fa38e21eea` |
| c18 | `call` | 6 | `4605e87fb2fc4e6c151227d72c1415ec09d86b15e9f3049e29e856f679307b37` | `22a3eae09bba1956eb66255423e05565c0773521cf07ef38f499d9ac14069490`\, `e44772e994904d72fd41f6eabb6d288175dc577423a8bb2e19e9f829093ddca2` |
| c19 | `call` | 7 | `0e80c415dab81a096c081354631d39d36e93d3212efa7ef1a435c165ca6a5065` | `460bd95ae814a687f71950f6cb58c8e74b8db086b9fd0c48af24b0143b40682a`\, `54d0fcef5aefde5421dddb0a77796e34f7c297b0aaff29fcdb9929fa38e21eea` |
| c20 | `call` | 8 | `c52a3c2442dabb29578e7bccb054f76b496f5230ef35090746a002dbf6b4c20b` | `462959b70ec322996d89488f08edb1b31a35c2356e4ca556f01ae58a426d1630`\, `a3c0c3a45d7cfc7f9c898b114a11864f9faa98dd86103603cabdd00feea4d222` |
| c21 | `call` | 10 | `ab4a03ad36a5676ce42bdbdfe055612342b94093267b1704dffee90ad6c367b6` | `24ea64806547f2276e82631db8a9fd8d6887481ed9b0e44b94545e1981dff3d5`\, `e06b0de9ac7fb1239566a13cf1a20f52081169704d4e3686cacd89749823d212` |
| c22 | `call` | 11 | `4799021916e228c5844bab0c6613c2a1f5b1be700e1c022c24b82ef1a6a4245d` | `61c82d521e1b65ac8bc148567cec9328351a47f97d5263ce96e908df5b776f2b`\, `6078dd07dc824f24ada0e032c0f2e23669b9e136a96a004a59f8c93759cc435b` |
