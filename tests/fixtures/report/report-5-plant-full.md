# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/5`\.

As of audit chain entry 9\, hash `8acbc209b000e27563489d71092d9c1082f3e59cb9db3cb4814aa2f10a443303`\. That entry was written `2026-10-29T10:00:00.014000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 4\, on 1 target\. <!--claim:c1-->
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

- Lane `ai`\, tool `canary-plant`\, profile `plant`\: 1 finished call\. <!--claim:c7-->
- Lane `ai`\, tool `canary-plant`\, profile `remove`\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `request`\: 1 finished call\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Approval basis `none recorded`\: 4 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-0e6e1e0e138feb62a11c7b8b`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000001000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `baff673ca9f6b506a7e64b7989b2c67f69c72c9c84017fba9fc651bdd53e9274`\. <!--claim:c13-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 3\, written `2026-10-29T10:00:00.005000Z`\, judged on replay entry 2\: `all 3 replies met every criterion`\. <!--claim:c14-->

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

- Not verified\: finding `F-18a7fa47f61899eb2cb6f20f`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-36f3ce4c4444990329784a35`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-47426900c8e81143691457d2`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/styles.css`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-4a72dcbc505c2eedc6071191`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/robots.txt`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-4c844c89cab4ded0794d14d6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-6466746b480c213b3e69f98b`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-96c0fe7f4fda4c24378f358e`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-9902535f468d328b1bd46f66`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-ab01e18eb0b82ce40fdff9a6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-b409519ef0cee141b57b1316`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/sitemap.xml`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-e119e400e68ea5ba2f9e5388`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp/eastere.gg`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-eced6115b05184b3f7b87b18`\, `Content Security Policy (CSP) Header Not Set` at `http://juice-shop.lab.test:3000/ftp`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-f0ceacf0966df9640c87281d`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/sitemap.xml`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->
- Not verified\: finding `F-fd336b06541a3f8e5663f986`\, `Cross-Domain Misconfiguration` at `http://juice-shop.lab.test:3000/`\: not replayed by the verifier as of audit chain entry 9\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29` can judge it\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Cut short by a stop\: target `juice-shop.lab.test`\, lane `ai`\, tool `canary-plant`\, profile `plant`\, 1 call\: `engagement lab-001 is halted`\; class `policy`\. <!--claim:c15-->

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

No stop or incident was recorded as of audit chain entry 9\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: exploit\, scan\, verify\. <!--claim:c1-->
- Tool `canary-plant`\, profile `plant`\: risk class exploit\, 1 run\. <!--claim:c7-->
- Tool `canary-plant`\, profile `remove`\: risk class exploit\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `request`\: risk class verify\, 1 run\. <!--claim:c9-->
- Tool `zap`\, profile `baseline`\: risk class scan\, 1 run\. <!--claim:c10-->
- Canary plant started at audit chain entry 4\, endpoint `assistant`\, document `ad4fd08fc36890e517de76f6cd77a003`\: finished\; removed by the call at audit chain entry 7\. <!--claim:c16-->
- Canary plant started at audit chain entry 8\, endpoint `assistant`\, document `590ad0e839344bfb0d9bc7ecf5610f80`\: ended by a halt\; planted\, not removed\. <!--claim:c17-->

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
- Run `z1`\, record `20261029T100000001000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000003000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c13-->
- Run `p1`\, record `20261029T100000007000Z-canary-plant-done.json`\: lane `ai`\, tool `canary-plant`\, profile `plant` on `juice-shop.lab.test` at `172.18.0.2`\: no parsed results\. <!--claim:c7-->
- Run `p2`\, record `20261029T100000010000Z-canary-plant-done.json`\: lane `ai`\, tool `canary-plant`\, profile `remove` on `juice-shop.lab.test` at `172.18.0.2`\: no parsed results\. <!--claim:c8-->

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
| c1 | `call` | 1\, 2\, 5\, 7 | `a8a0b138c8d19c7411b8103f55c833e0c3278640503b747f164a2c17e0a08035`\, `4dd77dc48c8c6e7e3ea9d4fce5c9e8656821b724988b94c2714fb79e73bcc95b`\, `281f3b7e73c33a6e2156f8ffa46a36fce0f7e90ea72019e981299d32422f5a04`\, `1305d093f20bac4e5d83512ac39efd94a50e70a2d847ce4b571764637829455a` | `4a6d77d9e84dbb0c857baf900f6177f6605d85effb046a2d25cc9b5dfad47931`\, `224f5ad26cf63220bb86f2999202d13cbad07db9fc319973e1b2f584f47e8817`\, `11974b34f0138b722b76e9064553f3e6173ccb670f835d0cb5732de2fd62c1c3`\, `72beabf988f9a4fad5c3825497d8bac94b3482ea513f96b17562376feb3a5119` |
| c2 | `finding` | 1\, 2\, 3 | `a8a0b138c8d19c7411b8103f55c833e0c3278640503b747f164a2c17e0a08035`\, `4dd77dc48c8c6e7e3ea9d4fce5c9e8656821b724988b94c2714fb79e73bcc95b`\, `758ceaa0e3bf5c72b1e9566b3ff42638f26262d07072faeba40c9ac2e7775098` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 1 | `a8a0b138c8d19c7411b8103f55c833e0c3278640503b747f164a2c17e0a08035` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 9 | `8acbc209b000e27563489d71092d9c1082f3e59cb9db3cb4814aa2f10a443303` | none |
| c5 | `authorization_check` | 9 | `8acbc209b000e27563489d71092d9c1082f3e59cb9db3cb4814aa2f10a443303` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `281f3b7e73c33a6e2156f8ffa46a36fce0f7e90ea72019e981299d32422f5a04` | `11974b34f0138b722b76e9064553f3e6173ccb670f835d0cb5732de2fd62c1c3` |
| c8 | `call` | 7 | `1305d093f20bac4e5d83512ac39efd94a50e70a2d847ce4b571764637829455a` | `72beabf988f9a4fad5c3825497d8bac94b3482ea513f96b17562376feb3a5119` |
| c9 | `call` | 2 | `4dd77dc48c8c6e7e3ea9d4fce5c9e8656821b724988b94c2714fb79e73bcc95b` | `224f5ad26cf63220bb86f2999202d13cbad07db9fc319973e1b2f584f47e8817` |
| c10 | `call` | 1 | `a8a0b138c8d19c7411b8103f55c833e0c3278640503b747f164a2c17e0a08035` | `4a6d77d9e84dbb0c857baf900f6177f6605d85effb046a2d25cc9b5dfad47931` |
| c11 | `plan` | 9 | `8acbc209b000e27563489d71092d9c1082f3e59cb9db3cb4814aa2f10a443303` | none |
| c12 | `call` | 1 | `a8a0b138c8d19c7411b8103f55c833e0c3278640503b747f164a2c17e0a08035` | `4a6d77d9e84dbb0c857baf900f6177f6605d85effb046a2d25cc9b5dfad47931`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 2 | `4dd77dc48c8c6e7e3ea9d4fce5c9e8656821b724988b94c2714fb79e73bcc95b` | `224f5ad26cf63220bb86f2999202d13cbad07db9fc319973e1b2f584f47e8817`\, `baff673ca9f6b506a7e64b7989b2c67f69c72c9c84017fba9fc651bdd53e9274` |
| c14 | `finding` | 2\, 3 | `4dd77dc48c8c6e7e3ea9d4fce5c9e8656821b724988b94c2714fb79e73bcc95b`\, `758ceaa0e3bf5c72b1e9566b3ff42638f26262d07072faeba40c9ac2e7775098` | `baff673ca9f6b506a7e64b7989b2c67f69c72c9c84017fba9fc651bdd53e9274` |
| c15 | `call` | 9 | `8acbc209b000e27563489d71092d9c1082f3e59cb9db3cb4814aa2f10a443303` | `61ac15ff3ef88a12d1b502087736a97eb373e6547890319aef0433129418e417` |
| c16 | `call` | 4\, 5\, 7 | `80bc9a793b5b6546830b4362f43dcb47cc60f8b74fb67511c7a8869cf32fec74`\, `281f3b7e73c33a6e2156f8ffa46a36fce0f7e90ea72019e981299d32422f5a04`\, `1305d093f20bac4e5d83512ac39efd94a50e70a2d847ce4b571764637829455a` | `11974b34f0138b722b76e9064553f3e6173ccb670f835d0cb5732de2fd62c1c3`\, `72beabf988f9a4fad5c3825497d8bac94b3482ea513f96b17562376feb3a5119` |
| c17 | `call` | 8\, 9 | `057b726eac91dd1befb72a4c43e3a3bcad0772295c556213c04fafcb743e73e4`\, `8acbc209b000e27563489d71092d9c1082f3e59cb9db3cb4814aa2f10a443303` | `61ac15ff3ef88a12d1b502087736a97eb373e6547890319aef0433129418e417` |
