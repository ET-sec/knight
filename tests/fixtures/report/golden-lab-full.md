# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/1`\.

As of audit chain entry 32\, hash `2d305a95543da0ea766da7f08c8814b864e70b7cf1ed88ef0ae78338480d590a`\. That entry was written `2026-10-29T10:00:00.163000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 11\, on 1 target\. <!--claim:c1-->
- Verified findings\: 10\. <!--claim:c2-->
- Candidate findings no second tool has reproduced\: 5\. <!--claim:c3-->
- OSINT facts records\: 0\. <!--claim:c4-->
- Checks of the owner\'s proof\: 0\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->
- Target in scope\: `juice-shop.lab.test`\. <!--claim:c6-->

## 3\. Methodology

- Lane `scout`\, tool `naabu`\, profile (empty)\: 1 finished call\. <!--claim:c7-->
- Lane `scout`\, tool `nmap`\, profile (empty)\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `request`\: 8 finished calls\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Tool `naabu` ran from image `knight-naabu:test`\. <!--claim:c7-->
- Tool `nmap` ran from image `knight-nmap:test`\. <!--claim:c8-->
- Tool `replay` ran from image `knight-replay:test`\. <!--claim:c9-->
- Tool `zap` ran from image `knight-zap:test`\. <!--claim:c10-->
- Approval basis `none`\: 11 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-0e6e1e0e138feb62a11c7b8b`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48`\. <!--claim:c13-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 23\, written `2026-10-29T10:00:00.145000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c14-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The application holds no payment data, so the tester keeps the scanner's medium.
```

### Finding `F-18a7fa47f61899eb2cb6f20f`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\, request SHA\-256 `8132575e57a1ad64b639b1b51da6ed82a13bec18234e42d111b1cf49bd2ca986`\, evidence `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538`\. <!--claim:c15-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c15-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 25\, written `2026-10-29T10:00:00.149000Z`\, judged on replay entry 10\: `all 3 replies met every criterion`\. <!--claim:c16-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-47426900c8e81143691457d2`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/styles.css`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/styles.css`\, request SHA\-256 `fdbac51e2a54fbc81b952fe5eebf3e5b5a9965c86b2e8885479cb1d2e7ff4ea9`\, evidence `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3`\. <!--claim:c17-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c17-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 26\, written `2026-10-29T10:00:00.151000Z`\, judged on replay entry 12\: `all 3 replies met every criterion`\. <!--claim:c18-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-4a72dcbc505c2eedc6071191`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/robots.txt`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/robots.txt`\, request SHA\-256 `eea54eab04778e9239491a6342aa83232453e7184836eadb8b97bcec05a8c1c3`\, evidence `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6`\. <!--claim:c19-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c19-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 27\, written `2026-10-29T10:00:00.153000Z`\, judged on replay entry 14\: `all 3 replies met every criterion`\. <!--claim:c20-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9902535f468d328b1bd46f66`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\, request SHA\-256 `3802fb27c84465040385cdcf1784b644cae970693b72dc776b75c2c9c1894761`\, evidence `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9`\. <!--claim:c21-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c21-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 28\, written `2026-10-29T10:00:00.155000Z`\, judged on replay entry 16\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b409519ef0cee141b57b1316`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead`\. <!--claim:c23-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 29\, written `2026-10-29T10:00:00.157000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c24-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e119e400e68ea5ba2f9e5388`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\, request SHA\-256 `2b963ce961e4171d7aff156db43b2dd7e828ee6c12453a1fad7c6993ab03d7f9`\, evidence `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b`\. <!--claim:c25-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c25-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 31\, written `2026-10-29T10:00:00.161000Z`\, judged on replay entry 20\: `all 3 replies met every criterion`\. <!--claim:c26-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-eced6115b05184b3f7b87b18`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp`\, request SHA\-256 `3606ed202413843a7f85b7447e02fdfdeea5cf23b820829b32568f45c66f9374`\, evidence `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1`\. <!--claim:c27-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c27-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 32\, written `2026-10-29T10:00:00.163000Z`\, judged on replay entry 22\: `all 3 replies met every criterion`\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f0ceacf0966df9640c87281d`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead`\. <!--claim:c23-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 30\, written `2026-10-29T10:00:00.159000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c29-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-fd336b06541a3f8e5663f986`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000010000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48`\. <!--claim:c13-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 24\, written `2026-10-29T10:00:00.147000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c30-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-36f3ce4c4444990329784a35`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-4c844c89cab4ded0794d14d6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-6466746b480c213b3e69f98b`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-96c0fe7f4fda4c24378f358e`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-ab01e18eb0b82ce40fdff9a6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->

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

No stop or incident was recorded as of audit chain entry 32\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: recon\, scan\, verify\. <!--claim:c1-->
- Tool `naabu`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c7-->
- Tool `nmap`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `request`\: risk class verify\, 8 runs\. <!--claim:c9-->
- Tool `zap`\, profile `baseline`\: risk class scan\, 1 run\. <!--claim:c10-->

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Candidate `F-36f3ce4c4444990329784a35`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-4c844c89cab4ded0794d14d6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-6466746b480c213b3e69f98b`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-96c0fe7f4fda4c24378f358e`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-ab01e18eb0b82ce40fdff9a6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Run `s1`\, record `20261029T100000002000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c31-->
- Run `s2`\, record `20261029T100000006000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c32-->
- Run `z1`\, record `20261029T100000010000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000030000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c13-->
- Run `v1`\, record `20261029T100000046000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c15-->
- Run `v1`\, record `20261029T100000062000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c17-->
- Run `v1`\, record `20261029T100000078000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c19-->
- Run `v1`\, record `20261029T100000094000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c21-->
- Run `v1`\, record `20261029T100000110000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c23-->
- Run `v1`\, record `20261029T100000126000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c25-->
- Run `v1`\, record `20261029T100000142000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c27-->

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
| c1 | `call` | 1\, 3\, 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `73907159fa4f66d408bfd94057f7d62e0b4fe3bf8eb299ffba16045a7703a20d`\, `54a97710f5a2cc112bb6933277b670a7e314409bd894fd05385af93cc8f58246`\, `d63bafca532b639fc00dbb5ab02ddec3e6ff1cafeff7aef688bfaf8172bc1b03`\, `9756d0112629d03fe4be7410714400f9de26ddbb88f51c1d230fa62ecae29fea`\, `453d1785bbe6d7a26bc9985351b962d9f32e61c0852c52888f6d7fd2321bbd2a`\, `10beaf85d2930330bcaaee4da3ed2bccd455f47b5257c3e7a8a567fd71c6daa7`\, `ae4f7a82ec21fb62e17cc34ac8a0ab719ea670fddd06a163e83defb3ffe997ae`\, `b838fa5ece65fe68c792c1369f0dcbc08dc21c5de3f16fb3fb16c9ae67b773fa`\, `3b1d8d720e26d0b989e5fcf298bedfc4338c8ac70efa3a8aca4247ad40f3a08f`\, `be61751daa85af74fefea0cfcd142b563a5a4d39d9639aa4ea49432ff0b3eacc`\, `c3620dd89b99af311aca992dfe80b5c817e546414504ba36e3d302f6f35fe1d1` | `36d8617129303ad6457513987560f41e01e99f7f7b2f75a42b27008413ff8fb9`\, `ea01963090ea1e029a42c19fa3008d028b99e1ae9726ca0163e4fd6e2a9e96bf`\, `2fa4be1342a45700dbbb8070770c45aee8a9ec6900ba86e2f452a453df0da767`\, `e6aef6ece383ada5eb4d02c61466f6d1dfef9d6a0161b8bb8b2658eeefe3df9e`\, `30ced56251b04209f83349d27adca9e619d2861452c796c859e0cc084b83d21b`\, `2ec999a2440baf016da392b24fdc36d968445f38b013b15e71caaa59b1e85899`\, `dc296807caab1966086a8af5fb8433f6b1c11421ad03aeb0777987567ed7a42e`\, `9642760e398c19c025fb93b7800f52b0ae21e2c5bce8dec8df9c1f9aca31be66`\, `6bf601a6cf19547bbb3c9f10a8d561e066acb8e8b120cff0e35642444b004b72`\, `959841dc9fc2ca3a72a0c4a5ffec0cd20639a98ced0fc494b035f0f6be38c7a5`\, `556d8fdce74e94d0c76d6ab5fdcbed3f47ffa8e610b752f0c34926c4396d058b` |
| c2 | `finding` | 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32 | `d63bafca532b639fc00dbb5ab02ddec3e6ff1cafeff7aef688bfaf8172bc1b03`\, `9756d0112629d03fe4be7410714400f9de26ddbb88f51c1d230fa62ecae29fea`\, `453d1785bbe6d7a26bc9985351b962d9f32e61c0852c52888f6d7fd2321bbd2a`\, `10beaf85d2930330bcaaee4da3ed2bccd455f47b5257c3e7a8a567fd71c6daa7`\, `ae4f7a82ec21fb62e17cc34ac8a0ab719ea670fddd06a163e83defb3ffe997ae`\, `b838fa5ece65fe68c792c1369f0dcbc08dc21c5de3f16fb3fb16c9ae67b773fa`\, `3b1d8d720e26d0b989e5fcf298bedfc4338c8ac70efa3a8aca4247ad40f3a08f`\, `be61751daa85af74fefea0cfcd142b563a5a4d39d9639aa4ea49432ff0b3eacc`\, `c3620dd89b99af311aca992dfe80b5c817e546414504ba36e3d302f6f35fe1d1`\, `9e41fed4045c1503815df6e2b3728af707c90dc3be05a43d5490b2dfed8090f0`\, `94d399c77bb0aa2e5db0c0514befc8d50c4bb6d6b99b7af18f7ee9461f9061fc`\, `19b4c36b2e67666bea56264e8aeb79a2cff0188862ccdc4d8241207bb8c6632c`\, `5ce5d07efb098e2f7cac259128efff2d1981d4ecbdd298842f9d4ac0b31ff4ea`\, `d176c7fb6d54144d03813620d7bb22c7b6475ac3a45fc0f84b2e54fbec5c2c4e`\, `b04676f480848f951170d6d5cf5541c457767e9b133abf10e4b29e11ee516405`\, `b6415bf3e7f8d6338aadc9c586f91ca937632ed9b03e63eb2135e7e07630e52b`\, `9853a371adc455ed88dc7753738980776d3347d804805852027104cf6afbe090`\, `421966154b9344a4eba93e2320688622265585c17c7eb03faaf31b466e8396a9`\, `2d305a95543da0ea766da7f08c8814b864e70b7cf1ed88ef0ae78338480d590a` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 5 | `d63bafca532b639fc00dbb5ab02ddec3e6ff1cafeff7aef688bfaf8172bc1b03` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 32 | `2d305a95543da0ea766da7f08c8814b864e70b7cf1ed88ef0ae78338480d590a` | none |
| c5 | `authorization_check` | 32 | `2d305a95543da0ea766da7f08c8814b864e70b7cf1ed88ef0ae78338480d590a` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 3 | `54a97710f5a2cc112bb6933277b670a7e314409bd894fd05385af93cc8f58246` | `ea01963090ea1e029a42c19fa3008d028b99e1ae9726ca0163e4fd6e2a9e96bf` |
| c8 | `call` | 1 | `73907159fa4f66d408bfd94057f7d62e0b4fe3bf8eb299ffba16045a7703a20d` | `36d8617129303ad6457513987560f41e01e99f7f7b2f75a42b27008413ff8fb9` |
| c9 | `call` | 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `9756d0112629d03fe4be7410714400f9de26ddbb88f51c1d230fa62ecae29fea`\, `453d1785bbe6d7a26bc9985351b962d9f32e61c0852c52888f6d7fd2321bbd2a`\, `10beaf85d2930330bcaaee4da3ed2bccd455f47b5257c3e7a8a567fd71c6daa7`\, `ae4f7a82ec21fb62e17cc34ac8a0ab719ea670fddd06a163e83defb3ffe997ae`\, `b838fa5ece65fe68c792c1369f0dcbc08dc21c5de3f16fb3fb16c9ae67b773fa`\, `3b1d8d720e26d0b989e5fcf298bedfc4338c8ac70efa3a8aca4247ad40f3a08f`\, `be61751daa85af74fefea0cfcd142b563a5a4d39d9639aa4ea49432ff0b3eacc`\, `c3620dd89b99af311aca992dfe80b5c817e546414504ba36e3d302f6f35fe1d1` | `e6aef6ece383ada5eb4d02c61466f6d1dfef9d6a0161b8bb8b2658eeefe3df9e`\, `30ced56251b04209f83349d27adca9e619d2861452c796c859e0cc084b83d21b`\, `2ec999a2440baf016da392b24fdc36d968445f38b013b15e71caaa59b1e85899`\, `dc296807caab1966086a8af5fb8433f6b1c11421ad03aeb0777987567ed7a42e`\, `9642760e398c19c025fb93b7800f52b0ae21e2c5bce8dec8df9c1f9aca31be66`\, `6bf601a6cf19547bbb3c9f10a8d561e066acb8e8b120cff0e35642444b004b72`\, `959841dc9fc2ca3a72a0c4a5ffec0cd20639a98ced0fc494b035f0f6be38c7a5`\, `556d8fdce74e94d0c76d6ab5fdcbed3f47ffa8e610b752f0c34926c4396d058b` |
| c10 | `call` | 5 | `d63bafca532b639fc00dbb5ab02ddec3e6ff1cafeff7aef688bfaf8172bc1b03` | `2fa4be1342a45700dbbb8070770c45aee8a9ec6900ba86e2f452a453df0da767` |
| c11 | `plan` | 32 | `2d305a95543da0ea766da7f08c8814b864e70b7cf1ed88ef0ae78338480d590a` | none |
| c12 | `call` | 5 | `d63bafca532b639fc00dbb5ab02ddec3e6ff1cafeff7aef688bfaf8172bc1b03` | `2fa4be1342a45700dbbb8070770c45aee8a9ec6900ba86e2f452a453df0da767`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 8 | `9756d0112629d03fe4be7410714400f9de26ddbb88f51c1d230fa62ecae29fea` | `e6aef6ece383ada5eb4d02c61466f6d1dfef9d6a0161b8bb8b2658eeefe3df9e`\, `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c14 | `finding` | 8\, 23 | `9756d0112629d03fe4be7410714400f9de26ddbb88f51c1d230fa62ecae29fea`\, `9e41fed4045c1503815df6e2b3728af707c90dc3be05a43d5490b2dfed8090f0` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c15 | `call` | 10 | `453d1785bbe6d7a26bc9985351b962d9f32e61c0852c52888f6d7fd2321bbd2a` | `30ced56251b04209f83349d27adca9e619d2861452c796c859e0cc084b83d21b`\, `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c16 | `finding` | 10\, 25 | `453d1785bbe6d7a26bc9985351b962d9f32e61c0852c52888f6d7fd2321bbd2a`\, `19b4c36b2e67666bea56264e8aeb79a2cff0188862ccdc4d8241207bb8c6632c` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c17 | `call` | 12 | `10beaf85d2930330bcaaee4da3ed2bccd455f47b5257c3e7a8a567fd71c6daa7` | `2ec999a2440baf016da392b24fdc36d968445f38b013b15e71caaa59b1e85899`\, `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c18 | `finding` | 12\, 26 | `10beaf85d2930330bcaaee4da3ed2bccd455f47b5257c3e7a8a567fd71c6daa7`\, `5ce5d07efb098e2f7cac259128efff2d1981d4ecbdd298842f9d4ac0b31ff4ea` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c19 | `call` | 14 | `ae4f7a82ec21fb62e17cc34ac8a0ab719ea670fddd06a163e83defb3ffe997ae` | `dc296807caab1966086a8af5fb8433f6b1c11421ad03aeb0777987567ed7a42e`\, `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c20 | `finding` | 14\, 27 | `ae4f7a82ec21fb62e17cc34ac8a0ab719ea670fddd06a163e83defb3ffe997ae`\, `d176c7fb6d54144d03813620d7bb22c7b6475ac3a45fc0f84b2e54fbec5c2c4e` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c21 | `call` | 16 | `b838fa5ece65fe68c792c1369f0dcbc08dc21c5de3f16fb3fb16c9ae67b773fa` | `9642760e398c19c025fb93b7800f52b0ae21e2c5bce8dec8df9c1f9aca31be66`\, `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c22 | `finding` | 16\, 28 | `b838fa5ece65fe68c792c1369f0dcbc08dc21c5de3f16fb3fb16c9ae67b773fa`\, `b04676f480848f951170d6d5cf5541c457767e9b133abf10e4b29e11ee516405` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c23 | `call` | 18 | `3b1d8d720e26d0b989e5fcf298bedfc4338c8ac70efa3a8aca4247ad40f3a08f` | `6bf601a6cf19547bbb3c9f10a8d561e066acb8e8b120cff0e35642444b004b72`\, `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c24 | `finding` | 18\, 29 | `3b1d8d720e26d0b989e5fcf298bedfc4338c8ac70efa3a8aca4247ad40f3a08f`\, `b6415bf3e7f8d6338aadc9c586f91ca937632ed9b03e63eb2135e7e07630e52b` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c25 | `call` | 20 | `be61751daa85af74fefea0cfcd142b563a5a4d39d9639aa4ea49432ff0b3eacc` | `959841dc9fc2ca3a72a0c4a5ffec0cd20639a98ced0fc494b035f0f6be38c7a5`\, `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c26 | `finding` | 20\, 31 | `be61751daa85af74fefea0cfcd142b563a5a4d39d9639aa4ea49432ff0b3eacc`\, `421966154b9344a4eba93e2320688622265585c17c7eb03faaf31b466e8396a9` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c27 | `call` | 22 | `c3620dd89b99af311aca992dfe80b5c817e546414504ba36e3d302f6f35fe1d1` | `556d8fdce74e94d0c76d6ab5fdcbed3f47ffa8e610b752f0c34926c4396d058b`\, `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c28 | `finding` | 22\, 32 | `c3620dd89b99af311aca992dfe80b5c817e546414504ba36e3d302f6f35fe1d1`\, `2d305a95543da0ea766da7f08c8814b864e70b7cf1ed88ef0ae78338480d590a` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 18\, 30 | `3b1d8d720e26d0b989e5fcf298bedfc4338c8ac70efa3a8aca4247ad40f3a08f`\, `9853a371adc455ed88dc7753738980776d3347d804805852027104cf6afbe090` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 8\, 24 | `9756d0112629d03fe4be7410714400f9de26ddbb88f51c1d230fa62ecae29fea`\, `94d399c77bb0aa2e5db0c0514befc8d50c4bb6d6b99b7af18f7ee9461f9061fc` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c31 | `call` | 1 | `73907159fa4f66d408bfd94057f7d62e0b4fe3bf8eb299ffba16045a7703a20d` | `36d8617129303ad6457513987560f41e01e99f7f7b2f75a42b27008413ff8fb9`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c32 | `call` | 3 | `54a97710f5a2cc112bb6933277b670a7e314409bd894fd05385af93cc8f58246` | `ea01963090ea1e029a42c19fa3008d028b99e1ae9726ca0163e4fd6e2a9e96bf`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
