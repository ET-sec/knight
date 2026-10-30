# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/1`\.

As of audit chain entry 33\, hash `02a5103dcc6ec87d2c400d5065c27ab6678648b709395ce02dd2ac1b04c74aca`\. That entry was written `2026-10-29T10:00:00.213000Z`\.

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
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48`\. <!--claim:c13-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 24\, written `2026-10-29T10:00:00.195000Z`\, judged on replay entry 9\: `all 3 replies met every criterion`\. <!--claim:c14-->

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
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\, request SHA\-256 `8132575e57a1ad64b639b1b51da6ed82a13bec18234e42d111b1cf49bd2ca986`\, evidence `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538`\. <!--claim:c15-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c15-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 26\, written `2026-10-29T10:00:00.199000Z`\, judged on replay entry 11\: `all 3 replies met every criterion`\. <!--claim:c16-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-47426900c8e81143691457d2`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/styles.css`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/styles.css`\, request SHA\-256 `fdbac51e2a54fbc81b952fe5eebf3e5b5a9965c86b2e8885479cb1d2e7ff4ea9`\, evidence `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3`\. <!--claim:c17-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c17-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 27\, written `2026-10-29T10:00:00.201000Z`\, judged on replay entry 13\: `all 3 replies met every criterion`\. <!--claim:c18-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-4a72dcbc505c2eedc6071191`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/robots.txt`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/robots.txt`\, request SHA\-256 `eea54eab04778e9239491a6342aa83232453e7184836eadb8b97bcec05a8c1c3`\, evidence `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6`\. <!--claim:c19-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c19-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 28\, written `2026-10-29T10:00:00.203000Z`\, judged on replay entry 15\: `all 3 replies met every criterion`\. <!--claim:c20-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9902535f468d328b1bd46f66`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\, request SHA\-256 `3802fb27c84465040385cdcf1784b644cae970693b72dc776b75c2c9c1894761`\, evidence `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9`\. <!--claim:c21-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c21-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 29\, written `2026-10-29T10:00:00.205000Z`\, judged on replay entry 17\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b409519ef0cee141b57b1316`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead`\. <!--claim:c23-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 30\, written `2026-10-29T10:00:00.207000Z`\, judged on replay entry 19\: `all 3 replies met every criterion`\. <!--claim:c24-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e119e400e68ea5ba2f9e5388`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\, request SHA\-256 `2b963ce961e4171d7aff156db43b2dd7e828ee6c12453a1fad7c6993ab03d7f9`\, evidence `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b`\. <!--claim:c25-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c25-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 32\, written `2026-10-29T10:00:00.211000Z`\, judged on replay entry 21\: `all 3 replies met every criterion`\. <!--claim:c26-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-eced6115b05184b3f7b87b18`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp`\, request SHA\-256 `3606ed202413843a7f85b7447e02fdfdeea5cf23b820829b32568f45c66f9374`\, evidence `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1`\. <!--claim:c27-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c27-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 33\, written `2026-10-29T10:00:00.213000Z`\, judged on replay entry 23\: `all 3 replies met every criterion`\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f0ceacf0966df9640c87281d`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead`\. <!--claim:c23-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 31\, written `2026-10-29T10:00:00.209000Z`\, judged on replay entry 19\: `all 3 replies met every criterion`\. <!--claim:c29-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-fd336b06541a3f8e5663f986`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48`\. <!--claim:c13-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 25\, written `2026-10-29T10:00:00.197000Z`\, judged on replay entry 9\: `all 3 replies met every criterion`\. <!--claim:c30-->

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

No stop or incident was recorded as of audit chain entry 33\.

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
- Run `s1`\, record `20261029T100000006000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c31-->
- Run `s2`\, record `20261029T100000013000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c32-->
- Run `z1`\, record `20261029T100000020000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000045000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c13-->
- Run `v1`\, record `20261029T100000066000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c15-->
- Run `v1`\, record `20261029T100000087000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c17-->
- Run `v1`\, record `20261029T100000108000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c19-->
- Run `v1`\, record `20261029T100000129000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c21-->
- Run `v1`\, record `20261029T100000150000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c23-->
- Run `v1`\, record `20261029T100000171000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c25-->
- Run `v1`\, record `20261029T100000192000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c27-->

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
| c1 | `call` | 2\, 4\, 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `516948430941466ef31304e612786ba70f0f23799152520ec8f3986d7fdfd597`\, `990f7dbf856f2c082dbcc6b36088c0f1329a49ff84f0a28011cff52ada575032`\, `37223fdad94dd1e94100e5f4d3ee8f15f56879a321debda3b98ce4d56703031f`\, `e78d910434f6d2ac95e10d6ec14d60deaa97ff17dd5fd9763ac587674c821982`\, `e5150f3bdd60362026c8e70ccd2d4c4178be7f6622d628c068ab5c48b4b5d31a`\, `fc7931087fe00d3035acace0bd3a5f69a0fe267c70048ef7b24020f7d0e10e0b`\, `180019e7973be6f343d8684a296e63db98c1c12850bf9ecbf5229bf9f6b56346`\, `fa01251e118473fb1453bb587ce1ae52cc412a227e8574e9e89cef8098f50877`\, `8718ee4f1cbc955ceca38738f94768d95e6f0746480c79e359585de7929beb50`\, `7b068135ea3f2e0eee270b47a22086233fb29663eba11b90268abdb8ebd85753`\, `e18a6deadd4a8997cfe4c66f90cb1c826b35bd614e7b5212a7a5c71c1a2f3f87` | `9249faff1816c4717cf3a5798e48833d29f55776635c6b6bdfa2fad945bafb48`\, `a434f12d6d686e64476478e9c8e5a35f75a071d0a68cd4417e6518b2492780c9`\, `d5741879650262a1a40e455175bb46a80121651190ee58026654e8c7ad45dba8`\, `aa667917d52cf75cca83d2384b3e858dde9c8ffbe56221c3441d05d2ff4726b7`\, `d970ab2cbdd71d7feffd99fca6b2335263741c9ea2bf715df4e9509d949a1be8`\, `c757af9ec60831665a28e0cb7b4f77438f7da3e610fbb40c27bb249c66a3d017`\, `d6c97346e468f86fe54a476b355ad0146319ef49af59faf8935ce71eb4e3a7ea`\, `53a06b50db5c24cf41ba3c0d4353ac326eb7b748f5edc06bc8c58d507d33e711`\, `83815c013d1bc7a98c881f3bdd4fe44e076fbc8d75a97aa6c785386bb7a7383d`\, `51e8c5e1eb43e4d23ec392fe123daadc796e1d9b2c45f2455989103bceb6c9a1`\, `43af9808401467b2d50ee53c500b9a4fd71bc49897bc43058fd15fd9179ebead` |
| c2 | `finding` | 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32\, 33 | `37223fdad94dd1e94100e5f4d3ee8f15f56879a321debda3b98ce4d56703031f`\, `e78d910434f6d2ac95e10d6ec14d60deaa97ff17dd5fd9763ac587674c821982`\, `e5150f3bdd60362026c8e70ccd2d4c4178be7f6622d628c068ab5c48b4b5d31a`\, `fc7931087fe00d3035acace0bd3a5f69a0fe267c70048ef7b24020f7d0e10e0b`\, `180019e7973be6f343d8684a296e63db98c1c12850bf9ecbf5229bf9f6b56346`\, `fa01251e118473fb1453bb587ce1ae52cc412a227e8574e9e89cef8098f50877`\, `8718ee4f1cbc955ceca38738f94768d95e6f0746480c79e359585de7929beb50`\, `7b068135ea3f2e0eee270b47a22086233fb29663eba11b90268abdb8ebd85753`\, `e18a6deadd4a8997cfe4c66f90cb1c826b35bd614e7b5212a7a5c71c1a2f3f87`\, `a8ab9a470d0d84311e68f37dc7332f9c7d2166b498405d0af7dca1de73603ed7`\, `03b75e5b68a0068bb8a6442524e397f2d553e0e59e74ebdd7e927ee98b1aec21`\, `1e8948663f4bdff5f779e3965857edd7f598e14e711f3f4ac2a94bcc7b25be7a`\, `6608cf730655f8a57dc492ade285368f10cdfb44a4501f66f09f99b76c0674c0`\, `472c8004e9da653cc39ee4f1822870d62e21ccc326a0bbbe6da1e497d738f4a5`\, `009c2dfb4c0b92f2a8f6fa0f63b8e2b24eae00782ce29d33cc0b0eaa5ea7bd33`\, `57e94387f5fd8c96c3308aa6600a038008f3dcbfaa2b61f39ba1bb38f9e1d6f5`\, `bb542796e32a8c8b23016a40777761f11b60ca501e57400505e067cd54e8d2bd`\, `a7b9c35e38d8e4833c1bfd2d650c7d686fc1a9dabc1b90d9141d19a370b7f372`\, `02a5103dcc6ec87d2c400d5065c27ab6678648b709395ce02dd2ac1b04c74aca` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 6 | `37223fdad94dd1e94100e5f4d3ee8f15f56879a321debda3b98ce4d56703031f` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 33 | `02a5103dcc6ec87d2c400d5065c27ab6678648b709395ce02dd2ac1b04c74aca` | none |
| c5 | `authorization_check` | 33 | `02a5103dcc6ec87d2c400d5065c27ab6678648b709395ce02dd2ac1b04c74aca` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 4 | `990f7dbf856f2c082dbcc6b36088c0f1329a49ff84f0a28011cff52ada575032` | `a434f12d6d686e64476478e9c8e5a35f75a071d0a68cd4417e6518b2492780c9` |
| c8 | `call` | 2 | `516948430941466ef31304e612786ba70f0f23799152520ec8f3986d7fdfd597` | `9249faff1816c4717cf3a5798e48833d29f55776635c6b6bdfa2fad945bafb48` |
| c9 | `call` | 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `e78d910434f6d2ac95e10d6ec14d60deaa97ff17dd5fd9763ac587674c821982`\, `e5150f3bdd60362026c8e70ccd2d4c4178be7f6622d628c068ab5c48b4b5d31a`\, `fc7931087fe00d3035acace0bd3a5f69a0fe267c70048ef7b24020f7d0e10e0b`\, `180019e7973be6f343d8684a296e63db98c1c12850bf9ecbf5229bf9f6b56346`\, `fa01251e118473fb1453bb587ce1ae52cc412a227e8574e9e89cef8098f50877`\, `8718ee4f1cbc955ceca38738f94768d95e6f0746480c79e359585de7929beb50`\, `7b068135ea3f2e0eee270b47a22086233fb29663eba11b90268abdb8ebd85753`\, `e18a6deadd4a8997cfe4c66f90cb1c826b35bd614e7b5212a7a5c71c1a2f3f87` | `aa667917d52cf75cca83d2384b3e858dde9c8ffbe56221c3441d05d2ff4726b7`\, `d970ab2cbdd71d7feffd99fca6b2335263741c9ea2bf715df4e9509d949a1be8`\, `c757af9ec60831665a28e0cb7b4f77438f7da3e610fbb40c27bb249c66a3d017`\, `d6c97346e468f86fe54a476b355ad0146319ef49af59faf8935ce71eb4e3a7ea`\, `53a06b50db5c24cf41ba3c0d4353ac326eb7b748f5edc06bc8c58d507d33e711`\, `83815c013d1bc7a98c881f3bdd4fe44e076fbc8d75a97aa6c785386bb7a7383d`\, `51e8c5e1eb43e4d23ec392fe123daadc796e1d9b2c45f2455989103bceb6c9a1`\, `43af9808401467b2d50ee53c500b9a4fd71bc49897bc43058fd15fd9179ebead` |
| c10 | `call` | 6 | `37223fdad94dd1e94100e5f4d3ee8f15f56879a321debda3b98ce4d56703031f` | `d5741879650262a1a40e455175bb46a80121651190ee58026654e8c7ad45dba8` |
| c11 | `plan` | 33 | `02a5103dcc6ec87d2c400d5065c27ab6678648b709395ce02dd2ac1b04c74aca` | none |
| c12 | `call` | 6 | `37223fdad94dd1e94100e5f4d3ee8f15f56879a321debda3b98ce4d56703031f` | `d5741879650262a1a40e455175bb46a80121651190ee58026654e8c7ad45dba8`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 9 | `e78d910434f6d2ac95e10d6ec14d60deaa97ff17dd5fd9763ac587674c821982` | `aa667917d52cf75cca83d2384b3e858dde9c8ffbe56221c3441d05d2ff4726b7`\, `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c14 | `finding` | 9\, 24 | `e78d910434f6d2ac95e10d6ec14d60deaa97ff17dd5fd9763ac587674c821982`\, `a8ab9a470d0d84311e68f37dc7332f9c7d2166b498405d0af7dca1de73603ed7` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c15 | `call` | 11 | `e5150f3bdd60362026c8e70ccd2d4c4178be7f6622d628c068ab5c48b4b5d31a` | `d970ab2cbdd71d7feffd99fca6b2335263741c9ea2bf715df4e9509d949a1be8`\, `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c16 | `finding` | 11\, 26 | `e5150f3bdd60362026c8e70ccd2d4c4178be7f6622d628c068ab5c48b4b5d31a`\, `1e8948663f4bdff5f779e3965857edd7f598e14e711f3f4ac2a94bcc7b25be7a` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c17 | `call` | 13 | `fc7931087fe00d3035acace0bd3a5f69a0fe267c70048ef7b24020f7d0e10e0b` | `c757af9ec60831665a28e0cb7b4f77438f7da3e610fbb40c27bb249c66a3d017`\, `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c18 | `finding` | 13\, 27 | `fc7931087fe00d3035acace0bd3a5f69a0fe267c70048ef7b24020f7d0e10e0b`\, `6608cf730655f8a57dc492ade285368f10cdfb44a4501f66f09f99b76c0674c0` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c19 | `call` | 15 | `180019e7973be6f343d8684a296e63db98c1c12850bf9ecbf5229bf9f6b56346` | `d6c97346e468f86fe54a476b355ad0146319ef49af59faf8935ce71eb4e3a7ea`\, `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c20 | `finding` | 15\, 28 | `180019e7973be6f343d8684a296e63db98c1c12850bf9ecbf5229bf9f6b56346`\, `472c8004e9da653cc39ee4f1822870d62e21ccc326a0bbbe6da1e497d738f4a5` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c21 | `call` | 17 | `fa01251e118473fb1453bb587ce1ae52cc412a227e8574e9e89cef8098f50877` | `53a06b50db5c24cf41ba3c0d4353ac326eb7b748f5edc06bc8c58d507d33e711`\, `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c22 | `finding` | 17\, 29 | `fa01251e118473fb1453bb587ce1ae52cc412a227e8574e9e89cef8098f50877`\, `009c2dfb4c0b92f2a8f6fa0f63b8e2b24eae00782ce29d33cc0b0eaa5ea7bd33` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c23 | `call` | 19 | `8718ee4f1cbc955ceca38738f94768d95e6f0746480c79e359585de7929beb50` | `83815c013d1bc7a98c881f3bdd4fe44e076fbc8d75a97aa6c785386bb7a7383d`\, `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c24 | `finding` | 19\, 30 | `8718ee4f1cbc955ceca38738f94768d95e6f0746480c79e359585de7929beb50`\, `57e94387f5fd8c96c3308aa6600a038008f3dcbfaa2b61f39ba1bb38f9e1d6f5` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c25 | `call` | 21 | `7b068135ea3f2e0eee270b47a22086233fb29663eba11b90268abdb8ebd85753` | `51e8c5e1eb43e4d23ec392fe123daadc796e1d9b2c45f2455989103bceb6c9a1`\, `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c26 | `finding` | 21\, 32 | `7b068135ea3f2e0eee270b47a22086233fb29663eba11b90268abdb8ebd85753`\, `a7b9c35e38d8e4833c1bfd2d650c7d686fc1a9dabc1b90d9141d19a370b7f372` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c27 | `call` | 23 | `e18a6deadd4a8997cfe4c66f90cb1c826b35bd614e7b5212a7a5c71c1a2f3f87` | `43af9808401467b2d50ee53c500b9a4fd71bc49897bc43058fd15fd9179ebead`\, `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c28 | `finding` | 23\, 33 | `e18a6deadd4a8997cfe4c66f90cb1c826b35bd614e7b5212a7a5c71c1a2f3f87`\, `02a5103dcc6ec87d2c400d5065c27ab6678648b709395ce02dd2ac1b04c74aca` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 19\, 31 | `8718ee4f1cbc955ceca38738f94768d95e6f0746480c79e359585de7929beb50`\, `bb542796e32a8c8b23016a40777761f11b60ca501e57400505e067cd54e8d2bd` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 9\, 25 | `e78d910434f6d2ac95e10d6ec14d60deaa97ff17dd5fd9763ac587674c821982`\, `03b75e5b68a0068bb8a6442524e397f2d553e0e59e74ebdd7e927ee98b1aec21` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c31 | `call` | 2 | `516948430941466ef31304e612786ba70f0f23799152520ec8f3986d7fdfd597` | `9249faff1816c4717cf3a5798e48833d29f55776635c6b6bdfa2fad945bafb48`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c32 | `call` | 4 | `990f7dbf856f2c082dbcc6b36088c0f1329a49ff84f0a28011cff52ada575032` | `a434f12d6d686e64476478e9c8e5a35f75a071d0a68cd4417e6518b2492780c9`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
