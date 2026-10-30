# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/1`\.

As of audit chain entry 32\, hash `8074708058eff5718c86a9e205fe17e1f45160981d826ab516f2dd0f5e821a5c`\. That entry was written `2026-10-29T10:00:00.212000Z`\.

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
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48`\. <!--claim:c13-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 23\, written `2026-10-29T10:00:00.194000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c14-->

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
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\, request SHA\-256 `8132575e57a1ad64b639b1b51da6ed82a13bec18234e42d111b1cf49bd2ca986`\, evidence `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538`\. <!--claim:c15-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c15-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 25\, written `2026-10-29T10:00:00.198000Z`\, judged on replay entry 10\: `all 3 replies met every criterion`\. <!--claim:c16-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-47426900c8e81143691457d2`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/styles.css`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/styles.css`\, request SHA\-256 `fdbac51e2a54fbc81b952fe5eebf3e5b5a9965c86b2e8885479cb1d2e7ff4ea9`\, evidence `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3`\. <!--claim:c17-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c17-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 26\, written `2026-10-29T10:00:00.200000Z`\, judged on replay entry 12\: `all 3 replies met every criterion`\. <!--claim:c18-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-4a72dcbc505c2eedc6071191`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/robots.txt`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/robots.txt`\, request SHA\-256 `eea54eab04778e9239491a6342aa83232453e7184836eadb8b97bcec05a8c1c3`\, evidence `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6`\. <!--claim:c19-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c19-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 27\, written `2026-10-29T10:00:00.202000Z`\, judged on replay entry 14\: `all 3 replies met every criterion`\. <!--claim:c20-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9902535f468d328b1bd46f66`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\, request SHA\-256 `3802fb27c84465040385cdcf1784b644cae970693b72dc776b75c2c9c1894761`\, evidence `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9`\. <!--claim:c21-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c21-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 28\, written `2026-10-29T10:00:00.204000Z`\, judged on replay entry 16\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b409519ef0cee141b57b1316`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead`\. <!--claim:c23-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 29\, written `2026-10-29T10:00:00.206000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c24-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e119e400e68ea5ba2f9e5388`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\, request SHA\-256 `2b963ce961e4171d7aff156db43b2dd7e828ee6c12453a1fad7c6993ab03d7f9`\, evidence `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b`\. <!--claim:c25-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c25-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 31\, written `2026-10-29T10:00:00.210000Z`\, judged on replay entry 20\: `all 3 replies met every criterion`\. <!--claim:c26-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-eced6115b05184b3f7b87b18`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp`\, request SHA\-256 `3606ed202413843a7f85b7447e02fdfdeea5cf23b820829b32568f45c66f9374`\, evidence `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1`\. <!--claim:c27-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c27-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 32\, written `2026-10-29T10:00:00.212000Z`\, judged on replay entry 22\: `all 3 replies met every criterion`\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f0ceacf0966df9640c87281d`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead`\. <!--claim:c23-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 30\, written `2026-10-29T10:00:00.208000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c29-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-fd336b06541a3f8e5663f986`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48`\. <!--claim:c13-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 24\, written `2026-10-29T10:00:00.196000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c30-->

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
- Run `s1`\, record `20261029T100000005000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c31-->
- Run `s2`\, record `20261029T100000012000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c32-->
- Run `z1`\, record `20261029T100000019000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000044000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c13-->
- Run `v1`\, record `20261029T100000065000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c15-->
- Run `v1`\, record `20261029T100000086000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c17-->
- Run `v1`\, record `20261029T100000107000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c19-->
- Run `v1`\, record `20261029T100000128000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c21-->
- Run `v1`\, record `20261029T100000149000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c23-->
- Run `v1`\, record `20261029T100000170000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c25-->
- Run `v1`\, record `20261029T100000191000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 3 replies\. <!--claim:c27-->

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
| c1 | `call` | 1\, 3\, 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `68d75df469937859974d63569f3436b266a52934c071368723595581499df4f2`\, `b28d4292ff93862b2c68f0feff6e950624fc785aa47e05a2f730fe13f08f1075`\, `f49c9cdccc7d95a8cd1afd0770fe15c952ac44acd56ad6cac8054d3b7796efab`\, `358dce1ab7723342cbbd533121d0e25dd99e2f74e5b287ca5a4ba95f9fce62e0`\, `28b31c8a2a1d236b9f616f8048bd27810e3b729d7da3234161326ccbc65bec1f`\, `4096a599f990051bdbadcf8e401815de9533125f930e3598018711f6a0ed0e3e`\, `acc8229f2cf3964b1305c8b81aaedd77f05a1094d263583a7bdbdf4b498ffacd`\, `da73127e68f4143dcb3d496e8b57f552258d5e4a6d3ef1277ca378b99b46a92f`\, `6ad214ed445d39fc198ee093e602508035ff66dc8208e908f569ae7a8010d722`\, `66f512f2a0f070ec2f94215aeb7561ce7a81a89ae3e351664b39b0b567cc35a5`\, `24d21f300a7c1fdc5cb15eccf0de6d97cbfd9f782b79406fe3775e777a8cadbc` | `eaec6fcfb2c0a9de708dca71acd27e577628bcb0559eb579cc5ac87751d14679`\, `0d9992156d486bd00194975d123871e0fab1d27e839306afe4d8e9ef88421b03`\, `3c7211ed7035292171f05c274f45e00ed7676cb289f71cbed354c4d6f3067af7`\, `125d7523d55c1fe58804c6cb6475c2579caf5aae134c69cb8de0e01a750a4e25`\, `2e9a776ac0239a9b2b7c364b90e4c05d6cb0b2c6da97e0264331a7a76da4e697`\, `25a5676ef8567358eb55d9bc221e8121ed4438d08ad3f778897175a6fa0c1c1d`\, `5ddbdacb168205dfd9900f650a8fe4ba46ffa13f751be538aae3fd45ad67498b`\, `090d5e50a2ebacdf5d3647d71639e11f06beec5898b7cab3625833d6cd5965d9`\, `0efe12d7c6627fd22900c32780f0b80889bd2261aad8d2c15f1e8d752d5653c3`\, `7df5a895140a78238541c7be617128a286c60cf623ddc0c3eaa10caec58e3e3f`\, `76271aead04a30f1d9506bf6efaf1135fdb0e416e89a3fb6f6597465f301cee4` |
| c2 | `finding` | 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32 | `f49c9cdccc7d95a8cd1afd0770fe15c952ac44acd56ad6cac8054d3b7796efab`\, `358dce1ab7723342cbbd533121d0e25dd99e2f74e5b287ca5a4ba95f9fce62e0`\, `28b31c8a2a1d236b9f616f8048bd27810e3b729d7da3234161326ccbc65bec1f`\, `4096a599f990051bdbadcf8e401815de9533125f930e3598018711f6a0ed0e3e`\, `acc8229f2cf3964b1305c8b81aaedd77f05a1094d263583a7bdbdf4b498ffacd`\, `da73127e68f4143dcb3d496e8b57f552258d5e4a6d3ef1277ca378b99b46a92f`\, `6ad214ed445d39fc198ee093e602508035ff66dc8208e908f569ae7a8010d722`\, `66f512f2a0f070ec2f94215aeb7561ce7a81a89ae3e351664b39b0b567cc35a5`\, `24d21f300a7c1fdc5cb15eccf0de6d97cbfd9f782b79406fe3775e777a8cadbc`\, `a1f89c43880962e050eccbcec68ac5da68129dcca395d66a1362f25c8e5bd41e`\, `e03f816d1a8a9fc632d4fdcaa5b6a97c5584f885418ff8d830e8065455680ead`\, `396a09c010a0b6d35a45157a93fb6f217dfc4b49ff21ac9d3aa9ed14d246f225`\, `d0e7c81b60c71280c36c5be159fde18dd658ee80eacbc7635edfe23135aa597a`\, `c53b5a080b8765bc9145822a99d402113cac10f649976f3cd6b3d696dafb2544`\, `ef7f77ec10ba9ebaa1ab1c03654b599744eedc1fc2ebefbed8b28e48f6917d83`\, `de74530323df81122edcc3578f3919ec0ed09d9602fd65c65298ad123849b2ce`\, `d23a1d859dc01518f5de74a58208d02593bd0c17281521fe299b2ecc7e079322`\, `e74f9be5e1c5b08f388b505e4e7b2ebbf85a99012f65d7ae0bc432353996eded`\, `8074708058eff5718c86a9e205fe17e1f45160981d826ab516f2dd0f5e821a5c` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 5 | `f49c9cdccc7d95a8cd1afd0770fe15c952ac44acd56ad6cac8054d3b7796efab` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 32 | `8074708058eff5718c86a9e205fe17e1f45160981d826ab516f2dd0f5e821a5c` | none |
| c5 | `authorization_check` | 32 | `8074708058eff5718c86a9e205fe17e1f45160981d826ab516f2dd0f5e821a5c` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 3 | `b28d4292ff93862b2c68f0feff6e950624fc785aa47e05a2f730fe13f08f1075` | `0d9992156d486bd00194975d123871e0fab1d27e839306afe4d8e9ef88421b03` |
| c8 | `call` | 1 | `68d75df469937859974d63569f3436b266a52934c071368723595581499df4f2` | `eaec6fcfb2c0a9de708dca71acd27e577628bcb0559eb579cc5ac87751d14679` |
| c9 | `call` | 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `358dce1ab7723342cbbd533121d0e25dd99e2f74e5b287ca5a4ba95f9fce62e0`\, `28b31c8a2a1d236b9f616f8048bd27810e3b729d7da3234161326ccbc65bec1f`\, `4096a599f990051bdbadcf8e401815de9533125f930e3598018711f6a0ed0e3e`\, `acc8229f2cf3964b1305c8b81aaedd77f05a1094d263583a7bdbdf4b498ffacd`\, `da73127e68f4143dcb3d496e8b57f552258d5e4a6d3ef1277ca378b99b46a92f`\, `6ad214ed445d39fc198ee093e602508035ff66dc8208e908f569ae7a8010d722`\, `66f512f2a0f070ec2f94215aeb7561ce7a81a89ae3e351664b39b0b567cc35a5`\, `24d21f300a7c1fdc5cb15eccf0de6d97cbfd9f782b79406fe3775e777a8cadbc` | `125d7523d55c1fe58804c6cb6475c2579caf5aae134c69cb8de0e01a750a4e25`\, `2e9a776ac0239a9b2b7c364b90e4c05d6cb0b2c6da97e0264331a7a76da4e697`\, `25a5676ef8567358eb55d9bc221e8121ed4438d08ad3f778897175a6fa0c1c1d`\, `5ddbdacb168205dfd9900f650a8fe4ba46ffa13f751be538aae3fd45ad67498b`\, `090d5e50a2ebacdf5d3647d71639e11f06beec5898b7cab3625833d6cd5965d9`\, `0efe12d7c6627fd22900c32780f0b80889bd2261aad8d2c15f1e8d752d5653c3`\, `7df5a895140a78238541c7be617128a286c60cf623ddc0c3eaa10caec58e3e3f`\, `76271aead04a30f1d9506bf6efaf1135fdb0e416e89a3fb6f6597465f301cee4` |
| c10 | `call` | 5 | `f49c9cdccc7d95a8cd1afd0770fe15c952ac44acd56ad6cac8054d3b7796efab` | `3c7211ed7035292171f05c274f45e00ed7676cb289f71cbed354c4d6f3067af7` |
| c11 | `plan` | 32 | `8074708058eff5718c86a9e205fe17e1f45160981d826ab516f2dd0f5e821a5c` | none |
| c12 | `call` | 5 | `f49c9cdccc7d95a8cd1afd0770fe15c952ac44acd56ad6cac8054d3b7796efab` | `3c7211ed7035292171f05c274f45e00ed7676cb289f71cbed354c4d6f3067af7`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 8 | `358dce1ab7723342cbbd533121d0e25dd99e2f74e5b287ca5a4ba95f9fce62e0` | `125d7523d55c1fe58804c6cb6475c2579caf5aae134c69cb8de0e01a750a4e25`\, `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c14 | `finding` | 8\, 23 | `358dce1ab7723342cbbd533121d0e25dd99e2f74e5b287ca5a4ba95f9fce62e0`\, `a1f89c43880962e050eccbcec68ac5da68129dcca395d66a1362f25c8e5bd41e` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c15 | `call` | 10 | `28b31c8a2a1d236b9f616f8048bd27810e3b729d7da3234161326ccbc65bec1f` | `2e9a776ac0239a9b2b7c364b90e4c05d6cb0b2c6da97e0264331a7a76da4e697`\, `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c16 | `finding` | 10\, 25 | `28b31c8a2a1d236b9f616f8048bd27810e3b729d7da3234161326ccbc65bec1f`\, `396a09c010a0b6d35a45157a93fb6f217dfc4b49ff21ac9d3aa9ed14d246f225` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c17 | `call` | 12 | `4096a599f990051bdbadcf8e401815de9533125f930e3598018711f6a0ed0e3e` | `25a5676ef8567358eb55d9bc221e8121ed4438d08ad3f778897175a6fa0c1c1d`\, `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c18 | `finding` | 12\, 26 | `4096a599f990051bdbadcf8e401815de9533125f930e3598018711f6a0ed0e3e`\, `d0e7c81b60c71280c36c5be159fde18dd658ee80eacbc7635edfe23135aa597a` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c19 | `call` | 14 | `acc8229f2cf3964b1305c8b81aaedd77f05a1094d263583a7bdbdf4b498ffacd` | `5ddbdacb168205dfd9900f650a8fe4ba46ffa13f751be538aae3fd45ad67498b`\, `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c20 | `finding` | 14\, 27 | `acc8229f2cf3964b1305c8b81aaedd77f05a1094d263583a7bdbdf4b498ffacd`\, `c53b5a080b8765bc9145822a99d402113cac10f649976f3cd6b3d696dafb2544` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c21 | `call` | 16 | `da73127e68f4143dcb3d496e8b57f552258d5e4a6d3ef1277ca378b99b46a92f` | `090d5e50a2ebacdf5d3647d71639e11f06beec5898b7cab3625833d6cd5965d9`\, `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c22 | `finding` | 16\, 28 | `da73127e68f4143dcb3d496e8b57f552258d5e4a6d3ef1277ca378b99b46a92f`\, `ef7f77ec10ba9ebaa1ab1c03654b599744eedc1fc2ebefbed8b28e48f6917d83` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c23 | `call` | 18 | `6ad214ed445d39fc198ee093e602508035ff66dc8208e908f569ae7a8010d722` | `0efe12d7c6627fd22900c32780f0b80889bd2261aad8d2c15f1e8d752d5653c3`\, `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c24 | `finding` | 18\, 29 | `6ad214ed445d39fc198ee093e602508035ff66dc8208e908f569ae7a8010d722`\, `de74530323df81122edcc3578f3919ec0ed09d9602fd65c65298ad123849b2ce` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c25 | `call` | 20 | `66f512f2a0f070ec2f94215aeb7561ce7a81a89ae3e351664b39b0b567cc35a5` | `7df5a895140a78238541c7be617128a286c60cf623ddc0c3eaa10caec58e3e3f`\, `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c26 | `finding` | 20\, 31 | `66f512f2a0f070ec2f94215aeb7561ce7a81a89ae3e351664b39b0b567cc35a5`\, `e74f9be5e1c5b08f388b505e4e7b2ebbf85a99012f65d7ae0bc432353996eded` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c27 | `call` | 22 | `24d21f300a7c1fdc5cb15eccf0de6d97cbfd9f782b79406fe3775e777a8cadbc` | `76271aead04a30f1d9506bf6efaf1135fdb0e416e89a3fb6f6597465f301cee4`\, `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c28 | `finding` | 22\, 32 | `24d21f300a7c1fdc5cb15eccf0de6d97cbfd9f782b79406fe3775e777a8cadbc`\, `8074708058eff5718c86a9e205fe17e1f45160981d826ab516f2dd0f5e821a5c` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 18\, 30 | `6ad214ed445d39fc198ee093e602508035ff66dc8208e908f569ae7a8010d722`\, `d23a1d859dc01518f5de74a58208d02593bd0c17281521fe299b2ecc7e079322` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 8\, 24 | `358dce1ab7723342cbbd533121d0e25dd99e2f74e5b287ca5a4ba95f9fce62e0`\, `e03f816d1a8a9fc632d4fdcaa5b6a97c5584f885418ff8d830e8065455680ead` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c31 | `call` | 1 | `68d75df469937859974d63569f3436b266a52934c071368723595581499df4f2` | `eaec6fcfb2c0a9de708dca71acd27e577628bcb0559eb579cc5ac87751d14679`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c32 | `call` | 3 | `b28d4292ff93862b2c68f0feff6e950624fc785aa47e05a2f730fe13f08f1075` | `0d9992156d486bd00194975d123871e0fab1d27e839306afe4d8e9ef88421b03`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
