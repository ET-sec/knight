# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/1`\.

As of audit chain entry 33\, hash `c6eaa0e6317a12b524b52aaec3a7dd594fbdc99548bcd0bb3814447644837afb`\. That entry was written `2026-10-29T10:00:00.213000Z`\.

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
| c1 | `call` | 2\, 4\, 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `1168837767e1e95faef3e0aca0664c44c22f9beac8da3904bca6f7b5709d0fd4`\, `40930365e62c43f042e84f87f74012b2a58ae984f92f9e758ee07b7b50818f7a`\, `aa3665043f3809ee93a503fcb0115b80b1340394bd1628deab21af3526a666b1`\, `3ceb67c254f19381c23073b8338464d965b4c23dcc8c90a6ba6b6f20a67e196d`\, `3bc60ffee31546fb36eee5b8748cb4c008106169b26937e4f3c63612d26ec4e9`\, `fdbbc2095d3a04d12140d19da76b79f2768c1438375063fa23a35caea6129862`\, `7ab141d2585f010696792477171736bc63572f293b890b0077f221897398dc5a`\, `0e42e9051ebc4e8a0146026aa737e8cb8f5f0fda73f16712b1b8f56c43853ac0`\, `0d698705ae76879c3058d573bbaf56374fea5dd9d953d464984aee43c3c5eece`\, `4aebbbe041bbfbc500b1d4382c56a1e9bbbb27b45c8d130811ae941875b657ce`\, `43028ceee54a12b7fb4d2d6061b98b5b310af616a20833873eb1ba35383efc13` | `1276d9f7d59cee325841ca3fe03dfe55d1904fbcf06bc1997ac46ec105ff28ec`\, `3d571d7f2176ca796017621c1fccd68f0dc9ce8e42eb65d2bd61abae617433a3`\, `01dc4b9353f6151c6a3d22b6515f498a6294564694b8ab4c3dffaf9154205531`\, `482988b6da85f6217e3459798b4b404cbf9fc1eee275b61745ebda8ef2b2c928`\, `7da02e1b8b15a0c2f9c164b2d27aa85572c3910e69d5f627ebc2121091107528`\, `d7857fa2837507b1f85d3b85b836a9ed0251a6c7199b6ce78d3a3f74640ff71e`\, `488dc62b9c07e5eb5a26a2db85abc72c325d82596d151b64174006e7cfd7ce9d`\, `31bc0b766238a3e0c89cce8b112fb04ffd87c72fd0f6e3143b932ed6d1182bc1`\, `2b0aa5a55413cb2e4ec7c61b074706e82a2a7281aeeed8461e8d561891a51952`\, `6e2a56661a13586c17aeb3b3d5065fe8de964df69da00f54613fcdecea84c79e`\, `f2214bc16f8ea0f116c9e8cf68582a9e73243a822665073f876eea0473e65e17` |
| c2 | `finding` | 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32\, 33 | `aa3665043f3809ee93a503fcb0115b80b1340394bd1628deab21af3526a666b1`\, `3ceb67c254f19381c23073b8338464d965b4c23dcc8c90a6ba6b6f20a67e196d`\, `3bc60ffee31546fb36eee5b8748cb4c008106169b26937e4f3c63612d26ec4e9`\, `fdbbc2095d3a04d12140d19da76b79f2768c1438375063fa23a35caea6129862`\, `7ab141d2585f010696792477171736bc63572f293b890b0077f221897398dc5a`\, `0e42e9051ebc4e8a0146026aa737e8cb8f5f0fda73f16712b1b8f56c43853ac0`\, `0d698705ae76879c3058d573bbaf56374fea5dd9d953d464984aee43c3c5eece`\, `4aebbbe041bbfbc500b1d4382c56a1e9bbbb27b45c8d130811ae941875b657ce`\, `43028ceee54a12b7fb4d2d6061b98b5b310af616a20833873eb1ba35383efc13`\, `9c9d535bb2d063af3bf5f3cb59cd38eafa88b964b78ea1925f00189b724c26b5`\, `f1372236e82ce4011d0fceba9f64abedeba8121260c95b137c53cf61cf6cdbc1`\, `b14748cec3fb31397412771e2a83b252d822d9f60a8546cc86c9328fad4e289c`\, `556c3eec7d281a364388568416cbb4232e9fdacbf8012d657b75a095c78be9f2`\, `800d057c5b6be6a5de6a2be4317df556e90ac1c4443e1f44edb1720044792675`\, `6c732b14d0ad70c1ec40c78ce91ec4b4311a189f16a6787c227b98ec1b95cff2`\, `b09f5fa0c8232b5b41f43cc882efa1373594243286b960f64975179aa906c9e8`\, `54b02cf6fa08422f2c0b1303e32e8ca73d0048a31d89f0569b7fcce43b6900fb`\, `32445818252981cc5ea316c1c9142200d2d92cbb30f6502bfff2b1dc1b6dd1f6`\, `c6eaa0e6317a12b524b52aaec3a7dd594fbdc99548bcd0bb3814447644837afb` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 6 | `aa3665043f3809ee93a503fcb0115b80b1340394bd1628deab21af3526a666b1` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 33 | `c6eaa0e6317a12b524b52aaec3a7dd594fbdc99548bcd0bb3814447644837afb` | none |
| c5 | `authorization_check` | 33 | `c6eaa0e6317a12b524b52aaec3a7dd594fbdc99548bcd0bb3814447644837afb` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 4 | `40930365e62c43f042e84f87f74012b2a58ae984f92f9e758ee07b7b50818f7a` | `3d571d7f2176ca796017621c1fccd68f0dc9ce8e42eb65d2bd61abae617433a3` |
| c8 | `call` | 2 | `1168837767e1e95faef3e0aca0664c44c22f9beac8da3904bca6f7b5709d0fd4` | `1276d9f7d59cee325841ca3fe03dfe55d1904fbcf06bc1997ac46ec105ff28ec` |
| c9 | `call` | 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `3ceb67c254f19381c23073b8338464d965b4c23dcc8c90a6ba6b6f20a67e196d`\, `3bc60ffee31546fb36eee5b8748cb4c008106169b26937e4f3c63612d26ec4e9`\, `fdbbc2095d3a04d12140d19da76b79f2768c1438375063fa23a35caea6129862`\, `7ab141d2585f010696792477171736bc63572f293b890b0077f221897398dc5a`\, `0e42e9051ebc4e8a0146026aa737e8cb8f5f0fda73f16712b1b8f56c43853ac0`\, `0d698705ae76879c3058d573bbaf56374fea5dd9d953d464984aee43c3c5eece`\, `4aebbbe041bbfbc500b1d4382c56a1e9bbbb27b45c8d130811ae941875b657ce`\, `43028ceee54a12b7fb4d2d6061b98b5b310af616a20833873eb1ba35383efc13` | `482988b6da85f6217e3459798b4b404cbf9fc1eee275b61745ebda8ef2b2c928`\, `7da02e1b8b15a0c2f9c164b2d27aa85572c3910e69d5f627ebc2121091107528`\, `d7857fa2837507b1f85d3b85b836a9ed0251a6c7199b6ce78d3a3f74640ff71e`\, `488dc62b9c07e5eb5a26a2db85abc72c325d82596d151b64174006e7cfd7ce9d`\, `31bc0b766238a3e0c89cce8b112fb04ffd87c72fd0f6e3143b932ed6d1182bc1`\, `2b0aa5a55413cb2e4ec7c61b074706e82a2a7281aeeed8461e8d561891a51952`\, `6e2a56661a13586c17aeb3b3d5065fe8de964df69da00f54613fcdecea84c79e`\, `f2214bc16f8ea0f116c9e8cf68582a9e73243a822665073f876eea0473e65e17` |
| c10 | `call` | 6 | `aa3665043f3809ee93a503fcb0115b80b1340394bd1628deab21af3526a666b1` | `01dc4b9353f6151c6a3d22b6515f498a6294564694b8ab4c3dffaf9154205531` |
| c11 | `plan` | 33 | `c6eaa0e6317a12b524b52aaec3a7dd594fbdc99548bcd0bb3814447644837afb` | none |
| c12 | `call` | 6 | `aa3665043f3809ee93a503fcb0115b80b1340394bd1628deab21af3526a666b1` | `01dc4b9353f6151c6a3d22b6515f498a6294564694b8ab4c3dffaf9154205531`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 9 | `3ceb67c254f19381c23073b8338464d965b4c23dcc8c90a6ba6b6f20a67e196d` | `482988b6da85f6217e3459798b4b404cbf9fc1eee275b61745ebda8ef2b2c928`\, `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c14 | `finding` | 9\, 24 | `3ceb67c254f19381c23073b8338464d965b4c23dcc8c90a6ba6b6f20a67e196d`\, `9c9d535bb2d063af3bf5f3cb59cd38eafa88b964b78ea1925f00189b724c26b5` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c15 | `call` | 11 | `3bc60ffee31546fb36eee5b8748cb4c008106169b26937e4f3c63612d26ec4e9` | `7da02e1b8b15a0c2f9c164b2d27aa85572c3910e69d5f627ebc2121091107528`\, `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c16 | `finding` | 11\, 26 | `3bc60ffee31546fb36eee5b8748cb4c008106169b26937e4f3c63612d26ec4e9`\, `b14748cec3fb31397412771e2a83b252d822d9f60a8546cc86c9328fad4e289c` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c17 | `call` | 13 | `fdbbc2095d3a04d12140d19da76b79f2768c1438375063fa23a35caea6129862` | `d7857fa2837507b1f85d3b85b836a9ed0251a6c7199b6ce78d3a3f74640ff71e`\, `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c18 | `finding` | 13\, 27 | `fdbbc2095d3a04d12140d19da76b79f2768c1438375063fa23a35caea6129862`\, `556c3eec7d281a364388568416cbb4232e9fdacbf8012d657b75a095c78be9f2` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c19 | `call` | 15 | `7ab141d2585f010696792477171736bc63572f293b890b0077f221897398dc5a` | `488dc62b9c07e5eb5a26a2db85abc72c325d82596d151b64174006e7cfd7ce9d`\, `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c20 | `finding` | 15\, 28 | `7ab141d2585f010696792477171736bc63572f293b890b0077f221897398dc5a`\, `800d057c5b6be6a5de6a2be4317df556e90ac1c4443e1f44edb1720044792675` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c21 | `call` | 17 | `0e42e9051ebc4e8a0146026aa737e8cb8f5f0fda73f16712b1b8f56c43853ac0` | `31bc0b766238a3e0c89cce8b112fb04ffd87c72fd0f6e3143b932ed6d1182bc1`\, `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c22 | `finding` | 17\, 29 | `0e42e9051ebc4e8a0146026aa737e8cb8f5f0fda73f16712b1b8f56c43853ac0`\, `6c732b14d0ad70c1ec40c78ce91ec4b4311a189f16a6787c227b98ec1b95cff2` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c23 | `call` | 19 | `0d698705ae76879c3058d573bbaf56374fea5dd9d953d464984aee43c3c5eece` | `2b0aa5a55413cb2e4ec7c61b074706e82a2a7281aeeed8461e8d561891a51952`\, `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c24 | `finding` | 19\, 30 | `0d698705ae76879c3058d573bbaf56374fea5dd9d953d464984aee43c3c5eece`\, `b09f5fa0c8232b5b41f43cc882efa1373594243286b960f64975179aa906c9e8` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c25 | `call` | 21 | `4aebbbe041bbfbc500b1d4382c56a1e9bbbb27b45c8d130811ae941875b657ce` | `6e2a56661a13586c17aeb3b3d5065fe8de964df69da00f54613fcdecea84c79e`\, `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c26 | `finding` | 21\, 32 | `4aebbbe041bbfbc500b1d4382c56a1e9bbbb27b45c8d130811ae941875b657ce`\, `32445818252981cc5ea316c1c9142200d2d92cbb30f6502bfff2b1dc1b6dd1f6` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c27 | `call` | 23 | `43028ceee54a12b7fb4d2d6061b98b5b310af616a20833873eb1ba35383efc13` | `f2214bc16f8ea0f116c9e8cf68582a9e73243a822665073f876eea0473e65e17`\, `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c28 | `finding` | 23\, 33 | `43028ceee54a12b7fb4d2d6061b98b5b310af616a20833873eb1ba35383efc13`\, `c6eaa0e6317a12b524b52aaec3a7dd594fbdc99548bcd0bb3814447644837afb` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 19\, 31 | `0d698705ae76879c3058d573bbaf56374fea5dd9d953d464984aee43c3c5eece`\, `54b02cf6fa08422f2c0b1303e32e8ca73d0048a31d89f0569b7fcce43b6900fb` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 9\, 25 | `3ceb67c254f19381c23073b8338464d965b4c23dcc8c90a6ba6b6f20a67e196d`\, `f1372236e82ce4011d0fceba9f64abedeba8121260c95b137c53cf61cf6cdbc1` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c31 | `call` | 2 | `1168837767e1e95faef3e0aca0664c44c22f9beac8da3904bca6f7b5709d0fd4` | `1276d9f7d59cee325841ca3fe03dfe55d1904fbcf06bc1997ac46ec105ff28ec`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c32 | `call` | 4 | `40930365e62c43f042e84f87f74012b2a58ae984f92f9e758ee07b7b50818f7a` | `3d571d7f2176ca796017621c1fccd68f0dc9ce8e42eb65d2bd61abae617433a3`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
