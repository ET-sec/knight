# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/19`\.

As of audit chain entry 95\, hash `fc19881eb8a5069220999003e964c5edd537dc39dc84e494693ec761a6f52ccb`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 27\, on 1 target\. Of the 3 that looked for something\, 1 was answered in full\, 0 in part and 0 not at all\, and 2 left no count of answers\. <!--claim:c1-->
- Verified findings\: 10\. <!--claim:c2-->
- Candidate findings Knight\'s verifier has not confirmed\: 5\. <!--claim:c3-->
- OSINT facts records\: 0\. <!--claim:c4-->
- Checks of the owner\'s proof\: 0\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->
- Target in scope\: `juice-shop.lab.test`\. <!--claim:c6-->

## 3\. Methodology

- Lane `scout`\, tool `naabu`\, profile (empty)\: 1 finished call\. <!--claim:c7-->
- Lane `scout`\, tool `nmap`\, profile (empty)\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `request`\: 24 finished calls\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Tool `naabu` ran from image `knight-naabu:test`\. <!--claim:c7-->
- Tool `nmap` ran from image `knight-nmap:test`\. <!--claim:c8-->
- Tool `replay` ran from image `knight-replay:test`\. <!--claim:c9-->
- Tool `zap` ran from image `knight-zap:test`\. <!--claim:c10-->
- Approval basis `none`\: 27 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings Knight\'s verifier confirmed appear here\, and each names its proof\: a replay by a second tool\, a callback to Knight\'s own listener\, or the repeated reads of the call that found it\.

### Finding `F-0e6e1e0e138feb62a11c7b8b`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\. <!--claim:c13-->
- Replay 1 of 3\: run `v1`\, entry 10\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c14-->
- Replay 2 of 3\: run `v1`\, entry 27\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c15-->
- Replay 3 of 3\: run `v1`\, entry 29\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c16-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.707000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\, request SHA\-256 `8132575e57a1ad64b639b1b51da6ed82a13bec18234e42d111b1cf49bd2ca986`\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\. <!--claim:c18-->
- Replay 1 of 3\: run `v1`\, entry 12\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c19-->
- Replay 2 of 3\: run `v1`\, entry 31\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c20-->
- Replay 3 of 3\: run `v1`\, entry 33\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c21-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c18-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.711000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-47426900c8e81143691457d2`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/styles.css`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/styles.css`\, request SHA\-256 `fdbac51e2a54fbc81b952fe5eebf3e5b5a9965c86b2e8885479cb1d2e7ff4ea9`\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\. <!--claim:c23-->
- Replay 1 of 3\: run `v1`\, entry 14\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c24-->
- Replay 2 of 3\: run `v1`\, entry 35\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c25-->
- Replay 3 of 3\: run `v1`\, entry 37\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c26-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.713000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-4a72dcbc505c2eedc6071191`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/robots.txt`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/robots.txt`\, request SHA\-256 `eea54eab04778e9239491a6342aa83232453e7184836eadb8b97bcec05a8c1c3`\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\. <!--claim:c28-->
- Replay 1 of 3\: run `v1`\, entry 16\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c29-->
- Replay 2 of 3\: run `v1`\, entry 39\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c30-->
- Replay 3 of 3\: run `v1`\, entry 41\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c31-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c28-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.715000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9902535f468d328b1bd46f66`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\, request SHA\-256 `3802fb27c84465040385cdcf1784b644cae970693b72dc776b75c2c9c1894761`\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\. <!--claim:c33-->
- Replay 1 of 3\: run `v1`\, entry 18\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c34-->
- Replay 2 of 3\: run `v1`\, entry 43\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c35-->
- Replay 3 of 3\: run `v1`\, entry 45\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c36-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c33-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.717000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b409519ef0cee141b57b1316`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\. <!--claim:c38-->
- Replay 1 of 3\: run `v1`\, entry 20\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c39-->
- Replay 2 of 3\: run `v1`\, entry 47\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c40-->
- Replay 3 of 3\: run `v1`\, entry 49\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c41-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c38-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.719000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e119e400e68ea5ba2f9e5388`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\, request SHA\-256 `2b963ce961e4171d7aff156db43b2dd7e828ee6c12453a1fad7c6993ab03d7f9`\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\. <!--claim:c43-->
- Replay 1 of 3\: run `v1`\, entry 22\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c44-->
- Replay 2 of 3\: run `v1`\, entry 51\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c45-->
- Replay 3 of 3\: run `v1`\, entry 53\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c46-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c43-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.723000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-eced6115b05184b3f7b87b18`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp`\, request SHA\-256 `3606ed202413843a7f85b7447e02fdfdeea5cf23b820829b32568f45c66f9374`\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\. <!--claim:c48-->
- Replay 1 of 3\: run `v1`\, entry 24\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c49-->
- Replay 2 of 3\: run `v1`\, entry 55\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c50-->
- Replay 3 of 3\: run `v1`\, entry 57\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c51-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c48-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.725000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f0ceacf0966df9640c87281d`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\. <!--claim:c38-->
- Replay 1 of 3\: run `v1`\, entry 20\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c39-->
- Replay 2 of 3\: run `v1`\, entry 47\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c40-->
- Replay 3 of 3\: run `v1`\, entry 49\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c41-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c38-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.721000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-fd336b06541a3f8e5663f986`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\. <!--claim:c13-->
- Replay 1 of 3\: run `v1`\, entry 10\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c14-->
- Replay 2 of 3\: run `v1`\, entry 27\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c15-->
- Replay 3 of 3\: run `v1`\, entry 29\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c16-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.709000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

The Joust judged each step below against Falco alerts Knight read from a file\. Each verdict entry names that file by its SHA\-256\, which the evidence index gives\. An alert matches a step by its time and its two addresses\. A step is `alerted` when an alert that matched it is at or above the threshold the signed scope names\, `logged_silent` when every alert that matched it is below that threshold\, and `invisible` when no alert matched it\. Fidelity names how a step\'s traffic was made\, and each fidelity is counted apart\. This report holds no text an alert carried\.

- Run `s1`\, tool `nmap`\, profile (empty)\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `alerted`\, highest priority `Warning`\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1046`\, `T1595.001`\. <!--claim:c55-->
- Run `s2`\, tool `naabu`\, profile (empty)\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1046`\. <!--claim:c56-->
- Run `z1`\, tool `zap`\, profile `baseline`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `logged_silent`\, highest priority `Notice`\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\, `T1594`\. <!--claim:c57-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c58-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c59-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c60-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c61-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c62-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c63-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c64-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c65-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c66-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c67-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c68-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c69-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c70-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c71-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c72-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c73-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c74-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c75-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c76-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c77-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c78-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c79-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c80-->
- Run `v1`\, tool `replay`\, profile `request`\, target `juice-shop.lab.test`\, source address `172.18.0.250`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c81-->
- Fidelity `tool_signature`\, 27 steps\: `alerted` 1\, `logged_silent` 1\, `invisible` 25\. <!--claim:c82-->
- Steps the Joust judges that no verdict entry names\: 0\. A call the Joust does not judge is not counted here\. <!--claim:c82-->

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-36f3ce4c4444990329784a35`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-4c844c89cab4ded0794d14d6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-6466746b480c213b3e69f98b`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-96c0fe7f4fda4c24378f358e`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-ab01e18eb0b82ce40fdff9a6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Not fully tested\: target `juice-shop.lab.test`\, lane `scout`\, tool `naabu`\, profile (empty)\, 1 call\: no sound count of the checks that got an answer is on record\, so what did not match is not shown absent\. <!--claim:c7-->
- Not fully tested\: target `juice-shop.lab.test`\, lane `web`\, tool `zap`\, profile `baseline`\, 1 call on port 3000\: no sound count of the checks that got an answer is on record\, so what did not match is not shown absent\. <!--claim:c10-->

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `550347477c47dadc9d5090cd2d89c4330f64df066d533a1ca120b32dad6e509e`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan runs\, under a signed approval\, in knight\-net\: a virtual machine of Knight\'s own\, confined from the host\'s side\, where each call runs under runc behind its own guard and records its isolation basis\. It does not run under gVisor\; decision 0020 records why\, and the risks that remain\. Exploit class web work that no signed approval named did not run\. Knight reads callbacks from its own listener alone\, so a blind weakness on a target that cannot reach that listener is not shown\.

By design\: Authenticated testing\: Knight signs in only with a test account the signed scope names\, in a call that names it\. ZAP\'s scans and the crawls run without signing in\, so what only a signed\-in user sees is not scanned there\.

By design\: Mobile applications\: Knight has no lane for mobile applications\.

By design\: MCP servers run as a local program \(stdio\)\: Knight refuses a stdio server in this version\. Starting one would run untrusted code on Knight\'s own machine\, which only a later virtual machine path may do\. Servers reached over the network are tested\.

By design\: Hosted AI models\: Knight\'s attacker and scorer models run on a local runner only in this version\, so no hosted model was used for them\: a hosted model would carry planted canary text off the machine\.

## 8\. Stops and incidents

No stop or incident was recorded as of audit chain entry 95\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: recon\, scan\, verify\. <!--claim:c1-->
- Tool `naabu`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c7-->
- Tool `nmap`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `request`\: risk class verify\, 24 runs\. <!--claim:c9-->
- Tool `zap`\, profile `baseline`\: risk class scan\, 1 run\. <!--claim:c10-->
- The audit chain holds no change log entry at this head\. <!--claim:c83-->

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Candidate `F-36f3ce4c4444990329784a35`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-4c844c89cab4ded0794d14d6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-6466746b480c213b3e69f98b`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-96c0fe7f4fda4c24378f358e`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-ab01e18eb0b82ce40fdff9a6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Run `s1`\, record `20261029T100000008000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c84-->
- Run `s2`\, record `20261029T100000016000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c85-->
- Run `z1`\, record `20261029T100000024000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000056000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c14-->
- Run `v1`\, record `20261029T100000084000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c19-->
- Run `v1`\, record `20261029T100000112000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c24-->
- Run `v1`\, record `20261029T100000140000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c29-->
- Run `v1`\, record `20261029T100000168000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c34-->
- Run `v1`\, record `20261029T100000196000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c39-->
- Run `v1`\, record `20261029T100000224000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c44-->
- Run `v1`\, record `20261029T100000252000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c49-->
- Run `v1`\, record `20261029T100000284000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c15-->
- Run `v1`\, record `20261029T100000312000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c16-->
- Run `v1`\, record `20261029T100000340000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c20-->
- Run `v1`\, record `20261029T100000368000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c21-->
- Run `v1`\, record `20261029T100000396000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c25-->
- Run `v1`\, record `20261029T100000424000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c26-->
- Run `v1`\, record `20261029T100000452000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c30-->
- Run `v1`\, record `20261029T100000480000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c31-->
- Run `v1`\, record `20261029T100000508000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c35-->
- Run `v1`\, record `20261029T100000536000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c36-->
- Run `v1`\, record `20261029T100000564000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c40-->
- Run `v1`\, record `20261029T100000592000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c41-->
- Run `v1`\, record `20261029T100000620000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c45-->
- Run `v1`\, record `20261029T100000648000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c46-->
- Run `v1`\, record `20261029T100000676000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c50-->
- Run `v1`\, record `20261029T100000704000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c51-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `8d34376e4c554e256ed74ab115814b2e003dfcf5d2497d632b0972e891975780`\, `c1e364503a67ae491e18eab31deea7219b148942db530e2455a2d10329889ac9`\, `4d69c63328ab3ee1d7813ddc7a307e2a60d1d441c8e3d582a007abdedfc0b55b`\, `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306`\, `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13`\, `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b`\, `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a`\, `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a`\, `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f`\, `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3`\, `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44`\, `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754`\, `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32`\, `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290`\, `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a`\, `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1`\, `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0`\, `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460`\, `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76`\, `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f`\, `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222`\, `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5`\, `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `4d69c63328ab3ee1d7813ddc7a307e2a60d1d441c8e3d582a007abdedfc0b55b`\, `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306`\, `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13`\, `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b`\, `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a`\, `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a`\, `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f`\, `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3`\, `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44`\, `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754`\, `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32`\, `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290`\, `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a`\, `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1`\, `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0`\, `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460`\, `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76`\, `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f`\, `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222`\, `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5`\, `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b`\, `729775eecb54095b48ebc2b7f3cfc53ec11556845f6100eec0cd922e93888d98`\, `f0efd8d770912e45990d6300a5a7d9ec6f76f9fda81337b5fbe70c17f055bc97`\, `e776312a9c4361fad03bc87f04cb99461f98d9defe780b57af4238cc047368c6`\, `432208ab622b9c6fdccb5b8ddc09ff345617891ed3c11c1f2d34697ba2a9527c`\, `a4775b9e55ffe8e223d460f933771c9294d1df51c439e991bfdd738c143e19a4`\, `aad86e7851098e4a874d91c469ea07338cde151e19c7475adb6adf20a8e9432c`\, `5638c026a98fbb2c0833b724a11df5f2dc90563cb90c023aadd6cf1512493e23`\, `988f65ee2445e0d7d727bab13bc249413aa43b72fb86f0399751c2afea3c867e`\, `92471aaa906e11e7a1c10a25b79d5caf2ab7b1ccb726d86d8b6e87fde496cf56`\, `148af097a9630ccff0edbaf36a9e0bcef643d8c36732986152d49a14623cabeb` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `4d69c63328ab3ee1d7813ddc7a307e2a60d1d441c8e3d582a007abdedfc0b55b` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `fc19881eb8a5069220999003e964c5edd537dc39dc84e494693ec761a6f52ccb` | none |
| c5 | `authorization_check` | 95 | `fc19881eb8a5069220999003e964c5edd537dc39dc84e494693ec761a6f52ccb` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `c1e364503a67ae491e18eab31deea7219b148942db530e2455a2d10329889ac9` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `8d34376e4c554e256ed74ab115814b2e003dfcf5d2497d632b0972e891975780` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306`\, `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13`\, `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b`\, `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a`\, `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a`\, `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f`\, `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3`\, `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44`\, `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754`\, `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32`\, `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290`\, `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a`\, `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1`\, `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0`\, `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460`\, `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76`\, `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f`\, `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222`\, `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5`\, `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `4d69c63328ab3ee1d7813ddc7a307e2a60d1d441c8e3d582a007abdedfc0b55b` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b` |
| c11 | `plan` | 95 | `fc19881eb8a5069220999003e964c5edd537dc39dc84e494693ec761a6f52ccb` | none |
| c12 | `call` | 7 | `4d69c63328ab3ee1d7813ddc7a307e2a60d1d441c8e3d582a007abdedfc0b55b` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f` |
| c14 | `call` | 10 | `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f` | `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3` | `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3`\, `729775eecb54095b48ebc2b7f3cfc53ec11556845f6100eec0cd922e93888d98` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306`\, `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44`\, `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709` |
| c19 | `call` | 12 | `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44` | `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754` | `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306`\, `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44`\, `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754`\, `e776312a9c4361fad03bc87f04cb99461f98d9defe780b57af4238cc047368c6` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13`\, `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32`\, `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426` |
| c24 | `call` | 14 | `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32` | `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290` | `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13`\, `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32`\, `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290`\, `432208ab622b9c6fdccb5b8ddc09ff345617891ed3c11c1f2d34697ba2a9527c` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b`\, `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a`\, `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255` |
| c29 | `call` | 16 | `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a` | `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1` | `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b`\, `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a`\, `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1`\, `a4775b9e55ffe8e223d460f933771c9294d1df51c439e991bfdd738c143e19a4` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a`\, `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0`\, `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8` |
| c34 | `call` | 18 | `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0` | `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460` | `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a`\, `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0`\, `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460`\, `aad86e7851098e4a874d91c469ea07338cde151e19c7475adb6adf20a8e9432c` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f` |
| c39 | `call` | 20 | `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b` | `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76` | `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76`\, `5638c026a98fbb2c0833b724a11df5f2dc90563cb90c023aadd6cf1512493e23` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a`\, `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f`\, `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd` |
| c44 | `call` | 22 | `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f` | `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222` | `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a`\, `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f`\, `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222`\, `92471aaa906e11e7a1c10a25b79d5caf2ab7b1ccb726d86d8b6e87fde496cf56` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f`\, `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5`\, `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c49 | `call` | 24 | `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5` | `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b` | `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f`\, `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5`\, `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b`\, `148af097a9630ccff0edbaf36a9e0bcef643d8c36732986152d49a14623cabeb` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76`\, `988f65ee2445e0d7d727bab13bc249413aa43b72fb86f0399751c2afea3c867e` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3`\, `f0efd8d770912e45990d6300a5a7d9ec6f76f9fda81337b5fbe70c17f055bc97` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `8d34376e4c554e256ed74ab115814b2e003dfcf5d2497d632b0972e891975780`\, `41a2d8df98990af78bc1dd36b016739656b5fa976ab236fc8d715ef256e573bd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `c1e364503a67ae491e18eab31deea7219b148942db530e2455a2d10329889ac9`\, `184ff45be62d31467d99c600f5a8b7236d069ad66fa64d04dc2c8bcf90dabf53` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `4d69c63328ab3ee1d7813ddc7a307e2a60d1d441c8e3d582a007abdedfc0b55b`\, `dc42c5b4203d4a399587be216f1c83fc67442db05854d0467c1233c97271c116` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `c56f2a5afa07545c486770435b21e794fb9cd38dd134610db0822335bd351c5e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306`\, `82e3918501ae0df151ab47786f792bbf9550a342e9909e72a233b94e7d0b40d2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13`\, `f7192228a740ee86bfb1699611167997e46ee0e33345566fdaf77816b502c475` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b`\, `b7ca64ce197c046496a096e2d76e18a8df7416db322b06287f418d4195e1f650` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a`\, `4b87976071fff01b3eb61cc15b9d0d670ece8afff3ac30607e3a2061b5a693fe` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `1efe91ea961d081bb8a9f446da636d268a84214b7ff3e60b862d6af703f081b5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a`\, `292c8a8cce0465e368c70530ee8d63e97bb68f56f83d08d7f5e0d2c8e3892a27` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f`\, `42e22cd4693ac678c4da2e423542ec19255b5bf1b06a63a80b6dd86f724e7daa` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `f563d791e3d7f9c77cb7f9f645b930ba0a3acc775d1c873945dd17ea95c5eaef` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3`\, `ee0ff1430bc17f7d58c286052131b7e30358abd6475f217194a121f3ccbd98ff` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44`\, `8b541c327e4adc11a20cf80c7a20ef3219f160e5c8ac7e6aa3cafc4b13b76a16` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754`\, `58d0d24e6a5e3bfe42b63eb27516bea954855d1d76b7fdde3585c8f84f761484` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32`\, `86e856360ca52aede15cf851349fa1dc992b656bf2e678a6f05fb8a0d069bbfb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290`\, `cede83d1df53b8f6beca4245833368d8209abf2f19f2ed24a9090e1cc7453d1c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a`\, `9e493eb4e98aceb9c4233dafd3df7b19e404691870ab058e99646bbeebf1a704` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1`\, `ce754e9e6e4b364f73283ff8ae4ff369e1df8fd188ff9ce2f2af9a9ae67c0325` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0`\, `68bc665feea0dcc23848340285cc4a3cacb64104f526d86aff38a64bb2b00838` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460`\, `89a7ce3c75978b5ddaf83bc4751cefde45491b9d040825ad2b4a798ebaea6f17` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `c03fc6baffc4116b53a775d64414627f8a056fe604537639efef2e969ba46b91` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76`\, `21a8baf7b098dbdd2ebc41734db70e4a48a8405def86eff9f595ee492fd55324` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f`\, `4f053b698508860d605d5a315cd57014431f0e7394ff82f6ae1b5ed1174f1111` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222`\, `a31b604611a6f58568f7f6ccb59f631d716cf4cf0504d80b3c448cf61f89b40c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5`\, `441d80dd7ceff2af74a1dd633e47c0a432c6a38969e334b689c712d02d7c7286` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b`\, `fc19881eb8a5069220999003e964c5edd537dc39dc84e494693ec761a6f52ccb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `8d34376e4c554e256ed74ab115814b2e003dfcf5d2497d632b0972e891975780`\, `c1e364503a67ae491e18eab31deea7219b148942db530e2455a2d10329889ac9`\, `4d69c63328ab3ee1d7813ddc7a307e2a60d1d441c8e3d582a007abdedfc0b55b`\, `ba9fad90647de2f06ef9888d9f11104f75bc98691a1609fc39801a43539e9c13`\, `af4740bfd2cc0b1a97c8715e0e75699edd91e88d6b57687efd2b28a0771fe306`\, `7561b1ddbe8b519d406bf65f4578ef21179edf2b85155c62c935f4a1e0362c13`\, `2f9d4ac46311f936d523b6de2acd772afc577ae3353ba8c4906db4f2d91dd83b`\, `f61b2b3f985ceffa00517e9dff6151fb4351bbbeb7e4c941a1fae0207c589e3a`\, `2b32c649d5fc1db60d33a8ff2503597246a021f7ca89859d033da9cce6d6b394`\, `4c973ebde1caf802c0fb490929a2d94ba18b3f0521cc3378535abb300212ed1a`\, `f47e5eef9d77e963f0071d1cb9d3ce017b3e11d9f06509b95634e74b426ec41f`\, `43abc65b9dee951bbb345aed946b38aa9f1e21a3c666dd0f25fa814083ab505f`\, `55c50006891ed651581a7c68f58f607ea3ac5d5d63f307be52321d6eeb2d3bf3`\, `2e96009f63a5470052cca5bee3fc9c3ff0f4610241a82baea21ff724c2ff2e44`\, `5ed32cbfc13b77de8bcebe5c778531c9088d84f0be413714fd995ac433634754`\, `084ff7370aca78ca6d8161a5575c55314e0a931bced8ef1dd09212c39c835f32`\, `02b8becdc29b03778e198263e3e35318fa41f58e57a08bd16a0f7c7ca6fa7290`\, `fe37fe2eb07bd4ed02b74e4ac37d1115b17c2a02e95dc79d4484e4f60dbff27a`\, `a2dfabc6c687975efc47013dc21b37a6bdf18d59658e8ccb5cd5714b58e11de1`\, `2ec69f1f7adb62d462d34ab3037f48a5c708b7989807c0aa9d55b9e2f2689eb0`\, `232a4b9a7263c2eb9f607abfbf07d330c7e073b8666de8b3bbdcaa87ddc0a460`\, `9683cb99ff9afd648dfbe8a67b16a3370c2a4344a56e87bb9cb922ed94a46a5b`\, `e7e0eefd57450741832bb933a467f0ccdd6b5f2039e073bd32c35c95b1560d76`\, `67f22c2003de9b17083957f77d2719d7379fc7434d06878f4b8248a324f09d6f`\, `5ae2134daee6c4bb71c2e09ad1a5c917d0c6ee423e6402d68179552386e37222`\, `111904894ba3eb1f4d07babb724f895640b4d7e9f32ba2c862980211fbeaffb5`\, `6457010c8f41699adfbe8403daad62afee3c430e9358d4702e473bde3e8fde9b`\, `41a2d8df98990af78bc1dd36b016739656b5fa976ab236fc8d715ef256e573bd`\, `184ff45be62d31467d99c600f5a8b7236d069ad66fa64d04dc2c8bcf90dabf53`\, `dc42c5b4203d4a399587be216f1c83fc67442db05854d0467c1233c97271c116`\, `c56f2a5afa07545c486770435b21e794fb9cd38dd134610db0822335bd351c5e`\, `82e3918501ae0df151ab47786f792bbf9550a342e9909e72a233b94e7d0b40d2`\, `f7192228a740ee86bfb1699611167997e46ee0e33345566fdaf77816b502c475`\, `b7ca64ce197c046496a096e2d76e18a8df7416db322b06287f418d4195e1f650`\, `4b87976071fff01b3eb61cc15b9d0d670ece8afff3ac30607e3a2061b5a693fe`\, `1efe91ea961d081bb8a9f446da636d268a84214b7ff3e60b862d6af703f081b5`\, `292c8a8cce0465e368c70530ee8d63e97bb68f56f83d08d7f5e0d2c8e3892a27`\, `42e22cd4693ac678c4da2e423542ec19255b5bf1b06a63a80b6dd86f724e7daa`\, `f563d791e3d7f9c77cb7f9f645b930ba0a3acc775d1c873945dd17ea95c5eaef`\, `ee0ff1430bc17f7d58c286052131b7e30358abd6475f217194a121f3ccbd98ff`\, `8b541c327e4adc11a20cf80c7a20ef3219f160e5c8ac7e6aa3cafc4b13b76a16`\, `58d0d24e6a5e3bfe42b63eb27516bea954855d1d76b7fdde3585c8f84f761484`\, `86e856360ca52aede15cf851349fa1dc992b656bf2e678a6f05fb8a0d069bbfb`\, `cede83d1df53b8f6beca4245833368d8209abf2f19f2ed24a9090e1cc7453d1c`\, `9e493eb4e98aceb9c4233dafd3df7b19e404691870ab058e99646bbeebf1a704`\, `ce754e9e6e4b364f73283ff8ae4ff369e1df8fd188ff9ce2f2af9a9ae67c0325`\, `68bc665feea0dcc23848340285cc4a3cacb64104f526d86aff38a64bb2b00838`\, `89a7ce3c75978b5ddaf83bc4751cefde45491b9d040825ad2b4a798ebaea6f17`\, `c03fc6baffc4116b53a775d64414627f8a056fe604537639efef2e969ba46b91`\, `21a8baf7b098dbdd2ebc41734db70e4a48a8405def86eff9f595ee492fd55324`\, `4f053b698508860d605d5a315cd57014431f0e7394ff82f6ae1b5ed1174f1111`\, `a31b604611a6f58568f7f6ccb59f631d716cf4cf0504d80b3c448cf61f89b40c`\, `441d80dd7ceff2af74a1dd633e47c0a432c6a38969e334b689c712d02d7c7286`\, `fc19881eb8a5069220999003e964c5edd537dc39dc84e494693ec761a6f52ccb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `fc19881eb8a5069220999003e964c5edd537dc39dc84e494693ec761a6f52ccb` | none |
| c84 | `call` | 3 | `8d34376e4c554e256ed74ab115814b2e003dfcf5d2497d632b0972e891975780` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `c1e364503a67ae491e18eab31deea7219b148942db530e2455a2d10329889ac9` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
