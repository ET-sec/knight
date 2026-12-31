# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/16`\.

As of audit chain entry 95\, hash `c222d87873d95c44b3feddbd13c057d7036e95b3a122af9ab006b73eea35d61e`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd`\, `f81bd0beccff618f2cebc19cc78c739fa96186ed0b4d5c36f18ce0b44a10a068`\, `30e411532871288426e749c6b5e6f6b380a3c4f0f8f19efc93dcc22896c84b3b`\, `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171`\, `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46`\, `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9`\, `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159`\, `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d`\, `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809`\, `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1`\, `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0`\, `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095`\, `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9`\, `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad`\, `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b`\, `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469`\, `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5`\, `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc`\, `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd`\, `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9`\, `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac`\, `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c`\, `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `30e411532871288426e749c6b5e6f6b380a3c4f0f8f19efc93dcc22896c84b3b`\, `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171`\, `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46`\, `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9`\, `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159`\, `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d`\, `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809`\, `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1`\, `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0`\, `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095`\, `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9`\, `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad`\, `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b`\, `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469`\, `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5`\, `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc`\, `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd`\, `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9`\, `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac`\, `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c`\, `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462`\, `923a1a3c970be1128e1ddfdd68989b29c11070c956acc4785a0c56b2296efc87`\, `5066a9716a9edd2d2b57c9cc2927d5b5e8a1676869fbbcaf5f88030729510802`\, `9e4d15c261351cd5d539a01a6a80d3502822b8723bcfc26c179d2e8be0a206b1`\, `6ee4dc27149de6034881127621d3bd36952e204e83b37e375ed938aa7e1d3aa4`\, `cbc429369e00f58a4f7d6e1f607971256517ea8e8aa8011768f328d6ba4dda88`\, `a290eeb0966e77aa02a14d22529c7f9f55ea4e33a3bc0831d6229b835e8dd559`\, `fd3654cc91f2f358541162249d92f0298f8622812edf2908885f402afcfe1022`\, `8b290473fa3d999c04d760932a51583fe84988c66abb51e5ed602441fd11dbc4`\, `07d8e938486d07bd3fc130a14e2f98b9e4b30c5105c8688144b1e4ccd6a522de`\, `93c10e1b1ab92ca1058dbe9e65aef8599f3fd589e135be2acbaaae4cc85831c6` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `30e411532871288426e749c6b5e6f6b380a3c4f0f8f19efc93dcc22896c84b3b` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `c222d87873d95c44b3feddbd13c057d7036e95b3a122af9ab006b73eea35d61e` | none |
| c5 | `authorization_check` | 95 | `c222d87873d95c44b3feddbd13c057d7036e95b3a122af9ab006b73eea35d61e` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `f81bd0beccff618f2cebc19cc78c739fa96186ed0b4d5c36f18ce0b44a10a068` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171`\, `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46`\, `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9`\, `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159`\, `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d`\, `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809`\, `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1`\, `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0`\, `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095`\, `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9`\, `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad`\, `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b`\, `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469`\, `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5`\, `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc`\, `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd`\, `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9`\, `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac`\, `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c`\, `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `30e411532871288426e749c6b5e6f6b380a3c4f0f8f19efc93dcc22896c84b3b` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9` |
| c11 | `plan` | 95 | `c222d87873d95c44b3feddbd13c057d7036e95b3a122af9ab006b73eea35d61e` | none |
| c12 | `call` | 7 | `30e411532871288426e749c6b5e6f6b380a3c4f0f8f19efc93dcc22896c84b3b` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f` |
| c14 | `call` | 10 | `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21` | `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1` | `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1`\, `923a1a3c970be1128e1ddfdd68989b29c11070c956acc4785a0c56b2296efc87` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171`\, `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0`\, `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709` |
| c19 | `call` | 12 | `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0` | `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095` | `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171`\, `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0`\, `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095`\, `9e4d15c261351cd5d539a01a6a80d3502822b8723bcfc26c179d2e8be0a206b1` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46`\, `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9`\, `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426` |
| c24 | `call` | 14 | `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9` | `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad` | `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46`\, `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9`\, `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad`\, `6ee4dc27149de6034881127621d3bd36952e204e83b37e375ed938aa7e1d3aa4` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9`\, `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b`\, `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255` |
| c29 | `call` | 16 | `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b` | `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469` | `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9`\, `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b`\, `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469`\, `cbc429369e00f58a4f7d6e1f607971256517ea8e8aa8011768f328d6ba4dda88` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159`\, `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5`\, `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8` |
| c34 | `call` | 18 | `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5` | `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc` | `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159`\, `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5`\, `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc`\, `a290eeb0966e77aa02a14d22529c7f9f55ea4e33a3bc0831d6229b835e8dd559` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f` |
| c39 | `call` | 20 | `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554` | `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd` | `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd`\, `fd3654cc91f2f358541162249d92f0298f8622812edf2908885f402afcfe1022` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d`\, `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9`\, `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd` |
| c44 | `call` | 22 | `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9` | `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac` | `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d`\, `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9`\, `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac`\, `07d8e938486d07bd3fc130a14e2f98b9e4b30c5105c8688144b1e4ccd6a522de` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809`\, `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c`\, `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c49 | `call` | 24 | `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c` | `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462` | `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809`\, `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c`\, `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462`\, `93c10e1b1ab92ca1058dbe9e65aef8599f3fd589e135be2acbaaae4cc85831c6` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd`\, `8b290473fa3d999c04d760932a51583fe84988c66abb51e5ed602441fd11dbc4` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1`\, `5066a9716a9edd2d2b57c9cc2927d5b5e8a1676869fbbcaf5f88030729510802` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd`\, `437486ff516628a22fb75f21c21aa3541249ffdad9218cfc9eb0583e314e84e5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `f81bd0beccff618f2cebc19cc78c739fa96186ed0b4d5c36f18ce0b44a10a068`\, `f6cf1ba1055d24f9e05a36830e62c55fc50a09f6d4560871dbd78eb8add712b8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `30e411532871288426e749c6b5e6f6b380a3c4f0f8f19efc93dcc22896c84b3b`\, `dce7b19a816e1b92a754c4832be1180b531f55be5ba799203348a58dd8661fe1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `cb905a2ea156b0dd4a2620e8ea82f93992590f85a7dccc08f5f7c7c625919b12` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171`\, `3cd0e95d3436fe0f26d68495d93f48325fcdefc957c66c28e79e7fd6059efac1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46`\, `1b79ee1d8b4416b38dbaab3e78ff3bb77e17b50aaf3f77fb3c172b01ba605727` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9`\, `fae4e9f0d13d86cbaea92efd7cc56d04dbbcebd60ad0b14df6733f9efaea210c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159`\, `4aa974dfa9039639ce64926f16067777a7c1673df82ec122ad8247fbfd5dedb7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `c614c4468e118b7fef3a375e52b55d138b67da2ac9eb716a88ca2a44ba2846fc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d`\, `7571a8713a21aa40e7f27ce8d2ba777f53b6e639279283c1629a48b091b38b93` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809`\, `16f5c998c224f4746389cf0e119a8398106d98fbc3739cd1b335acb595ba59b0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `1f50bfbfa6d9c4f7a8e054d4ecfe83c6b4d00fccef09692eb4a8fc52371a6fef` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1`\, `eeef8198ca9f946fe0272df0f769eaded49e5bd669a6906265364f6196619819` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0`\, `9cd35352f130060b46aab235ff6ffbeedaabc5c899456155fee4996d8abcd72d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095`\, `8f8d932b022313ae3714d2341f9b01f0d2bf50e9af9c2b1b6a7c5b6cd56ba2ec` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9`\, `d77d9d7cc507ef79be2c50b8daa3ae4c2308a50e199b33d3e6a5444c1adfd1ca` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad`\, `cb1efd00914f26516fd8ede07361c0864aabfa2119127fbff84867dcafcd1c18` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b`\, `5674c40ba56dc8f32dd2ff94fa3e013f7fda993e1cb2289c18220c253dc07ccf` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469`\, `b2b573dc67f6189c48b968016ea3df45db6e642adf409fc25b839718f51c8fd3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5`\, `4350d9094ca52b0ddaf2247886d447ef626235b6c5e883ce9d90a69bc14cba82` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc`\, `88210226e1033e45efd0bc762a6dac5a4355d452989a6bc794312468412bc8c6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `35b759052d91456bd3323fbbdff7d89a17c2ff6142fda44e76dd0aa74906050f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd`\, `c41d80c1d39bdb4f372d7e3b2855c0212f0e85d5e1a74cbd7d51c2c660cfd8cf` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9`\, `3d167dc2a8bec1c53ce0414f07c3b9879db3f8ca8e7fa3a618be6ef8322ff4ce` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac`\, `8e5627b5527510222ac5e90c14c1215e84bd699982cf4c985327c9b640d13083` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c`\, `15cd513b0a1d0e77bfbcb9e64472ae9cda90e5b42d68503eff390a791f780b4d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462`\, `c222d87873d95c44b3feddbd13c057d7036e95b3a122af9ab006b73eea35d61e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd`\, `f81bd0beccff618f2cebc19cc78c739fa96186ed0b4d5c36f18ce0b44a10a068`\, `30e411532871288426e749c6b5e6f6b380a3c4f0f8f19efc93dcc22896c84b3b`\, `591799ca620c8c4251369d717370ecb8feec8ca27772713b72ef0e2f750fd65d`\, `7d74fbd583ae53b1720afb602e13e048768562f246c09b71e3b827d0c26b4171`\, `42b124c2678b8ffd4cc56ea48fe8f2db844175b1a444ffdfe5c878ab038f7d46`\, `678be3b905678e3b91328164daf01a1e45b32bf8e621df8a34aaedded4a029c9`\, `91e09fbf07d7a74347963b2e180e878219480130f9d175b366f5fa5266488159`\, `8a17a47438740c46286ac991d58c0fa2a92419dc40852616c0af5c82722adeb0`\, `d09fe2210e5c2e89f950e9fc18c58e9dd6c7a10515fad7ef6453c1e111edfd8d`\, `d313ec356dc447578f6f8ee73a3a64042a616cf98ebbd1a69ee271e2fb3c2809`\, `512302cc3c68496be014ff77ecd23a10a10257c7fea241c7e3a489b2d113ce21`\, `e42676ff678dabb85ffe530029839afc1faf353b5b964012d1b402dc8ceface1`\, `b15999dea15ddc8b1fa3217d4153f7da9f457d39f5e231d21fae8fbc04f206e0`\, `0f6928b4ad1ecddc7977676dc931aa779f7e1ac529e1c70064000b229f4cc095`\, `d659b7120e3ce6e12cbed2ac4727669164d1b68cefae62ff6f2439ce9bc835a9`\, `ea58210421665f33841310496cc65ed80b31aa1b6dab7886def367ccd59ef2ad`\, `078d1965d43b505502ef1d81b768a6fe528da057cdbc43b4b227a9ebdd7b0d0b`\, `1713a676594b712d0fb97027c53cf80ed2fe87b2866f8c2e3caa7aec56838469`\, `718f871972c87315e619869f4ce0df98d3e58fb455a34a6120a3ae2af93c31b5`\, `eedb4a9aaef2bf242feb5605877a1303700457f2e486a5a2f4009cc6499e3fdc`\, `f607bc26b6378425fda83a30b5e6f06021e4b3abc64acd2e8b074c85afef8554`\, `dc69b1a0559c7a323274ce063c621f01e8f4f07c578250559e114837b13858cd`\, `a2e469b38743eff544f41fb0c7355472834e13f157193f8d19a1af6265df43a9`\, `ef7103e2cb05b2920ee1b0457c3b64244887e259c8855164bb4481ae10144aac`\, `65e2d81da6767619266a653e1a5492bea2dc6252e7ecf6177b5aecbc2d1b0a9c`\, `99327be89a777f6c8ea1a3b49511125fe69a5d4a9c189778597b798066ab9462`\, `437486ff516628a22fb75f21c21aa3541249ffdad9218cfc9eb0583e314e84e5`\, `f6cf1ba1055d24f9e05a36830e62c55fc50a09f6d4560871dbd78eb8add712b8`\, `dce7b19a816e1b92a754c4832be1180b531f55be5ba799203348a58dd8661fe1`\, `cb905a2ea156b0dd4a2620e8ea82f93992590f85a7dccc08f5f7c7c625919b12`\, `3cd0e95d3436fe0f26d68495d93f48325fcdefc957c66c28e79e7fd6059efac1`\, `1b79ee1d8b4416b38dbaab3e78ff3bb77e17b50aaf3f77fb3c172b01ba605727`\, `fae4e9f0d13d86cbaea92efd7cc56d04dbbcebd60ad0b14df6733f9efaea210c`\, `4aa974dfa9039639ce64926f16067777a7c1673df82ec122ad8247fbfd5dedb7`\, `c614c4468e118b7fef3a375e52b55d138b67da2ac9eb716a88ca2a44ba2846fc`\, `7571a8713a21aa40e7f27ce8d2ba777f53b6e639279283c1629a48b091b38b93`\, `16f5c998c224f4746389cf0e119a8398106d98fbc3739cd1b335acb595ba59b0`\, `1f50bfbfa6d9c4f7a8e054d4ecfe83c6b4d00fccef09692eb4a8fc52371a6fef`\, `eeef8198ca9f946fe0272df0f769eaded49e5bd669a6906265364f6196619819`\, `9cd35352f130060b46aab235ff6ffbeedaabc5c899456155fee4996d8abcd72d`\, `8f8d932b022313ae3714d2341f9b01f0d2bf50e9af9c2b1b6a7c5b6cd56ba2ec`\, `d77d9d7cc507ef79be2c50b8daa3ae4c2308a50e199b33d3e6a5444c1adfd1ca`\, `cb1efd00914f26516fd8ede07361c0864aabfa2119127fbff84867dcafcd1c18`\, `5674c40ba56dc8f32dd2ff94fa3e013f7fda993e1cb2289c18220c253dc07ccf`\, `b2b573dc67f6189c48b968016ea3df45db6e642adf409fc25b839718f51c8fd3`\, `4350d9094ca52b0ddaf2247886d447ef626235b6c5e883ce9d90a69bc14cba82`\, `88210226e1033e45efd0bc762a6dac5a4355d452989a6bc794312468412bc8c6`\, `35b759052d91456bd3323fbbdff7d89a17c2ff6142fda44e76dd0aa74906050f`\, `c41d80c1d39bdb4f372d7e3b2855c0212f0e85d5e1a74cbd7d51c2c660cfd8cf`\, `3d167dc2a8bec1c53ce0414f07c3b9879db3f8ca8e7fa3a618be6ef8322ff4ce`\, `8e5627b5527510222ac5e90c14c1215e84bd699982cf4c985327c9b640d13083`\, `15cd513b0a1d0e77bfbcb9e64472ae9cda90e5b42d68503eff390a791f780b4d`\, `c222d87873d95c44b3feddbd13c057d7036e95b3a122af9ab006b73eea35d61e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `c222d87873d95c44b3feddbd13c057d7036e95b3a122af9ab006b73eea35d61e` | none |
| c84 | `call` | 3 | `ddc846a3a94c75e578a68febac01a92df11cfc5f032b7aa2882c1c275a304bdd` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `f81bd0beccff618f2cebc19cc78c739fa96186ed0b4d5c36f18ce0b44a10a068` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
