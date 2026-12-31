# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/18`\.

As of audit chain entry 95\, hash `158690fdb40c27ff7d3b47ce3f186562b5d77e887a9a0d9d1c1c2a2ec676d055`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `0a448d00491165ff8b464e91070b6bf51198f126ff486afd3d837ed7c9e1c7fe`\, `38409e41d23c68a8a74c9e4d06a60d648f156651b60d25c340e82b2c6ac6f782`\, `305b8654696d8d000b380841ab764aecbd58d7c8b4d90fcec655479b3abab0c8`\, `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d`\, `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25`\, `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499`\, `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231`\, `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42`\, `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612`\, `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515`\, `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641`\, `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531`\, `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca`\, `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a`\, `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c`\, `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c`\, `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6`\, `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f`\, `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a`\, `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613`\, `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8`\, `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614`\, `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `305b8654696d8d000b380841ab764aecbd58d7c8b4d90fcec655479b3abab0c8`\, `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d`\, `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25`\, `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499`\, `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231`\, `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42`\, `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612`\, `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515`\, `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641`\, `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531`\, `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca`\, `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a`\, `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c`\, `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c`\, `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6`\, `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f`\, `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a`\, `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613`\, `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8`\, `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614`\, `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20`\, `cdbf8faab50e82a66182552a2b73cfea1aee69b5332ef04f1be111301f62836c`\, `28133c44960cb6fadaef8477dd467c591e128bb7fd972951300fb29fd686bfe0`\, `2bcd9db9a88c9a9affd13a62f4ac1ff7fdb2d36110c00b6c5daf25c94b2077ba`\, `5c5ac6e8479cda7b2894b213ec6c5c728aab1f9e99400337cd720ccdb323fbe9`\, `43d80a973ef5823aaf75319ec9166f8013a2378f1630bd471c74893bc104989b`\, `5a723d6e0fa19ce9039e90090f7eb29e9160ee694b91d1ec28268b6fc76125dc`\, `dc6e52e2e5ee3569aa121d671a7c8bff1b153d8cf289564d2e1b3023abed6c5b`\, `3d13a40fde2564858bd767eac711f045aea5f8e9bb6aa5d3c0927c6e63d9762c`\, `a553c4cfaf7dba04b86607f9cf91f5a8ac6ed24c69dfc82179e7fe984f1f5de1`\, `9a16b3f0f6496145bd63f90c326d43b260bb2c09c201f2f6cdc9a94800d2d3f5` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `305b8654696d8d000b380841ab764aecbd58d7c8b4d90fcec655479b3abab0c8` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `158690fdb40c27ff7d3b47ce3f186562b5d77e887a9a0d9d1c1c2a2ec676d055` | none |
| c5 | `authorization_check` | 95 | `158690fdb40c27ff7d3b47ce3f186562b5d77e887a9a0d9d1c1c2a2ec676d055` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `38409e41d23c68a8a74c9e4d06a60d648f156651b60d25c340e82b2c6ac6f782` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `0a448d00491165ff8b464e91070b6bf51198f126ff486afd3d837ed7c9e1c7fe` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d`\, `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25`\, `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499`\, `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231`\, `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42`\, `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612`\, `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515`\, `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641`\, `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531`\, `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca`\, `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a`\, `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c`\, `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c`\, `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6`\, `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f`\, `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a`\, `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613`\, `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8`\, `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614`\, `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `305b8654696d8d000b380841ab764aecbd58d7c8b4d90fcec655479b3abab0c8` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b` |
| c11 | `plan` | 95 | `158690fdb40c27ff7d3b47ce3f186562b5d77e887a9a0d9d1c1c2a2ec676d055` | none |
| c12 | `call` | 7 | `305b8654696d8d000b380841ab764aecbd58d7c8b4d90fcec655479b3abab0c8` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f` |
| c14 | `call` | 10 | `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066` | `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515` | `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515`\, `cdbf8faab50e82a66182552a2b73cfea1aee69b5332ef04f1be111301f62836c` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d`\, `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641`\, `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709` |
| c19 | `call` | 12 | `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641` | `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531` | `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d`\, `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641`\, `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531`\, `2bcd9db9a88c9a9affd13a62f4ac1ff7fdb2d36110c00b6c5daf25c94b2077ba` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25`\, `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca`\, `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426` |
| c24 | `call` | 14 | `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca` | `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a` | `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25`\, `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca`\, `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a`\, `5c5ac6e8479cda7b2894b213ec6c5c728aab1f9e99400337cd720ccdb323fbe9` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499`\, `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c`\, `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255` |
| c29 | `call` | 16 | `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c` | `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c` | `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499`\, `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c`\, `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c`\, `43d80a973ef5823aaf75319ec9166f8013a2378f1630bd471c74893bc104989b` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231`\, `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6`\, `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8` |
| c34 | `call` | 18 | `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6` | `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f` | `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231`\, `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6`\, `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f`\, `5a723d6e0fa19ce9039e90090f7eb29e9160ee694b91d1ec28268b6fc76125dc` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f` |
| c39 | `call` | 20 | `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6` | `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a` | `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a`\, `dc6e52e2e5ee3569aa121d671a7c8bff1b153d8cf289564d2e1b3023abed6c5b` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42`\, `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613`\, `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd` |
| c44 | `call` | 22 | `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613` | `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8` | `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42`\, `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613`\, `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8`\, `a553c4cfaf7dba04b86607f9cf91f5a8ac6ed24c69dfc82179e7fe984f1f5de1` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612`\, `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614`\, `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c49 | `call` | 24 | `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614` | `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20` | `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612`\, `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614`\, `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20`\, `9a16b3f0f6496145bd63f90c326d43b260bb2c09c201f2f6cdc9a94800d2d3f5` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a`\, `3d13a40fde2564858bd767eac711f045aea5f8e9bb6aa5d3c0927c6e63d9762c` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515`\, `28133c44960cb6fadaef8477dd467c591e128bb7fd972951300fb29fd686bfe0` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `0a448d00491165ff8b464e91070b6bf51198f126ff486afd3d837ed7c9e1c7fe`\, `74f3c4b375f75765895584d3ea63a9fc1f49ce13581be6f76894ade6b8c4ae77` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `38409e41d23c68a8a74c9e4d06a60d648f156651b60d25c340e82b2c6ac6f782`\, `344ebb3e998d29ef00b9d8f9140f52a0dce16843c09fadcda357b43a7c3f27d1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `305b8654696d8d000b380841ab764aecbd58d7c8b4d90fcec655479b3abab0c8`\, `40d78657c4c04575abf61713f12935cd7cca46d3bb17aff4b321e0f038b65118` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `9425866bea5797617660fd8b17070ad1b3fe233cb23c405c06c2723ee671b891` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d`\, `fc36c7623e22f9a18b58ab5bcaf71d2470f6368e8055478e731d6009b116cb69` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25`\, `ade39dbd702be780a4387fbbb5198c2be95d561095ae2db1f15a93c5d537243d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499`\, `c48f1c4acbe095b58d1dc8fccf639ba0a10ef2ab5b4c73eb8e2f5529c0ceef3d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231`\, `c85d35bbaa7a5f1b303fa8de1d380635e2d545625db11dede2ae5c4f14a40a15` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `79886ef1b7da47dcfb709ba2405f98b8e2927d2a45119ed4ffa9376830128d64` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42`\, `e4abecff59dc7cf6d6e58a9400d1bfb3ec917aca928fd36bb8925ab4a8f544b4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612`\, `d5e0941201e1c757a29b6ad17c77e94dae2b11b3224e9f10de0af54d6b170f1d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `9d02d5ff0847d4dca970e6a5de2895c05f1ec2a268f427a43ef9bcfd7bb9103a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515`\, `212cd64bd0cab95ed87bf7aa97253310d8470bbf8782dea10524fe5ac370be3f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641`\, `bc529e9e0e90db46b89c6dc1f523c0e4a043ecd4ceb8e4f1d3c6c63ecab80806` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531`\, `35e66ad050f4cbf0119b4d148cbea6ee36b8fd6e66ab592e2126447c40c40583` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca`\, `ea5f993c3f657ca7a972e0958448c34dbd154a607f37a991401d99a7205d3ec1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a`\, `24a60922701a7ae950edbc07072c92b1eabac0789499119db994b260acef0252` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c`\, `92388eb9815d86d495ee84db05d02d8c246d1c34a57735326e50c032337d8bdc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c`\, `268d581cdbf053843a01baf55776af7301be0be38c144cdddc4e9fa6f6714366` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6`\, `3d3575edf81674d55f44c3a1a8151ce7c7e69e2b520bc174414b85ae9e4094b3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f`\, `731ab1239c82136423ba9085c8c964d91c6d1c8c00aeaaf8c3039b8278f8a9f8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `f94a6aa6a3761ab5503a7d35b7ac704a9add38cfb73cbb90b2993d387dcbc18d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a`\, `35444b22899c0c4f22333032f6cbe7b2870cf3e50623d4a2efd969140ed1dddb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613`\, `2d85900bdb762bbe2cbe5aacb5289a2e064f756609381b1c1b832286bf54fc9d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8`\, `72e58a7c65f4b46fae8458552a3d76f9f363ca161f0076f9c1565b8a72c16468` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614`\, `1e6e8eb8550f3de70fde0a2ed191a45e34bed7831f0cce4e4a660a18a319d0a3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20`\, `158690fdb40c27ff7d3b47ce3f186562b5d77e887a9a0d9d1c1c2a2ec676d055` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `0a448d00491165ff8b464e91070b6bf51198f126ff486afd3d837ed7c9e1c7fe`\, `38409e41d23c68a8a74c9e4d06a60d648f156651b60d25c340e82b2c6ac6f782`\, `305b8654696d8d000b380841ab764aecbd58d7c8b4d90fcec655479b3abab0c8`\, `f7162c33194d7a576b0bc73ea06f03317f8bf02e6023e9d7c5fae3523283fd32`\, `d7d5684b17d53ba5c501c67f0594a4f2f1ab7a3adf0b0a99d5dd68dc5b41ae7d`\, `0d48c6bda7ab03c0d62cc9ec100dbddcbbd8c23c38aebbd271ee85bd311cda25`\, `658903b6d6a5a26ebef95f8ae09af10a3c0dc0393c33b11e9a7a9d65b45ed499`\, `8ed579269ab1572973d97d4d3b89c722b189153f1cc1692c7d409beccffbf231`\, `7f48527a3d4b75436de04979e8606e9d4a640f892dc72a543a4fb9bf95a2fa09`\, `f83ee16f0ffb606913e4bc40bfa1342365fdceac051c90dcde3874c77bb57d42`\, `f860fcf07c6e483d4dd5914d9a0881e3f5ccbf0860fa1e65bfc99439f6ebe612`\, `08808e6b8352a46f0c8e78fa6f25db99ff026a10d36320c8f6be346513baa066`\, `a0e1e1914c51275048f2a73f4827b420801522348f753a4f43fa1c2b4dd56515`\, `75e94a5173e2626bfec4d841916c3b8d7e35d59d946eab6b2fad4ccb09069641`\, `4a5377db15bf6799ecff3c8ae1a2b3e0263874c595d69f2901dea66b935a0531`\, `59b46a3e357fbee70b447ee5eda2d10e93f060004ea1d7b5f6276324c05f8bca`\, `ba29441df65fda3fb5366d71025010890d0d74f914514eb244e2f6dd3e07129a`\, `6404ccb4f4de1f7910f24f88aa6b59dbbd715e9ccc5ed5b79285e1b5c351ab9c`\, `896a28eecafa069d1feeba23bf954c6391dc6d3e3148c76debc38b720426e79c`\, `014e16c4011d53a61fc2a5a9c80a8e7c390adaf34331f5723431d2034cc82bf6`\, `c2390dc431d546fb5c2d3cdbecdbe971486119242ec56f9449b360759243448f`\, `d5392231a3fb20953f32fd68309b04bd33c1195e8913e15220be2b3a3ae7cbe6`\, `bfc574220abb5df9a7a0356c4ee82493cf3e691d6ab5499d953a81370fb1bc2a`\, `cd72aaf6edf5ed819741bc62f1d43b6990c9221bfa83cbc2c86d766471912613`\, `29a51ba99621e00d1aca18ac621780d5c31423948a2d845a5ce7b16051f78ad8`\, `14869fa0dda51ae84deb82a038a980492ac5aa760e4e164ec412f8075d417614`\, `8a09db3762b4dc6a2cb4a3ce982359d0c26bbe56a5a00ddafe6c279e32277b20`\, `74f3c4b375f75765895584d3ea63a9fc1f49ce13581be6f76894ade6b8c4ae77`\, `344ebb3e998d29ef00b9d8f9140f52a0dce16843c09fadcda357b43a7c3f27d1`\, `40d78657c4c04575abf61713f12935cd7cca46d3bb17aff4b321e0f038b65118`\, `9425866bea5797617660fd8b17070ad1b3fe233cb23c405c06c2723ee671b891`\, `fc36c7623e22f9a18b58ab5bcaf71d2470f6368e8055478e731d6009b116cb69`\, `ade39dbd702be780a4387fbbb5198c2be95d561095ae2db1f15a93c5d537243d`\, `c48f1c4acbe095b58d1dc8fccf639ba0a10ef2ab5b4c73eb8e2f5529c0ceef3d`\, `c85d35bbaa7a5f1b303fa8de1d380635e2d545625db11dede2ae5c4f14a40a15`\, `79886ef1b7da47dcfb709ba2405f98b8e2927d2a45119ed4ffa9376830128d64`\, `e4abecff59dc7cf6d6e58a9400d1bfb3ec917aca928fd36bb8925ab4a8f544b4`\, `d5e0941201e1c757a29b6ad17c77e94dae2b11b3224e9f10de0af54d6b170f1d`\, `9d02d5ff0847d4dca970e6a5de2895c05f1ec2a268f427a43ef9bcfd7bb9103a`\, `212cd64bd0cab95ed87bf7aa97253310d8470bbf8782dea10524fe5ac370be3f`\, `bc529e9e0e90db46b89c6dc1f523c0e4a043ecd4ceb8e4f1d3c6c63ecab80806`\, `35e66ad050f4cbf0119b4d148cbea6ee36b8fd6e66ab592e2126447c40c40583`\, `ea5f993c3f657ca7a972e0958448c34dbd154a607f37a991401d99a7205d3ec1`\, `24a60922701a7ae950edbc07072c92b1eabac0789499119db994b260acef0252`\, `92388eb9815d86d495ee84db05d02d8c246d1c34a57735326e50c032337d8bdc`\, `268d581cdbf053843a01baf55776af7301be0be38c144cdddc4e9fa6f6714366`\, `3d3575edf81674d55f44c3a1a8151ce7c7e69e2b520bc174414b85ae9e4094b3`\, `731ab1239c82136423ba9085c8c964d91c6d1c8c00aeaaf8c3039b8278f8a9f8`\, `f94a6aa6a3761ab5503a7d35b7ac704a9add38cfb73cbb90b2993d387dcbc18d`\, `35444b22899c0c4f22333032f6cbe7b2870cf3e50623d4a2efd969140ed1dddb`\, `2d85900bdb762bbe2cbe5aacb5289a2e064f756609381b1c1b832286bf54fc9d`\, `72e58a7c65f4b46fae8458552a3d76f9f363ca161f0076f9c1565b8a72c16468`\, `1e6e8eb8550f3de70fde0a2ed191a45e34bed7831f0cce4e4a660a18a319d0a3`\, `158690fdb40c27ff7d3b47ce3f186562b5d77e887a9a0d9d1c1c2a2ec676d055` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `158690fdb40c27ff7d3b47ce3f186562b5d77e887a9a0d9d1c1c2a2ec676d055` | none |
| c84 | `call` | 3 | `0a448d00491165ff8b464e91070b6bf51198f126ff486afd3d837ed7c9e1c7fe` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `38409e41d23c68a8a74c9e4d06a60d648f156651b60d25c340e82b2c6ac6f782` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
