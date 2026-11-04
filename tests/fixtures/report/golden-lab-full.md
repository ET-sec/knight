# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/2`\.

As of audit chain entry 67\, hash `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77`\. That entry was written `2026-10-29T10:00:00.554000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 27\, on 1 target\. <!--claim:c1-->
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

Only findings a second tool reproduced appear here\.

### Finding `F-0e6e1e0e138feb62a11c7b8b`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\. <!--claim:c13-->
- Replay 1 of 3\: run `v1`\, entry 10\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c14-->
- Replay 2 of 3\: run `v1`\, entry 27\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c15-->
- Replay 3 of 3\: run `v1`\, entry 29\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c16-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.536000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\, request SHA\-256 `8132575e57a1ad64b639b1b51da6ed82a13bec18234e42d111b1cf49bd2ca986`\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\. <!--claim:c18-->
- Replay 1 of 3\: run `v1`\, entry 12\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c19-->
- Replay 2 of 3\: run `v1`\, entry 31\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c20-->
- Replay 3 of 3\: run `v1`\, entry 33\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c21-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c18-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.540000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-47426900c8e81143691457d2`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/styles.css`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/styles.css`\, request SHA\-256 `fdbac51e2a54fbc81b952fe5eebf3e5b5a9965c86b2e8885479cb1d2e7ff4ea9`\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\. <!--claim:c23-->
- Replay 1 of 3\: run `v1`\, entry 14\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c24-->
- Replay 2 of 3\: run `v1`\, entry 35\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c25-->
- Replay 3 of 3\: run `v1`\, entry 37\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c26-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.542000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-4a72dcbc505c2eedc6071191`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/robots.txt`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/robots.txt`\, request SHA\-256 `eea54eab04778e9239491a6342aa83232453e7184836eadb8b97bcec05a8c1c3`\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\. <!--claim:c28-->
- Replay 1 of 3\: run `v1`\, entry 16\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c29-->
- Replay 2 of 3\: run `v1`\, entry 39\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c30-->
- Replay 3 of 3\: run `v1`\, entry 41\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c31-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c28-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.544000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9902535f468d328b1bd46f66`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\, request SHA\-256 `3802fb27c84465040385cdcf1784b644cae970693b72dc776b75c2c9c1894761`\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\. <!--claim:c33-->
- Replay 1 of 3\: run `v1`\, entry 18\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c34-->
- Replay 2 of 3\: run `v1`\, entry 43\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c35-->
- Replay 3 of 3\: run `v1`\, entry 45\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c36-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c33-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.546000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b409519ef0cee141b57b1316`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\. <!--claim:c38-->
- Replay 1 of 3\: run `v1`\, entry 20\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c39-->
- Replay 2 of 3\: run `v1`\, entry 47\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c40-->
- Replay 3 of 3\: run `v1`\, entry 49\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c41-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c38-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.548000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e119e400e68ea5ba2f9e5388`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\, request SHA\-256 `2b963ce961e4171d7aff156db43b2dd7e828ee6c12453a1fad7c6993ab03d7f9`\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\. <!--claim:c43-->
- Replay 1 of 3\: run `v1`\, entry 22\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c44-->
- Replay 2 of 3\: run `v1`\, entry 51\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c45-->
- Replay 3 of 3\: run `v1`\, entry 53\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c46-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c43-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.552000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-eced6115b05184b3f7b87b18`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp`\, request SHA\-256 `3606ed202413843a7f85b7447e02fdfdeea5cf23b820829b32568f45c66f9374`\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\. <!--claim:c48-->
- Replay 1 of 3\: run `v1`\, entry 24\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c49-->
- Replay 2 of 3\: run `v1`\, entry 55\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c50-->
- Replay 3 of 3\: run `v1`\, entry 57\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c51-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c48-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.554000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f0ceacf0966df9640c87281d`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\. <!--claim:c38-->
- Replay 1 of 3\: run `v1`\, entry 20\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c39-->
- Replay 2 of 3\: run `v1`\, entry 47\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c40-->
- Replay 3 of 3\: run `v1`\, entry 49\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c41-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c38-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.550000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-fd336b06541a3f8e5663f986`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000021000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\. <!--claim:c13-->
- Replay 1 of 3\: run `v1`\, entry 10\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c14-->
- Replay 2 of 3\: run `v1`\, entry 27\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c15-->
- Replay 3 of 3\: run `v1`\, entry 29\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c16-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.538000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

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

No stop or incident was recorded as of audit chain entry 67\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: recon\, scan\, verify\. <!--claim:c1-->
- Tool `naabu`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c7-->
- Tool `nmap`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `request`\: risk class verify\, 24 runs\. <!--claim:c9-->
- Tool `zap`\, profile `baseline`\: risk class scan\, 1 run\. <!--claim:c10-->

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Candidate `F-36f3ce4c4444990329784a35`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-4c844c89cab4ded0794d14d6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-6466746b480c213b3e69f98b`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-96c0fe7f4fda4c24378f358e`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-ab01e18eb0b82ce40fdff9a6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Run `s1`\, record `20261029T100000007000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c55-->
- Run `s2`\, record `20261029T100000014000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c56-->
- Run `z1`\, record `20261029T100000021000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000046000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c14-->
- Run `v1`\, record `20261029T100000067000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c19-->
- Run `v1`\, record `20261029T100000088000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c24-->
- Run `v1`\, record `20261029T100000109000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c29-->
- Run `v1`\, record `20261029T100000130000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c34-->
- Run `v1`\, record `20261029T100000151000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c39-->
- Run `v1`\, record `20261029T100000172000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c44-->
- Run `v1`\, record `20261029T100000193000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c49-->
- Run `v1`\, record `20261029T100000218000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c15-->
- Run `v1`\, record `20261029T100000239000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c16-->
- Run `v1`\, record `20261029T100000260000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c20-->
- Run `v1`\, record `20261029T100000281000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c21-->
- Run `v1`\, record `20261029T100000302000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c25-->
- Run `v1`\, record `20261029T100000323000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c26-->
- Run `v1`\, record `20261029T100000344000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c30-->
- Run `v1`\, record `20261029T100000365000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c31-->
- Run `v1`\, record `20261029T100000386000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c35-->
- Run `v1`\, record `20261029T100000407000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c36-->
- Run `v1`\, record `20261029T100000428000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c40-->
- Run `v1`\, record `20261029T100000449000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c41-->
- Run `v1`\, record `20261029T100000470000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c45-->
- Run `v1`\, record `20261029T100000491000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c46-->
- Run `v1`\, record `20261029T100000512000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c50-->
- Run `v1`\, record `20261029T100000533000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c51-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `c53d1d46b5f742b5be46aef95df13b83e30012c4d9f54aeb8a7b1b9871d02caf`\, `261e426ff3aa020c4649d5cf5f6bd721218c2eff74a19a4e7748b2eab0ef017a`\, `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a`\, `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e` | `dbe5f0e11801d7feaad7c8c42fcd5d660ee5eeeba0746da5a6af4fdcd0882780`\, `c15b79e005204f140bf309e8f09d83dcc75601e5052ab7f62ec1e896b5e78fdd`\, `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a`\, `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e`\, `33337861c0e740647e7c484cba6dd3cd22b92695223fde79406836229363234d`\, `67adf276539f18950bfaf72265b2b707c8a666fb487d9e3da2fdc48941061ad5`\, `85e0a7bd55fbbb32f43f516f58ff7c90fe70b8a1c29f30d961460d266a889353`\, `122057733f934005e9e2a83e72c94cfe36dd43ef03ac2a819491dd80479bf720`\, `7299afa3ebdcc19b50cdce3d3f6cbd69c864a3f9f4dde624601722dfa40c8a02`\, `85034351c003b65ced8936d62474bec9d6278332e2b2f53d1f1a57524d4c7ca6`\, `52bb2f92190dcfbeacfaf65a3693cb994a6b1bc1967709b02e61221e3160c210`\, `844f839ec425183b86b61bcc87ac480e83ee3e4a2d39681fc46e24d0c62ffaa6`\, `80e490c3e1304cca1b033e6a80eb899742b377cd7aae9dc62f29e02a081565d8`\, `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 67 | `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | none |
| c5 | `authorization_check` | 67 | `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 5 | `261e426ff3aa020c4649d5cf5f6bd721218c2eff74a19a4e7748b2eab0ef017a` | `c15b79e005204f140bf309e8f09d83dcc75601e5052ab7f62ec1e896b5e78fdd` |
| c8 | `call` | 3 | `c53d1d46b5f742b5be46aef95df13b83e30012c4d9f54aeb8a7b1b9871d02caf` | `dbe5f0e11801d7feaad7c8c42fcd5d660ee5eeeba0746da5a6af4fdcd0882780` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e` | `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c10 | `call` | 7 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0` |
| c11 | `plan` | 67 | `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | none |
| c12 | `call` | 7 | `51e7846817cfd354a88b0c5b0cd8b3879df087daa3388ed81ae6338847ec4b7a` | `253e2bb41e37da41d34a94f2983b0b6d9296e6c2f3d72fd0b288fb88e54137e0`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951` | `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3` |
| c14 | `call` | 10 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386` | `5d1a0e5ec73693e3f6a39c5f952c8000805e25fe439b2bd5d9047a2ef9b11ca2`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0` | `1ae7399ec5746971099e67cfc9c2171fdb2c567e21a4df52915e1b71dfffdf59`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951` | `38286b7d9612f7c358abbf315cad591f50b965e89674140161e74050268574e3`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `33337861c0e740647e7c484cba6dd3cd22b92695223fde79406836229363234d` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f` | `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0` |
| c19 | `call` | 12 | `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448` | `2b7ba9db8cb3ae49f40cc535d021a2c68081d6f58fffb27f453698445912e049`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98` | `67d3fe59eafa5456fbdc879a7d98d7edafc1cf8c8f66e02f70d0540cdc9f6feb`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f` | `5e1843a5ccd2b8e670d7c0237672d9c41606067284ead3bc4e215cc5fce26dc0`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `6905e538c476b7a85d1c789c48fc8c701d78d7e47dce4d06b8b1c3befe2c2448`\, `64d02aa69b794b45f3745f7c7aaa6ee0c4e8b6b08544ade7e4eb46b5f1331b98`\, `6706726f5aadd9c46d5b13acad34255fec4b52d84fae6dd2538c511c6c199c6f`\, `85e0a7bd55fbbb32f43f516f58ff7c90fe70b8a1c29f30d961460d266a889353` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba` | `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd` |
| c24 | `call` | 14 | `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330` | `1d3dccd85a35df2e9a54c57bd1cd507ff0cdf741dc69e1744a20725e3a818d58`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50` | `a31d3e1f0748c2c8414cfc7569517a3aa3fd6f0f38f88f90e55ccf646afb4b1d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba` | `66e454373a23dbb3329e9a9868524750151864da6779b58596ebfa10c5fbdbbd`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `be2dc75c7350c7af3c395501b91333985c5bf4cd8da21f6dee6f89946c9f5330`\, `ef6eae19600d1692c8aef53e61af1027c3df98dd60c63b595f5e3fedb7afac50`\, `a25ca70307b6d8a8ce5b09bfe4cca1afe1c15290f3c9cbd515b64738bd9ce1ba`\, `122057733f934005e9e2a83e72c94cfe36dd43ef03ac2a819491dd80479bf720` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54` | `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d` |
| c29 | `call` | 16 | `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e` | `ee64adefce2866a7e84b7855f787e79b20f10eacd751510ca95458769a3b7dd5`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf` | `c605c8a9c2c635865fe8994bb34fb9290779a947d193fe3529ff12e0a2dc0432`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54` | `eb88443de49509c5ac663b11094af0f6a7f0bf66a8c576b49721bb9a23b04b0d`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `6db20160e7514df8791eabe7dafd8504b2cc738051f2537abe8a1a98c631040e`\, `5be8b75bfd79f4135957af20dac15b1f23c5faf2156e2e96471d2ca86f2f6dcf`\, `97b1c036eda8f048b500871667f4ba21cad8ff2168ebcfe4f057771123d51a54`\, `7299afa3ebdcc19b50cdce3d3f6cbd69c864a3f9f4dde624601722dfa40c8a02` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70` | `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06` |
| c34 | `call` | 18 | `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4` | `6595aa20cb61bad1d28de25b9996eb2fe77104a7523cac8aa12ecb7dad6f862b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a` | `ac368eb9a57177fc2bc00ab9fbd95d5304891ba511c90f2d10fc33521d27d593`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70` | `11366f66e885e2c292fb8c3039c20671d6db9e20107185bde488f3c0e9e88d06`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `265c5149e353c10600e963c51903048b33be96f95c7863cebce2fe27c28de9f4`\, `75c0e77505d815fd498eea887c1a23b1a81c56410e94319716389fe31fb3224a`\, `06456cdaf4f7c08a192a1eb9b3c0a97bfd5ec8e3a60f7a9fec1b01b02f3b6f70`\, `85034351c003b65ced8936d62474bec9d6278332e2b2f53d1f1a57524d4c7ca6` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b` | `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05` |
| c39 | `call` | 20 | `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491` | `ef0c54a764861b1e1370534552d6cf23f5b19b39ab15408ae2ffa6445351f833`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b` | `419522d8bb0014bacb1eaaeafa1a7add73480da115af49ebffc09e4875bc4940`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b` | `678262ad121d3dd129737d93798a69bebc81c4510ee43df5ca68d86e02e92b05`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `52bb2f92190dcfbeacfaf65a3693cb994a6b1bc1967709b02e61221e3160c210` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5` | `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49` |
| c44 | `call` | 22 | `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3` | `6304590741336ba73c3ebb9a56bb190677972ee16201b03d0c36bdd1b55c4d0a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002` | `8a82c8915e11e56cc4c2d6bac0c9de1c17911b824c97db56a5854f46356d0011`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5` | `46f30b5eea447e50aad688aacf99521490cf9e575e8ae832166ac7c3d6c5cb49`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `70a2c166af3b94c20bcdf1acfd6b824247a0bfeb1e0157901588c60716b354a3`\, `0e903f8facd46093b109e6b86df344d1911ba9fed16b8bb9eadad0aa92e9f002`\, `7443ace42acb234f0afdfaf295355782d96d97e041fa53ffbd0a2121726016a5`\, `80e490c3e1304cca1b033e6a80eb899742b377cd7aae9dc62f29e02a081565d8` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e` | `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172` |
| c49 | `call` | 24 | `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66` | `341bb2314d4715e47502f85b5b669e44b6ae2a9f3dded712bdd7cff6bdc9e8ee`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e` | `164913d43ce1c3a8081749b338f671961015b703d1ab8c3c19893ca85c220ff7`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e` | `230d2ce64f3e8cecce01c91dd1dbbe9737ed6e4f27721c3bcf3e8d70bd163172`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `06f77bbc3a1a20db6770583dc0ab29a79d7d0573ca79df102fbc0630344eda66`\, `3d174a70ab1e39f14754501b5890799e61307bf7b0602bf35f813cc3a979305e`\, `61ff1c4d000fb668c7be6b12c248c38a94c8834808e92ea688345736b1de426e`\, `c3e8092310fa20611eef2abf0f8f0bcdb2079808bb072a1dc89a244b26c61f77` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `f12444258b7fa71163036c7cd93ada2c24f9cb10b3888fae97c59b2a9bdec491`\, `8e4ec2b6785ee415222de56a2c0910529200325820cd76f7705abe550dcea05b`\, `9011a7ec499cc1ec190b1c47f260cc9003ff814e2dd6c9a6edb7d03f382bd99b`\, `844f839ec425183b86b61bcc87ac480e83ee3e4a2d39681fc46e24d0c62ffaa6` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `bc23e5bc739d5835499f6c73b4a527d3eff404dd0ffd3dc46086a2832822a386`\, `fffeb5c88d7d7fc9225e405f011f3883930959041c22ad98f70b51fbf164f9a0`\, `b9955e723d357245b6237a58fc5dd3e7e8d32cf2180d84fc80b5fa918f39f951`\, `67adf276539f18950bfaf72265b2b707c8a666fb487d9e3da2fdc48941061ad5` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `call` | 3 | `c53d1d46b5f742b5be46aef95df13b83e30012c4d9f54aeb8a7b1b9871d02caf` | `dbe5f0e11801d7feaad7c8c42fcd5d660ee5eeeba0746da5a6af4fdcd0882780`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c56 | `call` | 5 | `261e426ff3aa020c4649d5cf5f6bd721218c2eff74a19a4e7748b2eab0ef017a` | `c15b79e005204f140bf309e8f09d83dcc75601e5052ab7f62ec1e896b5e78fdd`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
