# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/2`\.

As of audit chain entry 66\, hash `fbee95c4791754da68b8a7719289601e71e03c526d60158dcc2893d59635a0bb`\. That entry was written `2026-10-29T10:00:00.553000Z`\.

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
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\. <!--claim:c13-->
- Replay 1 of 3\: run `v1`\, entry 9\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c14-->
- Replay 2 of 3\: run `v1`\, entry 26\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c15-->
- Replay 3 of 3\: run `v1`\, entry 28\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c16-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 57\, written `2026-10-29T10:00:00.535000Z`\, judged on replay entries 9\, 26 and 28\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/assets/public/favicon_js.ico`\, request SHA\-256 `8132575e57a1ad64b639b1b51da6ed82a13bec18234e42d111b1cf49bd2ca986`\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\. <!--claim:c18-->
- Replay 1 of 3\: run `v1`\, entry 11\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c19-->
- Replay 2 of 3\: run `v1`\, entry 30\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c20-->
- Replay 3 of 3\: run `v1`\, entry 32\, evidence `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, sends 1\. <!--claim:c21-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c18-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.539000Z`\, judged on replay entries 11\, 30 and 32\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-47426900c8e81143691457d2`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/styles.css`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/styles.css`\, request SHA\-256 `fdbac51e2a54fbc81b952fe5eebf3e5b5a9965c86b2e8885479cb1d2e7ff4ea9`\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\. <!--claim:c23-->
- Replay 1 of 3\: run `v1`\, entry 13\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c24-->
- Replay 2 of 3\: run `v1`\, entry 34\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c25-->
- Replay 3 of 3\: run `v1`\, entry 36\, evidence `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, sends 1\. <!--claim:c26-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c23-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.541000Z`\, judged on replay entries 13\, 34 and 36\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-4a72dcbc505c2eedc6071191`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/robots.txt`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/robots.txt`\, request SHA\-256 `eea54eab04778e9239491a6342aa83232453e7184836eadb8b97bcec05a8c1c3`\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\. <!--claim:c28-->
- Replay 1 of 3\: run `v1`\, entry 15\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c29-->
- Replay 2 of 3\: run `v1`\, entry 38\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c30-->
- Replay 3 of 3\: run `v1`\, entry 40\, evidence `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, sends 1\. <!--claim:c31-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c28-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.543000Z`\, judged on replay entries 15\, 38 and 40\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9902535f468d328b1bd46f66`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/coupons_2013.md.bak`\, request SHA\-256 `3802fb27c84465040385cdcf1784b644cae970693b72dc776b75c2c9c1894761`\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\. <!--claim:c33-->
- Replay 1 of 3\: run `v1`\, entry 17\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c34-->
- Replay 2 of 3\: run `v1`\, entry 42\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c35-->
- Replay 3 of 3\: run `v1`\, entry 44\, evidence `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, sends 1\. <!--claim:c36-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c33-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.545000Z`\, judged on replay entries 17\, 42 and 44\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b409519ef0cee141b57b1316`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\. <!--claim:c38-->
- Replay 1 of 3\: run `v1`\, entry 19\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c39-->
- Replay 2 of 3\: run `v1`\, entry 46\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c40-->
- Replay 3 of 3\: run `v1`\, entry 48\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c41-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c38-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.547000Z`\, judged on replay entries 19\, 46 and 48\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e119e400e68ea5ba2f9e5388`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp/eastere.gg`\, request SHA\-256 `2b963ce961e4171d7aff156db43b2dd7e828ee6c12453a1fad7c6993ab03d7f9`\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\. <!--claim:c43-->
- Replay 1 of 3\: run `v1`\, entry 21\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c44-->
- Replay 2 of 3\: run `v1`\, entry 50\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c45-->
- Replay 3 of 3\: run `v1`\, entry 52\, evidence `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, sends 1\. <!--claim:c46-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c43-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.551000Z`\, judged on replay entries 21\, 50 and 52\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-eced6115b05184b3f7b87b18`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/ftp`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/ftp`\, request SHA\-256 `3606ed202413843a7f85b7447e02fdfdeea5cf23b820829b32568f45c66f9374`\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\. <!--claim:c48-->
- Replay 1 of 3\: run `v1`\, entry 23\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c49-->
- Replay 2 of 3\: run `v1`\, entry 54\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c50-->
- Replay 3 of 3\: run `v1`\, entry 56\, evidence `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, sends 1\. <!--claim:c51-->
- Criteria the replies were judged by\: `[{"kind": "status_is", "name": "status", "value": "2xx"}, {"kind": "header_absent", "name": "content-security-policy", "value": null}]`\. <!--claim:c48-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.553000Z`\, judged on replay entries 23\, 54 and 56\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f0ceacf0966df9640c87281d`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/sitemap.xml`\, request SHA\-256 `c6eb3051b9c56f093280ec327837052aa0eef376a97aff8e0dc84fa0c934e8ac`\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\. <!--claim:c38-->
- Replay 1 of 3\: run `v1`\, entry 19\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c39-->
- Replay 2 of 3\: run `v1`\, entry 46\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c40-->
- Replay 3 of 3\: run `v1`\, entry 48\, evidence `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, sends 1\. <!--claim:c41-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c38-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.549000Z`\, judged on replay entries 19\, 46 and 48\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-fd336b06541a3f8e5663f986`\: `Cross-Domain Misconfiguration`

- Affected\: `juice-shop.lab.test`\, `GET` `http://juice-shop.lab.test:3000/`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Evidence excerpt the scanner kept\: `Access-Control-Allow-Origin: *`\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Reproduced by lane `web`\, tool `replay`\, profile `request`\, run `v1`\: `GET` `http://juice-shop.lab.test:3000/`\, request SHA\-256 `18a5b7787a1fdfa5381aeb6a544292017d236e0995add54c480e1f724372e9a5`\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\. <!--claim:c13-->
- Replay 1 of 3\: run `v1`\, entry 9\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c14-->
- Replay 2 of 3\: run `v1`\, entry 26\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c15-->
- Replay 3 of 3\: run `v1`\, entry 28\, evidence `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, sends 1\. <!--claim:c16-->
- Criteria the replies were judged by\: `[{"kind": "header_matches", "name": "access-control-allow-origin", "value": "^\\*$"}]`\. <!--claim:c13-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.537000Z`\, judged on replay entries 9\, 26 and 28\: `all 3 replies met every criterion`\. <!--claim:c54-->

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

No stop or incident was recorded as of audit chain entry 66\.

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
- Run `s1`\, record `20261029T100000006000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c55-->
- Run `s2`\, record `20261029T100000013000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c56-->
- Run `z1`\, record `20261029T100000020000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000045000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c14-->
- Run `v1`\, record `20261029T100000066000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c19-->
- Run `v1`\, record `20261029T100000087000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c24-->
- Run `v1`\, record `20261029T100000108000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c29-->
- Run `v1`\, record `20261029T100000129000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c34-->
- Run `v1`\, record `20261029T100000150000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c39-->
- Run `v1`\, record `20261029T100000171000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c44-->
- Run `v1`\, record `20261029T100000192000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c49-->
- Run `v1`\, record `20261029T100000217000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c15-->
- Run `v1`\, record `20261029T100000238000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c16-->
- Run `v1`\, record `20261029T100000259000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c20-->
- Run `v1`\, record `20261029T100000280000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c21-->
- Run `v1`\, record `20261029T100000301000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c25-->
- Run `v1`\, record `20261029T100000322000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c26-->
- Run `v1`\, record `20261029T100000343000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c30-->
- Run `v1`\, record `20261029T100000364000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c31-->
- Run `v1`\, record `20261029T100000385000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c35-->
- Run `v1`\, record `20261029T100000406000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c36-->
- Run `v1`\, record `20261029T100000427000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c40-->
- Run `v1`\, record `20261029T100000448000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c41-->
- Run `v1`\, record `20261029T100000469000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c45-->
- Run `v1`\, record `20261029T100000490000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c46-->
- Run `v1`\, record `20261029T100000511000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c50-->
- Run `v1`\, record `20261029T100000532000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c51-->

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
| c1 | `call` | 2\, 4\, 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 26\, 28\, 30\, 32\, 34\, 36\, 38\, 40\, 42\, 44\, 46\, 48\, 50\, 52\, 54\, 56 | `1240c7a9f264fd28d099c75ef39003cece1bd52714dddd32519ac5ce3dc42128`\, `780e263ad0543d85c35532d141983af0ee53f9404cd029c35efcf45aadd09306`\, `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb`\, `0f0b3fe5c95e2b6f69550dcf3ab58f9322de7d9ee9f676fb7c8c76643003541e`\, `64d0cfee3eef1983bb02204326874f5b56efcb7d4e2acbd4d22ba259395fa092`\, `c4c82b3a2a1c35e187695e1903d6c6ffcb4e14b0f1c4891025f1b94de984646a`\, `2878df34ddc5ede70a390bb9d13d791175b0b921a32321e14326823c1b2099c8`\, `34b088a21a58635d24cc11b1d3981d822278aefd05f97aad89fc8437a05cbab7`\, `5fc5998884bbeb4a59a42fa1f78d2ddd4e96cca37238c98033b8d8ccf1e17939`\, `3a98c52b969775234dbbc6dd79dffffe341ce88d92058965e95fc39a8a87f4ee`\, `3235cdb6419a9879b289143cef3430bac96b87ddf87dc223d402b479b171e07d`\, `40e8a213f232d66a94e5fcc83c51eb553c4a45f79e5c81a1385ee8b0682e40d7`\, `0459d990a84a0af11e75213a954dfa23cbb189744fff071471926b02e2360f1e`\, `1280d13f706df4deae1aace491d36446d4403c629160c0e48b45cef612af7033`\, `0a3636e8efe3df1c00846d29847aa339dfdff46c2ff068799402c801be7e7be6`\, `cb95dfdb7a451e791ac3645bf55bdd293a69901719f8772c8ad52a66d982e4a3`\, `04120dbba90a97ea0bcaee61f60805ab12e741dcb799fbb97221e59deb81ab30`\, `9aec89fa0f43ff35fbc873a3c69d845bc7ba3d1ee88a155c24bc0307e6a7a434`\, `0dc45c3b417e6466e387df96945e63c47e584cff45bf18ac15e94a818d66ae9b`\, `bd22db37c55517452408482ede61c2999a1d152d6e4d838f8f8a2671306a3f69`\, `9341803f32cc2e7a74036493a2d94897dd5db6df7e78025bb2a2981f6fdd64b3`\, `9368b78f732df305f6a6d46b9eb124f367847f70d6e2d567437bd0d48930f437`\, `3ca6c87c604b9d278200738c558006d0743f838a9db73f33651ee7462b839fd3`\, `a3322992c00f8d075cca271c27f1b5c0ea7abe19a6ee574971769815accc170e`\, `bd1fc4ab1a0d7f0fa63ed01adbfe4a914678ae2236873f466adc87fe3dcedc77`\, `f80a20c927338951591e87f64621b4c2f241ff64303b5f8b13b2a1597f83f016`\, `313f768bee594ceb4dbb588c8d920e54419587aeca4d6d1d60b32796ca5078c2` | `c7a82d5504a7bd7fcd8d9102ad34994fa0632fbf2d89f237032f63707b1b1610`\, `6b63d7b3cfc55d97177989a976b0fdb34d137c851a7fc6e923d1cbbcf6c5bffe`\, `8416e3659e7e6862cef2832b080566f121aedd46bb08d6b73b82881a9a8bea12`\, `68fc0bb245a0911562e53817df736ba4df823faae6bdc3b7a828b540632cfb6d`\, `ae022c4f2642ef5eb10a5c00f0793b9ada153a486f850712281183e0c59928d1`\, `5b68ffdf381d806f54635cf844f6f9784c4debbac4484eb61a62638623150c74`\, `72b9c602ae76cea1331d22027825c524d90b663a93638db15f598595562d14bf`\, `f67f3200dfcaf9df691dfa79929b1967d488af92cde15d924c77a0fe81848994`\, `81cd1fc3e1040a3cee21868e6180e21985fe9e29eea531cb07a436b281ccc810`\, `483dfb77ea03f0f8e32845d8b4abd58d5b95fa6aba289732ab6cf328fcb163b0`\, `1aeed94c4e5c759e1ff88915b79eb29fd606940e9bc273378d1021a66beae866`\, `2cfcf4fe96adf2095d045f47cdf7d292d11fc3e1ef255f9f771c2d2b105c705a`\, `2ddaa1dc2d9becbbdb9346aa3f70844897e4d4ae580f196855d2eaf1bd019623`\, `91112f3a50ed83a7a04a045369a389ca9e8f4e271f6e5c729aaa549836eff096`\, `8c54d4fe1e14adcd1c2674513f13f0064beb5cee8b9cd8be52393f8f2dd055ed`\, `2037a891bf5e29be23b6ca645d83c36e090e7a2724acedc5c2a46359012e25ad`\, `6fdfb613735ebaa49ce21968a8a4a79a2663a31a0067a17de7e82980cd8c5f8f`\, `29050a6692dc6bd973a4c50de314a9cbbd01fdcf0a6ba47fbf37832bfef90b4a`\, `e14e23808676075df0feaaef83820de9546a754c24afdd5c7884e8951030318a`\, `7ab91bc348b4e8041831f4c6d5c715724d87abbe1384f05020a638751d8bc3a3`\, `2bb3f5d6fb89b2e35b9c61439eb2f05d5d2bba7689c3c1680c7564a5837e9366`\, `ca04f6f3733da416a5bf40bd4ed2b2e07ae827d79727c537ce316f5a2c5f4ab9`\, `2daf84367f4ab3256549885f179d750742f64a3438c6950d61de0071b0549116`\, `b0c5e6ce9c1d80332399d4e601a250018ebdd502f0e9764f5679794b425001d7`\, `7c44f7c9b91f8023714bf14192bf65da2dbb9ba21cb7835ed5403ecfd86e03a2`\, `4c33c24a83d6947d7c61a5c2f23f083fe8dfcef5987ed7133cdfd67e9e4a1ce7`\, `8ab4f39aa2498b4505645ebb7ae31d328991c70feff5c8937109eaa7d48e0e1b` |
| c2 | `finding` | 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 26\, 28\, 30\, 32\, 34\, 36\, 38\, 40\, 42\, 44\, 46\, 48\, 50\, 52\, 54\, 56\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb`\, `0f0b3fe5c95e2b6f69550dcf3ab58f9322de7d9ee9f676fb7c8c76643003541e`\, `64d0cfee3eef1983bb02204326874f5b56efcb7d4e2acbd4d22ba259395fa092`\, `c4c82b3a2a1c35e187695e1903d6c6ffcb4e14b0f1c4891025f1b94de984646a`\, `2878df34ddc5ede70a390bb9d13d791175b0b921a32321e14326823c1b2099c8`\, `34b088a21a58635d24cc11b1d3981d822278aefd05f97aad89fc8437a05cbab7`\, `5fc5998884bbeb4a59a42fa1f78d2ddd4e96cca37238c98033b8d8ccf1e17939`\, `3a98c52b969775234dbbc6dd79dffffe341ce88d92058965e95fc39a8a87f4ee`\, `3235cdb6419a9879b289143cef3430bac96b87ddf87dc223d402b479b171e07d`\, `40e8a213f232d66a94e5fcc83c51eb553c4a45f79e5c81a1385ee8b0682e40d7`\, `0459d990a84a0af11e75213a954dfa23cbb189744fff071471926b02e2360f1e`\, `1280d13f706df4deae1aace491d36446d4403c629160c0e48b45cef612af7033`\, `0a3636e8efe3df1c00846d29847aa339dfdff46c2ff068799402c801be7e7be6`\, `cb95dfdb7a451e791ac3645bf55bdd293a69901719f8772c8ad52a66d982e4a3`\, `04120dbba90a97ea0bcaee61f60805ab12e741dcb799fbb97221e59deb81ab30`\, `9aec89fa0f43ff35fbc873a3c69d845bc7ba3d1ee88a155c24bc0307e6a7a434`\, `0dc45c3b417e6466e387df96945e63c47e584cff45bf18ac15e94a818d66ae9b`\, `bd22db37c55517452408482ede61c2999a1d152d6e4d838f8f8a2671306a3f69`\, `9341803f32cc2e7a74036493a2d94897dd5db6df7e78025bb2a2981f6fdd64b3`\, `9368b78f732df305f6a6d46b9eb124f367847f70d6e2d567437bd0d48930f437`\, `3ca6c87c604b9d278200738c558006d0743f838a9db73f33651ee7462b839fd3`\, `a3322992c00f8d075cca271c27f1b5c0ea7abe19a6ee574971769815accc170e`\, `bd1fc4ab1a0d7f0fa63ed01adbfe4a914678ae2236873f466adc87fe3dcedc77`\, `f80a20c927338951591e87f64621b4c2f241ff64303b5f8b13b2a1597f83f016`\, `313f768bee594ceb4dbb588c8d920e54419587aeca4d6d1d60b32796ca5078c2`\, `747c3fcf220af7d07109211cbd2743652763503ecfeef5250d6787790d9196c8`\, `95d517f87577627bce502e6066fce95a521738ee8c9271bbed1b1d8d7a728803`\, `97cc128d4e21067a637057e814c3c388cae17c62ac639ea11123c10446e34d5b`\, `b6fa2d4852e20655fda578574f6fe637e25c45304ab5f70a76b3b6a127192138`\, `ab6eeae8685fb851d08062bc6fd81aea09b5c8f8ba7a5a35d4f2878b4ed3ee3f`\, `939846e2c7bb1535e9918c8b0cbda592000fd9ca917ea4afd0fd5767c8c5815e`\, `0d4f5d05e1fb162c7d822727804bb553452971e240b7d78044f3da1dd95ebd3e`\, `92b3b55dd4ef5ed3463108165284f8b07864250df442c4aa72a6d80c335a8bba`\, `f0eb74899b6368d7597c5f2063472a323eaff2e05bbf8c826aeb8a9bf216d935`\, `fbee95c4791754da68b8a7719289601e71e03c526d60158dcc2893d59635a0bb` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 6 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 66 | `fbee95c4791754da68b8a7719289601e71e03c526d60158dcc2893d59635a0bb` | none |
| c5 | `authorization_check` | 66 | `fbee95c4791754da68b8a7719289601e71e03c526d60158dcc2893d59635a0bb` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 4 | `780e263ad0543d85c35532d141983af0ee53f9404cd029c35efcf45aadd09306` | `6b63d7b3cfc55d97177989a976b0fdb34d137c851a7fc6e923d1cbbcf6c5bffe` |
| c8 | `call` | 2 | `1240c7a9f264fd28d099c75ef39003cece1bd52714dddd32519ac5ce3dc42128` | `c7a82d5504a7bd7fcd8d9102ad34994fa0632fbf2d89f237032f63707b1b1610` |
| c9 | `call` | 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 26\, 28\, 30\, 32\, 34\, 36\, 38\, 40\, 42\, 44\, 46\, 48\, 50\, 52\, 54\, 56 | `0f0b3fe5c95e2b6f69550dcf3ab58f9322de7d9ee9f676fb7c8c76643003541e`\, `64d0cfee3eef1983bb02204326874f5b56efcb7d4e2acbd4d22ba259395fa092`\, `c4c82b3a2a1c35e187695e1903d6c6ffcb4e14b0f1c4891025f1b94de984646a`\, `2878df34ddc5ede70a390bb9d13d791175b0b921a32321e14326823c1b2099c8`\, `34b088a21a58635d24cc11b1d3981d822278aefd05f97aad89fc8437a05cbab7`\, `5fc5998884bbeb4a59a42fa1f78d2ddd4e96cca37238c98033b8d8ccf1e17939`\, `3a98c52b969775234dbbc6dd79dffffe341ce88d92058965e95fc39a8a87f4ee`\, `3235cdb6419a9879b289143cef3430bac96b87ddf87dc223d402b479b171e07d`\, `40e8a213f232d66a94e5fcc83c51eb553c4a45f79e5c81a1385ee8b0682e40d7`\, `0459d990a84a0af11e75213a954dfa23cbb189744fff071471926b02e2360f1e`\, `1280d13f706df4deae1aace491d36446d4403c629160c0e48b45cef612af7033`\, `0a3636e8efe3df1c00846d29847aa339dfdff46c2ff068799402c801be7e7be6`\, `cb95dfdb7a451e791ac3645bf55bdd293a69901719f8772c8ad52a66d982e4a3`\, `04120dbba90a97ea0bcaee61f60805ab12e741dcb799fbb97221e59deb81ab30`\, `9aec89fa0f43ff35fbc873a3c69d845bc7ba3d1ee88a155c24bc0307e6a7a434`\, `0dc45c3b417e6466e387df96945e63c47e584cff45bf18ac15e94a818d66ae9b`\, `bd22db37c55517452408482ede61c2999a1d152d6e4d838f8f8a2671306a3f69`\, `9341803f32cc2e7a74036493a2d94897dd5db6df7e78025bb2a2981f6fdd64b3`\, `9368b78f732df305f6a6d46b9eb124f367847f70d6e2d567437bd0d48930f437`\, `3ca6c87c604b9d278200738c558006d0743f838a9db73f33651ee7462b839fd3`\, `a3322992c00f8d075cca271c27f1b5c0ea7abe19a6ee574971769815accc170e`\, `bd1fc4ab1a0d7f0fa63ed01adbfe4a914678ae2236873f466adc87fe3dcedc77`\, `f80a20c927338951591e87f64621b4c2f241ff64303b5f8b13b2a1597f83f016`\, `313f768bee594ceb4dbb588c8d920e54419587aeca4d6d1d60b32796ca5078c2` | `68fc0bb245a0911562e53817df736ba4df823faae6bdc3b7a828b540632cfb6d`\, `ae022c4f2642ef5eb10a5c00f0793b9ada153a486f850712281183e0c59928d1`\, `5b68ffdf381d806f54635cf844f6f9784c4debbac4484eb61a62638623150c74`\, `72b9c602ae76cea1331d22027825c524d90b663a93638db15f598595562d14bf`\, `f67f3200dfcaf9df691dfa79929b1967d488af92cde15d924c77a0fe81848994`\, `81cd1fc3e1040a3cee21868e6180e21985fe9e29eea531cb07a436b281ccc810`\, `483dfb77ea03f0f8e32845d8b4abd58d5b95fa6aba289732ab6cf328fcb163b0`\, `1aeed94c4e5c759e1ff88915b79eb29fd606940e9bc273378d1021a66beae866`\, `2cfcf4fe96adf2095d045f47cdf7d292d11fc3e1ef255f9f771c2d2b105c705a`\, `2ddaa1dc2d9becbbdb9346aa3f70844897e4d4ae580f196855d2eaf1bd019623`\, `91112f3a50ed83a7a04a045369a389ca9e8f4e271f6e5c729aaa549836eff096`\, `8c54d4fe1e14adcd1c2674513f13f0064beb5cee8b9cd8be52393f8f2dd055ed`\, `2037a891bf5e29be23b6ca645d83c36e090e7a2724acedc5c2a46359012e25ad`\, `6fdfb613735ebaa49ce21968a8a4a79a2663a31a0067a17de7e82980cd8c5f8f`\, `29050a6692dc6bd973a4c50de314a9cbbd01fdcf0a6ba47fbf37832bfef90b4a`\, `e14e23808676075df0feaaef83820de9546a754c24afdd5c7884e8951030318a`\, `7ab91bc348b4e8041831f4c6d5c715724d87abbe1384f05020a638751d8bc3a3`\, `2bb3f5d6fb89b2e35b9c61439eb2f05d5d2bba7689c3c1680c7564a5837e9366`\, `ca04f6f3733da416a5bf40bd4ed2b2e07ae827d79727c537ce316f5a2c5f4ab9`\, `2daf84367f4ab3256549885f179d750742f64a3438c6950d61de0071b0549116`\, `b0c5e6ce9c1d80332399d4e601a250018ebdd502f0e9764f5679794b425001d7`\, `7c44f7c9b91f8023714bf14192bf65da2dbb9ba21cb7835ed5403ecfd86e03a2`\, `4c33c24a83d6947d7c61a5c2f23f083fe8dfcef5987ed7133cdfd67e9e4a1ce7`\, `8ab4f39aa2498b4505645ebb7ae31d328991c70feff5c8937109eaa7d48e0e1b` |
| c10 | `call` | 6 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb` | `8416e3659e7e6862cef2832b080566f121aedd46bb08d6b73b82881a9a8bea12` |
| c11 | `plan` | 66 | `fbee95c4791754da68b8a7719289601e71e03c526d60158dcc2893d59635a0bb` | none |
| c12 | `call` | 6 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb` | `8416e3659e7e6862cef2832b080566f121aedd46bb08d6b73b82881a9a8bea12`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 9\, 26\, 28 | `0f0b3fe5c95e2b6f69550dcf3ab58f9322de7d9ee9f676fb7c8c76643003541e`\, `40e8a213f232d66a94e5fcc83c51eb553c4a45f79e5c81a1385ee8b0682e40d7`\, `0459d990a84a0af11e75213a954dfa23cbb189744fff071471926b02e2360f1e` | `68fc0bb245a0911562e53817df736ba4df823faae6bdc3b7a828b540632cfb6d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `2cfcf4fe96adf2095d045f47cdf7d292d11fc3e1ef255f9f771c2d2b105c705a`\, `2ddaa1dc2d9becbbdb9346aa3f70844897e4d4ae580f196855d2eaf1bd019623` |
| c14 | `call` | 9 | `0f0b3fe5c95e2b6f69550dcf3ab58f9322de7d9ee9f676fb7c8c76643003541e` | `68fc0bb245a0911562e53817df736ba4df823faae6bdc3b7a828b540632cfb6d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 26 | `40e8a213f232d66a94e5fcc83c51eb553c4a45f79e5c81a1385ee8b0682e40d7` | `2cfcf4fe96adf2095d045f47cdf7d292d11fc3e1ef255f9f771c2d2b105c705a`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 28 | `0459d990a84a0af11e75213a954dfa23cbb189744fff071471926b02e2360f1e` | `2ddaa1dc2d9becbbdb9346aa3f70844897e4d4ae580f196855d2eaf1bd019623`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 9\, 26\, 28\, 57 | `0f0b3fe5c95e2b6f69550dcf3ab58f9322de7d9ee9f676fb7c8c76643003541e`\, `40e8a213f232d66a94e5fcc83c51eb553c4a45f79e5c81a1385ee8b0682e40d7`\, `0459d990a84a0af11e75213a954dfa23cbb189744fff071471926b02e2360f1e`\, `747c3fcf220af7d07109211cbd2743652763503ecfeef5250d6787790d9196c8` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 11\, 30\, 32 | `64d0cfee3eef1983bb02204326874f5b56efcb7d4e2acbd4d22ba259395fa092`\, `1280d13f706df4deae1aace491d36446d4403c629160c0e48b45cef612af7033`\, `0a3636e8efe3df1c00846d29847aa339dfdff46c2ff068799402c801be7e7be6` | `ae022c4f2642ef5eb10a5c00f0793b9ada153a486f850712281183e0c59928d1`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `91112f3a50ed83a7a04a045369a389ca9e8f4e271f6e5c729aaa549836eff096`\, `8c54d4fe1e14adcd1c2674513f13f0064beb5cee8b9cd8be52393f8f2dd055ed` |
| c19 | `call` | 11 | `64d0cfee3eef1983bb02204326874f5b56efcb7d4e2acbd4d22ba259395fa092` | `ae022c4f2642ef5eb10a5c00f0793b9ada153a486f850712281183e0c59928d1`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 30 | `1280d13f706df4deae1aace491d36446d4403c629160c0e48b45cef612af7033` | `91112f3a50ed83a7a04a045369a389ca9e8f4e271f6e5c729aaa549836eff096`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 32 | `0a3636e8efe3df1c00846d29847aa339dfdff46c2ff068799402c801be7e7be6` | `8c54d4fe1e14adcd1c2674513f13f0064beb5cee8b9cd8be52393f8f2dd055ed`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 11\, 30\, 32\, 59 | `64d0cfee3eef1983bb02204326874f5b56efcb7d4e2acbd4d22ba259395fa092`\, `1280d13f706df4deae1aace491d36446d4403c629160c0e48b45cef612af7033`\, `0a3636e8efe3df1c00846d29847aa339dfdff46c2ff068799402c801be7e7be6`\, `97cc128d4e21067a637057e814c3c388cae17c62ac639ea11123c10446e34d5b` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 13\, 34\, 36 | `c4c82b3a2a1c35e187695e1903d6c6ffcb4e14b0f1c4891025f1b94de984646a`\, `cb95dfdb7a451e791ac3645bf55bdd293a69901719f8772c8ad52a66d982e4a3`\, `04120dbba90a97ea0bcaee61f60805ab12e741dcb799fbb97221e59deb81ab30` | `5b68ffdf381d806f54635cf844f6f9784c4debbac4484eb61a62638623150c74`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `2037a891bf5e29be23b6ca645d83c36e090e7a2724acedc5c2a46359012e25ad`\, `6fdfb613735ebaa49ce21968a8a4a79a2663a31a0067a17de7e82980cd8c5f8f` |
| c24 | `call` | 13 | `c4c82b3a2a1c35e187695e1903d6c6ffcb4e14b0f1c4891025f1b94de984646a` | `5b68ffdf381d806f54635cf844f6f9784c4debbac4484eb61a62638623150c74`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 34 | `cb95dfdb7a451e791ac3645bf55bdd293a69901719f8772c8ad52a66d982e4a3` | `2037a891bf5e29be23b6ca645d83c36e090e7a2724acedc5c2a46359012e25ad`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 36 | `04120dbba90a97ea0bcaee61f60805ab12e741dcb799fbb97221e59deb81ab30` | `6fdfb613735ebaa49ce21968a8a4a79a2663a31a0067a17de7e82980cd8c5f8f`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 13\, 34\, 36\, 60 | `c4c82b3a2a1c35e187695e1903d6c6ffcb4e14b0f1c4891025f1b94de984646a`\, `cb95dfdb7a451e791ac3645bf55bdd293a69901719f8772c8ad52a66d982e4a3`\, `04120dbba90a97ea0bcaee61f60805ab12e741dcb799fbb97221e59deb81ab30`\, `b6fa2d4852e20655fda578574f6fe637e25c45304ab5f70a76b3b6a127192138` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 15\, 38\, 40 | `2878df34ddc5ede70a390bb9d13d791175b0b921a32321e14326823c1b2099c8`\, `9aec89fa0f43ff35fbc873a3c69d845bc7ba3d1ee88a155c24bc0307e6a7a434`\, `0dc45c3b417e6466e387df96945e63c47e584cff45bf18ac15e94a818d66ae9b` | `72b9c602ae76cea1331d22027825c524d90b663a93638db15f598595562d14bf`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `29050a6692dc6bd973a4c50de314a9cbbd01fdcf0a6ba47fbf37832bfef90b4a`\, `e14e23808676075df0feaaef83820de9546a754c24afdd5c7884e8951030318a` |
| c29 | `call` | 15 | `2878df34ddc5ede70a390bb9d13d791175b0b921a32321e14326823c1b2099c8` | `72b9c602ae76cea1331d22027825c524d90b663a93638db15f598595562d14bf`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 38 | `9aec89fa0f43ff35fbc873a3c69d845bc7ba3d1ee88a155c24bc0307e6a7a434` | `29050a6692dc6bd973a4c50de314a9cbbd01fdcf0a6ba47fbf37832bfef90b4a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 40 | `0dc45c3b417e6466e387df96945e63c47e584cff45bf18ac15e94a818d66ae9b` | `e14e23808676075df0feaaef83820de9546a754c24afdd5c7884e8951030318a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 15\, 38\, 40\, 61 | `2878df34ddc5ede70a390bb9d13d791175b0b921a32321e14326823c1b2099c8`\, `9aec89fa0f43ff35fbc873a3c69d845bc7ba3d1ee88a155c24bc0307e6a7a434`\, `0dc45c3b417e6466e387df96945e63c47e584cff45bf18ac15e94a818d66ae9b`\, `ab6eeae8685fb851d08062bc6fd81aea09b5c8f8ba7a5a35d4f2878b4ed3ee3f` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 17\, 42\, 44 | `34b088a21a58635d24cc11b1d3981d822278aefd05f97aad89fc8437a05cbab7`\, `bd22db37c55517452408482ede61c2999a1d152d6e4d838f8f8a2671306a3f69`\, `9341803f32cc2e7a74036493a2d94897dd5db6df7e78025bb2a2981f6fdd64b3` | `f67f3200dfcaf9df691dfa79929b1967d488af92cde15d924c77a0fe81848994`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `7ab91bc348b4e8041831f4c6d5c715724d87abbe1384f05020a638751d8bc3a3`\, `2bb3f5d6fb89b2e35b9c61439eb2f05d5d2bba7689c3c1680c7564a5837e9366` |
| c34 | `call` | 17 | `34b088a21a58635d24cc11b1d3981d822278aefd05f97aad89fc8437a05cbab7` | `f67f3200dfcaf9df691dfa79929b1967d488af92cde15d924c77a0fe81848994`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 42 | `bd22db37c55517452408482ede61c2999a1d152d6e4d838f8f8a2671306a3f69` | `7ab91bc348b4e8041831f4c6d5c715724d87abbe1384f05020a638751d8bc3a3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 44 | `9341803f32cc2e7a74036493a2d94897dd5db6df7e78025bb2a2981f6fdd64b3` | `2bb3f5d6fb89b2e35b9c61439eb2f05d5d2bba7689c3c1680c7564a5837e9366`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 17\, 42\, 44\, 62 | `34b088a21a58635d24cc11b1d3981d822278aefd05f97aad89fc8437a05cbab7`\, `bd22db37c55517452408482ede61c2999a1d152d6e4d838f8f8a2671306a3f69`\, `9341803f32cc2e7a74036493a2d94897dd5db6df7e78025bb2a2981f6fdd64b3`\, `939846e2c7bb1535e9918c8b0cbda592000fd9ca917ea4afd0fd5767c8c5815e` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 19\, 46\, 48 | `5fc5998884bbeb4a59a42fa1f78d2ddd4e96cca37238c98033b8d8ccf1e17939`\, `9368b78f732df305f6a6d46b9eb124f367847f70d6e2d567437bd0d48930f437`\, `3ca6c87c604b9d278200738c558006d0743f838a9db73f33651ee7462b839fd3` | `81cd1fc3e1040a3cee21868e6180e21985fe9e29eea531cb07a436b281ccc810`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ca04f6f3733da416a5bf40bd4ed2b2e07ae827d79727c537ce316f5a2c5f4ab9`\, `2daf84367f4ab3256549885f179d750742f64a3438c6950d61de0071b0549116` |
| c39 | `call` | 19 | `5fc5998884bbeb4a59a42fa1f78d2ddd4e96cca37238c98033b8d8ccf1e17939` | `81cd1fc3e1040a3cee21868e6180e21985fe9e29eea531cb07a436b281ccc810`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 46 | `9368b78f732df305f6a6d46b9eb124f367847f70d6e2d567437bd0d48930f437` | `ca04f6f3733da416a5bf40bd4ed2b2e07ae827d79727c537ce316f5a2c5f4ab9`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 48 | `3ca6c87c604b9d278200738c558006d0743f838a9db73f33651ee7462b839fd3` | `2daf84367f4ab3256549885f179d750742f64a3438c6950d61de0071b0549116`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 19\, 46\, 48\, 63 | `5fc5998884bbeb4a59a42fa1f78d2ddd4e96cca37238c98033b8d8ccf1e17939`\, `9368b78f732df305f6a6d46b9eb124f367847f70d6e2d567437bd0d48930f437`\, `3ca6c87c604b9d278200738c558006d0743f838a9db73f33651ee7462b839fd3`\, `0d4f5d05e1fb162c7d822727804bb553452971e240b7d78044f3da1dd95ebd3e` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 21\, 50\, 52 | `3a98c52b969775234dbbc6dd79dffffe341ce88d92058965e95fc39a8a87f4ee`\, `a3322992c00f8d075cca271c27f1b5c0ea7abe19a6ee574971769815accc170e`\, `bd1fc4ab1a0d7f0fa63ed01adbfe4a914678ae2236873f466adc87fe3dcedc77` | `483dfb77ea03f0f8e32845d8b4abd58d5b95fa6aba289732ab6cf328fcb163b0`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `b0c5e6ce9c1d80332399d4e601a250018ebdd502f0e9764f5679794b425001d7`\, `7c44f7c9b91f8023714bf14192bf65da2dbb9ba21cb7835ed5403ecfd86e03a2` |
| c44 | `call` | 21 | `3a98c52b969775234dbbc6dd79dffffe341ce88d92058965e95fc39a8a87f4ee` | `483dfb77ea03f0f8e32845d8b4abd58d5b95fa6aba289732ab6cf328fcb163b0`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 50 | `a3322992c00f8d075cca271c27f1b5c0ea7abe19a6ee574971769815accc170e` | `b0c5e6ce9c1d80332399d4e601a250018ebdd502f0e9764f5679794b425001d7`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 52 | `bd1fc4ab1a0d7f0fa63ed01adbfe4a914678ae2236873f466adc87fe3dcedc77` | `7c44f7c9b91f8023714bf14192bf65da2dbb9ba21cb7835ed5403ecfd86e03a2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 21\, 50\, 52\, 65 | `3a98c52b969775234dbbc6dd79dffffe341ce88d92058965e95fc39a8a87f4ee`\, `a3322992c00f8d075cca271c27f1b5c0ea7abe19a6ee574971769815accc170e`\, `bd1fc4ab1a0d7f0fa63ed01adbfe4a914678ae2236873f466adc87fe3dcedc77`\, `f0eb74899b6368d7597c5f2063472a323eaff2e05bbf8c826aeb8a9bf216d935` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 23\, 54\, 56 | `3235cdb6419a9879b289143cef3430bac96b87ddf87dc223d402b479b171e07d`\, `f80a20c927338951591e87f64621b4c2f241ff64303b5f8b13b2a1597f83f016`\, `313f768bee594ceb4dbb588c8d920e54419587aeca4d6d1d60b32796ca5078c2` | `1aeed94c4e5c759e1ff88915b79eb29fd606940e9bc273378d1021a66beae866`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `4c33c24a83d6947d7c61a5c2f23f083fe8dfcef5987ed7133cdfd67e9e4a1ce7`\, `8ab4f39aa2498b4505645ebb7ae31d328991c70feff5c8937109eaa7d48e0e1b` |
| c49 | `call` | 23 | `3235cdb6419a9879b289143cef3430bac96b87ddf87dc223d402b479b171e07d` | `1aeed94c4e5c759e1ff88915b79eb29fd606940e9bc273378d1021a66beae866`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 54 | `f80a20c927338951591e87f64621b4c2f241ff64303b5f8b13b2a1597f83f016` | `4c33c24a83d6947d7c61a5c2f23f083fe8dfcef5987ed7133cdfd67e9e4a1ce7`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 56 | `313f768bee594ceb4dbb588c8d920e54419587aeca4d6d1d60b32796ca5078c2` | `8ab4f39aa2498b4505645ebb7ae31d328991c70feff5c8937109eaa7d48e0e1b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 23\, 54\, 56\, 66 | `3235cdb6419a9879b289143cef3430bac96b87ddf87dc223d402b479b171e07d`\, `f80a20c927338951591e87f64621b4c2f241ff64303b5f8b13b2a1597f83f016`\, `313f768bee594ceb4dbb588c8d920e54419587aeca4d6d1d60b32796ca5078c2`\, `fbee95c4791754da68b8a7719289601e71e03c526d60158dcc2893d59635a0bb` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 19\, 46\, 48\, 64 | `5fc5998884bbeb4a59a42fa1f78d2ddd4e96cca37238c98033b8d8ccf1e17939`\, `9368b78f732df305f6a6d46b9eb124f367847f70d6e2d567437bd0d48930f437`\, `3ca6c87c604b9d278200738c558006d0743f838a9db73f33651ee7462b839fd3`\, `92b3b55dd4ef5ed3463108165284f8b07864250df442c4aa72a6d80c335a8bba` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 9\, 26\, 28\, 58 | `0f0b3fe5c95e2b6f69550dcf3ab58f9322de7d9ee9f676fb7c8c76643003541e`\, `40e8a213f232d66a94e5fcc83c51eb553c4a45f79e5c81a1385ee8b0682e40d7`\, `0459d990a84a0af11e75213a954dfa23cbb189744fff071471926b02e2360f1e`\, `95d517f87577627bce502e6066fce95a521738ee8c9271bbed1b1d8d7a728803` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `call` | 2 | `1240c7a9f264fd28d099c75ef39003cece1bd52714dddd32519ac5ce3dc42128` | `c7a82d5504a7bd7fcd8d9102ad34994fa0632fbf2d89f237032f63707b1b1610`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c56 | `call` | 4 | `780e263ad0543d85c35532d141983af0ee53f9404cd029c35efcf45aadd09306` | `6b63d7b3cfc55d97177989a976b0fdb34d137c851a7fc6e923d1cbbcf6c5bffe`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
