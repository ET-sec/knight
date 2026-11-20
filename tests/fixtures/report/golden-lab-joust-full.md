# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/4`\.

As of audit chain entry 95\, hash `6b4785410af5a9fa1fa6f3494ccc138f830ee52da40c3550286f84f58d076b1b`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\.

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

No stop or incident was recorded as of audit chain entry 95\.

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
- Run `s1`\, record `20261029T100000007000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c83-->
- Run `s2`\, record `20261029T100000014000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c84-->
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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `6e9ce36c78a4cc293ff724d82215239f7230889b4d80eaf5eff514b40c99a756`\, `46e8ef9af23d5c4a78c987aa6f7d5313ad32822952e69498e2b5cad4f4752b2c`\, `7bd7c1e8f14e8fb3f269e0919423776a723f3fd58b95037e03dbf2bdab44b05a`\, `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3`\, `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a`\, `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0`\, `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664`\, `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa`\, `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400`\, `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255`\, `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1`\, `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e`\, `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59`\, `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c`\, `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d`\, `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db`\, `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077`\, `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370`\, `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41`\, `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c`\, `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8`\, `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33`\, `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `7bd7c1e8f14e8fb3f269e0919423776a723f3fd58b95037e03dbf2bdab44b05a`\, `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3`\, `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a`\, `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0`\, `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664`\, `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa`\, `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400`\, `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255`\, `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1`\, `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e`\, `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59`\, `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c`\, `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d`\, `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db`\, `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077`\, `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370`\, `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41`\, `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c`\, `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8`\, `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33`\, `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f`\, `bc3887aa39bf5cc224f98c8906f455e73b6b72b1d5c388e20102d46b7e696f66`\, `95fb34fc86348a5aab287967ee6223e615236bd762900f00865f200a04b722a7`\, `c73570407c847e31ad9ef16a7c2d4d3aeedfd53710fb0c78565997557295a50a`\, `8884c1187faba78e61d68f58925aed782ea85a0e89282218bd11c6647e1ffbd9`\, `6deed57e8abf7b93320fa69ffc5fcceed268b62592acbc7bb06a04b45cbb17e5`\, `2bf2bb2ae56a13e866edc3a338294094f7b98687ed4ac405969c7d3cac1c79a0`\, `b8ba823af7e7789e569ba2aea4ff4a40ca7edcfd11885544e29a9ab4956659ee`\, `87fdbea2a4dd106c5a8a52a056e98c3ad778cc684ebbef91543acf68e279e85a`\, `13926058e720cb617f66f50977cd6ecef3f9f7e5eb0106523d3448b1af13c396`\, `45d3de494dddfc5c4b5dd1e471dfb13cbe2e7325888d653a36fd634abd9d9ad0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `7bd7c1e8f14e8fb3f269e0919423776a723f3fd58b95037e03dbf2bdab44b05a` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `6b4785410af5a9fa1fa6f3494ccc138f830ee52da40c3550286f84f58d076b1b` | none |
| c5 | `authorization_check` | 95 | `6b4785410af5a9fa1fa6f3494ccc138f830ee52da40c3550286f84f58d076b1b` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `46e8ef9af23d5c4a78c987aa6f7d5313ad32822952e69498e2b5cad4f4752b2c` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb` |
| c8 | `call` | 3 | `6e9ce36c78a4cc293ff724d82215239f7230889b4d80eaf5eff514b40c99a756` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3`\, `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a`\, `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0`\, `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664`\, `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa`\, `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400`\, `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255`\, `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1`\, `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e`\, `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59`\, `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c`\, `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d`\, `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db`\, `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077`\, `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370`\, `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41`\, `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c`\, `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8`\, `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33`\, `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c10 | `call` | 7 | `7bd7c1e8f14e8fb3f269e0919423776a723f3fd58b95037e03dbf2bdab44b05a` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214` |
| c11 | `plan` | 95 | `6b4785410af5a9fa1fa6f3494ccc138f830ee52da40c3550286f84f58d076b1b` | none |
| c12 | `call` | 7 | `7bd7c1e8f14e8fb3f269e0919423776a723f3fd58b95037e03dbf2bdab44b05a` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254` |
| c14 | `call` | 10 | `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df` | `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255` | `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255`\, `bc3887aa39bf5cc224f98c8906f455e73b6b72b1d5c388e20102d46b7e696f66` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3`\, `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1`\, `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d` |
| c19 | `call` | 12 | `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1` | `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e` | `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3`\, `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1`\, `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e`\, `c73570407c847e31ad9ef16a7c2d4d3aeedfd53710fb0c78565997557295a50a` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a`\, `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59`\, `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9` |
| c24 | `call` | 14 | `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59` | `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c` | `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a`\, `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59`\, `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c`\, `8884c1187faba78e61d68f58925aed782ea85a0e89282218bd11c6647e1ffbd9` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0`\, `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d`\, `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680` |
| c29 | `call` | 16 | `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d` | `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db` | `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0`\, `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d`\, `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db`\, `6deed57e8abf7b93320fa69ffc5fcceed268b62592acbc7bb06a04b45cbb17e5` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664`\, `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077`\, `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67` |
| c34 | `call` | 18 | `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077` | `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370` | `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664`\, `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077`\, `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370`\, `2bf2bb2ae56a13e866edc3a338294094f7b98687ed4ac405969c7d3cac1c79a0` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7` |
| c39 | `call` | 20 | `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792` | `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41` | `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41`\, `b8ba823af7e7789e569ba2aea4ff4a40ca7edcfd11885544e29a9ab4956659ee` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa`\, `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c`\, `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e` |
| c44 | `call` | 22 | `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c` | `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8` | `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa`\, `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c`\, `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8`\, `13926058e720cb617f66f50977cd6ecef3f9f7e5eb0106523d3448b1af13c396` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400`\, `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33`\, `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c49 | `call` | 24 | `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33` | `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f` | `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400`\, `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33`\, `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f`\, `45d3de494dddfc5c4b5dd1e471dfb13cbe2e7325888d653a36fd634abd9d9ad0` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41`\, `87fdbea2a4dd106c5a8a52a056e98c3ad778cc684ebbef91543acf68e279e85a` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255`\, `95fb34fc86348a5aab287967ee6223e615236bd762900f00865f200a04b722a7` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `6e9ce36c78a4cc293ff724d82215239f7230889b4d80eaf5eff514b40c99a756`\, `23c96f3bbf6ad44b767c180fda2a316c4fde060556bc7edec75e931986c2044c` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c56 | `joust_verdict` | 5\, 70 | `46e8ef9af23d5c4a78c987aa6f7d5313ad32822952e69498e2b5cad4f4752b2c`\, `6220b907e734c679ac60cd54a8d901410bf2cf77e3d5905a5bbcf0f32697a4a9` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c57 | `joust_verdict` | 7\, 71 | `7bd7c1e8f14e8fb3f269e0919423776a723f3fd58b95037e03dbf2bdab44b05a`\, `9ed65e63c97f52bada216d7c70574f342439e58c0bedf8850e56446b9093d969` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c58 | `joust_verdict` | 10\, 72 | `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `fcb0250be573e2b3cd7ce545a95c3f2f560e5cb3544e07ad85e420dafb77384a` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c59 | `joust_verdict` | 12\, 73 | `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3`\, `ec52b57ceb34850ae5948953221b0894013471333bc1b40a98155609379c9fe6` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c60 | `joust_verdict` | 14\, 74 | `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a`\, `18c9868527bc479e98eed7b1ef39c3e32d47ef496a1a9aa708cebf9a59fc445b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c61 | `joust_verdict` | 16\, 75 | `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0`\, `337ce3a6429c7be4e85769d94956a00d2819bed2e5eb52dd4cd97ac7e5553b30` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c62 | `joust_verdict` | 18\, 76 | `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664`\, `f88889a803386806b7696286340634401d86eb3756e3ad0c01b0d454422dd85b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c63 | `joust_verdict` | 20\, 77 | `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `0e3e40758218ec20501eb5d2851e9b6e19dc2a707e1880a9a7648f0168197bb2` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c64 | `joust_verdict` | 22\, 78 | `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa`\, `33c65968306f3e43ff404271eb505bc3f4c4759c43944337770882197a5ea572` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c65 | `joust_verdict` | 24\, 79 | `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400`\, `e94391e7d3b99978d4263da644df440546843c1df6855db0b16b3601244d6631` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c66 | `joust_verdict` | 27\, 80 | `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `ea1f89c0aac4719a331b81834402e2a888eea01c30e8f221918e4bfda93e9ccb` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c67 | `joust_verdict` | 29\, 81 | `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255`\, `1fb92cf585f0e789077108af0830d6e13911920cf53b89c9ca42fe2f81ce093d` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c68 | `joust_verdict` | 31\, 82 | `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1`\, `9d0c8f83d91af595a4359015da76afcce268f1128cd34ce15714b968e1d80122` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c69 | `joust_verdict` | 33\, 83 | `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e`\, `df4465298bbeefba509e658a1ba461f21fb2d3b8e2b1cb93d26c1d17e6c765dd` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c70 | `joust_verdict` | 35\, 84 | `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59`\, `1e756e236a9cc01671ffaa40579db989c3926e9e4f3097dcc0a393b402edb6d8` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c71 | `joust_verdict` | 37\, 85 | `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c`\, `3b118fbc6f3be2ff5f3fe41c15d7ae3dae7502b63b5980ba23ef7f9ee2aabaeb` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c72 | `joust_verdict` | 39\, 86 | `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d`\, `78a78d59227f08fb09d18c8561964232e8b2cc69cc05f68778142ee14426f9aa` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c73 | `joust_verdict` | 41\, 87 | `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db`\, `04359035b4e5efa626f06a70ea187e09109bed79b92c84a250aad05bbe96fc47` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c74 | `joust_verdict` | 43\, 88 | `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077`\, `ca1a7b04ca9d74aa2a460d07d044ee4dad721d40386416744934bad867c361e3` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c75 | `joust_verdict` | 45\, 89 | `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370`\, `5735ca27345fb36ac7a55e28398b14e2683bef01c82d14d6aff4f8f9a87bb2e0` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c76 | `joust_verdict` | 47\, 90 | `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `51183f3c766dabd2b7784a80f7efc74f3281a7c33b8a6ebd0f55a255652c088b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c77 | `joust_verdict` | 49\, 91 | `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41`\, `b926ea41e9f3e8df13bc8eb8bbb772772ebc6efbff17a03f48bf0a4c2962f9f9` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c78 | `joust_verdict` | 51\, 92 | `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c`\, `273a24e424a4d73a309e73a82590321bfc7165cc01d48e5fa852a89e9d8847e2` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c79 | `joust_verdict` | 53\, 93 | `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8`\, `38991f4e1eef8305727a72d50084dc1d7c02a9172a46e9796345c221971e3060` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c80 | `joust_verdict` | 55\, 94 | `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33`\, `e8cbca017b8713254e4777ef3042ddf8874b061642380bd4c3269d31d6faceaf` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c81 | `joust_verdict` | 57\, 95 | `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f`\, `6b4785410af5a9fa1fa6f3494ccc138f830ee52da40c3550286f84f58d076b1b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `6e9ce36c78a4cc293ff724d82215239f7230889b4d80eaf5eff514b40c99a756`\, `46e8ef9af23d5c4a78c987aa6f7d5313ad32822952e69498e2b5cad4f4752b2c`\, `7bd7c1e8f14e8fb3f269e0919423776a723f3fd58b95037e03dbf2bdab44b05a`\, `b7d048ec03db91903861a573dbc300b6b053b30d28a61bfc5d64975b0eb5f133`\, `c5a5cde888c9fa28ddd7074b5974e8589b4884968badf9f53af685fbc93607a3`\, `b4e684eb5934dc013e9c6517408bfe812e48a06edece33b0c3ac125265f2d17a`\, `03b5a0adebabeab6446629c53249663ee2ce82e0bc4c6789915f7bbdaa328fb0`\, `fffb2b213bac05dd5e10710df16216ee63d805ee125b4eb0c6a42621542ec664`\, `82ab576856d2495d681dc2a23b46b686ab1ec44cb523ea7aef3b640b379312eb`\, `12dc8b55f5c467a0bd15e15fc273909eba0e855cc10bb07d70728b60e75bd9fa`\, `99542403d5bea79a1b05711371b8deb74c4610d2a5edb9f9f7f715a9870b8400`\, `355beab9f0aeebf816a10cb12bd406125ef96dd302b6968fc0c4f177164764df`\, `336d1dcdab1b00f10cc2106629928be8377d74621aad2ce12667e0c92c411255`\, `8be309ef3ef465fab09f387a386204c12b5192eb29a4f309c31cb01394a746d1`\, `fa2e0cb9d50a14d8b122fb19f23066cb62379540c10f693a673877b14a9dfc6e`\, `3bf0b132544d31cd1f64bb92541554de8a33a2a185b63285b0bec8a52fabcd59`\, `193d6557a00e444e5b544a641b6ba02c624af1152ddc6f16ca172cea5f695b4c`\, `88b93a944ec7f3a25f1c0da8acc339e7b3aa1ced9e719dc8cab9da7cc6c9ad8d`\, `dc8796abd0cdfda770b90dea93618521683a4be17ff73e8dcec510d923e045db`\, `34eabbd45e22554d8f4c6682a0e864d3b58c2428dadfadf23fa64b1efd9f1077`\, `81a62ed7896051a0074c3f66f048777db4dad68ee61251418fc5326b49bb7370`\, `290cac13d6decc7cbe9fc3e5ad6c4b2a1015e563c0616218287e7c3db3017792`\, `e2f1401224366aa6ff0fee8d0a75f24289130839f363e390b6af7332ba666e41`\, `95ed94a8c2516002039aaee158c143058fa78c40af39a7abe04e407c94a85d8c`\, `6c719e56e49021b9ab97cf6b8dd6a4b03509de362ea393e809670b1d84217ec8`\, `84875812e7765849bb38171a715f6ac23ee1c78c59311483198176f92fb8ee33`\, `da9572d5c18a8c48bc402aa8a0f08b2b605056414f1c7e467f4586965ece537f`\, `23c96f3bbf6ad44b767c180fda2a316c4fde060556bc7edec75e931986c2044c`\, `6220b907e734c679ac60cd54a8d901410bf2cf77e3d5905a5bbcf0f32697a4a9`\, `9ed65e63c97f52bada216d7c70574f342439e58c0bedf8850e56446b9093d969`\, `fcb0250be573e2b3cd7ce545a95c3f2f560e5cb3544e07ad85e420dafb77384a`\, `ec52b57ceb34850ae5948953221b0894013471333bc1b40a98155609379c9fe6`\, `18c9868527bc479e98eed7b1ef39c3e32d47ef496a1a9aa708cebf9a59fc445b`\, `337ce3a6429c7be4e85769d94956a00d2819bed2e5eb52dd4cd97ac7e5553b30`\, `f88889a803386806b7696286340634401d86eb3756e3ad0c01b0d454422dd85b`\, `0e3e40758218ec20501eb5d2851e9b6e19dc2a707e1880a9a7648f0168197bb2`\, `33c65968306f3e43ff404271eb505bc3f4c4759c43944337770882197a5ea572`\, `e94391e7d3b99978d4263da644df440546843c1df6855db0b16b3601244d6631`\, `ea1f89c0aac4719a331b81834402e2a888eea01c30e8f221918e4bfda93e9ccb`\, `1fb92cf585f0e789077108af0830d6e13911920cf53b89c9ca42fe2f81ce093d`\, `9d0c8f83d91af595a4359015da76afcce268f1128cd34ce15714b968e1d80122`\, `df4465298bbeefba509e658a1ba461f21fb2d3b8e2b1cb93d26c1d17e6c765dd`\, `1e756e236a9cc01671ffaa40579db989c3926e9e4f3097dcc0a393b402edb6d8`\, `3b118fbc6f3be2ff5f3fe41c15d7ae3dae7502b63b5980ba23ef7f9ee2aabaeb`\, `78a78d59227f08fb09d18c8561964232e8b2cc69cc05f68778142ee14426f9aa`\, `04359035b4e5efa626f06a70ea187e09109bed79b92c84a250aad05bbe96fc47`\, `ca1a7b04ca9d74aa2a460d07d044ee4dad721d40386416744934bad867c361e3`\, `5735ca27345fb36ac7a55e28398b14e2683bef01c82d14d6aff4f8f9a87bb2e0`\, `51183f3c766dabd2b7784a80f7efc74f3281a7c33b8a6ebd0f55a255652c088b`\, `b926ea41e9f3e8df13bc8eb8bbb772772ebc6efbff17a03f48bf0a4c2962f9f9`\, `273a24e424a4d73a309e73a82590321bfc7165cc01d48e5fa852a89e9d8847e2`\, `38991f4e1eef8305727a72d50084dc1d7c02a9172a46e9796345c221971e3060`\, `e8cbca017b8713254e4777ef3042ddf8874b061642380bd4c3269d31d6faceaf`\, `6b4785410af5a9fa1fa6f3494ccc138f830ee52da40c3550286f84f58d076b1b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c83 | `call` | 3 | `6e9ce36c78a4cc293ff724d82215239f7230889b4d80eaf5eff514b40c99a756` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `46e8ef9af23d5c4a78c987aa6f7d5313ad32822952e69498e2b5cad4f4752b2c` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
