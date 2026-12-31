# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/19`\.

As of audit chain entry 95\, hash `389fd0764d5f05d999f9d95799a301638ac26ffd60b7f604c3828cb760646817`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 27\, on 1 target\. Of the 3 that looked for something\, 2 were answered in full\, 0 in part and 0 not at all\, and 1 left no count of answers\. <!--claim:c1-->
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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `2dc1a2ec99f914719243df3edcd1c78156e73821b12e8f94a8151e995f5ea913`\, `379d80a166738db6d58c8596cf9249ed4624b25b84b15f7a05ad37fdf7f1e918`\, `8afd3619d36278ef2891c97c458ff9d44a5397c14056a701201d76fb48819e30`\, `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf`\, `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad`\, `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5`\, `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4`\, `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3`\, `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664`\, `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80`\, `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4`\, `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361`\, `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589`\, `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a`\, `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3`\, `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0`\, `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e`\, `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c`\, `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204`\, `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c`\, `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9`\, `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb`\, `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `8afd3619d36278ef2891c97c458ff9d44a5397c14056a701201d76fb48819e30`\, `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf`\, `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad`\, `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5`\, `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4`\, `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3`\, `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664`\, `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80`\, `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4`\, `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361`\, `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589`\, `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a`\, `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3`\, `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0`\, `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e`\, `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c`\, `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204`\, `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c`\, `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9`\, `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb`\, `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db`\, `f1674bc6dd16bb3c0878a8587561acd45ecc47308c86a7c5ae771eb82f2f5a59`\, `ec7c347fa9d27177053ae5354c6ed06b02e8ea7123c3a63845a5a90e1cef7ed3`\, `b7eb5cefd15bd6a4a56d0692a3c0de38d9685f1cb6e27d1e9970714615fa1bca`\, `516a925104c89f19128928b6915357141e79e5158706a02fc8b7966378fe3dc6`\, `0e84f970f090e7fe964bada4b86aa4ad1bb7d6355fac9ba2ec96e7eba3996f2d`\, `ac18196c84b16bb4dd8d8076a1283fca32a5d2edb40db8a4f034bfbda409cc41`\, `aa32261d1ef14f69d679aeb9954b822dc84f6139ac5aa5c6e81011885788d4e4`\, `25361619fa04fbdd1d8cc7063969b08603aa4f931bc72e596ba56cf0e3e108a0`\, `89b1c92b4e2355eb3b589e56d7109134837e527fc2fa7b37f367ecf686b4801c`\, `22cfade0d88aec6f623d79857ab6d701954e09c358fbabe1143eee2a75aa2597` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `8afd3619d36278ef2891c97c458ff9d44a5397c14056a701201d76fb48819e30` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `389fd0764d5f05d999f9d95799a301638ac26ffd60b7f604c3828cb760646817` | none |
| c5 | `authorization_check` | 95 | `389fd0764d5f05d999f9d95799a301638ac26ffd60b7f604c3828cb760646817` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `379d80a166738db6d58c8596cf9249ed4624b25b84b15f7a05ad37fdf7f1e918` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc` |
| c8 | `call` | 3 | `2dc1a2ec99f914719243df3edcd1c78156e73821b12e8f94a8151e995f5ea913` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf`\, `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad`\, `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5`\, `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4`\, `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3`\, `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664`\, `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80`\, `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4`\, `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361`\, `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589`\, `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a`\, `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3`\, `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0`\, `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e`\, `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c`\, `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204`\, `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c`\, `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9`\, `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb`\, `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `8afd3619d36278ef2891c97c458ff9d44a5397c14056a701201d76fb48819e30` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9` |
| c11 | `plan` | 95 | `389fd0764d5f05d999f9d95799a301638ac26ffd60b7f604c3828cb760646817` | none |
| c12 | `call` | 7 | `8afd3619d36278ef2891c97c458ff9d44a5397c14056a701201d76fb48819e30` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f` |
| c14 | `call` | 10 | `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e` | `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80` | `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80`\, `f1674bc6dd16bb3c0878a8587561acd45ecc47308c86a7c5ae771eb82f2f5a59` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf`\, `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4`\, `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709` |
| c19 | `call` | 12 | `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4` | `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361` | `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf`\, `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4`\, `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361`\, `b7eb5cefd15bd6a4a56d0692a3c0de38d9685f1cb6e27d1e9970714615fa1bca` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad`\, `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589`\, `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426` |
| c24 | `call` | 14 | `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589` | `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a` | `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad`\, `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589`\, `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a`\, `516a925104c89f19128928b6915357141e79e5158706a02fc8b7966378fe3dc6` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5`\, `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3`\, `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255` |
| c29 | `call` | 16 | `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3` | `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0` | `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5`\, `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3`\, `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0`\, `0e84f970f090e7fe964bada4b86aa4ad1bb7d6355fac9ba2ec96e7eba3996f2d` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4`\, `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e`\, `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8` |
| c34 | `call` | 18 | `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e` | `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c` | `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4`\, `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e`\, `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c`\, `ac18196c84b16bb4dd8d8076a1283fca32a5d2edb40db8a4f034bfbda409cc41` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f` |
| c39 | `call` | 20 | `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93` | `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204` | `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204`\, `aa32261d1ef14f69d679aeb9954b822dc84f6139ac5aa5c6e81011885788d4e4` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3`\, `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c`\, `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd` |
| c44 | `call` | 22 | `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c` | `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9` | `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3`\, `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c`\, `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9`\, `89b1c92b4e2355eb3b589e56d7109134837e527fc2fa7b37f367ecf686b4801c` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664`\, `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb`\, `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c49 | `call` | 24 | `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb` | `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db` | `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664`\, `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb`\, `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db`\, `22cfade0d88aec6f623d79857ab6d701954e09c358fbabe1143eee2a75aa2597` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204`\, `25361619fa04fbdd1d8cc7063969b08603aa4f931bc72e596ba56cf0e3e108a0` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80`\, `ec7c347fa9d27177053ae5354c6ed06b02e8ea7123c3a63845a5a90e1cef7ed3` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `2dc1a2ec99f914719243df3edcd1c78156e73821b12e8f94a8151e995f5ea913`\, `bf6a23222f9c96d04d8be650ed4b7c65f3daf7848790213c86a5807b1a1edaef` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `379d80a166738db6d58c8596cf9249ed4624b25b84b15f7a05ad37fdf7f1e918`\, `1a9a57c1c903c3264d5081cd78c383836f997c448428cf2fb42d706d9bf3c1a0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `8afd3619d36278ef2891c97c458ff9d44a5397c14056a701201d76fb48819e30`\, `0fb156004a06654ba4e6b85a5c00d2fde2694776ae5c80ffc54229ca445c7585` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `33d78d7002fd6e343cda39e678f3f94c3b8bcf3cb75c8aaf6b1443df05d6ecd4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf`\, `5390b9a8b2568e3b24ab1ddccf0a0b2833b80f5c827fa5eaf1d3b7dfe48a3a2d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad`\, `feb8f2839ea48419468c85195f557360ba5d4bd75893070015ed91a7718a2beb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5`\, `b735b0519bd413d83af0a084056ef4f5cf9948382bd97c35d123128ae5a5075f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4`\, `8bc6fcf76e8f731a51bc9438b92cfdaff39a913fcde962a217b4ad56ca13705e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `b951c77f55b9e5c031dd770a69a976ac1a5e512d00379f0176d514e6132d136e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3`\, `d8d3184240396e7113a5f604543dc9c6a1e8d6b24adbf6973e04c5f378524f7a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664`\, `8176c75a760d0129c1229822c6ae607d106fdb5fb5b2c8fd1c53d690abf60ccd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `4e804c9a37370e0de7d373e3f1cc8317c1bfd3d5d16aa07cebc54e0b6e0378cb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80`\, `d3aa152f9a11dcc1714c791c02866c27d8518f3a4b35a80e3907ae7e35610ca2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4`\, `2283a8b48ab7d6c0480bf73185c4ef8982043f6afca9b78f7f93e86d862c8072` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361`\, `2ad5169e4a9c6c679f6254fc6e6bb3f40ac97c71f46332f8a92fd38ea6c2efca` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589`\, `0b7152c2c4a23dd5ad333c2e4c8bd0234574ca5e3672cee4901bfd140d01b62e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a`\, `6d879cebfc569a30a5c734a115f0e4ed7e35785d407e000504b54ad1cf655b09` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3`\, `5261900e027cfffe5a7f5351356a95fda83c7c9817edc6403714e94be1d9eb66` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0`\, `658cd305769f7bde1fc1cf424bf200aebc8d0185c9660c6747c01c037972a4a3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e`\, `8987b3055a21e9a06210fcd53dfd9ca8a401f1d02a894ed020e7093a12035adb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c`\, `477a0ae12bb9a9c86b1438e52fd2a7875c538bbc4cc0ccea5f5b31252bdc3ed6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `01bd6bc862bb2e3cdf5210a2b0faa20fd3daae87df2c5035cfb50e250c2a19c5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204`\, `3051ea24d1ec8abd7f1498aa92bb34e6f3be7200060dd844832d0b875eeb110d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c`\, `95326795e26e7604f828feaa4972a70d341490d260c0ec14f1bb5236979bf40f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9`\, `422e6924d161f1ccaa9cd2e65a84774ac408665f567b3b1cbf14dee24fa340c2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb`\, `b1887493be2eac98a11f09b41ccba69cf7f3b7b1fd1dbb856fd2e2f7693bf4ec` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db`\, `389fd0764d5f05d999f9d95799a301638ac26ffd60b7f604c3828cb760646817` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `2dc1a2ec99f914719243df3edcd1c78156e73821b12e8f94a8151e995f5ea913`\, `379d80a166738db6d58c8596cf9249ed4624b25b84b15f7a05ad37fdf7f1e918`\, `8afd3619d36278ef2891c97c458ff9d44a5397c14056a701201d76fb48819e30`\, `a2953a0b6f217bea9e18f7f26400eae09311044104beae5d797339e563f4ea7a`\, `b410aa20db18d3eef37a4ddb83a309efd3bb69f38c08dc70404f1906de3482bf`\, `24cecd3ad41747baeb78469b4a30e3fa8dbcfe16882547914c9c7964986495ad`\, `5ccb5d18a7aac754564d5687864fc604630c790b1c32fac3af4582a1a72524f5`\, `a13ebbe1c260aedead1c2c3d4af02049d09279b9a49b03f2a58a7fc00f1e41f4`\, `52ecce2c6448e345ff4103e6bb4ab46236db3c8c210cd3d2253941848cce0abf`\, `2a8be5bf08cd6c8e4ef1c673b229a68e06f70e973346bb925ce4a0abd74ff1f3`\, `85693556ea2c347ec094d4e3bb55bf7b2da3f714fd1ca2826aec7a3d273c2664`\, `d90223e7cd51df9e74ffde11c14ad5a16760d805eb3d5721333d32149c2f667e`\, `02db802dfad60c3c3ba48e2319d66398486db2bb1c4f733536d38b35a8ddad80`\, `03ca287a22be12c963f5d919ca04de666d808ec0dd8bfde8e336e1be3e391bd4`\, `f1274533771f67275735883b5882b202dd1f9bbde912d9ff61a9d82635b89361`\, `8e12c3de4907fcf0fba1cfdb1a8af9cac7c63b9bdd6cc0e0dfd83e0ddf127589`\, `b0b6f9348b99d3fd9a7ac8e12a06da8c841f3056a370318336c059802fd5f49a`\, `b1a5dd98386d2795cef2a9138225c2dfdd74325a7131ef2ee757be4f5450aec3`\, `9ba6f97587feb4b209cfd371270febebeb3a438f3d12e4bf9e5cb8d742d984f0`\, `826f226f5230c838f1a8cc8ba2450e3e4c76afb15839424af24c61c3169fdb2e`\, `75df02ec450193f0a43c05d04c7ad8efa18df2e0e00c76f8aef38aeea482f25c`\, `ac2e34a5e8bb3531af9cff9f8bd00664be45dfc474714403a82e199528204c93`\, `91b916065f0ea2b3bb6a2d4236bc396dbf20027eaa0c4cfad9b1c00c3f3e5204`\, `a37c3f98fca2ce99a4e5c78b85e7b842d056fa40c8b945697b70939a83ab936c`\, `e578e3624d852836d96f202a1eb8634436cdbaaa82e2074c22f510329eccb6d9`\, `c515c7af11e6feeed9fa77e927027d9a17677d518738b6201322bb177f3ad7bb`\, `b102f37b3477e913e56c39709bb3a5e92b0deacffc20796b9f787dd23640d1db`\, `bf6a23222f9c96d04d8be650ed4b7c65f3daf7848790213c86a5807b1a1edaef`\, `1a9a57c1c903c3264d5081cd78c383836f997c448428cf2fb42d706d9bf3c1a0`\, `0fb156004a06654ba4e6b85a5c00d2fde2694776ae5c80ffc54229ca445c7585`\, `33d78d7002fd6e343cda39e678f3f94c3b8bcf3cb75c8aaf6b1443df05d6ecd4`\, `5390b9a8b2568e3b24ab1ddccf0a0b2833b80f5c827fa5eaf1d3b7dfe48a3a2d`\, `feb8f2839ea48419468c85195f557360ba5d4bd75893070015ed91a7718a2beb`\, `b735b0519bd413d83af0a084056ef4f5cf9948382bd97c35d123128ae5a5075f`\, `8bc6fcf76e8f731a51bc9438b92cfdaff39a913fcde962a217b4ad56ca13705e`\, `b951c77f55b9e5c031dd770a69a976ac1a5e512d00379f0176d514e6132d136e`\, `d8d3184240396e7113a5f604543dc9c6a1e8d6b24adbf6973e04c5f378524f7a`\, `8176c75a760d0129c1229822c6ae607d106fdb5fb5b2c8fd1c53d690abf60ccd`\, `4e804c9a37370e0de7d373e3f1cc8317c1bfd3d5d16aa07cebc54e0b6e0378cb`\, `d3aa152f9a11dcc1714c791c02866c27d8518f3a4b35a80e3907ae7e35610ca2`\, `2283a8b48ab7d6c0480bf73185c4ef8982043f6afca9b78f7f93e86d862c8072`\, `2ad5169e4a9c6c679f6254fc6e6bb3f40ac97c71f46332f8a92fd38ea6c2efca`\, `0b7152c2c4a23dd5ad333c2e4c8bd0234574ca5e3672cee4901bfd140d01b62e`\, `6d879cebfc569a30a5c734a115f0e4ed7e35785d407e000504b54ad1cf655b09`\, `5261900e027cfffe5a7f5351356a95fda83c7c9817edc6403714e94be1d9eb66`\, `658cd305769f7bde1fc1cf424bf200aebc8d0185c9660c6747c01c037972a4a3`\, `8987b3055a21e9a06210fcd53dfd9ca8a401f1d02a894ed020e7093a12035adb`\, `477a0ae12bb9a9c86b1438e52fd2a7875c538bbc4cc0ccea5f5b31252bdc3ed6`\, `01bd6bc862bb2e3cdf5210a2b0faa20fd3daae87df2c5035cfb50e250c2a19c5`\, `3051ea24d1ec8abd7f1498aa92bb34e6f3be7200060dd844832d0b875eeb110d`\, `95326795e26e7604f828feaa4972a70d341490d260c0ec14f1bb5236979bf40f`\, `422e6924d161f1ccaa9cd2e65a84774ac408665f567b3b1cbf14dee24fa340c2`\, `b1887493be2eac98a11f09b41ccba69cf7f3b7b1fd1dbb856fd2e2f7693bf4ec`\, `389fd0764d5f05d999f9d95799a301638ac26ffd60b7f604c3828cb760646817` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `389fd0764d5f05d999f9d95799a301638ac26ffd60b7f604c3828cb760646817` | none |
| c84 | `call` | 3 | `2dc1a2ec99f914719243df3edcd1c78156e73821b12e8f94a8151e995f5ea913` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `379d80a166738db6d58c8596cf9249ed4624b25b84b15f7a05ad37fdf7f1e918` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `340cd6626995bb4d71598299811b59f36c160d7c6083a2152310d9273c7d3584` |
