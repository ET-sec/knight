# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/11`\.

As of audit chain entry 95\, hash `cf7c09b82f370016991948bc593595cce6b90d522bf3a688df0fd628be0a2d77`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `add80e9d45115f535fd3792ca19cf403bfb5dc1fdf507fa95162c27ee36e34bb`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan runs\, under a signed approval\, in knight\-net\: a virtual machine of Knight\'s own\, confined from the host\'s side\, where each call runs under runc behind its own guard and records its isolation basis\. It does not run under gVisor\; decision 0020 records why\, and the risks that remain\. Out of band callbacks\, the two account replayer and the browser crawl come later in milestone M3b\.

By design\: Authenticated testing\: This version of Knight holds no account on a target\; every web call ran without logging in\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `e3f7fa7e66cf6d2d9b45722b19d22372960631c1b6fd734254eb1de4f2916758`\, `58d9a5ba30a29dbec21bc26499503e00d23b98386f95ed4e162f19482640e346`\, `f7c18f534106d73cc6e203a420f4b1021ca68248b1abc1dff2cd9d67f034f583`\, `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e`\, `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23`\, `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969`\, `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8`\, `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486`\, `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9`\, `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b`\, `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d`\, `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5`\, `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645`\, `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d`\, `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381`\, `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3`\, `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75`\, `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d`\, `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f`\, `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed`\, `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556`\, `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d`\, `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `f7c18f534106d73cc6e203a420f4b1021ca68248b1abc1dff2cd9d67f034f583`\, `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e`\, `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23`\, `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969`\, `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8`\, `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486`\, `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9`\, `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b`\, `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d`\, `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5`\, `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645`\, `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d`\, `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381`\, `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3`\, `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75`\, `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d`\, `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f`\, `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed`\, `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556`\, `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d`\, `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b`\, `9fad767f96866726093ce7d37c675d3403a69f37ed9a59a8680984d1ee9a3cd2`\, `edcf68444fc741a52735ed9f8231a9439d4b2a09029f7901bff5f5a6bcfc8676`\, `fd813b1d1b228022f317da91d9463b585825f2c46a3dedc33529177c5ce7d467`\, `ff0854703d61ae535f11476042ab763884e49bccbbec8f3b4fa951e8aa439a5a`\, `f8e1f2af00611a20149f1a22250c7d45c863166ec445a63732e0564de23a0e31`\, `6211958f4358bddf4b5cf621c4d4a916300dcfd6d568dfa6e704755d505641c0`\, `7ab8d630e6a1b25ad1e25d64b6ac545cf8779c34abb0b922b1a4774954824cd6`\, `d724ac2a0538c83fc30fc606ac60492ec18ffc4b3ed352c237213c8800f4b514`\, `e0f084311bf7248f3a600cf55846a45d1c8e4620dce03828c751c902d572655b`\, `1701496815aa988d41b71050450617bc5286e9d80a826c82999cc4f512f05e9d` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `f7c18f534106d73cc6e203a420f4b1021ca68248b1abc1dff2cd9d67f034f583` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `cf7c09b82f370016991948bc593595cce6b90d522bf3a688df0fd628be0a2d77` | none |
| c5 | `authorization_check` | 95 | `cf7c09b82f370016991948bc593595cce6b90d522bf3a688df0fd628be0a2d77` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `58d9a5ba30a29dbec21bc26499503e00d23b98386f95ed4e162f19482640e346` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `e3f7fa7e66cf6d2d9b45722b19d22372960631c1b6fd734254eb1de4f2916758` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e`\, `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23`\, `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969`\, `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8`\, `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486`\, `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9`\, `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b`\, `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d`\, `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5`\, `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645`\, `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d`\, `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381`\, `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3`\, `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75`\, `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d`\, `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f`\, `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed`\, `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556`\, `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d`\, `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `f7c18f534106d73cc6e203a420f4b1021ca68248b1abc1dff2cd9d67f034f583` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `cf7c09b82f370016991948bc593595cce6b90d522bf3a688df0fd628be0a2d77` | none |
| c12 | `call` | 7 | `f7c18f534106d73cc6e203a420f4b1021ca68248b1abc1dff2cd9d67f034f583` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f` |
| c14 | `call` | 10 | `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161` | `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b` | `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b`\, `9fad767f96866726093ce7d37c675d3403a69f37ed9a59a8680984d1ee9a3cd2` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e`\, `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d`\, `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709` |
| c19 | `call` | 12 | `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d` | `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5` | `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e`\, `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d`\, `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5`\, `fd813b1d1b228022f317da91d9463b585825f2c46a3dedc33529177c5ce7d467` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23`\, `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645`\, `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426` |
| c24 | `call` | 14 | `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645` | `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d` | `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23`\, `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645`\, `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d`\, `ff0854703d61ae535f11476042ab763884e49bccbbec8f3b4fa951e8aa439a5a` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969`\, `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381`\, `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255` |
| c29 | `call` | 16 | `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381` | `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3` | `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969`\, `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381`\, `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3`\, `f8e1f2af00611a20149f1a22250c7d45c863166ec445a63732e0564de23a0e31` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8`\, `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75`\, `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8` |
| c34 | `call` | 18 | `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75` | `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d` | `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8`\, `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75`\, `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d`\, `6211958f4358bddf4b5cf621c4d4a916300dcfd6d568dfa6e704755d505641c0` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f` |
| c39 | `call` | 20 | `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d` | `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f` | `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f`\, `7ab8d630e6a1b25ad1e25d64b6ac545cf8779c34abb0b922b1a4774954824cd6` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486`\, `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed`\, `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd` |
| c44 | `call` | 22 | `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed` | `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556` | `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486`\, `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed`\, `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556`\, `e0f084311bf7248f3a600cf55846a45d1c8e4620dce03828c751c902d572655b` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9`\, `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d`\, `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c49 | `call` | 24 | `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d` | `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b` | `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9`\, `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d`\, `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b`\, `1701496815aa988d41b71050450617bc5286e9d80a826c82999cc4f512f05e9d` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f`\, `d724ac2a0538c83fc30fc606ac60492ec18ffc4b3ed352c237213c8800f4b514` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b`\, `edcf68444fc741a52735ed9f8231a9439d4b2a09029f7901bff5f5a6bcfc8676` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `e3f7fa7e66cf6d2d9b45722b19d22372960631c1b6fd734254eb1de4f2916758`\, `41502848645c549132f81b3f88486f4b31fcf6df5689a4bdcd47d5c015b52ac2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `58d9a5ba30a29dbec21bc26499503e00d23b98386f95ed4e162f19482640e346`\, `42b2f66e8b9e896318174f8148b8a13ef225a6858ffd18f9d7c8c1aec0bf1b65` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `f7c18f534106d73cc6e203a420f4b1021ca68248b1abc1dff2cd9d67f034f583`\, `3684f8b9c5f2a9dfcfcf7e72996fcea99fd3a52b0f46984bc2debc861a53c202` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `4eb20e377cb88b68598783f6f5c57665b3cffd4aef6b11b473e990c8eebb1ed1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e`\, `fcf8eecfa055bf6075d8df454c03699cbdae76ca242fbd4aa2ba57dee5eb6e73` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23`\, `417debd8b17a3c2e7fa44bb47f0302dd6c45ce45f481eb76c8ff583f13ae0800` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969`\, `e6e47c6d125012a83e2996d2440336923ff4e91830aa6eebbaa8ee877087e4ff` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8`\, `39f4e5d9c596288c6a7f826c2cb2e4708bb72f0e77ad10028f7b6c7395f2623d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `275e00e9fe938e963b0fc2c12b082bae4507ddbe607a77cb1c6ad488950d26ee` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486`\, `5704787bd8fedd688c6bc872c2dca17533f02e2c4862128151d4ef5dc13e73d5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9`\, `8504e61227b9c8298aab910da63c0e91adfff2bedf80db634745654a41a66d28` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `4c5183940d8d047f0c9789a4f31cfe606a2d18afeefe17120b8e107f07cfbd59` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b`\, `68bfab7144ad4c3a7160322b736ef51232032b56e5d13724d5bd0e0f37407423` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d`\, `b9c6c34ae11ac1a4e394d4df9e78fe672dbdd0f67da32513c1f608c6f39a2cde` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5`\, `08244e6c6ca04fc06163ff922d6a03a3c721d499013ce80bd0cf33acf0dce147` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645`\, `3185102e05b5115530552f65d2ec582350901515fbb704653feab5f83b59eb52` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d`\, `c130e0917b10852a31f61e5e07bc9f67683dc221c8bdc4984f8fa61643ff5098` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381`\, `178b71b31cc5e1f8ef092def6e5a91f64009b098ceb41a17e6e509eb8ff74227` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3`\, `f59ed9f8a792e5f12efe75a52b0e4ba90bdcd830dfad10ab56ce2c563c0c32ca` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75`\, `75b52d9dd2b52c888ea83cdc1bffd1659450a85820c9e6217723fb5b25d77808` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d`\, `1d83554485c19927a2d1bba105328af557cd1925f0201cb3b9dcf5e61118cdf6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `0908af28c7dd4c1bbf2a8925aaf8314944d32fe185bf0b55f80875a1a2311591` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f`\, `0a7c8cc8ac8927bf9ad3b8a0cc54b216121022f60c9ef045a597d7a2f2cf7793` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed`\, `ba02a4bc063dfa26baa4c17546ecaa500b3125fb397f6fab0fa2f1ecdd32a816` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556`\, `be7c2b970af98d57946b444822d7aa995ed87ad92422ceceae79f98c87678c47` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d`\, `ddbc8c3ef99a11d903a0557e490a816772c0cf6fd5722c16650db218310f66b9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b`\, `cf7c09b82f370016991948bc593595cce6b90d522bf3a688df0fd628be0a2d77` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `e3f7fa7e66cf6d2d9b45722b19d22372960631c1b6fd734254eb1de4f2916758`\, `58d9a5ba30a29dbec21bc26499503e00d23b98386f95ed4e162f19482640e346`\, `f7c18f534106d73cc6e203a420f4b1021ca68248b1abc1dff2cd9d67f034f583`\, `46a46ecb5622b9f9c96d420894ece262180aefe5714c5525798c6ae88efadd15`\, `e97e2d832ef98adc250a1673d85613d056c55cab50fd140a9d12779004813c1e`\, `65542182ddb51f713d28e68864feac4fe18e3294873c5bcb6450dcf85096dd23`\, `659bc9e0f18dc18b5116dde9ad7230979aeb45b8b9df0975c788a4a448d03969`\, `28df6552fa8a55b0f21bcde6f216a9ce740962240b078bd311daca5727ea38b8`\, `346b844f36d3c0e65aefdc2208cf18b66138ab8f8d9198a6e1975f92797e1862`\, `56d413ed78bee9ff37cb0c4dd0c7a19a8651d8ee73363e714b93efdc69efc486`\, `7d986deb8416c131e56c990bbb8fc8091a8d721b4e91cf8352a145a2b22453f9`\, `60c96cda69061ee15c2d5555164dba0ef11e8155353b28cb6851b28cbc164161`\, `bf106d170890a9273e38d90fde1954f08a35c48f4b11dcba2ca1a2967e0b580b`\, `25a4a090f589326ececcd99d242bb1f176824089213814df2092636fabdd947d`\, `143a88b1a46be9600512f955d5a4c0b2a386d92c3b42041fd07bc7ae1dc48ea5`\, `330e5ace43cf0966beeb23b900dac12b10c4f27d8d3925608e32a44bd8540645`\, `94bccfea927580bbe03c5625d9e5795934f45f9a50f23ad133dc71b23d86c01d`\, `f6f11c03e4dd877953381b55a4955250919b5b2a67ac7698e0a6a4d6d7a94381`\, `d02991afbf7e98c904a9a59c4333d7ef6f667a2e5b94ec4deb8a5ffbff14e6f3`\, `c9cc22da2f96ae1f859a615edfdbb6296bf6f9f922f2b921d9af19d7ddf0de75`\, `8e300221af52d452f5b4aaf6a7467998357c6a0688519be7fbc9584c1b1aee3d`\, `3d2530bd5fda0dedce52f13e94528a7ab848e153de2307a2dae825c258579b3d`\, `e5a768c71467242b9e2bb01499006cf6b3a1e044d14157ed79c26f6f8766707f`\, `22afcc780a49d78466d9634409c062b75723383d25f676fc2711fccc07ce17ed`\, `206f1646d4d8c2c459abc99cf09413308dea4ef572b2860285d758e239c42556`\, `43fb77c5c2036627e52c1a1bd6d9d6f572440c09d300ec482d7a8204c1311c6d`\, `fc64438efd0b1dde0a329a2037cdd408b84e1e37f9c3d891d996019a796d122b`\, `41502848645c549132f81b3f88486f4b31fcf6df5689a4bdcd47d5c015b52ac2`\, `42b2f66e8b9e896318174f8148b8a13ef225a6858ffd18f9d7c8c1aec0bf1b65`\, `3684f8b9c5f2a9dfcfcf7e72996fcea99fd3a52b0f46984bc2debc861a53c202`\, `4eb20e377cb88b68598783f6f5c57665b3cffd4aef6b11b473e990c8eebb1ed1`\, `fcf8eecfa055bf6075d8df454c03699cbdae76ca242fbd4aa2ba57dee5eb6e73`\, `417debd8b17a3c2e7fa44bb47f0302dd6c45ce45f481eb76c8ff583f13ae0800`\, `e6e47c6d125012a83e2996d2440336923ff4e91830aa6eebbaa8ee877087e4ff`\, `39f4e5d9c596288c6a7f826c2cb2e4708bb72f0e77ad10028f7b6c7395f2623d`\, `275e00e9fe938e963b0fc2c12b082bae4507ddbe607a77cb1c6ad488950d26ee`\, `5704787bd8fedd688c6bc872c2dca17533f02e2c4862128151d4ef5dc13e73d5`\, `8504e61227b9c8298aab910da63c0e91adfff2bedf80db634745654a41a66d28`\, `4c5183940d8d047f0c9789a4f31cfe606a2d18afeefe17120b8e107f07cfbd59`\, `68bfab7144ad4c3a7160322b736ef51232032b56e5d13724d5bd0e0f37407423`\, `b9c6c34ae11ac1a4e394d4df9e78fe672dbdd0f67da32513c1f608c6f39a2cde`\, `08244e6c6ca04fc06163ff922d6a03a3c721d499013ce80bd0cf33acf0dce147`\, `3185102e05b5115530552f65d2ec582350901515fbb704653feab5f83b59eb52`\, `c130e0917b10852a31f61e5e07bc9f67683dc221c8bdc4984f8fa61643ff5098`\, `178b71b31cc5e1f8ef092def6e5a91f64009b098ceb41a17e6e509eb8ff74227`\, `f59ed9f8a792e5f12efe75a52b0e4ba90bdcd830dfad10ab56ce2c563c0c32ca`\, `75b52d9dd2b52c888ea83cdc1bffd1659450a85820c9e6217723fb5b25d77808`\, `1d83554485c19927a2d1bba105328af557cd1925f0201cb3b9dcf5e61118cdf6`\, `0908af28c7dd4c1bbf2a8925aaf8314944d32fe185bf0b55f80875a1a2311591`\, `0a7c8cc8ac8927bf9ad3b8a0cc54b216121022f60c9ef045a597d7a2f2cf7793`\, `ba02a4bc063dfa26baa4c17546ecaa500b3125fb397f6fab0fa2f1ecdd32a816`\, `be7c2b970af98d57946b444822d7aa995ed87ad92422ceceae79f98c87678c47`\, `ddbc8c3ef99a11d903a0557e490a816772c0cf6fd5722c16650db218310f66b9`\, `cf7c09b82f370016991948bc593595cce6b90d522bf3a688df0fd628be0a2d77` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `cf7c09b82f370016991948bc593595cce6b90d522bf3a688df0fd628be0a2d77` | none |
| c84 | `call` | 3 | `e3f7fa7e66cf6d2d9b45722b19d22372960631c1b6fd734254eb1de4f2916758` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `58d9a5ba30a29dbec21bc26499503e00d23b98386f95ed4e162f19482640e346` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
