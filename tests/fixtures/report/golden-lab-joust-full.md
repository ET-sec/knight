# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/6`\.

As of audit chain entry 95\, hash `2f0e96388a05145dcaad9e9803f0b2870e60ca82c6a92343dec35989a2029076`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.659000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.663000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.665000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.667000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.669000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.671000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.675000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.677000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.673000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.661000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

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

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Candidate `F-36f3ce4c4444990329784a35`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-4c844c89cab4ded0794d14d6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-6466746b480c213b3e69f98b`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-96c0fe7f4fda4c24378f358e`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Candidate `F-ab01e18eb0b82ce40fdff9a6`\: `Modern Web Application` at `http://juice-shop.lab.test:3000/`\, ZAP risk `informational`\, 1 source\, excerpt `<script>    window.addEventListener("load", function(){      window.cookieconsent.initialise({        "palette": {          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },          "button": { "background": "var(--theme-acce`\. <!--claim:c3-->
- Run `s1`\, record `20261029T100000008000Z-nmap-done.json`\: lane `scout`\, tool `nmap`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp http`\. <!--claim:c83-->
- Run `s2`\, record `20261029T100000016000Z-naabu-done.json`\: lane `scout`\, tool `naabu`\, profile (empty) on `juice-shop.lab.test` at `172.18.0.2`\: 1 port record\; open ports `172.18.0.2` `3000/tcp`\. <!--claim:c84-->
- Run `z1`\, record `20261029T100000024000Z-zap-done.json`\: lane `web`\, tool `zap`\, profile `baseline` on `juice-shop.lab.test` at `172.18.0.2`\: 15 alerts\. <!--claim:c12-->
- Run `v1`\, record `20261029T100000054000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c14-->
- Run `v1`\, record `20261029T100000080000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c19-->
- Run `v1`\, record `20261029T100000106000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c24-->
- Run `v1`\, record `20261029T100000132000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c29-->
- Run `v1`\, record `20261029T100000158000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c34-->
- Run `v1`\, record `20261029T100000184000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c39-->
- Run `v1`\, record `20261029T100000210000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c44-->
- Run `v1`\, record `20261029T100000236000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c49-->
- Run `v1`\, record `20261029T100000266000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c15-->
- Run `v1`\, record `20261029T100000292000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c16-->
- Run `v1`\, record `20261029T100000318000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c20-->
- Run `v1`\, record `20261029T100000344000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c21-->
- Run `v1`\, record `20261029T100000370000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c25-->
- Run `v1`\, record `20261029T100000396000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c26-->
- Run `v1`\, record `20261029T100000422000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c30-->
- Run `v1`\, record `20261029T100000448000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c31-->
- Run `v1`\, record `20261029T100000474000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c35-->
- Run `v1`\, record `20261029T100000500000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c36-->
- Run `v1`\, record `20261029T100000526000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c40-->
- Run `v1`\, record `20261029T100000552000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c41-->
- Run `v1`\, record `20261029T100000578000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c45-->
- Run `v1`\, record `20261029T100000604000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c46-->
- Run `v1`\, record `20261029T100000630000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c50-->
- Run `v1`\, record `20261029T100000656000Z-replay-done.json`\: lane `web`\, tool `replay`\, profile `request` on `juice-shop.lab.test` at `172.18.0.2`\: 1 reply\. <!--claim:c51-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `0dd8233df47267e58abc2e512bc4e4b00b675d9ef1d328ea28c94f63ca54c2dd`\, `aa5f2ac3e20eeca39420dc58f56bad033f97e11f4388bbe968e5b86b7da55da7`\, `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1`\, `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1`\, `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453`\, `8f79875d74b54741c9a2bc731daecec68bb99e6496cd09682d38a990f51e0867`\, `852163393b6d15f803ad5fd097be9cc76f8de2c1c5991a68e8b7bb7912ca9d56`\, `bd171cb56642e2cdeab590fc35f6ee38d5905027cb5a4896ab56a0ac45990318`\, `13dca320498f1fe25384d9126a6e183a1eac746a73e615781b621ac43b749720`\, `3b08ed2b410f6679541dc378bcc019d882c653d935d08fadbae51c862e8895cb`\, `ffbf3795def71ab6a6927e495ce14ad58445dfd67fc00a5768a1084284629b2f`\, `e37f26c1c45bb3891ed14c5a40ff8b71d599297fd985293781eb0f146c240527`\, `a34d4021ae13bd07c5d528688afd74359a086813c1df9b7de2f38f1ec90756bd`\, `c0ed3b3c2285fa5a56bf1cd061a25116b4d70de6e46d484bf3e08d27e928288a`\, `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `2f0e96388a05145dcaad9e9803f0b2870e60ca82c6a92343dec35989a2029076` | none |
| c5 | `authorization_check` | 95 | `2f0e96388a05145dcaad9e9803f0b2870e60ca82c6a92343dec35989a2029076` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `aa5f2ac3e20eeca39420dc58f56bad033f97e11f4388bbe968e5b86b7da55da7` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `0dd8233df47267e58abc2e512bc4e4b00b675d9ef1d328ea28c94f63ca54c2dd` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `2f0e96388a05145dcaad9e9803f0b2870e60ca82c6a92343dec35989a2029076` | none |
| c12 | `call` | 7 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644` |
| c14 | `call` | 10 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685` | `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0` | `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `8f79875d74b54741c9a2bc731daecec68bb99e6496cd09682d38a990f51e0867` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31` |
| c19 | `call` | 12 | `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80` | `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b` | `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `bd171cb56642e2cdeab590fc35f6ee38d5905027cb5a4896ab56a0ac45990318` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8` |
| c24 | `call` | 14 | `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41` | `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18` | `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `13dca320498f1fe25384d9126a6e183a1eac746a73e615781b621ac43b749720` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08` |
| c29 | `call` | 16 | `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5` | `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b` | `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `3b08ed2b410f6679541dc378bcc019d882c653d935d08fadbae51c862e8895cb` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d` |
| c34 | `call` | 18 | `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd` | `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e` | `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `ffbf3795def71ab6a6927e495ce14ad58445dfd67fc00a5768a1084284629b2f` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f` |
| c39 | `call` | 20 | `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e` | `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3` | `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `e37f26c1c45bb3891ed14c5a40ff8b71d599297fd985293781eb0f146c240527` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9` |
| c44 | `call` | 22 | `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2` | `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10` | `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `c0ed3b3c2285fa5a56bf1cd061a25116b4d70de6e46d484bf3e08d27e928288a` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c49 | `call` | 24 | `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6` | `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453` | `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453`\, `7e454249450aa5b4c27133776a4351cb74c959fb045e809fef75abea7e5d0102` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `a34d4021ae13bd07c5d528688afd74359a086813c1df9b7de2f38f1ec90756bd` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `852163393b6d15f803ad5fd097be9cc76f8de2c1c5991a68e8b7bb7912ca9d56` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `0dd8233df47267e58abc2e512bc4e4b00b675d9ef1d328ea28c94f63ca54c2dd`\, `e9233f5ec6c0269dc2e5cfca894d2163ecc5f392cd34627bab9d7adc5ed5c13d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `aa5f2ac3e20eeca39420dc58f56bad033f97e11f4388bbe968e5b86b7da55da7`\, `0362efb218b6d4d1b6ed38448d51e0599469cacef46a0d35adf794b7fe7753ee` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1`\, `f2e7c8672cdfa43eb74b0d9d282d647f9b54f7b57db2252dee1f1a6e0ced3aa2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `b0ced04c039d879d86e929062d16c8b9c059868b8a7f5fc085614f7cddc89bb0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `a83991f4bb562ad710e4ba22e980fef9167be1a53d90d699acf1de970da8d056` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `8ac63c6e156a16916d3a74aa20886237970827f6a9b004603a52b085c3fd66ce` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `bef2450f206502eadfcd8011688eac8c8727cabcdaeab4928c9d9bd6a67df290` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `5456b38d2a35a7ef98fc86c67e966c07ccbac1c21b5fb5e41f5db4b3e26c1215` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `acaacf4b50bcf06e8aeed998c06bee7ef70f0f0ba7d1521a6a2cf06b1db17e6e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `9d056dd005b0deacc34c995bd81950ab3ab94dfc77476211157e7c04e5eaaa08` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `d71e6c151486705bfc8a7fe901ac15545a89956af5d03f940537fb6ede728f87` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `a1d7c47f791df98e276fee520545959505b350826f437806ea35e698a3489f23` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `55079a1e588f769630399b9a824a0a17434c2b38060ca53f5339ab5c7778ad44` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `e959b801abe14c7bd135fadec3ce02bf876d1b3c6d4ca7f583b34518bed15b5f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `6817cdd607ee1ff08bc4d2722f97ac401b6f43d33e449743ee532fa0f3029fde` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `5f1b09cf7854bcef77636a9e99ad46b76b8b51c257a233691d7cf24588007994` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `b2a7c308ed3ebdb9418da7401bed235151060fbb0c1b91af05d6bd581d9c1d83` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `d1adfb6d2651d2335bdd41db939ea268befdc27836e7f18cdfa3f66799d5565e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `885280e8b50d42fcd76b3c5e51c13a4249acfcc7b3d8d5072d096c73f3e2da07` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `2885a3d9d9dbe90562b6ef4c8b62a2b5c3129568620a22bf623e61fef597d154` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `9f8f271cbb1d25ed8d649eeb8011e679e644e8df05914aa4e398f22be1300f30` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `d6a988818536cf0cd1899df20b356547733e159961f338a4cb8d1b988db05c03` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `ff79216d30c223e78b23da5ef38b39b37165810489ba8096e335f5fb33928bd2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `ef0af9f735ebcd7235104dec2c34f2a93ce6d80792b5accbbec09d6c146929cd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `f5b9d1b7bcb46c650ed6440759e1ba0116c4065aa6175145c2dad98a5066643d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `c708554e2eec0b751a81ee3df4ee04fb112a36271116794ff83b4d11cfb3c7b2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453`\, `2f0e96388a05145dcaad9e9803f0b2870e60ca82c6a92343dec35989a2029076` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `0dd8233df47267e58abc2e512bc4e4b00b675d9ef1d328ea28c94f63ca54c2dd`\, `aa5f2ac3e20eeca39420dc58f56bad033f97e11f4388bbe968e5b86b7da55da7`\, `68cb9ba473a15906fdbcead835221f3460b1dc244026a7bfea113bf6112835b1`\, `86e0775a112c58002e9b2e3affdd4056b7955392209324fc64bc69c901a0fff6`\, `1cb97b0dcb5853e42b31818aaac3f4c9e840fe0f1ece14d136f29bca84978e09`\, `191ae5ce9fde6cc5be9ed36ec65cbfd250638750732b461f8ad36b0847ca9ec5`\, `365fb16af021e749c3c482ed2c79cd6a7892c8655ad28c82aeb8ffef71225940`\, `60a51ec7f9cdc190ae81333c054fdcdc56bf1d27ade06ab596f6ee02f2f9a2d1`\, `17dd2b81e69612ac9865a93a87e7a79b090ccc4c67fe9a5b8e214c589bb96cc5`\, `297126164058c0814f45ed3cb163fc9778ffb31189f31f6d01ac87224b5b3894`\, `7ce6847ef8c74c944e40519d2b75b8ec40038ec2e5593c819634cb557c3bfa2f`\, `6974cab661865f23493f1e0a63fa56928c0a37b378ce10fed05f7311bd7f8685`\, `279330f7c0c3e78827094b51d8806b68b7d03a4c9482db02fff1e17238e6c2d0`\, `530bd7282966a3de82c5c48ed63bfca01753ef6cd136d6e3380de4f4ba213a80`\, `92bd39f762383d67dce36ba58d6e68955fe4eeba47b481ab0ecf800e2b26013b`\, `e8f0bc8e2aa24a08235f5c9a9cd1dfde4267b424b225e4aff49919419c879e41`\, `e53d1774d18bec0e62f6cc91a1619771e635fe35bfa1b2958e1c015518ba3e18`\, `369727515969cff3a8f6e4f01a90d13f8afb4c348838ca2ce78051807f6393e5`\, `b496f31b3b6ae580591e8fddc291f2b25877157c55a263900f77d412e59d3e4b`\, `aad8b48378b5e89a26abf5076a3f02e8b9acf3264f6278fa52967f290e9660bd`\, `56ee677c75fb399771059932d030de8af876d913e92f3c5aef69871d7325821e`\, `77d2875b9cb3880b8ae86e614802c8498c70af1f106ec8dd2a2cc9ac03c75e5e`\, `4012ec817e2cb82d72339aad35ecaeaafc27351a9dbf6f4989b93109ac7b31d3`\, `fd0b3543badd499abd1a742294e0a7f6cc4bdfe058cb960da830f2343d3a22a2`\, `82045e21d01d23c287d7d36b34663ef800589d32c6c8f08b231622fe7f8c1e10`\, `5f8f279ac8d3d6e183e6f46e482b116563d9a018886731404dcdf31549b733c6`\, `922af748254cc60c85762d7d3fe1982589a48d7fef4d804d0d699bbd6b376453`\, `e9233f5ec6c0269dc2e5cfca894d2163ecc5f392cd34627bab9d7adc5ed5c13d`\, `0362efb218b6d4d1b6ed38448d51e0599469cacef46a0d35adf794b7fe7753ee`\, `f2e7c8672cdfa43eb74b0d9d282d647f9b54f7b57db2252dee1f1a6e0ced3aa2`\, `b0ced04c039d879d86e929062d16c8b9c059868b8a7f5fc085614f7cddc89bb0`\, `a83991f4bb562ad710e4ba22e980fef9167be1a53d90d699acf1de970da8d056`\, `8ac63c6e156a16916d3a74aa20886237970827f6a9b004603a52b085c3fd66ce`\, `bef2450f206502eadfcd8011688eac8c8727cabcdaeab4928c9d9bd6a67df290`\, `5456b38d2a35a7ef98fc86c67e966c07ccbac1c21b5fb5e41f5db4b3e26c1215`\, `acaacf4b50bcf06e8aeed998c06bee7ef70f0f0ba7d1521a6a2cf06b1db17e6e`\, `9d056dd005b0deacc34c995bd81950ab3ab94dfc77476211157e7c04e5eaaa08`\, `d71e6c151486705bfc8a7fe901ac15545a89956af5d03f940537fb6ede728f87`\, `a1d7c47f791df98e276fee520545959505b350826f437806ea35e698a3489f23`\, `55079a1e588f769630399b9a824a0a17434c2b38060ca53f5339ab5c7778ad44`\, `e959b801abe14c7bd135fadec3ce02bf876d1b3c6d4ca7f583b34518bed15b5f`\, `6817cdd607ee1ff08bc4d2722f97ac401b6f43d33e449743ee532fa0f3029fde`\, `5f1b09cf7854bcef77636a9e99ad46b76b8b51c257a233691d7cf24588007994`\, `b2a7c308ed3ebdb9418da7401bed235151060fbb0c1b91af05d6bd581d9c1d83`\, `d1adfb6d2651d2335bdd41db939ea268befdc27836e7f18cdfa3f66799d5565e`\, `885280e8b50d42fcd76b3c5e51c13a4249acfcc7b3d8d5072d096c73f3e2da07`\, `2885a3d9d9dbe90562b6ef4c8b62a2b5c3129568620a22bf623e61fef597d154`\, `9f8f271cbb1d25ed8d649eeb8011e679e644e8df05914aa4e398f22be1300f30`\, `d6a988818536cf0cd1899df20b356547733e159961f338a4cb8d1b988db05c03`\, `ff79216d30c223e78b23da5ef38b39b37165810489ba8096e335f5fb33928bd2`\, `ef0af9f735ebcd7235104dec2c34f2a93ce6d80792b5accbbec09d6c146929cd`\, `f5b9d1b7bcb46c650ed6440759e1ba0116c4065aa6175145c2dad98a5066643d`\, `c708554e2eec0b751a81ee3df4ee04fb112a36271116794ff83b4d11cfb3c7b2`\, `2f0e96388a05145dcaad9e9803f0b2870e60ca82c6a92343dec35989a2029076` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 3 | `0dd8233df47267e58abc2e512bc4e4b00b675d9ef1d328ea28c94f63ca54c2dd` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `aa5f2ac3e20eeca39420dc58f56bad033f97e11f4388bbe968e5b86b7da55da7` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
