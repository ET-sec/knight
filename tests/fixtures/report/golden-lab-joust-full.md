# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/5`\.

As of audit chain entry 95\, hash `371b275a32ee38d3c4aa0c06ed5d9d249b3b116732b26e0b5e3f6ff4547f16eb`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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

- Not verified\: finding `F-36f3ce4c4444990329784a35`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-4c844c89cab4ded0794d14d6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-6466746b480c213b3e69f98b`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-96c0fe7f4fda4c24378f358e`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-ab01e18eb0b82ce40fdff9a6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `83042cf7012f961267107b6271fc22698bfa1b80137dfe9f1c4b0dda986d9f94`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan runs\, under a signed approval\, in knight\-net\: a virtual machine of Knight\'s own\, confined from the host\'s side\, where each call runs under runc behind its own guard and records its isolation basis\. It does not run under gVisor\; decision 0020 records why\, and the risks that remain\. Out of band callbacks\, the two account replayer and the browser crawl come later in milestone M3b\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3`\, `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72`\, `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `73873e3231d4d94b90db5950f295ac394391bfb6f25a606f0a6e081d0cf18607`\, `108aaf2a0148ad4668efe51bd73bb843606ce41765a9f700ee9581fba0918a77`\, `e0ccd820b7330b8d8e2bdd99aba95df6ffedacda2a8071327aa1f8d63e103a1f`\, `43fd3f4ab92eb9bb285cf4f62c3ad0395baa6ce94a28cdc192af6fc62eb1dc03`\, `d1e271259262d1033512d1dc7e7331360bffa4ec3f6e9c866eb5aba01e8f0382`\, `317f4c594d0b08337fb302225b225b4f17f31fe59a16468be3289344ee73a539`\, `efe2c5854d2aa061136157b89ca148ceaca8434146602fbbf3aeae394f8cd7dc`\, `6fec5622d5ec186b1820cd0818c6e579b55866b5fc57597b34540468115620bf`\, `dd66c874a3bfacb61a74896a019e67a4a30882f20b09e11af851d826b9e054a5`\, `de2c0237e880ea0b19ace81c32356f35829b45419734937d533a34ae44b6f940` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `371b275a32ee38d3c4aa0c06ed5d9d249b3b116732b26e0b5e3f6ff4547f16eb` | none |
| c5 | `authorization_check` | 95 | `371b275a32ee38d3c4aa0c06ed5d9d249b3b116732b26e0b5e3f6ff4547f16eb` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `371b275a32ee38d3c4aa0c06ed5d9d249b3b116732b26e0b5e3f6ff4547f16eb` | none |
| c12 | `call` | 7 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644` |
| c14 | `call` | 10 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755` | `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f` | `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `73873e3231d4d94b90db5950f295ac394391bfb6f25a606f0a6e081d0cf18607` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31` |
| c19 | `call` | 12 | `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0` | `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70` | `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `e0ccd820b7330b8d8e2bdd99aba95df6ffedacda2a8071327aa1f8d63e103a1f` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8` |
| c24 | `call` | 14 | `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535` | `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb` | `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `43fd3f4ab92eb9bb285cf4f62c3ad0395baa6ce94a28cdc192af6fc62eb1dc03` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08` |
| c29 | `call` | 16 | `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e` | `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81` | `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `d1e271259262d1033512d1dc7e7331360bffa4ec3f6e9c866eb5aba01e8f0382` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d` |
| c34 | `call` | 18 | `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9` | `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478` | `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `317f4c594d0b08337fb302225b225b4f17f31fe59a16468be3289344ee73a539` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f` |
| c39 | `call` | 20 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396` | `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b` | `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `efe2c5854d2aa061136157b89ca148ceaca8434146602fbbf3aeae394f8cd7dc` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9` |
| c44 | `call` | 22 | `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44` | `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44` | `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `dd66c874a3bfacb61a74896a019e67a4a30882f20b09e11af851d826b9e054a5` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c49 | `call` | 24 | `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb` | `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f` | `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `de2c0237e880ea0b19ace81c32356f35829b45419734937d533a34ae44b6f940` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `6fec5622d5ec186b1820cd0818c6e579b55866b5fc57597b34540468115620bf` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `108aaf2a0148ad4668efe51bd73bb843606ce41765a9f700ee9581fba0918a77` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3`\, `93ba3b6a833ea27446e71a79c7d6bfe17dbdd59e8b1dfc71f5b6e20fdefcf093` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72`\, `60e5f41d04d69f105123fd030402236902e3cf54ecbef81603d25060fe23e06d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `b02fc6e5d4e10fabb3039a1386f769813525b7eba1745af51328fc1553a24c15` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `19973cb811575a0a896214d2c2d20f2201e1266d38950f3b7792bd1f358593e7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `e17a0ffc029d67a6d9f87b2a0040e349f79b195f8026ad083ece9d801d990c78` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ede5975e83635fb15893f95b194e5db7bfd138c3b2140ee77eddc75b3a05b37a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `454cdc094bf66488fa7bd0e7856fd1b2d3a63cabe673523007378efe30e4e39a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `3cb79c9d7cbe29013924e27c578ff6ab8bf52c9ccacacf2c0d196fa625bf315f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `7a223754f10c54ef7d9315692d9c55ff6459b387a85ce4dad37a4c06dbbc5a4e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `fc06958c1719deeb8041fc6a37ff9707304cc370a35ca4cfb427eb44cbb2c136` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `f9cd23a694ac8fa87873d6e64b1e44ea58a9f5a6fcb201b2855964c546571c6e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `8913dc3421a95c2c9ee7793a01d11b04cfa66b6ea051bc88b60f502e5973961d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `458320acf6fe4757b8c274291b06628d782666b5091a30bfbb89c334ad75d3b9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5f74ce9503b5d0565406ddafa95eeb830b6294b9cb400e26905608012c0a7e4c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `5133fdd9a41da76c0f64e47ebcb45facc5145486bec78acf6265be6242c83e35` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `64923e06b34994a6525db111e2491c00507e5d83e8133e42390e393176ec8b3e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `d0fc5398fba57b582ae584c37a58c5e880df8041ac0d262029e6b9a2675667cb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `26983497d18771999708147a241b0266f49a5d9e7b27e06f29ad2a8abf448f64` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `4d3ae88933bc7c7612ddb2bf23014504ab2929bd2ebdfee66b911314e6462beb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `b435cfca06944d40ce3d1f28f0dde12549a2cb219a9b1faee1090af43e0a875e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `e0b7a170856a71db578103592bab49d4c2176939b58f5a7534e507fe26dabc1e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `271d22f0fa90996c4527b7f53375d58cd56d5220a330f77a20d81bf64f8aab45` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `630c986c781b0b5ecce36633e43adf20c1bb452ac29ce3b005c5670a85ffad05` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `ae4b73447044fb6e7393268393a70b38fc3dd860ee8271ddfee2efe169bddc0f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `da345f214fa0cd8a62b69e19feff0648faa92a7a19b1b33fede825cdb27c1adc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `57db776dfb2ed05a7d5b979235085c353d8a83c2cc1f74d9d3f49bebee1a52fd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `371b275a32ee38d3c4aa0c06ed5d9d249b3b116732b26e0b5e3f6ff4547f16eb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3`\, `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72`\, `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `93ba3b6a833ea27446e71a79c7d6bfe17dbdd59e8b1dfc71f5b6e20fdefcf093`\, `60e5f41d04d69f105123fd030402236902e3cf54ecbef81603d25060fe23e06d`\, `b02fc6e5d4e10fabb3039a1386f769813525b7eba1745af51328fc1553a24c15`\, `19973cb811575a0a896214d2c2d20f2201e1266d38950f3b7792bd1f358593e7`\, `e17a0ffc029d67a6d9f87b2a0040e349f79b195f8026ad083ece9d801d990c78`\, `ede5975e83635fb15893f95b194e5db7bfd138c3b2140ee77eddc75b3a05b37a`\, `454cdc094bf66488fa7bd0e7856fd1b2d3a63cabe673523007378efe30e4e39a`\, `3cb79c9d7cbe29013924e27c578ff6ab8bf52c9ccacacf2c0d196fa625bf315f`\, `7a223754f10c54ef7d9315692d9c55ff6459b387a85ce4dad37a4c06dbbc5a4e`\, `fc06958c1719deeb8041fc6a37ff9707304cc370a35ca4cfb427eb44cbb2c136`\, `f9cd23a694ac8fa87873d6e64b1e44ea58a9f5a6fcb201b2855964c546571c6e`\, `8913dc3421a95c2c9ee7793a01d11b04cfa66b6ea051bc88b60f502e5973961d`\, `458320acf6fe4757b8c274291b06628d782666b5091a30bfbb89c334ad75d3b9`\, `5f74ce9503b5d0565406ddafa95eeb830b6294b9cb400e26905608012c0a7e4c`\, `5133fdd9a41da76c0f64e47ebcb45facc5145486bec78acf6265be6242c83e35`\, `64923e06b34994a6525db111e2491c00507e5d83e8133e42390e393176ec8b3e`\, `d0fc5398fba57b582ae584c37a58c5e880df8041ac0d262029e6b9a2675667cb`\, `26983497d18771999708147a241b0266f49a5d9e7b27e06f29ad2a8abf448f64`\, `4d3ae88933bc7c7612ddb2bf23014504ab2929bd2ebdfee66b911314e6462beb`\, `b435cfca06944d40ce3d1f28f0dde12549a2cb219a9b1faee1090af43e0a875e`\, `e0b7a170856a71db578103592bab49d4c2176939b58f5a7534e507fe26dabc1e`\, `271d22f0fa90996c4527b7f53375d58cd56d5220a330f77a20d81bf64f8aab45`\, `630c986c781b0b5ecce36633e43adf20c1bb452ac29ce3b005c5670a85ffad05`\, `ae4b73447044fb6e7393268393a70b38fc3dd860ee8271ddfee2efe169bddc0f`\, `da345f214fa0cd8a62b69e19feff0648faa92a7a19b1b33fede825cdb27c1adc`\, `57db776dfb2ed05a7d5b979235085c353d8a83c2cc1f74d9d3f49bebee1a52fd`\, `371b275a32ee38d3c4aa0c06ed5d9d249b3b116732b26e0b5e3f6ff4547f16eb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 3 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
