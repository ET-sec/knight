# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/12`\.

As of audit chain entry 95\, hash `ce433e9969c73b5b78cf585652ae31036616e9bc4d6f8fe1db9f96a9911143c6`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `5eb4c352034dfd854c921a96af48747657a1723e2fc6a45b515c1523f7fac5c7`\, `d64953176d8953fb847c7e4c4483f29615303d43fcd6c1cda70f09671e192157`\, `85482d6a72958514ab814a97cc1e880942e258f74d79f25c41c7df013d19b0b8`\, `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd`\, `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a`\, `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8`\, `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba`\, `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e`\, `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68`\, `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea`\, `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4`\, `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d`\, `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23`\, `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f`\, `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2`\, `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0`\, `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb`\, `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9`\, `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c`\, `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b`\, `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f`\, `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd`\, `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `85482d6a72958514ab814a97cc1e880942e258f74d79f25c41c7df013d19b0b8`\, `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd`\, `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a`\, `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8`\, `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba`\, `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e`\, `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68`\, `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea`\, `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4`\, `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d`\, `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23`\, `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f`\, `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2`\, `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0`\, `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb`\, `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9`\, `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c`\, `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b`\, `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f`\, `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd`\, `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35`\, `70055d1b85bfcdb8c32869c4927d77df2b95fbcf142d8b248b0bcf14c69992fd`\, `8f91bde9821bcea75720453cc472b47fb92447beee140158c77e08900104cc1e`\, `be6e7e15d855fc6a317c0470b64a6f0469f3e38a89a142b62e9bc31d2ea92396`\, `c5cab9732426de24b3b39c88162d639ef1ad2155ac2f7614cac84b7fbfbfef90`\, `ff5d2ce0821f987abbfdb073083d576d800cd30be68bd31ae29d844993e3622d`\, `11c602bbf66ed9d8b818441eae0b06c2a22baa88c51830d99d19f7b6b2b85fac`\, `0649861aae1df9446dd1f1a1ff11ae9348f5ecc3041bf839fcfc58fa5dbb2114`\, `e2ac5511bc9212a2e29e990819b888c158cf3a803e4d104982e34334eba47da7`\, `38e9400d99ce3f28269f4f523ccb23095d8d4900bde79bb130196609d3047240`\, `6afa6c793674d5fc49421365bd1e03d79a79d5da41a0beb94ccd442528ecf255` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `85482d6a72958514ab814a97cc1e880942e258f74d79f25c41c7df013d19b0b8` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `ce433e9969c73b5b78cf585652ae31036616e9bc4d6f8fe1db9f96a9911143c6` | none |
| c5 | `authorization_check` | 95 | `ce433e9969c73b5b78cf585652ae31036616e9bc4d6f8fe1db9f96a9911143c6` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `d64953176d8953fb847c7e4c4483f29615303d43fcd6c1cda70f09671e192157` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `5eb4c352034dfd854c921a96af48747657a1723e2fc6a45b515c1523f7fac5c7` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd`\, `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a`\, `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8`\, `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba`\, `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e`\, `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68`\, `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea`\, `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4`\, `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d`\, `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23`\, `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f`\, `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2`\, `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0`\, `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb`\, `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9`\, `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c`\, `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b`\, `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f`\, `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd`\, `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `85482d6a72958514ab814a97cc1e880942e258f74d79f25c41c7df013d19b0b8` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `ce433e9969c73b5b78cf585652ae31036616e9bc4d6f8fe1db9f96a9911143c6` | none |
| c12 | `call` | 7 | `85482d6a72958514ab814a97cc1e880942e258f74d79f25c41c7df013d19b0b8` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f` |
| c14 | `call` | 10 | `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606` | `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea` | `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea`\, `70055d1b85bfcdb8c32869c4927d77df2b95fbcf142d8b248b0bcf14c69992fd` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd`\, `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4`\, `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709` |
| c19 | `call` | 12 | `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4` | `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d` | `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd`\, `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4`\, `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d`\, `be6e7e15d855fc6a317c0470b64a6f0469f3e38a89a142b62e9bc31d2ea92396` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a`\, `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23`\, `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426` |
| c24 | `call` | 14 | `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23` | `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f` | `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a`\, `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23`\, `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f`\, `c5cab9732426de24b3b39c88162d639ef1ad2155ac2f7614cac84b7fbfbfef90` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8`\, `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2`\, `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255` |
| c29 | `call` | 16 | `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2` | `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0` | `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8`\, `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2`\, `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0`\, `ff5d2ce0821f987abbfdb073083d576d800cd30be68bd31ae29d844993e3622d` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba`\, `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb`\, `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8` |
| c34 | `call` | 18 | `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb` | `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9` | `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba`\, `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb`\, `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9`\, `11c602bbf66ed9d8b818441eae0b06c2a22baa88c51830d99d19f7b6b2b85fac` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f` |
| c39 | `call` | 20 | `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89` | `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c` | `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c`\, `0649861aae1df9446dd1f1a1ff11ae9348f5ecc3041bf839fcfc58fa5dbb2114` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e`\, `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b`\, `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd` |
| c44 | `call` | 22 | `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b` | `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f` | `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e`\, `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b`\, `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f`\, `38e9400d99ce3f28269f4f523ccb23095d8d4900bde79bb130196609d3047240` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68`\, `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd`\, `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c49 | `call` | 24 | `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd` | `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35` | `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68`\, `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd`\, `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35`\, `6afa6c793674d5fc49421365bd1e03d79a79d5da41a0beb94ccd442528ecf255` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c`\, `e2ac5511bc9212a2e29e990819b888c158cf3a803e4d104982e34334eba47da7` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea`\, `8f91bde9821bcea75720453cc472b47fb92447beee140158c77e08900104cc1e` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `5eb4c352034dfd854c921a96af48747657a1723e2fc6a45b515c1523f7fac5c7`\, `1b4871ae4cf2e9265fd5a12415258d6cec676b8bb5870098a3b2e4ceee57bdc6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `d64953176d8953fb847c7e4c4483f29615303d43fcd6c1cda70f09671e192157`\, `a7ecd454dabf92c61a1fdaf7adf4a67a04c09905fb4e6c16b49669ae6bdebaf6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `85482d6a72958514ab814a97cc1e880942e258f74d79f25c41c7df013d19b0b8`\, `00d7d1682f08da29448804c7e93f7992fa38baeae17a8ff9d8b9b757c51374d4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `347e7392bfd36ad373580c1f11f836c0cdbc4e648c9241faa17af4d2857c6d53` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd`\, `f5f430b96ec9e29a44e6d35a01d376ebe344f242f774486e7a7d27a60b6a13cd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a`\, `464b07a92c3e19e1f6de66cd94b7516d14c1f9be4c7662deffb3838d1cbded65` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8`\, `b31fed8f74c4648ecad2a0d45f8157dc9cafcce3f280416e25aa5103d3682768` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba`\, `9b4be1478abf85e0e8c70c9ec5bb8cc3262b2df07eea1925d264d8772250d7ea` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `dfb000cfb57b560b9291eddf2ad3ae55c9bc05f343b6cde6ca8cc5d6993e4a91` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e`\, `394d2eedea7a09e58762e14d24a77a026a817dfd893dbdcae9d1f183488ca8ed` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68`\, `c9fef0e18e3814e6a8592a83278125b7c066f00bd0992b6cdbafedd7c35cd704` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `24cdf057d26e4a7b467df6b29e915777b191c0f361bc71821d71a9fac4b3247d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea`\, `452a1a9a2c321aba54ab0b643ee0d25cf1e4a32949d929b815e5b22b49441aad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4`\, `227f55f17ba4eb5201fdecc9ebbeec6548078764f7e06fa039b296e6cd99b5de` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d`\, `b4074524f3162e44ae9d14169eaf592e3bc7bc9a99aaafc1146387bf29d874fe` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23`\, `b94d9382c115f33322a70e9e529a269da6cb1b7888dfe0dc03eaa4b088d4f929` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f`\, `a66bfb3667fbdf830c06e263e29353960d2ae9fc6d5dc44c0a24e29016169db9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2`\, `e0706a873a6a3b444871c685ec1c4a667c21afe9de19e1e2c2e10b6bd1f37d43` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0`\, `c014ca66f853c1a923f7499299a66e75c9cba358797fdfc3c9a2158888cc656d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb`\, `95b461bc7af14b20e31904b6be90d2809c592330b610bf5e128b40d8c2b925ed` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9`\, `08136c56bca5db046dbfc2ee208ba91b2401c1c10711741ac015d050624a139d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `7f4e0b5e7c4b8aff361861ac8eb0a9e73c67d3e300bd0c7d8e8b0220c475102e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c`\, `b776e30b01edefb3993ef4269e9d05b8819b3b48379134be7436d5f47d1986a3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b`\, `5069f92c0c5c661f5f4b4daea6e4b3b381015de51dabe1753e4edbb2e0a55c86` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f`\, `7a05b6c72dad212ecdc3a5a38365ae6668eec4b661b73da44853bb67ea93b469` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd`\, `b06daf3fe8125a1d78f8e3f5093539eaeb73511eccd70eb133b86565b8c41b0e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35`\, `ce433e9969c73b5b78cf585652ae31036616e9bc4d6f8fe1db9f96a9911143c6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `5eb4c352034dfd854c921a96af48747657a1723e2fc6a45b515c1523f7fac5c7`\, `d64953176d8953fb847c7e4c4483f29615303d43fcd6c1cda70f09671e192157`\, `85482d6a72958514ab814a97cc1e880942e258f74d79f25c41c7df013d19b0b8`\, `c3515922557e0106b236c1f4ecf6c8a5ca1602fafc60b6149f0e08ba599cb6c0`\, `bf18df560fde9b1b04941d99cbc7f3ff1369e114361eb9e80fd2c76a13751abd`\, `001ab2a859bee38d0eb1632cf1fe2843afc94e7012432fe402bcc28a20db201a`\, `c26ba86fbc98316e9ea9263b8d44c3ca9aa6d4669625d2eae798fa97fe6f87c8`\, `ffeafc97ba1a86ff1e811cffd53842fe31779cef2aef0c6debb29626301e6dba`\, `299f8c394c2ab8d4c8ac41dad56813d43fadf1e260d3de08540192aa3e30609f`\, `e67da1096edb7e26aa43f1a2259d9ca70cc2379b9dfdfc27d940c601abaf690e`\, `b6b12811b5927583eebf47581708ab14ac98414b8db96132a65c0e2e1bea0f68`\, `e61f7392b226927a6e4dbc4e5aea0f50290e49c47a92f9c8744c208a12183606`\, `58e0ccaa48d72c4df229b82592614730a00a2df13690bc0bc8b2493fc32954ea`\, `5c86d570776bae7e269c70be24f7b8ae0ae66391ab33ab5cb558a6126d6332a4`\, `62a216d28479fbd6d2780ca793590b91a6a48ac079b7c1a5187ee2451701cc4d`\, `5892f41b088052ac6b568fbaf97d6b221327e751898bb6f9f707726d91161d23`\, `565b471994792a1327bca3c89b3a6e3933c7dea341802736d1327110a3893a2f`\, `e9abec8abdc29343c669842072feca84b7092ef23cb18ee6f2871b2c684b3ca2`\, `4b0d98a153c5e80744c4f49c953edd37a6379dbeb5ec9eae8850cdd0fc89e2f0`\, `77f835b8e90cb9377b47e21b0ef4b2ed432ee81aecd3a3f40157041e514311cb`\, `254d51e84d0e6b94e70b662d7ba9e476ff36bc90c9cc323dd3ae16af45188bf9`\, `fb649212a5db9a51033a228c33409af2d376fdec58c35fd5fc5eb6b4cb8cbf89`\, `5e77e498aec52bb6daa87e0e6ea56310084ddda9ba5c7f1069be6c8e16b7522c`\, `f92246f8c8c724f0e1aee9e26634dc0fc8b8286f0492a503525eff4605b42c6b`\, `68e1b8d19caee721c3a60577f2f480a02cdd6887c2267970834f7a89a7864c3f`\, `1858cee1d14fa8c697b47fa479c503cddb895ebec6b28a83bd80567adca832fd`\, `04c52bcc94da1d125529b061f580faa6a932b55ada74658a8883ef782cc6cd35`\, `1b4871ae4cf2e9265fd5a12415258d6cec676b8bb5870098a3b2e4ceee57bdc6`\, `a7ecd454dabf92c61a1fdaf7adf4a67a04c09905fb4e6c16b49669ae6bdebaf6`\, `00d7d1682f08da29448804c7e93f7992fa38baeae17a8ff9d8b9b757c51374d4`\, `347e7392bfd36ad373580c1f11f836c0cdbc4e648c9241faa17af4d2857c6d53`\, `f5f430b96ec9e29a44e6d35a01d376ebe344f242f774486e7a7d27a60b6a13cd`\, `464b07a92c3e19e1f6de66cd94b7516d14c1f9be4c7662deffb3838d1cbded65`\, `b31fed8f74c4648ecad2a0d45f8157dc9cafcce3f280416e25aa5103d3682768`\, `9b4be1478abf85e0e8c70c9ec5bb8cc3262b2df07eea1925d264d8772250d7ea`\, `dfb000cfb57b560b9291eddf2ad3ae55c9bc05f343b6cde6ca8cc5d6993e4a91`\, `394d2eedea7a09e58762e14d24a77a026a817dfd893dbdcae9d1f183488ca8ed`\, `c9fef0e18e3814e6a8592a83278125b7c066f00bd0992b6cdbafedd7c35cd704`\, `24cdf057d26e4a7b467df6b29e915777b191c0f361bc71821d71a9fac4b3247d`\, `452a1a9a2c321aba54ab0b643ee0d25cf1e4a32949d929b815e5b22b49441aad`\, `227f55f17ba4eb5201fdecc9ebbeec6548078764f7e06fa039b296e6cd99b5de`\, `b4074524f3162e44ae9d14169eaf592e3bc7bc9a99aaafc1146387bf29d874fe`\, `b94d9382c115f33322a70e9e529a269da6cb1b7888dfe0dc03eaa4b088d4f929`\, `a66bfb3667fbdf830c06e263e29353960d2ae9fc6d5dc44c0a24e29016169db9`\, `e0706a873a6a3b444871c685ec1c4a667c21afe9de19e1e2c2e10b6bd1f37d43`\, `c014ca66f853c1a923f7499299a66e75c9cba358797fdfc3c9a2158888cc656d`\, `95b461bc7af14b20e31904b6be90d2809c592330b610bf5e128b40d8c2b925ed`\, `08136c56bca5db046dbfc2ee208ba91b2401c1c10711741ac015d050624a139d`\, `7f4e0b5e7c4b8aff361861ac8eb0a9e73c67d3e300bd0c7d8e8b0220c475102e`\, `b776e30b01edefb3993ef4269e9d05b8819b3b48379134be7436d5f47d1986a3`\, `5069f92c0c5c661f5f4b4daea6e4b3b381015de51dabe1753e4edbb2e0a55c86`\, `7a05b6c72dad212ecdc3a5a38365ae6668eec4b661b73da44853bb67ea93b469`\, `b06daf3fe8125a1d78f8e3f5093539eaeb73511eccd70eb133b86565b8c41b0e`\, `ce433e9969c73b5b78cf585652ae31036616e9bc4d6f8fe1db9f96a9911143c6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `ce433e9969c73b5b78cf585652ae31036616e9bc4d6f8fe1db9f96a9911143c6` | none |
| c84 | `call` | 3 | `5eb4c352034dfd854c921a96af48747657a1723e2fc6a45b515c1523f7fac5c7` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `d64953176d8953fb847c7e4c4483f29615303d43fcd6c1cda70f09671e192157` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
