# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/4`\.

As of audit chain entry 95\, hash `898e78fd4b881a4192e2327ed13de64ad12ef2ecef6f524b2a948d44cd189f27`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `c3cbdc935e68f3bfcd506918857ec92ddd8cf5ed6c6917722eeb89b461007b89`\, `4ad4b0432322fa3abdb1e14bbce8b740461ac81ae09bbce07390e0c19790ef7d`\, `ee93cf247c4b7876f17b6289a32e936d4c111aa543f525f139aa166db4f59e54`\, `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d`\, `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099`\, `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c`\, `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a`\, `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32`\, `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5`\, `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29`\, `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939`\, `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d`\, `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b`\, `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563`\, `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e`\, `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16`\, `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06`\, `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6`\, `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee`\, `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86`\, `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821`\, `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38`\, `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `ee93cf247c4b7876f17b6289a32e936d4c111aa543f525f139aa166db4f59e54`\, `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d`\, `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099`\, `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c`\, `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a`\, `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32`\, `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5`\, `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29`\, `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939`\, `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d`\, `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b`\, `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563`\, `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e`\, `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16`\, `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06`\, `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6`\, `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee`\, `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86`\, `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821`\, `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38`\, `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5`\, `7baa184396e104e5efc36e958bc284df908416c5e4da78d4ae7d14011e563091`\, `d0450ac08a893ea7cc613984b066ed39e4396c2f8ab3db724fce6bf874ada900`\, `730715b8565dc868d057ccabe400cefa1daf2fcc600007dc8ccf31b2367b0797`\, `e8db6845b8810d751eaa9048c2cc52a4cd2740a63ac3b49eb7c6160026d036d6`\, `e2de5d6a200a0ab800c3aa92037c205242051287cc336dfd0e302e48f5107505`\, `c1b959682e163487f88711ca8634d57df246ee49c1d84645b9f45dc701d77e0c`\, `de1d3f5c67f902928bd22603d718fcf06156c32798567126f81874f4d0eb5ecc`\, `8fefdc65a0e1386c463b0d0cfc7e4d4fce398a896eb668ae0ddb2e8fdaa33609`\, `5ad822caa32382afb9b4eb7ba96db433362b48b7d01748df73cf5c8d07008f49`\, `cd6e6ee0c5bcc372a50b14c7e20f39ca76ac50f584c59ed040182b8be0d2e4b1` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `ee93cf247c4b7876f17b6289a32e936d4c111aa543f525f139aa166db4f59e54` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `898e78fd4b881a4192e2327ed13de64ad12ef2ecef6f524b2a948d44cd189f27` | none |
| c5 | `authorization_check` | 95 | `898e78fd4b881a4192e2327ed13de64ad12ef2ecef6f524b2a948d44cd189f27` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `4ad4b0432322fa3abdb1e14bbce8b740461ac81ae09bbce07390e0c19790ef7d` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb` |
| c8 | `call` | 3 | `c3cbdc935e68f3bfcd506918857ec92ddd8cf5ed6c6917722eeb89b461007b89` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d`\, `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099`\, `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c`\, `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a`\, `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32`\, `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5`\, `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29`\, `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939`\, `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d`\, `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b`\, `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563`\, `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e`\, `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16`\, `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06`\, `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6`\, `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee`\, `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86`\, `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821`\, `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38`\, `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c10 | `call` | 7 | `ee93cf247c4b7876f17b6289a32e936d4c111aa543f525f139aa166db4f59e54` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214` |
| c11 | `plan` | 95 | `898e78fd4b881a4192e2327ed13de64ad12ef2ecef6f524b2a948d44cd189f27` | none |
| c12 | `call` | 7 | `ee93cf247c4b7876f17b6289a32e936d4c111aa543f525f139aa166db4f59e54` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254` |
| c14 | `call` | 10 | `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d` | `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29` | `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29`\, `7baa184396e104e5efc36e958bc284df908416c5e4da78d4ae7d14011e563091` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d`\, `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939`\, `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d` |
| c19 | `call` | 12 | `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939` | `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d` | `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d`\, `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939`\, `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d`\, `730715b8565dc868d057ccabe400cefa1daf2fcc600007dc8ccf31b2367b0797` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099`\, `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b`\, `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9` |
| c24 | `call` | 14 | `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b` | `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563` | `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099`\, `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b`\, `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563`\, `e8db6845b8810d751eaa9048c2cc52a4cd2740a63ac3b49eb7c6160026d036d6` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c`\, `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e`\, `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680` |
| c29 | `call` | 16 | `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e` | `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16` | `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c`\, `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e`\, `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16`\, `e2de5d6a200a0ab800c3aa92037c205242051287cc336dfd0e302e48f5107505` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a`\, `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06`\, `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67` |
| c34 | `call` | 18 | `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06` | `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6` | `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a`\, `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06`\, `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6`\, `c1b959682e163487f88711ca8634d57df246ee49c1d84645b9f45dc701d77e0c` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7` |
| c39 | `call` | 20 | `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137` | `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee` | `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee`\, `de1d3f5c67f902928bd22603d718fcf06156c32798567126f81874f4d0eb5ecc` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32`\, `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86`\, `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e` |
| c44 | `call` | 22 | `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86` | `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821` | `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32`\, `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86`\, `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821`\, `5ad822caa32382afb9b4eb7ba96db433362b48b7d01748df73cf5c8d07008f49` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5`\, `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38`\, `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c49 | `call` | 24 | `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38` | `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5` | `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5`\, `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38`\, `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5`\, `cd6e6ee0c5bcc372a50b14c7e20f39ca76ac50f584c59ed040182b8be0d2e4b1` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee`\, `8fefdc65a0e1386c463b0d0cfc7e4d4fce398a896eb668ae0ddb2e8fdaa33609` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29`\, `d0450ac08a893ea7cc613984b066ed39e4396c2f8ab3db724fce6bf874ada900` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `c3cbdc935e68f3bfcd506918857ec92ddd8cf5ed6c6917722eeb89b461007b89`\, `71ce7a4ad8127ba223b17f7af0674db360f7dea6e4a81e7dfe08bbd3b86bbb54` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c56 | `joust_verdict` | 5\, 70 | `4ad4b0432322fa3abdb1e14bbce8b740461ac81ae09bbce07390e0c19790ef7d`\, `7f303e4b5daee31a20865651817722891066027762f0fbfc61c07cd1f623d37a` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c57 | `joust_verdict` | 7\, 71 | `ee93cf247c4b7876f17b6289a32e936d4c111aa543f525f139aa166db4f59e54`\, `9c476e27e6dbc0ef34899e4c9408d74fb7c3d4882716e53a52b5cd97cfd8ea32` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c58 | `joust_verdict` | 10\, 72 | `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `ed483498266275c13e09605f21f1b7316f9bc98f48e4ecf44311d8a0048d10c9` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c59 | `joust_verdict` | 12\, 73 | `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d`\, `972f066bd32c4f0167aa4c1814685c0f3b06c9276165a00954f238b7c46a623c` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c60 | `joust_verdict` | 14\, 74 | `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099`\, `198c1b5a66aede97f645a5a307edf2ccb8a41b51639c10a8347b5c0b35a681bb` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c61 | `joust_verdict` | 16\, 75 | `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c`\, `10abd325b26b09c61acd885d02abf701fb9fc4d001c90ce745e638db202beeb1` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c62 | `joust_verdict` | 18\, 76 | `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a`\, `d4c4a99dd367c49053c35bdc07462560099f815f7c0761de224045ae928cdae1` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c63 | `joust_verdict` | 20\, 77 | `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `6daea755cd29d5615d06c3e0da4e8dba18b8a41ac455d275f309ef1a8fa521c4` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c64 | `joust_verdict` | 22\, 78 | `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32`\, `fedd48c8f0407c8f5536da487d028d546ffa0c79e0b4a13994c1d7b01e587dc0` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c65 | `joust_verdict` | 24\, 79 | `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5`\, `3a5943191f716a4c9dddd0c16bd191c2bcd66036469a987c01262d56b29367bf` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c66 | `joust_verdict` | 27\, 80 | `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `89e82da490bfd6a02c9a9da341d39f46ff28fca0a9603f534f92457c97dfb04f` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c67 | `joust_verdict` | 29\, 81 | `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29`\, `1c34f646fd0b9f10db126b95df8a7f8655fdb1ff003275d7b11540b493de1f93` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c68 | `joust_verdict` | 31\, 82 | `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939`\, `16aa5e1a2d7f2c6ec99c61e04ebcf74d8fa003dea23ffce3be98cc8fb3d221b0` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c69 | `joust_verdict` | 33\, 83 | `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d`\, `6ef067204809101578ab7bb74925f3d9ea7ce1bee513e8399bf9e73ec53000ee` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c70 | `joust_verdict` | 35\, 84 | `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b`\, `39ec5e27af560d3b195097c4efd1868d57f28b75389c9032a30bcab09eccb852` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c71 | `joust_verdict` | 37\, 85 | `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563`\, `565db44b031ae8617cfcb2ef0c12b75a42684da5e0fc1dfee5fae09c2fe75d2e` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c72 | `joust_verdict` | 39\, 86 | `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e`\, `a4b41327fbd47e3a37256a5cb27ea01067a7d2f1b32e33006193eb722841e23f` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c73 | `joust_verdict` | 41\, 87 | `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16`\, `cc88809e845d1c89aabe3c72fe9fab342e9219ade672abdf7e0d6bc926a49cd2` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c74 | `joust_verdict` | 43\, 88 | `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06`\, `485b1e4880d7a7d7f3274c1d4413346f8ffb4309d3b6c802bf991034c7a3547b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c75 | `joust_verdict` | 45\, 89 | `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6`\, `5ed9db702d891842e9d118155321ad4c6f390d287abded0e49f4b40f4fd53a07` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c76 | `joust_verdict` | 47\, 90 | `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `f521ee938ab07b06172c7a31c5bc0feaf69ad2b01e6a26f3cd4ef24351cb5ecd` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c77 | `joust_verdict` | 49\, 91 | `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee`\, `c84c3abfe1e006f8f93ae73099d3321f25c1c68e5e118b3c8679957906f236fa` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c78 | `joust_verdict` | 51\, 92 | `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86`\, `276e4826df9755dc03bbe9adf1e4c7f252e2ccaef6c81e9702447402076f9403` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c79 | `joust_verdict` | 53\, 93 | `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821`\, `0d9707b1833406af3b396fcda4ba0b82cd8f14ba64a3c9cb90ff67395cc418f8` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c80 | `joust_verdict` | 55\, 94 | `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38`\, `f1e61e713f9b463c26284fd67d5cee694f127757ecfac5958311f63167b67e5a` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c81 | `joust_verdict` | 57\, 95 | `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5`\, `898e78fd4b881a4192e2327ed13de64ad12ef2ecef6f524b2a948d44cd189f27` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `c3cbdc935e68f3bfcd506918857ec92ddd8cf5ed6c6917722eeb89b461007b89`\, `4ad4b0432322fa3abdb1e14bbce8b740461ac81ae09bbce07390e0c19790ef7d`\, `ee93cf247c4b7876f17b6289a32e936d4c111aa543f525f139aa166db4f59e54`\, `f25a2ece3d2c2a77f6d1e5c92bf90df5a4bebd827724fff82697d58b77bb61d7`\, `792001dd2b6efde617ad2527ce668fd4683c164ac719edda05397578766de79d`\, `cb5379a60695e42cc93be1cbab163313dd9104b0c77d83c1fd9669dbbeb43099`\, `60052fcdf537bd230ba0ea2d5f4277e880b53b10d16bff7ab48a68eb2116611c`\, `e8b829c785e0991c9ce9de536e9649ef4ba099c7ebd8289bbe1d555c2ccfcf0a`\, `917ed983546b5297db1a556bb5b79ca45f4a39ddb008f8678a67f107bdc6a450`\, `ba60f72fa480a784015fb20aa3c7a2312286904eb2746fbb25e51ecfe34ada32`\, `69b9f52b729b57cb8e2104217684aa020c563b5ca5e7ad69bbdc011202d86ed5`\, `1cd39094a8dab746719d1f57596340d755390528a6b78ab84043ae7d8356d75d`\, `ad1bbcfa147b8539415fd31a857b3afdde5c84a29fef62fdbfd520c8f4959f29`\, `a0b8cc1a4022e4cc843146df2f9f32e15210bb7ff29376d44d832b11d5efa939`\, `846deabf35e40d4988d0f48b0425f598a174ebb08f54de85ea34535e4d20396d`\, `cc749fe443940bbd146037087c98787f734ad585d9894142f4d230bbe442da8b`\, `5e911f6fe1a67ff0f0da6b52650ffca929415fe98ea64b0723350e4f54071563`\, `0b91fa895f2252f1616ad9caf4e7f052a9197ef3dff9d5abb2f947b1b2ecea3e`\, `cc24b4078032ba301a8fc4873eef4d1f08d0eb6a45c15283c1ce3ce79029df16`\, `dcc8d4e108f7b688bcd7241abc4d457fece696bf9ace2ae771d4ae8e938aaf06`\, `4464bf043d917ecfc74db1c903d74869baf896618c59c8cb8ee114617aa4c8d6`\, `b95561f7d9e8c367f7a35c093b72b0e989391891e510156eea53b9c5e625d137`\, `35c140d94e984000261e3ee3d9b8087c44044022624b7fda05c9af83177f6aee`\, `b4ca261d1a61ce75e4e6ab9f397a17eecb70107847c95f80d6c0fc06eef62b86`\, `d9fd744afd24b63a3921901b85b49089f96d1e7a59c48df85c2296039d402821`\, `c184b2b040c400f77bd79cc1d22ad7b7a4034f50fed314ae68b15112437cff38`\, `cbfb29978593b71c6c9096fccd97575d39d3cfd661fd7435fca5dc374833adc5`\, `71ce7a4ad8127ba223b17f7af0674db360f7dea6e4a81e7dfe08bbd3b86bbb54`\, `7f303e4b5daee31a20865651817722891066027762f0fbfc61c07cd1f623d37a`\, `9c476e27e6dbc0ef34899e4c9408d74fb7c3d4882716e53a52b5cd97cfd8ea32`\, `ed483498266275c13e09605f21f1b7316f9bc98f48e4ecf44311d8a0048d10c9`\, `972f066bd32c4f0167aa4c1814685c0f3b06c9276165a00954f238b7c46a623c`\, `198c1b5a66aede97f645a5a307edf2ccb8a41b51639c10a8347b5c0b35a681bb`\, `10abd325b26b09c61acd885d02abf701fb9fc4d001c90ce745e638db202beeb1`\, `d4c4a99dd367c49053c35bdc07462560099f815f7c0761de224045ae928cdae1`\, `6daea755cd29d5615d06c3e0da4e8dba18b8a41ac455d275f309ef1a8fa521c4`\, `fedd48c8f0407c8f5536da487d028d546ffa0c79e0b4a13994c1d7b01e587dc0`\, `3a5943191f716a4c9dddd0c16bd191c2bcd66036469a987c01262d56b29367bf`\, `89e82da490bfd6a02c9a9da341d39f46ff28fca0a9603f534f92457c97dfb04f`\, `1c34f646fd0b9f10db126b95df8a7f8655fdb1ff003275d7b11540b493de1f93`\, `16aa5e1a2d7f2c6ec99c61e04ebcf74d8fa003dea23ffce3be98cc8fb3d221b0`\, `6ef067204809101578ab7bb74925f3d9ea7ce1bee513e8399bf9e73ec53000ee`\, `39ec5e27af560d3b195097c4efd1868d57f28b75389c9032a30bcab09eccb852`\, `565db44b031ae8617cfcb2ef0c12b75a42684da5e0fc1dfee5fae09c2fe75d2e`\, `a4b41327fbd47e3a37256a5cb27ea01067a7d2f1b32e33006193eb722841e23f`\, `cc88809e845d1c89aabe3c72fe9fab342e9219ade672abdf7e0d6bc926a49cd2`\, `485b1e4880d7a7d7f3274c1d4413346f8ffb4309d3b6c802bf991034c7a3547b`\, `5ed9db702d891842e9d118155321ad4c6f390d287abded0e49f4b40f4fd53a07`\, `f521ee938ab07b06172c7a31c5bc0feaf69ad2b01e6a26f3cd4ef24351cb5ecd`\, `c84c3abfe1e006f8f93ae73099d3321f25c1c68e5e118b3c8679957906f236fa`\, `276e4826df9755dc03bbe9adf1e4c7f252e2ccaef6c81e9702447402076f9403`\, `0d9707b1833406af3b396fcda4ba0b82cd8f14ba64a3c9cb90ff67395cc418f8`\, `f1e61e713f9b463c26284fd67d5cee694f127757ecfac5958311f63167b67e5a`\, `898e78fd4b881a4192e2327ed13de64ad12ef2ecef6f524b2a948d44cd189f27` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c83 | `call` | 3 | `c3cbdc935e68f3bfcd506918857ec92ddd8cf5ed6c6917722eeb89b461007b89` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `4ad4b0432322fa3abdb1e14bbce8b740461ac81ae09bbce07390e0c19790ef7d` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
