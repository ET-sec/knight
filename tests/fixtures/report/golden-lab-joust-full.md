# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/8`\.

As of audit chain entry 95\, hash `9503ba5dfbfd98f2a3f9e74888d9a70df71911ad8bc36d05285369e465f4ebb5`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `de02c3f1714276b1c7746233b4405767d5699f1d99e49015a21983429ef850a8`\, `77439b24ab0fa999c428263fa0ae5b5ce385555a7a9641e2ed60105c911a2a00`\, `4edf3a3daf0b28c1cfcea131b1c83d07733ec281cfd7f3786d7278920209f1f6`\, `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774`\, `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816`\, `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75`\, `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e`\, `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f`\, `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914`\, `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b`\, `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3`\, `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74`\, `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5`\, `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570`\, `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303`\, `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f`\, `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9`\, `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10`\, `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9`\, `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84`\, `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8`\, `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4`\, `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `4edf3a3daf0b28c1cfcea131b1c83d07733ec281cfd7f3786d7278920209f1f6`\, `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774`\, `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816`\, `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75`\, `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e`\, `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f`\, `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914`\, `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b`\, `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3`\, `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74`\, `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5`\, `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570`\, `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303`\, `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f`\, `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9`\, `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10`\, `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9`\, `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84`\, `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8`\, `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4`\, `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc`\, `8c1abb0c5077a362af9f1e419c9dc1fc8189257ff353c83105f6b15d4297f19d`\, `6287817d684e20f4ad54ab7c30e4908bf98610ba188bb83f831f6b4b9cc87619`\, `3dff5423266fc17de67f15268e515cc256f89ac4b4f114aa9f7dc38234475890`\, `03288aec58319a0ce3eeab93406464e2133c60b761118552ec6405777ac5313d`\, `a13dc9a8debc343d97c48269471f7728580ac1ecce6be7da1138c82e8a30a5a8`\, `25eddf2bfbbe9ebe0765f8f4a68a2c1138d210f9a10dd77a0535ec6cd6132d44`\, `cbfa58492dea25c146907129d919f4e75509be498160066b63a77acbee0428a4`\, `e154caa5e5403bb721379f0c7b5ca56aa7315ab0634618f981e48b475c6620da`\, `c1da572ac4ed497880de3416432c24d8d79d88a9de48394bfd57f001a3d4c6cd`\, `f9ceb7559a7572d21f840d2b22bb11f17fb65879708dc4bcdadafd119dd6fb69` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `4edf3a3daf0b28c1cfcea131b1c83d07733ec281cfd7f3786d7278920209f1f6` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `9503ba5dfbfd98f2a3f9e74888d9a70df71911ad8bc36d05285369e465f4ebb5` | none |
| c5 | `authorization_check` | 95 | `9503ba5dfbfd98f2a3f9e74888d9a70df71911ad8bc36d05285369e465f4ebb5` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `77439b24ab0fa999c428263fa0ae5b5ce385555a7a9641e2ed60105c911a2a00` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `de02c3f1714276b1c7746233b4405767d5699f1d99e49015a21983429ef850a8` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774`\, `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816`\, `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75`\, `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e`\, `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f`\, `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914`\, `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b`\, `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3`\, `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74`\, `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5`\, `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570`\, `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303`\, `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f`\, `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9`\, `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10`\, `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9`\, `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84`\, `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8`\, `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4`\, `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `4edf3a3daf0b28c1cfcea131b1c83d07733ec281cfd7f3786d7278920209f1f6` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `9503ba5dfbfd98f2a3f9e74888d9a70df71911ad8bc36d05285369e465f4ebb5` | none |
| c12 | `call` | 7 | `4edf3a3daf0b28c1cfcea131b1c83d07733ec281cfd7f3786d7278920209f1f6` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644` |
| c14 | `call` | 10 | `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a` | `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b` | `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b`\, `8c1abb0c5077a362af9f1e419c9dc1fc8189257ff353c83105f6b15d4297f19d` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774`\, `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3`\, `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31` |
| c19 | `call` | 12 | `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3` | `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74` | `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774`\, `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3`\, `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74`\, `3dff5423266fc17de67f15268e515cc256f89ac4b4f114aa9f7dc38234475890` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816`\, `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5`\, `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8` |
| c24 | `call` | 14 | `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5` | `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570` | `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816`\, `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5`\, `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570`\, `03288aec58319a0ce3eeab93406464e2133c60b761118552ec6405777ac5313d` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75`\, `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303`\, `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08` |
| c29 | `call` | 16 | `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303` | `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f` | `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75`\, `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303`\, `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f`\, `a13dc9a8debc343d97c48269471f7728580ac1ecce6be7da1138c82e8a30a5a8` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e`\, `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9`\, `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d` |
| c34 | `call` | 18 | `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9` | `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10` | `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e`\, `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9`\, `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10`\, `25eddf2bfbbe9ebe0765f8f4a68a2c1138d210f9a10dd77a0535ec6cd6132d44` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f` |
| c39 | `call` | 20 | `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862` | `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9` | `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9`\, `cbfa58492dea25c146907129d919f4e75509be498160066b63a77acbee0428a4` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f`\, `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84`\, `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9` |
| c44 | `call` | 22 | `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84` | `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8` | `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f`\, `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84`\, `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8`\, `c1da572ac4ed497880de3416432c24d8d79d88a9de48394bfd57f001a3d4c6cd` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914`\, `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4`\, `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c49 | `call` | 24 | `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4` | `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc` | `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914`\, `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4`\, `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc`\, `f9ceb7559a7572d21f840d2b22bb11f17fb65879708dc4bcdadafd119dd6fb69` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9`\, `e154caa5e5403bb721379f0c7b5ca56aa7315ab0634618f981e48b475c6620da` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b`\, `6287817d684e20f4ad54ab7c30e4908bf98610ba188bb83f831f6b4b9cc87619` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `de02c3f1714276b1c7746233b4405767d5699f1d99e49015a21983429ef850a8`\, `d6bbd164efe6abb2dd1406ab90bb06d883a58927141ba843c725a86dc4831db7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `77439b24ab0fa999c428263fa0ae5b5ce385555a7a9641e2ed60105c911a2a00`\, `7ffa29652863a1af056d808511476f4364bd766c0f4d3ef084620eff4b2b6f8e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `4edf3a3daf0b28c1cfcea131b1c83d07733ec281cfd7f3786d7278920209f1f6`\, `9263d37a36d9706ad7372c09c0426c28637109fb8fa1fdcdac58b3ca62a4584d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `4f05fc7c3c0d4366606a6c85c17f3fabbc8a258bbf55d4c11ce291e643f632fa` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774`\, `21e0f4ad88e08020b6d2f1f06b63384eb636f1f6a92a52b99d22beffcc9f9388` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816`\, `efb34ce17bf18ab9cc76ae3fe52f9e9fb4c4983a5744feb36069834cc582bf0a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75`\, `246b51ef825a25d1efae3631c081e940e77a570f25b75ce74fa9e20f5dd6e0ba` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e`\, `1bb85189adab269ca72ec3bc53fcb977d60a6c365ec4687e0dae82ee5e58e34e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `1a84c70c7b714297848b2d8a03b93fad071d76f868d61bc11935cfd9ec0848fd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f`\, `b85031c8915328e6cf4a613c6d372dceb95b9c36756a2fea15d8566d4cb74d3e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914`\, `8d3803078a5b8823ab464e8b79f17d9e803b23acf301bdfb1d53b97554598d1e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `0f98c36e9a2fa25c5f1478aa8fd5b7bac264dd0561544fdb84ad16aabbef5d99` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b`\, `a75b6eef21ac6f7968a971c1732707b3a4140a51eebe2d94f842c0209d36dd7c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3`\, `6d87cd7e2609f4f107067d29be0f0858e7e8c6b3bb65d5a365245a77538480a9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74`\, `e590d523a472543266e0e31ae51ab00baf69369a4f12258866e784e815470a4f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5`\, `7a595c7ea7556241387dc7e9e41431471414e7252273e65609b78e65c67f3b5d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570`\, `887bebb66cf101d2bb5f934d2b7b6337cdb2385af979f38210ba47b4bb8741ae` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303`\, `37d55a2d3092a4168fa1329dd454a10e5faad926cbfdfa898973a4ecf1a1ef4f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f`\, `4ed0dc92a44fbfa2ad76b7f91215ebb075fa84f4600ca9b8ea5c492cda91bce1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9`\, `103b8e4cd614a0179999e497a82965a3154aea297314476876168fb2f7bf07f0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10`\, `e5e54dbba98d3edd357a762c9e50ed029872aa842be1a4979ccdc64214c6e6cb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `ff475d7c3eb13cc9c3110fc0578995dbf2fbc73c79ae740d856efd290e2a477c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9`\, `953c57cd73c4e72d69aa12a0fae3043751c56d7e9890cd6a29d9a028e5d3a796` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84`\, `d36d25630e26b189350d31815c1812947af774afb688ebe31ef3fbc2a360b350` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8`\, `57e45ef9a8192efbc897eb21faad6eee47695901f31d361dcf527b11ee426e03` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4`\, `f76781b3f094da939e3dc305832266f4cf02fcbf9c935017e879dfcd1d5176fd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc`\, `9503ba5dfbfd98f2a3f9e74888d9a70df71911ad8bc36d05285369e465f4ebb5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `de02c3f1714276b1c7746233b4405767d5699f1d99e49015a21983429ef850a8`\, `77439b24ab0fa999c428263fa0ae5b5ce385555a7a9641e2ed60105c911a2a00`\, `4edf3a3daf0b28c1cfcea131b1c83d07733ec281cfd7f3786d7278920209f1f6`\, `67a76d68b2eccbcb3aa38a9d8562ea464b50b9408ad1aded56c00169f75e7f9a`\, `90d6c3a7db39f6bc002ea5e1df3bedf8417556d50dd5295527d67aea92c68774`\, `01de9002fd04c5791d6fd5366f9a02ccc874aa2d95ee36eb037a6ca02141f816`\, `c0c795dae0fcceb6d11e13d98fdc09bc66b03669f7a29b7214c1c2cc14f10a75`\, `899c98a5668bf7fe2a4490835bddb11baa1892416e9b84ae0586114a7c6cb05e`\, `bd70f28ef8697c21a96ebf71e3610beb1cdd2c3d5d0957d5252bc7bdd108523e`\, `81563094f63840e6bd945cdbaa7c01af36477774d8381994ff41d6914980c96f`\, `76b72e016e3367d5e03d1604a44651ca40418d1c26e7a73b3b69dddb1eee9914`\, `1a4bec9f0e659938bacb6ded9d42d670cc4fd02f526c1ddf01e74fca2571fe9a`\, `5d9be4c71925ce80e5010f267a7912fcee3ee8e73a983aefd854b34b922a455b`\, `cb1577f36ea2c4af7cb8be0c6d90662258b94db4a2473a3c154b8d2733cf65f3`\, `54ceeeb6cb4a5a8f566fc9abc4db4b53b2fee189c3073a26d9732f2ac3082b74`\, `00b94df75c472ee00402ced6048d5771b19764021b249a6c89ffdf713f69fcf5`\, `40c64f30f524cbaddb3032dc57e37b00ab9dd4c9fe9fdd9d22cb6be360d97570`\, `c6bf4a51123a32be327495ea250f8cfaf1dca6e8b983d6f1fa9eed742e69b303`\, `339619fd452ca7deff9fede83b79fff34032ec9cc0ca7e1644b48e873f16bc5f`\, `9a95474e6224408805926570092f21c4cad5c4b66a391b74ce75cafa607e70b9`\, `b55dfe23e932b76c904f645f9ba62b80dfe94b7cce5a36beedc36e3c00590e10`\, `6161811db1ea142aa6fdb09b6cb7464cab697ec50705da880e5f47eb95daf862`\, `f1767285ea44c909383df55d22a9eec03602295c3f3fe16b4e9d9c1282d3faf9`\, `d692dbb4b0cf5c52cdb31c6ef078416737d13e4e4b702fabeb243fb08320bd84`\, `1fb439af1595406d398dc29f908907880bb1880dcd04659edbc35401b98c94e8`\, `b076397acb076fce3f04568e8e0371b05914561aa65f151e4a55c2df1397acf4`\, `6feefe104f39ed1013dd0d45a6d226caa5c2c5e933d6f6240dfb92be635c71cc`\, `d6bbd164efe6abb2dd1406ab90bb06d883a58927141ba843c725a86dc4831db7`\, `7ffa29652863a1af056d808511476f4364bd766c0f4d3ef084620eff4b2b6f8e`\, `9263d37a36d9706ad7372c09c0426c28637109fb8fa1fdcdac58b3ca62a4584d`\, `4f05fc7c3c0d4366606a6c85c17f3fabbc8a258bbf55d4c11ce291e643f632fa`\, `21e0f4ad88e08020b6d2f1f06b63384eb636f1f6a92a52b99d22beffcc9f9388`\, `efb34ce17bf18ab9cc76ae3fe52f9e9fb4c4983a5744feb36069834cc582bf0a`\, `246b51ef825a25d1efae3631c081e940e77a570f25b75ce74fa9e20f5dd6e0ba`\, `1bb85189adab269ca72ec3bc53fcb977d60a6c365ec4687e0dae82ee5e58e34e`\, `1a84c70c7b714297848b2d8a03b93fad071d76f868d61bc11935cfd9ec0848fd`\, `b85031c8915328e6cf4a613c6d372dceb95b9c36756a2fea15d8566d4cb74d3e`\, `8d3803078a5b8823ab464e8b79f17d9e803b23acf301bdfb1d53b97554598d1e`\, `0f98c36e9a2fa25c5f1478aa8fd5b7bac264dd0561544fdb84ad16aabbef5d99`\, `a75b6eef21ac6f7968a971c1732707b3a4140a51eebe2d94f842c0209d36dd7c`\, `6d87cd7e2609f4f107067d29be0f0858e7e8c6b3bb65d5a365245a77538480a9`\, `e590d523a472543266e0e31ae51ab00baf69369a4f12258866e784e815470a4f`\, `7a595c7ea7556241387dc7e9e41431471414e7252273e65609b78e65c67f3b5d`\, `887bebb66cf101d2bb5f934d2b7b6337cdb2385af979f38210ba47b4bb8741ae`\, `37d55a2d3092a4168fa1329dd454a10e5faad926cbfdfa898973a4ecf1a1ef4f`\, `4ed0dc92a44fbfa2ad76b7f91215ebb075fa84f4600ca9b8ea5c492cda91bce1`\, `103b8e4cd614a0179999e497a82965a3154aea297314476876168fb2f7bf07f0`\, `e5e54dbba98d3edd357a762c9e50ed029872aa842be1a4979ccdc64214c6e6cb`\, `ff475d7c3eb13cc9c3110fc0578995dbf2fbc73c79ae740d856efd290e2a477c`\, `953c57cd73c4e72d69aa12a0fae3043751c56d7e9890cd6a29d9a028e5d3a796`\, `d36d25630e26b189350d31815c1812947af774afb688ebe31ef3fbc2a360b350`\, `57e45ef9a8192efbc897eb21faad6eee47695901f31d361dcf527b11ee426e03`\, `f76781b3f094da939e3dc305832266f4cf02fcbf9c935017e879dfcd1d5176fd`\, `9503ba5dfbfd98f2a3f9e74888d9a70df71911ad8bc36d05285369e465f4ebb5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 3 | `de02c3f1714276b1c7746233b4405767d5699f1d99e49015a21983429ef850a8` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `77439b24ab0fa999c428263fa0ae5b5ce385555a7a9641e2ed60105c911a2a00` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
