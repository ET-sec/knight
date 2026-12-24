# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/10`\.

As of audit chain entry 95\, hash `819f3c481394d3d200849b736acf5917acbc5fe826ebcec512b0ee1869306bdb`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `0c54048523c93b2fd5acebe8622fe5451e00e30c515c394466a293ab98251a17`\, `fc7b08cf1a7694127b2b73096d3206769fb8e84cb383f5c827558e4e895a79ca`\, `1be03d9d97e30de74cee04ffc34a0ae2eb6f608b3cd0e983482cb410ea73cfe1`\, `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f`\, `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d`\, `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1`\, `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d`\, `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f`\, `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4`\, `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70`\, `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008`\, `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178`\, `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132`\, `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09`\, `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787`\, `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad`\, `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33`\, `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49`\, `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c`\, `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd`\, `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4`\, `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e`\, `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `1be03d9d97e30de74cee04ffc34a0ae2eb6f608b3cd0e983482cb410ea73cfe1`\, `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f`\, `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d`\, `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1`\, `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d`\, `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f`\, `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4`\, `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70`\, `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008`\, `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178`\, `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132`\, `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09`\, `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787`\, `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad`\, `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33`\, `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49`\, `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c`\, `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd`\, `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4`\, `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e`\, `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6`\, `332eac4606d5f7bbdbc55971fe6d8dfd528cb770bec94bf11876583a649a1b3e`\, `301bb453eeea0cd96041a28588e6c83f4ab947d50fbaaf21215d96fe7c30604b`\, `deab28135536b0fbfcb24375a47fb7e81788fe6eeabe8b3dfd464e559243ad9a`\, `05392856ddd8fa0c4e5910d48b379b02bf1f6da472fb18aa7945b883a6c2cc3b`\, `772d87de8bf5feae13c69e791d07236baea0f9b1723ce641059dfeb2279acf48`\, `edfb28f03036863a6925b3e14a2e376612ba79496893ab395bdcb96abdce1eb7`\, `138abb49b737174680adcbbe5a18b877b2339dc02bbde4c53388a82a0e025390`\, `e0fcffc712f4187d16b384c9efaae1e636d9b26d4d8f68b18266f3cf465515ce`\, `f097a5d05964d7d091581734272243cea858a294a5337e86f066ea52dbbcef45`\, `be40ec84026ca46f591909b05a72498fba81974f8a910c4a3db1ca51bface2d5` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `1be03d9d97e30de74cee04ffc34a0ae2eb6f608b3cd0e983482cb410ea73cfe1` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `819f3c481394d3d200849b736acf5917acbc5fe826ebcec512b0ee1869306bdb` | none |
| c5 | `authorization_check` | 95 | `819f3c481394d3d200849b736acf5917acbc5fe826ebcec512b0ee1869306bdb` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `fc7b08cf1a7694127b2b73096d3206769fb8e84cb383f5c827558e4e895a79ca` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `0c54048523c93b2fd5acebe8622fe5451e00e30c515c394466a293ab98251a17` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f`\, `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d`\, `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1`\, `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d`\, `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f`\, `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4`\, `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70`\, `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008`\, `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178`\, `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132`\, `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09`\, `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787`\, `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad`\, `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33`\, `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49`\, `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c`\, `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd`\, `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4`\, `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e`\, `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `1be03d9d97e30de74cee04ffc34a0ae2eb6f608b3cd0e983482cb410ea73cfe1` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `819f3c481394d3d200849b736acf5917acbc5fe826ebcec512b0ee1869306bdb` | none |
| c12 | `call` | 7 | `1be03d9d97e30de74cee04ffc34a0ae2eb6f608b3cd0e983482cb410ea73cfe1` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644` |
| c14 | `call` | 10 | `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8` | `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70` | `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70`\, `332eac4606d5f7bbdbc55971fe6d8dfd528cb770bec94bf11876583a649a1b3e` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f`\, `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008`\, `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31` |
| c19 | `call` | 12 | `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008` | `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178` | `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f`\, `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008`\, `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178`\, `deab28135536b0fbfcb24375a47fb7e81788fe6eeabe8b3dfd464e559243ad9a` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d`\, `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132`\, `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8` |
| c24 | `call` | 14 | `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132` | `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09` | `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d`\, `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132`\, `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09`\, `05392856ddd8fa0c4e5910d48b379b02bf1f6da472fb18aa7945b883a6c2cc3b` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1`\, `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787`\, `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08` |
| c29 | `call` | 16 | `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787` | `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad` | `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1`\, `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787`\, `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad`\, `772d87de8bf5feae13c69e791d07236baea0f9b1723ce641059dfeb2279acf48` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d`\, `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33`\, `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d` |
| c34 | `call` | 18 | `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33` | `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49` | `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d`\, `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33`\, `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49`\, `edfb28f03036863a6925b3e14a2e376612ba79496893ab395bdcb96abdce1eb7` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f` |
| c39 | `call` | 20 | `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9` | `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c` | `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c`\, `138abb49b737174680adcbbe5a18b877b2339dc02bbde4c53388a82a0e025390` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f`\, `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd`\, `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9` |
| c44 | `call` | 22 | `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd` | `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4` | `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f`\, `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd`\, `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4`\, `f097a5d05964d7d091581734272243cea858a294a5337e86f066ea52dbbcef45` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4`\, `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e`\, `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c49 | `call` | 24 | `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e` | `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6` | `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4`\, `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e`\, `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6`\, `be40ec84026ca46f591909b05a72498fba81974f8a910c4a3db1ca51bface2d5` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c`\, `e0fcffc712f4187d16b384c9efaae1e636d9b26d4d8f68b18266f3cf465515ce` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70`\, `301bb453eeea0cd96041a28588e6c83f4ab947d50fbaaf21215d96fe7c30604b` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `0c54048523c93b2fd5acebe8622fe5451e00e30c515c394466a293ab98251a17`\, `1de7cb33c39781803bcf94ac83da02f46e962788e0e8ce8bd9bec97769798892` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `fc7b08cf1a7694127b2b73096d3206769fb8e84cb383f5c827558e4e895a79ca`\, `c915f34d11e98c9989492d34c0ad406dce443f17ffdef42362d0c95effe6acb2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `1be03d9d97e30de74cee04ffc34a0ae2eb6f608b3cd0e983482cb410ea73cfe1`\, `cce96c6766ff01dfb3a6186b52b1a64daf30fae458e3d0a00f0b0e23232077f0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `b41de5bbd39811f9aa60e068137ae73b6f4458d032f99875dd9030b0cf59eb78` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f`\, `aa7b2fbc3304a1d7d504003bf778abc4efbb8e0102fb92676704fd4ed9c76134` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d`\, `6e77516363df644d6feadb0154be0d4bbe023defe4032a8e76a8734506361cba` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1`\, `6e1aaf96dd60ac85cbd11ea2f869b5cbf2ddf46e20db264525375a218279f7e4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d`\, `4f5b336c51e78a9e958fb9e34ea4de4b98030fd5beb41a59ab8db6fc67a1d690` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `386013afc7ab0df381b615a9c2e08aac96246495f56279ea919ee130bc25d4a0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f`\, `0b348201252396490b79e62a694571ad8f6012021011753833aad299406d2a34` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4`\, `34b3973baed26f078845b80ef8f0947a4d8a9c22aacca18fa727e15991f17387` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `6e45e652ddf4974a4a49bdbcedae73947e5c393007768429c9aba33430e4fd83` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70`\, `4acc0d00fec4335be22572494ad29f34ad9cc735a7beb89c5e62733308bbe827` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008`\, `e029376c7059f7a8094d948d8250901487f91f3c9705531e3bcbfe0f3d9d2951` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178`\, `c24a43522a2f843cc605fc59d615c861adf9b6bb2a8f35f770fa4aa941aeabe2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132`\, `439b25e8f4c7d94848107e8977d6cbc722699fd373f05e0495cb6b271049614f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09`\, `91e1180f598e98491e518483b46e26dd1140b9abba41b50bbfd0bf977259355c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787`\, `80c0f30f3d3a6e867fa644e168bc26525df7e2f1933c143853a2c0cebee86317` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad`\, `d566aad1ed040abdd00d3461d635cb591e2a49adef6f75e061107a05ad2097a2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33`\, `6ae30d19717fd538251d3ca0d7c10fba18c1e824c6d913f7209eb35f3bb2e45b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49`\, `8d1ce38f7759b1bf19b7c46b6fc342167aad7cf304bb49b7482d7c4e1764f066` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `d58aef944454df3a1043e2efe8fc930758a4ead86a494fb0e8b5fd44ec65cb29` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c`\, `792aa07d4cc026eb48dcbf2533a581d8485b22b0e4cdc1ffd5215c31c868883c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd`\, `8fae14c769c6d3005dc327730ad7fe1e74bd970bc2285cd64d3788c077db0a3b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4`\, `24d3c69e4278e6dc8a6119e646687c4e89f154fb009f65b487d5d56cef5dc102` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e`\, `ca46615687a6c89e2af8c0eaa7415a1412da3565be0d5badedb966d9ed4dc2cb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6`\, `819f3c481394d3d200849b736acf5917acbc5fe826ebcec512b0ee1869306bdb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `0c54048523c93b2fd5acebe8622fe5451e00e30c515c394466a293ab98251a17`\, `fc7b08cf1a7694127b2b73096d3206769fb8e84cb383f5c827558e4e895a79ca`\, `1be03d9d97e30de74cee04ffc34a0ae2eb6f608b3cd0e983482cb410ea73cfe1`\, `8a9a2cf19855dcc507f45eae6941e0c03fd3f23d350a2a7a817e23e474c44aa5`\, `1803f6e8f4c6d4c1a617cdca583ae1de59d525ac95e23a902495c4bbc2d5bc3f`\, `c2f98841aa410180666c9f56be6c7f781ade13036fef88b3b35776776dc69a3d`\, `fac51b6489ea06bc7549085c18dd0fb695b7a035740e3ef22773c8ea67f095a1`\, `5539f55399514ec132d88cacbfe2c0f826c5d570f7fc628be42afab783ffd88d`\, `a51e560d57aa9096b00ae30f9b8f1089cbfb21bb3d7711c4832d1c1a1bc6af9c`\, `c8120f5b424cd8117bed6b7735f05504c68a4ce3cd85614fac1f7294205c706f`\, `4a2203a80f09d4f65d29a430f9de364674fb68285880898e37daef8c3b921ea4`\, `dcf2f25d7199e26314ceea0f3db571b07e953b52816bc1963fb34da43e0d12b8`\, `0ce3369aa4ea6d6773615647451622e175a076b0803d09e674a10d384b559d70`\, `ffb08550fe1e7bcd29ddf00ffda1ed044a34eb9764b70f2ca9761a931e97f008`\, `e9ca9d045beb311cb66ff334fb6f7e7f1c1bf00ece134017604c4cf0c8b39178`\, `7bfc4a856f1281a4fd80bb3307795fbecc272adb28a10680447fab471a5f5132`\, `f5204532c897715a4ed319a2ab2b83c796d983aff616ae065b10b035e2f23c09`\, `57d3ca32a42bf1601d32b94cba2d9fc2708c0ff1ded3d68851e1e4083909b787`\, `7cbd750eda102fbf1e2bd57a1b5665638885095f630d02c4211379d93ee855ad`\, `913d06d82af9161f6067d2600ff91cc8a2220b3ca488071d8b8958e4b2448a33`\, `ceee524fa284514ce7df385513d421e6c0822a84690dcf84736c4604c3366b49`\, `ccb088c30d35cd3f05a7462649e0138cf6ae11b167a3cc932d18405c6f9afec9`\, `b20c4df25cf56ed49de12e65ff385a15b34db5430c30ddf0dddac394f210241c`\, `e5a892d7de1d4ae8c7b7ac2eabed5515a51ce05c4256e7667aa77d18965935bd`\, `fbc7fa20cbe5a0bb9271fc1dd35e4e83bb08125884052bce68995ebc1f1082d4`\, `9db7b95ea09bc86e321103f78b0930a416fac31a96fb690993c89a2626dd050e`\, `acdcd689f11f9d872c6dcdb9076a68ae4ce714cfe1291a2f8cc6caa10340b2b6`\, `1de7cb33c39781803bcf94ac83da02f46e962788e0e8ce8bd9bec97769798892`\, `c915f34d11e98c9989492d34c0ad406dce443f17ffdef42362d0c95effe6acb2`\, `cce96c6766ff01dfb3a6186b52b1a64daf30fae458e3d0a00f0b0e23232077f0`\, `b41de5bbd39811f9aa60e068137ae73b6f4458d032f99875dd9030b0cf59eb78`\, `aa7b2fbc3304a1d7d504003bf778abc4efbb8e0102fb92676704fd4ed9c76134`\, `6e77516363df644d6feadb0154be0d4bbe023defe4032a8e76a8734506361cba`\, `6e1aaf96dd60ac85cbd11ea2f869b5cbf2ddf46e20db264525375a218279f7e4`\, `4f5b336c51e78a9e958fb9e34ea4de4b98030fd5beb41a59ab8db6fc67a1d690`\, `386013afc7ab0df381b615a9c2e08aac96246495f56279ea919ee130bc25d4a0`\, `0b348201252396490b79e62a694571ad8f6012021011753833aad299406d2a34`\, `34b3973baed26f078845b80ef8f0947a4d8a9c22aacca18fa727e15991f17387`\, `6e45e652ddf4974a4a49bdbcedae73947e5c393007768429c9aba33430e4fd83`\, `4acc0d00fec4335be22572494ad29f34ad9cc735a7beb89c5e62733308bbe827`\, `e029376c7059f7a8094d948d8250901487f91f3c9705531e3bcbfe0f3d9d2951`\, `c24a43522a2f843cc605fc59d615c861adf9b6bb2a8f35f770fa4aa941aeabe2`\, `439b25e8f4c7d94848107e8977d6cbc722699fd373f05e0495cb6b271049614f`\, `91e1180f598e98491e518483b46e26dd1140b9abba41b50bbfd0bf977259355c`\, `80c0f30f3d3a6e867fa644e168bc26525df7e2f1933c143853a2c0cebee86317`\, `d566aad1ed040abdd00d3461d635cb591e2a49adef6f75e061107a05ad2097a2`\, `6ae30d19717fd538251d3ca0d7c10fba18c1e824c6d913f7209eb35f3bb2e45b`\, `8d1ce38f7759b1bf19b7c46b6fc342167aad7cf304bb49b7482d7c4e1764f066`\, `d58aef944454df3a1043e2efe8fc930758a4ead86a494fb0e8b5fd44ec65cb29`\, `792aa07d4cc026eb48dcbf2533a581d8485b22b0e4cdc1ffd5215c31c868883c`\, `8fae14c769c6d3005dc327730ad7fe1e74bd970bc2285cd64d3788c077db0a3b`\, `24d3c69e4278e6dc8a6119e646687c4e89f154fb009f65b487d5d56cef5dc102`\, `ca46615687a6c89e2af8c0eaa7415a1412da3565be0d5badedb966d9ed4dc2cb`\, `819f3c481394d3d200849b736acf5917acbc5fe826ebcec512b0ee1869306bdb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `819f3c481394d3d200849b736acf5917acbc5fe826ebcec512b0ee1869306bdb` | none |
| c84 | `call` | 3 | `0c54048523c93b2fd5acebe8622fe5451e00e30c515c394466a293ab98251a17` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `fc7b08cf1a7694127b2b73096d3206769fb8e84cb383f5c827558e4e895a79ca` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
