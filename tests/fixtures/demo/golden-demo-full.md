# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/4`\.

As of audit chain entry 95\, hash `1d63701c0a698f81dde03d3f67faaa7c3ebba823d38ccf53b3a88b7cb893e708`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `8b454b2100234ea43c23add87958551bd11859796c8931b34b8afb3f06f7d64c`\, scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\.

## 1\. Summary

```tester-prose
This is a recorded demo. The engagement is a replay of recorded lab tool output on a fake container backend: one web application in the lab was scanned with nmap, naabu and a passive baseline, and both the missing content security policy header and the cross-domain misconfiguration were replayed and verified. No tool ran while this report was made. The demo's evidence key is made from a public seed, so anyone can open the sealed demo evidence: the sealing shows the format and keeps nothing confidential. In section 5, Detection results, the sensor alerts in this demo are hand-written sample data, and its Joust verdicts were recorded when the bundle was built; nothing was judged in this run.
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
Reason: The lab application holds no real data, so the tester keeps the scanner's medium.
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
Area: Anything outside the bundled lab
Reason: The demo replays one recorded engagement of the bundled lab and reaches no other system.
```

```tester-prose
Area: Detection by a real sensor
Reason: No sensor watched the lab. The Joust section rests on hand-written sample alerts and on verdicts recorded when the bundle was built, so it shows the format of a detection score and measures nothing.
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
Name: Demo Tester, a fictional person
Organization: The Knight demo, a recorded lab engagement
Qualifications: None; this tester is fictional and stands in for the person who signs a real report
Independence: The demo has no client; it tests the bundled lab, which ships with Knight
```

Signature\: the `report_signed` entry that names this file\'s SHA\-256\.

## Evidence index

Each claim\, the audit chain entries it rests on with their hashes\, and the record\, evidence or scope SHA\-256 it names\.

| Claim | Kind | Chain entries | Entry hashes | SHA\-256 |
|---|---|---|---|---|
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `89e39fb4e4fc3b108cea90550edb307920d4493dd0e9a68ad356a1a546b79bd6`\, `89a1efbeb66fa0ade662d70e2dfd15787fbdd8047dec7d7b3478f496d6d62346`\, `75a8848de560ab983645d0f16485f3e03926af568645da1eb9b0f926f3137fa8`\, `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b`\, `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178`\, `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b`\, `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f`\, `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f`\, `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a`\, `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea`\, `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92`\, `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc`\, `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e`\, `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b`\, `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8`\, `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8`\, `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428`\, `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5`\, `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495`\, `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c`\, `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2`\, `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad`\, `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `75a8848de560ab983645d0f16485f3e03926af568645da1eb9b0f926f3137fa8`\, `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b`\, `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178`\, `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b`\, `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f`\, `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f`\, `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a`\, `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea`\, `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92`\, `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc`\, `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e`\, `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b`\, `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8`\, `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8`\, `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428`\, `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5`\, `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495`\, `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c`\, `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2`\, `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad`\, `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4`\, `7be93f319b1507dcd49634c538dabeb63b48bf55de1a2627159e31a66c150b9b`\, `6723ebbddca65fffcc49195e57fc4b5421743a081b3f7aef1393720a151b698f`\, `dc02ca18edfed2444adf5aa9e9520359b8534758c52cdb9bb705ce770d4a7073`\, `411a454851f3aed054130ec515021ffb1bc06c5659e26b769de57bf81e6446fc`\, `a8f31cec6a2a3b4e2ed5adee0095b559019e0c5f229a75716631230f22a9a1b2`\, `8dd9bd3c2de05a338850cd08772c6629c1f786f01f5f8c5ce0c91cd4954e13d8`\, `1bcdcb1164f2df7fe8c58918a125feb9de3e1c0f41661a07b6acf684a7bd43ae`\, `35c6b9025aafb2fe23066dbd8e45783bba24df104b889fde77c6ea574a110499`\, `3a5f58b8dc6a6c75a26fb654b7a69d4c899fdaf3e3f04e1b007ddf89da3381da`\, `f5af6118f0923feedcc928a53e09f22f72071cab3b7add77b4b5d3f43c4223f5` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `75a8848de560ab983645d0f16485f3e03926af568645da1eb9b0f926f3137fa8` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `1d63701c0a698f81dde03d3f67faaa7c3ebba823d38ccf53b3a88b7cb893e708` | none |
| c5 | `authorization_check` | 95 | `1d63701c0a698f81dde03d3f67faaa7c3ebba823d38ccf53b3a88b7cb893e708` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `89a1efbeb66fa0ade662d70e2dfd15787fbdd8047dec7d7b3478f496d6d62346` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb` |
| c8 | `call` | 3 | `89e39fb4e4fc3b108cea90550edb307920d4493dd0e9a68ad356a1a546b79bd6` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b`\, `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178`\, `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b`\, `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f`\, `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f`\, `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a`\, `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea`\, `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92`\, `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc`\, `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e`\, `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b`\, `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8`\, `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8`\, `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428`\, `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5`\, `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495`\, `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c`\, `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2`\, `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad`\, `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c10 | `call` | 7 | `75a8848de560ab983645d0f16485f3e03926af568645da1eb9b0f926f3137fa8` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214` |
| c11 | `plan` | 95 | `1d63701c0a698f81dde03d3f67faaa7c3ebba823d38ccf53b3a88b7cb893e708` | none |
| c12 | `call` | 7 | `75a8848de560ab983645d0f16485f3e03926af568645da1eb9b0f926f3137fa8` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254` |
| c14 | `call` | 10 | `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4` | `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea` | `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea`\, `7be93f319b1507dcd49634c538dabeb63b48bf55de1a2627159e31a66c150b9b` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b`\, `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92`\, `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d` |
| c19 | `call` | 12 | `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92` | `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc` | `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b`\, `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92`\, `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc`\, `dc02ca18edfed2444adf5aa9e9520359b8534758c52cdb9bb705ce770d4a7073` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178`\, `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e`\, `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9` |
| c24 | `call` | 14 | `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e` | `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b` | `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178`\, `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e`\, `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b`\, `411a454851f3aed054130ec515021ffb1bc06c5659e26b769de57bf81e6446fc` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b`\, `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8`\, `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680` |
| c29 | `call` | 16 | `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8` | `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8` | `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b`\, `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8`\, `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8`\, `a8f31cec6a2a3b4e2ed5adee0095b559019e0c5f229a75716631230f22a9a1b2` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f`\, `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428`\, `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67` |
| c34 | `call` | 18 | `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428` | `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5` | `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f`\, `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428`\, `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5`\, `8dd9bd3c2de05a338850cd08772c6629c1f786f01f5f8c5ce0c91cd4954e13d8` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7` |
| c39 | `call` | 20 | `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2` | `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495` | `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495`\, `1bcdcb1164f2df7fe8c58918a125feb9de3e1c0f41661a07b6acf684a7bd43ae` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f`\, `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c`\, `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e` |
| c44 | `call` | 22 | `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c` | `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2` | `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f`\, `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c`\, `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2`\, `3a5f58b8dc6a6c75a26fb654b7a69d4c899fdaf3e3f04e1b007ddf89da3381da` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a`\, `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad`\, `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c49 | `call` | 24 | `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad` | `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4` | `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a`\, `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad`\, `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4`\, `f5af6118f0923feedcc928a53e09f22f72071cab3b7add77b4b5d3f43c4223f5` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495`\, `35c6b9025aafb2fe23066dbd8e45783bba24df104b889fde77c6ea574a110499` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea`\, `6723ebbddca65fffcc49195e57fc4b5421743a081b3f7aef1393720a151b698f` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `89e39fb4e4fc3b108cea90550edb307920d4493dd0e9a68ad356a1a546b79bd6`\, `ac6755c4d78a9daed8c902e565998e3e5966455f79986f5dd5622521400eeb7a` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c56 | `joust_verdict` | 5\, 70 | `89a1efbeb66fa0ade662d70e2dfd15787fbdd8047dec7d7b3478f496d6d62346`\, `3d1bb0192602474836059e5dd797461e042d9c92e06c8c2e11d83542700730a5` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c57 | `joust_verdict` | 7\, 71 | `75a8848de560ab983645d0f16485f3e03926af568645da1eb9b0f926f3137fa8`\, `965036b9a6bf2dfd443f0fdf348a1d3737b22961ba2b4c8238175391c8680cc5` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c58 | `joust_verdict` | 10\, 72 | `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `66c2a15014620a4cff3679b5b890f41743402b39d3de932fd3a935b713d1c6ea` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c59 | `joust_verdict` | 12\, 73 | `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b`\, `412bc83348a66eaf50d602c837be87d873b75f1fcb30336cebee9c7426151881` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c60 | `joust_verdict` | 14\, 74 | `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178`\, `312ffe8e8b6fd425b995a68fc94f74f41a45125a8cac3838518cc3c991d73d32` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c61 | `joust_verdict` | 16\, 75 | `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b`\, `d8919433eb6bb0f7a6de087fdc3a1263eb6a55670887fe805fafd3e6132ba1db` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c62 | `joust_verdict` | 18\, 76 | `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f`\, `b9ad66888ff7c466061073217769efad4034dd7a04c1cdec384245f8b0368b51` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c63 | `joust_verdict` | 20\, 77 | `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `9c24e85ac9e2252bb032e83118707e630488ac1b08569fe715abfbeae96a598c` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c64 | `joust_verdict` | 22\, 78 | `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f`\, `4e11610723630f8680289572bb17cc6ac9de6b2efecb932a8a1732bb96014f0a` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c65 | `joust_verdict` | 24\, 79 | `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a`\, `863ffa20bc620653afd01d6dff5c00017f774be55f68dc6862be645da746be79` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c66 | `joust_verdict` | 27\, 80 | `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `28e200971841f525ae9bc785cc9c1aee3b2b7fa042be5fb1ada26b04a6cfd9b1` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c67 | `joust_verdict` | 29\, 81 | `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea`\, `d9680b4a2913c7c93d0d8eee0f4dcdab0fe505e000bf4a1411d8d539778e764b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c68 | `joust_verdict` | 31\, 82 | `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92`\, `3e7e5641bd023cb6c2d5be73e1ce1f418c60a90018b76b4fdf58f20e8a002771` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c69 | `joust_verdict` | 33\, 83 | `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc`\, `36e4a78dea48641be5d4d4b22f8fc6c9c58354e8c533df3af4f7ba2ccff0497a` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c70 | `joust_verdict` | 35\, 84 | `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e`\, `b4283c8c05e95cb16af317666b1ca9d0eb8a1e5386643bd327d028c084164576` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c71 | `joust_verdict` | 37\, 85 | `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b`\, `ae8fc85bc6c910982da0fa956abd938d96c0f0405baa1fc47bcb3795c09be9fc` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c72 | `joust_verdict` | 39\, 86 | `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8`\, `6a90d22ead79cb516549527147503f40a2a36bbc80678cfe28c35890dc647c00` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c73 | `joust_verdict` | 41\, 87 | `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8`\, `278b8061786d719556d292764b068bcd3ad9f6dde4a6a04afe41c089148d41e4` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c74 | `joust_verdict` | 43\, 88 | `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428`\, `757f4708a0ce8aedbccc7285e4188e0f9dfde429774564824cffaa2fc8052ee4` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c75 | `joust_verdict` | 45\, 89 | `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5`\, `b209588f87bb08fc44cf13de45b29c2e82f2b886aea915a3c9063b3fd1804420` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c76 | `joust_verdict` | 47\, 90 | `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `cac87e3bc0655357b67b762b795a30a7e56f8dadb7632cd4fc7461a1c5b98828` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c77 | `joust_verdict` | 49\, 91 | `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495`\, `fb7aaa69289316ea56f46c2cfebccdb32856a0c8b1646fed59be84e56ac8fc89` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c78 | `joust_verdict` | 51\, 92 | `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c`\, `d1b011bc6c1b403c415658fb970eea803e95ea84a36c7b590576cb3e61478f45` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c79 | `joust_verdict` | 53\, 93 | `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2`\, `1c9f1a24ec4deb2b0bae34380781cdd42bdb49b0c2d1f4a9da0ee48ca41d5e39` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c80 | `joust_verdict` | 55\, 94 | `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad`\, `fe7b102ef2a850bb7eeaf1f5d9bff01cfcc9da3b6b5a21346003cf837044efd4` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c81 | `joust_verdict` | 57\, 95 | `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4`\, `1d63701c0a698f81dde03d3f67faaa7c3ebba823d38ccf53b3a88b7cb893e708` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `89e39fb4e4fc3b108cea90550edb307920d4493dd0e9a68ad356a1a546b79bd6`\, `89a1efbeb66fa0ade662d70e2dfd15787fbdd8047dec7d7b3478f496d6d62346`\, `75a8848de560ab983645d0f16485f3e03926af568645da1eb9b0f926f3137fa8`\, `bc9c9946feb9d53461d266e3811b9e74ad5bc91d09b4be061623e2c257e14039`\, `8ec145c7aaad48c3abbe91388f1bfeebb5768659fbcd2dacfc8dbcaa2a0de11b`\, `d26213888ca6f5120d265ada7a8cfc309753f19c9e239d2abdafb88dee722178`\, `fb147529bcf0ba52d9c240d0a462bd330522d05e3b1120cb5d8a35e7e12b6b3b`\, `a144b5c81772a891d3debd112a7eac1229c0772ef15f8ff4362112c91954477f`\, `0d6bce6f7c65b40f3408aef071117cff9720e1569c04ed60572f545884a35f7b`\, `a41508b1771aaa2c65a2971fc4c9e7dbd65bfe3a90c41d923e60b90937d3228f`\, `51e2a6354aedbfcab9627be7c838347bf538310257e22b753660129138c6600a`\, `fea256190445996d6a3a011aa08e48f5c7b8b891db5234f92f1e9c6570a9dbb4`\, `a91e85187946823289d8d382f01db0155ee7a364fd8dd06bab04645ac82df4ea`\, `679b263c0f3f3926bf815c2c20ca9e1d24e33ff0e9e0ff9d2596471a0360fc92`\, `6fe38dbff1ebb667d9fb99dd3d9aaaa0f8d4f8bece733666bbe835d69def83dc`\, `5ec46efb7bf3436b502868ad9faaed03aa854ad70b3e4120e86e5102880cc25e`\, `cc7c33c01b709e2b7b2b6fc9fa6cb971512f573662ac3e637fed25da49972b4b`\, `d55008f565dbdcec5431f1e6cd8e28d12f25e51e0e8fbcb7e29508a8d25957c8`\, `0c9c9b10f1e5dfa5d59cc649b14bc88d346fabf94fa0917969cb3e1ae6ffbfe8`\, `94a94b8e259a3487d97c2f3b1d3293f74f53657e4458509262190fbe0db75428`\, `b10b1caaacf44b6e25fb94010de465e9d1ba9ad8ca219619f0b6305f08454da5`\, `44cfc2769e0bd1924e6e021a2785302496820bd8e01a15cd05ef45b96f10a3f2`\, `4dcb183eb980cc04e36a3cff6b442e2139b051743771a6f2ab270eacab632495`\, `3bb40b48ca91b86f8eeb5571ebde542bbd5c2e498905201865bb44e1f5b1485c`\, `46e2cffae1081a91bcb7e74e7e2bb40294df31b7f9523715c3236829da1239f2`\, `4e43b28ff71d1407aff7678da4b2310e75172576b4ad6dfa36a0cc40091c4dad`\, `a9bc2b39c1e160ca3c4028560ce98122f44eb60ca98512bf5a4bf77842dd0ca4`\, `ac6755c4d78a9daed8c902e565998e3e5966455f79986f5dd5622521400eeb7a`\, `3d1bb0192602474836059e5dd797461e042d9c92e06c8c2e11d83542700730a5`\, `965036b9a6bf2dfd443f0fdf348a1d3737b22961ba2b4c8238175391c8680cc5`\, `66c2a15014620a4cff3679b5b890f41743402b39d3de932fd3a935b713d1c6ea`\, `412bc83348a66eaf50d602c837be87d873b75f1fcb30336cebee9c7426151881`\, `312ffe8e8b6fd425b995a68fc94f74f41a45125a8cac3838518cc3c991d73d32`\, `d8919433eb6bb0f7a6de087fdc3a1263eb6a55670887fe805fafd3e6132ba1db`\, `b9ad66888ff7c466061073217769efad4034dd7a04c1cdec384245f8b0368b51`\, `9c24e85ac9e2252bb032e83118707e630488ac1b08569fe715abfbeae96a598c`\, `4e11610723630f8680289572bb17cc6ac9de6b2efecb932a8a1732bb96014f0a`\, `863ffa20bc620653afd01d6dff5c00017f774be55f68dc6862be645da746be79`\, `28e200971841f525ae9bc785cc9c1aee3b2b7fa042be5fb1ada26b04a6cfd9b1`\, `d9680b4a2913c7c93d0d8eee0f4dcdab0fe505e000bf4a1411d8d539778e764b`\, `3e7e5641bd023cb6c2d5be73e1ce1f418c60a90018b76b4fdf58f20e8a002771`\, `36e4a78dea48641be5d4d4b22f8fc6c9c58354e8c533df3af4f7ba2ccff0497a`\, `b4283c8c05e95cb16af317666b1ca9d0eb8a1e5386643bd327d028c084164576`\, `ae8fc85bc6c910982da0fa956abd938d96c0f0405baa1fc47bcb3795c09be9fc`\, `6a90d22ead79cb516549527147503f40a2a36bbc80678cfe28c35890dc647c00`\, `278b8061786d719556d292764b068bcd3ad9f6dde4a6a04afe41c089148d41e4`\, `757f4708a0ce8aedbccc7285e4188e0f9dfde429774564824cffaa2fc8052ee4`\, `b209588f87bb08fc44cf13de45b29c2e82f2b886aea915a3c9063b3fd1804420`\, `cac87e3bc0655357b67b762b795a30a7e56f8dadb7632cd4fc7461a1c5b98828`\, `fb7aaa69289316ea56f46c2cfebccdb32856a0c8b1646fed59be84e56ac8fc89`\, `d1b011bc6c1b403c415658fb970eea803e95ea84a36c7b590576cb3e61478f45`\, `1c9f1a24ec4deb2b0bae34380781cdd42bdb49b0c2d1f4a9da0ee48ca41d5e39`\, `fe7b102ef2a850bb7eeaf1f5d9bff01cfcc9da3b6b5a21346003cf837044efd4`\, `1d63701c0a698f81dde03d3f67faaa7c3ebba823d38ccf53b3a88b7cb893e708` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c83 | `call` | 3 | `89e39fb4e4fc3b108cea90550edb307920d4493dd0e9a68ad356a1a546b79bd6` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `89a1efbeb66fa0ade662d70e2dfd15787fbdd8047dec7d7b3478f496d6d62346` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
