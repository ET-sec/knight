# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/10`\.

As of audit chain entry 95\, hash `9881175220e635cfef857c97a8ebcdd1b85a4e79224f9141e0a870c54c5a6cbf`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
Reason: The lab application holds no real data, so the tester keeps the scanner's medium.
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
Area: Anything outside the bundled lab
Reason: The demo replays one recorded engagement of the bundled lab and reaches no other system.
```

```tester-prose
Area: Detection by a real sensor
Reason: No sensor watched the lab. The Joust section rests on hand-written sample alerts and on verdicts recorded when the bundle was built, so it shows the format of a detection score and measures nothing.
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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `7b989cdb6a32e5de35f608c00774f4ddb930a44699f97c075c54d551835a0e70`\, `c10a17111c9a7542dba3e439549c496dc20057001b7b7189cf82b42abe75fbe7`\, `a877475e54cec35d8d95aa78b644a73001bc9f08179aea1f6b44f65feb78d8e4`\, `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7`\, `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b`\, `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d`\, `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87`\, `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697`\, `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff`\, `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b`\, `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308`\, `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9`\, `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1`\, `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2`\, `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4`\, `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba`\, `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891`\, `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122`\, `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd`\, `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead`\, `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c`\, `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9`\, `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `a877475e54cec35d8d95aa78b644a73001bc9f08179aea1f6b44f65feb78d8e4`\, `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7`\, `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b`\, `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d`\, `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87`\, `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697`\, `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff`\, `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b`\, `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308`\, `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9`\, `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1`\, `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2`\, `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4`\, `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba`\, `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891`\, `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122`\, `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd`\, `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead`\, `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c`\, `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9`\, `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd`\, `7a44e477aeede9d35d7b3c4464eb65f69b2b4a76c6d2e227205133d4a1d0a989`\, `bf8d804e27fb22fb7d2a44fce55d308e56cce649b4ab0990ff7b14b359e5a944`\, `d77f8b683f4e71841487c22eae3a9140f8e0baa1ae00534fd19cad1cc2874eaf`\, `0ea91113b2603a976fe0069a1884aaf357051348c520cf99c122ecf4a558260a`\, `5266f8df63e3e6393cbe5d3413d63989efbf0ecbf95525e5a76b9f5463d52bfc`\, `bebe995fa4ee2ca3bdca3ef8a425810c10c90c05f1e21d942f8a51f18ba55cc3`\, `05804447fc4f116829ca83a5582722324e43108678e6da37f5906b5f0c583aeb`\, `45536896e3439cc149415992a6cfd24fc285d379db71e3fed4ddb21ea20ccb78`\, `f1eb63bb3ebcd2f9c52d9fd8864e558ffce2c0986b5244bba04508e08aa0ca82`\, `3d51e020567e8cc09f6c6c83cb4b28c189e8885a47038246f789aeecc5e8a703` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `a877475e54cec35d8d95aa78b644a73001bc9f08179aea1f6b44f65feb78d8e4` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `9881175220e635cfef857c97a8ebcdd1b85a4e79224f9141e0a870c54c5a6cbf` | none |
| c5 | `authorization_check` | 95 | `9881175220e635cfef857c97a8ebcdd1b85a4e79224f9141e0a870c54c5a6cbf` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `c10a17111c9a7542dba3e439549c496dc20057001b7b7189cf82b42abe75fbe7` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `7b989cdb6a32e5de35f608c00774f4ddb930a44699f97c075c54d551835a0e70` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7`\, `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b`\, `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d`\, `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87`\, `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697`\, `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff`\, `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b`\, `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308`\, `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9`\, `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1`\, `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2`\, `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4`\, `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba`\, `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891`\, `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122`\, `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd`\, `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead`\, `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c`\, `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9`\, `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `a877475e54cec35d8d95aa78b644a73001bc9f08179aea1f6b44f65feb78d8e4` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `9881175220e635cfef857c97a8ebcdd1b85a4e79224f9141e0a870c54c5a6cbf` | none |
| c12 | `call` | 7 | `a877475e54cec35d8d95aa78b644a73001bc9f08179aea1f6b44f65feb78d8e4` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644` |
| c14 | `call` | 10 | `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05` | `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b` | `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b`\, `7a44e477aeede9d35d7b3c4464eb65f69b2b4a76c6d2e227205133d4a1d0a989` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7`\, `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308`\, `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31` |
| c19 | `call` | 12 | `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308` | `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9` | `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7`\, `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308`\, `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9`\, `d77f8b683f4e71841487c22eae3a9140f8e0baa1ae00534fd19cad1cc2874eaf` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b`\, `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1`\, `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8` |
| c24 | `call` | 14 | `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1` | `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2` | `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b`\, `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1`\, `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2`\, `0ea91113b2603a976fe0069a1884aaf357051348c520cf99c122ecf4a558260a` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d`\, `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4`\, `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08` |
| c29 | `call` | 16 | `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4` | `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba` | `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d`\, `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4`\, `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba`\, `5266f8df63e3e6393cbe5d3413d63989efbf0ecbf95525e5a76b9f5463d52bfc` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87`\, `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891`\, `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d` |
| c34 | `call` | 18 | `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891` | `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122` | `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87`\, `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891`\, `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122`\, `bebe995fa4ee2ca3bdca3ef8a425810c10c90c05f1e21d942f8a51f18ba55cc3` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f` |
| c39 | `call` | 20 | `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d` | `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd` | `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd`\, `05804447fc4f116829ca83a5582722324e43108678e6da37f5906b5f0c583aeb` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697`\, `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead`\, `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9` |
| c44 | `call` | 22 | `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead` | `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c` | `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697`\, `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead`\, `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c`\, `f1eb63bb3ebcd2f9c52d9fd8864e558ffce2c0986b5244bba04508e08aa0ca82` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff`\, `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9`\, `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c49 | `call` | 24 | `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9` | `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd` | `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff`\, `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9`\, `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd`\, `3d51e020567e8cc09f6c6c83cb4b28c189e8885a47038246f789aeecc5e8a703` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd`\, `45536896e3439cc149415992a6cfd24fc285d379db71e3fed4ddb21ea20ccb78` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b`\, `bf8d804e27fb22fb7d2a44fce55d308e56cce649b4ab0990ff7b14b359e5a944` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `7b989cdb6a32e5de35f608c00774f4ddb930a44699f97c075c54d551835a0e70`\, `94b13fc6513f6110494d75aa4bc659bc414162a3e1757820e672b9e9a43c7dec` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `c10a17111c9a7542dba3e439549c496dc20057001b7b7189cf82b42abe75fbe7`\, `023b1f0bf284b0f4ca48dc31bccbc9196604b271b4ace88a7b17530e222e7490` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `a877475e54cec35d8d95aa78b644a73001bc9f08179aea1f6b44f65feb78d8e4`\, `98267e024f8ce585d4c85122af23db0fb6f8457e2f6ba6903e42d9a6120da85b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `9e5732ebc2b41fec78131c6710eb048a1be20ffdc2eca29335c94a75be7faa69` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7`\, `945e9c020cebf48740ae26ef2bbf21dba4c38e01bead73989d9e73bf0d384a2e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b`\, `ec776d7e256ae62b3a9678740cf0695888ed1c6f2bf24ad0212b3ad99338b6f4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d`\, `3fe038e66eb9a103c37aaa14cedb97e2fb15721a30e45faf1cc358b5740fca16` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87`\, `82f70d31407f292125672433e786fab1b757b1fc8813cfa4efc28deef83ebeb4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `4839aca6488bb4411bdb5d1ee4366d1003ae16175f92b47f5a9873401e2a8b5f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697`\, `f8e7ce79a9878e6da876f4feeac1808f6d1ded7a6490558f62058725edcca6e4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff`\, `3033978492c6012e10d690a2c92bdb9ba064a712a94419f9088c73d8c9fdcdf2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `9415f9f85aa1b2278100ceeb7469f9041eb79e2d031f39179c65e0b04a01c047` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b`\, `7a03bd442916e1b291a548aeae79eb385a280a6e2dae44fa01fa012cfc0093fb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308`\, `bf254bdda99e32e479251329158f2ec5e28a204f17e503c259d422e8f4557ca8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9`\, `45615777480dba4e186e110c9fd17a00c46978ea2aa80fab4bd2c8aff20e3bfe` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1`\, `df74b46e378495d0d01c2cff3d7a1861faee965b3d4be6e4b637d8203b5c600c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2`\, `f346766fb033a23ff938a8166cfb77756eda10b4d94af4f228899644a87a39b3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4`\, `a87a0d85a171eac1e87d1c56a661b8cde841162678edd601fd8757204c41cbf0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba`\, `fb3fe75cbdd850c843a5a2517ba46ea0e1a7fbf372fa1f7c520c40e68414f15f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891`\, `0d5b87fba32e0626010b81429bc28370386d72b8c239d03ffad8e7324f0e8583` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122`\, `ad637219097e3fc9631191afd3e00514a3132941278abe365861bbfd3c845c65` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `0a795af21de227f351b90c36e10d151f3b157641c0afa5ae602feff919f54c7f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd`\, `89e112cc8f837257ffd611ec10b1aef56af908402ee488fd588f3352f298d65f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead`\, `cee8b48a4e1dbf0e60cfdff47d7098857f800d9aabe78810e568af8300495a22` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c`\, `34ba3cad398a776f675f3c47b244e5d413bd342840813a6d65c765a8923eecc9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9`\, `de43d9b5dd0648d475040f4740e650af43e007d9f8191d7f37aabb48b723fb44` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd`\, `9881175220e635cfef857c97a8ebcdd1b85a4e79224f9141e0a870c54c5a6cbf` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `7b989cdb6a32e5de35f608c00774f4ddb930a44699f97c075c54d551835a0e70`\, `c10a17111c9a7542dba3e439549c496dc20057001b7b7189cf82b42abe75fbe7`\, `a877475e54cec35d8d95aa78b644a73001bc9f08179aea1f6b44f65feb78d8e4`\, `2dd6ed6943a37d4505b1e1815b652f155c5c52822f6f2d963896e4e31fcad59c`\, `2dc21098f91e574934e7ee3d74124d7801282ba9c23df829b2f903c0658c8ae7`\, `cc58e4dd619eeba6541ef004543ed7148753e37ec3d0e2b6c2d7d79ed4b6048b`\, `65c45036ca28e7dc0a9322ad0d7dc5bc904a79bc20b551e9b143f743f30f858d`\, `425f377fd7541d21e38681f29ceaeec4d45bdd4110aa87235188032054008b87`\, `2b332b9eaaa98a0fc610441ecef22546ff435b7261ebdb8aaae2acc5bf640124`\, `061734d10cc7488f7771e40115acebdf02d405490590306c572eb9c53f5e1697`\, `32b711301c3c76516dc3e8cef94fb34c55a31cd2d501baa0652aa0e97dce42ff`\, `f6dc1f8cde7da819245064d2455fa8d547cac153a7cf3bfdc68656aee472fe05`\, `631d672b9372b7ffbd0f57f692ccf8782200ffa824a680411ba8942ad7bd4e5b`\, `ec89af00b945a4a6aa222ad243eb8f49506e01ca67acc63f82835ce71bfb4308`\, `c878e968544e0b59ff444287aca5a53568b76bdc6d6f62bc0ed69777e8ede2c9`\, `965430bf2e244a40dd7c172a39cde3748629cd67f0ebbafeb7f48f5c54bb94a1`\, `ed457b6471d9b28af0d387d3c78217c504b8ee0cbe30e21ff87e9ab83eb10cb2`\, `3de149510c372e4e8ebcc61da487fc3fd61979a221b9eb260a05e930857bb9d4`\, `aac89981cb6fc906f344e9f002f09757d87f54377a8652df3cd3b6b0f9b84eba`\, `d2c05459cef1c40e1f53939b22aa672199fd5251233c149cc5077b04b399d891`\, `aa9b72656fd1ef7ca7135b2372be9ad55c404719c055f90f993ef4995233e122`\, `c06284ccd0d8de466138830ad8184efee11906448fe963545cbbcd11eff72e7d`\, `26ff17d96b3c85c87e843fca6f3d1e7070791215d07c6e930e7083154ec9d2dd`\, `c80b96d3434387e541bcb7576f61f4aace3640b9df2656065c06cae1bdbe2ead`\, `e936aa093a06faf66807e84d327181c87ef511b0e6fbda31888ed5df5d4ebb9c`\, `ca48aeb9803fcbd9048dc490ff46b13f65fd95d8559b22c0fee4c9f7744da8f9`\, `15b1d95108b57ae9ea3fb9382577b7a8a6a77d6ad4487831665fedecd6cd06fd`\, `94b13fc6513f6110494d75aa4bc659bc414162a3e1757820e672b9e9a43c7dec`\, `023b1f0bf284b0f4ca48dc31bccbc9196604b271b4ace88a7b17530e222e7490`\, `98267e024f8ce585d4c85122af23db0fb6f8457e2f6ba6903e42d9a6120da85b`\, `9e5732ebc2b41fec78131c6710eb048a1be20ffdc2eca29335c94a75be7faa69`\, `945e9c020cebf48740ae26ef2bbf21dba4c38e01bead73989d9e73bf0d384a2e`\, `ec776d7e256ae62b3a9678740cf0695888ed1c6f2bf24ad0212b3ad99338b6f4`\, `3fe038e66eb9a103c37aaa14cedb97e2fb15721a30e45faf1cc358b5740fca16`\, `82f70d31407f292125672433e786fab1b757b1fc8813cfa4efc28deef83ebeb4`\, `4839aca6488bb4411bdb5d1ee4366d1003ae16175f92b47f5a9873401e2a8b5f`\, `f8e7ce79a9878e6da876f4feeac1808f6d1ded7a6490558f62058725edcca6e4`\, `3033978492c6012e10d690a2c92bdb9ba064a712a94419f9088c73d8c9fdcdf2`\, `9415f9f85aa1b2278100ceeb7469f9041eb79e2d031f39179c65e0b04a01c047`\, `7a03bd442916e1b291a548aeae79eb385a280a6e2dae44fa01fa012cfc0093fb`\, `bf254bdda99e32e479251329158f2ec5e28a204f17e503c259d422e8f4557ca8`\, `45615777480dba4e186e110c9fd17a00c46978ea2aa80fab4bd2c8aff20e3bfe`\, `df74b46e378495d0d01c2cff3d7a1861faee965b3d4be6e4b637d8203b5c600c`\, `f346766fb033a23ff938a8166cfb77756eda10b4d94af4f228899644a87a39b3`\, `a87a0d85a171eac1e87d1c56a661b8cde841162678edd601fd8757204c41cbf0`\, `fb3fe75cbdd850c843a5a2517ba46ea0e1a7fbf372fa1f7c520c40e68414f15f`\, `0d5b87fba32e0626010b81429bc28370386d72b8c239d03ffad8e7324f0e8583`\, `ad637219097e3fc9631191afd3e00514a3132941278abe365861bbfd3c845c65`\, `0a795af21de227f351b90c36e10d151f3b157641c0afa5ae602feff919f54c7f`\, `89e112cc8f837257ffd611ec10b1aef56af908402ee488fd588f3352f298d65f`\, `cee8b48a4e1dbf0e60cfdff47d7098857f800d9aabe78810e568af8300495a22`\, `34ba3cad398a776f675f3c47b244e5d413bd342840813a6d65c765a8923eecc9`\, `de43d9b5dd0648d475040f4740e650af43e007d9f8191d7f37aabb48b723fb44`\, `9881175220e635cfef857c97a8ebcdd1b85a4e79224f9141e0a870c54c5a6cbf` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `9881175220e635cfef857c97a8ebcdd1b85a4e79224f9141e0a870c54c5a6cbf` | none |
| c84 | `call` | 3 | `7b989cdb6a32e5de35f608c00774f4ddb930a44699f97c075c54d551835a0e70` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `c10a17111c9a7542dba3e439549c496dc20057001b7b7189cf82b42abe75fbe7` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
