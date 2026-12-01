# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/5`\.

As of audit chain entry 95\, hash `c7dfaa7009252619d65725c3837a1102fabf413fc82541209c23746869ef88cc`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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

- Not verified\: finding `F-36f3ce4c4444990329784a35`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/node_modules/express/lib/router/layer.js:95:5`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-4c844c89cab4ded0794d14d6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/sitemap.xml`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-6466746b480c213b3e69f98b`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:68:18`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-96c0fe7f4fda4c24378f358e`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/juice-shop/build/routes/fileServer.js:52:13`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->
- Not verified\: finding `F-ab01e18eb0b82ce40fdff9a6`\, `Modern Web Application` at `http://juice-shop.lab.test:3000/`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `8cf88b10283ccdc4d2819806e25a38adc586bbcde88c295b6ff53acccfe71550`\. <!--claim:c3-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7`\, `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f`\, `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b`\, `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b`\, `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `c600707e29e0446cfd53c3961a8a0b7e3e00b1e0f46489fc9fdb982262117cf6`\, `b14704f2caeb0983ce7e4273b62abd8ffaf3cb28475700b13714b1e42d2c89de`\, `2b8c3278110461e5c8eee17c5e9207aaeb15abc0112a5e4143d97784011ad9d6`\, `518caaec31c0d4699aeb67cdd91cc4d91df076d41a76d2403b104f6fc4efb85d`\, `178d44288569189a094aa150b13f25c07c6e47f01eff73a665f9b54b9711e884`\, `8310ef927c97c1eb13002f0e1951dd7f44c436e58bb935fec3efe6da1635a6ec`\, `71cd554467e10ef6659a99659dcdcaf32156d286a01e74e96f426d9ae03c0209`\, `bed4a7628b24c17236321dc38ea1573ac3bb36c2189a7feca8e3498f9bd96028`\, `b785e42da0ee65f1d54b7ab8406fdadbf8842ebdd60930b55784cf66f7f5c52e`\, `f5da868fa86a726c6f7c9c24cb2d3e403b749076511784f377b5034b218bbac6` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `c7dfaa7009252619d65725c3837a1102fabf413fc82541209c23746869ef88cc` | none |
| c5 | `authorization_check` | 95 | `c7dfaa7009252619d65725c3837a1102fabf413fc82541209c23746869ef88cc` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `c7dfaa7009252619d65725c3837a1102fabf413fc82541209c23746869ef88cc` | none |
| c12 | `call` | 7 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644` |
| c14 | `call` | 10 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39` | `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b` | `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `c600707e29e0446cfd53c3961a8a0b7e3e00b1e0f46489fc9fdb982262117cf6` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31` |
| c19 | `call` | 12 | `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5` | `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c` | `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `2b8c3278110461e5c8eee17c5e9207aaeb15abc0112a5e4143d97784011ad9d6` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8` |
| c24 | `call` | 14 | `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76` | `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a` | `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `518caaec31c0d4699aeb67cdd91cc4d91df076d41a76d2403b104f6fc4efb85d` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08` |
| c29 | `call` | 16 | `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d` | `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f` | `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `178d44288569189a094aa150b13f25c07c6e47f01eff73a665f9b54b9711e884` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d` |
| c34 | `call` | 18 | `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944` | `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a` | `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `8310ef927c97c1eb13002f0e1951dd7f44c436e58bb935fec3efe6da1635a6ec` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f` |
| c39 | `call` | 20 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471` | `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd` | `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `71cd554467e10ef6659a99659dcdcaf32156d286a01e74e96f426d9ae03c0209` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9` |
| c44 | `call` | 22 | `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e` | `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc` | `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `b785e42da0ee65f1d54b7ab8406fdadbf8842ebdd60930b55784cf66f7f5c52e` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c49 | `call` | 24 | `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781` | `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3` | `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `f5da868fa86a726c6f7c9c24cb2d3e403b749076511784f377b5034b218bbac6` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `bed4a7628b24c17236321dc38ea1573ac3bb36c2189a7feca8e3498f9bd96028` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `b14704f2caeb0983ce7e4273b62abd8ffaf3cb28475700b13714b1e42d2c89de` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7`\, `0a38c181983adc16842e7c05fd1e00c2dd50c1dd78f2839608a595c387101d28` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f`\, `0677340b4a464fda45ba2e78db8eb304b8bbb47dfcaa82fdc9521b76620815d6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b`\, `bc97d04951da6687897f167f53a6e8462f5a0838c877bd26979f59e6c3b3a321` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `7e0b7b4361abcf46fef98cf26f87411f4979d8a790eee69f4529af83dbd0c3e2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `371e6ecaa4adebf5b3e98572278bc47fb9a5e2df425ca736e76f2336bddc0f7c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `bbbc3226f920606cdef48b38b919290bab2389fb00a67de1b7be64eff8550ef9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `e9cf55074f282727db81e75c9e74d22f089130a5cbd4428adb71e853cf9ab3c7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `2cddd48a6f3bbc3ca1f0b6c6ded1f472fa8468b6d8a9597cde351eff10e7e11b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `ab465c2d7af28b5c11515dee033d9b2f1797d984316d3415e984b4c77759ca37` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `fac677bb5fb71095f78478b5d6e651424639724a983dc62858bd3639f4545fb8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `bb9fa33cf8eabe0d4a4d12d8e62b6e6810cefc338650411d15456e6d882e38c4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `75c0aef1eadc298d32bb89fef60923164251db56c95fc42c7f6192ce528d94fd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `e35f82ea371d0517067706cf830c5b9d35991c9128e441e5edab8e7070fee519` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `6f40161a9df5b0a7307f0e142612425db2aeaacef5a0d10c36b2a4d844da8f94` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `5dbce7c4cfcb054f5bca66dc1a84f11d9be9832527d8529ee16038831cc551a0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `92e4cf6627c111b865120aadc27f019b03c2bb3cdbafab41820727f1f8bbca23` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `a67eca13e6cec4319c15b6446e5ad201f2704cd738421cf7c3dc537842bb356c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `12df78f946e60596c0cffa28ce1c92ed6a8649861fd17241d9b37fbdc28c4606` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `ad567e429eecaeea284c83c12825953ceceaa055222e893fd035bb145a72674c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `53bba27ddcc6aa401d8b8f2b6b71c4b4a1c5fcd2c1055e26b27adb3727bea147` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `954d2281f4a05188f7b52e878ff65c0bba3f408a7bb8ece3cc30f64f0c8033fb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `68d29292b361dc5af69ccb95038b33b610440a867452fbaf24ad0d4218f6b9cd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `dc9b75f2f194c3f3ef726117ea5764fb325515045b7e86a2e66cbb1f1e763f4b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `92528c1e402f75fe5ccbc91909f849e980028d40b800014367a1819b1db23d37` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `6c9f0590e0b13dc42698913facabc982502ec2849524181b109a4bbc409cb70b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `1ac263872c3620b0bba27854a6c2d627ce7c91be93f4b1e75bf97364fab30a19` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `c7dfaa7009252619d65725c3837a1102fabf413fc82541209c23746869ef88cc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7`\, `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f`\, `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b`\, `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `0a38c181983adc16842e7c05fd1e00c2dd50c1dd78f2839608a595c387101d28`\, `0677340b4a464fda45ba2e78db8eb304b8bbb47dfcaa82fdc9521b76620815d6`\, `bc97d04951da6687897f167f53a6e8462f5a0838c877bd26979f59e6c3b3a321`\, `7e0b7b4361abcf46fef98cf26f87411f4979d8a790eee69f4529af83dbd0c3e2`\, `371e6ecaa4adebf5b3e98572278bc47fb9a5e2df425ca736e76f2336bddc0f7c`\, `bbbc3226f920606cdef48b38b919290bab2389fb00a67de1b7be64eff8550ef9`\, `e9cf55074f282727db81e75c9e74d22f089130a5cbd4428adb71e853cf9ab3c7`\, `2cddd48a6f3bbc3ca1f0b6c6ded1f472fa8468b6d8a9597cde351eff10e7e11b`\, `ab465c2d7af28b5c11515dee033d9b2f1797d984316d3415e984b4c77759ca37`\, `fac677bb5fb71095f78478b5d6e651424639724a983dc62858bd3639f4545fb8`\, `bb9fa33cf8eabe0d4a4d12d8e62b6e6810cefc338650411d15456e6d882e38c4`\, `75c0aef1eadc298d32bb89fef60923164251db56c95fc42c7f6192ce528d94fd`\, `e35f82ea371d0517067706cf830c5b9d35991c9128e441e5edab8e7070fee519`\, `6f40161a9df5b0a7307f0e142612425db2aeaacef5a0d10c36b2a4d844da8f94`\, `5dbce7c4cfcb054f5bca66dc1a84f11d9be9832527d8529ee16038831cc551a0`\, `92e4cf6627c111b865120aadc27f019b03c2bb3cdbafab41820727f1f8bbca23`\, `a67eca13e6cec4319c15b6446e5ad201f2704cd738421cf7c3dc537842bb356c`\, `12df78f946e60596c0cffa28ce1c92ed6a8649861fd17241d9b37fbdc28c4606`\, `ad567e429eecaeea284c83c12825953ceceaa055222e893fd035bb145a72674c`\, `53bba27ddcc6aa401d8b8f2b6b71c4b4a1c5fcd2c1055e26b27adb3727bea147`\, `954d2281f4a05188f7b52e878ff65c0bba3f408a7bb8ece3cc30f64f0c8033fb`\, `68d29292b361dc5af69ccb95038b33b610440a867452fbaf24ad0d4218f6b9cd`\, `dc9b75f2f194c3f3ef726117ea5764fb325515045b7e86a2e66cbb1f1e763f4b`\, `92528c1e402f75fe5ccbc91909f849e980028d40b800014367a1819b1db23d37`\, `6c9f0590e0b13dc42698913facabc982502ec2849524181b109a4bbc409cb70b`\, `1ac263872c3620b0bba27854a6c2d627ce7c91be93f4b1e75bf97364fab30a19`\, `c7dfaa7009252619d65725c3837a1102fabf413fc82541209c23746869ef88cc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 3 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
