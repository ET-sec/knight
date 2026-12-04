# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/6`\.

As of audit chain entry 95\, hash `fcf2ef16a2395e5781ebb7452f8eeed022caaf363a9c45f09d79b98f0d8c0bdf`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `a1bb459b748a56e3ce51ec806cb660aa3c3bf7b97f27176f4e221bb6ea578a88`\, `8c1b65e00f6fa29f88675f3d7104ac16e2c2357c016fbcb478275a4503bdb52c`\, `20cd93f56b66b526eb95677bb0fea9ed9c8b0b774d05a78100fdbc4e51bf6cf0`\, `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72`\, `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf`\, `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624`\, `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0`\, `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078`\, `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed`\, `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528`\, `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c`\, `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc`\, `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad`\, `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601`\, `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3`\, `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9`\, `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690`\, `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0`\, `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608`\, `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5`\, `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476`\, `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c`\, `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `20cd93f56b66b526eb95677bb0fea9ed9c8b0b774d05a78100fdbc4e51bf6cf0`\, `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72`\, `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf`\, `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624`\, `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0`\, `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078`\, `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed`\, `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528`\, `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c`\, `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc`\, `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad`\, `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601`\, `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3`\, `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9`\, `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690`\, `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0`\, `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608`\, `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5`\, `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476`\, `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c`\, `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d`\, `4e8e339fde91f643f82dbc4788f3812acefe5f68f104c989a1a91206465389d5`\, `e9257f3d5f412b98138f81e9eb3d7b75db91da572457d7c1201b2511fd811f12`\, `12d266b7c4f9e304a08a5a6faba0a46920cd660e7b1761e13d842694053cba63`\, `391dd4bec032c450481aec47fabdff10af3de4fd5283be838e6a426f9b01e863`\, `0c21ceeee4a32aba9ec3962d6888b90094651e710b883845acbbe59cf46004cf`\, `b4482260475e2b423fe23e960d9e55f09d0158a36b3ca8e762bae3463bfed25a`\, `a7d8b2bdef91ab28be04e132786b39578d982a14e36e76443fb44a7c30fbb372`\, `63cf1f97eae9ab770e2d3f19fbb580bfc46fb0c30a9b1cdf8c839b9d7c9d79d7`\, `abb46ff39bc56d5b11e1bf5547e8efbb47fc73a8a38acad1ae8edc6585922134`\, `8f0a82bf7b40d29dacb2a51e8e37a0b60835a116b91f28c356e9b4aeb23d79da` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `20cd93f56b66b526eb95677bb0fea9ed9c8b0b774d05a78100fdbc4e51bf6cf0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `fcf2ef16a2395e5781ebb7452f8eeed022caaf363a9c45f09d79b98f0d8c0bdf` | none |
| c5 | `authorization_check` | 95 | `fcf2ef16a2395e5781ebb7452f8eeed022caaf363a9c45f09d79b98f0d8c0bdf` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `8c1b65e00f6fa29f88675f3d7104ac16e2c2357c016fbcb478275a4503bdb52c` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `a1bb459b748a56e3ce51ec806cb660aa3c3bf7b97f27176f4e221bb6ea578a88` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72`\, `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf`\, `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624`\, `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0`\, `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078`\, `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed`\, `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528`\, `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c`\, `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc`\, `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad`\, `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601`\, `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3`\, `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9`\, `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690`\, `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0`\, `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608`\, `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5`\, `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476`\, `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c`\, `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `20cd93f56b66b526eb95677bb0fea9ed9c8b0b774d05a78100fdbc4e51bf6cf0` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `fcf2ef16a2395e5781ebb7452f8eeed022caaf363a9c45f09d79b98f0d8c0bdf` | none |
| c12 | `call` | 7 | `20cd93f56b66b526eb95677bb0fea9ed9c8b0b774d05a78100fdbc4e51bf6cf0` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644` |
| c14 | `call` | 10 | `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f` | `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528` | `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528`\, `4e8e339fde91f643f82dbc4788f3812acefe5f68f104c989a1a91206465389d5` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72`\, `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c`\, `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31` |
| c19 | `call` | 12 | `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72` | `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c` | `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc` | `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72`\, `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c`\, `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc`\, `12d266b7c4f9e304a08a5a6faba0a46920cd660e7b1761e13d842694053cba63` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf`\, `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad`\, `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8` |
| c24 | `call` | 14 | `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf` | `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad` | `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601` | `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf`\, `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad`\, `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601`\, `391dd4bec032c450481aec47fabdff10af3de4fd5283be838e6a426f9b01e863` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624`\, `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3`\, `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08` |
| c29 | `call` | 16 | `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624` | `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3` | `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9` | `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624`\, `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3`\, `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9`\, `0c21ceeee4a32aba9ec3962d6888b90094651e710b883845acbbe59cf46004cf` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0`\, `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690`\, `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d` |
| c34 | `call` | 18 | `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0` | `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690` | `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0` | `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0`\, `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690`\, `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0`\, `b4482260475e2b423fe23e960d9e55f09d0158a36b3ca8e762bae3463bfed25a` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f` |
| c39 | `call` | 20 | `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137` | `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d` | `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608` | `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608`\, `a7d8b2bdef91ab28be04e132786b39578d982a14e36e76443fb44a7c30fbb372` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078`\, `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5`\, `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9` |
| c44 | `call` | 22 | `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078` | `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5` | `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476` | `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078`\, `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5`\, `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476`\, `abb46ff39bc56d5b11e1bf5547e8efbb47fc73a8a38acad1ae8edc6585922134` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed`\, `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c`\, `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c49 | `call` | 24 | `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed` | `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c` | `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d` | `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed`\, `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c`\, `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d`\, `8f0a82bf7b40d29dacb2a51e8e37a0b60835a116b91f28c356e9b4aeb23d79da` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608`\, `63cf1f97eae9ab770e2d3f19fbb580bfc46fb0c30a9b1cdf8c839b9d7c9d79d7` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528`\, `e9257f3d5f412b98138f81e9eb3d7b75db91da572457d7c1201b2511fd811f12` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `a1bb459b748a56e3ce51ec806cb660aa3c3bf7b97f27176f4e221bb6ea578a88`\, `75d50bf8348c9339db5354d454dde385b2e5f796798bff0d6a8f2fd7059c49b9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `8c1b65e00f6fa29f88675f3d7104ac16e2c2357c016fbcb478275a4503bdb52c`\, `50ca0815473cd835b6221afdf1bddb036fd9b23b5143f989a357ca0ebc352b7f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `20cd93f56b66b526eb95677bb0fea9ed9c8b0b774d05a78100fdbc4e51bf6cf0`\, `399fbad05595a978779c19e6c33ca5646c1ccd56c0667599772b110638c58e75` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `4dfb60e0273cbe6d642f1cbed174f72e3f67923750ecd415bf59a912d92e2d14` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72`\, `51ff3bfd0bb77b8199e27356f33cdf3e9fd4dc7c70be49aec5661d9ba22a5416` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf`\, `aeddfb2402300ccf355acd77c6524f6768df99699e1682884afcc47484a7920e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624`\, `63a24e072c51b8fd6d92b133a3d51a99db3d8cf41f69ce346167b213dc471c90` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0`\, `338baac08c3427dfc5d134f6a20cb382f33fb6f050a7350ba8a2153141a87136` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `cb7d1f267a3540a6bf7eb4aa84b32dd7304cae0750b36c2c0e2d8da6fa1a24be` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078`\, `13791e2447784543fcbda250eb4abb49e0f9b794a9b802417aa928a983d8f658` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed`\, `863c7e2c926ea72ae64a915034e323f8a674e08197ea22946082fa5c631ca82e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `a0c00f4aeea725403fecf5c5a2e0f6d085d71a2533e95cad57632ce797056b6b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528`\, `553a435e2d2ff434bd821b3f366931eee29b0550bac3d9199fd85a546408af57` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c`\, `3195546733a5408a900fefcfd3e1ba05c70894201442d54989dc532167e37fd1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc`\, `5b6a41f955496cea9b920f50667371517e2579d502b3621bbc64c02647458b2e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad`\, `44f45add2626ed01ed7bf685bb32dfdf5c08e8f6d09d479fbcc893122a2c0cf6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601`\, `9b2bb075deb276c80b6f01fea4399f75a07a3b7bac78d1ba699daf82dc50dd47` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3`\, `6a1aaaacc9fbd7268e3bc16f0822788ed9f36a28e730f6fcc108d7ceb549b66e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9`\, `5f2dd091412559fd7fe7b2409314f2c29a1efbed74084aff3cdcd813c64bddf0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690`\, `c3f1eb2c2996e2583c06d4e5cc3a993a158ad3a39a260c5fc6267379e2ac4e8a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0`\, `78cb313a7c0ee602b9866012da20bc967874058d35d991ed70c774172607f13b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `777b80db158629775c26bab61e877680876f652c2862bd7906274c1963e6456f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608`\, `4a0c2bae4380d7c33782f68b0891f4bfdc4d695f4a7f668f90041a71e592aa77` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5`\, `c5d0623f520a0175410db57399b1123541524c0e8c72796f5302ea3a09cf1ef3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476`\, `454a9b9ae4fb999b97f04f2497b854e0c49685858d74d9b5fcc1e2166097b4db` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c`\, `dc2fde124b774ba364765152e9acd8f26d41d1930d9ba7b428c70849e2a4d45c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d`\, `fcf2ef16a2395e5781ebb7452f8eeed022caaf363a9c45f09d79b98f0d8c0bdf` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `a1bb459b748a56e3ce51ec806cb660aa3c3bf7b97f27176f4e221bb6ea578a88`\, `8c1b65e00f6fa29f88675f3d7104ac16e2c2357c016fbcb478275a4503bdb52c`\, `20cd93f56b66b526eb95677bb0fea9ed9c8b0b774d05a78100fdbc4e51bf6cf0`\, `e66db5329e9d7b0a52f85a325c988b176382fbafea3b132933b7be55ebcd4dd3`\, `3e6373f07876b65c37fb493d8166d1aa09362a81aa11379c2e5c2b3eaece5f72`\, `1f9f62798d615245c5274826e70788fd1ad7a34483e22c1c631d98a35e3857cf`\, `18eecffdc734665deb66dc8abdcbe91972b028a7236dbed01ca9d4f446304624`\, `c7f23d1ee6c7ef8c48bc6945e9e5e1aa95f9c8ea6fccd9ef2f324d267d9820b0`\, `be2695a6ce2734b75e918126d712054eb1f9c75ae73c65187237e7b006a85137`\, `5bba651455f2ec458cdd47194cf3b948646eaabae2ddb2b8cbdce9d2245df078`\, `a11fa421d76e60389e9dfa6a7dad74fa5537f894a93ccbad2e2a97ec08b25aed`\, `57a155651e0e66ef381a617427b117db42fe85f1c4103a5d6b7ca5723b0b3b5f`\, `5c947aab0b25de35639b000f5bdc9b0efeee91f39bd822c41f8e54b2d58e7528`\, `fbe2d17c14e9d36ffdd796976ec2dc19cede41142b8930a4316aeeb3b3a6180c`\, `96c6bb21adaaf6a35f8486fe4623854e11553514fc99fd6beb472301463939bc`\, `1b689b28cdb8165aec25a96f774bfbf22dea4431e0835a8a5cc890ee0a15b0ad`\, `686d4e2cc7d3ea34343ff9f8b9a689943d2dad9a1311b55cda964914af4ad601`\, `0e732528e7501cbc56248cdf83729cc374a1ed36ccc4bab70b7eef17eb22ddd3`\, `fe60fa9f28c43cb0ad420fcdf9396d9b00e9be9412bd02b64d05f979c667e9d9`\, `1876c10bea3035b22952c860a91005f0bafbff93957d6f7f782eeb7dac912690`\, `62cd33138ef7c77b9f9316afdccec17c43af21e077d2634db59a2ee6add30bd0`\, `2e7a5c8bd1146b0e6155e1a021a383b97f306758e57e31180f788356d237725d`\, `db567a2f768e5a4abf01ded719ba6cddb649f3c239885ec3d6e0f9fbf63c6608`\, `93a2fe7fbac4490097cdf3f708fa37015b7abd7ec17a994acde5a73afc9846c5`\, `439d39317fcc96461dd3db13425d7ceb1d97fd169055f8bb062b949031b03476`\, `9c6aac323fddb388712f6276aa0bc8fe701d3f7d34508fc810ffbb8bee96ba2c`\, `84bdc6ad91cb6e4f6d66203c861ce8c79f6e53268f6d9647caba19e804b72d0d`\, `75d50bf8348c9339db5354d454dde385b2e5f796798bff0d6a8f2fd7059c49b9`\, `50ca0815473cd835b6221afdf1bddb036fd9b23b5143f989a357ca0ebc352b7f`\, `399fbad05595a978779c19e6c33ca5646c1ccd56c0667599772b110638c58e75`\, `4dfb60e0273cbe6d642f1cbed174f72e3f67923750ecd415bf59a912d92e2d14`\, `51ff3bfd0bb77b8199e27356f33cdf3e9fd4dc7c70be49aec5661d9ba22a5416`\, `aeddfb2402300ccf355acd77c6524f6768df99699e1682884afcc47484a7920e`\, `63a24e072c51b8fd6d92b133a3d51a99db3d8cf41f69ce346167b213dc471c90`\, `338baac08c3427dfc5d134f6a20cb382f33fb6f050a7350ba8a2153141a87136`\, `cb7d1f267a3540a6bf7eb4aa84b32dd7304cae0750b36c2c0e2d8da6fa1a24be`\, `13791e2447784543fcbda250eb4abb49e0f9b794a9b802417aa928a983d8f658`\, `863c7e2c926ea72ae64a915034e323f8a674e08197ea22946082fa5c631ca82e`\, `a0c00f4aeea725403fecf5c5a2e0f6d085d71a2533e95cad57632ce797056b6b`\, `553a435e2d2ff434bd821b3f366931eee29b0550bac3d9199fd85a546408af57`\, `3195546733a5408a900fefcfd3e1ba05c70894201442d54989dc532167e37fd1`\, `5b6a41f955496cea9b920f50667371517e2579d502b3621bbc64c02647458b2e`\, `44f45add2626ed01ed7bf685bb32dfdf5c08e8f6d09d479fbcc893122a2c0cf6`\, `9b2bb075deb276c80b6f01fea4399f75a07a3b7bac78d1ba699daf82dc50dd47`\, `6a1aaaacc9fbd7268e3bc16f0822788ed9f36a28e730f6fcc108d7ceb549b66e`\, `5f2dd091412559fd7fe7b2409314f2c29a1efbed74084aff3cdcd813c64bddf0`\, `c3f1eb2c2996e2583c06d4e5cc3a993a158ad3a39a260c5fc6267379e2ac4e8a`\, `78cb313a7c0ee602b9866012da20bc967874058d35d991ed70c774172607f13b`\, `777b80db158629775c26bab61e877680876f652c2862bd7906274c1963e6456f`\, `4a0c2bae4380d7c33782f68b0891f4bfdc4d695f4a7f668f90041a71e592aa77`\, `c5d0623f520a0175410db57399b1123541524c0e8c72796f5302ea3a09cf1ef3`\, `454a9b9ae4fb999b97f04f2497b854e0c49685858d74d9b5fcc1e2166097b4db`\, `dc2fde124b774ba364765152e9acd8f26d41d1930d9ba7b428c70849e2a4d45c`\, `fcf2ef16a2395e5781ebb7452f8eeed022caaf363a9c45f09d79b98f0d8c0bdf` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 3 | `a1bb459b748a56e3ce51ec806cb660aa3c3bf7b97f27176f4e221bb6ea578a88` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `8c1b65e00f6fa29f88675f3d7104ac16e2c2357c016fbcb478275a4503bdb52c` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
