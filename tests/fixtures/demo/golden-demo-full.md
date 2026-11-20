# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/4`\.

As of audit chain entry 95\, hash `0ac20eeca7626f7b9e32f97dbd8c124fca24a578731e39fd442d20ec9378b69d`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `3b627f0f8866056a9e7c28b6371dec902b8a435a2c01a731b61b6a60bef49166`\, `bdca38db3e4a2b63a594e96013776340dcdd340d6f090791d9c25871b80c2b13`\, `fe2cd3ff68ca9312b54f13fee99190ec71c35897ae03ddcb081e96fa21954008`\, `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d`\, `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181`\, `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89`\, `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1`\, `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea`\, `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae`\, `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141`\, `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7`\, `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc`\, `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a`\, `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de`\, `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7`\, `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15`\, `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264`\, `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7`\, `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f`\, `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298`\, `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36`\, `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75`\, `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `fe2cd3ff68ca9312b54f13fee99190ec71c35897ae03ddcb081e96fa21954008`\, `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d`\, `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181`\, `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89`\, `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1`\, `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea`\, `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae`\, `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141`\, `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7`\, `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc`\, `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a`\, `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de`\, `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7`\, `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15`\, `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264`\, `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7`\, `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f`\, `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298`\, `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36`\, `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75`\, `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354`\, `4bb178b27d58f4b737fc4305bfb33ff33da3f1f58b246c89dae3f8651c960f85`\, `20c1038dbfb2cbf3207c62785593ee95cfa8eaa74e97c7308de417b1dabe5731`\, `e3275adf3d11f56552c55a2d074356c79c0ed39b3c466acd8ffe541c874406f6`\, `f82c434bda470656c0b2a9add3d1bfb3aa4d0874ee38a415ca0338c55bce1662`\, `6a01f8abc883dcc335b9998a94fedf5a8a083d664d5b4c4364554f6b1f2a19f0`\, `911d01629fdda9e3143e129a07d8c175074ef86ddf7fe0e19f6ea413827c7233`\, `bdb5b1f62953ddec0089380311c1d31596d99ba9db754f8e2bfe232295d17eae`\, `89b647ded5533085c2c440bda0b9463c08cd804b87068092fa181fa14737347d`\, `cf152764c3e5ced80f77977fe061ff59936ca2f207753c6231ed947b4c6e1bf1`\, `b6a72dd521e406ca36965c5595f515f87526890cae352bd2c182f6745e475f44` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `fe2cd3ff68ca9312b54f13fee99190ec71c35897ae03ddcb081e96fa21954008` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `0ac20eeca7626f7b9e32f97dbd8c124fca24a578731e39fd442d20ec9378b69d` | none |
| c5 | `authorization_check` | 95 | `0ac20eeca7626f7b9e32f97dbd8c124fca24a578731e39fd442d20ec9378b69d` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `bdca38db3e4a2b63a594e96013776340dcdd340d6f090791d9c25871b80c2b13` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb` |
| c8 | `call` | 3 | `3b627f0f8866056a9e7c28b6371dec902b8a435a2c01a731b61b6a60bef49166` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d`\, `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181`\, `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89`\, `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1`\, `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea`\, `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae`\, `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141`\, `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7`\, `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc`\, `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a`\, `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de`\, `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7`\, `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15`\, `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264`\, `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7`\, `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f`\, `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298`\, `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36`\, `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75`\, `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c10 | `call` | 7 | `fe2cd3ff68ca9312b54f13fee99190ec71c35897ae03ddcb081e96fa21954008` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214` |
| c11 | `plan` | 95 | `0ac20eeca7626f7b9e32f97dbd8c124fca24a578731e39fd442d20ec9378b69d` | none |
| c12 | `call` | 7 | `fe2cd3ff68ca9312b54f13fee99190ec71c35897ae03ddcb081e96fa21954008` | `3880018daae212c21d2d52f2521b93c0ae42943cf968a9f4fce96b3736375214`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254` |
| c14 | `call` | 10 | `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2` | `dfb2c051df12856e9ad6291d052ce3f61607f3b3b36e59e38e5a0498b5b4f70d`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e` | `2a3143763fc17ead5f08f850913525842bf8b17d6fe44624dfd737c5aebe3eb4`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141` | `ea45f78ff98b1490ac1440082782805b2004ae6e764f6f0928cd71aeeb532254`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141`\, `4bb178b27d58f4b737fc4305bfb33ff33da3f1f58b246c89dae3f8651c960f85` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d`\, `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7`\, `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d` |
| c19 | `call` | 12 | `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d` | `dfea1cd29c522279b83d80e00063dcd2bb7df0cd20771c6bbe4cf9c4e8c410fe`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7` | `7d848a633a277b1f3cdd0f5a27971e301b04c3865f44921afef78456fadd1dd3`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc` | `d40021eaf5958514680703d3a2237a1ec8d6b03a430dc29ef903379d66698f5d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d`\, `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7`\, `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc`\, `e3275adf3d11f56552c55a2d074356c79c0ed39b3c466acd8ffe541c874406f6` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181`\, `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a`\, `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9` |
| c24 | `call` | 14 | `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181` | `4f81cc48d20f061678abc0f3a83867a6e92c671af57630a01288e3bca3ee3bf6`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a` | `05054b0a38492a31f50974fdecd431d56e3ecc56948531bfb536ec93ecd31c65`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de` | `d6d8912226bd87330252357d8bce940cf9ffcd2692a0c6e5d5f0464c8319bfb9`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181`\, `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a`\, `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de`\, `f82c434bda470656c0b2a9add3d1bfb3aa4d0874ee38a415ca0338c55bce1662` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89`\, `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7`\, `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680` |
| c29 | `call` | 16 | `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89` | `b2cba30155481e6f31b11f583d53c15a9fe4d47cb19fdae161f070192ff4e099`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7` | `8194740bc817710345c1418289d92b5d8eb5d2be9065b64a3c3a6c3fa42915b6`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15` | `cf3a37b3cc744943b72198fd18acd5beb1741eaecc147448c867e7185204c680`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89`\, `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7`\, `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15`\, `6a01f8abc883dcc335b9998a94fedf5a8a083d664d5b4c4364554f6b1f2a19f0` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1`\, `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264`\, `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67` |
| c34 | `call` | 18 | `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1` | `322fc899105b78daf736e1f023b9da8baa70ba19aaf2a556e40962f49f884d22`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264` | `700c5d62ecdd2a217710820c14c3f9dd05738fb21a8d9f3bfb2fa292f8edc956`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7` | `157e98dc1392fb770ae19f3a6af4549a42752cdc44b3c14822bdb1399a84ca67`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1`\, `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264`\, `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7`\, `911d01629fdda9e3143e129a07d8c175074ef86ddf7fe0e19f6ea413827c7233` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7` |
| c39 | `call` | 20 | `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534` | `c09730bc0650458507f17eb8d0996aa0e34fe36c65de36cf29e9c46e20da510f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46` | `65d5445f6543bfa48b5872801a2716202af8a9342bd0a63f6e7768a648594cb9`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f` | `440aa28365283c10291b01895fa036eac36415e91961e1c0331aebd64bc274f7`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f`\, `bdb5b1f62953ddec0089380311c1d31596d99ba9db754f8e2bfe232295d17eae` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea`\, `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298`\, `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e` |
| c44 | `call` | 22 | `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea` | `58e6883188d44b41642cd6d060c048c46085e2d3df71238df1531422cd155cc2`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298` | `632eeb731598f4d8ab2193d5c6a977aa4f0e623babaec0a3e5bd4e8fc287d659`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36` | `31c304f899132e19eb503a41fc025470b09e7812d6c36687782256e10f91f13e`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea`\, `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298`\, `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36`\, `cf152764c3e5ced80f77977fe061ff59936ca2f207753c6231ed947b4c6e1bf1` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae`\, `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75`\, `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e` |
| c49 | `call` | 24 | `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae` | `40b3699768efbe8e4e082a78d94c70545a62250b58c421f7bf5c60250fc699db`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75` | `5ae483cc89b8da345566d6d5510269bdde3fb2200de29409c30f488869391f0a`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354` | `2583e26c7e2eea89c840030fb0c8a258c0832a779b6e24d4cd986ffbffb96e9e`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae`\, `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75`\, `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354`\, `b6a72dd521e406ca36965c5595f515f87526890cae352bd2c182f6745e475f44` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f`\, `89b647ded5533085c2c440bda0b9463c08cd804b87068092fa181fa14737347d` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141`\, `20c1038dbfb2cbf3207c62785593ee95cfa8eaa74e97c7308de417b1dabe5731` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `3b627f0f8866056a9e7c28b6371dec902b8a435a2c01a731b61b6a60bef49166`\, `32a8596258a4eed0694b6cfda8d0ba9bdc857ad4393274929f7ac4701db4b875` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c56 | `joust_verdict` | 5\, 70 | `bdca38db3e4a2b63a594e96013776340dcdd340d6f090791d9c25871b80c2b13`\, `6768ea50fa8b7f73b359e511f896bc3ffa30358082ff1861ef4f9518808dd83e` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c57 | `joust_verdict` | 7\, 71 | `fe2cd3ff68ca9312b54f13fee99190ec71c35897ae03ddcb081e96fa21954008`\, `d99676b72033deb7a51aa18f1b272d9bc02ecf746c48a7114a5da54523697a0a` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c58 | `joust_verdict` | 10\, 72 | `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `f2d0208ce3b16bd9a4a8da04b48332505eab6bf5aa124e201aa298670bc63e11` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c59 | `joust_verdict` | 12\, 73 | `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d`\, `0b070b987f3da8c65182e4a4056d218eb916328c34642c4854e83ae35347c473` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c60 | `joust_verdict` | 14\, 74 | `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181`\, `cbfee09fe2c216594b5d73d264974eeec0adc7676d0b453434b2cafb26bd57fe` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c61 | `joust_verdict` | 16\, 75 | `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89`\, `0efaa3f590ae5704e9e91bcee2cdc30fc9d1cd3e6195fd3f755c1929c5eb47c7` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c62 | `joust_verdict` | 18\, 76 | `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1`\, `194ab64f9009ce19cb6d3867e70443a84cef61faacac3a62f41f360273b4d1ab` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c63 | `joust_verdict` | 20\, 77 | `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `cc70c352a8a64aa4cd09658b0df46d0361155e6e58ae237f5a9a6541ae8a06b8` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c64 | `joust_verdict` | 22\, 78 | `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea`\, `220a8a399d308eff1f7e647243f8cb84d1bc93a6cca0467e316cfef1d2e8d2d6` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c65 | `joust_verdict` | 24\, 79 | `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae`\, `0e23468ed341460dcfb8ed181dbc059d9cae040eb01e44088f74ea02e12ce5d0` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c66 | `joust_verdict` | 27\, 80 | `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c8d788d053b8e0575155c4ec1bba7d27cee2cc27064d3cd96721213e33274e8d` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c67 | `joust_verdict` | 29\, 81 | `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141`\, `84503403a03da04a2832f1de854be4194485e40a9e7c76c8580f8be4ec56115b` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c68 | `joust_verdict` | 31\, 82 | `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7`\, `a9aefdad1383ce1ce277c4e88c83028fe8e379f5c8980f66a2f3aa35874bd8e7` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c69 | `joust_verdict` | 33\, 83 | `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc`\, `d7261257f2a11e299d884a0925abdc7c601e3bb3401acb40bb60a92a46e136ce` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c70 | `joust_verdict` | 35\, 84 | `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a`\, `d2304699ea862d3e836ed4ccca16efb1fb70b55c38070018365c357348180f6f` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c71 | `joust_verdict` | 37\, 85 | `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de`\, `8c054402b97bd67774e9ffeccb778815d55245492533c0203df48442eb648be8` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c72 | `joust_verdict` | 39\, 86 | `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7`\, `9f02e3f95b42119045980ad41ef9894a2f4c177cf3b9e93f1a5cc279241ceaa8` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c73 | `joust_verdict` | 41\, 87 | `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15`\, `7cefb4c12065d47179bd5e0916d18885dde9c0b9b50754ab91f502ace7a2bc64` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c74 | `joust_verdict` | 43\, 88 | `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264`\, `7117e1c630962e97cd8de4cc0742a880198c22ec007b38a0971aef7f36524a04` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c75 | `joust_verdict` | 45\, 89 | `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7`\, `00024fa5131ea1534786c779dd84def84c9c607b00a8665489139cf159064c66` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c76 | `joust_verdict` | 47\, 90 | `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `61af9277ae7cf77304544c9f1adbf7a6e23b3f85ed2c6ce8e7cb990f2e0eefb3` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c77 | `joust_verdict` | 49\, 91 | `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f`\, `ea7813e5c6a9ac65230ca212d401a66b1330aad1d2cc9e6b03ae6e123bd21342` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c78 | `joust_verdict` | 51\, 92 | `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298`\, `7bfd53750fbf96757d8414599905bf00ec03ceee12c2b87d258ef03a257d1da4` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c79 | `joust_verdict` | 53\, 93 | `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36`\, `b73d69e4e9e92237ba05d073944cb802ff2e8e031cb66d832b0e751638b45217` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c80 | `joust_verdict` | 55\, 94 | `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75`\, `7a69fbcd750282124d754586e6586b0f4081d4cbf282ab63c323d21c2202caa9` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c81 | `joust_verdict` | 57\, 95 | `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354`\, `0ac20eeca7626f7b9e32f97dbd8c124fca24a578731e39fd442d20ec9378b69d` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `3b627f0f8866056a9e7c28b6371dec902b8a435a2c01a731b61b6a60bef49166`\, `bdca38db3e4a2b63a594e96013776340dcdd340d6f090791d9c25871b80c2b13`\, `fe2cd3ff68ca9312b54f13fee99190ec71c35897ae03ddcb081e96fa21954008`\, `6676374a06ad7b418a550b0f4e595e10690e659b854dff25226617efe77840b2`\, `b84c77b65789061179970127f9aa66d4ccff701b4b87927f0de57e0056ce135d`\, `752efc4343a89bfb34b07ed66fa44d71ca5cadb50aed95ae2b22ccd7bc46a181`\, `60b0538acec726555efdf865bc02383e8891d96bc6ae55e9f9c259ac884b2b89`\, `b91a18b90f69e0dc7cebd5b3e2ae8aa354f8c69d0ad2a472870c9d872e242ee1`\, `5debc36b380711d71a9ba28b411729beb0360c47a28f1335a04e3bf04a9f9534`\, `c324e44a71514a26046673f41549e3ee03181fe82d3c98f7c06d516863251eea`\, `3b338355f3f37d8537261e28e73d13e01c08491da3c135ae28718de57969f0ae`\, `12bbd5537136676e4afc56cf539aa58d8f5b55f4e7ef337f274cc3d54cbe812e`\, `c2bdf0fdd3618453d149a6890bfd678fb56c8494ca76bf5333fbc8565639c141`\, `4dd403eedb28b80d47750bb48d85a53e08dadbe1a7c084e995836c8cedaae7d7`\, `e2b2e970e75e2c23a025a8c3ed1625748dd2e86ae40b5c3ba9763544568059bc`\, `d4ec8531c23f4b97798b895c549b7bd4b5a9d4418fdb6293891aecc008bc6c2a`\, `718c13f6315399416c7506ff156ef483870c58bf5d19febf1729ee483d8bf3de`\, `84781a5094ec0730e413519c1b442cae633556d4f125a30aef123f839ffe65a7`\, `10dbc4b290db3bb847779e33adfbde19211ef6c950261144b9cb5c69c2d46b15`\, `68f295f400dda9bd401ee5a21d2d869b0c253cd9b51ad57e460366895b552264`\, `0ab5a4f5650a24ae5524af85e5dc726ccbeba949a2aa9c8664c846f4ec51baf7`\, `5e1a0186814eced1785024659bc51de6bec18fb007e58e42f3b398fbff248a46`\, `27b14be1881f8411b6b3e0e5f4fb1d7e23b392ab3a87426921ae37b1b3b2293f`\, `3f0ee305c9dfbe987851e1d98d6ea8ddc2d134cfc0f9946a42ab3420f8f6a298`\, `718a36dd14c127bae760a3875e68644a2c220066f1fc6e88deb4236731a87a36`\, `b11a88f8880ae9a321e19bbb55939c9c603f08243e658523d5a0345c242f5b75`\, `e973004ad1d980df11da899aec0172c0b361fd7dbb78c41a2f998196b6d8b354`\, `32a8596258a4eed0694b6cfda8d0ba9bdc857ad4393274929f7ac4701db4b875`\, `6768ea50fa8b7f73b359e511f896bc3ffa30358082ff1861ef4f9518808dd83e`\, `d99676b72033deb7a51aa18f1b272d9bc02ecf746c48a7114a5da54523697a0a`\, `f2d0208ce3b16bd9a4a8da04b48332505eab6bf5aa124e201aa298670bc63e11`\, `0b070b987f3da8c65182e4a4056d218eb916328c34642c4854e83ae35347c473`\, `cbfee09fe2c216594b5d73d264974eeec0adc7676d0b453434b2cafb26bd57fe`\, `0efaa3f590ae5704e9e91bcee2cdc30fc9d1cd3e6195fd3f755c1929c5eb47c7`\, `194ab64f9009ce19cb6d3867e70443a84cef61faacac3a62f41f360273b4d1ab`\, `cc70c352a8a64aa4cd09658b0df46d0361155e6e58ae237f5a9a6541ae8a06b8`\, `220a8a399d308eff1f7e647243f8cb84d1bc93a6cca0467e316cfef1d2e8d2d6`\, `0e23468ed341460dcfb8ed181dbc059d9cae040eb01e44088f74ea02e12ce5d0`\, `c8d788d053b8e0575155c4ec1bba7d27cee2cc27064d3cd96721213e33274e8d`\, `84503403a03da04a2832f1de854be4194485e40a9e7c76c8580f8be4ec56115b`\, `a9aefdad1383ce1ce277c4e88c83028fe8e379f5c8980f66a2f3aa35874bd8e7`\, `d7261257f2a11e299d884a0925abdc7c601e3bb3401acb40bb60a92a46e136ce`\, `d2304699ea862d3e836ed4ccca16efb1fb70b55c38070018365c357348180f6f`\, `8c054402b97bd67774e9ffeccb778815d55245492533c0203df48442eb648be8`\, `9f02e3f95b42119045980ad41ef9894a2f4c177cf3b9e93f1a5cc279241ceaa8`\, `7cefb4c12065d47179bd5e0916d18885dde9c0b9b50754ab91f502ace7a2bc64`\, `7117e1c630962e97cd8de4cc0742a880198c22ec007b38a0971aef7f36524a04`\, `00024fa5131ea1534786c779dd84def84c9c607b00a8665489139cf159064c66`\, `61af9277ae7cf77304544c9f1adbf7a6e23b3f85ed2c6ce8e7cb990f2e0eefb3`\, `ea7813e5c6a9ac65230ca212d401a66b1330aad1d2cc9e6b03ae6e123bd21342`\, `7bfd53750fbf96757d8414599905bf00ec03ceee12c2b87d258ef03a257d1da4`\, `b73d69e4e9e92237ba05d073944cb802ff2e8e031cb66d832b0e751638b45217`\, `7a69fbcd750282124d754586e6586b0f4081d4cbf282ab63c323d21c2202caa9`\, `0ac20eeca7626f7b9e32f97dbd8c124fca24a578731e39fd442d20ec9378b69d` | `86b442dffa8af9fa143a5006ce0d365aa51e4496f815ef5db98dd9eac26ee25c` |
| c83 | `call` | 3 | `3b627f0f8866056a9e7c28b6371dec902b8a435a2c01a731b61b6a60bef49166` | `916aa3223da832cab9c3180dc4c1fdc23718bbca18c84238b3a71032d0e84fbb`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c84 | `call` | 5 | `bdca38db3e4a2b63a594e96013776340dcdd340d6f090791d9c25871b80c2b13` | `ff6eb5021e360ad64a72fe364ba37ef98d94690a08ae7cd226fcd31f49124cdb`\, `977058b11dec36c3db1fa69ae229b537756765bd82063e9c755fdd9360748226` |
