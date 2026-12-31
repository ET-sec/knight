# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/15`\.

As of audit chain entry 95\, hash `12193ee11bdd6f10a0333befc967a6129cbf309de289b84a0606fcd17104bab3`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `1f4b2cb0396e2861fbaa2114ab50a14d00ebd5c3145795fb9ce4f833eba4dc5e`\, scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\.

## 1\. Summary

```tester-prose
This is a recorded demo. The engagement is a replay of recorded lab tool output on a fake container backend: one web application in the lab was scanned with nmap, naabu and a passive baseline, and both the missing content security policy header and the cross-domain misconfiguration were replayed and verified. No tool ran while this report was made. The demo's evidence key is made from a public seed, so anyone can open the sealed demo evidence: the sealing shows the format and keeps nothing confidential. In section 5, Detection results, the sensor alerts in this demo are hand-written sample data, and its Joust verdicts were recorded when the bundle was built; nothing was judged in this run.
```

- Finished calls\: 27\, on 1 target\. Of the 3 that looked for something\, 2 were answered in full\, 0 in part and 0 not at all\, and 1 left no count of answers\. <!--claim:c1-->
- Verified findings\: 10\. <!--claim:c2-->
- Candidate findings Knight\'s verifier has not confirmed\: 5\. <!--claim:c3-->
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

Only findings Knight\'s verifier confirmed appear here\, and each names its proof\: a replay by a second tool\, a callback to Knight\'s own listener\, or the repeated reads of the call that found it\.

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.711000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

```tester-prose
Why it matters: This is an icon that anybody may see, so letting every website read it does no harm by itself. It is worth fixing because the start page gives the same permission.
How to fix it: Allow other websites to read a reply only where one of them needs it, and leave the header off everywhere else.
```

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

```tester-prose
Why it matters: A style sheet holds no secret. The permission is still wider than it has to be, and a setting made for harmless files is soon used for one that matters.
How to fix it: Give the permission to the addresses that need it, one by one, and not to the whole server.
```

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

```tester-prose
Why it matters: This file is meant for everybody, so nothing leaks here. It shows that the permission is sent without anyone asking who needs it.
How to fix it: Take the permission off at the server, and add it back only where another website must read the reply.
```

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

```tester-prose
Why it matters: The header is missing when this file is opened too. A file opened straight in a browser is a page of its own, so the rule has to come with it.
How to fix it: Send the header with the files the server hands out, not with the application's pages alone.
```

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

```tester-prose
Why it matters: Few people ever open this address, and the header is missing here as on the start page. That points to a setting of the whole server, not to a slip on one page.
How to fix it: Set the header once, in the web server or the framework, so that every reply carries it.
```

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

```tester-prose
Why it matters: The same gap on another file. If a file with a script in it ever lands here, nothing tells the browser to refuse the script.
How to fix it: Send a policy for this folder that allows no script at all, since a file made for download needs none.
```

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

```tester-prose
Why it matters: The folder's own page lacks the header as well. A page that is easily forgotten should not be the one with the weakest rules.
How to fix it: Send the header here too, with no script allowed. Then ask whether this folder has to be open to visitors at all.
```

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

```tester-prose
Why it matters: A site map is meant to be read, so the risk at this address is small. The same header on a reply with personal data would let any website a user visits read it.
How to fix it: Decide for each kind of reply who may read it. Where no other website has to, send no such header.
```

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

```tester-prose
Why it matters: Any website a person visits may read what this application answers here. The start page holds nothing personal. The danger is an application that trusts everybody inside its own network, because the visitor's browser is inside it too.
How to fix it: Take the header off, or name the few websites that need it instead of allowing all of them.
```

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

- Not fully tested\: target `juice-shop.lab.test`\, lane `web`\, tool `zap`\, profile `baseline`\, 1 call on port 3000\: no sound count of the checks that got an answer is on record\, so what did not match is not shown absent\. <!--claim:c10-->

```tester-prose
Area: Anything outside the bundled lab
Reason: The demo replays one recorded engagement of the bundled lab and reaches no other system.
```

```tester-prose
Area: Detection by a real sensor
Reason: No sensor watched the lab. The Joust section rests on hand-written sample alerts and on verdicts recorded when the bundle was built, so it shows the format of a detection score and measures nothing.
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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `b7c4d41121541d5bc30d214932318e66f7b9b109cb1ff3da08ced49f2033867e`\, `e7a245b53ed70e47bf8aa515764f97f72a4a004622905e976513ddc408638dd4`\, `3daaa25a7705bdda4ca67d75ade9adf5b01cb600962f295fe0af535b55fede60`\, `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a`\, `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37`\, `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82`\, `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368`\, `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a`\, `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a`\, `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0`\, `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e`\, `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207`\, `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3`\, `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26`\, `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131`\, `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6`\, `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d`\, `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6`\, `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e`\, `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f`\, `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7`\, `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64`\, `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `3daaa25a7705bdda4ca67d75ade9adf5b01cb600962f295fe0af535b55fede60`\, `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a`\, `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37`\, `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82`\, `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368`\, `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a`\, `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a`\, `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0`\, `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e`\, `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207`\, `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3`\, `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26`\, `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131`\, `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6`\, `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d`\, `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6`\, `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e`\, `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f`\, `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7`\, `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64`\, `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009`\, `1315de9f9016a8a1a68d6a90ff6f057b9cc9955794af6098c05df3391f8cbb37`\, `90d2b9b0445caf9b48b1dea495caa153800cd123411fdf89bb86777395802176`\, `e654b628bc6aaeaa94b014c294f5d4322beefb65d6aef0d28d04a8b7693b4061`\, `d44f1568947eba114165435ddf55479c8d98f74dcc8ec4e899abc8a226d834ee`\, `9eaa9bee2cb22a2e46c151ca15e55b4d66a7b7a28831e3de87cf87888d548d0a`\, `0ca4697180aff085264c712501d6bfa29cfe21447034fd012b99f682228feedf`\, `63b0415bb26b1fb19459d757fef9e69b0ed8633bbeb0b7cb197a83cbc4bfe992`\, `e1f86434461b221fd2a8be1ae9417ecc09a76a365fca6e2c73c93749683737d8`\, `0d4982b6a9673cbdc6a401e74e708b619dd7e731232aa34eabf95bb51f9cb913`\, `0eaecd748a3e42cff744c4350a36c8c4bbc6c741449cdd99938ca1637fa7ed52` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `3daaa25a7705bdda4ca67d75ade9adf5b01cb600962f295fe0af535b55fede60` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `12193ee11bdd6f10a0333befc967a6129cbf309de289b84a0606fcd17104bab3` | none |
| c5 | `authorization_check` | 95 | `12193ee11bdd6f10a0333befc967a6129cbf309de289b84a0606fcd17104bab3` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `e7a245b53ed70e47bf8aa515764f97f72a4a004622905e976513ddc408638dd4` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc` |
| c8 | `call` | 3 | `b7c4d41121541d5bc30d214932318e66f7b9b109cb1ff3da08ced49f2033867e` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a`\, `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37`\, `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82`\, `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368`\, `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a`\, `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a`\, `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0`\, `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e`\, `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207`\, `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3`\, `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26`\, `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131`\, `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6`\, `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d`\, `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6`\, `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e`\, `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f`\, `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7`\, `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64`\, `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `3daaa25a7705bdda4ca67d75ade9adf5b01cb600962f295fe0af535b55fede60` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9` |
| c11 | `plan` | 95 | `12193ee11bdd6f10a0333befc967a6129cbf309de289b84a0606fcd17104bab3` | none |
| c12 | `call` | 7 | `3daaa25a7705bdda4ca67d75ade9adf5b01cb600962f295fe0af535b55fede60` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c13 | `call` | 10\, 27\, 29 | `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f` |
| c14 | `call` | 10 | `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c15 | `call` | 27 | `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12` | `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c16 | `call` | 29 | `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0` | `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0`\, `1315de9f9016a8a1a68d6a90ff6f057b9cc9955794af6098c05df3391f8cbb37` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c18 | `call` | 12\, 31\, 33 | `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a`\, `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e`\, `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709` |
| c19 | `call` | 12 | `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a` | `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c20 | `call` | 31 | `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e` | `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c21 | `call` | 33 | `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207` | `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a`\, `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e`\, `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207`\, `e654b628bc6aaeaa94b014c294f5d4322beefb65d6aef0d28d04a8b7693b4061` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c23 | `call` | 14\, 35\, 37 | `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37`\, `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3`\, `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426` |
| c24 | `call` | 14 | `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37` | `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c25 | `call` | 35 | `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3` | `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c26 | `call` | 37 | `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26` | `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37`\, `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3`\, `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26`\, `d44f1568947eba114165435ddf55479c8d98f74dcc8ec4e899abc8a226d834ee` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c28 | `call` | 16\, 39\, 41 | `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82`\, `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131`\, `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255` |
| c29 | `call` | 16 | `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82` | `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c30 | `call` | 39 | `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131` | `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c31 | `call` | 41 | `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6` | `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82`\, `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131`\, `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6`\, `9eaa9bee2cb22a2e46c151ca15e55b4d66a7b7a28831e3de87cf87888d548d0a` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c33 | `call` | 18\, 43\, 45 | `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368`\, `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d`\, `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8` |
| c34 | `call` | 18 | `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368` | `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c35 | `call` | 43 | `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d` | `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c36 | `call` | 45 | `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6` | `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368`\, `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d`\, `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6`\, `0ca4697180aff085264c712501d6bfa29cfe21447034fd012b99f682228feedf` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c38 | `call` | 20\, 47\, 49 | `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f` |
| c39 | `call` | 20 | `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277` | `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c40 | `call` | 47 | `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c` | `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c41 | `call` | 49 | `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e` | `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e`\, `63b0415bb26b1fb19459d757fef9e69b0ed8633bbeb0b7cb197a83cbc4bfe992` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c43 | `call` | 22\, 51\, 53 | `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a`\, `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f`\, `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd` |
| c44 | `call` | 22 | `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a` | `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c45 | `call` | 51 | `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f` | `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c46 | `call` | 53 | `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7` | `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a`\, `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f`\, `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7`\, `0d4982b6a9673cbdc6a401e74e708b619dd7e731232aa34eabf95bb51f9cb913` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c48 | `call` | 24\, 55\, 57 | `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a`\, `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64`\, `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c49 | `call` | 24 | `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a` | `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c50 | `call` | 55 | `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64` | `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c51 | `call` | 57 | `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009` | `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c`\, `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a`\, `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64`\, `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009`\, `0eaecd748a3e42cff744c4350a36c8c4bbc6c741449cdd99938ca1637fa7ed52` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e`\, `e1f86434461b221fd2a8be1ae9417ecc09a76a365fca6e2c73c93749683737d8` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0`\, `90d2b9b0445caf9b48b1dea495caa153800cd123411fdf89bb86777395802176` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `b7c4d41121541d5bc30d214932318e66f7b9b109cb1ff3da08ced49f2033867e`\, `afae4c458f8b5a93cac16788f53d4912a47765607a3e6fc2df99bc40d96dcdd2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `e7a245b53ed70e47bf8aa515764f97f72a4a004622905e976513ddc408638dd4`\, `df8ca7a76e3b2d069ed1518be48f283cf720f35b6b41f0875895486ac42c50a3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `3daaa25a7705bdda4ca67d75ade9adf5b01cb600962f295fe0af535b55fede60`\, `2b56e67775b65adf27778d2192a4682b7bf5a70c8e0eef6f92cd9d469026d308` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `d30da339c19079eef515930987d7b09a285be0156db0ef6cca6f923a09ec8b4f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a`\, `b8e1842ef863ba72abf16781848a9cd363882ed666d6bfb604c7037f51f41c79` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37`\, `da95dd2b94d9b300fd639163935902354676b13297a3a5a0c37081dbd2c9cf5c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82`\, `3241d252d99a72f931fc6221e79cb5acd3dd3e7be1e3ccd0afee5db99f81cf75` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368`\, `f631dcfe9e2a860b457972574890ee960659addd4b2a29e77d738543fc8cbbd5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `e9dd8a7a1c72c055e8caa358c817f39f6660fbccd3c2f083bccad4c08c4209a3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a`\, `51bfe709e9719af4b3cce8ef1aa09a92b54174a624e5cbcee2de886f128c1b7a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a`\, `ac68ad138649380a925fe2ef736864c25a82180a8bcd66229df2a48cefdc9f0e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `23125d2af57c8cbcb80cd07fc850cecaaed5f6a64e22f2684fdf4cb573fc2872` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0`\, `97c59571d1937a45de62db97f5421259444625e850aca66de50c2c2bb44e39bd` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e`\, `10609828c69330d20eedb9e9b32500a78279b9a8a5325e17f087e68e4f2e52c0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207`\, `7fd4bdd21aeaf17d9b85b9a69e33ce16959f7f5465f868999d9d1adbf72cbc32` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3`\, `a84c3f0a6e11e237c9c7353386b5b3cc96581ff2991b76923ac7129a38e55cd2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26`\, `42c79769d3a3ce724363ffeca207c3112cc19308e7f7b028b729a2181220a4ab` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131`\, `af1bb339c963c91dd3a8d4304e07bf5204db785cbae875949816ddbeb6852cf9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6`\, `3fcc11935bf58fef20878b74e2e129abbfb2b467d14d62fe2ec90c93625b0071` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d`\, `e73c808442c509e7d062fe810186b540deb6fc2251c4d06e0c7eb2eab395ff31` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6`\, `bd1b66f3280d5dbd10addd249063959ed471c494a9e241202bfd6747fb92dfad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `55896497277ca21fa0bb4f302aef2b35681d2e66774fef9156dadb7f4dac6392` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e`\, `68b6c26bacd20ab8393231421ea3a9f29278adc75a4f7f90a44d28e979023487` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f`\, `aa844a401fb00d3d92d615bc0b71f4a52cfd58fbe9a2d8a058655930457a2a99` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7`\, `af130f875e386eba2ed9ee5d1d09756faa1536dbd8854d0c9d8a6350c438910c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64`\, `3b39432cef3ab62348d2bf5710725b851ea4f5abcc7bfb67a337cd9451d2ef73` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009`\, `12193ee11bdd6f10a0333befc967a6129cbf309de289b84a0606fcd17104bab3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `b7c4d41121541d5bc30d214932318e66f7b9b109cb1ff3da08ced49f2033867e`\, `e7a245b53ed70e47bf8aa515764f97f72a4a004622905e976513ddc408638dd4`\, `3daaa25a7705bdda4ca67d75ade9adf5b01cb600962f295fe0af535b55fede60`\, `c11e3986cf94ebc896ad06af51f34480b888a9afb6fd51463f86a099d7146aa0`\, `9c83138f1e0d664b68a4e0c52869291356887601bb584e50c84b93d94fd4c92a`\, `11f3866a165de37504fa391558186e0c8235a70c9eb432ef6d0e4c094bfe0d37`\, `50e9505024162d07cdbf0e8df2e3ba34f26b3a283a2ce3735404793d85f7bc82`\, `b13fc131f691672df79b3bc42ab6e3ec8e1a3f478eadce8fc5969cb736374368`\, `e6bc398fc8b66ecd3e0ce9eb289d1a1607cedc4258b28ce70bb78f23d30e3277`\, `3adb80395a3c4da202f2b46992d71803be6965212e2667f9bfe35f27041d014a`\, `3c45984f44df0de7d48d34138026ffb202b09eb6406693c4e28d42e6288bad2a`\, `7440dfff498b87bf57014540c0205bd28bc04fbd7a6208e4ec93cce923c6ef12`\, `4b86a3b94eceac20d438496d18d84fca0425dfcff4af8fca1dfa16a881b118e0`\, `9e57f4ee5bc5f7cced68753830520f04c0b489fe64f7c79aa533090be686e13e`\, `26d0092a1d91aa38b16ab7d38848093afde52994644562d23298e7b1226eb207`\, `90364d12efff06daa475753bd2b9978fe8174d2052329e1eb2e38330a31df0b3`\, `f766bcd270bfa5d8c6253a384b88e3d49643e1cc6a1c3fbab40cf4ae21c9be26`\, `f36357bf3e39498b224f456da41519a9b9cc8a5845352e7469ac18171df0c131`\, `f7b35cf8c32e07315b63ef1b753b15d1d852d896e56e669f2323ea37be7de5f6`\, `224a4c200c5a130f18532b1d4f3b9e5cb77ecf816e50aae7aaeecb32f017880d`\, `018785cce1bc652da8bb54901971eca49941c94347e8b0a44512ebf0a30451f6`\, `503ee11efe78f4b0f97505bfaefd125e45e91d22c2326144be7d25d717f2e39c`\, `da4c6457a8f4626b7ba7d12e29018051c3e9dbad882cd89e5b4cc1627272727e`\, `fb24a021ea98d0bb17e875be28713ac50641007158847fa98fe5e1f31232c93f`\, `10cc5586c3b67acff935b9f1b1e4d9d9570ae2b7e78c8ae08ea9fa310f2808e7`\, `50062536eee7bbd3aa25ddeed143c41ea2c5124de20d1abdc1ffc185a1f8ab64`\, `c3a10ab2039ad1c5d6834fc3ce72f2d138db9adaec19323c11cfaa7bd207a009`\, `afae4c458f8b5a93cac16788f53d4912a47765607a3e6fc2df99bc40d96dcdd2`\, `df8ca7a76e3b2d069ed1518be48f283cf720f35b6b41f0875895486ac42c50a3`\, `2b56e67775b65adf27778d2192a4682b7bf5a70c8e0eef6f92cd9d469026d308`\, `d30da339c19079eef515930987d7b09a285be0156db0ef6cca6f923a09ec8b4f`\, `b8e1842ef863ba72abf16781848a9cd363882ed666d6bfb604c7037f51f41c79`\, `da95dd2b94d9b300fd639163935902354676b13297a3a5a0c37081dbd2c9cf5c`\, `3241d252d99a72f931fc6221e79cb5acd3dd3e7be1e3ccd0afee5db99f81cf75`\, `f631dcfe9e2a860b457972574890ee960659addd4b2a29e77d738543fc8cbbd5`\, `e9dd8a7a1c72c055e8caa358c817f39f6660fbccd3c2f083bccad4c08c4209a3`\, `51bfe709e9719af4b3cce8ef1aa09a92b54174a624e5cbcee2de886f128c1b7a`\, `ac68ad138649380a925fe2ef736864c25a82180a8bcd66229df2a48cefdc9f0e`\, `23125d2af57c8cbcb80cd07fc850cecaaed5f6a64e22f2684fdf4cb573fc2872`\, `97c59571d1937a45de62db97f5421259444625e850aca66de50c2c2bb44e39bd`\, `10609828c69330d20eedb9e9b32500a78279b9a8a5325e17f087e68e4f2e52c0`\, `7fd4bdd21aeaf17d9b85b9a69e33ce16959f7f5465f868999d9d1adbf72cbc32`\, `a84c3f0a6e11e237c9c7353386b5b3cc96581ff2991b76923ac7129a38e55cd2`\, `42c79769d3a3ce724363ffeca207c3112cc19308e7f7b028b729a2181220a4ab`\, `af1bb339c963c91dd3a8d4304e07bf5204db785cbae875949816ddbeb6852cf9`\, `3fcc11935bf58fef20878b74e2e129abbfb2b467d14d62fe2ec90c93625b0071`\, `e73c808442c509e7d062fe810186b540deb6fc2251c4d06e0c7eb2eab395ff31`\, `bd1b66f3280d5dbd10addd249063959ed471c494a9e241202bfd6747fb92dfad`\, `55896497277ca21fa0bb4f302aef2b35681d2e66774fef9156dadb7f4dac6392`\, `68b6c26bacd20ab8393231421ea3a9f29278adc75a4f7f90a44d28e979023487`\, `aa844a401fb00d3d92d615bc0b71f4a52cfd58fbe9a2d8a058655930457a2a99`\, `af130f875e386eba2ed9ee5d1d09756faa1536dbd8854d0c9d8a6350c438910c`\, `3b39432cef3ab62348d2bf5710725b851ea4f5abcc7bfb67a337cd9451d2ef73`\, `12193ee11bdd6f10a0333befc967a6129cbf309de289b84a0606fcd17104bab3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `12193ee11bdd6f10a0333befc967a6129cbf309de289b84a0606fcd17104bab3` | none |
| c84 | `call` | 3 | `b7c4d41121541d5bc30d214932318e66f7b9b109cb1ff3da08ced49f2033867e` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `11ea56b4c52ab66ce4e66a5ae401d36fda7ea8c1ae3424a7743390190c619da5` |
| c85 | `call` | 5 | `e7a245b53ed70e47bf8aa515764f97f72a4a004622905e976513ddc408638dd4` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `340cd6626995bb4d71598299811b59f36c160d7c6083a2152310d9273c7d3584` |
