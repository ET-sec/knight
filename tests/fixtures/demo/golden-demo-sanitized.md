# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/4`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 95\, hash `407fb48f7c572065c4c5cd874fdc31aa3fc9db21bf4540afab392cdc9e31a8ca`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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

## 3\. Methodology

- Lane `scout`\, tool `naabu`\, profile (empty)\: 1 finished call\. <!--claim:c7-->
- Lane `scout`\, tool `nmap`\, profile (empty)\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `request`\: 24 finished calls\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Approval basis `none`\: 27 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-4027126afb2f35f6d27d51ab`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-3f33091233fa`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.659000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The lab application holds no real data, so the tester keeps the scanner's medium.
```

### Finding `F-df3d49a01a727bad12239476`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-7e6eef718b21`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.663000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-33b957005921535a7243fc50`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-1d76223f26f7`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.665000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ebd7ac923bab410e60b2a2c2`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b18f2db4b9c1`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.667000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-806f7736d81e45413c5141a7`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-5084f34ca6e5`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.669000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b94fcd1693f102ea409cf415`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b13bb2e94026`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.671000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5e35bb7ce59dbee33a90d471`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-f3c2bfc52acb`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.675000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f4fbdbcc6e7cfbd013c3eed8`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-fd0700223c13`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.677000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b37a1e6bb4301680184ad5b8`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b13bb2e94026`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.673000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f22720c926bbe7e215973a3b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-3f33091233fa`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.661000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

The Joust judged each step below against Falco alerts Knight read from a file\. Each verdict entry names that file by its SHA\-256\, which the evidence index gives\. An alert matches a step by its time and its two addresses\. A step is `alerted` when an alert that matched it is at or above the threshold the signed scope names\, `logged_silent` when every alert that matched it is below that threshold\, and `invisible` when no alert matched it\. Fidelity names how a step\'s traffic was made\, and each fidelity is counted apart\. This report holds no text an alert carried\.

- Run `s1`\, tool `nmap`\, profile (empty)\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `alerted`\, highest priority `Warning`\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1046`\, `T1595.001`\. <!--claim:c55-->
- Run `s2`\, tool `naabu`\, profile (empty)\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1046`\. <!--claim:c56-->
- Run `z1`\, tool `zap`\, profile `baseline`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `logged_silent`\, highest priority `Notice`\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\, `T1594`\. <!--claim:c57-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c58-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c59-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c60-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c61-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c62-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c63-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c64-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c65-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c66-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c67-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c68-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c69-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c70-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c71-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c72-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c73-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c74-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c75-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c76-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c77-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c78-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c79-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c80-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-5a0c49f74217`\, source address `A-b75ec97056b7`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c81-->
- Fidelity `tool_signature`\, 27 steps\: `alerted` 1\, `logged_silent` 1\, `invisible` 25\. <!--claim:c82-->
- Steps the Joust judges that no verdict entry names\: 0\. A call the Joust does not judge is not counted here\. <!--claim:c82-->

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-e400906ca7b1198ba8d7a54b`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-5e8b547bceb8`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-713eb166a82ba7b134bedd4f`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-b13bb2e94026`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-d463526455adfdab3fff57fe`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-0403397de48f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-35d8c32ebfb25e27e7e5e4be`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-1b27e892fab7`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-a99e8b1035946133b51307e9`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-3f33091233fa`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->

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
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b`\, `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `e0dba05dca8f95e79b41101792aa61ffdbc8df702b43ffe1d35a93429c9767b3`\, `eba2acb0fa57b18e00945bd87e6f5b178e190e27224288f1e1cb4b13f5c81f1a`\, `76780ca355474f86b833fd0654e9e2fb2e7c8ac205dce7a2ef1b55450e5ebae8`\, `955273e3229b768c13189bc01b0c00fd252f9da137d7b61df9622c614d6e8a6a`\, `c4c677cedefbb6d3eaf52251849507504c6723a0736684aeed175c4a94d9d63f`\, `bde48958d2cc184b1efc2faaa77f1490ebcfc38ccd51b8ff71c12a9a4a29999f`\, `d23d505c40f01a4297143d7bdff5dd5fbf48a937c0f3ca1668a068f7b916eb31`\, `57bada5573a1b7c02daa856131464eeea56d434fce0801635863e40dcd6ce0c8`\, `db229e391061932f9b5bf670e5a1d911e22793035dc22461d9927e0b0f51a032`\, `8fdedccc8b409d2ac12794566b258069a551baf0d5fcade34f1fff607d310ad0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `407fb48f7c572065c4c5cd874fdc31aa3fc9db21bf4540afab392cdc9e31a8ca` | none |
| c5 | `authorization_check` | 95 | `407fb48f7c572065c4c5cd874fdc31aa3fc9db21bf4540afab392cdc9e31a8ca` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `407fb48f7c572065c4c5cd874fdc31aa3fc9db21bf4540afab392cdc9e31a8ca` | none |
| c12 | `call` | 7 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `e0dba05dca8f95e79b41101792aa61ffdbc8df702b43ffe1d35a93429c9767b3` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `76780ca355474f86b833fd0654e9e2fb2e7c8ac205dce7a2ef1b55450e5ebae8` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `955273e3229b768c13189bc01b0c00fd252f9da137d7b61df9622c614d6e8a6a` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `c4c677cedefbb6d3eaf52251849507504c6723a0736684aeed175c4a94d9d63f` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `bde48958d2cc184b1efc2faaa77f1490ebcfc38ccd51b8ff71c12a9a4a29999f` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `d23d505c40f01a4297143d7bdff5dd5fbf48a937c0f3ca1668a068f7b916eb31` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `db229e391061932f9b5bf670e5a1d911e22793035dc22461d9927e0b0f51a032` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `8fdedccc8b409d2ac12794566b258069a551baf0d5fcade34f1fff607d310ad0` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `57bada5573a1b7c02daa856131464eeea56d434fce0801635863e40dcd6ce0c8` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `eba2acb0fa57b18e00945bd87e6f5b178e190e27224288f1e1cb4b13f5c81f1a` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7`\, `a99c0b9474f64644e022470992b655cbc348b896b8c0ae18b5ca070fed16763e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f`\, `7e1317442c9d3218bc333d8ae8d3766496c83dd6f34fac9a9cf8cf1b3d00be9b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b`\, `3ea886625f53aa39864012b75d70bcee2dcb8a06a25193fc78f9e295764a8368` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `38cdd16f52e190a6ddd25988a37248d11e79797a4fa1be5851d7f1e9f3ba2dce` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `64ea918ea67ede50e07ccd6ba7f960626eba5b73f78c37daa4a332fa271550aa` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `bbc327fb36afd786b962a13a3a5582d971d2cc9b7fff9f175407809d6c2c5ef2` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `8052012101fcf12f45481478137790cf61ebb2e1384597e2250d3e624f85e309` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `2588027080ef7556d58a3ae47399851be5a31aafbbd6fc2d48c9974da963638b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `7b9befdab331ae795085956578d77cc44f5c27de6558d67b1d9eb3d4b439c6dc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `e555ef5dda7b8f21d3a1c2ecaf0a0d94eede39f65ef85510e913b1cc3cdb43fc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `6039384a973b70f3c8c5c7c522adfa11154df79fe83eb44a36d4da3c2e328842` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `4426b92caf769ad877064e5ee7aabff169d88177a421ac269376425d9aa67475` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `fc50a62ef667c96eb57370865885ba8b56e85c485fe518f71b25b6a0d965eef8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `fd2aec724e39b3e601571549729aafae627dfa05c1c7a3e952d992c69c1f8306` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `bb243dffaf05b2eff1bbfa77f1e453ba00c453d134797ab85e2edd2a0839a2b6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `0ec3ea69bd1e2e7678905f0904bac0242dfda963ec215ac804e62819e7b9ef92` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `f76996a6a9a4440b28831926562d537ed408d7b1280a0c0096aec25903a68e47` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `1d229802297118cf04b961ea85c42a075e50597b7c608344e86e4399ae38c5bf` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `41265ee19c82c3d7bfd18ae335f790809a5cc3ab27d8aa635315aea4f0a38dde` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `e4094f0f240b61997abc544fe89e1cd138f7d7a07ea495309e83d0ed4e56d36a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `7a7d9b4226741808a6ceb30b1a4df6315372bb7c7a74300139ac1c457f4978b5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `375e7d198bec7d22e869fdd3a599a1023178750339459fbec2746933bbc92455` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `33b4f74bc06f81bb850c8fe44eeb83344ae1aaaab1167fbea6bf5eda09c50b11` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `a864b21b01196ca06edf87b476900e2ea6e60c01d78e9ac8dec5125dd3cd14e0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `d81cdd8234890a86b5d624439477b4aa8fb62b4cd71684049023c9b88724de96` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `01667c192fa36deda937ef32b2c1c81df12d7a5e8c724bdeccf687eac7df63e4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `407fb48f7c572065c4c5cd874fdc31aa3fc9db21bf4540afab392cdc9e31a8ca` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `b61ae0947a29bd115e9665182badc251d83b16118291782d942bfe9b980c64a7`\, `925b6f0a47b4a6d7f95bd410590b56272424547a62ad11bf779e82d024aa901f`\, `aa3a7c894beb3d4514d047e3cd6414fec54755ebba1ea87a7fcc399d3bd3444b`\, `dfaaeb8e35c339ad0ccec97cb32edc31916086f33f5e44022c14f5623d1acc69`\, `3a520890d2a6433355edf1a154a190f3b78d2511973339068bf19f626c5d55db`\, `a836595604a9374db8259072b5fbf246bab0237f9e645e73a9769fc19721cdb0`\, `328002bbe7382fb96a83e3719ad9242ee1e85c3c2be2c302d217cf8a5397437a`\, `3078180a23ad34ddb0c484e8f92c4f5974580ea55372b1a7d66641583f87a61f`\, `de77f547284f639b1ee6a719cd73330c2c9286da6fb2a03bc1c83131adf88c62`\, `113d22afc5287931c939341b471fe43d8ffe261a1a41a7c966aaabaa28fc5c44`\, `bfbb0403eeffcde0561c19b409847744e66af7cb56088009b6d373354c81d95d`\, `9f4f7e91b2b99b268cd61fc0e3c615af52c8e1836b6172e7847e3b17c737dc39`\, `ed789ddf8fb1926de65045e8b5d47b7cbdcc0693274641d3ecad15c19066804b`\, `024ff17e3d1ccc09e2de5bd73d0cc22dc603a5c9a83224049933b0a72c1e9aa5`\, `e97ad60813c62b183f5249f1bf14e1dacc0993872471079205aeb060ce98599c`\, `46ebf6abbb55638c841bfb467bd948602a34834bc770785bc5cb8b9623da0e76`\, `249e0f80d801b6dbfb490a354030dfd839afc5c9d13695ffe8fdb31356d1aa3a`\, `98dcebe560c98cfe2fb8ddceaded2bca894726423f5ec8270c07d70c69dacf1d`\, `b8359c15d7bac71dcd5e2ba506a7054823c204a1cc3022aec671f1cf60127d4f`\, `4c5480440e3c4aced1b7efbe13a650dd462184c50d2cf9b4b5ad50d294910944`\, `d9f39af636fd7da07f0629c1694c7b3a56adfd610ce70c84f75bfb73a6c34d4a`\, `a8dcf56f016cf37b738c0063a97966fbd52e2e617c4d375655d53cbeac301471`\, `ed079097ab6bb9306c203d3d5e3dc43e88b76809c9eb14d42afd23dc789c35dd`\, `7496129fce23b95e418d3fbd4df139f6bb6bbbf514e2b6e4f6210935b0be1c6e`\, `db85331389d034fc994c158cc00d413907787f3a97ecc6493489a2e5fda1c0fc`\, `fa650b4c0c5e9bd28388c29946d14bec21432583a76c47f9254ecb6bf84de781`\, `9a953b46c8d5ec7a837709e2d29f7ef967de27459b140e6f1f49ddb21aebb8f3`\, `a99c0b9474f64644e022470992b655cbc348b896b8c0ae18b5ca070fed16763e`\, `7e1317442c9d3218bc333d8ae8d3766496c83dd6f34fac9a9cf8cf1b3d00be9b`\, `3ea886625f53aa39864012b75d70bcee2dcb8a06a25193fc78f9e295764a8368`\, `38cdd16f52e190a6ddd25988a37248d11e79797a4fa1be5851d7f1e9f3ba2dce`\, `64ea918ea67ede50e07ccd6ba7f960626eba5b73f78c37daa4a332fa271550aa`\, `bbc327fb36afd786b962a13a3a5582d971d2cc9b7fff9f175407809d6c2c5ef2`\, `8052012101fcf12f45481478137790cf61ebb2e1384597e2250d3e624f85e309`\, `2588027080ef7556d58a3ae47399851be5a31aafbbd6fc2d48c9974da963638b`\, `7b9befdab331ae795085956578d77cc44f5c27de6558d67b1d9eb3d4b439c6dc`\, `e555ef5dda7b8f21d3a1c2ecaf0a0d94eede39f65ef85510e913b1cc3cdb43fc`\, `6039384a973b70f3c8c5c7c522adfa11154df79fe83eb44a36d4da3c2e328842`\, `4426b92caf769ad877064e5ee7aabff169d88177a421ac269376425d9aa67475`\, `fc50a62ef667c96eb57370865885ba8b56e85c485fe518f71b25b6a0d965eef8`\, `fd2aec724e39b3e601571549729aafae627dfa05c1c7a3e952d992c69c1f8306`\, `bb243dffaf05b2eff1bbfa77f1e453ba00c453d134797ab85e2edd2a0839a2b6`\, `0ec3ea69bd1e2e7678905f0904bac0242dfda963ec215ac804e62819e7b9ef92`\, `f76996a6a9a4440b28831926562d537ed408d7b1280a0c0096aec25903a68e47`\, `1d229802297118cf04b961ea85c42a075e50597b7c608344e86e4399ae38c5bf`\, `41265ee19c82c3d7bfd18ae335f790809a5cc3ab27d8aa635315aea4f0a38dde`\, `e4094f0f240b61997abc544fe89e1cd138f7d7a07ea495309e83d0ed4e56d36a`\, `7a7d9b4226741808a6ceb30b1a4df6315372bb7c7a74300139ac1c457f4978b5`\, `375e7d198bec7d22e869fdd3a599a1023178750339459fbec2746933bbc92455`\, `33b4f74bc06f81bb850c8fe44eeb83344ae1aaaab1167fbea6bf5eda09c50b11`\, `a864b21b01196ca06edf87b476900e2ea6e60c01d78e9ac8dec5125dd3cd14e0`\, `d81cdd8234890a86b5d624439477b4aa8fb62b4cd71684049023c9b88724de96`\, `01667c192fa36deda937ef32b2c1c81df12d7a5e8c724bdeccf687eac7df63e4`\, `407fb48f7c572065c4c5cd874fdc31aa3fc9db21bf4540afab392cdc9e31a8ca` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
