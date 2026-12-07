# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/6`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 95\, hash `930cb8aa7a8751b91131c6cb3765a16294f80b95d174b63734fa625e1d299996`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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

- Not verified\: finding `F-e400906ca7b1198ba8d7a54b`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-5e8b547bceb8`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-713eb166a82ba7b134bedd4f`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-b13bb2e94026`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-d463526455adfdab3fff57fe`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-0403397de48f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-35d8c32ebfb25e27e7e5e4be`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-1b27e892fab7`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-a99e8b1035946133b51307e9`\, `Modern Web Application` at `http://H-5a0c49f74217:3000/P-3f33091233fa`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `5ac643c6e3b1e7539e4d13109f49d130626d13a88d3184fa742b0e81c1dfe2f2`\, `9215a942798fbdbfc42970f6ceb2e23b730c6c3d85d29f26285353eb588552fa`\, `b96cf043b06bafeea1694fbe7ee24b36160da3df0928c9aae86b8f4f56b807be`\, `e8ce7da8ce9777e31f2027970cbf75b20b695083d1913f2f54d6af352b74860c`\, `872066873e37cee0b608cf7c77762b489011205e943743c83985c9fba72832df`\, `d22a21fb22762744cd9dc858f2e7e6c934d74044b7f7bcf985410a4a0e99ed2a`\, `2774417198608e28ab3cfe2b7ffef7265023a4f2fecb58c98d5f23f8ddbfe0cd`\, `2f7bc2471135af6c03f9b0fcd7565401a8300bbdc940d50d55b992c4dd5452ec`\, `256d4a23098cabba940fd5de465c2a3b0100fb2cc6e05be95359c9bf55f17563`\, `393d9fbec5b6b7514c3925df51af39196ceebe28385f17a76c6034ae492309f7`\, `3872740e762b0c14919c681b3cdd7d0e7f1cf33dc22043aec29257fe109350b8`\, `28f20358a9693a773a20d950c38d0a955652a3eb1fa5b1a37abe6224c77d32a1`\, `bd3b36797b3d63481fff4dd892a4aeef729c48495e5b272b76431f69992b1c98`\, `a53d37ea336def9f6864c02c82da00b761f99fcb13b710c5829334fe3b9d637a`\, `07056c31b74e003bb1da65dde3673d948ea11b84cc6cf4199177a876042ec6c8`\, `85e94006bc1138a0df0218dbf2901629e2cd5835c0562ddc94572f3c3c03e3e8`\, `7e8cc19e54928e9742ab658048f098f77851730496feb16ac1c2c55a84bff72c`\, `9ab842028744dc650c367f16003b1994fd37766f637574397befdd7d99b2280c`\, `d9a28c8b2c836b49383125b763b2d8f3cfac0ce7b1650ae0160fdb3b13f027b7`\, `8578129e6c29463059f8e3e9f7e00bb401d66757e0cfb26b5dd3773f2a08c8b1`\, `0c39445dc35123f8daed7ca35b5527de65ea723fe9f6ccc8036ff323bcc676fa`\, `65933e3040a7d9a4eae9f1902d46ba7b9e467b035da772fd5725f1d39350bb9e`\, `5a3c67a7d05dde892ca04daf2e100961a2049c2bc0ed5640507658a3e30e33c7`\, `628b5e007725e9b07950ec438b07c492f179b67ef74080cf06bfaf39f52e1681`\, `bff65822ad2f17f04c6856f8be4cc62bf8678f394033dcf2faef78fa25dfb043`\, `cd5485ad1341de45e6d49ec6103b1d212661fdc6362680267cb9e224a08d6863`\, `71dc9e454eea6b46777cf76c9afbc507e34312a2ce5e7559b4ccaade4d1217c3` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `b96cf043b06bafeea1694fbe7ee24b36160da3df0928c9aae86b8f4f56b807be`\, `e8ce7da8ce9777e31f2027970cbf75b20b695083d1913f2f54d6af352b74860c`\, `872066873e37cee0b608cf7c77762b489011205e943743c83985c9fba72832df`\, `d22a21fb22762744cd9dc858f2e7e6c934d74044b7f7bcf985410a4a0e99ed2a`\, `2774417198608e28ab3cfe2b7ffef7265023a4f2fecb58c98d5f23f8ddbfe0cd`\, `2f7bc2471135af6c03f9b0fcd7565401a8300bbdc940d50d55b992c4dd5452ec`\, `256d4a23098cabba940fd5de465c2a3b0100fb2cc6e05be95359c9bf55f17563`\, `393d9fbec5b6b7514c3925df51af39196ceebe28385f17a76c6034ae492309f7`\, `3872740e762b0c14919c681b3cdd7d0e7f1cf33dc22043aec29257fe109350b8`\, `28f20358a9693a773a20d950c38d0a955652a3eb1fa5b1a37abe6224c77d32a1`\, `bd3b36797b3d63481fff4dd892a4aeef729c48495e5b272b76431f69992b1c98`\, `a53d37ea336def9f6864c02c82da00b761f99fcb13b710c5829334fe3b9d637a`\, `07056c31b74e003bb1da65dde3673d948ea11b84cc6cf4199177a876042ec6c8`\, `85e94006bc1138a0df0218dbf2901629e2cd5835c0562ddc94572f3c3c03e3e8`\, `7e8cc19e54928e9742ab658048f098f77851730496feb16ac1c2c55a84bff72c`\, `9ab842028744dc650c367f16003b1994fd37766f637574397befdd7d99b2280c`\, `d9a28c8b2c836b49383125b763b2d8f3cfac0ce7b1650ae0160fdb3b13f027b7`\, `8578129e6c29463059f8e3e9f7e00bb401d66757e0cfb26b5dd3773f2a08c8b1`\, `0c39445dc35123f8daed7ca35b5527de65ea723fe9f6ccc8036ff323bcc676fa`\, `65933e3040a7d9a4eae9f1902d46ba7b9e467b035da772fd5725f1d39350bb9e`\, `5a3c67a7d05dde892ca04daf2e100961a2049c2bc0ed5640507658a3e30e33c7`\, `628b5e007725e9b07950ec438b07c492f179b67ef74080cf06bfaf39f52e1681`\, `bff65822ad2f17f04c6856f8be4cc62bf8678f394033dcf2faef78fa25dfb043`\, `cd5485ad1341de45e6d49ec6103b1d212661fdc6362680267cb9e224a08d6863`\, `71dc9e454eea6b46777cf76c9afbc507e34312a2ce5e7559b4ccaade4d1217c3`\, `d31b7f0442a3c8cab3f8291a5e6977f31c4e8de023fe24c4633b0ad8d2cb7865`\, `c299e6935688cdfc76878f9f5366ad5d4d307f5e33027db48c3f4cf13db7e0d7`\, `bc206c80edeb6136f7484fc42e3f9386c67878056e6d136736d97884fe656cdc`\, `aae5706c0252d7be66f415dc5e2539d2c9aba8d79562d8a97b67437cb643af83`\, `b5b62e086b1659b7d8b6e9ac256dca9e2cde2e6c93280dde88f19c5377b20422`\, `f637c6296cdce9128401a5733d4ad1e3e41502665b54f567d1ff08bfc1befee5`\, `b88910d19680c3f17e7c926272ed638068f6178cf3d177a2527afe447f2fd555`\, `56795dbb8a8e313e571e41b280529cd6f7f184f6ff859adae8ed183a39ef13b2`\, `715ef2d454f8acbf7727519fd607a00df9887d5db488887dd4b062e8533c3224`\, `938793ddc70e118c310838944b9bbe9a536e467d7051d94ad0517c8105703f80` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `b96cf043b06bafeea1694fbe7ee24b36160da3df0928c9aae86b8f4f56b807be` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `930cb8aa7a8751b91131c6cb3765a16294f80b95d174b63734fa625e1d299996` | none |
| c5 | `authorization_check` | 95 | `930cb8aa7a8751b91131c6cb3765a16294f80b95d174b63734fa625e1d299996` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `9215a942798fbdbfc42970f6ceb2e23b730c6c3d85d29f26285353eb588552fa` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `5ac643c6e3b1e7539e4d13109f49d130626d13a88d3184fa742b0e81c1dfe2f2` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `e8ce7da8ce9777e31f2027970cbf75b20b695083d1913f2f54d6af352b74860c`\, `872066873e37cee0b608cf7c77762b489011205e943743c83985c9fba72832df`\, `d22a21fb22762744cd9dc858f2e7e6c934d74044b7f7bcf985410a4a0e99ed2a`\, `2774417198608e28ab3cfe2b7ffef7265023a4f2fecb58c98d5f23f8ddbfe0cd`\, `2f7bc2471135af6c03f9b0fcd7565401a8300bbdc940d50d55b992c4dd5452ec`\, `256d4a23098cabba940fd5de465c2a3b0100fb2cc6e05be95359c9bf55f17563`\, `393d9fbec5b6b7514c3925df51af39196ceebe28385f17a76c6034ae492309f7`\, `3872740e762b0c14919c681b3cdd7d0e7f1cf33dc22043aec29257fe109350b8`\, `28f20358a9693a773a20d950c38d0a955652a3eb1fa5b1a37abe6224c77d32a1`\, `bd3b36797b3d63481fff4dd892a4aeef729c48495e5b272b76431f69992b1c98`\, `a53d37ea336def9f6864c02c82da00b761f99fcb13b710c5829334fe3b9d637a`\, `07056c31b74e003bb1da65dde3673d948ea11b84cc6cf4199177a876042ec6c8`\, `85e94006bc1138a0df0218dbf2901629e2cd5835c0562ddc94572f3c3c03e3e8`\, `7e8cc19e54928e9742ab658048f098f77851730496feb16ac1c2c55a84bff72c`\, `9ab842028744dc650c367f16003b1994fd37766f637574397befdd7d99b2280c`\, `d9a28c8b2c836b49383125b763b2d8f3cfac0ce7b1650ae0160fdb3b13f027b7`\, `8578129e6c29463059f8e3e9f7e00bb401d66757e0cfb26b5dd3773f2a08c8b1`\, `0c39445dc35123f8daed7ca35b5527de65ea723fe9f6ccc8036ff323bcc676fa`\, `65933e3040a7d9a4eae9f1902d46ba7b9e467b035da772fd5725f1d39350bb9e`\, `5a3c67a7d05dde892ca04daf2e100961a2049c2bc0ed5640507658a3e30e33c7`\, `628b5e007725e9b07950ec438b07c492f179b67ef74080cf06bfaf39f52e1681`\, `bff65822ad2f17f04c6856f8be4cc62bf8678f394033dcf2faef78fa25dfb043`\, `cd5485ad1341de45e6d49ec6103b1d212661fdc6362680267cb9e224a08d6863`\, `71dc9e454eea6b46777cf76c9afbc507e34312a2ce5e7559b4ccaade4d1217c3` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `b96cf043b06bafeea1694fbe7ee24b36160da3df0928c9aae86b8f4f56b807be` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `930cb8aa7a8751b91131c6cb3765a16294f80b95d174b63734fa625e1d299996` | none |
| c12 | `call` | 7 | `b96cf043b06bafeea1694fbe7ee24b36160da3df0928c9aae86b8f4f56b807be` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `e8ce7da8ce9777e31f2027970cbf75b20b695083d1913f2f54d6af352b74860c`\, `28f20358a9693a773a20d950c38d0a955652a3eb1fa5b1a37abe6224c77d32a1`\, `bd3b36797b3d63481fff4dd892a4aeef729c48495e5b272b76431f69992b1c98`\, `d31b7f0442a3c8cab3f8291a5e6977f31c4e8de023fe24c4633b0ad8d2cb7865` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `872066873e37cee0b608cf7c77762b489011205e943743c83985c9fba72832df`\, `a53d37ea336def9f6864c02c82da00b761f99fcb13b710c5829334fe3b9d637a`\, `07056c31b74e003bb1da65dde3673d948ea11b84cc6cf4199177a876042ec6c8`\, `bc206c80edeb6136f7484fc42e3f9386c67878056e6d136736d97884fe656cdc` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `d22a21fb22762744cd9dc858f2e7e6c934d74044b7f7bcf985410a4a0e99ed2a`\, `85e94006bc1138a0df0218dbf2901629e2cd5835c0562ddc94572f3c3c03e3e8`\, `7e8cc19e54928e9742ab658048f098f77851730496feb16ac1c2c55a84bff72c`\, `aae5706c0252d7be66f415dc5e2539d2c9aba8d79562d8a97b67437cb643af83` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `2774417198608e28ab3cfe2b7ffef7265023a4f2fecb58c98d5f23f8ddbfe0cd`\, `9ab842028744dc650c367f16003b1994fd37766f637574397befdd7d99b2280c`\, `d9a28c8b2c836b49383125b763b2d8f3cfac0ce7b1650ae0160fdb3b13f027b7`\, `b5b62e086b1659b7d8b6e9ac256dca9e2cde2e6c93280dde88f19c5377b20422` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `2f7bc2471135af6c03f9b0fcd7565401a8300bbdc940d50d55b992c4dd5452ec`\, `8578129e6c29463059f8e3e9f7e00bb401d66757e0cfb26b5dd3773f2a08c8b1`\, `0c39445dc35123f8daed7ca35b5527de65ea723fe9f6ccc8036ff323bcc676fa`\, `f637c6296cdce9128401a5733d4ad1e3e41502665b54f567d1ff08bfc1befee5` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `256d4a23098cabba940fd5de465c2a3b0100fb2cc6e05be95359c9bf55f17563`\, `65933e3040a7d9a4eae9f1902d46ba7b9e467b035da772fd5725f1d39350bb9e`\, `5a3c67a7d05dde892ca04daf2e100961a2049c2bc0ed5640507658a3e30e33c7`\, `b88910d19680c3f17e7c926272ed638068f6178cf3d177a2527afe447f2fd555` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `393d9fbec5b6b7514c3925df51af39196ceebe28385f17a76c6034ae492309f7`\, `628b5e007725e9b07950ec438b07c492f179b67ef74080cf06bfaf39f52e1681`\, `bff65822ad2f17f04c6856f8be4cc62bf8678f394033dcf2faef78fa25dfb043`\, `715ef2d454f8acbf7727519fd607a00df9887d5db488887dd4b062e8533c3224` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `3872740e762b0c14919c681b3cdd7d0e7f1cf33dc22043aec29257fe109350b8`\, `cd5485ad1341de45e6d49ec6103b1d212661fdc6362680267cb9e224a08d6863`\, `71dc9e454eea6b46777cf76c9afbc507e34312a2ce5e7559b4ccaade4d1217c3`\, `938793ddc70e118c310838944b9bbe9a536e467d7051d94ad0517c8105703f80` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `256d4a23098cabba940fd5de465c2a3b0100fb2cc6e05be95359c9bf55f17563`\, `65933e3040a7d9a4eae9f1902d46ba7b9e467b035da772fd5725f1d39350bb9e`\, `5a3c67a7d05dde892ca04daf2e100961a2049c2bc0ed5640507658a3e30e33c7`\, `56795dbb8a8e313e571e41b280529cd6f7f184f6ff859adae8ed183a39ef13b2` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `e8ce7da8ce9777e31f2027970cbf75b20b695083d1913f2f54d6af352b74860c`\, `28f20358a9693a773a20d950c38d0a955652a3eb1fa5b1a37abe6224c77d32a1`\, `bd3b36797b3d63481fff4dd892a4aeef729c48495e5b272b76431f69992b1c98`\, `c299e6935688cdfc76878f9f5366ad5d4d307f5e33027db48c3f4cf13db7e0d7` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `5ac643c6e3b1e7539e4d13109f49d130626d13a88d3184fa742b0e81c1dfe2f2`\, `44f19347ee20fed72971558a6ca3aabb94c4b46c512e5691358fdb012d17ed0d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `9215a942798fbdbfc42970f6ceb2e23b730c6c3d85d29f26285353eb588552fa`\, `578b53a95ba60623efadca68490072741f98587e4109ebabc5f60d14a68f240a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `b96cf043b06bafeea1694fbe7ee24b36160da3df0928c9aae86b8f4f56b807be`\, `9ac2c1ee14b6c8554a95aa9e93cc7ee10b7f752bdd95fc1cb90e8715008070c7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `e8ce7da8ce9777e31f2027970cbf75b20b695083d1913f2f54d6af352b74860c`\, `61f05061e57b5d1d499f8c942e9520b044dc5866d9009f271c58bff8ca3ab2c8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `872066873e37cee0b608cf7c77762b489011205e943743c83985c9fba72832df`\, `d3ca6c1c4872084ad21ce86c5cf775ad40670110c47ef2039c9b8b7b963cf456` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `d22a21fb22762744cd9dc858f2e7e6c934d74044b7f7bcf985410a4a0e99ed2a`\, `a7cac15c6b71142010ff5ad71fe4c82e5d6d5fc6245a5588a1ccbd05cf0851f8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `2774417198608e28ab3cfe2b7ffef7265023a4f2fecb58c98d5f23f8ddbfe0cd`\, `0fc15bbfc508391e9a7031cc206372d62622aa330bb3b92a7f7ed93aca448415` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `2f7bc2471135af6c03f9b0fcd7565401a8300bbdc940d50d55b992c4dd5452ec`\, `c1bad3000ad0caea76b3cd1c935352a617f6c5d4311ff115ad119424fe446889` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `256d4a23098cabba940fd5de465c2a3b0100fb2cc6e05be95359c9bf55f17563`\, `e3e357b6e0d43904007bdddf8311b0018a34339cb89f7a5966f396047051c866` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `393d9fbec5b6b7514c3925df51af39196ceebe28385f17a76c6034ae492309f7`\, `a8225343bdfe77b108569b20f84c2626fc9652b85aca5baae214cbb94e155f9d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `3872740e762b0c14919c681b3cdd7d0e7f1cf33dc22043aec29257fe109350b8`\, `af9390dff7b9aa054055c24762b03734a4dcffa79240253007b10c5bd5b49f0c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `28f20358a9693a773a20d950c38d0a955652a3eb1fa5b1a37abe6224c77d32a1`\, `a3fdda24a1cda5dd2e3f965795efa0db0ee5321ad06f5cfc448ef628d384f7e5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `bd3b36797b3d63481fff4dd892a4aeef729c48495e5b272b76431f69992b1c98`\, `692eb2b141c67dbad73473e515de8779afdf23e12d4564b4a479669ea9a50a75` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `a53d37ea336def9f6864c02c82da00b761f99fcb13b710c5829334fe3b9d637a`\, `e217b6e370074ac768ef4187a8c39c21c0e45473573635a4cdd479aba960048a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `07056c31b74e003bb1da65dde3673d948ea11b84cc6cf4199177a876042ec6c8`\, `197a2440be39392ae2dc2dac2b52a3c82448fd3e2ff85ac4722ae1635c29a64e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `85e94006bc1138a0df0218dbf2901629e2cd5835c0562ddc94572f3c3c03e3e8`\, `c7608206427fbd393d9b0f844d2f7d52855f0873aea1ef4058e856063fe692d4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `7e8cc19e54928e9742ab658048f098f77851730496feb16ac1c2c55a84bff72c`\, `8ed04f99605708bbb2fb90058855d4585c596d73cedc872e4d369d76dc73a16c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `9ab842028744dc650c367f16003b1994fd37766f637574397befdd7d99b2280c`\, `1edf22db89d49f0c8cafe5e7815c716a2b04a6331aeff2ce71fa015157df50de` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `d9a28c8b2c836b49383125b763b2d8f3cfac0ce7b1650ae0160fdb3b13f027b7`\, `4a7635a1fb61add00645ea5918f31b9e9f7aa3e9a5562682ea745c506f563c15` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `8578129e6c29463059f8e3e9f7e00bb401d66757e0cfb26b5dd3773f2a08c8b1`\, `18277e96f938b938a4336c13183e7358a0514e04e77850108321a5903364ddf8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `0c39445dc35123f8daed7ca35b5527de65ea723fe9f6ccc8036ff323bcc676fa`\, `8a7202349bf15f84129ddbdce8fe7119b85f885f0854f44cf870e592699e7f19` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `65933e3040a7d9a4eae9f1902d46ba7b9e467b035da772fd5725f1d39350bb9e`\, `f48bc2a6832a4d4014902b4086495154dd68a188fe16db18e9f16f8bbe5e0bc1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `5a3c67a7d05dde892ca04daf2e100961a2049c2bc0ed5640507658a3e30e33c7`\, `0fda0d17d34e72dfee0af1b11cdb2ae3f978af64ef171e82b695e2f8f8af70f4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `628b5e007725e9b07950ec438b07c492f179b67ef74080cf06bfaf39f52e1681`\, `c26397f21bd0f21acae5d73d5905ee1a50f109720f90df5e2a4c1349e992f920` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `bff65822ad2f17f04c6856f8be4cc62bf8678f394033dcf2faef78fa25dfb043`\, `5a4873ac17506898bc48af9ac388439aa450354b8d3de62e2295ba7caf6c2518` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `cd5485ad1341de45e6d49ec6103b1d212661fdc6362680267cb9e224a08d6863`\, `c180bd0ceb31fcbf59e67b79e5816496674d4c52c3cdf94411312eab86713102` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `71dc9e454eea6b46777cf76c9afbc507e34312a2ce5e7559b4ccaade4d1217c3`\, `930cb8aa7a8751b91131c6cb3765a16294f80b95d174b63734fa625e1d299996` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `5ac643c6e3b1e7539e4d13109f49d130626d13a88d3184fa742b0e81c1dfe2f2`\, `9215a942798fbdbfc42970f6ceb2e23b730c6c3d85d29f26285353eb588552fa`\, `b96cf043b06bafeea1694fbe7ee24b36160da3df0928c9aae86b8f4f56b807be`\, `e8ce7da8ce9777e31f2027970cbf75b20b695083d1913f2f54d6af352b74860c`\, `872066873e37cee0b608cf7c77762b489011205e943743c83985c9fba72832df`\, `d22a21fb22762744cd9dc858f2e7e6c934d74044b7f7bcf985410a4a0e99ed2a`\, `2774417198608e28ab3cfe2b7ffef7265023a4f2fecb58c98d5f23f8ddbfe0cd`\, `2f7bc2471135af6c03f9b0fcd7565401a8300bbdc940d50d55b992c4dd5452ec`\, `256d4a23098cabba940fd5de465c2a3b0100fb2cc6e05be95359c9bf55f17563`\, `393d9fbec5b6b7514c3925df51af39196ceebe28385f17a76c6034ae492309f7`\, `3872740e762b0c14919c681b3cdd7d0e7f1cf33dc22043aec29257fe109350b8`\, `28f20358a9693a773a20d950c38d0a955652a3eb1fa5b1a37abe6224c77d32a1`\, `bd3b36797b3d63481fff4dd892a4aeef729c48495e5b272b76431f69992b1c98`\, `a53d37ea336def9f6864c02c82da00b761f99fcb13b710c5829334fe3b9d637a`\, `07056c31b74e003bb1da65dde3673d948ea11b84cc6cf4199177a876042ec6c8`\, `85e94006bc1138a0df0218dbf2901629e2cd5835c0562ddc94572f3c3c03e3e8`\, `7e8cc19e54928e9742ab658048f098f77851730496feb16ac1c2c55a84bff72c`\, `9ab842028744dc650c367f16003b1994fd37766f637574397befdd7d99b2280c`\, `d9a28c8b2c836b49383125b763b2d8f3cfac0ce7b1650ae0160fdb3b13f027b7`\, `8578129e6c29463059f8e3e9f7e00bb401d66757e0cfb26b5dd3773f2a08c8b1`\, `0c39445dc35123f8daed7ca35b5527de65ea723fe9f6ccc8036ff323bcc676fa`\, `65933e3040a7d9a4eae9f1902d46ba7b9e467b035da772fd5725f1d39350bb9e`\, `5a3c67a7d05dde892ca04daf2e100961a2049c2bc0ed5640507658a3e30e33c7`\, `628b5e007725e9b07950ec438b07c492f179b67ef74080cf06bfaf39f52e1681`\, `bff65822ad2f17f04c6856f8be4cc62bf8678f394033dcf2faef78fa25dfb043`\, `cd5485ad1341de45e6d49ec6103b1d212661fdc6362680267cb9e224a08d6863`\, `71dc9e454eea6b46777cf76c9afbc507e34312a2ce5e7559b4ccaade4d1217c3`\, `44f19347ee20fed72971558a6ca3aabb94c4b46c512e5691358fdb012d17ed0d`\, `578b53a95ba60623efadca68490072741f98587e4109ebabc5f60d14a68f240a`\, `9ac2c1ee14b6c8554a95aa9e93cc7ee10b7f752bdd95fc1cb90e8715008070c7`\, `61f05061e57b5d1d499f8c942e9520b044dc5866d9009f271c58bff8ca3ab2c8`\, `d3ca6c1c4872084ad21ce86c5cf775ad40670110c47ef2039c9b8b7b963cf456`\, `a7cac15c6b71142010ff5ad71fe4c82e5d6d5fc6245a5588a1ccbd05cf0851f8`\, `0fc15bbfc508391e9a7031cc206372d62622aa330bb3b92a7f7ed93aca448415`\, `c1bad3000ad0caea76b3cd1c935352a617f6c5d4311ff115ad119424fe446889`\, `e3e357b6e0d43904007bdddf8311b0018a34339cb89f7a5966f396047051c866`\, `a8225343bdfe77b108569b20f84c2626fc9652b85aca5baae214cbb94e155f9d`\, `af9390dff7b9aa054055c24762b03734a4dcffa79240253007b10c5bd5b49f0c`\, `a3fdda24a1cda5dd2e3f965795efa0db0ee5321ad06f5cfc448ef628d384f7e5`\, `692eb2b141c67dbad73473e515de8779afdf23e12d4564b4a479669ea9a50a75`\, `e217b6e370074ac768ef4187a8c39c21c0e45473573635a4cdd479aba960048a`\, `197a2440be39392ae2dc2dac2b52a3c82448fd3e2ff85ac4722ae1635c29a64e`\, `c7608206427fbd393d9b0f844d2f7d52855f0873aea1ef4058e856063fe692d4`\, `8ed04f99605708bbb2fb90058855d4585c596d73cedc872e4d369d76dc73a16c`\, `1edf22db89d49f0c8cafe5e7815c716a2b04a6331aeff2ce71fa015157df50de`\, `4a7635a1fb61add00645ea5918f31b9e9f7aa3e9a5562682ea745c506f563c15`\, `18277e96f938b938a4336c13183e7358a0514e04e77850108321a5903364ddf8`\, `8a7202349bf15f84129ddbdce8fe7119b85f885f0854f44cf870e592699e7f19`\, `f48bc2a6832a4d4014902b4086495154dd68a188fe16db18e9f16f8bbe5e0bc1`\, `0fda0d17d34e72dfee0af1b11cdb2ae3f978af64ef171e82b695e2f8f8af70f4`\, `c26397f21bd0f21acae5d73d5905ee1a50f109720f90df5e2a4c1349e992f920`\, `5a4873ac17506898bc48af9ac388439aa450354b8d3de62e2295ba7caf6c2518`\, `c180bd0ceb31fcbf59e67b79e5816496674d4c52c3cdf94411312eab86713102`\, `930cb8aa7a8751b91131c6cb3765a16294f80b95d174b63734fa625e1d299996` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
