# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/10`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 95\, hash `06cb486d411a565d1453208bbc6f1cffd309fb03080d8e7dfc2856e7200f3aad`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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

### Finding `F-6d824f115fe44484c6722306`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.659000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The application holds no payment data, so the tester keeps the scanner's medium.
```

### Finding `F-b2b7b0b4917a1c649b664e44`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-13b73ea28500`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.663000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b3755bca448d7990575e0765`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-d39c7f64c183`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.665000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-3f32f1159768dd51b810f05b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-3343db3bc85f`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.667000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e6a797ae28d75e83709e9624`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4d6d473b9832`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.669000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ad67e2b31c28fa192f225868`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.671000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-83e6f9fc3ac29d2441e62a5a`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4c728c8254df`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.675000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5200f1ebd9c4e27ff8f6fb49`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-19d81cb92db8`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.677000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-243fffda0fc1cd3814c0e603`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.673000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-28554002a036a37115316604`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.661000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

The Joust judged each step below against Falco alerts Knight read from a file\. Each verdict entry names that file by its SHA\-256\, which the evidence index gives\. An alert matches a step by its time and its two addresses\. A step is `alerted` when an alert that matched it is at or above the threshold the signed scope names\, `logged_silent` when every alert that matched it is below that threshold\, and `invisible` when no alert matched it\. Fidelity names how a step\'s traffic was made\, and each fidelity is counted apart\. This report holds no text an alert carried\.

- Run `s1`\, tool `nmap`\, profile (empty)\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `alerted`\, highest priority `Warning`\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1046`\, `T1595.001`\. <!--claim:c55-->
- Run `s2`\, tool `naabu`\, profile (empty)\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1046`\. <!--claim:c56-->
- Run `z1`\, tool `zap`\, profile `baseline`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `logged_silent`\, highest priority `Notice`\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\, `T1594`\. <!--claim:c57-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c58-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c59-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c60-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c61-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c62-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c63-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c64-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c65-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c66-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c67-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c68-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c69-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c70-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c71-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c72-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c73-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c74-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c75-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c76-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c77-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c78-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c79-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c80-->
- Run `v1`\, tool `replay`\, profile `request`\, target `H-30ada0aebf60`\, source address `A-139f653dfee4`\: `invisible`\, no alert matched\, threshold `Warning`\, fidelity `tool_signature`\, ATT\&CK techniques `T1595.002`\. <!--claim:c81-->
- Fidelity `tool_signature`\, 27 steps\: `alerted` 1\, `logged_silent` 1\, `invisible` 25\. <!--claim:c82-->
- Steps the Joust judges that no verdict entry names\: 0\. A call the Joust does not judge is not counted here\. <!--claim:c82-->

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-826be858f7e41acd87147637`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-36ef04ad990e`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-d8bfcdb3925a3020cd5bba3e`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-dca9b45652457a452b0d5331`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-15b39859eab3`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-5f7d33d1d0d70efc10e3736a`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-0fc38132370f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->
- Not verified\: finding `F-23312dc9891e9e2e9c20cb7f`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-498280293afd`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `03e74de2360554978adba83810f8c0286f88ded2a6ccd412bdffd485f2617c29`\. <!--claim:c3-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `6beb356a963be68e7d517f29bde1c87e2564250409c859e8446c1e4a922a5d1e`\, `72a1ea8a543eef3863371850da0cc9b421a69436c7c81082d9c323ecf54db47a`\, `381b457dc76005fddce3bc766f3baf20488aa7f8c2fb174d6ecacb8354d53b8d`\, `f2b819f534c343a9d67b2f8945f4dd04029cea13d7c2dc2c93ac45ee3fe3f3bb`\, `982de71993c2028f4491dd1627ff211e091f1ebed286fb27ed033519b045cd4b`\, `32dcd7cd2e6c5db48c4a1b79e4c20630de50a6b7a85ebae60259cc3be589cd9a`\, `1e449f0fec75e83606801c176aabd1cf0fdaf2516a9c08430d27344638818944`\, `5b9cc97ebbe44958982be31551059366a6cb38dfae1dcfd4dbc520c8b7366381`\, `c436954a8e1d3fecfd64a1f1b254911f96b58216311a4d8da08df9cc346d41b3`\, `14b20ac9c5d93e4f3b72a59af72ea017d3865699249752fde7e98f7f2377bf28`\, `173991f3ddb40a8f453617b3ba9b45fbcb077fa8ed73df4eb31cb166bdcda137`\, `01569e8c167e237cbfdc868f5b3c3c559c3d93344c533a62db5b6e836ddaf615`\, `f6af0b979af605461b003bd2799b0a8c77826f29ac0fe7e9295d11b312d5c3dc`\, `a093390a7de6ef39441f9fa01a260838077e473099696dccb939aeea499e6a15`\, `e9590d754a9b896019fbf86d220cf8ba7d8d3641cb2dbdced04aaf582458cadf`\, `da2f6edd43b3b23b98dc3248677906edad301be6cf4cb457f128d49c0f784d4f`\, `3ba666e07f01411e087254662d7abc4a7bb5c494320834d3e8860408eb1b4a13`\, `7b9e3052a2f9040ee7bcb58e98c8407d4e3c7452008a69726981fd118e2e7642`\, `9f5aa963628ca823f9252d20df36951a57d0a472157240fcdb1a725659baad5a`\, `2a8dc9982f969d59ebf2254e128dda79b0f50f93c264240dd39086a058644e6c`\, `cd6f341e1155b8bdebf175e3761a6a6953f9e1549bd704eeb3a287594772cf5d`\, `9d8c3d91a7f5c696f82487efabb1ef8226a44e10093e9b78f336bc91d0e4a0aa`\, `6ffddd83c40dc6786436fcda270eea4c78f16d56e9fc6aafb41c5aebf258940a`\, `32b0f2f5025f6c96eefcb3fdb0ba23b4f4d0267ae4a0eda36f1c661d15a72aaa`\, `9d5a5fa899d411a9860f3749284030159b8e78ee76c158757dc9fdf1a9d505ce`\, `319a184f1027035372e384954f20502169869d8d1dd80a3a39b0e9f50f58de50`\, `cf81ba4807be52c6496d0f63dddb3f2c0ce0bd89323e105ac433503a37279fcb` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `381b457dc76005fddce3bc766f3baf20488aa7f8c2fb174d6ecacb8354d53b8d`\, `f2b819f534c343a9d67b2f8945f4dd04029cea13d7c2dc2c93ac45ee3fe3f3bb`\, `982de71993c2028f4491dd1627ff211e091f1ebed286fb27ed033519b045cd4b`\, `32dcd7cd2e6c5db48c4a1b79e4c20630de50a6b7a85ebae60259cc3be589cd9a`\, `1e449f0fec75e83606801c176aabd1cf0fdaf2516a9c08430d27344638818944`\, `5b9cc97ebbe44958982be31551059366a6cb38dfae1dcfd4dbc520c8b7366381`\, `c436954a8e1d3fecfd64a1f1b254911f96b58216311a4d8da08df9cc346d41b3`\, `14b20ac9c5d93e4f3b72a59af72ea017d3865699249752fde7e98f7f2377bf28`\, `173991f3ddb40a8f453617b3ba9b45fbcb077fa8ed73df4eb31cb166bdcda137`\, `01569e8c167e237cbfdc868f5b3c3c559c3d93344c533a62db5b6e836ddaf615`\, `f6af0b979af605461b003bd2799b0a8c77826f29ac0fe7e9295d11b312d5c3dc`\, `a093390a7de6ef39441f9fa01a260838077e473099696dccb939aeea499e6a15`\, `e9590d754a9b896019fbf86d220cf8ba7d8d3641cb2dbdced04aaf582458cadf`\, `da2f6edd43b3b23b98dc3248677906edad301be6cf4cb457f128d49c0f784d4f`\, `3ba666e07f01411e087254662d7abc4a7bb5c494320834d3e8860408eb1b4a13`\, `7b9e3052a2f9040ee7bcb58e98c8407d4e3c7452008a69726981fd118e2e7642`\, `9f5aa963628ca823f9252d20df36951a57d0a472157240fcdb1a725659baad5a`\, `2a8dc9982f969d59ebf2254e128dda79b0f50f93c264240dd39086a058644e6c`\, `cd6f341e1155b8bdebf175e3761a6a6953f9e1549bd704eeb3a287594772cf5d`\, `9d8c3d91a7f5c696f82487efabb1ef8226a44e10093e9b78f336bc91d0e4a0aa`\, `6ffddd83c40dc6786436fcda270eea4c78f16d56e9fc6aafb41c5aebf258940a`\, `32b0f2f5025f6c96eefcb3fdb0ba23b4f4d0267ae4a0eda36f1c661d15a72aaa`\, `9d5a5fa899d411a9860f3749284030159b8e78ee76c158757dc9fdf1a9d505ce`\, `319a184f1027035372e384954f20502169869d8d1dd80a3a39b0e9f50f58de50`\, `cf81ba4807be52c6496d0f63dddb3f2c0ce0bd89323e105ac433503a37279fcb`\, `3e0e1a24d8e2e778ed3c9df8dae2e290235e9e1e95e77c020bd3b54110ed8953`\, `9bcbc74e61bf09eb40b2302a8e7262b22a41a3c6c7922196f92a26074f82e2a5`\, `bee6bd2cdb2b8695ca955365b7f1bf79239d13bc7b1e120c18c4ecb76e3c049f`\, `bf19face77fba4d14e69e5c230110cda772a3cbbd92bb1eb6e8b61c39e63bbb5`\, `00b18e4caaf639e4a74ceefcf90da1aa841983a04bdf1ec2c5eb2b49bd98387e`\, `bd8ca9eae16680414dca55c4c4a20140ddb10464a5e2a8539de1501d310b2bed`\, `8efbdfaaa6ee4c69e8e3573d31458dfe7699f339fecbfdd562b682d35372c79d`\, `73135454888238c5ed87a912e7b4e7cc5b1b4b5920fde6ea6f984f3bdc079c00`\, `0cb01d721839c6206949fc07ff009762c4312d8e9d6d978c84ab6555549cb24e`\, `4903528ee4252afcd636dba451c51fca08e1a6225463f574049a25c6ac3851ac` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `381b457dc76005fddce3bc766f3baf20488aa7f8c2fb174d6ecacb8354d53b8d` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `06cb486d411a565d1453208bbc6f1cffd309fb03080d8e7dfc2856e7200f3aad` | none |
| c5 | `authorization_check` | 95 | `06cb486d411a565d1453208bbc6f1cffd309fb03080d8e7dfc2856e7200f3aad` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `72a1ea8a543eef3863371850da0cc9b421a69436c7c81082d9c323ecf54db47a` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `6beb356a963be68e7d517f29bde1c87e2564250409c859e8446c1e4a922a5d1e` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `f2b819f534c343a9d67b2f8945f4dd04029cea13d7c2dc2c93ac45ee3fe3f3bb`\, `982de71993c2028f4491dd1627ff211e091f1ebed286fb27ed033519b045cd4b`\, `32dcd7cd2e6c5db48c4a1b79e4c20630de50a6b7a85ebae60259cc3be589cd9a`\, `1e449f0fec75e83606801c176aabd1cf0fdaf2516a9c08430d27344638818944`\, `5b9cc97ebbe44958982be31551059366a6cb38dfae1dcfd4dbc520c8b7366381`\, `c436954a8e1d3fecfd64a1f1b254911f96b58216311a4d8da08df9cc346d41b3`\, `14b20ac9c5d93e4f3b72a59af72ea017d3865699249752fde7e98f7f2377bf28`\, `173991f3ddb40a8f453617b3ba9b45fbcb077fa8ed73df4eb31cb166bdcda137`\, `01569e8c167e237cbfdc868f5b3c3c559c3d93344c533a62db5b6e836ddaf615`\, `f6af0b979af605461b003bd2799b0a8c77826f29ac0fe7e9295d11b312d5c3dc`\, `a093390a7de6ef39441f9fa01a260838077e473099696dccb939aeea499e6a15`\, `e9590d754a9b896019fbf86d220cf8ba7d8d3641cb2dbdced04aaf582458cadf`\, `da2f6edd43b3b23b98dc3248677906edad301be6cf4cb457f128d49c0f784d4f`\, `3ba666e07f01411e087254662d7abc4a7bb5c494320834d3e8860408eb1b4a13`\, `7b9e3052a2f9040ee7bcb58e98c8407d4e3c7452008a69726981fd118e2e7642`\, `9f5aa963628ca823f9252d20df36951a57d0a472157240fcdb1a725659baad5a`\, `2a8dc9982f969d59ebf2254e128dda79b0f50f93c264240dd39086a058644e6c`\, `cd6f341e1155b8bdebf175e3761a6a6953f9e1549bd704eeb3a287594772cf5d`\, `9d8c3d91a7f5c696f82487efabb1ef8226a44e10093e9b78f336bc91d0e4a0aa`\, `6ffddd83c40dc6786436fcda270eea4c78f16d56e9fc6aafb41c5aebf258940a`\, `32b0f2f5025f6c96eefcb3fdb0ba23b4f4d0267ae4a0eda36f1c661d15a72aaa`\, `9d5a5fa899d411a9860f3749284030159b8e78ee76c158757dc9fdf1a9d505ce`\, `319a184f1027035372e384954f20502169869d8d1dd80a3a39b0e9f50f58de50`\, `cf81ba4807be52c6496d0f63dddb3f2c0ce0bd89323e105ac433503a37279fcb` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `381b457dc76005fddce3bc766f3baf20488aa7f8c2fb174d6ecacb8354d53b8d` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `06cb486d411a565d1453208bbc6f1cffd309fb03080d8e7dfc2856e7200f3aad` | none |
| c12 | `call` | 7 | `381b457dc76005fddce3bc766f3baf20488aa7f8c2fb174d6ecacb8354d53b8d` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `f2b819f534c343a9d67b2f8945f4dd04029cea13d7c2dc2c93ac45ee3fe3f3bb`\, `01569e8c167e237cbfdc868f5b3c3c559c3d93344c533a62db5b6e836ddaf615`\, `f6af0b979af605461b003bd2799b0a8c77826f29ac0fe7e9295d11b312d5c3dc`\, `3e0e1a24d8e2e778ed3c9df8dae2e290235e9e1e95e77c020bd3b54110ed8953` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `982de71993c2028f4491dd1627ff211e091f1ebed286fb27ed033519b045cd4b`\, `a093390a7de6ef39441f9fa01a260838077e473099696dccb939aeea499e6a15`\, `e9590d754a9b896019fbf86d220cf8ba7d8d3641cb2dbdced04aaf582458cadf`\, `bee6bd2cdb2b8695ca955365b7f1bf79239d13bc7b1e120c18c4ecb76e3c049f` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `32dcd7cd2e6c5db48c4a1b79e4c20630de50a6b7a85ebae60259cc3be589cd9a`\, `da2f6edd43b3b23b98dc3248677906edad301be6cf4cb457f128d49c0f784d4f`\, `3ba666e07f01411e087254662d7abc4a7bb5c494320834d3e8860408eb1b4a13`\, `bf19face77fba4d14e69e5c230110cda772a3cbbd92bb1eb6e8b61c39e63bbb5` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `1e449f0fec75e83606801c176aabd1cf0fdaf2516a9c08430d27344638818944`\, `7b9e3052a2f9040ee7bcb58e98c8407d4e3c7452008a69726981fd118e2e7642`\, `9f5aa963628ca823f9252d20df36951a57d0a472157240fcdb1a725659baad5a`\, `00b18e4caaf639e4a74ceefcf90da1aa841983a04bdf1ec2c5eb2b49bd98387e` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `5b9cc97ebbe44958982be31551059366a6cb38dfae1dcfd4dbc520c8b7366381`\, `2a8dc9982f969d59ebf2254e128dda79b0f50f93c264240dd39086a058644e6c`\, `cd6f341e1155b8bdebf175e3761a6a6953f9e1549bd704eeb3a287594772cf5d`\, `bd8ca9eae16680414dca55c4c4a20140ddb10464a5e2a8539de1501d310b2bed` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `c436954a8e1d3fecfd64a1f1b254911f96b58216311a4d8da08df9cc346d41b3`\, `9d8c3d91a7f5c696f82487efabb1ef8226a44e10093e9b78f336bc91d0e4a0aa`\, `6ffddd83c40dc6786436fcda270eea4c78f16d56e9fc6aafb41c5aebf258940a`\, `8efbdfaaa6ee4c69e8e3573d31458dfe7699f339fecbfdd562b682d35372c79d` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `14b20ac9c5d93e4f3b72a59af72ea017d3865699249752fde7e98f7f2377bf28`\, `32b0f2f5025f6c96eefcb3fdb0ba23b4f4d0267ae4a0eda36f1c661d15a72aaa`\, `9d5a5fa899d411a9860f3749284030159b8e78ee76c158757dc9fdf1a9d505ce`\, `0cb01d721839c6206949fc07ff009762c4312d8e9d6d978c84ab6555549cb24e` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `173991f3ddb40a8f453617b3ba9b45fbcb077fa8ed73df4eb31cb166bdcda137`\, `319a184f1027035372e384954f20502169869d8d1dd80a3a39b0e9f50f58de50`\, `cf81ba4807be52c6496d0f63dddb3f2c0ce0bd89323e105ac433503a37279fcb`\, `4903528ee4252afcd636dba451c51fca08e1a6225463f574049a25c6ac3851ac` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `c436954a8e1d3fecfd64a1f1b254911f96b58216311a4d8da08df9cc346d41b3`\, `9d8c3d91a7f5c696f82487efabb1ef8226a44e10093e9b78f336bc91d0e4a0aa`\, `6ffddd83c40dc6786436fcda270eea4c78f16d56e9fc6aafb41c5aebf258940a`\, `73135454888238c5ed87a912e7b4e7cc5b1b4b5920fde6ea6f984f3bdc079c00` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `f2b819f534c343a9d67b2f8945f4dd04029cea13d7c2dc2c93ac45ee3fe3f3bb`\, `01569e8c167e237cbfdc868f5b3c3c559c3d93344c533a62db5b6e836ddaf615`\, `f6af0b979af605461b003bd2799b0a8c77826f29ac0fe7e9295d11b312d5c3dc`\, `9bcbc74e61bf09eb40b2302a8e7262b22a41a3c6c7922196f92a26074f82e2a5` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `6beb356a963be68e7d517f29bde1c87e2564250409c859e8446c1e4a922a5d1e`\, `6f7c23eddae7bca621306230a09b716c47efd0257b09f56b5fd4699bf69d46ae` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `72a1ea8a543eef3863371850da0cc9b421a69436c7c81082d9c323ecf54db47a`\, `4cf8bbf005f438315f48f1ad0b8e6e8e212f3e9efe6f7cd294a25372d6461fad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `381b457dc76005fddce3bc766f3baf20488aa7f8c2fb174d6ecacb8354d53b8d`\, `066abef916301498416997446b13afa21b77764c6ffeb8065363604b7d657e5b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `f2b819f534c343a9d67b2f8945f4dd04029cea13d7c2dc2c93ac45ee3fe3f3bb`\, `7d00143415190fc72ba360c6d359c868679584aa2af19c25fd9d64c0981ec4d5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `982de71993c2028f4491dd1627ff211e091f1ebed286fb27ed033519b045cd4b`\, `0fc5742d240cf3c1a52d144ef6896e73f53b128c7d3800556cbfe39398690196` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `32dcd7cd2e6c5db48c4a1b79e4c20630de50a6b7a85ebae60259cc3be589cd9a`\, `5d0a8c7d43eb0ba671c1bbb6d1ac772d021614477e66bf026749bc7a458476cc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `1e449f0fec75e83606801c176aabd1cf0fdaf2516a9c08430d27344638818944`\, `0f37d2019c21be02fa0a28b01f4b4a0e43dade33f37eca57071c081100b07fc8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `5b9cc97ebbe44958982be31551059366a6cb38dfae1dcfd4dbc520c8b7366381`\, `229d79e8f8225075749c269ad0696d167f29b711e91750ca8ed8d3c14e70a1ef` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `c436954a8e1d3fecfd64a1f1b254911f96b58216311a4d8da08df9cc346d41b3`\, `9535da3a90c9dbf6b782ec8691c87c742ca2878931b7ca8902d6fedd0dd75f72` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `14b20ac9c5d93e4f3b72a59af72ea017d3865699249752fde7e98f7f2377bf28`\, `4bb3b462ec7fd925290f132da3c9fa3ed0867f9013ab626a72318529967bc29e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `173991f3ddb40a8f453617b3ba9b45fbcb077fa8ed73df4eb31cb166bdcda137`\, `ad7dd8857041f1843977de6f8cfed34495dd04bcfa3ec2258195c477aaf8a924` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `01569e8c167e237cbfdc868f5b3c3c559c3d93344c533a62db5b6e836ddaf615`\, `00e910186dae30e076750cca6d00a13afce7853e89a7dcb90cf99b9e86a49c22` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `f6af0b979af605461b003bd2799b0a8c77826f29ac0fe7e9295d11b312d5c3dc`\, `8d8a05dd2a97919f5e68acc62d154a3e131eeedb1df86eb858b71119f8a55f89` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `a093390a7de6ef39441f9fa01a260838077e473099696dccb939aeea499e6a15`\, `64cdd8b2780a0d2dd42cbbe5db5dfa158127ffa8bbe2c9d3a574f57217f9f261` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `e9590d754a9b896019fbf86d220cf8ba7d8d3641cb2dbdced04aaf582458cadf`\, `1344a122de42488890d751189a020f53e0e3948866e5f51df6fe7401c84d7621` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `da2f6edd43b3b23b98dc3248677906edad301be6cf4cb457f128d49c0f784d4f`\, `12c7dde0f653bd5a93c43facc1a60755327d094e991289d129c7c8671d314612` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `3ba666e07f01411e087254662d7abc4a7bb5c494320834d3e8860408eb1b4a13`\, `04521631a90f316df889a681d3d03c8e671d57356fe70302318b95b37fd92bc8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `7b9e3052a2f9040ee7bcb58e98c8407d4e3c7452008a69726981fd118e2e7642`\, `158f597d893206ef2281f5b68d454055abf26b64be0bc5c51eb72604bcc4a0e5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `9f5aa963628ca823f9252d20df36951a57d0a472157240fcdb1a725659baad5a`\, `63e29e0f956467ce50e51a07e523c7ac427c9797deda7aa28a70ec755f1e1004` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `2a8dc9982f969d59ebf2254e128dda79b0f50f93c264240dd39086a058644e6c`\, `dd8a61cdeee856cfb5798b5a06d3a475e7f3010ad4529b2d62028a13b4e9cb4a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `cd6f341e1155b8bdebf175e3761a6a6953f9e1549bd704eeb3a287594772cf5d`\, `eba486e69965dcee55bdc6773a1983349100d4cd2a463c64c41906ece7a1fe41` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `9d8c3d91a7f5c696f82487efabb1ef8226a44e10093e9b78f336bc91d0e4a0aa`\, `31e4d933f990bdec305ab2cc6f28cf4a7f5f668143113b6cc62af932f596c5d8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `6ffddd83c40dc6786436fcda270eea4c78f16d56e9fc6aafb41c5aebf258940a`\, `cf1e09b00f528c445ca0d24b73595ddf63d7ad8224ab20dd78fdbd21e7d568d4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `32b0f2f5025f6c96eefcb3fdb0ba23b4f4d0267ae4a0eda36f1c661d15a72aaa`\, `90457c62a93f8f1aafca240122088fffc8fa29f9a52c93ec9725f7e67ee0093d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `9d5a5fa899d411a9860f3749284030159b8e78ee76c158757dc9fdf1a9d505ce`\, `69ec82c6ece78e182c9d460957604d6bd1ccf7a4fcf1c0dab8e5036e39823dd7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `319a184f1027035372e384954f20502169869d8d1dd80a3a39b0e9f50f58de50`\, `d94f213078584207cc1741cdd761bd9b5870c8f9b953bbcd0cb1ea4bc4d22a2d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `cf81ba4807be52c6496d0f63dddb3f2c0ce0bd89323e105ac433503a37279fcb`\, `06cb486d411a565d1453208bbc6f1cffd309fb03080d8e7dfc2856e7200f3aad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `6beb356a963be68e7d517f29bde1c87e2564250409c859e8446c1e4a922a5d1e`\, `72a1ea8a543eef3863371850da0cc9b421a69436c7c81082d9c323ecf54db47a`\, `381b457dc76005fddce3bc766f3baf20488aa7f8c2fb174d6ecacb8354d53b8d`\, `f2b819f534c343a9d67b2f8945f4dd04029cea13d7c2dc2c93ac45ee3fe3f3bb`\, `982de71993c2028f4491dd1627ff211e091f1ebed286fb27ed033519b045cd4b`\, `32dcd7cd2e6c5db48c4a1b79e4c20630de50a6b7a85ebae60259cc3be589cd9a`\, `1e449f0fec75e83606801c176aabd1cf0fdaf2516a9c08430d27344638818944`\, `5b9cc97ebbe44958982be31551059366a6cb38dfae1dcfd4dbc520c8b7366381`\, `c436954a8e1d3fecfd64a1f1b254911f96b58216311a4d8da08df9cc346d41b3`\, `14b20ac9c5d93e4f3b72a59af72ea017d3865699249752fde7e98f7f2377bf28`\, `173991f3ddb40a8f453617b3ba9b45fbcb077fa8ed73df4eb31cb166bdcda137`\, `01569e8c167e237cbfdc868f5b3c3c559c3d93344c533a62db5b6e836ddaf615`\, `f6af0b979af605461b003bd2799b0a8c77826f29ac0fe7e9295d11b312d5c3dc`\, `a093390a7de6ef39441f9fa01a260838077e473099696dccb939aeea499e6a15`\, `e9590d754a9b896019fbf86d220cf8ba7d8d3641cb2dbdced04aaf582458cadf`\, `da2f6edd43b3b23b98dc3248677906edad301be6cf4cb457f128d49c0f784d4f`\, `3ba666e07f01411e087254662d7abc4a7bb5c494320834d3e8860408eb1b4a13`\, `7b9e3052a2f9040ee7bcb58e98c8407d4e3c7452008a69726981fd118e2e7642`\, `9f5aa963628ca823f9252d20df36951a57d0a472157240fcdb1a725659baad5a`\, `2a8dc9982f969d59ebf2254e128dda79b0f50f93c264240dd39086a058644e6c`\, `cd6f341e1155b8bdebf175e3761a6a6953f9e1549bd704eeb3a287594772cf5d`\, `9d8c3d91a7f5c696f82487efabb1ef8226a44e10093e9b78f336bc91d0e4a0aa`\, `6ffddd83c40dc6786436fcda270eea4c78f16d56e9fc6aafb41c5aebf258940a`\, `32b0f2f5025f6c96eefcb3fdb0ba23b4f4d0267ae4a0eda36f1c661d15a72aaa`\, `9d5a5fa899d411a9860f3749284030159b8e78ee76c158757dc9fdf1a9d505ce`\, `319a184f1027035372e384954f20502169869d8d1dd80a3a39b0e9f50f58de50`\, `cf81ba4807be52c6496d0f63dddb3f2c0ce0bd89323e105ac433503a37279fcb`\, `6f7c23eddae7bca621306230a09b716c47efd0257b09f56b5fd4699bf69d46ae`\, `4cf8bbf005f438315f48f1ad0b8e6e8e212f3e9efe6f7cd294a25372d6461fad`\, `066abef916301498416997446b13afa21b77764c6ffeb8065363604b7d657e5b`\, `7d00143415190fc72ba360c6d359c868679584aa2af19c25fd9d64c0981ec4d5`\, `0fc5742d240cf3c1a52d144ef6896e73f53b128c7d3800556cbfe39398690196`\, `5d0a8c7d43eb0ba671c1bbb6d1ac772d021614477e66bf026749bc7a458476cc`\, `0f37d2019c21be02fa0a28b01f4b4a0e43dade33f37eca57071c081100b07fc8`\, `229d79e8f8225075749c269ad0696d167f29b711e91750ca8ed8d3c14e70a1ef`\, `9535da3a90c9dbf6b782ec8691c87c742ca2878931b7ca8902d6fedd0dd75f72`\, `4bb3b462ec7fd925290f132da3c9fa3ed0867f9013ab626a72318529967bc29e`\, `ad7dd8857041f1843977de6f8cfed34495dd04bcfa3ec2258195c477aaf8a924`\, `00e910186dae30e076750cca6d00a13afce7853e89a7dcb90cf99b9e86a49c22`\, `8d8a05dd2a97919f5e68acc62d154a3e131eeedb1df86eb858b71119f8a55f89`\, `64cdd8b2780a0d2dd42cbbe5db5dfa158127ffa8bbe2c9d3a574f57217f9f261`\, `1344a122de42488890d751189a020f53e0e3948866e5f51df6fe7401c84d7621`\, `12c7dde0f653bd5a93c43facc1a60755327d094e991289d129c7c8671d314612`\, `04521631a90f316df889a681d3d03c8e671d57356fe70302318b95b37fd92bc8`\, `158f597d893206ef2281f5b68d454055abf26b64be0bc5c51eb72604bcc4a0e5`\, `63e29e0f956467ce50e51a07e523c7ac427c9797deda7aa28a70ec755f1e1004`\, `dd8a61cdeee856cfb5798b5a06d3a475e7f3010ad4529b2d62028a13b4e9cb4a`\, `eba486e69965dcee55bdc6773a1983349100d4cd2a463c64c41906ece7a1fe41`\, `31e4d933f990bdec305ab2cc6f28cf4a7f5f668143113b6cc62af932f596c5d8`\, `cf1e09b00f528c445ca0d24b73595ddf63d7ad8224ab20dd78fdbd21e7d568d4`\, `90457c62a93f8f1aafca240122088fffc8fa29f9a52c93ec9725f7e67ee0093d`\, `69ec82c6ece78e182c9d460957604d6bd1ccf7a4fcf1c0dab8e5036e39823dd7`\, `d94f213078584207cc1741cdd761bd9b5870c8f9b953bbcd0cb1ea4bc4d22a2d`\, `06cb486d411a565d1453208bbc6f1cffd309fb03080d8e7dfc2856e7200f3aad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `06cb486d411a565d1453208bbc6f1cffd309fb03080d8e7dfc2856e7200f3aad` | none |
