# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/5`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 95\, hash `af8a37aec7b60068c4ba50677ab109853c830189ba42317183cee3999e0e8e4e`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3`\, `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72`\, `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `b7ad7626dc5ae8126454aa9d62dccabd95b25495c66ff491d14dade16dbf9626`\, `bdaad20b9c92ffbe7aa4965a1246b457456f4f2af41695d18f5b718830672c06`\, `5c46360f98acf18f10b9eb78ff98ba421360179595fe4f2c28d8006356b301db`\, `3a19499722a3db03986d42535593349eaeef954db08fe5397e2714419307cae1`\, `5d42544d21b48768a5c3c9018e8f3a1936004cc7ec7ed9971d24cb4206ef1c96`\, `17d1fe53a27fa08880e01cfab31032f473939014744224aea72eda87a69b8f97`\, `cc5a3485d605e1636766b36272b13b2787a8a4823363490f535c42f556daa1c7`\, `837c30b02dca19f4c6294924230f2fa04e669f32a3d1bf4b765aef34d80061fe`\, `bc1c7de3718c97aa93f96357ace1f1ac50772663ef12c1a8e9bc6943bd8346e9`\, `ff8053764887273448a75e5120facaa5fd02a3aa7fdf409d8693a3c5f88bcaa2` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `af8a37aec7b60068c4ba50677ab109853c830189ba42317183cee3999e0e8e4e` | none |
| c5 | `authorization_check` | 95 | `af8a37aec7b60068c4ba50677ab109853c830189ba42317183cee3999e0e8e4e` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `af8a37aec7b60068c4ba50677ab109853c830189ba42317183cee3999e0e8e4e` | none |
| c12 | `call` | 7 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `b7ad7626dc5ae8126454aa9d62dccabd95b25495c66ff491d14dade16dbf9626` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `5c46360f98acf18f10b9eb78ff98ba421360179595fe4f2c28d8006356b301db` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `3a19499722a3db03986d42535593349eaeef954db08fe5397e2714419307cae1` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `5d42544d21b48768a5c3c9018e8f3a1936004cc7ec7ed9971d24cb4206ef1c96` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `17d1fe53a27fa08880e01cfab31032f473939014744224aea72eda87a69b8f97` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `cc5a3485d605e1636766b36272b13b2787a8a4823363490f535c42f556daa1c7` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `bc1c7de3718c97aa93f96357ace1f1ac50772663ef12c1a8e9bc6943bd8346e9` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `ff8053764887273448a75e5120facaa5fd02a3aa7fdf409d8693a3c5f88bcaa2` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `837c30b02dca19f4c6294924230f2fa04e669f32a3d1bf4b765aef34d80061fe` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `bdaad20b9c92ffbe7aa4965a1246b457456f4f2af41695d18f5b718830672c06` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3`\, `be00cc7b660f55df70b390aaf6131521bab929ccbc0436b01648505498c400cc` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72`\, `50b19f4054516870cb3076520689faab5a21e44302b8775faeefc79e3cec42b9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `e27fcf9e0b56390f396e6ab530371c560e0d683ded149944295d3d22c14e4773` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `c795db1467dd70c8b63e7516a76f6bd8835bf81b72c05bc65df1b79fa30196f1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `6521da00d1e445090f9694658e7a7984c1635b37cd516269bd7e1c03a958c633` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `36f98b779e817adaecff3083bc248a8b777bba5f26b0ded47b0919f6ec1b9696` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `50736743e7e7715e86e57cd9bdd992983f9fd98c5f542a6ee18ba4cc6a771d31` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `e629301591076c3baa58aff73b8adb622fbf07d1614565018c336ef75f1a8f1a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `0f54d84b16d4564382aacf25c5636df26e65d3e7af86e4e3363990bd4b2092ef` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `66303cd6b916d6ced9b2b59a37a3855bdde9c8d3a44ef1d37f9747051bb5334a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `a839ef9dafceda3fdeda15fa4a5e1f30f85dec6c798d4abafef716db8e8c6a85` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `6bc8395139a5f9b3a82693d0ee2e63e7d1f318c43c748ef4443f5fd083707aac` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `72c7fce701fc23e78d6e1067c385d525a67d41a910bf910551378a6ac1133d89` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `aeed9bf73e985ab55db687f395fda1445e7dd14567091657ade40514d28c37db` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `e90365f306a5efb5c25a7f4ea3834429ed4b10333b5b2ede3b98f6d5350ec058` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `54eeed92ef0081d075dc85086d4e4db1ab301b7cff8c5a02983b74a8801d2001` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `facc0290b703722e6bb0371ede03ee94097c2f6f4785d19698a5d026ce5f9264` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `e27d00d02aa4b47aac781b409035c7382fb0c35bcf802ed77a5553157a4e303b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `b0336837a23ea84dc762d9ecaaacb93ade414794e7eee94183958e8affc6ee52` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `b7689b6cef2b5074e46dbe74ec03d53e2bca04ea2476444c83adc36641f0956a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `7ce2a9016ec5740dd5a3d3a4870db8369aed8194d6c9022bf784e2bdc23aedd7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `6e7a1ed362c6f1b1cd1927d2716b33b64ccdd609b8ea131d8a5b8bce7fc0f85b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `ab140b4cd10b911a0dbf057294de589c829cbac61919bca65de90598c503e47f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `f58d3b6f7874db38792fed9ab36af7037b5b9832d328d534f397227be74bf714` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `e33cf32d3296f4975d24d2899d4afe9b62d568374e34eaea0e4dfcd9a4fba5e6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `5b01053ec833f8ddbce2628832373d74ec833a0501acaf02006b29952a24375e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `af8a37aec7b60068c4ba50677ab109853c830189ba42317183cee3999e0e8e4e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `48b9fb7cf303a0dedd0c30b4b4b7cefa09aaebc7e6e8a0ac8c0341fdd1c614b3`\, `586d811dd6516190cf863d49da1fe8e5e661ce495923c382b85d7bc800aa8a72`\, `96a908bae67b91ef80051eebbc811c8c6e0beb1cf8d77f3f9e7afbd3693d6bba`\, `9abdae12347c0048857653f90048321e99eb77d200ad2a5095c1c960693deb54`\, `b6c5f662c2845efffce3943c30619fde7dc80f4bc22b0d2ec2e38b344e5b1e5e`\, `40442127b0707418ec204ab13762cf139f11b194732f8363525899be05e952e3`\, `ae3039d908cb1b3ae94bee072c040d89f01c9adb6db12a19842bdc4ab8f8bce8`\, `0fa27bb2b39d911dd7e05e1023b2a14c6feb9eec43b27defb4c7b1021ce7dd1d`\, `469c09578fe452978a94467620767e7a54773b6653a60351557c1be7555c0318`\, `c5c0b3e8f8b07cdd62adcd63758c29d0008d6b4c8b9933277210c4cd348be3e0`\, `5242add71a528a0ea6b793bd4cefca0bc93b127b677e272860d2c331c5fc9998`\, `6c15141dc2c9f254336c9449a6f362677c6e8cba1511833bf7cd66e850100755`\, `c7961e9e7a948ef3fbb5dd25ddb81e297e467a75b90838d72087c522be6a9b9f`\, `68ff179ff8a1f11525de48a9e3eab4ed2303d733333468ff080425d0196ccec0`\, `5b15132b86ed2aa93a140163dfe818d7ba59db0e5f3745a7bd5337b24301cc70`\, `d8acdde81d3825d05d1efe0589cb2235d694ac2d80165b7d3e4a1f96886f6535`\, `5d74ae06c07ebc413b8542674b6985b71b92fe43b27b70358b04c8a6019b3feb`\, `37e65a3e20bf54af4f269b2ccaa71c992bb1d333f3e584b5adba7701f050479e`\, `0df28385101dc48efce0624125c98f252a02b38e1f90a6dd2f3af40a6d6e7b81`\, `cc06650790ce242e105b6a632858e2455dda2414e8214eebce09200d7135e6d9`\, `4efdfdedf69b5d4fa733ff8352db1613acd75cb964188db0cf6f412e2495b478`\, `0b56a4230930544ef656766a6dafcfe488eaa321675b41d49ec172e314c6a396`\, `2be14e0e5d635acc69cd801d1848f13f75c9e2ce8d3cf65c12f5dd04e5e9ef8b`\, `adef8387019c6b47dc422f904b43088706d464fe0fd7f406ebe19c06e9534f44`\, `03d48a1c26f1565464fe471e78969ab93e2d8431412bfdb2726b50232bde3a44`\, `0ab2b59bf093879b85cbef5f1d53ea07e771f1a61175d25de47751779423f2eb`\, `c9e1d1991484889acda4a2e7489670d4c71d7a0fe97b7d247814d4a1889eab2f`\, `be00cc7b660f55df70b390aaf6131521bab929ccbc0436b01648505498c400cc`\, `50b19f4054516870cb3076520689faab5a21e44302b8775faeefc79e3cec42b9`\, `e27fcf9e0b56390f396e6ab530371c560e0d683ded149944295d3d22c14e4773`\, `c795db1467dd70c8b63e7516a76f6bd8835bf81b72c05bc65df1b79fa30196f1`\, `6521da00d1e445090f9694658e7a7984c1635b37cd516269bd7e1c03a958c633`\, `36f98b779e817adaecff3083bc248a8b777bba5f26b0ded47b0919f6ec1b9696`\, `50736743e7e7715e86e57cd9bdd992983f9fd98c5f542a6ee18ba4cc6a771d31`\, `e629301591076c3baa58aff73b8adb622fbf07d1614565018c336ef75f1a8f1a`\, `0f54d84b16d4564382aacf25c5636df26e65d3e7af86e4e3363990bd4b2092ef`\, `66303cd6b916d6ced9b2b59a37a3855bdde9c8d3a44ef1d37f9747051bb5334a`\, `a839ef9dafceda3fdeda15fa4a5e1f30f85dec6c798d4abafef716db8e8c6a85`\, `6bc8395139a5f9b3a82693d0ee2e63e7d1f318c43c748ef4443f5fd083707aac`\, `72c7fce701fc23e78d6e1067c385d525a67d41a910bf910551378a6ac1133d89`\, `aeed9bf73e985ab55db687f395fda1445e7dd14567091657ade40514d28c37db`\, `e90365f306a5efb5c25a7f4ea3834429ed4b10333b5b2ede3b98f6d5350ec058`\, `54eeed92ef0081d075dc85086d4e4db1ab301b7cff8c5a02983b74a8801d2001`\, `facc0290b703722e6bb0371ede03ee94097c2f6f4785d19698a5d026ce5f9264`\, `e27d00d02aa4b47aac781b409035c7382fb0c35bcf802ed77a5553157a4e303b`\, `b0336837a23ea84dc762d9ecaaacb93ade414794e7eee94183958e8affc6ee52`\, `b7689b6cef2b5074e46dbe74ec03d53e2bca04ea2476444c83adc36641f0956a`\, `7ce2a9016ec5740dd5a3d3a4870db8369aed8194d6c9022bf784e2bdc23aedd7`\, `6e7a1ed362c6f1b1cd1927d2716b33b64ccdd609b8ea131d8a5b8bce7fc0f85b`\, `ab140b4cd10b911a0dbf057294de589c829cbac61919bca65de90598c503e47f`\, `f58d3b6f7874db38792fed9ab36af7037b5b9832d328d534f397227be74bf714`\, `e33cf32d3296f4975d24d2899d4afe9b62d568374e34eaea0e4dfcd9a4fba5e6`\, `5b01053ec833f8ddbce2628832373d74ec833a0501acaf02006b29952a24375e`\, `af8a37aec7b60068c4ba50677ab109853c830189ba42317183cee3999e0e8e4e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
