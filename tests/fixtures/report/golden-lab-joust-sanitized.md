# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/6`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 95\, hash `f6a72e86a1de0412c97fdd66ae463cf827c535bbb532858e86e3c59addd9824c`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `a566670de1becf6abed15458e939245845027c1c41ad26f77eab6b2a7d501634`\, `b44d01c5fccd10dbed6cfa41ad7669f2023dd9c3b0842010686ec18118b2852e`\, `804349469c19cf565d6c4a6d57fa32b93762ff1b1879b864b954102b125fb098`\, `565759df73625c462c0f6cc5abd1a4751a1d7567731f1ea16a72bdcb0cbbc967`\, `59cd30f13d652aff71b1a0674f05a0fe676ca474030a99baffa069a2dd512022`\, `e93ea201f894950d401daec43632c5965b25cdaf4e12be961bb82e897c0ce84b`\, `a1d321543447a4a72704e72cc6fe6b8f0c353d0b94f6bd371548e41badf37575`\, `3b912d1ec9f078324e2bd6352b7232b2f96c71334a9840ca388341ea1e4f9dca`\, `01fdf1bbc5b91b026f2ed40b4b422926da3dc75a0dac425596374d261f280439`\, `3e2ae64d612b93ba22e5c55d0053b294ad1d0fb87ee5149f6fa7ef0b714b572d`\, `a361dfe89d6730aa99f9f5bc87db909236462fdfcb472616735c2fe8bd4774bb`\, `38524833b41e26d063777fea067d1dc1aa615699fcdc20e1a08e4e684c0de7a4`\, `fb6834747fca1011de3e1e2e094b1fd3e5a636322d6087ce01bf07f2c0aa27f6`\, `744736f3b82490c1376b2a9a96807910fe557378f561d624c597708d2efad2bf`\, `d4f39b6ce24450daf3d930af6acf85aa08762319681ae45bd607f3c44a7686d4`\, `4f1b1ea6805f666775a9447f386534d29ea91fb2ebf3a71a8081622b4cb567e8`\, `97c9f44e524c3ae225809e672f33d37692a9cd0bb363bd3d3b34df93ffb7db3a`\, `72c5f5faa53ac99a90e6e070ebbc015d497a59c4cf11d509ea355b16cfb63b19`\, `b6f51ab6093e092ed63a433b7aaf9823532506b923fb87655627e1f118f9544a`\, `e47d3babfe3dac0fc699253941a3409e8234f38ac0a345ce31bcad111473e737`\, `5758454dd6bf3d2d4658c9086088c2f690a4bfc89d1aace26f5f2e122e2d9dd4`\, `31a81986241b6eb73a1cead8e3f5d6fd47edd9d70204eb208f269ab8b4efd9fa`\, `4cb8ed3a3a1be51847132b92ad3425e347a37681bce0a9eeb225267db59e8bb9`\, `bec22fa1e906a231bd4e065f85670c46a4e680f463a4e2edefba28c1991ded36`\, `a5be143d65e2eb87abfcb6b8e8c1ea44a706cc393c28b7be7ffa307a3c7d99a6`\, `7261e37871305a9d3adeb93bbd2019b70ac0d167abf7d0fe91578a5978562a00`\, `f344bb08bd55a342978e5cdec662eb4d297a03ff42a57a30c007f17d614013a1` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `804349469c19cf565d6c4a6d57fa32b93762ff1b1879b864b954102b125fb098`\, `565759df73625c462c0f6cc5abd1a4751a1d7567731f1ea16a72bdcb0cbbc967`\, `59cd30f13d652aff71b1a0674f05a0fe676ca474030a99baffa069a2dd512022`\, `e93ea201f894950d401daec43632c5965b25cdaf4e12be961bb82e897c0ce84b`\, `a1d321543447a4a72704e72cc6fe6b8f0c353d0b94f6bd371548e41badf37575`\, `3b912d1ec9f078324e2bd6352b7232b2f96c71334a9840ca388341ea1e4f9dca`\, `01fdf1bbc5b91b026f2ed40b4b422926da3dc75a0dac425596374d261f280439`\, `3e2ae64d612b93ba22e5c55d0053b294ad1d0fb87ee5149f6fa7ef0b714b572d`\, `a361dfe89d6730aa99f9f5bc87db909236462fdfcb472616735c2fe8bd4774bb`\, `38524833b41e26d063777fea067d1dc1aa615699fcdc20e1a08e4e684c0de7a4`\, `fb6834747fca1011de3e1e2e094b1fd3e5a636322d6087ce01bf07f2c0aa27f6`\, `744736f3b82490c1376b2a9a96807910fe557378f561d624c597708d2efad2bf`\, `d4f39b6ce24450daf3d930af6acf85aa08762319681ae45bd607f3c44a7686d4`\, `4f1b1ea6805f666775a9447f386534d29ea91fb2ebf3a71a8081622b4cb567e8`\, `97c9f44e524c3ae225809e672f33d37692a9cd0bb363bd3d3b34df93ffb7db3a`\, `72c5f5faa53ac99a90e6e070ebbc015d497a59c4cf11d509ea355b16cfb63b19`\, `b6f51ab6093e092ed63a433b7aaf9823532506b923fb87655627e1f118f9544a`\, `e47d3babfe3dac0fc699253941a3409e8234f38ac0a345ce31bcad111473e737`\, `5758454dd6bf3d2d4658c9086088c2f690a4bfc89d1aace26f5f2e122e2d9dd4`\, `31a81986241b6eb73a1cead8e3f5d6fd47edd9d70204eb208f269ab8b4efd9fa`\, `4cb8ed3a3a1be51847132b92ad3425e347a37681bce0a9eeb225267db59e8bb9`\, `bec22fa1e906a231bd4e065f85670c46a4e680f463a4e2edefba28c1991ded36`\, `a5be143d65e2eb87abfcb6b8e8c1ea44a706cc393c28b7be7ffa307a3c7d99a6`\, `7261e37871305a9d3adeb93bbd2019b70ac0d167abf7d0fe91578a5978562a00`\, `f344bb08bd55a342978e5cdec662eb4d297a03ff42a57a30c007f17d614013a1`\, `1c80c22f61f40b41cc04932ed4fa603c47f0d94fd2ed2eafe1de205824fef733`\, `a96208f29cda982dcb5d41f59f6e32b6413e99298d8a8e2d86e5029831b6e802`\, `233744a118719eaa63395669d6e39e482cabf543a8de40e923ac1d962673b78c`\, `1258114e6d2f2cc8834da4fb6568ab0e2a1f40ac219a12f637aa6c6b6a3bb117`\, `e938c9217a67faf68e5ca37de233a044d51576704d89f77bfe6a146506c8bf5c`\, `db4afad68a6b675fb12a5093327452994ad4876baa7038273f7745e3c9d10127`\, `f88d8ba0205cf379a1f7c3571f2e70a0a3c7e2988f00c627ad10e09d3da226d4`\, `bb6b909f3079877627fb31eceafd7ef2c87ae42463f8826d56c38a0718fae08b`\, `84e874da4205c17f220d8ae44c992d8bf466948ba12d44bd5fc97fcc8da724eb`\, `a46b1f8c8bec6f7178697f9c1daa2e2702fcb599cfa7f61f0a2d967bac227548` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `804349469c19cf565d6c4a6d57fa32b93762ff1b1879b864b954102b125fb098` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `f6a72e86a1de0412c97fdd66ae463cf827c535bbb532858e86e3c59addd9824c` | none |
| c5 | `authorization_check` | 95 | `f6a72e86a1de0412c97fdd66ae463cf827c535bbb532858e86e3c59addd9824c` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `b44d01c5fccd10dbed6cfa41ad7669f2023dd9c3b0842010686ec18118b2852e` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `a566670de1becf6abed15458e939245845027c1c41ad26f77eab6b2a7d501634` | `18fd17a99e3f5f11be4558b8bb6fa62f56836283cae4797deb260352adcf100c` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `565759df73625c462c0f6cc5abd1a4751a1d7567731f1ea16a72bdcb0cbbc967`\, `59cd30f13d652aff71b1a0674f05a0fe676ca474030a99baffa069a2dd512022`\, `e93ea201f894950d401daec43632c5965b25cdaf4e12be961bb82e897c0ce84b`\, `a1d321543447a4a72704e72cc6fe6b8f0c353d0b94f6bd371548e41badf37575`\, `3b912d1ec9f078324e2bd6352b7232b2f96c71334a9840ca388341ea1e4f9dca`\, `01fdf1bbc5b91b026f2ed40b4b422926da3dc75a0dac425596374d261f280439`\, `3e2ae64d612b93ba22e5c55d0053b294ad1d0fb87ee5149f6fa7ef0b714b572d`\, `a361dfe89d6730aa99f9f5bc87db909236462fdfcb472616735c2fe8bd4774bb`\, `38524833b41e26d063777fea067d1dc1aa615699fcdc20e1a08e4e684c0de7a4`\, `fb6834747fca1011de3e1e2e094b1fd3e5a636322d6087ce01bf07f2c0aa27f6`\, `744736f3b82490c1376b2a9a96807910fe557378f561d624c597708d2efad2bf`\, `d4f39b6ce24450daf3d930af6acf85aa08762319681ae45bd607f3c44a7686d4`\, `4f1b1ea6805f666775a9447f386534d29ea91fb2ebf3a71a8081622b4cb567e8`\, `97c9f44e524c3ae225809e672f33d37692a9cd0bb363bd3d3b34df93ffb7db3a`\, `72c5f5faa53ac99a90e6e070ebbc015d497a59c4cf11d509ea355b16cfb63b19`\, `b6f51ab6093e092ed63a433b7aaf9823532506b923fb87655627e1f118f9544a`\, `e47d3babfe3dac0fc699253941a3409e8234f38ac0a345ce31bcad111473e737`\, `5758454dd6bf3d2d4658c9086088c2f690a4bfc89d1aace26f5f2e122e2d9dd4`\, `31a81986241b6eb73a1cead8e3f5d6fd47edd9d70204eb208f269ab8b4efd9fa`\, `4cb8ed3a3a1be51847132b92ad3425e347a37681bce0a9eeb225267db59e8bb9`\, `bec22fa1e906a231bd4e065f85670c46a4e680f463a4e2edefba28c1991ded36`\, `a5be143d65e2eb87abfcb6b8e8c1ea44a706cc393c28b7be7ffa307a3c7d99a6`\, `7261e37871305a9d3adeb93bbd2019b70ac0d167abf7d0fe91578a5978562a00`\, `f344bb08bd55a342978e5cdec662eb4d297a03ff42a57a30c007f17d614013a1` | `e47e8b25030991292371beee14d74d75c9f93a5bcc152f27b38bb865ea027f08`\, `454d492fe4b28629809425876e9cb28e11b2a2ffe2fa3a6ccd24344f78643999`\, `7bf1221f9741fbd879e22f04c839cf235e14a3e59baaf9adb0a40bbb8381aa2d`\, `fa4d20cb0cda203f9cc334903f3dc82f1aea8933c727b5595a8f3e0c7c6ac9b1`\, `4b70130369214bca802c0c6f62a91606ed3a5ed17840a875301bbd6a7fc347b3`\, `5341c4d48ffe00b6d6e4fbbd87178be11c172376bc9ba9505e34ab8c20615bed`\, `c360d5eeef2b8fb62be18a27e65e3fbc839775e15ce7d6958de31e591804bd88`\, `b5694512a64e9e514ad51d1f9496635455926791cf43fb7cc17e961cdb5f63a1`\, `25795282a2c0bae101d7e85e3558c5eaa5490aa4c20d3b04639d57d135ff4909`\, `43c9600be0c7514276798ebdf18ba2a09f78ebce7fef08b6c048209679380644`\, `ff10b2ac38f49f0803365303edc9615735f826fc9304d9d5890c505f58e10c5d`\, `c3df256484f1530d6a80692ddcd5195ca647000b0ca4ad6f3709b9641a5bfb31`\, `409a2de4b001c3611e74ca5bd177a84255ea34127f0e21fe042850506a7d39c2`\, `3f271d4064e4ae34a42f43add1cc28068a78912df010df4946aff9d8d6e6f0a8`\, `731e951d1f9127fca5f652d4e4b24a4991d4c53e2aef991e4cc351d4b2a7981b`\, `fd09be62deba592550249e0318fc816b2e7fb939a3b888253d9aea4fd756fd08`\, `e6f05e45c7ff3ea44fb4810741a7b54c735e66196e1972dd5e2bd33075bd8827`\, `b15432c648a6bba385de2474dceb732d40339bae0952f9e90f8a0582f798ec7d`\, `2f99e365c8846e2e8a570cb873d8233a82032c0d5cea3737f21d5f46654c45b5`\, `86c7ca5e0bcef1118c64be2bf07724b2965536843e8268acade71affcd8ab65f`\, `7ad7bb6210441f7acd64da3812fbbd8c96626675d764245158a0267b7f388217`\, `09c7feb8ab49b8e7b7017f4e598f8b183bbf2859d02476628ac1e9b74f7730d9`\, `ba6f2000106042db218d897c1e561458da282f942c445b8e5618c50017869232`\, `85ce0a39a07aaeafa4237c3edc2589553d4914b2d2ae672554fcce05521f570b` |
| c10 | `call` | 7 | `804349469c19cf565d6c4a6d57fa32b93762ff1b1879b864b954102b125fb098` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9` |
| c11 | `plan` | 95 | `f6a72e86a1de0412c97fdd66ae463cf827c535bbb532858e86e3c59addd9824c` | none |
| c12 | `call` | 7 | `804349469c19cf565d6c4a6d57fa32b93762ff1b1879b864b954102b125fb098` | `1accefcb72183bec12086a1b26231037aaf4c036e48f90bdbf9a34932818ddd9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `565759df73625c462c0f6cc5abd1a4751a1d7567731f1ea16a72bdcb0cbbc967`\, `38524833b41e26d063777fea067d1dc1aa615699fcdc20e1a08e4e684c0de7a4`\, `fb6834747fca1011de3e1e2e094b1fd3e5a636322d6087ce01bf07f2c0aa27f6`\, `1c80c22f61f40b41cc04932ed4fa603c47f0d94fd2ed2eafe1de205824fef733` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `59cd30f13d652aff71b1a0674f05a0fe676ca474030a99baffa069a2dd512022`\, `744736f3b82490c1376b2a9a96807910fe557378f561d624c597708d2efad2bf`\, `d4f39b6ce24450daf3d930af6acf85aa08762319681ae45bd607f3c44a7686d4`\, `233744a118719eaa63395669d6e39e482cabf543a8de40e923ac1d962673b78c` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `e93ea201f894950d401daec43632c5965b25cdaf4e12be961bb82e897c0ce84b`\, `4f1b1ea6805f666775a9447f386534d29ea91fb2ebf3a71a8081622b4cb567e8`\, `97c9f44e524c3ae225809e672f33d37692a9cd0bb363bd3d3b34df93ffb7db3a`\, `1258114e6d2f2cc8834da4fb6568ab0e2a1f40ac219a12f637aa6c6b6a3bb117` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `a1d321543447a4a72704e72cc6fe6b8f0c353d0b94f6bd371548e41badf37575`\, `72c5f5faa53ac99a90e6e070ebbc015d497a59c4cf11d509ea355b16cfb63b19`\, `b6f51ab6093e092ed63a433b7aaf9823532506b923fb87655627e1f118f9544a`\, `e938c9217a67faf68e5ca37de233a044d51576704d89f77bfe6a146506c8bf5c` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `3b912d1ec9f078324e2bd6352b7232b2f96c71334a9840ca388341ea1e4f9dca`\, `e47d3babfe3dac0fc699253941a3409e8234f38ac0a345ce31bcad111473e737`\, `5758454dd6bf3d2d4658c9086088c2f690a4bfc89d1aace26f5f2e122e2d9dd4`\, `db4afad68a6b675fb12a5093327452994ad4876baa7038273f7745e3c9d10127` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `01fdf1bbc5b91b026f2ed40b4b422926da3dc75a0dac425596374d261f280439`\, `31a81986241b6eb73a1cead8e3f5d6fd47edd9d70204eb208f269ab8b4efd9fa`\, `4cb8ed3a3a1be51847132b92ad3425e347a37681bce0a9eeb225267db59e8bb9`\, `f88d8ba0205cf379a1f7c3571f2e70a0a3c7e2988f00c627ad10e09d3da226d4` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `3e2ae64d612b93ba22e5c55d0053b294ad1d0fb87ee5149f6fa7ef0b714b572d`\, `bec22fa1e906a231bd4e065f85670c46a4e680f463a4e2edefba28c1991ded36`\, `a5be143d65e2eb87abfcb6b8e8c1ea44a706cc393c28b7be7ffa307a3c7d99a6`\, `84e874da4205c17f220d8ae44c992d8bf466948ba12d44bd5fc97fcc8da724eb` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `a361dfe89d6730aa99f9f5bc87db909236462fdfcb472616735c2fe8bd4774bb`\, `7261e37871305a9d3adeb93bbd2019b70ac0d167abf7d0fe91578a5978562a00`\, `f344bb08bd55a342978e5cdec662eb4d297a03ff42a57a30c007f17d614013a1`\, `a46b1f8c8bec6f7178697f9c1daa2e2702fcb599cfa7f61f0a2d967bac227548` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `01fdf1bbc5b91b026f2ed40b4b422926da3dc75a0dac425596374d261f280439`\, `31a81986241b6eb73a1cead8e3f5d6fd47edd9d70204eb208f269ab8b4efd9fa`\, `4cb8ed3a3a1be51847132b92ad3425e347a37681bce0a9eeb225267db59e8bb9`\, `bb6b909f3079877627fb31eceafd7ef2c87ae42463f8826d56c38a0718fae08b` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `565759df73625c462c0f6cc5abd1a4751a1d7567731f1ea16a72bdcb0cbbc967`\, `38524833b41e26d063777fea067d1dc1aa615699fcdc20e1a08e4e684c0de7a4`\, `fb6834747fca1011de3e1e2e094b1fd3e5a636322d6087ce01bf07f2c0aa27f6`\, `a96208f29cda982dcb5d41f59f6e32b6413e99298d8a8e2d86e5029831b6e802` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `a566670de1becf6abed15458e939245845027c1c41ad26f77eab6b2a7d501634`\, `1f8e81d86002eab8a2417e9ff2b9f3bf3ce7da844959555c8a231ca6bf653855` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `b44d01c5fccd10dbed6cfa41ad7669f2023dd9c3b0842010686ec18118b2852e`\, `020a6e76fb7c244bef0a6b8ec6364b97fd61d62e7a2b8f0a344aa50e4a89099c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `804349469c19cf565d6c4a6d57fa32b93762ff1b1879b864b954102b125fb098`\, `5d7699d7694993452a0cc930a51ac6b2648ae056b710eade0369d164c369c8f8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `565759df73625c462c0f6cc5abd1a4751a1d7567731f1ea16a72bdcb0cbbc967`\, `94b0e2c6e63ec46f0357aa20563b1af3a7e2da001ceef8cdb75382853fe23483` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `59cd30f13d652aff71b1a0674f05a0fe676ca474030a99baffa069a2dd512022`\, `4d37b880a0399fab357039a580b2427e830340f0efe8206a5a35fda8202d61ae` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `e93ea201f894950d401daec43632c5965b25cdaf4e12be961bb82e897c0ce84b`\, `da9196fe10cff0a11a937962d17d962528fb4087292334b32d24a21556476316` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `a1d321543447a4a72704e72cc6fe6b8f0c353d0b94f6bd371548e41badf37575`\, `0d7d66cc190b151594e5723c725e74be728032af23550a30921e699a5ce6bfb0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `3b912d1ec9f078324e2bd6352b7232b2f96c71334a9840ca388341ea1e4f9dca`\, `02f8e5b1b7e32132124b08a59ba53ecdd0b242bfaabd6d8448bac5131728165a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `01fdf1bbc5b91b026f2ed40b4b422926da3dc75a0dac425596374d261f280439`\, `bb16791dd8dd1c5b2a3b26bc8b8bc6fee3bf0480d59f3606ff7d834f5e2deb93` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `3e2ae64d612b93ba22e5c55d0053b294ad1d0fb87ee5149f6fa7ef0b714b572d`\, `9a27ecc89cb8e9bd86f053a04187fc03a3c3d6890a9fc4a503211f7f377c112a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `a361dfe89d6730aa99f9f5bc87db909236462fdfcb472616735c2fe8bd4774bb`\, `7624f03238b943a00d3271743c53bd0815dfc705923c6a0fe6156c2248e73515` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `38524833b41e26d063777fea067d1dc1aa615699fcdc20e1a08e4e684c0de7a4`\, `27882fbf635e00531728b5b253f2d439c43bb7e91a88a85c5d4a8fe32199572a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `fb6834747fca1011de3e1e2e094b1fd3e5a636322d6087ce01bf07f2c0aa27f6`\, `63136bd27d4bcf0862c9a7340aa44dfef7f1a3288f1f332338e60d7cba29ebee` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `744736f3b82490c1376b2a9a96807910fe557378f561d624c597708d2efad2bf`\, `168368f42654ca85d3ef333cd4a07b4ded3c9d69052002bc7cca49d9acca7bde` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `d4f39b6ce24450daf3d930af6acf85aa08762319681ae45bd607f3c44a7686d4`\, `e0a442ff3360846f71fa9c7ba80985a4418c25c7b6e6453caad23cd320d231a3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `4f1b1ea6805f666775a9447f386534d29ea91fb2ebf3a71a8081622b4cb567e8`\, `f6b4004070e391cdd9012a2054c1af5a331ef02144e35b402688afe6d71c335c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `97c9f44e524c3ae225809e672f33d37692a9cd0bb363bd3d3b34df93ffb7db3a`\, `50d51a0ec187f1dd573cd3294c30d4f716000eec904dbb188014a889b816aee1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `72c5f5faa53ac99a90e6e070ebbc015d497a59c4cf11d509ea355b16cfb63b19`\, `60c8c0feb54333bfe29e4d4abd8f827974681e45cb7425bc6f748af8c2fc6765` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `b6f51ab6093e092ed63a433b7aaf9823532506b923fb87655627e1f118f9544a`\, `9bb675ef9aa6542981691a8af073a5ed973003ddd24996780cc7cc546454e08e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `e47d3babfe3dac0fc699253941a3409e8234f38ac0a345ce31bcad111473e737`\, `b8de61d2f66a228235cdaca6cffcbe13d3543dbf7f699c2b9b10725b9ada159b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `5758454dd6bf3d2d4658c9086088c2f690a4bfc89d1aace26f5f2e122e2d9dd4`\, `f6be02786b09688ae918485c272cf6dc3a0e839717eaf700d65eb640333e3c64` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `31a81986241b6eb73a1cead8e3f5d6fd47edd9d70204eb208f269ab8b4efd9fa`\, `394d1cce4ed55150ff25168e40ca762ca6d186b8e5b230fc7de2b9ef4ef5619e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `4cb8ed3a3a1be51847132b92ad3425e347a37681bce0a9eeb225267db59e8bb9`\, `6a3cade0deba88a77a75dcbb4d7efff4968308e2086b3308ca2775b513829917` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `bec22fa1e906a231bd4e065f85670c46a4e680f463a4e2edefba28c1991ded36`\, `196652e7055a26cd1fd6e7b05b5c0e63d4cebf568451a87817d9e929e9cba9cb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `a5be143d65e2eb87abfcb6b8e8c1ea44a706cc393c28b7be7ffa307a3c7d99a6`\, `ae0eab5668d99a1206eaf042c86bc37c4535a720a1d457da5bbd84a64ff90565` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `7261e37871305a9d3adeb93bbd2019b70ac0d167abf7d0fe91578a5978562a00`\, `39ff147b3677a033d446c2c674a9561b0ca08fda95bb845ea64c4b9d85d4b2ce` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `f344bb08bd55a342978e5cdec662eb4d297a03ff42a57a30c007f17d614013a1`\, `f6a72e86a1de0412c97fdd66ae463cf827c535bbb532858e86e3c59addd9824c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `a566670de1becf6abed15458e939245845027c1c41ad26f77eab6b2a7d501634`\, `b44d01c5fccd10dbed6cfa41ad7669f2023dd9c3b0842010686ec18118b2852e`\, `804349469c19cf565d6c4a6d57fa32b93762ff1b1879b864b954102b125fb098`\, `565759df73625c462c0f6cc5abd1a4751a1d7567731f1ea16a72bdcb0cbbc967`\, `59cd30f13d652aff71b1a0674f05a0fe676ca474030a99baffa069a2dd512022`\, `e93ea201f894950d401daec43632c5965b25cdaf4e12be961bb82e897c0ce84b`\, `a1d321543447a4a72704e72cc6fe6b8f0c353d0b94f6bd371548e41badf37575`\, `3b912d1ec9f078324e2bd6352b7232b2f96c71334a9840ca388341ea1e4f9dca`\, `01fdf1bbc5b91b026f2ed40b4b422926da3dc75a0dac425596374d261f280439`\, `3e2ae64d612b93ba22e5c55d0053b294ad1d0fb87ee5149f6fa7ef0b714b572d`\, `a361dfe89d6730aa99f9f5bc87db909236462fdfcb472616735c2fe8bd4774bb`\, `38524833b41e26d063777fea067d1dc1aa615699fcdc20e1a08e4e684c0de7a4`\, `fb6834747fca1011de3e1e2e094b1fd3e5a636322d6087ce01bf07f2c0aa27f6`\, `744736f3b82490c1376b2a9a96807910fe557378f561d624c597708d2efad2bf`\, `d4f39b6ce24450daf3d930af6acf85aa08762319681ae45bd607f3c44a7686d4`\, `4f1b1ea6805f666775a9447f386534d29ea91fb2ebf3a71a8081622b4cb567e8`\, `97c9f44e524c3ae225809e672f33d37692a9cd0bb363bd3d3b34df93ffb7db3a`\, `72c5f5faa53ac99a90e6e070ebbc015d497a59c4cf11d509ea355b16cfb63b19`\, `b6f51ab6093e092ed63a433b7aaf9823532506b923fb87655627e1f118f9544a`\, `e47d3babfe3dac0fc699253941a3409e8234f38ac0a345ce31bcad111473e737`\, `5758454dd6bf3d2d4658c9086088c2f690a4bfc89d1aace26f5f2e122e2d9dd4`\, `31a81986241b6eb73a1cead8e3f5d6fd47edd9d70204eb208f269ab8b4efd9fa`\, `4cb8ed3a3a1be51847132b92ad3425e347a37681bce0a9eeb225267db59e8bb9`\, `bec22fa1e906a231bd4e065f85670c46a4e680f463a4e2edefba28c1991ded36`\, `a5be143d65e2eb87abfcb6b8e8c1ea44a706cc393c28b7be7ffa307a3c7d99a6`\, `7261e37871305a9d3adeb93bbd2019b70ac0d167abf7d0fe91578a5978562a00`\, `f344bb08bd55a342978e5cdec662eb4d297a03ff42a57a30c007f17d614013a1`\, `1f8e81d86002eab8a2417e9ff2b9f3bf3ce7da844959555c8a231ca6bf653855`\, `020a6e76fb7c244bef0a6b8ec6364b97fd61d62e7a2b8f0a344aa50e4a89099c`\, `5d7699d7694993452a0cc930a51ac6b2648ae056b710eade0369d164c369c8f8`\, `94b0e2c6e63ec46f0357aa20563b1af3a7e2da001ceef8cdb75382853fe23483`\, `4d37b880a0399fab357039a580b2427e830340f0efe8206a5a35fda8202d61ae`\, `da9196fe10cff0a11a937962d17d962528fb4087292334b32d24a21556476316`\, `0d7d66cc190b151594e5723c725e74be728032af23550a30921e699a5ce6bfb0`\, `02f8e5b1b7e32132124b08a59ba53ecdd0b242bfaabd6d8448bac5131728165a`\, `bb16791dd8dd1c5b2a3b26bc8b8bc6fee3bf0480d59f3606ff7d834f5e2deb93`\, `9a27ecc89cb8e9bd86f053a04187fc03a3c3d6890a9fc4a503211f7f377c112a`\, `7624f03238b943a00d3271743c53bd0815dfc705923c6a0fe6156c2248e73515`\, `27882fbf635e00531728b5b253f2d439c43bb7e91a88a85c5d4a8fe32199572a`\, `63136bd27d4bcf0862c9a7340aa44dfef7f1a3288f1f332338e60d7cba29ebee`\, `168368f42654ca85d3ef333cd4a07b4ded3c9d69052002bc7cca49d9acca7bde`\, `e0a442ff3360846f71fa9c7ba80985a4418c25c7b6e6453caad23cd320d231a3`\, `f6b4004070e391cdd9012a2054c1af5a331ef02144e35b402688afe6d71c335c`\, `50d51a0ec187f1dd573cd3294c30d4f716000eec904dbb188014a889b816aee1`\, `60c8c0feb54333bfe29e4d4abd8f827974681e45cb7425bc6f748af8c2fc6765`\, `9bb675ef9aa6542981691a8af073a5ed973003ddd24996780cc7cc546454e08e`\, `b8de61d2f66a228235cdaca6cffcbe13d3543dbf7f699c2b9b10725b9ada159b`\, `f6be02786b09688ae918485c272cf6dc3a0e839717eaf700d65eb640333e3c64`\, `394d1cce4ed55150ff25168e40ca762ca6d186b8e5b230fc7de2b9ef4ef5619e`\, `6a3cade0deba88a77a75dcbb4d7efff4968308e2086b3308ca2775b513829917`\, `196652e7055a26cd1fd6e7b05b5c0e63d4cebf568451a87817d9e929e9cba9cb`\, `ae0eab5668d99a1206eaf042c86bc37c4535a720a1d457da5bbd84a64ff90565`\, `39ff147b3677a033d446c2c674a9561b0ca08fda95bb845ea64c4b9d85d4b2ce`\, `f6a72e86a1de0412c97fdd66ae463cf827c535bbb532858e86e3c59addd9824c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
