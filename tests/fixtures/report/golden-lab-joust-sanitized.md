# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/20`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\. The engagement\'s id and the run ids are printed as they were typed\, so an id that names a client names it here\.

As of audit chain entry 95\, hash `cff0900ef1df8d02bfc7b7ad0ee4e7a048b08d3eb49cfb52683a97f96d74796f`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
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

## 3\. Methodology

- Lane `scout`\, tool `naabu`\, profile (empty)\: 1 finished call\. <!--claim:c7-->
- Lane `scout`\, tool `nmap`\, profile (empty)\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `request`\: 24 finished calls\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Approval basis `none`\: 27 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings Knight\'s verifier confirmed appear here\, and each names its proof\: a replay by a second tool\, a callback to Knight\'s own listener\, or the repeated reads of the call that found it\.

### Finding `F-6d824f115fe44484c6722306`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.707000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.711000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b3755bca448d7990575e0765`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-d39c7f64c183`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.713000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-3f32f1159768dd51b810f05b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-3343db3bc85f`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.715000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e6a797ae28d75e83709e9624`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4d6d473b9832`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.717000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ad67e2b31c28fa192f225868`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.719000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-83e6f9fc3ac29d2441e62a5a`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4c728c8254df`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.723000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5200f1ebd9c4e27ff8f6fb49`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-19d81cb92db8`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.725000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-243fffda0fc1cd3814c0e603`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.721000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-28554002a036a37115316604`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.709000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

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

- Not fully tested\: target `H-30ada0aebf60`\, lane `web`\, tool `zap`\, profile `baseline`\, 1 call on port 3000\: no sound count of the checks that got an answer is on record\, so what did not match is not shown absent\. <!--claim:c10-->

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `7164f8994c2524d42831118a233dabf68e693f13b22e60e226f44d956b112cc7`\, `144d43f1cbc54c705f6a13373887f7607cda53c3f39017112579ea320942a616`\, `6fe82e8fb1e7a3572decae604b300169731ed0da6f66bda9cf8f2e65f2b894b0`\, `3922d32c44d4d6f77fc6f3799965ce243fd88290a0b8b6d59c805feab00eb54f`\, `54c88119a37e790e3df112f9709379aa35df1dcffbb59a5319c16f9f9a836862`\, `82b203a52c863b1a40c5febee9932b597491895fc59b3449e1cfac553b9c4ff5`\, `3963742c09038cabba875662aae57b73155c1fe5220697ab36f4cf0f9e66719e`\, `422140acaec9a0f81a70389be2260b406690af5218822195c316b23ca5793059`\, `026850206e44b0d950170d0e942d6e7eecb97f12384f2315a6d4f028955ba789`\, `859133450c0b116a86bb02a12597d6c8861d66b23f08fc52eeb04664ffc76a5b`\, `c4d132ef73b1f61c097110773f281ca4c14e7d8b13a88608df3b4cb755a90352`\, `815a0b2506f2752062dd78851c40d6fec3ff8fc7e8b5296e49ef4da39be7fa89`\, `c5ca40fecf5ba821550adf6e19b2f7ff350858d1591174df95377f443f32d159`\, `b4a93f8e91839aba61c283f0eda085a2d3a2274a98af38ed4fcbbc4f62802309`\, `f07b9614cf5ad55050fe63ff54708b8a7be7a2a20ea20daaf36830d8c38b015c`\, `c4dcbcd75640158714679c6774ef3925e4a17e8ec84a2bd2d0506edfa1e6c650`\, `52f0e3366d39fee040785c946cbb4abd43eb25a49a6a565a8701006e4718539b`\, `cb329531d816ad76ebbb629dc0979905a03eb7af21af5da0f2fc51a024e48be8`\, `f285b51e3379758ee8cb4ecaacc05160118ae239e37b49f714937b2344b2ebe1`\, `118204338226f8e27f571b66f0238dbb5e85ffd58bfa687ef87332885b259e7c`\, `fa2dce8233865762aeaf8ae009c5b46caeb35a0772aa202585cc9c8e6a386b72`\, `dc72f8b284f4a3c365cb037d3ce9a521ccaadb58956b1ebb7cdf3fc1e8b27aa5`\, `1b4325bef230c6433d025b08093f9242f7283bd53d9a23cac5f02b6caa55129a`\, `66dbb1e774efb5b9697ba33b9f2b45bff8441e9f019c5b63c448ca4bc5b7467e`\, `bec1dc18b1ab309752a742b85ac70873b1c8c4aa0ebcfd38e499b8ff50275fed`\, `a7281a7e20d27a74d1203ef70ba03ab8175eaf5b70f9ceca3532cc7039c0c712`\, `e711fe30e1e97598dbe1a16f57fb839c3e5054e333fdc5496f49a1a450dca8ee` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `6fe82e8fb1e7a3572decae604b300169731ed0da6f66bda9cf8f2e65f2b894b0`\, `3922d32c44d4d6f77fc6f3799965ce243fd88290a0b8b6d59c805feab00eb54f`\, `54c88119a37e790e3df112f9709379aa35df1dcffbb59a5319c16f9f9a836862`\, `82b203a52c863b1a40c5febee9932b597491895fc59b3449e1cfac553b9c4ff5`\, `3963742c09038cabba875662aae57b73155c1fe5220697ab36f4cf0f9e66719e`\, `422140acaec9a0f81a70389be2260b406690af5218822195c316b23ca5793059`\, `026850206e44b0d950170d0e942d6e7eecb97f12384f2315a6d4f028955ba789`\, `859133450c0b116a86bb02a12597d6c8861d66b23f08fc52eeb04664ffc76a5b`\, `c4d132ef73b1f61c097110773f281ca4c14e7d8b13a88608df3b4cb755a90352`\, `815a0b2506f2752062dd78851c40d6fec3ff8fc7e8b5296e49ef4da39be7fa89`\, `c5ca40fecf5ba821550adf6e19b2f7ff350858d1591174df95377f443f32d159`\, `b4a93f8e91839aba61c283f0eda085a2d3a2274a98af38ed4fcbbc4f62802309`\, `f07b9614cf5ad55050fe63ff54708b8a7be7a2a20ea20daaf36830d8c38b015c`\, `c4dcbcd75640158714679c6774ef3925e4a17e8ec84a2bd2d0506edfa1e6c650`\, `52f0e3366d39fee040785c946cbb4abd43eb25a49a6a565a8701006e4718539b`\, `cb329531d816ad76ebbb629dc0979905a03eb7af21af5da0f2fc51a024e48be8`\, `f285b51e3379758ee8cb4ecaacc05160118ae239e37b49f714937b2344b2ebe1`\, `118204338226f8e27f571b66f0238dbb5e85ffd58bfa687ef87332885b259e7c`\, `fa2dce8233865762aeaf8ae009c5b46caeb35a0772aa202585cc9c8e6a386b72`\, `dc72f8b284f4a3c365cb037d3ce9a521ccaadb58956b1ebb7cdf3fc1e8b27aa5`\, `1b4325bef230c6433d025b08093f9242f7283bd53d9a23cac5f02b6caa55129a`\, `66dbb1e774efb5b9697ba33b9f2b45bff8441e9f019c5b63c448ca4bc5b7467e`\, `bec1dc18b1ab309752a742b85ac70873b1c8c4aa0ebcfd38e499b8ff50275fed`\, `a7281a7e20d27a74d1203ef70ba03ab8175eaf5b70f9ceca3532cc7039c0c712`\, `e711fe30e1e97598dbe1a16f57fb839c3e5054e333fdc5496f49a1a450dca8ee`\, `a786b732cee802a93ee168d2a490221c740dbcba52ff67e63bd1943cc640dc23`\, `9e9e9e2f0dca7a0416ce105bbd65c91eb30eaf3478471b5c787ce641aca965f4`\, `9b332a5fd7f26921de519363162892c8244db74a9a2fe3d4be05ada9eaad7f36`\, `64af7ca6d84046ca08ac26cb22b5871296437dafd63a3e148d3a45da0c05d199`\, `7366ac3b370ba108da7ca12d0391430f03422e51d0f8366c74d7a3a7ee429ae6`\, `3cb818eb5594f08917d177d54332e62aed543e8582936015566a84d39715fe10`\, `b8d3a557b90a937f9781fa51f5a731d6663d76e587c0d59a5cb6b120c4b791d3`\, `475492a3b55deb084df9f280944b960e65bb0a029be935b493c99a85b0e69a58`\, `567dd488250a6d6683e06fe2990d9bc0483e2d4ab4afb3e91a9e9f18445f3340`\, `f0a7fb327159464c23423a3f0f80d6d399904f97f68d31f2bccd8f9b4cf156c9` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `6fe82e8fb1e7a3572decae604b300169731ed0da6f66bda9cf8f2e65f2b894b0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `cff0900ef1df8d02bfc7b7ad0ee4e7a048b08d3eb49cfb52683a97f96d74796f` | none |
| c5 | `authorization_check` | 95 | `cff0900ef1df8d02bfc7b7ad0ee4e7a048b08d3eb49cfb52683a97f96d74796f` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `144d43f1cbc54c705f6a13373887f7607cda53c3f39017112579ea320942a616` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc` |
| c8 | `call` | 3 | `7164f8994c2524d42831118a233dabf68e693f13b22e60e226f44d956b112cc7` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `3922d32c44d4d6f77fc6f3799965ce243fd88290a0b8b6d59c805feab00eb54f`\, `54c88119a37e790e3df112f9709379aa35df1dcffbb59a5319c16f9f9a836862`\, `82b203a52c863b1a40c5febee9932b597491895fc59b3449e1cfac553b9c4ff5`\, `3963742c09038cabba875662aae57b73155c1fe5220697ab36f4cf0f9e66719e`\, `422140acaec9a0f81a70389be2260b406690af5218822195c316b23ca5793059`\, `026850206e44b0d950170d0e942d6e7eecb97f12384f2315a6d4f028955ba789`\, `859133450c0b116a86bb02a12597d6c8861d66b23f08fc52eeb04664ffc76a5b`\, `c4d132ef73b1f61c097110773f281ca4c14e7d8b13a88608df3b4cb755a90352`\, `815a0b2506f2752062dd78851c40d6fec3ff8fc7e8b5296e49ef4da39be7fa89`\, `c5ca40fecf5ba821550adf6e19b2f7ff350858d1591174df95377f443f32d159`\, `b4a93f8e91839aba61c283f0eda085a2d3a2274a98af38ed4fcbbc4f62802309`\, `f07b9614cf5ad55050fe63ff54708b8a7be7a2a20ea20daaf36830d8c38b015c`\, `c4dcbcd75640158714679c6774ef3925e4a17e8ec84a2bd2d0506edfa1e6c650`\, `52f0e3366d39fee040785c946cbb4abd43eb25a49a6a565a8701006e4718539b`\, `cb329531d816ad76ebbb629dc0979905a03eb7af21af5da0f2fc51a024e48be8`\, `f285b51e3379758ee8cb4ecaacc05160118ae239e37b49f714937b2344b2ebe1`\, `118204338226f8e27f571b66f0238dbb5e85ffd58bfa687ef87332885b259e7c`\, `fa2dce8233865762aeaf8ae009c5b46caeb35a0772aa202585cc9c8e6a386b72`\, `dc72f8b284f4a3c365cb037d3ce9a521ccaadb58956b1ebb7cdf3fc1e8b27aa5`\, `1b4325bef230c6433d025b08093f9242f7283bd53d9a23cac5f02b6caa55129a`\, `66dbb1e774efb5b9697ba33b9f2b45bff8441e9f019c5b63c448ca4bc5b7467e`\, `bec1dc18b1ab309752a742b85ac70873b1c8c4aa0ebcfd38e499b8ff50275fed`\, `a7281a7e20d27a74d1203ef70ba03ab8175eaf5b70f9ceca3532cc7039c0c712`\, `e711fe30e1e97598dbe1a16f57fb839c3e5054e333fdc5496f49a1a450dca8ee` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `6fe82e8fb1e7a3572decae604b300169731ed0da6f66bda9cf8f2e65f2b894b0` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9` |
| c11 | `plan` | 95 | `cff0900ef1df8d02bfc7b7ad0ee4e7a048b08d3eb49cfb52683a97f96d74796f` | none |
| c12 | `call` | 7 | `6fe82e8fb1e7a3572decae604b300169731ed0da6f66bda9cf8f2e65f2b894b0` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `3922d32c44d4d6f77fc6f3799965ce243fd88290a0b8b6d59c805feab00eb54f`\, `815a0b2506f2752062dd78851c40d6fec3ff8fc7e8b5296e49ef4da39be7fa89`\, `c5ca40fecf5ba821550adf6e19b2f7ff350858d1591174df95377f443f32d159`\, `a786b732cee802a93ee168d2a490221c740dbcba52ff67e63bd1943cc640dc23` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `54c88119a37e790e3df112f9709379aa35df1dcffbb59a5319c16f9f9a836862`\, `b4a93f8e91839aba61c283f0eda085a2d3a2274a98af38ed4fcbbc4f62802309`\, `f07b9614cf5ad55050fe63ff54708b8a7be7a2a20ea20daaf36830d8c38b015c`\, `9b332a5fd7f26921de519363162892c8244db74a9a2fe3d4be05ada9eaad7f36` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `82b203a52c863b1a40c5febee9932b597491895fc59b3449e1cfac553b9c4ff5`\, `c4dcbcd75640158714679c6774ef3925e4a17e8ec84a2bd2d0506edfa1e6c650`\, `52f0e3366d39fee040785c946cbb4abd43eb25a49a6a565a8701006e4718539b`\, `64af7ca6d84046ca08ac26cb22b5871296437dafd63a3e148d3a45da0c05d199` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `3963742c09038cabba875662aae57b73155c1fe5220697ab36f4cf0f9e66719e`\, `cb329531d816ad76ebbb629dc0979905a03eb7af21af5da0f2fc51a024e48be8`\, `f285b51e3379758ee8cb4ecaacc05160118ae239e37b49f714937b2344b2ebe1`\, `7366ac3b370ba108da7ca12d0391430f03422e51d0f8366c74d7a3a7ee429ae6` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `422140acaec9a0f81a70389be2260b406690af5218822195c316b23ca5793059`\, `118204338226f8e27f571b66f0238dbb5e85ffd58bfa687ef87332885b259e7c`\, `fa2dce8233865762aeaf8ae009c5b46caeb35a0772aa202585cc9c8e6a386b72`\, `3cb818eb5594f08917d177d54332e62aed543e8582936015566a84d39715fe10` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `026850206e44b0d950170d0e942d6e7eecb97f12384f2315a6d4f028955ba789`\, `dc72f8b284f4a3c365cb037d3ce9a521ccaadb58956b1ebb7cdf3fc1e8b27aa5`\, `1b4325bef230c6433d025b08093f9242f7283bd53d9a23cac5f02b6caa55129a`\, `b8d3a557b90a937f9781fa51f5a731d6663d76e587c0d59a5cb6b120c4b791d3` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `859133450c0b116a86bb02a12597d6c8861d66b23f08fc52eeb04664ffc76a5b`\, `66dbb1e774efb5b9697ba33b9f2b45bff8441e9f019c5b63c448ca4bc5b7467e`\, `bec1dc18b1ab309752a742b85ac70873b1c8c4aa0ebcfd38e499b8ff50275fed`\, `567dd488250a6d6683e06fe2990d9bc0483e2d4ab4afb3e91a9e9f18445f3340` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `c4d132ef73b1f61c097110773f281ca4c14e7d8b13a88608df3b4cb755a90352`\, `a7281a7e20d27a74d1203ef70ba03ab8175eaf5b70f9ceca3532cc7039c0c712`\, `e711fe30e1e97598dbe1a16f57fb839c3e5054e333fdc5496f49a1a450dca8ee`\, `f0a7fb327159464c23423a3f0f80d6d399904f97f68d31f2bccd8f9b4cf156c9` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `026850206e44b0d950170d0e942d6e7eecb97f12384f2315a6d4f028955ba789`\, `dc72f8b284f4a3c365cb037d3ce9a521ccaadb58956b1ebb7cdf3fc1e8b27aa5`\, `1b4325bef230c6433d025b08093f9242f7283bd53d9a23cac5f02b6caa55129a`\, `475492a3b55deb084df9f280944b960e65bb0a029be935b493c99a85b0e69a58` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `3922d32c44d4d6f77fc6f3799965ce243fd88290a0b8b6d59c805feab00eb54f`\, `815a0b2506f2752062dd78851c40d6fec3ff8fc7e8b5296e49ef4da39be7fa89`\, `c5ca40fecf5ba821550adf6e19b2f7ff350858d1591174df95377f443f32d159`\, `9e9e9e2f0dca7a0416ce105bbd65c91eb30eaf3478471b5c787ce641aca965f4` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `7164f8994c2524d42831118a233dabf68e693f13b22e60e226f44d956b112cc7`\, `1c2b3c8dea44660eebbf5e8f7df5d2ea5af33230e2460b6efd48ad6e2674cdaa` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `144d43f1cbc54c705f6a13373887f7607cda53c3f39017112579ea320942a616`\, `353eff3f20b9b88438ffc2d17c46962cd07f89ce225c7f33aba507e11a82a9bb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `6fe82e8fb1e7a3572decae604b300169731ed0da6f66bda9cf8f2e65f2b894b0`\, `8c8e630daee0e66c02d1d4ed6c916bab5b3a128ebbc1e6039c89c6326095715d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `3922d32c44d4d6f77fc6f3799965ce243fd88290a0b8b6d59c805feab00eb54f`\, `8f90aa07390bb601de615040a9d0aceeb5f4481ad8b87ccccb7b9397619e5610` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `54c88119a37e790e3df112f9709379aa35df1dcffbb59a5319c16f9f9a836862`\, `dbd00bf712147c2eca25aa81c8a45c2a466026df01020dac35b84b174c6256f1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `82b203a52c863b1a40c5febee9932b597491895fc59b3449e1cfac553b9c4ff5`\, `982bc0f93c3c08a46fa8d0f864d2efd899c97e740a45dbeecae68086164938d8` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `3963742c09038cabba875662aae57b73155c1fe5220697ab36f4cf0f9e66719e`\, `987311d2111d80df7e6eef3bb479611abeaa41b7ba85ee87b87d261528420870` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `422140acaec9a0f81a70389be2260b406690af5218822195c316b23ca5793059`\, `4225aac8069b205ce940c6510d32e0fcd8a0aee23ab924ecad8b42cc781998ef` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `026850206e44b0d950170d0e942d6e7eecb97f12384f2315a6d4f028955ba789`\, `25340117b0cb3005de389fa24fd4532fcfd5b1138ccbcac7c185552f2ff717eb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `859133450c0b116a86bb02a12597d6c8861d66b23f08fc52eeb04664ffc76a5b`\, `d420f5c27fd7fbe738f4e007c5b3de4f431e263fb9f9a1a181cbe1c4be1ef2ee` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `c4d132ef73b1f61c097110773f281ca4c14e7d8b13a88608df3b4cb755a90352`\, `41dd85879c7c89515bfeb26d5c2c623416bf3e4b79fdcdc607c4049bc6c1b292` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `815a0b2506f2752062dd78851c40d6fec3ff8fc7e8b5296e49ef4da39be7fa89`\, `97f607581329f00e723b65e8e70fa98fdd7cd24eef7ff2162b749f5ece83b288` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `c5ca40fecf5ba821550adf6e19b2f7ff350858d1591174df95377f443f32d159`\, `8a33ac0d9b4cc28b29ace082894aa971ac8a5dd3e3549c8c18cab69ad814b542` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `b4a93f8e91839aba61c283f0eda085a2d3a2274a98af38ed4fcbbc4f62802309`\, `87620a623439cefea17475f42db30c13b3baa2a7d5055137e94c0a253c4ff2f6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `f07b9614cf5ad55050fe63ff54708b8a7be7a2a20ea20daaf36830d8c38b015c`\, `bbdafe0b953ee6d5a48acd2609004af25a7c7ccad785d0f401eb295099bcfa20` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `c4dcbcd75640158714679c6774ef3925e4a17e8ec84a2bd2d0506edfa1e6c650`\, `8cac3303cc6b56754dc5efb159dba5c61729c703d2a5af900414b5dc5eef410d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `52f0e3366d39fee040785c946cbb4abd43eb25a49a6a565a8701006e4718539b`\, `83d897bf08a3c2ae840f5b3299077dbd5a77a3d04d07780752e67686a7cfd9b5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `cb329531d816ad76ebbb629dc0979905a03eb7af21af5da0f2fc51a024e48be8`\, `f5780f5ff5c0b00a18d1ed846b97ece8238a04ce3528aa7142df10f2c5b53e40` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `f285b51e3379758ee8cb4ecaacc05160118ae239e37b49f714937b2344b2ebe1`\, `87b82ce8edf16d5b1639f92623b724d6281e00685e78bbb50a09ad75b1432ab5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `118204338226f8e27f571b66f0238dbb5e85ffd58bfa687ef87332885b259e7c`\, `ab11f4ecee3d6bafdbd4d156b8aaf06a47cdecdbae78b24a9656faec19e46c19` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `fa2dce8233865762aeaf8ae009c5b46caeb35a0772aa202585cc9c8e6a386b72`\, `b95c59932e36729f8793b9ca421e89ca99ff22a2b5c00070e9f3eb492d803041` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `dc72f8b284f4a3c365cb037d3ce9a521ccaadb58956b1ebb7cdf3fc1e8b27aa5`\, `c1347376f2f55b859ed69d8c994b4f6155a159f12c0d9821954ef1556471a2fe` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `1b4325bef230c6433d025b08093f9242f7283bd53d9a23cac5f02b6caa55129a`\, `d7ac5b697b41f4633e6fcc9521b912cd77f8651a18123a8a865f359f16ab2f7d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `66dbb1e774efb5b9697ba33b9f2b45bff8441e9f019c5b63c448ca4bc5b7467e`\, `8c1856328e2f1eeddd80061a9c5c0bce2d9b6335c4df363003cb7eccfc80450b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `bec1dc18b1ab309752a742b85ac70873b1c8c4aa0ebcfd38e499b8ff50275fed`\, `1a1a484fef42544a5b61c3ae96bbc0e65d53e8d2df95120cf4c82aeb6391b0e0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `a7281a7e20d27a74d1203ef70ba03ab8175eaf5b70f9ceca3532cc7039c0c712`\, `589e47b6f25ffe790a1b684d685d2820901db1f080a9e6b7f4be266d638467bb` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `e711fe30e1e97598dbe1a16f57fb839c3e5054e333fdc5496f49a1a450dca8ee`\, `cff0900ef1df8d02bfc7b7ad0ee4e7a048b08d3eb49cfb52683a97f96d74796f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `7164f8994c2524d42831118a233dabf68e693f13b22e60e226f44d956b112cc7`\, `144d43f1cbc54c705f6a13373887f7607cda53c3f39017112579ea320942a616`\, `6fe82e8fb1e7a3572decae604b300169731ed0da6f66bda9cf8f2e65f2b894b0`\, `3922d32c44d4d6f77fc6f3799965ce243fd88290a0b8b6d59c805feab00eb54f`\, `54c88119a37e790e3df112f9709379aa35df1dcffbb59a5319c16f9f9a836862`\, `82b203a52c863b1a40c5febee9932b597491895fc59b3449e1cfac553b9c4ff5`\, `3963742c09038cabba875662aae57b73155c1fe5220697ab36f4cf0f9e66719e`\, `422140acaec9a0f81a70389be2260b406690af5218822195c316b23ca5793059`\, `026850206e44b0d950170d0e942d6e7eecb97f12384f2315a6d4f028955ba789`\, `859133450c0b116a86bb02a12597d6c8861d66b23f08fc52eeb04664ffc76a5b`\, `c4d132ef73b1f61c097110773f281ca4c14e7d8b13a88608df3b4cb755a90352`\, `815a0b2506f2752062dd78851c40d6fec3ff8fc7e8b5296e49ef4da39be7fa89`\, `c5ca40fecf5ba821550adf6e19b2f7ff350858d1591174df95377f443f32d159`\, `b4a93f8e91839aba61c283f0eda085a2d3a2274a98af38ed4fcbbc4f62802309`\, `f07b9614cf5ad55050fe63ff54708b8a7be7a2a20ea20daaf36830d8c38b015c`\, `c4dcbcd75640158714679c6774ef3925e4a17e8ec84a2bd2d0506edfa1e6c650`\, `52f0e3366d39fee040785c946cbb4abd43eb25a49a6a565a8701006e4718539b`\, `cb329531d816ad76ebbb629dc0979905a03eb7af21af5da0f2fc51a024e48be8`\, `f285b51e3379758ee8cb4ecaacc05160118ae239e37b49f714937b2344b2ebe1`\, `118204338226f8e27f571b66f0238dbb5e85ffd58bfa687ef87332885b259e7c`\, `fa2dce8233865762aeaf8ae009c5b46caeb35a0772aa202585cc9c8e6a386b72`\, `dc72f8b284f4a3c365cb037d3ce9a521ccaadb58956b1ebb7cdf3fc1e8b27aa5`\, `1b4325bef230c6433d025b08093f9242f7283bd53d9a23cac5f02b6caa55129a`\, `66dbb1e774efb5b9697ba33b9f2b45bff8441e9f019c5b63c448ca4bc5b7467e`\, `bec1dc18b1ab309752a742b85ac70873b1c8c4aa0ebcfd38e499b8ff50275fed`\, `a7281a7e20d27a74d1203ef70ba03ab8175eaf5b70f9ceca3532cc7039c0c712`\, `e711fe30e1e97598dbe1a16f57fb839c3e5054e333fdc5496f49a1a450dca8ee`\, `1c2b3c8dea44660eebbf5e8f7df5d2ea5af33230e2460b6efd48ad6e2674cdaa`\, `353eff3f20b9b88438ffc2d17c46962cd07f89ce225c7f33aba507e11a82a9bb`\, `8c8e630daee0e66c02d1d4ed6c916bab5b3a128ebbc1e6039c89c6326095715d`\, `8f90aa07390bb601de615040a9d0aceeb5f4481ad8b87ccccb7b9397619e5610`\, `dbd00bf712147c2eca25aa81c8a45c2a466026df01020dac35b84b174c6256f1`\, `982bc0f93c3c08a46fa8d0f864d2efd899c97e740a45dbeecae68086164938d8`\, `987311d2111d80df7e6eef3bb479611abeaa41b7ba85ee87b87d261528420870`\, `4225aac8069b205ce940c6510d32e0fcd8a0aee23ab924ecad8b42cc781998ef`\, `25340117b0cb3005de389fa24fd4532fcfd5b1138ccbcac7c185552f2ff717eb`\, `d420f5c27fd7fbe738f4e007c5b3de4f431e263fb9f9a1a181cbe1c4be1ef2ee`\, `41dd85879c7c89515bfeb26d5c2c623416bf3e4b79fdcdc607c4049bc6c1b292`\, `97f607581329f00e723b65e8e70fa98fdd7cd24eef7ff2162b749f5ece83b288`\, `8a33ac0d9b4cc28b29ace082894aa971ac8a5dd3e3549c8c18cab69ad814b542`\, `87620a623439cefea17475f42db30c13b3baa2a7d5055137e94c0a253c4ff2f6`\, `bbdafe0b953ee6d5a48acd2609004af25a7c7ccad785d0f401eb295099bcfa20`\, `8cac3303cc6b56754dc5efb159dba5c61729c703d2a5af900414b5dc5eef410d`\, `83d897bf08a3c2ae840f5b3299077dbd5a77a3d04d07780752e67686a7cfd9b5`\, `f5780f5ff5c0b00a18d1ed846b97ece8238a04ce3528aa7142df10f2c5b53e40`\, `87b82ce8edf16d5b1639f92623b724d6281e00685e78bbb50a09ad75b1432ab5`\, `ab11f4ecee3d6bafdbd4d156b8aaf06a47cdecdbae78b24a9656faec19e46c19`\, `b95c59932e36729f8793b9ca421e89ca99ff22a2b5c00070e9f3eb492d803041`\, `c1347376f2f55b859ed69d8c994b4f6155a159f12c0d9821954ef1556471a2fe`\, `d7ac5b697b41f4633e6fcc9521b912cd77f8651a18123a8a865f359f16ab2f7d`\, `8c1856328e2f1eeddd80061a9c5c0bce2d9b6335c4df363003cb7eccfc80450b`\, `1a1a484fef42544a5b61c3ae96bbc0e65d53e8d2df95120cf4c82aeb6391b0e0`\, `589e47b6f25ffe790a1b684d685d2820901db1f080a9e6b7f4be266d638467bb`\, `cff0900ef1df8d02bfc7b7ad0ee4e7a048b08d3eb49cfb52683a97f96d74796f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `cff0900ef1df8d02bfc7b7ad0ee4e7a048b08d3eb49cfb52683a97f96d74796f` | none |
