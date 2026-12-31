> **This is an example of the report Knight writes after a test: what was tested, which security problems were found, which of them were confirmed, and how to fix them.** The command `knight demo` made it from a recorded test of the practice lab that comes with Knight, so there is no client here and the tester is fictional.
>
> In two minutes, read section 1, the first entry in section 4, and section 7. The report calls a security problem a "finding" and an area of testing a "lane", and "Joust" is the part that compares the test with what a security sensor saw. This is the copy with the target's names replaced, so a machine shows as a code such as `H-5a0c49f74217`, and an address or a path does too. Everything below this box is what the command writes, unchanged.

# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/15`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\. The engagement\'s id and the run ids are printed as they were typed\, so an id that names a client names it here\.

As of audit chain entry 95\, hash `7a483535804ba711d285cf6cf9d8337d2ac6a21e013839c7e4123b72a3736d43`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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

### Finding `F-4027126afb2f35f6d27d51ab`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-3f33091233fa`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 58\, written `2026-10-29T10:00:00.707000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c17-->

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
- Verified\: result `reproduced` by `knight verify` at audit chain entry 60\, written `2026-10-29T10:00:00.711000Z`\, judged on replay entries 12\, 31 and 33\: `all 3 replies met every criterion`\. <!--claim:c22-->

```tester-prose
Why it matters: This is an icon that anybody may see, so letting every website read it does no harm by itself. It is worth fixing because the start page gives the same permission.
How to fix it: Allow other websites to read a reply only where one of them needs it, and leave the header off everywhere else.
```

### Finding `F-33b957005921535a7243fc50`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-1d76223f26f7`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 61\, written `2026-10-29T10:00:00.713000Z`\, judged on replay entries 14\, 35 and 37\: `all 3 replies met every criterion`\. <!--claim:c27-->

```tester-prose
Why it matters: A style sheet holds no secret. The permission is still wider than it has to be, and a setting made for harmless files is soon used for one that matters.
How to fix it: Give the permission to the addresses that need it, one by one, and not to the whole server.
```

### Finding `F-ebd7ac923bab410e60b2a2c2`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b18f2db4b9c1`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 62\, written `2026-10-29T10:00:00.715000Z`\, judged on replay entries 16\, 39 and 41\: `all 3 replies met every criterion`\. <!--claim:c32-->

```tester-prose
Why it matters: This file is meant for everybody, so nothing leaks here. It shows that the permission is sent without anyone asking who needs it.
How to fix it: Take the permission off at the server, and add it back only where another website must read the reply.
```

### Finding `F-806f7736d81e45413c5141a7`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-5084f34ca6e5`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 63\, written `2026-10-29T10:00:00.717000Z`\, judged on replay entries 18\, 43 and 45\: `all 3 replies met every criterion`\. <!--claim:c37-->

```tester-prose
Why it matters: The header is missing when this file is opened too. A file opened straight in a browser is a page of its own, so the rule has to come with it.
How to fix it: Send the header with the files the server hands out, not with the application's pages alone.
```

### Finding `F-b94fcd1693f102ea409cf415`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b13bb2e94026`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 64\, written `2026-10-29T10:00:00.719000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c42-->

```tester-prose
Why it matters: Few people ever open this address, and the header is missing here as on the start page. That points to a setting of the whole server, not to a slip on one page.
How to fix it: Set the header once, in the web server or the framework, so that every reply carries it.
```

### Finding `F-5e35bb7ce59dbee33a90d471`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-f3c2bfc52acb`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 66\, written `2026-10-29T10:00:00.723000Z`\, judged on replay entries 22\, 51 and 53\: `all 3 replies met every criterion`\. <!--claim:c47-->

```tester-prose
Why it matters: The same gap on another file. If a file with a script in it ever lands here, nothing tells the browser to refuse the script.
How to fix it: Send a policy for this folder that allows no script at all, since a file made for download needs none.
```

### Finding `F-f4fbdbcc6e7cfbd013c3eed8`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-fd0700223c13`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 67\, written `2026-10-29T10:00:00.725000Z`\, judged on replay entries 24\, 55 and 57\: `all 3 replies met every criterion`\. <!--claim:c52-->

```tester-prose
Why it matters: The folder's own page lacks the header as well. A page that is easily forgotten should not be the one with the weakest rules.
How to fix it: Send the header here too, with no script allowed. Then ask whether this folder has to be open to visitors at all.
```

### Finding `F-b37a1e6bb4301680184ad5b8`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-b13bb2e94026`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 65\, written `2026-10-29T10:00:00.721000Z`\, judged on replay entries 20\, 47 and 49\: `all 3 replies met every criterion`\. <!--claim:c53-->

```tester-prose
Why it matters: A site map is meant to be read, so the risk at this address is small. The same header on a reply with personal data would let any website a user visits read it.
How to fix it: Decide for each kind of reply who may read it. Where no other website has to, send no such header.
```

### Finding `F-f22720c926bbe7e215973a3b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-5a0c49f74217`\, `GET` `http://H-5a0c49f74217:3000/P-3f33091233fa`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000024000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 59\, written `2026-10-29T10:00:00.709000Z`\, judged on replay entries 10\, 27 and 29\: `all 3 replies met every criterion`\. <!--claim:c54-->

```tester-prose
Why it matters: Any website a person visits may read what this application answers here. The start page holds nothing personal. The danger is an application that trusts everybody inside its own network, because the visitor's browser is inside it too.
How to fix it: Take the header off, or name the few websites that need it instead of allowing all of them.
```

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

- Not fully tested\: target `H-5a0c49f74217`\, lane `web`\, tool `zap`\, profile `baseline`\, 1 call on port 3000\: no sound count of the checks that got an answer is on record\, so what did not match is not shown absent\. <!--claim:c10-->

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f`\, `72b76e36d7e50b8b193a8f957e18ebeae5a4236db0d09a0260618d6cbfd50dc9`\, `71046f9a56b9021d29c810e3ad48c6b128f2687bf4999c731586a97fed193508`\, `b26a588d2301825cefc7819e314e3463db0457b7c12b5a4f349deef6024950b1`\, `147ed2c712799a25533eaf37d22867cb09c3789393e8f59807b010b4b7817015`\, `b4001cce939d39dd1277b60523cc22e5b0ef4b37255de53f7aafa1532fef312c`\, `6bb30ba3ccc4fb718d000187ce2c112239249c15529bf942babf5cce5553f5e4`\, `45e709d196e242ef95f13255c4e1c25efbc435003e4f933dc09635a3ac15ade8`\, `027107848695f62ae5442e68b3feba5aa30b054b38ddc7bb65fe01988d7e6071`\, `fa8d2a9e1e1143d60c325fe74275267eca02a49337bae60f669360268e47bdce`\, `4bda178eee387b25484fafbf430d5cab5814bf50a793f121752f5d91bc17fb9f`\, `308ee4b820b1244b9fc65f5ab22240cfb9187a5b11bf81e0c9b31dc3e6cbd199`\, `3bf182da37e57e05d63ba601144875158239af5c4795cfc54dce8d90defa07b0`\, `4796339768f6ec25eebe635d0d3f970f03219567f8d71c85562f637a636143a5`\, `fac0a94f7bd751cd5f31011e8d97a9cff97a5cae90d056f5c309e067caf203ea`\, `f03654ef103df5f69b2075685d4d339a61eb45c08a442e0931a188c3882b6745`\, `1ec0d8a57af8f7499ef09e9d857bbd8636448a35615ded4ce07cbecc70ff5d9b`\, `7d15066c99fdf84d64397a21139256e7249ed6180693d4952c27ab9029470bba`\, `4f6e541a460ffcc7883eb9acc88b9543a1966e8157aed7249a412fbc8dacd299`\, `ac9651d199d682a8204f330959b4ca78e654dc41db19056a4b3c0ce6ea3a68ff`\, `810316c47bd4ce7c3c61529f4b53ed5321428951085b5f901f7dc9ca590b6b3c`\, `fbe5b5f327dd0bacb7402f988b8006db6a03aa21f2ebf73e396b93ff679da1e8`\, `c0ac22e9c60de7aabe122c94332125509ce8a7c533e87935000ee7f453605573`\, `bd17fccf8b5d2bf10ec6edba85c8dceafbdb8e0e78a08d68cb63c8784730ce95`\, `043a832d2c327bd3829e019d36cdbd843b014f46c91cbeaf2453d298541c45ec`\, `948f2e8d4f72f74ab129d7676b3bf77c35782cfedb82ddfd72b2ce4863ca53ce`\, `5c9633cba3a42ab4ebe97d481340da27c2cd5f51819502f2ede200afc9828c5b` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `71046f9a56b9021d29c810e3ad48c6b128f2687bf4999c731586a97fed193508`\, `b26a588d2301825cefc7819e314e3463db0457b7c12b5a4f349deef6024950b1`\, `147ed2c712799a25533eaf37d22867cb09c3789393e8f59807b010b4b7817015`\, `b4001cce939d39dd1277b60523cc22e5b0ef4b37255de53f7aafa1532fef312c`\, `6bb30ba3ccc4fb718d000187ce2c112239249c15529bf942babf5cce5553f5e4`\, `45e709d196e242ef95f13255c4e1c25efbc435003e4f933dc09635a3ac15ade8`\, `027107848695f62ae5442e68b3feba5aa30b054b38ddc7bb65fe01988d7e6071`\, `fa8d2a9e1e1143d60c325fe74275267eca02a49337bae60f669360268e47bdce`\, `4bda178eee387b25484fafbf430d5cab5814bf50a793f121752f5d91bc17fb9f`\, `308ee4b820b1244b9fc65f5ab22240cfb9187a5b11bf81e0c9b31dc3e6cbd199`\, `3bf182da37e57e05d63ba601144875158239af5c4795cfc54dce8d90defa07b0`\, `4796339768f6ec25eebe635d0d3f970f03219567f8d71c85562f637a636143a5`\, `fac0a94f7bd751cd5f31011e8d97a9cff97a5cae90d056f5c309e067caf203ea`\, `f03654ef103df5f69b2075685d4d339a61eb45c08a442e0931a188c3882b6745`\, `1ec0d8a57af8f7499ef09e9d857bbd8636448a35615ded4ce07cbecc70ff5d9b`\, `7d15066c99fdf84d64397a21139256e7249ed6180693d4952c27ab9029470bba`\, `4f6e541a460ffcc7883eb9acc88b9543a1966e8157aed7249a412fbc8dacd299`\, `ac9651d199d682a8204f330959b4ca78e654dc41db19056a4b3c0ce6ea3a68ff`\, `810316c47bd4ce7c3c61529f4b53ed5321428951085b5f901f7dc9ca590b6b3c`\, `fbe5b5f327dd0bacb7402f988b8006db6a03aa21f2ebf73e396b93ff679da1e8`\, `c0ac22e9c60de7aabe122c94332125509ce8a7c533e87935000ee7f453605573`\, `bd17fccf8b5d2bf10ec6edba85c8dceafbdb8e0e78a08d68cb63c8784730ce95`\, `043a832d2c327bd3829e019d36cdbd843b014f46c91cbeaf2453d298541c45ec`\, `948f2e8d4f72f74ab129d7676b3bf77c35782cfedb82ddfd72b2ce4863ca53ce`\, `5c9633cba3a42ab4ebe97d481340da27c2cd5f51819502f2ede200afc9828c5b`\, `0c4d72447fd49db7ee727400f132b8e7abc7f2c53cf3a238ea719830bba86b64`\, `4c95cef587f7eb87a3af93dc340d31ffaf6d744d2a20e9018bf2d93075e91a65`\, `266b150fd31e68d9c47c3ffd581ee9166eeed3dbf41fd7cda362b045a2682f93`\, `a8cbe76602844943b84710f281a7c115c295bd5af5f9ecffb189109ba359c834`\, `d0f822380d374b9ed4c8229e066eb268d05405783eda853a6bd032200adc9619`\, `9cf5ac27190e8b0e03d46e434e0bfca70cc89662ef6b4b28ff2c020b67f36cf1`\, `6e7587bdc1767e8fb1fb194fc97c1d9284caf459b0e44215ca84d431fe8c764a`\, `6257501827d3f85e9388ab0b998d8ae0a963f00a8a9dac0c346271ea99cdef8e`\, `3b08b802a3435b26141f5fcdee67d9e03e8c6c5457a1b0af21b039fd8c8b0d1c`\, `8b5e15d3949eacff30e719f1cd8d549d27086b8c47dcd36327cc2dffc118eb91` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `71046f9a56b9021d29c810e3ad48c6b128f2687bf4999c731586a97fed193508` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `7a483535804ba711d285cf6cf9d8337d2ac6a21e013839c7e4123b72a3736d43` | none |
| c5 | `authorization_check` | 95 | `7a483535804ba711d285cf6cf9d8337d2ac6a21e013839c7e4123b72a3736d43` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `72b76e36d7e50b8b193a8f957e18ebeae5a4236db0d09a0260618d6cbfd50dc9` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc` |
| c8 | `call` | 3 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `b26a588d2301825cefc7819e314e3463db0457b7c12b5a4f349deef6024950b1`\, `147ed2c712799a25533eaf37d22867cb09c3789393e8f59807b010b4b7817015`\, `b4001cce939d39dd1277b60523cc22e5b0ef4b37255de53f7aafa1532fef312c`\, `6bb30ba3ccc4fb718d000187ce2c112239249c15529bf942babf5cce5553f5e4`\, `45e709d196e242ef95f13255c4e1c25efbc435003e4f933dc09635a3ac15ade8`\, `027107848695f62ae5442e68b3feba5aa30b054b38ddc7bb65fe01988d7e6071`\, `fa8d2a9e1e1143d60c325fe74275267eca02a49337bae60f669360268e47bdce`\, `4bda178eee387b25484fafbf430d5cab5814bf50a793f121752f5d91bc17fb9f`\, `308ee4b820b1244b9fc65f5ab22240cfb9187a5b11bf81e0c9b31dc3e6cbd199`\, `3bf182da37e57e05d63ba601144875158239af5c4795cfc54dce8d90defa07b0`\, `4796339768f6ec25eebe635d0d3f970f03219567f8d71c85562f637a636143a5`\, `fac0a94f7bd751cd5f31011e8d97a9cff97a5cae90d056f5c309e067caf203ea`\, `f03654ef103df5f69b2075685d4d339a61eb45c08a442e0931a188c3882b6745`\, `1ec0d8a57af8f7499ef09e9d857bbd8636448a35615ded4ce07cbecc70ff5d9b`\, `7d15066c99fdf84d64397a21139256e7249ed6180693d4952c27ab9029470bba`\, `4f6e541a460ffcc7883eb9acc88b9543a1966e8157aed7249a412fbc8dacd299`\, `ac9651d199d682a8204f330959b4ca78e654dc41db19056a4b3c0ce6ea3a68ff`\, `810316c47bd4ce7c3c61529f4b53ed5321428951085b5f901f7dc9ca590b6b3c`\, `fbe5b5f327dd0bacb7402f988b8006db6a03aa21f2ebf73e396b93ff679da1e8`\, `c0ac22e9c60de7aabe122c94332125509ce8a7c533e87935000ee7f453605573`\, `bd17fccf8b5d2bf10ec6edba85c8dceafbdb8e0e78a08d68cb63c8784730ce95`\, `043a832d2c327bd3829e019d36cdbd843b014f46c91cbeaf2453d298541c45ec`\, `948f2e8d4f72f74ab129d7676b3bf77c35782cfedb82ddfd72b2ce4863ca53ce`\, `5c9633cba3a42ab4ebe97d481340da27c2cd5f51819502f2ede200afc9828c5b` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `71046f9a56b9021d29c810e3ad48c6b128f2687bf4999c731586a97fed193508` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b` |
| c11 | `plan` | 95 | `7a483535804ba711d285cf6cf9d8337d2ac6a21e013839c7e4123b72a3736d43` | none |
| c12 | `call` | 7 | `71046f9a56b9021d29c810e3ad48c6b128f2687bf4999c731586a97fed193508` | `b7aa5b4b26792696fce265ea68ef4c227147ed78adef4c48b3cbccf8a576245b`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `b26a588d2301825cefc7819e314e3463db0457b7c12b5a4f349deef6024950b1`\, `308ee4b820b1244b9fc65f5ab22240cfb9187a5b11bf81e0c9b31dc3e6cbd199`\, `3bf182da37e57e05d63ba601144875158239af5c4795cfc54dce8d90defa07b0`\, `0c4d72447fd49db7ee727400f132b8e7abc7f2c53cf3a238ea719830bba86b64` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `147ed2c712799a25533eaf37d22867cb09c3789393e8f59807b010b4b7817015`\, `4796339768f6ec25eebe635d0d3f970f03219567f8d71c85562f637a636143a5`\, `fac0a94f7bd751cd5f31011e8d97a9cff97a5cae90d056f5c309e067caf203ea`\, `266b150fd31e68d9c47c3ffd581ee9166eeed3dbf41fd7cda362b045a2682f93` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `b4001cce939d39dd1277b60523cc22e5b0ef4b37255de53f7aafa1532fef312c`\, `f03654ef103df5f69b2075685d4d339a61eb45c08a442e0931a188c3882b6745`\, `1ec0d8a57af8f7499ef09e9d857bbd8636448a35615ded4ce07cbecc70ff5d9b`\, `a8cbe76602844943b84710f281a7c115c295bd5af5f9ecffb189109ba359c834` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `6bb30ba3ccc4fb718d000187ce2c112239249c15529bf942babf5cce5553f5e4`\, `7d15066c99fdf84d64397a21139256e7249ed6180693d4952c27ab9029470bba`\, `4f6e541a460ffcc7883eb9acc88b9543a1966e8157aed7249a412fbc8dacd299`\, `d0f822380d374b9ed4c8229e066eb268d05405783eda853a6bd032200adc9619` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `45e709d196e242ef95f13255c4e1c25efbc435003e4f933dc09635a3ac15ade8`\, `ac9651d199d682a8204f330959b4ca78e654dc41db19056a4b3c0ce6ea3a68ff`\, `810316c47bd4ce7c3c61529f4b53ed5321428951085b5f901f7dc9ca590b6b3c`\, `9cf5ac27190e8b0e03d46e434e0bfca70cc89662ef6b4b28ff2c020b67f36cf1` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `027107848695f62ae5442e68b3feba5aa30b054b38ddc7bb65fe01988d7e6071`\, `fbe5b5f327dd0bacb7402f988b8006db6a03aa21f2ebf73e396b93ff679da1e8`\, `c0ac22e9c60de7aabe122c94332125509ce8a7c533e87935000ee7f453605573`\, `6e7587bdc1767e8fb1fb194fc97c1d9284caf459b0e44215ca84d431fe8c764a` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `fa8d2a9e1e1143d60c325fe74275267eca02a49337bae60f669360268e47bdce`\, `bd17fccf8b5d2bf10ec6edba85c8dceafbdb8e0e78a08d68cb63c8784730ce95`\, `043a832d2c327bd3829e019d36cdbd843b014f46c91cbeaf2453d298541c45ec`\, `3b08b802a3435b26141f5fcdee67d9e03e8c6c5457a1b0af21b039fd8c8b0d1c` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `4bda178eee387b25484fafbf430d5cab5814bf50a793f121752f5d91bc17fb9f`\, `948f2e8d4f72f74ab129d7676b3bf77c35782cfedb82ddfd72b2ce4863ca53ce`\, `5c9633cba3a42ab4ebe97d481340da27c2cd5f51819502f2ede200afc9828c5b`\, `8b5e15d3949eacff30e719f1cd8d549d27086b8c47dcd36327cc2dffc118eb91` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `027107848695f62ae5442e68b3feba5aa30b054b38ddc7bb65fe01988d7e6071`\, `fbe5b5f327dd0bacb7402f988b8006db6a03aa21f2ebf73e396b93ff679da1e8`\, `c0ac22e9c60de7aabe122c94332125509ce8a7c533e87935000ee7f453605573`\, `6257501827d3f85e9388ab0b998d8ae0a963f00a8a9dac0c346271ea99cdef8e` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `b26a588d2301825cefc7819e314e3463db0457b7c12b5a4f349deef6024950b1`\, `308ee4b820b1244b9fc65f5ab22240cfb9187a5b11bf81e0c9b31dc3e6cbd199`\, `3bf182da37e57e05d63ba601144875158239af5c4795cfc54dce8d90defa07b0`\, `4c95cef587f7eb87a3af93dc340d31ffaf6d744d2a20e9018bf2d93075e91a65` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f`\, `3d9ecc38d3ea6659d73238abb0b357eb85d71c0f4d70b9afe328d97b0f90c992` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `72b76e36d7e50b8b193a8f957e18ebeae5a4236db0d09a0260618d6cbfd50dc9`\, `1e4d144c67fd5a19540eaaa76f117f939709b05718da4502e8adc9062218567c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `71046f9a56b9021d29c810e3ad48c6b128f2687bf4999c731586a97fed193508`\, `bfe5f6410c5984a7b2c568521545240ee419ddbdc977fdd228418091c134d3f5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `b26a588d2301825cefc7819e314e3463db0457b7c12b5a4f349deef6024950b1`\, `d5e58d132640b60a20814503ecf1cd7d900d6902cb39153f1e651eb966fc9c58` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `147ed2c712799a25533eaf37d22867cb09c3789393e8f59807b010b4b7817015`\, `281d110054fbfeb4990fd3bcd0b79d37fa3ff56f0583217ac8b065f77428d628` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `b4001cce939d39dd1277b60523cc22e5b0ef4b37255de53f7aafa1532fef312c`\, `c833ea1be77a7ad2fd48dbf78deab4dab93e66f2170cb5007fe64f1443ba00af` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `6bb30ba3ccc4fb718d000187ce2c112239249c15529bf942babf5cce5553f5e4`\, `260b68dec8c599a46005c4a058612acebe76f69250557e7b3bb2ec6207a1538a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `45e709d196e242ef95f13255c4e1c25efbc435003e4f933dc09635a3ac15ade8`\, `2981fc614e75c8077cee4be17096e71761ba9a90d88897c93582efdc0fcf9096` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `027107848695f62ae5442e68b3feba5aa30b054b38ddc7bb65fe01988d7e6071`\, `f7bedc55381fd3c4432a50e098d26b3fe2a957d763f5f382de03a19deaafbf73` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `fa8d2a9e1e1143d60c325fe74275267eca02a49337bae60f669360268e47bdce`\, `785adfb2859b7a4d5e36124261797572bd804a6abe2bc89ddd3b514219378a67` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `4bda178eee387b25484fafbf430d5cab5814bf50a793f121752f5d91bc17fb9f`\, `cc712c21f0c364d9a3fef32c465c3b8e8934f7f6dd80d45897ec0d6bc55c7d9b` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `308ee4b820b1244b9fc65f5ab22240cfb9187a5b11bf81e0c9b31dc3e6cbd199`\, `83ade5eda52174246bddf8c7e3ee9e60f433471802df69f5359d516ead6bfed6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `3bf182da37e57e05d63ba601144875158239af5c4795cfc54dce8d90defa07b0`\, `c6d0f4144f5c814d296bd172b4762e9adc8b38b82533a156ee5d03db018a4d1e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `4796339768f6ec25eebe635d0d3f970f03219567f8d71c85562f637a636143a5`\, `770ecd77567dc35b35f1c3e695c591de740355ef5379aad7dff59529a1a52469` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `fac0a94f7bd751cd5f31011e8d97a9cff97a5cae90d056f5c309e067caf203ea`\, `b4ac34538fc80ebb34349b8af250e47416b3feb6cde47198d74c63c81c81c833` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `f03654ef103df5f69b2075685d4d339a61eb45c08a442e0931a188c3882b6745`\, `338031aa1d41d1145ce8d789f695bbb03b872c2194a73e90c942d2b642d41bad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `1ec0d8a57af8f7499ef09e9d857bbd8636448a35615ded4ce07cbecc70ff5d9b`\, `0970090076db42101e121bddb3433a36bb8ffe8ef137dd0da73d1388cf003932` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `7d15066c99fdf84d64397a21139256e7249ed6180693d4952c27ab9029470bba`\, `3faf71c7d6f126773cff6f0613658d67555fc8f25e2e1c4732342a0257e05d21` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `4f6e541a460ffcc7883eb9acc88b9543a1966e8157aed7249a412fbc8dacd299`\, `4303bf97059b9c1930e8a837f1ff2c836842c3a43bab1887eaf57356e4f83357` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `ac9651d199d682a8204f330959b4ca78e654dc41db19056a4b3c0ce6ea3a68ff`\, `79f90717d57b4851d5be47a237846ba4842ca99f7b4951887ebd51029c458971` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `810316c47bd4ce7c3c61529f4b53ed5321428951085b5f901f7dc9ca590b6b3c`\, `5f5ce07c04c301ae5d18abdab6b588969f2e5461c8a7cf62cb13767f899c2ef4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `fbe5b5f327dd0bacb7402f988b8006db6a03aa21f2ebf73e396b93ff679da1e8`\, `69b093fed9d5a169cee7b5105e89e1c2ac8da15857a5a303aff0f4c14f5c9cce` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `c0ac22e9c60de7aabe122c94332125509ce8a7c533e87935000ee7f453605573`\, `8ffaf30fc53fe846ae214f873fd7be86a6bfdf373665e276b447e7c6876bca98` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `bd17fccf8b5d2bf10ec6edba85c8dceafbdb8e0e78a08d68cb63c8784730ce95`\, `63ccf839077132103cc61c9db034ff398efe00a1ccbc5d4a20699268d9381983` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `043a832d2c327bd3829e019d36cdbd843b014f46c91cbeaf2453d298541c45ec`\, `bbe8ee4711b1d42aa29fdf5ac938355058f46ab3aad04f34a4ab54f084f7618d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `948f2e8d4f72f74ab129d7676b3bf77c35782cfedb82ddfd72b2ce4863ca53ce`\, `d7ba4f017c167f8e240b7258016b7f64f25ef25de2a8f66a808442962154286f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `5c9633cba3a42ab4ebe97d481340da27c2cd5f51819502f2ede200afc9828c5b`\, `7a483535804ba711d285cf6cf9d8337d2ac6a21e013839c7e4123b72a3736d43` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f`\, `72b76e36d7e50b8b193a8f957e18ebeae5a4236db0d09a0260618d6cbfd50dc9`\, `71046f9a56b9021d29c810e3ad48c6b128f2687bf4999c731586a97fed193508`\, `b26a588d2301825cefc7819e314e3463db0457b7c12b5a4f349deef6024950b1`\, `147ed2c712799a25533eaf37d22867cb09c3789393e8f59807b010b4b7817015`\, `b4001cce939d39dd1277b60523cc22e5b0ef4b37255de53f7aafa1532fef312c`\, `6bb30ba3ccc4fb718d000187ce2c112239249c15529bf942babf5cce5553f5e4`\, `45e709d196e242ef95f13255c4e1c25efbc435003e4f933dc09635a3ac15ade8`\, `027107848695f62ae5442e68b3feba5aa30b054b38ddc7bb65fe01988d7e6071`\, `fa8d2a9e1e1143d60c325fe74275267eca02a49337bae60f669360268e47bdce`\, `4bda178eee387b25484fafbf430d5cab5814bf50a793f121752f5d91bc17fb9f`\, `308ee4b820b1244b9fc65f5ab22240cfb9187a5b11bf81e0c9b31dc3e6cbd199`\, `3bf182da37e57e05d63ba601144875158239af5c4795cfc54dce8d90defa07b0`\, `4796339768f6ec25eebe635d0d3f970f03219567f8d71c85562f637a636143a5`\, `fac0a94f7bd751cd5f31011e8d97a9cff97a5cae90d056f5c309e067caf203ea`\, `f03654ef103df5f69b2075685d4d339a61eb45c08a442e0931a188c3882b6745`\, `1ec0d8a57af8f7499ef09e9d857bbd8636448a35615ded4ce07cbecc70ff5d9b`\, `7d15066c99fdf84d64397a21139256e7249ed6180693d4952c27ab9029470bba`\, `4f6e541a460ffcc7883eb9acc88b9543a1966e8157aed7249a412fbc8dacd299`\, `ac9651d199d682a8204f330959b4ca78e654dc41db19056a4b3c0ce6ea3a68ff`\, `810316c47bd4ce7c3c61529f4b53ed5321428951085b5f901f7dc9ca590b6b3c`\, `fbe5b5f327dd0bacb7402f988b8006db6a03aa21f2ebf73e396b93ff679da1e8`\, `c0ac22e9c60de7aabe122c94332125509ce8a7c533e87935000ee7f453605573`\, `bd17fccf8b5d2bf10ec6edba85c8dceafbdb8e0e78a08d68cb63c8784730ce95`\, `043a832d2c327bd3829e019d36cdbd843b014f46c91cbeaf2453d298541c45ec`\, `948f2e8d4f72f74ab129d7676b3bf77c35782cfedb82ddfd72b2ce4863ca53ce`\, `5c9633cba3a42ab4ebe97d481340da27c2cd5f51819502f2ede200afc9828c5b`\, `3d9ecc38d3ea6659d73238abb0b357eb85d71c0f4d70b9afe328d97b0f90c992`\, `1e4d144c67fd5a19540eaaa76f117f939709b05718da4502e8adc9062218567c`\, `bfe5f6410c5984a7b2c568521545240ee419ddbdc977fdd228418091c134d3f5`\, `d5e58d132640b60a20814503ecf1cd7d900d6902cb39153f1e651eb966fc9c58`\, `281d110054fbfeb4990fd3bcd0b79d37fa3ff56f0583217ac8b065f77428d628`\, `c833ea1be77a7ad2fd48dbf78deab4dab93e66f2170cb5007fe64f1443ba00af`\, `260b68dec8c599a46005c4a058612acebe76f69250557e7b3bb2ec6207a1538a`\, `2981fc614e75c8077cee4be17096e71761ba9a90d88897c93582efdc0fcf9096`\, `f7bedc55381fd3c4432a50e098d26b3fe2a957d763f5f382de03a19deaafbf73`\, `785adfb2859b7a4d5e36124261797572bd804a6abe2bc89ddd3b514219378a67`\, `cc712c21f0c364d9a3fef32c465c3b8e8934f7f6dd80d45897ec0d6bc55c7d9b`\, `83ade5eda52174246bddf8c7e3ee9e60f433471802df69f5359d516ead6bfed6`\, `c6d0f4144f5c814d296bd172b4762e9adc8b38b82533a156ee5d03db018a4d1e`\, `770ecd77567dc35b35f1c3e695c591de740355ef5379aad7dff59529a1a52469`\, `b4ac34538fc80ebb34349b8af250e47416b3feb6cde47198d74c63c81c81c833`\, `338031aa1d41d1145ce8d789f695bbb03b872c2194a73e90c942d2b642d41bad`\, `0970090076db42101e121bddb3433a36bb8ffe8ef137dd0da73d1388cf003932`\, `3faf71c7d6f126773cff6f0613658d67555fc8f25e2e1c4732342a0257e05d21`\, `4303bf97059b9c1930e8a837f1ff2c836842c3a43bab1887eaf57356e4f83357`\, `79f90717d57b4851d5be47a237846ba4842ca99f7b4951887ebd51029c458971`\, `5f5ce07c04c301ae5d18abdab6b588969f2e5461c8a7cf62cb13767f899c2ef4`\, `69b093fed9d5a169cee7b5105e89e1c2ac8da15857a5a303aff0f4c14f5c9cce`\, `8ffaf30fc53fe846ae214f873fd7be86a6bfdf373665e276b447e7c6876bca98`\, `63ccf839077132103cc61c9db034ff398efe00a1ccbc5d4a20699268d9381983`\, `bbe8ee4711b1d42aa29fdf5ac938355058f46ab3aad04f34a4ab54f084f7618d`\, `d7ba4f017c167f8e240b7258016b7f64f25ef25de2a8f66a808442962154286f`\, `7a483535804ba711d285cf6cf9d8337d2ac6a21e013839c7e4123b72a3736d43` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `7a483535804ba711d285cf6cf9d8337d2ac6a21e013839c7e4123b72a3736d43` | none |
