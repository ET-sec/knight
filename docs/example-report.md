> **This is an example of the report Knight writes after a test: what was tested, which security problems were found, which of them were confirmed, and how to fix them.** The command `knight demo` made it from a recorded test of the practice lab that comes with Knight, so there is no client here and the tester is fictional.
>
> In two minutes, read section 1, the first entry in section 4, and section 7. The report calls a security problem a "finding" and an area of testing a "lane", and "Joust" is the part that compares the test with what a security sensor saw. This is the copy with the target's names replaced, so a machine shows as a code such as `H-5a0c49f74217`, and an address or a path does too. Everything below this box is what the command writes, unchanged.

# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/20`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\. The engagement\'s id and the run ids are printed as they were typed\, so an id that names a client names it here\.

As of audit chain entry 95\, hash `4a42aa3779220c6a52cdcfaa6404cac86ab60cc91fae141b2180ba7facfa4dde`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `23cd972bc74decae5405f965b2d297a8c1a3d610a590470fe0d878023e5eafba`\, `c7c0a36f62b5dc37547b7acdbeb5fd6cca8176741922d7ce6cd16ec500b6ad14`\, `674ce3aeed2afbddc749d25df50980a9f0479c65b122097126b1bb09da271119`\, `83e126582a9e1a70caf10586104dc0ed526aac5d8fe48c50caec164aafe914da`\, `04145cac7cb21836931e239bb3ab5c56aa30c112bd0426b64f5cfcd4ac5718ac`\, `668ea2f97326afc082b6024a8834adacc732d4b7b9f403c41c5691aa711e6658`\, `ce9a8b6f180826bf70d281a5f823576e4bfdbb5b7773002e072bc21d8baf9fcf`\, `ba2dd0ba9b0eccbd08fa2a56130aade3dd15e1b373cf92c0991902eceeba615d`\, `ffa6f8a378657b796f40065808cee66e1fa68b8068860cdf087689d40fdadabb`\, `350a129ee0c884503381b95c7e69b47a175c3f87b6b6e9ed51c910b434b4de43`\, `bf30449cc39e48bca74fc76684e51d7b0be8e902062cc65d9b682239c1c533f4`\, `e7685096d57c0184a8db7a5dc889d7497f6ce28ebf47f83a35600d75acdd39ba`\, `0e3d9d647f77ff5f48db6baf6f7552b1be5c38b2f5fb7cf8035b1d8cfc458186`\, `3a064b61eed06fc4c4f2190fd598a6caea269bfce40d072816f81e0fcd626637`\, `e6b9e73764f6fc1bb90e0a5fad3b2fb097919c846dc120e7c948666da75d914f`\, `e465f5e1309484ac8a62ea1849ec4b00df84cce65427aaee8728a0e2725a3019`\, `99a5637f4de6b5bfe378e2ec465c446477a8a2d89d33ee7e7a6d61d1fad00633`\, `876435922e6539243d593435bb810e808db5fd8b9a34955a3ea098a2bb8dd048`\, `20aee6b764016bd44c640910f4effdb52b77e4dbdc1faf1302ebcd1ec8f4851b`\, `6b93196738fcf9321d666713a890b3a6517f5d0fb7a93242c11a4584739515e9`\, `68fe87cac4590c113f2c9ca4c7431d5f8d4072bdd7a06110f7fa5ff385874a48`\, `512dd5c27bd7d2a93fea653e64506482f10c7a802b13affac8138e28e297d358`\, `20a272f1048b30d886bf9862bf2ef80b139a30c35ea60697c12659258d191da3`\, `b8517d30a29e605234ec95f9c4fa8e8743f5ff912bc6173cd5624e4b3665b434`\, `ddf77e7cbd31925ec10f58ed95ea1d3be241472c2efbf957040a693687305f4e`\, `4af086b4b0d570e2dc563103677234fb76e49b3fb5d55c3c073bdfeb6880ffac`\, `752e56b0fb4188e4ab15b02ca6e2c016ddd5f168b71fe449afe0ad2866c240ab` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc`\, `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `674ce3aeed2afbddc749d25df50980a9f0479c65b122097126b1bb09da271119`\, `83e126582a9e1a70caf10586104dc0ed526aac5d8fe48c50caec164aafe914da`\, `04145cac7cb21836931e239bb3ab5c56aa30c112bd0426b64f5cfcd4ac5718ac`\, `668ea2f97326afc082b6024a8834adacc732d4b7b9f403c41c5691aa711e6658`\, `ce9a8b6f180826bf70d281a5f823576e4bfdbb5b7773002e072bc21d8baf9fcf`\, `ba2dd0ba9b0eccbd08fa2a56130aade3dd15e1b373cf92c0991902eceeba615d`\, `ffa6f8a378657b796f40065808cee66e1fa68b8068860cdf087689d40fdadabb`\, `350a129ee0c884503381b95c7e69b47a175c3f87b6b6e9ed51c910b434b4de43`\, `bf30449cc39e48bca74fc76684e51d7b0be8e902062cc65d9b682239c1c533f4`\, `e7685096d57c0184a8db7a5dc889d7497f6ce28ebf47f83a35600d75acdd39ba`\, `0e3d9d647f77ff5f48db6baf6f7552b1be5c38b2f5fb7cf8035b1d8cfc458186`\, `3a064b61eed06fc4c4f2190fd598a6caea269bfce40d072816f81e0fcd626637`\, `e6b9e73764f6fc1bb90e0a5fad3b2fb097919c846dc120e7c948666da75d914f`\, `e465f5e1309484ac8a62ea1849ec4b00df84cce65427aaee8728a0e2725a3019`\, `99a5637f4de6b5bfe378e2ec465c446477a8a2d89d33ee7e7a6d61d1fad00633`\, `876435922e6539243d593435bb810e808db5fd8b9a34955a3ea098a2bb8dd048`\, `20aee6b764016bd44c640910f4effdb52b77e4dbdc1faf1302ebcd1ec8f4851b`\, `6b93196738fcf9321d666713a890b3a6517f5d0fb7a93242c11a4584739515e9`\, `68fe87cac4590c113f2c9ca4c7431d5f8d4072bdd7a06110f7fa5ff385874a48`\, `512dd5c27bd7d2a93fea653e64506482f10c7a802b13affac8138e28e297d358`\, `20a272f1048b30d886bf9862bf2ef80b139a30c35ea60697c12659258d191da3`\, `b8517d30a29e605234ec95f9c4fa8e8743f5ff912bc6173cd5624e4b3665b434`\, `ddf77e7cbd31925ec10f58ed95ea1d3be241472c2efbf957040a693687305f4e`\, `4af086b4b0d570e2dc563103677234fb76e49b3fb5d55c3c073bdfeb6880ffac`\, `752e56b0fb4188e4ab15b02ca6e2c016ddd5f168b71fe449afe0ad2866c240ab`\, `18664f5d547502f61fbfa03970d0e93e87632a23cf15e384d6ec9b830d941eba`\, `1d8d768081254146e502c836526f2e9070aa953360b26b5fcb6ad533a45ffe54`\, `578a2085b6cf6aac74da61c138d5ddc05f08652b27d0d6a5e6cff01dbd562dd9`\, `42ea4c45034a998b092e987638e0562db5e3a66ccdc8631accd7486bf150ba37`\, `c4dfd87967a91157df9bd4de262f72046f3083b7600afa843b3acc8c0f8fe24f`\, `8672c3d5ba46b2199b222bd3a887897f24aac519d43da75f8bda7398d3012093`\, `f2fe52bde8d5f6550ccfd42c752616ca3888488c1cd97d287dcb5f15f9d7334e`\, `4e4bd34f8b18750f0796e8625a6ee16715bfeeb83a74442a048ba61fb0a5ede5`\, `67a7da1274ebf989351b895a4a6da0d224dc18a58edc6ec254484041aac03184`\, `8f73bf61d22811411afb2c5c8065b8bd26bb9ee7da24137e816b06872742c406` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `674ce3aeed2afbddc749d25df50980a9f0479c65b122097126b1bb09da271119` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `4a42aa3779220c6a52cdcfaa6404cac86ab60cc91fae141b2180ba7facfa4dde` | none |
| c5 | `authorization_check` | 95 | `4a42aa3779220c6a52cdcfaa6404cac86ab60cc91fae141b2180ba7facfa4dde` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `c7c0a36f62b5dc37547b7acdbeb5fd6cca8176741922d7ce6cd16ec500b6ad14` | `f132e2e45ab3c6688bc488fbc2f871608b914c260ae235e00a62bd7842435bfc` |
| c8 | `call` | 3 | `23cd972bc74decae5405f965b2d297a8c1a3d610a590470fe0d878023e5eafba` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `83e126582a9e1a70caf10586104dc0ed526aac5d8fe48c50caec164aafe914da`\, `04145cac7cb21836931e239bb3ab5c56aa30c112bd0426b64f5cfcd4ac5718ac`\, `668ea2f97326afc082b6024a8834adacc732d4b7b9f403c41c5691aa711e6658`\, `ce9a8b6f180826bf70d281a5f823576e4bfdbb5b7773002e072bc21d8baf9fcf`\, `ba2dd0ba9b0eccbd08fa2a56130aade3dd15e1b373cf92c0991902eceeba615d`\, `ffa6f8a378657b796f40065808cee66e1fa68b8068860cdf087689d40fdadabb`\, `350a129ee0c884503381b95c7e69b47a175c3f87b6b6e9ed51c910b434b4de43`\, `bf30449cc39e48bca74fc76684e51d7b0be8e902062cc65d9b682239c1c533f4`\, `e7685096d57c0184a8db7a5dc889d7497f6ce28ebf47f83a35600d75acdd39ba`\, `0e3d9d647f77ff5f48db6baf6f7552b1be5c38b2f5fb7cf8035b1d8cfc458186`\, `3a064b61eed06fc4c4f2190fd598a6caea269bfce40d072816f81e0fcd626637`\, `e6b9e73764f6fc1bb90e0a5fad3b2fb097919c846dc120e7c948666da75d914f`\, `e465f5e1309484ac8a62ea1849ec4b00df84cce65427aaee8728a0e2725a3019`\, `99a5637f4de6b5bfe378e2ec465c446477a8a2d89d33ee7e7a6d61d1fad00633`\, `876435922e6539243d593435bb810e808db5fd8b9a34955a3ea098a2bb8dd048`\, `20aee6b764016bd44c640910f4effdb52b77e4dbdc1faf1302ebcd1ec8f4851b`\, `6b93196738fcf9321d666713a890b3a6517f5d0fb7a93242c11a4584739515e9`\, `68fe87cac4590c113f2c9ca4c7431d5f8d4072bdd7a06110f7fa5ff385874a48`\, `512dd5c27bd7d2a93fea653e64506482f10c7a802b13affac8138e28e297d358`\, `20a272f1048b30d886bf9862bf2ef80b139a30c35ea60697c12659258d191da3`\, `b8517d30a29e605234ec95f9c4fa8e8743f5ff912bc6173cd5624e4b3665b434`\, `ddf77e7cbd31925ec10f58ed95ea1d3be241472c2efbf957040a693687305f4e`\, `4af086b4b0d570e2dc563103677234fb76e49b3fb5d55c3c073bdfeb6880ffac`\, `752e56b0fb4188e4ab15b02ca6e2c016ddd5f168b71fe449afe0ad2866c240ab` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `674ce3aeed2afbddc749d25df50980a9f0479c65b122097126b1bb09da271119` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9` |
| c11 | `plan` | 95 | `4a42aa3779220c6a52cdcfaa6404cac86ab60cc91fae141b2180ba7facfa4dde` | none |
| c12 | `call` | 7 | `674ce3aeed2afbddc749d25df50980a9f0479c65b122097126b1bb09da271119` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `83e126582a9e1a70caf10586104dc0ed526aac5d8fe48c50caec164aafe914da`\, `e7685096d57c0184a8db7a5dc889d7497f6ce28ebf47f83a35600d75acdd39ba`\, `0e3d9d647f77ff5f48db6baf6f7552b1be5c38b2f5fb7cf8035b1d8cfc458186`\, `18664f5d547502f61fbfa03970d0e93e87632a23cf15e384d6ec9b830d941eba` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `04145cac7cb21836931e239bb3ab5c56aa30c112bd0426b64f5cfcd4ac5718ac`\, `3a064b61eed06fc4c4f2190fd598a6caea269bfce40d072816f81e0fcd626637`\, `e6b9e73764f6fc1bb90e0a5fad3b2fb097919c846dc120e7c948666da75d914f`\, `578a2085b6cf6aac74da61c138d5ddc05f08652b27d0d6a5e6cff01dbd562dd9` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `668ea2f97326afc082b6024a8834adacc732d4b7b9f403c41c5691aa711e6658`\, `e465f5e1309484ac8a62ea1849ec4b00df84cce65427aaee8728a0e2725a3019`\, `99a5637f4de6b5bfe378e2ec465c446477a8a2d89d33ee7e7a6d61d1fad00633`\, `42ea4c45034a998b092e987638e0562db5e3a66ccdc8631accd7486bf150ba37` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `ce9a8b6f180826bf70d281a5f823576e4bfdbb5b7773002e072bc21d8baf9fcf`\, `876435922e6539243d593435bb810e808db5fd8b9a34955a3ea098a2bb8dd048`\, `20aee6b764016bd44c640910f4effdb52b77e4dbdc1faf1302ebcd1ec8f4851b`\, `c4dfd87967a91157df9bd4de262f72046f3083b7600afa843b3acc8c0f8fe24f` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `ba2dd0ba9b0eccbd08fa2a56130aade3dd15e1b373cf92c0991902eceeba615d`\, `6b93196738fcf9321d666713a890b3a6517f5d0fb7a93242c11a4584739515e9`\, `68fe87cac4590c113f2c9ca4c7431d5f8d4072bdd7a06110f7fa5ff385874a48`\, `8672c3d5ba46b2199b222bd3a887897f24aac519d43da75f8bda7398d3012093` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `ffa6f8a378657b796f40065808cee66e1fa68b8068860cdf087689d40fdadabb`\, `512dd5c27bd7d2a93fea653e64506482f10c7a802b13affac8138e28e297d358`\, `20a272f1048b30d886bf9862bf2ef80b139a30c35ea60697c12659258d191da3`\, `f2fe52bde8d5f6550ccfd42c752616ca3888488c1cd97d287dcb5f15f9d7334e` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `350a129ee0c884503381b95c7e69b47a175c3f87b6b6e9ed51c910b434b4de43`\, `b8517d30a29e605234ec95f9c4fa8e8743f5ff912bc6173cd5624e4b3665b434`\, `ddf77e7cbd31925ec10f58ed95ea1d3be241472c2efbf957040a693687305f4e`\, `67a7da1274ebf989351b895a4a6da0d224dc18a58edc6ec254484041aac03184` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `bf30449cc39e48bca74fc76684e51d7b0be8e902062cc65d9b682239c1c533f4`\, `4af086b4b0d570e2dc563103677234fb76e49b3fb5d55c3c073bdfeb6880ffac`\, `752e56b0fb4188e4ab15b02ca6e2c016ddd5f168b71fe449afe0ad2866c240ab`\, `8f73bf61d22811411afb2c5c8065b8bd26bb9ee7da24137e816b06872742c406` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `ffa6f8a378657b796f40065808cee66e1fa68b8068860cdf087689d40fdadabb`\, `512dd5c27bd7d2a93fea653e64506482f10c7a802b13affac8138e28e297d358`\, `20a272f1048b30d886bf9862bf2ef80b139a30c35ea60697c12659258d191da3`\, `4e4bd34f8b18750f0796e8625a6ee16715bfeeb83a74442a048ba61fb0a5ede5` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `83e126582a9e1a70caf10586104dc0ed526aac5d8fe48c50caec164aafe914da`\, `e7685096d57c0184a8db7a5dc889d7497f6ce28ebf47f83a35600d75acdd39ba`\, `0e3d9d647f77ff5f48db6baf6f7552b1be5c38b2f5fb7cf8035b1d8cfc458186`\, `1d8d768081254146e502c836526f2e9070aa953360b26b5fcb6ad533a45ffe54` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `23cd972bc74decae5405f965b2d297a8c1a3d610a590470fe0d878023e5eafba`\, `7e53532f2b42b4e636dee857212e1eb02659d3adfd0b778a37008b4c384b9850` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `c7c0a36f62b5dc37547b7acdbeb5fd6cca8176741922d7ce6cd16ec500b6ad14`\, `e5768dc72e1a8e729bc9fce3796116416927f9d8f1ff0e10deb663f100bac937` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `674ce3aeed2afbddc749d25df50980a9f0479c65b122097126b1bb09da271119`\, `950ffc1a63c019e58c320f85e607561d26d6ad73ba4ec3e003781a518103739c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `83e126582a9e1a70caf10586104dc0ed526aac5d8fe48c50caec164aafe914da`\, `4b934cac8bd7541e8c185008df6b7040bf446873a28e6ce1edef6f7bda56bc43` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `04145cac7cb21836931e239bb3ab5c56aa30c112bd0426b64f5cfcd4ac5718ac`\, `0ab62834c3c60aa6df158674f7e4dc102f03116c7457f65de2ca81f8dc35a26a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `668ea2f97326afc082b6024a8834adacc732d4b7b9f403c41c5691aa711e6658`\, `b14d4598cfbe2a3f3576c6f76cae91246a8a3bbf001f9f937855a88188cad374` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `ce9a8b6f180826bf70d281a5f823576e4bfdbb5b7773002e072bc21d8baf9fcf`\, `b401c93a2d857f5bcd99f0048231dae1f271608c6181c76e4450da0faa7f2e2d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `ba2dd0ba9b0eccbd08fa2a56130aade3dd15e1b373cf92c0991902eceeba615d`\, `85e44c289fb34da9329a2b82f410cefeff092642fbd467e2532a9947337405b1` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `ffa6f8a378657b796f40065808cee66e1fa68b8068860cdf087689d40fdadabb`\, `e1483ac9148a3121c041edac5deec5cebc5183001011f701b41489e0521bf4d5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `350a129ee0c884503381b95c7e69b47a175c3f87b6b6e9ed51c910b434b4de43`\, `5e869f65b5b6a86f827327f4123fb85442d5da8db6873ea79bde69d2998fde9c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `bf30449cc39e48bca74fc76684e51d7b0be8e902062cc65d9b682239c1c533f4`\, `ec45a65b5314cb575b3ffd6500a1b33ff5e60bf0e660df759e0d3d36a8153389` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `e7685096d57c0184a8db7a5dc889d7497f6ce28ebf47f83a35600d75acdd39ba`\, `0a38e01e5428f871226cf010747f40b2d2fe6fc691421f41b2796c8ca7d0208a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `0e3d9d647f77ff5f48db6baf6f7552b1be5c38b2f5fb7cf8035b1d8cfc458186`\, `35c84cc154b4c9302ec64d3780d672e52b4ae7e45c445b7dd995d2ebc857aac0` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `3a064b61eed06fc4c4f2190fd598a6caea269bfce40d072816f81e0fcd626637`\, `f3ce422996e427aea2fa75957cfe0396c3eb4d6736d87d1755c189a130cf8329` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `e6b9e73764f6fc1bb90e0a5fad3b2fb097919c846dc120e7c948666da75d914f`\, `88e2335e3b5b9a0ad52b95ced7c74baaec2f34e94cd12e550f17a43bfe193720` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `e465f5e1309484ac8a62ea1849ec4b00df84cce65427aaee8728a0e2725a3019`\, `6ec3064b5c24ba13824c2d23533cac15304b0a01501767cf24f08f565f83b4fa` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `99a5637f4de6b5bfe378e2ec465c446477a8a2d89d33ee7e7a6d61d1fad00633`\, `1b667069276f681194b05cb258d499c883dd144b85b17866035a10912b81ce21` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `876435922e6539243d593435bb810e808db5fd8b9a34955a3ea098a2bb8dd048`\, `6a4fae0da7104a80a86b01355ad791fbd4b61adbc85060227b3fca1ff0519083` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `20aee6b764016bd44c640910f4effdb52b77e4dbdc1faf1302ebcd1ec8f4851b`\, `374194aef40b094632a2e4a362e37c42c03ca46b5c14c3054c0de0dafee7acc6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `6b93196738fcf9321d666713a890b3a6517f5d0fb7a93242c11a4584739515e9`\, `6cadf983bf64e317639d105cdb6bf0da961887e7772cd2cff105f6a67d6ea74c` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `68fe87cac4590c113f2c9ca4c7431d5f8d4072bdd7a06110f7fa5ff385874a48`\, `d360b093412ddc5e361a58ea83b18d8573d69a67459fe7dd97aad12765dd0e8a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `512dd5c27bd7d2a93fea653e64506482f10c7a802b13affac8138e28e297d358`\, `7d1c72fbbfbd27fc60fdc53076eb17e138896eefa10214e945ed42b2782d574e` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `20a272f1048b30d886bf9862bf2ef80b139a30c35ea60697c12659258d191da3`\, `f4a132e25368a482f7592619c6b798c4bff3b69ed6c72cf7090aa895320bc0ab` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `b8517d30a29e605234ec95f9c4fa8e8743f5ff912bc6173cd5624e4b3665b434`\, `d50d2cca827e1b97d680c1cbab8b9fa4efb9fff6ddcce6bf0f6cd07beb9dcb53` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `ddf77e7cbd31925ec10f58ed95ea1d3be241472c2efbf957040a693687305f4e`\, `aa6e62bc046a45db6b2153e0feeed70036a6e75d3cf4b112128a2a1f81aeb906` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `4af086b4b0d570e2dc563103677234fb76e49b3fb5d55c3c073bdfeb6880ffac`\, `fe8dcc2ff702190ff0919eed4d8db1be1cebd89f17a3a94bbb1f0addfc49470f` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `752e56b0fb4188e4ab15b02ca6e2c016ddd5f168b71fe449afe0ad2866c240ab`\, `4a42aa3779220c6a52cdcfaa6404cac86ab60cc91fae141b2180ba7facfa4dde` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `23cd972bc74decae5405f965b2d297a8c1a3d610a590470fe0d878023e5eafba`\, `c7c0a36f62b5dc37547b7acdbeb5fd6cca8176741922d7ce6cd16ec500b6ad14`\, `674ce3aeed2afbddc749d25df50980a9f0479c65b122097126b1bb09da271119`\, `83e126582a9e1a70caf10586104dc0ed526aac5d8fe48c50caec164aafe914da`\, `04145cac7cb21836931e239bb3ab5c56aa30c112bd0426b64f5cfcd4ac5718ac`\, `668ea2f97326afc082b6024a8834adacc732d4b7b9f403c41c5691aa711e6658`\, `ce9a8b6f180826bf70d281a5f823576e4bfdbb5b7773002e072bc21d8baf9fcf`\, `ba2dd0ba9b0eccbd08fa2a56130aade3dd15e1b373cf92c0991902eceeba615d`\, `ffa6f8a378657b796f40065808cee66e1fa68b8068860cdf087689d40fdadabb`\, `350a129ee0c884503381b95c7e69b47a175c3f87b6b6e9ed51c910b434b4de43`\, `bf30449cc39e48bca74fc76684e51d7b0be8e902062cc65d9b682239c1c533f4`\, `e7685096d57c0184a8db7a5dc889d7497f6ce28ebf47f83a35600d75acdd39ba`\, `0e3d9d647f77ff5f48db6baf6f7552b1be5c38b2f5fb7cf8035b1d8cfc458186`\, `3a064b61eed06fc4c4f2190fd598a6caea269bfce40d072816f81e0fcd626637`\, `e6b9e73764f6fc1bb90e0a5fad3b2fb097919c846dc120e7c948666da75d914f`\, `e465f5e1309484ac8a62ea1849ec4b00df84cce65427aaee8728a0e2725a3019`\, `99a5637f4de6b5bfe378e2ec465c446477a8a2d89d33ee7e7a6d61d1fad00633`\, `876435922e6539243d593435bb810e808db5fd8b9a34955a3ea098a2bb8dd048`\, `20aee6b764016bd44c640910f4effdb52b77e4dbdc1faf1302ebcd1ec8f4851b`\, `6b93196738fcf9321d666713a890b3a6517f5d0fb7a93242c11a4584739515e9`\, `68fe87cac4590c113f2c9ca4c7431d5f8d4072bdd7a06110f7fa5ff385874a48`\, `512dd5c27bd7d2a93fea653e64506482f10c7a802b13affac8138e28e297d358`\, `20a272f1048b30d886bf9862bf2ef80b139a30c35ea60697c12659258d191da3`\, `b8517d30a29e605234ec95f9c4fa8e8743f5ff912bc6173cd5624e4b3665b434`\, `ddf77e7cbd31925ec10f58ed95ea1d3be241472c2efbf957040a693687305f4e`\, `4af086b4b0d570e2dc563103677234fb76e49b3fb5d55c3c073bdfeb6880ffac`\, `752e56b0fb4188e4ab15b02ca6e2c016ddd5f168b71fe449afe0ad2866c240ab`\, `7e53532f2b42b4e636dee857212e1eb02659d3adfd0b778a37008b4c384b9850`\, `e5768dc72e1a8e729bc9fce3796116416927f9d8f1ff0e10deb663f100bac937`\, `950ffc1a63c019e58c320f85e607561d26d6ad73ba4ec3e003781a518103739c`\, `4b934cac8bd7541e8c185008df6b7040bf446873a28e6ce1edef6f7bda56bc43`\, `0ab62834c3c60aa6df158674f7e4dc102f03116c7457f65de2ca81f8dc35a26a`\, `b14d4598cfbe2a3f3576c6f76cae91246a8a3bbf001f9f937855a88188cad374`\, `b401c93a2d857f5bcd99f0048231dae1f271608c6181c76e4450da0faa7f2e2d`\, `85e44c289fb34da9329a2b82f410cefeff092642fbd467e2532a9947337405b1`\, `e1483ac9148a3121c041edac5deec5cebc5183001011f701b41489e0521bf4d5`\, `5e869f65b5b6a86f827327f4123fb85442d5da8db6873ea79bde69d2998fde9c`\, `ec45a65b5314cb575b3ffd6500a1b33ff5e60bf0e660df759e0d3d36a8153389`\, `0a38e01e5428f871226cf010747f40b2d2fe6fc691421f41b2796c8ca7d0208a`\, `35c84cc154b4c9302ec64d3780d672e52b4ae7e45c445b7dd995d2ebc857aac0`\, `f3ce422996e427aea2fa75957cfe0396c3eb4d6736d87d1755c189a130cf8329`\, `88e2335e3b5b9a0ad52b95ced7c74baaec2f34e94cd12e550f17a43bfe193720`\, `6ec3064b5c24ba13824c2d23533cac15304b0a01501767cf24f08f565f83b4fa`\, `1b667069276f681194b05cb258d499c883dd144b85b17866035a10912b81ce21`\, `6a4fae0da7104a80a86b01355ad791fbd4b61adbc85060227b3fca1ff0519083`\, `374194aef40b094632a2e4a362e37c42c03ca46b5c14c3054c0de0dafee7acc6`\, `6cadf983bf64e317639d105cdb6bf0da961887e7772cd2cff105f6a67d6ea74c`\, `d360b093412ddc5e361a58ea83b18d8573d69a67459fe7dd97aad12765dd0e8a`\, `7d1c72fbbfbd27fc60fdc53076eb17e138896eefa10214e945ed42b2782d574e`\, `f4a132e25368a482f7592619c6b798c4bff3b69ed6c72cf7090aa895320bc0ab`\, `d50d2cca827e1b97d680c1cbab8b9fa4efb9fff6ddcce6bf0f6cd07beb9dcb53`\, `aa6e62bc046a45db6b2153e0feeed70036a6e75d3cf4b112128a2a1f81aeb906`\, `fe8dcc2ff702190ff0919eed4d8db1be1cebd89f17a3a94bbb1f0addfc49470f`\, `4a42aa3779220c6a52cdcfaa6404cac86ab60cc91fae141b2180ba7facfa4dde` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `4a42aa3779220c6a52cdcfaa6404cac86ab60cc91fae141b2180ba7facfa4dde` | none |
