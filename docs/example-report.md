> **This is an example of the report Knight writes after a test: what was tested, which security problems were found, which of them were confirmed, and how to fix them.** The command `knight demo` made it from a recorded test of the practice lab that comes with Knight, so there is no client here and the tester is fictional.
>
> In two minutes, read section 1, the first entry in section 4, and section 7. The report calls a security problem a "finding" and an area of testing a "lane", and "Joust" is the part that compares the test with what a security sensor saw. This is the copy with the target's names replaced, so a machine shows as a code such as `H-5a0c49f74217`, and an address or a path does too. Everything below this box is what the command writes, unchanged.

# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/16`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\. The engagement\'s id and the run ids are printed as they were typed\, so an id that names a client names it here\.

As of audit chain entry 95\, hash `d52809def84819640c4b7d07c1e8ce297de91fc18fc732cb947d63adf7584cad`\. That entry was written `2026-10-29T10:00:03.028000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `1f4b2cb0396e2861fbaa2114ab50a14d00ebd5c3145795fb9ce4f833eba4dc5e`\, scope SHA\-256 `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769`\.

## 1\. Summary

```tester-prose
This is a recorded demo. The engagement is a replay of recorded lab tool output on a fake container backend: one web application in the lab was scanned with nmap, naabu and a passive baseline, and both the missing content security policy header and the cross-domain misconfiguration were replayed and verified. No tool ran while this report was made. The demo's evidence key is made from a public seed, so anyone can open the sealed demo evidence: the sealing shows the format and keeps nothing confidential. In section 5, Detection results, the sensor alerts in this demo are hand-written sample data, and its Joust verdicts were recorded when the bundle was built; nothing was judged in this run.
```

- Finished calls\: 27\, on 1 target\. Of the 3 that looked for something\, 1 was answered in full\, 0 in part and 0 not at all\, and 2 left no count of answers\. <!--claim:c1-->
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

- Not fully tested\: target `H-5a0c49f74217`\, lane `scout`\, tool `naabu`\, profile (empty)\, 1 call\: no sound count of the checks that got an answer is on record\, so what did not match is not shown absent\. <!--claim:c7-->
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
| c1 | `call` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f`\, `553eb426846b9b07b6110b67164eb98ab5b17bd701df4ad7afe956703b70877f`\, `d7da6e4850519bdb1f1afb45b72bac58a85630d76d93b43a81157c9a3642dc00`\, `da4a12931d8c274b0d83ccba6814872c8a57be053c3c86e56dd7557e1ba200e7`\, `06bf58e6627b49be83073faa292b28bee7072277c11b9ca867f87aafbeeb90e8`\, `a44a2d74d258ee25e68a798373905f48c4cb9d4b86955e94f35ba574929fb4f3`\, `a89ebb57c85c6b79d2ab8c043c7c2d26d96df256f7625622fbae8fbf2af70566`\, `08a6793e7c0c53a7d484b9ffb7c83a8ca775cc914daf5a23c4e35d092f8a7e4f`\, `d7aafb8cd0912b0be14454875ef634505dc9af466806ec26e56dfb6f4c4f2043`\, `0891caa9e824d488505ca785fa31e380b0f93906a5d527721c56055f37b20f6b`\, `75a3306d9dc4b44a81cb97c416cebaa41044e5e7f6b8ea295ddc14cfa282573a`\, `8cb39a910e7b16b5ecb355d42266c38f9ff89cd386f29f3af84504a7221a9108`\, `23896d969fb25a883102aadda11d59b17894e78087ec57b8c284c6742fa79cde`\, `6fc913ab9f6d911960db2f6f0dd5a927a06f9d7cb99b4d68a80d0c5d7d49281f`\, `1641064b24cb3713cbdc2610f684ea05d099c34ba8e7aa365269d7f5a87a9caa`\, `fcae70768b50da32e43d11b054b714d4897531157b42181c6a050e96779e7fe7`\, `e20ace4dfff60120ce131009a187cab81da14a10936d76f71cf706b1cbf05975`\, `378dabe85a6f8c9da67c748cebed5f3e5b6a7f30a972b8ae61c3161bf7d57c29`\, `02df8245a69370ca1e62c67cf4eb8a546e5500d4f3cbaa71099a3eae713f3987`\, `75490faba278818fe8eb807b3269a62e0b66c3a774f926826e0b69e0c5d581da`\, `eb49341ae15e4cbba9f14390573cdd1ed20328a93504ab25ef1f1b49587be3b6`\, `12a6e3ca2173d0ea84633f30222d4716a8da31b1bd34e48b96a773bc4f9bdaec`\, `3ee268f509ee1207cd91d02d50641ca38e511095300920f8bc612abe6d7b51c5`\, `b27ae529290dde4c9a4c604a0d142856260ac80ddc35cc9c0541817295704ec0`\, `a8069ed44708e0136eb181c57f387de4165c24a8e046368e2e98126beb4da46b`\, `f3affd791737a2d7eb53a381ba8ede6b367cc131a55306872973ca690fc10bb8`\, `61748f72a98bbc52510fa40e87dbf44d12ed6b6ceaea818fb28de48c35a66b49` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345`\, `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb`\, `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c2 | `finding` | 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 58\, 59\, 60\, 61\, 62\, 63\, 64\, 65\, 66\, 67 | `d7da6e4850519bdb1f1afb45b72bac58a85630d76d93b43a81157c9a3642dc00`\, `da4a12931d8c274b0d83ccba6814872c8a57be053c3c86e56dd7557e1ba200e7`\, `06bf58e6627b49be83073faa292b28bee7072277c11b9ca867f87aafbeeb90e8`\, `a44a2d74d258ee25e68a798373905f48c4cb9d4b86955e94f35ba574929fb4f3`\, `a89ebb57c85c6b79d2ab8c043c7c2d26d96df256f7625622fbae8fbf2af70566`\, `08a6793e7c0c53a7d484b9ffb7c83a8ca775cc914daf5a23c4e35d092f8a7e4f`\, `d7aafb8cd0912b0be14454875ef634505dc9af466806ec26e56dfb6f4c4f2043`\, `0891caa9e824d488505ca785fa31e380b0f93906a5d527721c56055f37b20f6b`\, `75a3306d9dc4b44a81cb97c416cebaa41044e5e7f6b8ea295ddc14cfa282573a`\, `8cb39a910e7b16b5ecb355d42266c38f9ff89cd386f29f3af84504a7221a9108`\, `23896d969fb25a883102aadda11d59b17894e78087ec57b8c284c6742fa79cde`\, `6fc913ab9f6d911960db2f6f0dd5a927a06f9d7cb99b4d68a80d0c5d7d49281f`\, `1641064b24cb3713cbdc2610f684ea05d099c34ba8e7aa365269d7f5a87a9caa`\, `fcae70768b50da32e43d11b054b714d4897531157b42181c6a050e96779e7fe7`\, `e20ace4dfff60120ce131009a187cab81da14a10936d76f71cf706b1cbf05975`\, `378dabe85a6f8c9da67c748cebed5f3e5b6a7f30a972b8ae61c3161bf7d57c29`\, `02df8245a69370ca1e62c67cf4eb8a546e5500d4f3cbaa71099a3eae713f3987`\, `75490faba278818fe8eb807b3269a62e0b66c3a774f926826e0b69e0c5d581da`\, `eb49341ae15e4cbba9f14390573cdd1ed20328a93504ab25ef1f1b49587be3b6`\, `12a6e3ca2173d0ea84633f30222d4716a8da31b1bd34e48b96a773bc4f9bdaec`\, `3ee268f509ee1207cd91d02d50641ca38e511095300920f8bc612abe6d7b51c5`\, `b27ae529290dde4c9a4c604a0d142856260ac80ddc35cc9c0541817295704ec0`\, `a8069ed44708e0136eb181c57f387de4165c24a8e046368e2e98126beb4da46b`\, `f3affd791737a2d7eb53a381ba8ede6b367cc131a55306872973ca690fc10bb8`\, `61748f72a98bbc52510fa40e87dbf44d12ed6b6ceaea818fb28de48c35a66b49`\, `31eac3429f0d4200d8dbc00ddf8633e1432fda8d64d460d6248f1f2bbc7987e5`\, `2e7126d0d1a2350a1ec69f434f8985e13418e77bc4c27f004ed9d08ca7ef0556`\, `dfef990207aed0536f34a7bd6c902dbb7d0b98cf2d3d06ac548d1fc050ff8516`\, `b4036a0918b477c7453ba37834e5492373d52d0c08997b63509e608bd9adf56c`\, `02e6e0bca0108348713d07654decc17408d492dabd5d2827d7ff4be821fd68f3`\, `c4f2ab9a450ce08ca071d6ffb5d2d11b2578c2809e261881b2aad24cf4d9843e`\, `65a3f7b9249a5dcc3fa37ec1e48dde59ada59ea2abef15690d87f00c7898fc42`\, `bb4fd41b6cf237a6e2bb8209b371ec6f26b916294b5b9e12d4fa9ebe5f8274a7`\, `3405a5b845bbd67d9f9fabeb92f615baab6aaf934153dd54580f0a763385728e`\, `7231e33a3e060bfea094ae9566cc9d9a4c0a90b4373a48ee8f3612796e7394ee` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 7 | `d7da6e4850519bdb1f1afb45b72bac58a85630d76d93b43a81157c9a3642dc00` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 95 | `d52809def84819640c4b7d07c1e8ce297de91fc18fc732cb947d63adf7584cad` | none |
| c5 | `authorization_check` | 95 | `d52809def84819640c4b7d07c1e8ce297de91fc18fc732cb947d63adf7584cad` | none |
| c6 | `scope` | none | none | `e708e07746744c9f985ec87d387b74b5b4fd83b255fdfb478fc927b04a946769` |
| c7 | `call` | 5 | `553eb426846b9b07b6110b67164eb98ab5b17bd701df4ad7afe956703b70877f` | `29ed9dc2cb8102d2320f8350cd0a3b802ed82b704897006ecf56b61cce17b5cb` |
| c8 | `call` | 3 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f` | `0b646c161e3cf23d9c56dd0c35186fed4dd8f9d055d015396c036bbaf42ba345` |
| c9 | `call` | 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57 | `da4a12931d8c274b0d83ccba6814872c8a57be053c3c86e56dd7557e1ba200e7`\, `06bf58e6627b49be83073faa292b28bee7072277c11b9ca867f87aafbeeb90e8`\, `a44a2d74d258ee25e68a798373905f48c4cb9d4b86955e94f35ba574929fb4f3`\, `a89ebb57c85c6b79d2ab8c043c7c2d26d96df256f7625622fbae8fbf2af70566`\, `08a6793e7c0c53a7d484b9ffb7c83a8ca775cc914daf5a23c4e35d092f8a7e4f`\, `d7aafb8cd0912b0be14454875ef634505dc9af466806ec26e56dfb6f4c4f2043`\, `0891caa9e824d488505ca785fa31e380b0f93906a5d527721c56055f37b20f6b`\, `75a3306d9dc4b44a81cb97c416cebaa41044e5e7f6b8ea295ddc14cfa282573a`\, `8cb39a910e7b16b5ecb355d42266c38f9ff89cd386f29f3af84504a7221a9108`\, `23896d969fb25a883102aadda11d59b17894e78087ec57b8c284c6742fa79cde`\, `6fc913ab9f6d911960db2f6f0dd5a927a06f9d7cb99b4d68a80d0c5d7d49281f`\, `1641064b24cb3713cbdc2610f684ea05d099c34ba8e7aa365269d7f5a87a9caa`\, `fcae70768b50da32e43d11b054b714d4897531157b42181c6a050e96779e7fe7`\, `e20ace4dfff60120ce131009a187cab81da14a10936d76f71cf706b1cbf05975`\, `378dabe85a6f8c9da67c748cebed5f3e5b6a7f30a972b8ae61c3161bf7d57c29`\, `02df8245a69370ca1e62c67cf4eb8a546e5500d4f3cbaa71099a3eae713f3987`\, `75490faba278818fe8eb807b3269a62e0b66c3a774f926826e0b69e0c5d581da`\, `eb49341ae15e4cbba9f14390573cdd1ed20328a93504ab25ef1f1b49587be3b6`\, `12a6e3ca2173d0ea84633f30222d4716a8da31b1bd34e48b96a773bc4f9bdaec`\, `3ee268f509ee1207cd91d02d50641ca38e511095300920f8bc612abe6d7b51c5`\, `b27ae529290dde4c9a4c604a0d142856260ac80ddc35cc9c0541817295704ec0`\, `a8069ed44708e0136eb181c57f387de4165c24a8e046368e2e98126beb4da46b`\, `f3affd791737a2d7eb53a381ba8ede6b367cc131a55306872973ca690fc10bb8`\, `61748f72a98bbc52510fa40e87dbf44d12ed6b6ceaea818fb28de48c35a66b49` | `ca4540b627fbaaa7e4dff0d43958a01df69f4d5a78f6c38af01ce82a88cfec64`\, `95d42b9f965c502f192e666221412344a09c798b43e6d89ff662da861ac9303d`\, `88a0654b9e438f8a43fa85a541d6571d7f3a994c27dac50139a1df812ced6673`\, `e544132f3cee2f79907fa8ebd54166ed10c61ca5e11f78bbd70f75d42df2248a`\, `bbc391c23bc72c070e7f2c4b106d52a686b9715091e35e615db388841245f31b`\, `4ab3dabb4e9adc99b1d7b3d7ce2603b53c82d4fa6f285a694e38205a807237ae`\, `0d1c5f75eb2e53371d14024c1f2e2e3620b972a4d5b5fa47c3825c52fda71f1a`\, `b8933e96a506071824d1d59ef0e5c22613b03a82611174cefb0f142c0e9ecc64`\, `402e99802cdbe052ed517c66e93aa76f7d7acb881a7fa6f0e0cf82d70c530f23`\, `da8075ec123c855d9195630dd7d45013f66fcb36bb5004b09e15e1aa38b30f1f`\, `26b42b1344191db97eaaf2dbe427efdade834c6082289288488530474210c430`\, `c007847e8fb694d22b0fdf1233b013afb0087bf0b462487285e43acdc8cfd709`\, `14ca2c3409c7f98b61f5687f67127c041b01bef7167429b72da1c5bd617473f5`\, `40e2f36b51124e2654f93755cc35d2ab68f212fbcb0fb1b94a52d7c59615e426`\, `8b8130ff79c57f3d5d824055cf3c5276ae683f0ecf7ef4c370d2eb70cd505aaa`\, `bbd982c329c00bdc7bed8c79f96ac50ff7e01d67080840c45c44fbac43f26255`\, `3061ec33895b4cf9bb7102f59bb445bbb80a0a2c3f3c0d96b91e3dc51566e567`\, `77b1b088229a8308da08f2f2ef53241579e352a9aa364801513aa9240a7f2cf8`\, `ac92bd6dda3747f7d37f150ab1587c9e504fd3f9b2218b1f8f83dbd88b8d8351`\, `23f64c8f3acfae44c459085aca31cf49863ebb78ff4d3e08bbbf23d55bf1733f`\, `0d943ac93f839f162b970adae0d0b45fbd6ecf1244befbc4f11bc029078663d4`\, `990b2b3f674cb9a524e1c5180a58c1691671fd3d0550343ef71b48317b7033dd`\, `61d52ea60efd8e81ecc3d6bb7e7882dec4a37182fbfa6cb47cf07f1b38407e35`\, `1c44e749839bb9422d4410ef400af081112ed6679824f57cfabb939f04c3865c` |
| c10 | `call` | 7 | `d7da6e4850519bdb1f1afb45b72bac58a85630d76d93b43a81157c9a3642dc00` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9` |
| c11 | `plan` | 95 | `d52809def84819640c4b7d07c1e8ce297de91fc18fc732cb947d63adf7584cad` | none |
| c12 | `call` | 7 | `d7da6e4850519bdb1f1afb45b72bac58a85630d76d93b43a81157c9a3642dc00` | `8e07df79c5448a0750d73a6306f0da9f501259128ee243110294e5ccd6731fc9`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c17 | `finding` | 10\, 27\, 29\, 58 | `da4a12931d8c274b0d83ccba6814872c8a57be053c3c86e56dd7557e1ba200e7`\, `8cb39a910e7b16b5ecb355d42266c38f9ff89cd386f29f3af84504a7221a9108`\, `23896d969fb25a883102aadda11d59b17894e78087ec57b8c284c6742fa79cde`\, `31eac3429f0d4200d8dbc00ddf8633e1432fda8d64d460d6248f1f2bbc7987e5` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c22 | `finding` | 12\, 31\, 33\, 60 | `06bf58e6627b49be83073faa292b28bee7072277c11b9ca867f87aafbeeb90e8`\, `6fc913ab9f6d911960db2f6f0dd5a927a06f9d7cb99b4d68a80d0c5d7d49281f`\, `1641064b24cb3713cbdc2610f684ea05d099c34ba8e7aa365269d7f5a87a9caa`\, `dfef990207aed0536f34a7bd6c902dbb7d0b98cf2d3d06ac548d1fc050ff8516` | `d81ee63883d135306731629a47402e6642277589f5dc30157457df8af0892494` |
| c27 | `finding` | 14\, 35\, 37\, 61 | `a44a2d74d258ee25e68a798373905f48c4cb9d4b86955e94f35ba574929fb4f3`\, `fcae70768b50da32e43d11b054b714d4897531157b42181c6a050e96779e7fe7`\, `e20ace4dfff60120ce131009a187cab81da14a10936d76f71cf706b1cbf05975`\, `b4036a0918b477c7453ba37834e5492373d52d0c08997b63509e608bd9adf56c` | `72e0f8052fb701cb021c12a856f14e0fd948b613a4ee8cc81703013af86358f4` |
| c32 | `finding` | 16\, 39\, 41\, 62 | `a89ebb57c85c6b79d2ab8c043c7c2d26d96df256f7625622fbae8fbf2af70566`\, `378dabe85a6f8c9da67c748cebed5f3e5b6a7f30a972b8ae61c3161bf7d57c29`\, `02df8245a69370ca1e62c67cf4eb8a546e5500d4f3cbaa71099a3eae713f3987`\, `02e6e0bca0108348713d07654decc17408d492dabd5d2827d7ff4be821fd68f3` | `6a945d1fa2287556af1faffec96656a165bb28cfca4c8c98630364e38d002b6b` |
| c37 | `finding` | 18\, 43\, 45\, 63 | `08a6793e7c0c53a7d484b9ffb7c83a8ca775cc914daf5a23c4e35d092f8a7e4f`\, `75490faba278818fe8eb807b3269a62e0b66c3a774f926826e0b69e0c5d581da`\, `eb49341ae15e4cbba9f14390573cdd1ed20328a93504ab25ef1f1b49587be3b6`\, `c4f2ab9a450ce08ca071d6ffb5d2d11b2578c2809e261881b2aad24cf4d9843e` | `a1526b08ce01d9a63a445a4bca03b9e65f788773f7e6fd49d57353da8674e3b1` |
| c42 | `finding` | 20\, 47\, 49\, 64 | `d7aafb8cd0912b0be14454875ef634505dc9af466806ec26e56dfb6f4c4f2043`\, `12a6e3ca2173d0ea84633f30222d4716a8da31b1bd34e48b96a773bc4f9bdaec`\, `3ee268f509ee1207cd91d02d50641ca38e511095300920f8bc612abe6d7b51c5`\, `65a3f7b9249a5dcc3fa37ec1e48dde59ada59ea2abef15690d87f00c7898fc42` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c47 | `finding` | 22\, 51\, 53\, 66 | `0891caa9e824d488505ca785fa31e380b0f93906a5d527721c56055f37b20f6b`\, `b27ae529290dde4c9a4c604a0d142856260ac80ddc35cc9c0541817295704ec0`\, `a8069ed44708e0136eb181c57f387de4165c24a8e046368e2e98126beb4da46b`\, `3405a5b845bbd67d9f9fabeb92f615baab6aaf934153dd54580f0a763385728e` | `83fa8d211ae68073265c49f86be1cf571756249aca07ed31af06aedac04f2e80` |
| c52 | `finding` | 24\, 55\, 57\, 67 | `75a3306d9dc4b44a81cb97c416cebaa41044e5e7f6b8ea295ddc14cfa282573a`\, `f3affd791737a2d7eb53a381ba8ede6b367cc131a55306872973ca690fc10bb8`\, `61748f72a98bbc52510fa40e87dbf44d12ed6b6ceaea818fb28de48c35a66b49`\, `7231e33a3e060bfea094ae9566cc9d9a4c0a90b4373a48ee8f3612796e7394ee` | `f289c582141241019ffd017b537905dbf7454c7c17087b7d692507eaca1add6a` |
| c53 | `finding` | 20\, 47\, 49\, 65 | `d7aafb8cd0912b0be14454875ef634505dc9af466806ec26e56dfb6f4c4f2043`\, `12a6e3ca2173d0ea84633f30222d4716a8da31b1bd34e48b96a773bc4f9bdaec`\, `3ee268f509ee1207cd91d02d50641ca38e511095300920f8bc612abe6d7b51c5`\, `bb4fd41b6cf237a6e2bb8209b371ec6f26b916294b5b9e12d4fa9ebe5f8274a7` | `d53ae1e23521814cc4f3b818f309b3c42f4c8e43e0970acbec2412a8fbbe2a00` |
| c54 | `finding` | 10\, 27\, 29\, 59 | `da4a12931d8c274b0d83ccba6814872c8a57be053c3c86e56dd7557e1ba200e7`\, `8cb39a910e7b16b5ecb355d42266c38f9ff89cd386f29f3af84504a7221a9108`\, `23896d969fb25a883102aadda11d59b17894e78087ec57b8c284c6742fa79cde`\, `2e7126d0d1a2350a1ec69f434f8985e13418e77bc4c27f004ed9d08ca7ef0556` | `45e4f362454f4c59627afc7aaecc8f918b65676e612b5d871afedfa1948373a8` |
| c55 | `joust_verdict` | 3\, 69 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f`\, `e683794d145d64e58662ec5df03e2c6e956b9155dba32f6f871ad08b295b6a5d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c56 | `joust_verdict` | 5\, 70 | `553eb426846b9b07b6110b67164eb98ab5b17bd701df4ad7afe956703b70877f`\, `43acc76581daa975d0157264518af57de1f125bd6b127c419d2e80c28fc96163` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c57 | `joust_verdict` | 7\, 71 | `d7da6e4850519bdb1f1afb45b72bac58a85630d76d93b43a81157c9a3642dc00`\, `22ce009e9af5db510309a0327ce95a0e6ea26c3ba5b88e6a3f3b6a7e2a86b7d5` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c58 | `joust_verdict` | 10\, 72 | `da4a12931d8c274b0d83ccba6814872c8a57be053c3c86e56dd7557e1ba200e7`\, `13c0a16c793aa4621fde6f43e5a53be59e4f28437d71d78878c92dc22b1d2ff7` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c59 | `joust_verdict` | 12\, 73 | `06bf58e6627b49be83073faa292b28bee7072277c11b9ca867f87aafbeeb90e8`\, `4721576d1f910e691868afb5630ca9fff4abf56f08c6f0bdf34e2f9cc7233745` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c60 | `joust_verdict` | 14\, 74 | `a44a2d74d258ee25e68a798373905f48c4cb9d4b86955e94f35ba574929fb4f3`\, `677f0f85599b05d06d9239a15e533d2a606d7fadd10dcae133b5fad05813c0d9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c61 | `joust_verdict` | 16\, 75 | `a89ebb57c85c6b79d2ab8c043c7c2d26d96df256f7625622fbae8fbf2af70566`\, `4ac0554d25fffecc1eeb886a2f85e9729065c89d3064a1db6e141658dbfd2b01` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c62 | `joust_verdict` | 18\, 76 | `08a6793e7c0c53a7d484b9ffb7c83a8ca775cc914daf5a23c4e35d092f8a7e4f`\, `d01f70e73b9a0da5dfd1a497313971b9aef417a8d61605d3add8a401f4abec74` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c63 | `joust_verdict` | 20\, 77 | `d7aafb8cd0912b0be14454875ef634505dc9af466806ec26e56dfb6f4c4f2043`\, `d80ff393dbc77a87ae57a7907fbd5ce5be37640d1bcec3ded419fd0322588d7d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c64 | `joust_verdict` | 22\, 78 | `0891caa9e824d488505ca785fa31e380b0f93906a5d527721c56055f37b20f6b`\, `77bd01725bee7e93b6ec688c43923c559a674bf69ea31bbf9d6842cb5531b1c9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c65 | `joust_verdict` | 24\, 79 | `75a3306d9dc4b44a81cb97c416cebaa41044e5e7f6b8ea295ddc14cfa282573a`\, `6de042f4fa7468230c505df4fa6ee8589ada17680dbba42dea16c4ae5f5104c9` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c66 | `joust_verdict` | 27\, 80 | `8cb39a910e7b16b5ecb355d42266c38f9ff89cd386f29f3af84504a7221a9108`\, `e1ff826d057c183f7ceb9c3c5650297104bed1740414a6919b004b795b7489db` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c67 | `joust_verdict` | 29\, 81 | `23896d969fb25a883102aadda11d59b17894e78087ec57b8c284c6742fa79cde`\, `afe77c398a96897688e7f5cbb1bc6077e9fc8394ea52a8a507a35c3bc8be3233` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c68 | `joust_verdict` | 31\, 82 | `6fc913ab9f6d911960db2f6f0dd5a927a06f9d7cb99b4d68a80d0c5d7d49281f`\, `b75186fb1e7b82e5ad6fbb3c5aa054b3fbbf5f0641b20a2bbfd8efcdeb6c8b67` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c69 | `joust_verdict` | 33\, 83 | `1641064b24cb3713cbdc2610f684ea05d099c34ba8e7aa365269d7f5a87a9caa`\, `6b16fc59d108ccc704096c848cf3ed27556ef753a0a1eba1e0a402db331149c4` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c70 | `joust_verdict` | 35\, 84 | `fcae70768b50da32e43d11b054b714d4897531157b42181c6a050e96779e7fe7`\, `36b90f4cf4e42be77599e015857df7752e3c49e8d5a7f98deb252476cb95e1db` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c71 | `joust_verdict` | 37\, 85 | `e20ace4dfff60120ce131009a187cab81da14a10936d76f71cf706b1cbf05975`\, `d9f4cbfeb2cb3bca4c36120518d6da39e213b702cc0483631feee34954b304ec` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c72 | `joust_verdict` | 39\, 86 | `378dabe85a6f8c9da67c748cebed5f3e5b6a7f30a972b8ae61c3161bf7d57c29`\, `cf5879615054f6a3a4e21ad1d50b77105b128c7cd6a7afe95bcd1dd174dc4f44` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c73 | `joust_verdict` | 41\, 87 | `02df8245a69370ca1e62c67cf4eb8a546e5500d4f3cbaa71099a3eae713f3987`\, `6da9a56e74ffff5ef4915a34e4e6a2c8a15f87b1105bd99b4fcc94a268fa7a03` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c74 | `joust_verdict` | 43\, 88 | `75490faba278818fe8eb807b3269a62e0b66c3a774f926826e0b69e0c5d581da`\, `0a5bd29f61f42d12fea14d3619a2ee4841bedfad74e1581b0d1b027329049131` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c75 | `joust_verdict` | 45\, 89 | `eb49341ae15e4cbba9f14390573cdd1ed20328a93504ab25ef1f1b49587be3b6`\, `7ef11558f26b266d997cf7ae3876356a7b1069f0600b6478554d0b99d3e7460a` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c76 | `joust_verdict` | 47\, 90 | `12a6e3ca2173d0ea84633f30222d4716a8da31b1bd34e48b96a773bc4f9bdaec`\, `ad07e561494d5918b8dbbfc6befe182a80bda2c78d9b2cfed775c2fd31ca9ef6` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c77 | `joust_verdict` | 49\, 91 | `3ee268f509ee1207cd91d02d50641ca38e511095300920f8bc612abe6d7b51c5`\, `f0418976383d32b9f46ff904a0018a3a6f0dda550d1c28fd88f2b1ddb6da2336` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c78 | `joust_verdict` | 51\, 92 | `b27ae529290dde4c9a4c604a0d142856260ac80ddc35cc9c0541817295704ec0`\, `b29b0a4e4f55260f0b65b6bbf2b51b128d217a546db08579d3250d5b7d8f994d` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c79 | `joust_verdict` | 53\, 93 | `a8069ed44708e0136eb181c57f387de4165c24a8e046368e2e98126beb4da46b`\, `24401a796cd7178f84b040ffd050c29b4df943c5a8218f8c95b162cf36e4cc45` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c80 | `joust_verdict` | 55\, 94 | `f3affd791737a2d7eb53a381ba8ede6b367cc131a55306872973ca690fc10bb8`\, `26dc0ddae9909ae3012ca510ac3969c4e3730bd36fff7144f962be9e5311d6f3` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c81 | `joust_verdict` | 57\, 95 | `61748f72a98bbc52510fa40e87dbf44d12ed6b6ceaea818fb28de48c35a66b49`\, `d52809def84819640c4b7d07c1e8ce297de91fc18fc732cb947d63adf7584cad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c82 | `joust_verdict` | 3\, 5\, 7\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 24\, 27\, 29\, 31\, 33\, 35\, 37\, 39\, 41\, 43\, 45\, 47\, 49\, 51\, 53\, 55\, 57\, 69\, 70\, 71\, 72\, 73\, 74\, 75\, 76\, 77\, 78\, 79\, 80\, 81\, 82\, 83\, 84\, 85\, 86\, 87\, 88\, 89\, 90\, 91\, 92\, 93\, 94\, 95 | `2af8e07e4a5d49911f62651b285b3c4ac3c7fa542e2e945e5eab4fd8f97cb93f`\, `553eb426846b9b07b6110b67164eb98ab5b17bd701df4ad7afe956703b70877f`\, `d7da6e4850519bdb1f1afb45b72bac58a85630d76d93b43a81157c9a3642dc00`\, `da4a12931d8c274b0d83ccba6814872c8a57be053c3c86e56dd7557e1ba200e7`\, `06bf58e6627b49be83073faa292b28bee7072277c11b9ca867f87aafbeeb90e8`\, `a44a2d74d258ee25e68a798373905f48c4cb9d4b86955e94f35ba574929fb4f3`\, `a89ebb57c85c6b79d2ab8c043c7c2d26d96df256f7625622fbae8fbf2af70566`\, `08a6793e7c0c53a7d484b9ffb7c83a8ca775cc914daf5a23c4e35d092f8a7e4f`\, `d7aafb8cd0912b0be14454875ef634505dc9af466806ec26e56dfb6f4c4f2043`\, `0891caa9e824d488505ca785fa31e380b0f93906a5d527721c56055f37b20f6b`\, `75a3306d9dc4b44a81cb97c416cebaa41044e5e7f6b8ea295ddc14cfa282573a`\, `8cb39a910e7b16b5ecb355d42266c38f9ff89cd386f29f3af84504a7221a9108`\, `23896d969fb25a883102aadda11d59b17894e78087ec57b8c284c6742fa79cde`\, `6fc913ab9f6d911960db2f6f0dd5a927a06f9d7cb99b4d68a80d0c5d7d49281f`\, `1641064b24cb3713cbdc2610f684ea05d099c34ba8e7aa365269d7f5a87a9caa`\, `fcae70768b50da32e43d11b054b714d4897531157b42181c6a050e96779e7fe7`\, `e20ace4dfff60120ce131009a187cab81da14a10936d76f71cf706b1cbf05975`\, `378dabe85a6f8c9da67c748cebed5f3e5b6a7f30a972b8ae61c3161bf7d57c29`\, `02df8245a69370ca1e62c67cf4eb8a546e5500d4f3cbaa71099a3eae713f3987`\, `75490faba278818fe8eb807b3269a62e0b66c3a774f926826e0b69e0c5d581da`\, `eb49341ae15e4cbba9f14390573cdd1ed20328a93504ab25ef1f1b49587be3b6`\, `12a6e3ca2173d0ea84633f30222d4716a8da31b1bd34e48b96a773bc4f9bdaec`\, `3ee268f509ee1207cd91d02d50641ca38e511095300920f8bc612abe6d7b51c5`\, `b27ae529290dde4c9a4c604a0d142856260ac80ddc35cc9c0541817295704ec0`\, `a8069ed44708e0136eb181c57f387de4165c24a8e046368e2e98126beb4da46b`\, `f3affd791737a2d7eb53a381ba8ede6b367cc131a55306872973ca690fc10bb8`\, `61748f72a98bbc52510fa40e87dbf44d12ed6b6ceaea818fb28de48c35a66b49`\, `e683794d145d64e58662ec5df03e2c6e956b9155dba32f6f871ad08b295b6a5d`\, `43acc76581daa975d0157264518af57de1f125bd6b127c419d2e80c28fc96163`\, `22ce009e9af5db510309a0327ce95a0e6ea26c3ba5b88e6a3f3b6a7e2a86b7d5`\, `13c0a16c793aa4621fde6f43e5a53be59e4f28437d71d78878c92dc22b1d2ff7`\, `4721576d1f910e691868afb5630ca9fff4abf56f08c6f0bdf34e2f9cc7233745`\, `677f0f85599b05d06d9239a15e533d2a606d7fadd10dcae133b5fad05813c0d9`\, `4ac0554d25fffecc1eeb886a2f85e9729065c89d3064a1db6e141658dbfd2b01`\, `d01f70e73b9a0da5dfd1a497313971b9aef417a8d61605d3add8a401f4abec74`\, `d80ff393dbc77a87ae57a7907fbd5ce5be37640d1bcec3ded419fd0322588d7d`\, `77bd01725bee7e93b6ec688c43923c559a674bf69ea31bbf9d6842cb5531b1c9`\, `6de042f4fa7468230c505df4fa6ee8589ada17680dbba42dea16c4ae5f5104c9`\, `e1ff826d057c183f7ceb9c3c5650297104bed1740414a6919b004b795b7489db`\, `afe77c398a96897688e7f5cbb1bc6077e9fc8394ea52a8a507a35c3bc8be3233`\, `b75186fb1e7b82e5ad6fbb3c5aa054b3fbbf5f0641b20a2bbfd8efcdeb6c8b67`\, `6b16fc59d108ccc704096c848cf3ed27556ef753a0a1eba1e0a402db331149c4`\, `36b90f4cf4e42be77599e015857df7752e3c49e8d5a7f98deb252476cb95e1db`\, `d9f4cbfeb2cb3bca4c36120518d6da39e213b702cc0483631feee34954b304ec`\, `cf5879615054f6a3a4e21ad1d50b77105b128c7cd6a7afe95bcd1dd174dc4f44`\, `6da9a56e74ffff5ef4915a34e4e6a2c8a15f87b1105bd99b4fcc94a268fa7a03`\, `0a5bd29f61f42d12fea14d3619a2ee4841bedfad74e1581b0d1b027329049131`\, `7ef11558f26b266d997cf7ae3876356a7b1069f0600b6478554d0b99d3e7460a`\, `ad07e561494d5918b8dbbfc6befe182a80bda2c78d9b2cfed775c2fd31ca9ef6`\, `f0418976383d32b9f46ff904a0018a3a6f0dda550d1c28fd88f2b1ddb6da2336`\, `b29b0a4e4f55260f0b65b6bbf2b51b128d217a546db08579d3250d5b7d8f994d`\, `24401a796cd7178f84b040ffd050c29b4df943c5a8218f8c95b162cf36e4cc45`\, `26dc0ddae9909ae3012ca510ac3969c4e3730bd36fff7144f962be9e5311d6f3`\, `d52809def84819640c4b7d07c1e8ce297de91fc18fc732cb947d63adf7584cad` | `b361828b09f7a2e404eeee2d4fcbdc92caa1793718b4a7064669245462abb7d0` |
| c83 | `call` | 95 | `d52809def84819640c4b7d07c1e8ce297de91fc18fc732cb947d63adf7584cad` | none |
