# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/11`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\. A line that names an artifact\, a binary Knight read\, names it by an R\- handle of its SHA\-256\, made under the same key\.

As of audit chain entry 8\, hash `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d`\. That entry was written `2027-12-30T10:00:00.023000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `146fc56b73ea2e073cb9b7ed89054fe22b3021bebd38a3dc17e5a129eed04e34`\, scope SHA\-256 `65a36bd967865574f3d51c16ba257afb9c16ec6b814a07378d22e608b460fcb1`\.

## 1\. Summary

```tester-prose
One program of the lab was described by three tools in a sealed machine with no network. Nothing was run and no flaw is claimed.
```

- Finished calls\: 3\, on 0 targets and 1 artifact\. <!--claim:c1-->
- Verified findings\: 0\. <!--claim:c2-->
- Candidate findings no second tool has reproduced\: 0\. <!--claim:c2-->
- OSINT facts records\: 0\. <!--claim:c3-->
- Checks of the owner\'s proof\: 0\. <!--claim:c4-->
- Text in the form of a key stands in the names an artifact holds\: in 1 to 9 section names\. Section 6 says of which artifact\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `65a36bd967865574f3d51c16ba257afb9c16ec6b814a07378d22e608b460fcb1`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->
- Scope artifacts\: 1 artifact\. <!--claim:c6-->
- Artifact in scope\: `R-92e8a44caea6`\, kind `binary`\, basis `lab`\. <!--claim:c6-->

## 3\. Methodology

- Lane `re`\, tool `ghidra`\, profile `export`\: 1 finished call\. <!--claim:c7-->
- Lane `re`\, tool `re-identify`\, profile `identify`\: 1 finished call\. <!--claim:c5-->
- Lane `re`\, tool `rea`\, profile (empty)\: 1 finished call\. <!--claim:c8-->
- Approval basis `none`\: 3 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c9-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

No finding was verified as of audit chain entry 8\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

No finding was reported as of audit chain entry 8\.

What Knight\'s tools read of each artifact the scope lists\. These lines describe a file\: none is a finding\, and none says that a file is safe\. Something not seen is something the tool did not see\, which does not show that it is missing\.

- Artifact `R-92e8a44caea6`\: format `elf`\, processor `x86_64`\, 64 bit\; no symbol table seen\; protections seen\: code that loads at any address\, memory for data that cannot run\, stack canaries\, all of its relocations made read\-only\; not seen\: checked library calls\. <!--claim:c5-->
- Artifact `R-92e8a44caea6`\: text in the form of a key was found in 1 to 9 section names\, taken out of the record and sealed in the engagement\'s loot store\. <!--claim:c5-->
- Artifact `R-92e8a44caea6`\: Ghidra listed 1 to 9 functions\. Of 100 to 999 bytes of code in the file\, 10 to 99 bytes stand in no listed function\: padding and tables\, or a function Ghidra did not find\. <!--claim:c7-->
- Artifact `R-92e8a44caea6`\: REA counted 10 to 99 functions and 10 to 99 strings\. Incomplete\: it does not say how much of the file it covered\. Ghidra and REA count functions each by its own rule\, so their numbers need not agree\. <!--claim:c8-->
- Artifact `R-92e8a44caea6`\: no place to read first is listed\, since no plan of this engagement ranked one in it\. <!--claim:c1-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Target `H-30ada0aebf60`\: no call ran to completion\. <!--claim:c10-->

Flaws in an artifact\: not looked for\. Knight describes a binary and can rank places in it for a person to read\; it does not test it for flaws\.

```tester-prose
Area: The program while it runs
Reason: No call of this engagement starts it.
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

No stop or incident was recorded as of audit chain entry 8\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: analyze\. <!--claim:c1-->
- Tool `ghidra`\, profile `export`\: risk class analyze\, 1 run\. <!--claim:c7-->
- Tool `re-identify`\, profile `identify`\: risk class analyze\, 1 run\. <!--claim:c5-->
- Tool `rea`\, profile (empty)\: risk class analyze\, 1 run\. <!--claim:c8-->
- The audit chain holds no change log entry at this head\. <!--claim:c10-->

## 11\. Tester of record

I reviewed every finding in section 4\, and I am the tester of record for this report\.

```tester-prose
Name: Avery Example
Organization: Example Testing Ltd
Qualifications: Ten years of reading programs for flaws
Independence: Independent of the people who run the tested systems
```

Signature\: the `report_signed` entry that names this file\'s SHA\-256\.

## Evidence index

Each claim\, the audit chain entries it rests on with their hashes\, and the record\, evidence or scope SHA\-256 it names\.

| Claim | Kind | Chain entries | Entry hashes | SHA\-256 |
|---|---|---|---|---|
| c1 | `call` | 4\, 6\, 8 | `496c4e770a01373cf8524144289d7cfc03df24d1cd19513ceaacc17da9c4e3d3`\, `58b9d0a78041b0b350b8c1dc0a85d0db4757e0190e435331b5e76de7c655b5d0`\, `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d` | `6a24ef4f26a4af2dd6fcf509d3d0d1f0c42e1135b0dd19584fc8452f31d15607`\, `7713c67a7365826aedd3c75a41c698a36993aa6d21cad2bfe358a5278776cdc8`\, `42a86a6d07231a725509a4db177c30f7e0b118306089221f274aa1787f198ffb` |
| c2 | `finding` | 8 | `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d` | none |
| c3 | `osint_facts` | 8 | `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d` | none |
| c4 | `authorization_check` | 8 | `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d` | none |
| c5 | `call` | 4 | `496c4e770a01373cf8524144289d7cfc03df24d1cd19513ceaacc17da9c4e3d3` | `6a24ef4f26a4af2dd6fcf509d3d0d1f0c42e1135b0dd19584fc8452f31d15607` |
| c6 | `scope` | none | none | `65a36bd967865574f3d51c16ba257afb9c16ec6b814a07378d22e608b460fcb1` |
| c7 | `call` | 6 | `58b9d0a78041b0b350b8c1dc0a85d0db4757e0190e435331b5e76de7c655b5d0` | `7713c67a7365826aedd3c75a41c698a36993aa6d21cad2bfe358a5278776cdc8` |
| c8 | `call` | 8 | `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d` | `42a86a6d07231a725509a4db177c30f7e0b118306089221f274aa1787f198ffb` |
| c9 | `plan` | 8 | `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d` | none |
| c10 | `call` | 8 | `4b72501cfd9877f58520274ef5e6f47dddf67c0350b48d81eb05f58b9b1cf33d` | none |
