# Findings report for engagement `lab-001`

Tier\: full\. Renderer\: `knight.report/19`\.

As of audit chain entry 8\, hash `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187`\. That entry was written `2027-12-30T10:00:00.023000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `146fc56b73ea2e073cb9b7ed89054fe22b3021bebd38a3dc17e5a129eed04e34`\, scope SHA\-256 `65a36bd967865574f3d51c16ba257afb9c16ec6b814a07378d22e608b460fcb1`\.

## 1\. Summary

```tester-prose
One program of the lab was described by three tools in a sealed machine with no network. Nothing was run and no flaw is claimed.
```

- Finished calls\: 3\, on 0 targets and 1 artifact\. <!--claim:c1-->
- Verified findings\: 0\. <!--claim:c2-->
- Candidate findings Knight\'s verifier has not confirmed\: 0\. <!--claim:c2-->
- OSINT facts records\: 0\. <!--claim:c3-->
- Checks of the owner\'s proof\: 0\. <!--claim:c4-->
- Text in the form of a key stands in the names an artifact holds\: in `1 section name`\. Section 6 says of which artifact\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `65a36bd967865574f3d51c16ba257afb9c16ec6b814a07378d22e608b460fcb1`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->
- Target in scope\: `juice-shop.lab.test`\. <!--claim:c6-->
- Scope artifacts\: 1 artifact\. <!--claim:c6-->
- Artifact in scope\: `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\, kind `binary`\, basis `lab`\. <!--claim:c6-->
- Name of artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: `record-store-amd64`\. <!--claim:c6-->

## 3\. Methodology

- Lane `re`\, tool `ghidra`\, profile `export`\: 1 finished call\. <!--claim:c7-->
- Lane `re`\, tool `re-identify`\, profile `identify`\: 1 finished call\. <!--claim:c5-->
- Lane `re`\, tool `rea`\, profile `static`\: 1 finished call\. <!--claim:c8-->
- Tool `ghidra` ran from image `knight-ghidra:fake`\. <!--claim:c7-->
- Tool `re-identify` ran from image `knight-re-identify:fake`\. <!--claim:c5-->
- Tool `rea` ran from image `knight-rea:fake`\. <!--claim:c8-->
- Approval basis `none`\: 3 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c9-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

No finding was verified as of audit chain entry 8\.

## 5\. Detection results

No alert was pulled in this engagement\, so no detection was scored\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

No finding was reported as of audit chain entry 8\.

What Knight\'s tools read of each artifact the scope lists\, and of each file that was taken out of one and read\. These lines describe a file\: none is a finding\, and none says that a file is safe\. Something not seen is something the tool did not see\, which does not show that it is missing\.

- Artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd` is named `record-store-amd64` in the signed scope\. <!--claim:c6-->
- Artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: format `elf`\, processor `x86_64`\, 64 bit\; no symbol table seen\; protections seen\: code that loads at any address\, memory for data that cannot run\, stack canaries\, all of its relocations made read\-only\; not seen\: checked library calls\. <!--claim:c5-->
- Artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: text in the form of a key was found in `1 section name`\, taken out of the record and sealed in the engagement\'s loot store\. <!--claim:c5-->
- Artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: Ghidra listed `4 functions`\. Of `368 bytes` of code in the file\, `32 bytes` stand in no listed function\: padding and tables\, or a function Ghidra did not find\. <!--claim:c7-->
- Artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: REA counted `12 functions` and `34 strings`\. Incomplete\: it does not say how much of the file it covered\. Ghidra and REA count functions each by its own rule\, so their numbers need not agree\. <!--claim:c8-->
- Artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: no place to read first is listed\, since no plan of this engagement ranked one in it\. <!--claim:c1-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

- Target `juice-shop.lab.test`\: no call ran to completion\. <!--claim:c10-->

Flaws in an artifact\: not looked for\. Knight describes a binary and can rank places in it for a person to read\; it does not test it for flaws\.

```tester-prose
Area: The program while it runs
Reason: No call of this engagement starts it.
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

No stop or incident was recorded as of audit chain entry 8\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: analyze\. <!--claim:c1-->
- Tool `ghidra`\, profile `export`\: risk class analyze\, 1 run\. <!--claim:c7-->
- Tool `re-identify`\, profile `identify`\: risk class analyze\, 1 run\. <!--claim:c5-->
- Tool `rea`\, profile `static`\: risk class analyze\, 1 run\. <!--claim:c8-->
- The audit chain holds no change log entry at this head\. <!--claim:c10-->

## 10\. Appendix\: machine\-only results

Results Knight produced that no person validated\. These are not findings and carry no severity\.

- Run `b1`\, record `20271230T100000008000Z-re-identify-done.json`\: lane `re`\, tool `re-identify`\, profile `identify` on artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: 1 description\. <!--claim:c11-->
- Run `b2`\, record `20271230T100000015000Z-ghidra-done.json`\: lane `re`\, tool `ghidra`\, profile `export` on artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: 1 function list\. <!--claim:c12-->
- Run `b3`\, record `20271230T100000022000Z-rea-done.json`\: lane `re`\, tool `rea`\, profile `static` on artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: 1 overview\. <!--claim:c13-->
- Run `b1`\, artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: program at byte 0\, 436 bytes\, SHA\-256 `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\. <!--claim:c5-->
- Run `b2`\, artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: Ghidra\'s export has SHA\-256 `34602f040476d6b9216a12a210271c465136c99b62addd35f85ff3b7030a595a`\. <!--claim:c7-->
- Run `b3`\, artifact `2d05f1e7b20903f0ac2c2d97331c7ce723ffdf4856035e4a89dab60872881ddd`\: REA\'s answer has SHA\-256 `b9276bb2b5a69cae36f06f035652870a14a7b75777f4f0bb30ee2efab4413269`\. <!--claim:c8-->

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
| c1 | `call` | 4\, 6\, 8 | `b7853f9a659039d40b04cd48652a8c8e366d8140141b63c4816721e475badf19`\, `7f3f6b5c1c5f46cac421417abd49a3a88cb2000c6aa8247a15299a02b2f58925`\, `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | `6a24ef4f26a4af2dd6fcf509d3d0d1f0c42e1135b0dd19584fc8452f31d15607`\, `3fdd5ea6f4cc3335f0c3adb7207bdf04929536098ae4c45f2b7516e5225633cc`\, `77e44e30c1a2df446c86ba7eb04d243ca9234aed7fcaaddbe64d7fe63d209e8a` |
| c2 | `finding` | 8 | `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | none |
| c3 | `osint_facts` | 8 | `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | none |
| c4 | `authorization_check` | 8 | `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | none |
| c5 | `call` | 4 | `b7853f9a659039d40b04cd48652a8c8e366d8140141b63c4816721e475badf19` | `6a24ef4f26a4af2dd6fcf509d3d0d1f0c42e1135b0dd19584fc8452f31d15607` |
| c6 | `scope` | none | none | `65a36bd967865574f3d51c16ba257afb9c16ec6b814a07378d22e608b460fcb1` |
| c7 | `call` | 6 | `7f3f6b5c1c5f46cac421417abd49a3a88cb2000c6aa8247a15299a02b2f58925` | `3fdd5ea6f4cc3335f0c3adb7207bdf04929536098ae4c45f2b7516e5225633cc` |
| c8 | `call` | 8 | `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | `77e44e30c1a2df446c86ba7eb04d243ca9234aed7fcaaddbe64d7fe63d209e8a` |
| c9 | `plan` | 8 | `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | none |
| c10 | `call` | 8 | `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | none |
| c11 | `call` | 4 | `b7853f9a659039d40b04cd48652a8c8e366d8140141b63c4816721e475badf19` | `6a24ef4f26a4af2dd6fcf509d3d0d1f0c42e1135b0dd19584fc8452f31d15607`\, `e6c4c43c4e00468ebce24285dffcb3b238a42a5036e3c1145c5e3b73413b83b8` |
| c12 | `call` | 6 | `7f3f6b5c1c5f46cac421417abd49a3a88cb2000c6aa8247a15299a02b2f58925` | `3fdd5ea6f4cc3335f0c3adb7207bdf04929536098ae4c45f2b7516e5225633cc`\, `34602f040476d6b9216a12a210271c465136c99b62addd35f85ff3b7030a595a` |
| c13 | `call` | 8 | `c7680a846d9678f29c23080b26048db031f8e90f84ba6c270c819bd4c350e187` | `77e44e30c1a2df446c86ba7eb04d243ca9234aed7fcaaddbe64d7fe63d209e8a`\, `25e7aa886fc4c063ecdd8dfc277138ace996fe01e926f58abc75b187850c3d90` |
