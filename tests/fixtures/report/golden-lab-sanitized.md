# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 33\, hash `46bb42ec229e401a98f91f9d8e61b178ab040a96407e39402cd4046bd7a37158`\. That entry was written `2026-10-29T10:00:00.213000Z`\.

The head has no outside anchor and this report is self attested\: Knight built it from its own audit chain and records\, and someone who can rewrite that chain on this machine can change what the report says\.

Notes file SHA\-256 `aaf2b505b31ec313fb9841cb876f7e633545907e237d5b0dac7afad0f175b416`\, scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\.

## 1\. Summary

```tester-prose
One web application in the lab was scanned with a passive baseline. The missing content security policy header was replayed by a second tool and verified.
```

- Finished calls\: 11\, on 1 target\. <!--claim:c1-->
- Verified findings\: 10\. <!--claim:c2-->
- Candidate findings no second tool has reproduced\: 5\. <!--claim:c3-->
- OSINT facts records\: 0\. <!--claim:c4-->
- Checks of the owner\'s proof\: 0\. <!--claim:c5-->

## 2\. Scope and authorization

- Scope SHA\-256 `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a`\, its signature verified with the operator\'s public key\; engagement `lab-001`\, operator `operator-1`\. <!--claim:c6-->
- Authorization mode\: `self_owned`\. <!--claim:c6-->
- Window\: `2026-10-13T00:00:00Z` to `2027-12-31T23:59:59Z`\. <!--claim:c6-->
- Scope targets\: 1 target\, 0 excluded entries\. <!--claim:c6-->

## 3\. Methodology

- Lane `scout`\, tool `naabu`\, profile (empty)\: 1 finished call\. <!--claim:c7-->
- Lane `scout`\, tool `nmap`\, profile (empty)\: 1 finished call\. <!--claim:c8-->
- Lane `web`\, tool `replay`\, profile `request`\: 8 finished calls\. <!--claim:c9-->
- Lane `web`\, tool `zap`\, profile `baseline`\: 1 finished call\. <!--claim:c10-->
- Approval basis `none`\: 11 calls\. <!--claim:c1-->
- No advisor model was called\. <!--claim:c11-->

No knowledge base release \(ATT\&CK\, ATLAS\, CVE\, KEV\, EPSS\) was pinned for this run\; Knight does not pin one yet\.

## 4\. Findings

Only findings a second tool reproduced appear here\.

### Finding `F-6d824f115fe44484c6722306`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 24\, written `2026-10-29T10:00:00.195000Z`\, judged on replay entry 9\: `all 3 replies met every criterion`\. <!--claim:c14-->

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
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 26\, written `2026-10-29T10:00:00.199000Z`\, judged on replay entry 11\: `all 3 replies met every criterion`\. <!--claim:c16-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-b3755bca448d7990575e0765`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-d39c7f64c183`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 27\, written `2026-10-29T10:00:00.201000Z`\, judged on replay entry 13\: `all 3 replies met every criterion`\. <!--claim:c18-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-3f32f1159768dd51b810f05b`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-3343db3bc85f`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 28\, written `2026-10-29T10:00:00.203000Z`\, judged on replay entry 15\: `all 3 replies met every criterion`\. <!--claim:c20-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-e6a797ae28d75e83709e9624`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4d6d473b9832`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 29\, written `2026-10-29T10:00:00.205000Z`\, judged on replay entry 17\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ad67e2b31c28fa192f225868`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 30\, written `2026-10-29T10:00:00.207000Z`\, judged on replay entry 19\: `all 3 replies met every criterion`\. <!--claim:c24-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-83e6f9fc3ac29d2441e62a5a`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-4c728c8254df`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 32\, written `2026-10-29T10:00:00.211000Z`\, judged on replay entry 21\: `all 3 replies met every criterion`\. <!--claim:c26-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-5200f1ebd9c4e27ff8f6fb49`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-19d81cb92db8`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 33\, written `2026-10-29T10:00:00.213000Z`\, judged on replay entry 23\: `all 3 replies met every criterion`\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-243fffda0fc1cd3814c0e603`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-2d7770400d1b`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 31\, written `2026-10-29T10:00:00.209000Z`\, judged on replay entry 19\: `all 3 replies met every criterion`\. <!--claim:c29-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-28554002a036a37115316604`\: `Cross-Domain Misconfiguration`

- Affected\: `H-30ada0aebf60`\, `GET` `http://H-30ada0aebf60:3000/P-498280293afd`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000020000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 25\, written `2026-10-29T10:00:00.197000Z`\, judged on replay entry 9\: `all 3 replies met every criterion`\. <!--claim:c30-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-826be858f7e41acd87147637`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-36ef04ad990e`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-d8bfcdb3925a3020cd5bba3e`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-2d7770400d1b`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-dca9b45652457a452b0d5331`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-15b39859eab3`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-5f7d33d1d0d70efc10e3736a`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-0fc38132370f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-23312dc9891e9e2e9c20cb7f`\, `Modern Web Application` at `http://H-30ada0aebf60:3000/P-498280293afd`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->

## 7\. Not tested and why

What the scope covered that was not tested\, and why\, from the audit chain at this head\.

```tester-prose
Area: Mobile application
Reason: No mobile application was in the agreed scope.
```

Not tested by design\, from Knight\'s fixed table with SHA\-256 `276769b57ba4114260c2978d708c0423ea1b11d529178cb278cc09b9409ab9d1`\. These rows rest on no audit chain entry\, so they carry no claim\.

By design\: Denial of service\: No Knight profile floods or exhausts a target\.

By design\: Social engineering\, including phishing\: Knight has no lane for phishing or any other social engineering\.

By design\: Exploit class web work\: ZAP\'s active scan\, out of band callbacks\, the two account replayer and the browser crawl come in milestone M3b\; this version runs ZAP\'s passive baseline only\.

By design\: Authenticated testing\: This version of Knight holds no account on a target\; every web call ran without logging in\.

By design\: Mobile applications\: Knight has no lane for mobile applications\.

## 8\. Stops and incidents

No stop or incident was recorded as of audit chain entry 33\.

## 9\. Cleanup

- Risk classes of the profiles run\, from the tool catalog\: recon\, scan\, verify\. <!--claim:c1-->
- Tool `naabu`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c7-->
- Tool `nmap`\, profile (empty)\: risk class recon\, 1 run\. <!--claim:c8-->
- Tool `replay`\, profile `request`\: risk class verify\, 8 runs\. <!--claim:c9-->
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
| c1 | `call` | 2\, 4\, 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `1240c7a9f264fd28d099c75ef39003cece1bd52714dddd32519ac5ce3dc42128`\, `780e263ad0543d85c35532d141983af0ee53f9404cd029c35efcf45aadd09306`\, `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb`\, `f00b4dcc34ec96015285f579570aaf9343af51b56db7ce745382f4e295704c45`\, `884e3f1f783413bd9b6900c73fa7f01d8d9848a76014c623133eb324011ed66e`\, `0bda3fde5395121906e2c1fab48ef4ef5e7ad6f0a29dd68cdbe3575f5da7e3c6`\, `51aa51a84932b38e20a5f41aac7ab2e080f9adac407c2e4943cb6ac8bb9628c9`\, `83ba81c3183ba9796178f8a37924df7a826beac5f6acc2e7b2f91f57d7767112`\, `157495793497bd76fc2e58f499579bce5299aa47a3344c28aa80313ad942afdc`\, `5e3023a6c64d0b09ebc5f7303aaf5132a28037725e34156d425c543212f943c1`\, `fee7f7aac9a4c0113c0a3282d850a732e2eb508a533693878f34f69ff04f96a1` | `c7a82d5504a7bd7fcd8d9102ad34994fa0632fbf2d89f237032f63707b1b1610`\, `6b63d7b3cfc55d97177989a976b0fdb34d137c851a7fc6e923d1cbbcf6c5bffe`\, `8416e3659e7e6862cef2832b080566f121aedd46bb08d6b73b82881a9a8bea12`\, `8d7535da31d9f06994d39eeb0f77b419c879ddea1faa29675e364fd5c9fcacf5`\, `7333fd0bee5504c54518bf431591d9a110c2db08ce8a51b850d7f3cba7745ebd`\, `f93f758236eece868a5c8418d47c917b558d690fb34c4c90292dcde42ed25bc7`\, `4bd7a702bf11cfa8fc429caa8fc96d62deb7b9045c1f4b93ed699c460b673f00`\, `aa52493dc36fc0671471d93c7ac0fb1ba57f68e92e6d758bd35d147b002255c4`\, `35aa8ccd62bd49e0006dd413a6bb6c5cc5fe01d30cc37ffe5336730e17ab55a5`\, `7737f6598047c0c2b203d8071fae638d7107d836c78386e5cb7eab0d736f2a74`\, `191ed5538a463d163ac47b058c665ac461bd78f5da91b1276d092345106f30c5` |
| c2 | `finding` | 6\, 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32\, 33 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb`\, `f00b4dcc34ec96015285f579570aaf9343af51b56db7ce745382f4e295704c45`\, `884e3f1f783413bd9b6900c73fa7f01d8d9848a76014c623133eb324011ed66e`\, `0bda3fde5395121906e2c1fab48ef4ef5e7ad6f0a29dd68cdbe3575f5da7e3c6`\, `51aa51a84932b38e20a5f41aac7ab2e080f9adac407c2e4943cb6ac8bb9628c9`\, `83ba81c3183ba9796178f8a37924df7a826beac5f6acc2e7b2f91f57d7767112`\, `157495793497bd76fc2e58f499579bce5299aa47a3344c28aa80313ad942afdc`\, `5e3023a6c64d0b09ebc5f7303aaf5132a28037725e34156d425c543212f943c1`\, `fee7f7aac9a4c0113c0a3282d850a732e2eb508a533693878f34f69ff04f96a1`\, `cb55e4be84604fcfb66936c1564fe94838279ef42e783375de1abb79bd21ddcf`\, `cefd1e651d7fcdd68284ed5f2f2426f5d52536b2fee3cf3ad8e5823f4f1878ee`\, `30252a3d1e0734f609910d2f71c73ccc05c5eba6abf2ca69f1b064d2b7b110d5`\, `a05840290fef38591451d411cd3f3b2bb682c0202ae0f80584aa3a05ed2f07ec`\, `707616c2f4db626b41449314ce4f57e6b3096360913ce7c0c35c10ca4c1e9f5c`\, `761e67d6db9cc1bf3c7bf2b5fb6903badafa87397560845a73a743d4636b8451`\, `61c97719cb603f3a5f7c16043d7740d3bc73d1d84d722c3236eacc0490913562`\, `624bb348bc402729a2588ad3991e923ce1e05b48454d4e3c95f8e27c8239d372`\, `f9a5033a6577e5164ba8f26f6afbcbebc959ba11d9b59fc34def29df09c4384b`\, `46bb42ec229e401a98f91f9d8e61b178ab040a96407e39402cd4046bd7a37158` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 6 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 33 | `46bb42ec229e401a98f91f9d8e61b178ab040a96407e39402cd4046bd7a37158` | none |
| c5 | `authorization_check` | 33 | `46bb42ec229e401a98f91f9d8e61b178ab040a96407e39402cd4046bd7a37158` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 4 | `780e263ad0543d85c35532d141983af0ee53f9404cd029c35efcf45aadd09306` | `6b63d7b3cfc55d97177989a976b0fdb34d137c851a7fc6e923d1cbbcf6c5bffe` |
| c8 | `call` | 2 | `1240c7a9f264fd28d099c75ef39003cece1bd52714dddd32519ac5ce3dc42128` | `c7a82d5504a7bd7fcd8d9102ad34994fa0632fbf2d89f237032f63707b1b1610` |
| c9 | `call` | 9\, 11\, 13\, 15\, 17\, 19\, 21\, 23 | `f00b4dcc34ec96015285f579570aaf9343af51b56db7ce745382f4e295704c45`\, `884e3f1f783413bd9b6900c73fa7f01d8d9848a76014c623133eb324011ed66e`\, `0bda3fde5395121906e2c1fab48ef4ef5e7ad6f0a29dd68cdbe3575f5da7e3c6`\, `51aa51a84932b38e20a5f41aac7ab2e080f9adac407c2e4943cb6ac8bb9628c9`\, `83ba81c3183ba9796178f8a37924df7a826beac5f6acc2e7b2f91f57d7767112`\, `157495793497bd76fc2e58f499579bce5299aa47a3344c28aa80313ad942afdc`\, `5e3023a6c64d0b09ebc5f7303aaf5132a28037725e34156d425c543212f943c1`\, `fee7f7aac9a4c0113c0a3282d850a732e2eb508a533693878f34f69ff04f96a1` | `8d7535da31d9f06994d39eeb0f77b419c879ddea1faa29675e364fd5c9fcacf5`\, `7333fd0bee5504c54518bf431591d9a110c2db08ce8a51b850d7f3cba7745ebd`\, `f93f758236eece868a5c8418d47c917b558d690fb34c4c90292dcde42ed25bc7`\, `4bd7a702bf11cfa8fc429caa8fc96d62deb7b9045c1f4b93ed699c460b673f00`\, `aa52493dc36fc0671471d93c7ac0fb1ba57f68e92e6d758bd35d147b002255c4`\, `35aa8ccd62bd49e0006dd413a6bb6c5cc5fe01d30cc37ffe5336730e17ab55a5`\, `7737f6598047c0c2b203d8071fae638d7107d836c78386e5cb7eab0d736f2a74`\, `191ed5538a463d163ac47b058c665ac461bd78f5da91b1276d092345106f30c5` |
| c10 | `call` | 6 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb` | `8416e3659e7e6862cef2832b080566f121aedd46bb08d6b73b82881a9a8bea12` |
| c11 | `plan` | 33 | `46bb42ec229e401a98f91f9d8e61b178ab040a96407e39402cd4046bd7a37158` | none |
| c12 | `call` | 6 | `1226fe6a69229d8287503718fe3862af85471e78ca6b2b052298908de3c1eebb` | `8416e3659e7e6862cef2832b080566f121aedd46bb08d6b73b82881a9a8bea12`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c14 | `finding` | 9\, 24 | `f00b4dcc34ec96015285f579570aaf9343af51b56db7ce745382f4e295704c45`\, `cb55e4be84604fcfb66936c1564fe94838279ef42e783375de1abb79bd21ddcf` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c16 | `finding` | 11\, 26 | `884e3f1f783413bd9b6900c73fa7f01d8d9848a76014c623133eb324011ed66e`\, `30252a3d1e0734f609910d2f71c73ccc05c5eba6abf2ca69f1b064d2b7b110d5` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c18 | `finding` | 13\, 27 | `0bda3fde5395121906e2c1fab48ef4ef5e7ad6f0a29dd68cdbe3575f5da7e3c6`\, `a05840290fef38591451d411cd3f3b2bb682c0202ae0f80584aa3a05ed2f07ec` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c20 | `finding` | 15\, 28 | `51aa51a84932b38e20a5f41aac7ab2e080f9adac407c2e4943cb6ac8bb9628c9`\, `707616c2f4db626b41449314ce4f57e6b3096360913ce7c0c35c10ca4c1e9f5c` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c22 | `finding` | 17\, 29 | `83ba81c3183ba9796178f8a37924df7a826beac5f6acc2e7b2f91f57d7767112`\, `761e67d6db9cc1bf3c7bf2b5fb6903badafa87397560845a73a743d4636b8451` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c24 | `finding` | 19\, 30 | `157495793497bd76fc2e58f499579bce5299aa47a3344c28aa80313ad942afdc`\, `61c97719cb603f3a5f7c16043d7740d3bc73d1d84d722c3236eacc0490913562` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c26 | `finding` | 21\, 32 | `5e3023a6c64d0b09ebc5f7303aaf5132a28037725e34156d425c543212f943c1`\, `f9a5033a6577e5164ba8f26f6afbcbebc959ba11d9b59fc34def29df09c4384b` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c28 | `finding` | 23\, 33 | `fee7f7aac9a4c0113c0a3282d850a732e2eb508a533693878f34f69ff04f96a1`\, `46bb42ec229e401a98f91f9d8e61b178ab040a96407e39402cd4046bd7a37158` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 19\, 31 | `157495793497bd76fc2e58f499579bce5299aa47a3344c28aa80313ad942afdc`\, `624bb348bc402729a2588ad3991e923ce1e05b48454d4e3c95f8e27c8239d372` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 9\, 25 | `f00b4dcc34ec96015285f579570aaf9343af51b56db7ce745382f4e295704c45`\, `cefd1e651d7fcdd68284ed5f2f2426f5d52536b2fee3cf3ad8e5823f4f1878ee` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
