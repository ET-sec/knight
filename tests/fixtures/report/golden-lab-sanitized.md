# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 32\, hash `3353f3d6526bd09eff83721e03e040a415e0239736bfc43a84eb64b8cde9d601`\. That entry was written `2026-10-29T10:00:00.212000Z`\.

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

### Finding `F-2edf676fe3c46cc870dff677`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-98945eb727af`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 23\, written `2026-10-29T10:00:00.194000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c14-->

```tester-prose
Why it matters: Without a content security policy a browser has no second line of defense against injected script.
How to fix it: Send a Content-Security-Policy header that allows only the application's own scripts.
Tester's severity: medium
Reason: The application holds no payment data, so the tester keeps the scanner's medium.
```

### Finding `F-8fa9e9ccc7bafa14b9733742`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-64c9ec1a1dfb`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 25\, written `2026-10-29T10:00:00.198000Z`\, judged on replay entry 10\: `all 3 replies met every criterion`\. <!--claim:c16-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ef0b5f3e378d506cd0a9bd19`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-323c596168cb`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 26\, written `2026-10-29T10:00:00.200000Z`\, judged on replay entry 12\: `all 3 replies met every criterion`\. <!--claim:c18-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-9789ed4269b52df67fa15f55`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-73682013d1c5`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 27\, written `2026-10-29T10:00:00.202000Z`\, judged on replay entry 14\: `all 3 replies met every criterion`\. <!--claim:c20-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-ca69f98f44e41ca60ef47948`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-7b2f65518f4a`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 28\, written `2026-10-29T10:00:00.204000Z`\, judged on replay entry 16\: `all 3 replies met every criterion`\. <!--claim:c22-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-29eeba619d14f022ca48b5bc`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-48cb598a12b2`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 29\, written `2026-10-29T10:00:00.206000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c24-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f34fc77b7386774ddf02ae30`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-aee26089e9d6`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 31\, written `2026-10-29T10:00:00.210000Z`\, judged on replay entry 20\: `all 3 replies met every criterion`\. <!--claim:c26-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-26cb874697ba1c843b7bdb06`\: `Content Security Policy (CSP) Header Not Set`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-967fb2eb2ed1`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `high`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-693\; no OWASP Top 10 2021 category lists it\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 32\, written `2026-10-29T10:00:00.212000Z`\, judged on replay entry 22\: `all 3 replies met every criterion`\. <!--claim:c28-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-f6ee1d11e42565258cf5c5b4`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-48cb598a12b2`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 30\, written `2026-10-29T10:00:00.208000Z`\, judged on replay entry 18\: `all 3 replies met every criterion`\. <!--claim:c29-->

The tester\'s notes hold nothing for this finding\.

### Finding `F-a4cf6c5ab04b5393daa55eb1`\: `Cross-Domain Misconfiguration`

- Affected\: `H-7a5c54c12a49`\, `GET` `http://H-7a5c54c12a49:3000/P-98945eb727af`\. <!--claim:c3-->
- ZAP risk `medium`\, confidence `medium`\, as ZAP reported them\. <!--claim:c3-->
- Weakness\: CWE\-264\; OWASP Top 10 2021\: A01\:2021\. <!--claim:c3-->
- Basis\: `derived`\; reported by lane `web`\, tool `zap`\, profile `baseline`\. <!--claim:c3-->
- Source\: run `z1`\, record `20261029T100000019000Z-zap-done.json`\, evidence `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a`\. <!--claim:c12-->
- Verified\: result `reproduced` by `knight verify` at audit chain entry 24\, written `2026-10-29T10:00:00.196000Z`\, judged on replay entry 8\: `all 3 replies met every criterion`\. <!--claim:c30-->

The tester\'s notes hold nothing for this finding\.

## 5\. Detection results

Detection scoring comes in milestone M4\; this report holds no detection results\.

## 6\. Attempts that did not produce a finding

Every finding a scanner reported that is not in section 4\, and why\. A finding the verifier could not reproduce is a record of what was tried\; it says nothing about whether the weakness is there\.

- Not verified\: finding `F-396055b82fa8cf74e6e9feb0`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-72d553389d24`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-f439967054e71150a1dcc6d8`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-48cb598a12b2`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-e0671647d56fd874917368e5`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-dfdc044a9591`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-9f7b3e453065402f2291cd44`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-35f77d2bec9f`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->
- Not verified\: finding `F-46e0966e4627b63a587d7b30`\, `Modern Web Application` at `http://H-7a5c54c12a49:3000/P-98945eb727af`\: the verifier cannot replay it\: `ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it`\; criteria table `375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737`\. <!--claim:c3-->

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

No stop or incident was recorded as of audit chain entry 32\.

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
| c1 | `call` | 1\, 3\, 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `e387f2795474423e2e791a3e4e883fb6dbfe5dd20477f3baa829a69a4d0876ba`\, `7f688f9568721b8996875463f879d838f13ff7a244bae53d49981438de40b450`\, `32bae7e76ca16a6ff392e7fab6848e2193fe6d1f5892c5f9bfa12d45f9ad58a0`\, `6311a59042671e87f1ec445934b6d6ceff3d611fe63a9ab976e44957648cfe74`\, `548322d753b664448c51f8a8918b9bf3a47d807f721655cdbc11f0818890b236`\, `1168891767730aa3efc6781e0a1dfe4b44877c9a77354dde505bf331abb8d9de`\, `a17f8556263f5cee3427400abfc878c86d305750523336ffc54301623f8af6b1`\, `c7cdf019f282588925e6f34714e09bd72d89dbe334283d733a99a531ce524b87`\, `7c32503e04adf21d2754ac08158209843ac3427817f8dbbfa6f3b07a6ca39362`\, `08b2fd60e04459677ccb5aee7f71230b4487c0cdd04cab5862260ba649ec10bb`\, `e22dabc4f76fe843e7fb528562ba1b6647171c2ad5132c095711b287d99d1cb6` | `797cad6c679fe9b81daaa814c32149319b7c2d4c3ff0b79b254a07f6087bd21e`\, `0f1e904379237b0d09cf34e3b08dd21dcac038fd7e849d41a1e2af6b06c692fd`\, `fc857809b2181086197e17b4233100bd2ca090b595f8b8d964138dbaa562f28a`\, `58c66783f61b54a6c8307c0fcdfab528820fd3e7e26772bc125ff9a98b3885d4`\, `a8b3e65f1628133b9251155e25433a59e61e1bc007a0c97ca0768c86db3e8885`\, `77980c4e72e24996fcec3c0d6f7cec5eb25fb363a82060647e6a21c878ab5b6c`\, `ae32fc0a382380f4b91e6f6db6a086a81852ec829c8c6b64cdaefbf8073e9409`\, `f816447372d3e0f4f61428206ca6a512a1a8986ef35afdc21dcde9cc70e8dc28`\, `8bb7a83e7ae6b15702183f4156cc25038d2cd211d32284cc6b968b3f6c92b00d`\, `108e362ca69e266a0870a95494b417512f85e5c2716dea6692ad81a5f35979ca`\, `a85f3fe9acf659acbc5241d1f022a6298d36d6ed2fbaa9ef653a1f9e675310bd` |
| c2 | `finding` | 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32 | `32bae7e76ca16a6ff392e7fab6848e2193fe6d1f5892c5f9bfa12d45f9ad58a0`\, `6311a59042671e87f1ec445934b6d6ceff3d611fe63a9ab976e44957648cfe74`\, `548322d753b664448c51f8a8918b9bf3a47d807f721655cdbc11f0818890b236`\, `1168891767730aa3efc6781e0a1dfe4b44877c9a77354dde505bf331abb8d9de`\, `a17f8556263f5cee3427400abfc878c86d305750523336ffc54301623f8af6b1`\, `c7cdf019f282588925e6f34714e09bd72d89dbe334283d733a99a531ce524b87`\, `7c32503e04adf21d2754ac08158209843ac3427817f8dbbfa6f3b07a6ca39362`\, `08b2fd60e04459677ccb5aee7f71230b4487c0cdd04cab5862260ba649ec10bb`\, `e22dabc4f76fe843e7fb528562ba1b6647171c2ad5132c095711b287d99d1cb6`\, `158a5571a08c9024e9fd40bf7446f00a6308864d582765b047d10551816fd873`\, `8df301347ef5b79a69901b3f465a44360da10be9e24de89e637b69dc5e84e800`\, `5b96c6553286b123e73863412d5826500c39477d32b2b9139bbddca3a2628329`\, `307cae78f12a32fbca85e15913310f4fab73cb5f79a0dedaa1c32ee533ead7b0`\, `df5de1872fe041339dd5167f55cbae4c7be27edee9f531c9d6d0028553415000`\, `0904e62a1eb336ad888c60a305e480f732abb3ff24e9da519d6d918570d8a068`\, `487ba83ccc02f9541f789025bd4799e445151686290ca8fc4c84e83bb311e986`\, `b99b80de0398ee58173f64b261808456edf734540bb705f11bacea1a10e3e3c9`\, `4bcd615a286bbda1d4384489df7d0ecdf1eb2bcc3ad81b99ad76de970d3418b8`\, `3353f3d6526bd09eff83721e03e040a415e0239736bfc43a84eb64b8cde9d601` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 5 | `32bae7e76ca16a6ff392e7fab6848e2193fe6d1f5892c5f9bfa12d45f9ad58a0` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 32 | `3353f3d6526bd09eff83721e03e040a415e0239736bfc43a84eb64b8cde9d601` | none |
| c5 | `authorization_check` | 32 | `3353f3d6526bd09eff83721e03e040a415e0239736bfc43a84eb64b8cde9d601` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 3 | `7f688f9568721b8996875463f879d838f13ff7a244bae53d49981438de40b450` | `0f1e904379237b0d09cf34e3b08dd21dcac038fd7e849d41a1e2af6b06c692fd` |
| c8 | `call` | 1 | `e387f2795474423e2e791a3e4e883fb6dbfe5dd20477f3baa829a69a4d0876ba` | `797cad6c679fe9b81daaa814c32149319b7c2d4c3ff0b79b254a07f6087bd21e` |
| c9 | `call` | 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `6311a59042671e87f1ec445934b6d6ceff3d611fe63a9ab976e44957648cfe74`\, `548322d753b664448c51f8a8918b9bf3a47d807f721655cdbc11f0818890b236`\, `1168891767730aa3efc6781e0a1dfe4b44877c9a77354dde505bf331abb8d9de`\, `a17f8556263f5cee3427400abfc878c86d305750523336ffc54301623f8af6b1`\, `c7cdf019f282588925e6f34714e09bd72d89dbe334283d733a99a531ce524b87`\, `7c32503e04adf21d2754ac08158209843ac3427817f8dbbfa6f3b07a6ca39362`\, `08b2fd60e04459677ccb5aee7f71230b4487c0cdd04cab5862260ba649ec10bb`\, `e22dabc4f76fe843e7fb528562ba1b6647171c2ad5132c095711b287d99d1cb6` | `58c66783f61b54a6c8307c0fcdfab528820fd3e7e26772bc125ff9a98b3885d4`\, `a8b3e65f1628133b9251155e25433a59e61e1bc007a0c97ca0768c86db3e8885`\, `77980c4e72e24996fcec3c0d6f7cec5eb25fb363a82060647e6a21c878ab5b6c`\, `ae32fc0a382380f4b91e6f6db6a086a81852ec829c8c6b64cdaefbf8073e9409`\, `f816447372d3e0f4f61428206ca6a512a1a8986ef35afdc21dcde9cc70e8dc28`\, `8bb7a83e7ae6b15702183f4156cc25038d2cd211d32284cc6b968b3f6c92b00d`\, `108e362ca69e266a0870a95494b417512f85e5c2716dea6692ad81a5f35979ca`\, `a85f3fe9acf659acbc5241d1f022a6298d36d6ed2fbaa9ef653a1f9e675310bd` |
| c10 | `call` | 5 | `32bae7e76ca16a6ff392e7fab6848e2193fe6d1f5892c5f9bfa12d45f9ad58a0` | `fc857809b2181086197e17b4233100bd2ca090b595f8b8d964138dbaa562f28a` |
| c11 | `plan` | 32 | `3353f3d6526bd09eff83721e03e040a415e0239736bfc43a84eb64b8cde9d601` | none |
| c12 | `call` | 5 | `32bae7e76ca16a6ff392e7fab6848e2193fe6d1f5892c5f9bfa12d45f9ad58a0` | `fc857809b2181086197e17b4233100bd2ca090b595f8b8d964138dbaa562f28a`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c14 | `finding` | 8\, 23 | `6311a59042671e87f1ec445934b6d6ceff3d611fe63a9ab976e44957648cfe74`\, `158a5571a08c9024e9fd40bf7446f00a6308864d582765b047d10551816fd873` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c16 | `finding` | 10\, 25 | `548322d753b664448c51f8a8918b9bf3a47d807f721655cdbc11f0818890b236`\, `5b96c6553286b123e73863412d5826500c39477d32b2b9139bbddca3a2628329` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c18 | `finding` | 12\, 26 | `1168891767730aa3efc6781e0a1dfe4b44877c9a77354dde505bf331abb8d9de`\, `307cae78f12a32fbca85e15913310f4fab73cb5f79a0dedaa1c32ee533ead7b0` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c20 | `finding` | 14\, 27 | `a17f8556263f5cee3427400abfc878c86d305750523336ffc54301623f8af6b1`\, `df5de1872fe041339dd5167f55cbae4c7be27edee9f531c9d6d0028553415000` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c22 | `finding` | 16\, 28 | `c7cdf019f282588925e6f34714e09bd72d89dbe334283d733a99a531ce524b87`\, `0904e62a1eb336ad888c60a305e480f732abb3ff24e9da519d6d918570d8a068` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c24 | `finding` | 18\, 29 | `7c32503e04adf21d2754ac08158209843ac3427817f8dbbfa6f3b07a6ca39362`\, `487ba83ccc02f9541f789025bd4799e445151686290ca8fc4c84e83bb311e986` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c26 | `finding` | 20\, 31 | `08b2fd60e04459677ccb5aee7f71230b4487c0cdd04cab5862260ba649ec10bb`\, `4bcd615a286bbda1d4384489df7d0ecdf1eb2bcc3ad81b99ad76de970d3418b8` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c28 | `finding` | 22\, 32 | `e22dabc4f76fe843e7fb528562ba1b6647171c2ad5132c095711b287d99d1cb6`\, `3353f3d6526bd09eff83721e03e040a415e0239736bfc43a84eb64b8cde9d601` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 18\, 30 | `7c32503e04adf21d2754ac08158209843ac3427817f8dbbfa6f3b07a6ca39362`\, `b99b80de0398ee58173f64b261808456edf734540bb705f11bacea1a10e3e3c9` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 8\, 24 | `6311a59042671e87f1ec445934b6d6ceff3d611fe63a9ab976e44957648cfe74`\, `8df301347ef5b79a69901b3f465a44360da10be9e24de89e637b69dc5e84e800` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
