# Findings report for engagement `lab-001`

Tier\: sanitized\. Renderer\: `knight.report/1`\.

In this tier hosts and addresses are H\- and A\- handles\, and paths and parameter names are P\- handles\, each made under this engagement\'s key and not reversible without it\. A session value shows only its kind\. Evidence excerpts\, attacks\, reproduce steps\, image digests\, scope entries\, resolved addresses\, OSINT names and the machine\-only appendix are left out\.

As of audit chain entry 32\, hash `cdae971ac4173dc71fd1140a8c1a71b1359d42d0dcec30d5b22b503802c81c0a`\. That entry was written `2026-10-29T10:00:00.212000Z`\.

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
| c1 | `call` | 1\, 3\, 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `cd2b46666d04e183a71fa37ed61acaba7cf8a06e7bc8803e53ce5dd94336d63e`\, `4d284f30bd7157b12f54a9b3f68c1e3d292fee030b9d705e11fd0e47cd4c4a82`\, `60aec86726dbe3790abe52ce2c01f9d417298bae8ac682d2a2d9261914605ab6`\, `e28f74b0e4217f8e27c8401f6b6a89543df2b49c3ca025eba2401d7425792809`\, `adef20726d9ad96143d109453298384b1b95276189d84dd9d06bc3cadcff0902`\, `e523261844c1c838dc180c664b1bc70e995e03c77f05f73f5f6759933d91045a`\, `1b375e029f0cff8af7502b83582d1dd25e14458db99bce2860b5665b64871483`\, `8f103d2de4559089e6f8ce886b466cb081f466ceda082b5d5a317627074aae50`\, `25ed2b2bba4d48a7e43563554d46997055a453cdc7750d7090aee123562ac7e5`\, `ad345f3ceaf9c0a758d77c77955f64bdf7a8b736282cdb454e59bfe3ecba0f34`\, `7ab2f535c403d6a1cf57febe5af58f9558fedeea1ecf2e0859b2c72a65995ab0` | `7c7aecd5abce9851afc7893de7e5dec4a7c0becde905706b3752af4fc9820d28`\, `65779f90aa64e82a370572548e00a8dc8dcbe85d36fecab8b446fc4ea75a8f4d`\, `ad56f6d2b2ddb01db9a5ed949b2220ed8f848a446925ffa60cb5d321b2f7ee22`\, `7263efdb8db33e9515c50ededf6bfea34b9b1565b496990282002d9e909b4071`\, `90159e5b7bb7e0ac86e4e03d82771d25339d62cee3dc9947bb95204888964a85`\, `6c55085f03fc8b23a7dd249f042a6897e8e93597e0c99da024f093f4258788b4`\, `dd823b4d371301bb1f761dcde40c14b480c982ae03e672339782d8ca60ac0421`\, `3bd99c7403e0f210ffc07584825a3e141fe6c8e6a56e81e260052eb6583c7ac2`\, `b489a19a28d611b4b0effe9e781f03a7415fbc02ec685ee8d2d7f691915c2d06`\, `a9eba841397ebd4e83050db4bde1516fba16fe39e1c3b0b89d955196f340fb91`\, `f76dc89a435cdcc62f7865eddfc85e41cf6d4d1a64cdd6b85a989dae39f2d1da` |
| c2 | `finding` | 5\, 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22\, 23\, 24\, 25\, 26\, 27\, 28\, 29\, 30\, 31\, 32 | `60aec86726dbe3790abe52ce2c01f9d417298bae8ac682d2a2d9261914605ab6`\, `e28f74b0e4217f8e27c8401f6b6a89543df2b49c3ca025eba2401d7425792809`\, `adef20726d9ad96143d109453298384b1b95276189d84dd9d06bc3cadcff0902`\, `e523261844c1c838dc180c664b1bc70e995e03c77f05f73f5f6759933d91045a`\, `1b375e029f0cff8af7502b83582d1dd25e14458db99bce2860b5665b64871483`\, `8f103d2de4559089e6f8ce886b466cb081f466ceda082b5d5a317627074aae50`\, `25ed2b2bba4d48a7e43563554d46997055a453cdc7750d7090aee123562ac7e5`\, `ad345f3ceaf9c0a758d77c77955f64bdf7a8b736282cdb454e59bfe3ecba0f34`\, `7ab2f535c403d6a1cf57febe5af58f9558fedeea1ecf2e0859b2c72a65995ab0`\, `d235fe8c4830faf23d8726588b978843d8dcf20c6d939e0fd98a4b7ad6a7f55e`\, `4342ac29f7910bbd550512ebebd3e447fda3f3cb6661d68c9fef8b43d5c16904`\, `81a1c0265ef64dfd70781d2d33a7508f133ba5c50dc4b6d98d1fd2f5cc939ec9`\, `bf8b135dd4e9c386b6e4bcd3de53a9415cff02dc79d867217dec83446d052459`\, `aa88508f6d198e7e7af82398c13967e4d8ec5cada3ae71d42581d8f83d9cd80e`\, `fc7230a21d971d1b68e88189483281526eecdcc9b72085bba8a86ab7f7ccd773`\, `3b1b2e44be52829e015f9e405d97c2cc36d7ccd20d9071c680410b4fad9e9a6d`\, `f7db85f2af2a7a9c0b72abde63382171b004cca0b3e0f2b29117bb779ad90424`\, `ebd0d0b21a55ab41b76d54175a1b84c51590cc4e23ae869bac0abd2801abdead`\, `cdae971ac4173dc71fd1140a8c1a71b1359d42d0dcec30d5b22b503802c81c0a` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c3 | `finding` | 5 | `60aec86726dbe3790abe52ce2c01f9d417298bae8ac682d2a2d9261914605ab6` | `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c4 | `osint_facts` | 32 | `cdae971ac4173dc71fd1140a8c1a71b1359d42d0dcec30d5b22b503802c81c0a` | none |
| c5 | `authorization_check` | 32 | `cdae971ac4173dc71fd1140a8c1a71b1359d42d0dcec30d5b22b503802c81c0a` | none |
| c6 | `scope` | none | none | `43f83c9ec037154eca9da34ccef9696b4d990b038ebd5b0db8b49f5c5d1c632a` |
| c7 | `call` | 3 | `4d284f30bd7157b12f54a9b3f68c1e3d292fee030b9d705e11fd0e47cd4c4a82` | `65779f90aa64e82a370572548e00a8dc8dcbe85d36fecab8b446fc4ea75a8f4d` |
| c8 | `call` | 1 | `cd2b46666d04e183a71fa37ed61acaba7cf8a06e7bc8803e53ce5dd94336d63e` | `7c7aecd5abce9851afc7893de7e5dec4a7c0becde905706b3752af4fc9820d28` |
| c9 | `call` | 8\, 10\, 12\, 14\, 16\, 18\, 20\, 22 | `e28f74b0e4217f8e27c8401f6b6a89543df2b49c3ca025eba2401d7425792809`\, `adef20726d9ad96143d109453298384b1b95276189d84dd9d06bc3cadcff0902`\, `e523261844c1c838dc180c664b1bc70e995e03c77f05f73f5f6759933d91045a`\, `1b375e029f0cff8af7502b83582d1dd25e14458db99bce2860b5665b64871483`\, `8f103d2de4559089e6f8ce886b466cb081f466ceda082b5d5a317627074aae50`\, `25ed2b2bba4d48a7e43563554d46997055a453cdc7750d7090aee123562ac7e5`\, `ad345f3ceaf9c0a758d77c77955f64bdf7a8b736282cdb454e59bfe3ecba0f34`\, `7ab2f535c403d6a1cf57febe5af58f9558fedeea1ecf2e0859b2c72a65995ab0` | `7263efdb8db33e9515c50ededf6bfea34b9b1565b496990282002d9e909b4071`\, `90159e5b7bb7e0ac86e4e03d82771d25339d62cee3dc9947bb95204888964a85`\, `6c55085f03fc8b23a7dd249f042a6897e8e93597e0c99da024f093f4258788b4`\, `dd823b4d371301bb1f761dcde40c14b480c982ae03e672339782d8ca60ac0421`\, `3bd99c7403e0f210ffc07584825a3e141fe6c8e6a56e81e260052eb6583c7ac2`\, `b489a19a28d611b4b0effe9e781f03a7415fbc02ec685ee8d2d7f691915c2d06`\, `a9eba841397ebd4e83050db4bde1516fba16fe39e1c3b0b89d955196f340fb91`\, `f76dc89a435cdcc62f7865eddfc85e41cf6d4d1a64cdd6b85a989dae39f2d1da` |
| c10 | `call` | 5 | `60aec86726dbe3790abe52ce2c01f9d417298bae8ac682d2a2d9261914605ab6` | `ad56f6d2b2ddb01db9a5ed949b2220ed8f848a446925ffa60cb5d321b2f7ee22` |
| c11 | `plan` | 32 | `cdae971ac4173dc71fd1140a8c1a71b1359d42d0dcec30d5b22b503802c81c0a` | none |
| c12 | `call` | 5 | `60aec86726dbe3790abe52ce2c01f9d417298bae8ac682d2a2d9261914605ab6` | `ad56f6d2b2ddb01db9a5ed949b2220ed8f848a446925ffa60cb5d321b2f7ee22`\, `397d07c6930d42cefe04988978a8575591439d14f5e347d605e8e1456a8ddb5a` |
| c14 | `finding` | 8\, 23 | `e28f74b0e4217f8e27c8401f6b6a89543df2b49c3ca025eba2401d7425792809`\, `d235fe8c4830faf23d8726588b978843d8dcf20c6d939e0fd98a4b7ad6a7f55e` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
| c16 | `finding` | 10\, 25 | `adef20726d9ad96143d109453298384b1b95276189d84dd9d06bc3cadcff0902`\, `81a1c0265ef64dfd70781d2d33a7508f133ba5c50dc4b6d98d1fd2f5cc939ec9` | `92ed85a00d99a45f421f14b29d84299545c13bd5d6f201ebe74475fe11875538` |
| c18 | `finding` | 12\, 26 | `e523261844c1c838dc180c664b1bc70e995e03c77f05f73f5f6759933d91045a`\, `bf8b135dd4e9c386b6e4bcd3de53a9415cff02dc79d867217dec83446d052459` | `1a9d667c32f847fdb009f21f15c606d22735690eb7b9909b18de4e9dbb0bdbc3` |
| c20 | `finding` | 14\, 27 | `1b375e029f0cff8af7502b83582d1dd25e14458db99bce2860b5665b64871483`\, `aa88508f6d198e7e7af82398c13967e4d8ec5cada3ae71d42581d8f83d9cd80e` | `1f0e10c350be7dfa4d9bf602ac9183210516921020ac834e48a0dfc3cabdd1a6` |
| c22 | `finding` | 16\, 28 | `8f103d2de4559089e6f8ce886b466cb081f466ceda082b5d5a317627074aae50`\, `fc7230a21d971d1b68e88189483281526eecdcc9b72085bba8a86ab7f7ccd773` | `41a7ea274dc78ac417af678183225905c7e48bb0bdc288b273ccfb51957741a9` |
| c24 | `finding` | 18\, 29 | `25ed2b2bba4d48a7e43563554d46997055a453cdc7750d7090aee123562ac7e5`\, `3b1b2e44be52829e015f9e405d97c2cc36d7ccd20d9071c680410b4fad9e9a6d` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c26 | `finding` | 20\, 31 | `ad345f3ceaf9c0a758d77c77955f64bdf7a8b736282cdb454e59bfe3ecba0f34`\, `ebd0d0b21a55ab41b76d54175a1b84c51590cc4e23ae869bac0abd2801abdead` | `8270ffde2ee65ea3a54c4bd1b6f692f9f255d564679992ddc4346ff05463099b` |
| c28 | `finding` | 22\, 32 | `7ab2f535c403d6a1cf57febe5af58f9558fedeea1ecf2e0859b2c72a65995ab0`\, `cdae971ac4173dc71fd1140a8c1a71b1359d42d0dcec30d5b22b503802c81c0a` | `b9fbaa6601f315d91b14ed1e4028e1b602d27b6b204bf5a1070f3a89ea47c9b1` |
| c29 | `finding` | 18\, 30 | `25ed2b2bba4d48a7e43563554d46997055a453cdc7750d7090aee123562ac7e5`\, `f7db85f2af2a7a9c0b72abde63382171b004cca0b3e0f2b29117bb779ad90424` | `fef5ec625185b8988583f5afa9e1a0eb5d1e2b5367330d58357a25ba3de58ead` |
| c30 | `finding` | 8\, 24 | `e28f74b0e4217f8e27c8401f6b6a89543df2b49c3ca025eba2401d7425792809`\, `4342ac29f7910bbd550512ebebd3e447fda3f3cb6661d68c9fef8b43d5c16904` | `1efb2e14a3c5a12bfda6e6b2041974567ce84ecfc64b5bcff3421e5ae76f9c48` |
