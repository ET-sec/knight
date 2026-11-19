# Red team methodology

## What this layer is and why it matters

The other pages in this primer explain the technology Knight tests. This one explains the professional practice around the testing: what kind of test is being run, who authorized it, what is allowed, how the defenders are kept informed, how attacker behavior is described, and what the client receives at the end.

This layer matters because offensive testing without it is indistinguishable from an attack. An unauthorized scan is a crime. The methodology is also what makes results useful: a finding the client cannot reproduce, map to a known technique or act on is of little value.

## Pentest, red team, purple team and vulnerability scan

These terms are often used loosely. In practice they describe different goals.

| | Vulnerability scan | Penetration test (pentest) | Red team | Purple team |
|--|-----|-----|-----|-----|
| Goal | List known weaknesses | Find and prove as many exploitable weaknesses as possible in a defined scope | Test whether the organization can detect and respond to a realistic adversary pursuing an objective | Improve detection together, technique by technique |
| Approach | Automated tools compare versions and configurations to known issues | Manual and automated testing, with exploitation to confirm impact | Goal-driven campaign, often stealthy, emulating a specific threat | Attackers and defenders in the same room, running a technique, checking what was seen, tuning, repeating |
| Defenders know? | Usually | Usually | Usually not; only a small control group knows | Yes, they are participants |
| Breadth vs depth | Broad and shallow | Broad within scope | Narrow and deep, along the paths an adversary would take | One technique at a time |
| Typical output | A list of findings with severity | Findings with evidence and remediation | An attack narrative, objectives reached, detection and response gaps | Detection coverage per technique, new or tuned rules |
| Example | Weekly scan of all internet-facing hosts for known published vulnerabilities | Two-week test of a new customer portal and its application programming interface (API) | "Can an outside attacker reach the payments database without being caught?" | "Run these twelve credential access techniques and confirm each one alerts" |

A Common Vulnerabilities and Exposures (CVE) identifier names one published vulnerability. A scan that reports one has not proved it can be exploited; a pentest or red team tries to.

> **In Knight:** Knight is designed to cover all four test types. Recon, scan, analyze and verify steps cover scanning and non-destructive testing and run without asking; exploit-class steps, each with a signed approval for the exact call or a plan batch (or, for a planned call, a standing approval or level `autonomous` set in the signed scope), cover penetration testing; adversary profiles (roadmap milestone M6) cover red team emulation; and the Joust, which compares each Knight step with what the defender detected, is a purple team measurement ([glossary](../glossary.md), "Joust"; architecture.md section 21).

## Rules of engagement

Before any test, three documents set the boundaries.

**The authorization letter** is the system owner's written permission to test, signed by someone with the authority to grant it. Testing systems the signer does not own, such as a cloud provider's infrastructure or a third-party software-as-a-service (SaaS) platform, needs that third party's rules too.

**The scope** lists exactly what may be tested: address ranges, hostnames, applications, accounts, and what is excluded. Anything not listed is out of scope.

**The rules of engagement (RoE)** say how the test is run. A typical RoE covers:

| Section | Example contents |
|---------|-----------------|
| Objectives | "Determine whether customer data is reachable from the public web application" |
| Targets and exclusions | In-scope ranges and hosts; the production payment processor is excluded |
| Time window | Weekdays 09:00 to 17:00 Eastern, March 2 to March 13 |
| Allowed techniques | Scanning, web application testing, password spraying against test accounts only |
| Forbidden techniques | Denial of service, social engineering of staff, physical access, data destruction |
| Fragile systems | A legacy system that falls over above five requests per second |
| Data handling | Sensitive data is proven by metadata only and never copied; retention and destruction terms |
| Stop conditions | Signs of a real attacker, sensitive data found, a system in distress |
| Contacts | The white cell, the system owners, an emergency contact reachable at all hours |
| Source addresses | The addresses the tester will test from, announced in advance |

> **In Knight:** `knight init` walks through a scope worksheet and records the authorization letter's hash, the rules of engagement, white cell contacts and the announced source addresses (architecture.md section 13). The result is a signed scope file, and the policy gate refuses every call outside it: targets, exclusions, time window on the gate's own clock, limits and approvals (glossary, "Scope file"; roadmap milestone M0). The engagement kit has templates for the authorization letter and the rules of engagement (roadmap, "Engagement kit").

## Kill chain and ATT&CK tactics

Attacks unfold in stages. Two models describe those stages.

### The Cyber Kill Chain

Lockheed Martin's Cyber Kill Chain (2011) describes an intrusion as seven steps. Breaking any link stops the attack.

| # | Phase | Example |
|---|-------|---------|
| 1 | Reconnaissance | Find the company's subdomains and staff email format |
| 2 | Weaponization | Build a malicious document |
| 3 | Delivery | Email it to an employee |
| 4 | Exploitation | The document runs code when opened |
| 5 | Installation | Malware installs itself to survive reboots |
| 6 | Command and control | The malware calls home for instructions |
| 7 | Actions on objectives | Steal data, encrypt files, move money |

It is a good mental model and a coarse one. Real intrusions loop, skip steps, and often involve no malware at all.

### MITRE ATT&CK

MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is a public catalog of what real attackers have been observed doing. It has three levels:

- **Tactics** are the attacker's goals at a step: the "why."
- **Techniques** are how a goal is achieved, each with an id such as T1078 (Valid Accounts).
- **Sub-techniques** are more specific variants, such as T1078.004 (Cloud Accounts).

The Enterprise matrix has 15 tactics as of ATT&CK v19 (April 2026), which split TA0005 into Stealth (formerly Defense Evasion) and the new TA0112 Defense Impairment:

| Id | Tactic | The attacker is trying to |
|----|--------|--------------------------|
| TA0043 | Reconnaissance | Gather information for planning |
| TA0042 | Resource Development | Set up infrastructure, accounts and tools |
| TA0001 | Initial Access | Get into the network |
| TA0002 | Execution | Run code |
| TA0003 | Persistence | Keep their foothold |
| TA0004 | Privilege Escalation | Gain higher permissions |
| TA0005 | Stealth | Hide activity among legitimate behavior |
| TA0112 | Defense Impairment | Disable or degrade security controls |
| TA0006 | Credential Access | Steal account names and passwords |
| TA0007 | Discovery | Learn the environment |
| TA0008 | Lateral Movement | Move through the environment |
| TA0009 | Collection | Gather data of interest |
| TA0011 | Command and Control | Communicate with compromised systems |
| TA0010 | Exfiltration | Steal data |
| TA0040 | Impact | Disrupt, destroy or manipulate systems and data |

ATT&CK gives attackers and defenders a shared vocabulary. A finding tagged T1078 tells a detection engineer exactly which detection guidance to look up. MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems) does the same for attacks on artificial intelligence (AI) systems, such as prompt injection.

> **In Knight:** Every step and finding carries ATT&CK or ATLAS technique ids, and reports export an ATT&CK Navigator layer (standards.md, "Methodology references"; roadmap milestone M4). ATT&CK and ATLAS are mirrored locally in the knowledge base, pinned to a release, so a run records exactly which version Knight used (architecture.md section 9). Some tactics are deliberately out of bounds: Knight builds no command and control framework or implants, and never tampers with the defender's telemetry, which rules out Defense Impairment against the client's monitoring (architecture.md section 16; roadmap, "Ground rules").

## Assumed breach

An assumed breach test skips the question "can an attacker get in?" and starts from "an attacker is already in; what happens next?" The client gives the tester a starting point: a standard employee laptop and account, a foothold on one server, or a set of leaked cloud credentials.

Why organizations choose it:

- **Initial access is not the interesting question.** With enough time, phishing eventually works somewhere. Spending a two-week test on getting in leaves little time to test what matters next.
- **It tests internal defenses.** Segmentation, privilege boundaries, detection of lateral movement and credential theft.
- **It is cheaper and repeatable.** The same starting point can be used again after fixes.

The starting point is given by the client and recorded. In the European Threat Intelligence-based Ethical Red Teaming (TIBER-EU) framework this kind of help is called a **leg-up**, and every leg-up is documented so the final report shows what the testers achieved on their own and what they were given.

> **In Knight:** An assumed-breach start state is part of milestone M6 (roadmap). Starting credentials come from the scope's `accounts:` block as vault handles, never as plain secrets, and leg-ups are recorded for regimes that require them (architecture.md section 10; standards.md, "Regulated industries").

## Deconfliction and the white cell

During a red team, most defenders do not know a test is running. That is the point: the test measures their real response. It also creates a risk. When the security operations center (SOC) spots suspicious activity, someone must be able to tell quickly whether it is the red team or a real attacker, without telling the whole SOC about the test.

**The white cell** (also called the control group, white team or, in TIBER-EU, the control team) is that small group of trusted people on the client side. They know the test is running, hold the rules of engagement, and act as referee.

**Deconfliction** is the process of telling test activity apart from real activity. It works like this:

1. The tester announces their source addresses, tools and time windows to the white cell in advance.
2. When the SOC escalates an alert, the white cell checks it against the red team's activity log without revealing the test.
3. If it matches, the white cell lets the response play out or quietly steps in, depending on the RoE.
4. If it does not match, it is treated as a real incident.

It works both ways. If the red team finds signs of a real attacker during the test (unknown malware, accounts it did not create, data already staged for theft), it stops and escalates to the white cell at once.

> **In Knight:** The egress proxy gives every run fixed, announced source addresses for white cell deconfliction (architecture.md section 8). "Real attacker found" is a stop condition that halts the run and escalates (architecture.md section 13), and the audit chain gives the white cell a tamper-evident log of every call to match alerts against ([glossary](../glossary.md), "Audit chain").

## Reporting

The report is what the client keeps after the engagement, so every earlier step should produce something it can cite.

A professional report usually contains:

| Part | Contents |
|------|---------|
| Executive summary | Plain language for leadership: what was tested, the most important risks, overall posture |
| Scope and methodology | What was and was not tested, when, from where, under which standard (for example NIST Special Publication 800-115 from the National Institute of Standards and Technology, or the Penetration Testing Execution Standard, PTES) |
| Attack narrative | For red teams, the story of how objectives were reached, step by step, with technique ids |
| Findings | One per issue: title, severity, affected assets, description, evidence, steps to reproduce, impact, remediation, references |
| Detection results | For red and purple teams, which steps the defenders caught, logged without alerting, or missed |
| Not tested | What was in scope but not covered, and why |
| Cleanup | What the tester changed and how each change was reverted |
| Appendices | Tool output, timelines, raw evidence references |

Severity is usually based on the Common Vulnerability Scoring System (CVSS), now at version 4.0, adjusted for the client's context. Good reports separate **severity** (how bad the issue is in general) from **priority** (how urgently this client should fix it), and explain the difference.

Quality marks of a good report: every claim backed by evidence, every finding reproducible by the client's own team, no false positives, and a clear statement of the limits of the test. Reports are often produced in two tiers: a full version with evidence for the people who fix things, and a sanitized version with sensitive details removed for wider distribution.

After the fixes, a **retest** confirms each finding is closed with fresh evidence.

> **In Knight:** Findings are ranked by a published formula of reach, impact (from CVSS), likelihood (from the Exploit Prediction Scoring System, EPSS, and the Cybersecurity and Infrastructure Security Agency's Known Exploited Vulnerabilities catalog, CISA KEV) and confidence ([how-knight-decides.md](../how-knight-decides.md), "The priority formula"). Every finding is reproduced by the verifier with a second tool, marked valid by a human reviewer, and written up only from stored evidence; the named tester of record signs the report hash (how-knight-decides.md, steps 6 to 8). Reports include ATT&CK and ATLAS mapping, the Joust score, a "not tested and why" section, a cleanup attestation, and full and sanitized tiers, with a retest command for single findings (architecture.md section 13; roadmap milestone M3).

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment: https://csrc.nist.gov/pubs/sp/800/115/final
- Penetration Testing Execution Standard (PTES): http://www.pentest-standard.org/
- Open Worldwide Application Security Project (OWASP) Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK, Enterprise tactics: https://attack.mitre.org/tactics/enterprise/
- MITRE ATT&CK, April 2026 update (v19), with TA0005 Stealth (formerly Defense Evasion) and the new TA0112 Defense Impairment: https://attack.mitre.org/resources/updates/updates-april-2026/
- MITRE ATT&CK Navigator: https://mitre-attack.github.io/attack-navigator/
- MITRE ATLAS: https://atlas.mitre.org/
- Lockheed Martin, The Cyber Kill Chain: https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html
- Hutchins, Cloppert and Amin, "Intelligence-Driven Computer Network Defense Informed by Analysis of Adversary Campaigns and Intrusion Kill Chains" (2011): https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf
- European Central Bank, TIBER-EU framework: https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html
- Center for Threat-Informed Defense, Adversary Emulation Library: https://github.com/center-for-threat-informed-defense/adversary_emulation_library
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- Forum of Incident Response and Security Teams (FIRST), Common Vulnerability Scoring System v4.0: https://www.first.org/cvss/v4-0/
- FIRST, Exploit Prediction Scoring System (EPSS): https://www.first.org/epss/
- CISA Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Payment Card Industry (PCI) Security Standards Council, Penetration Testing Guidance: https://www.pcisecuritystandards.org/
- NIST SP 800-53 Rev. 5, control CA-8 Penetration Testing: https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
