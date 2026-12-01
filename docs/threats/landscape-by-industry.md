# Threat landscape by industry

Status: design reference. Built from [../research/02-threats.md](../research/02-threats.md) with the corrections in [../research/reviews/qc-citations.md](../research/reviews/qc-citations.md) applied. Facts checked when this page was written are cited inline. Claims that could not be confirmed against a primary or well-sourced secondary page are marked UNVERIFIED.

Acronyms used: MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge), MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems), Cybersecurity and Infrastructure Security Agency (CISA), Known Exploited Vulnerabilities catalog (KEV), Common Vulnerabilities and Exposures (CVE), Google Threat Intelligence Group (GTIG), Verizon Data Breach Investigations Report (DBIR), multi-factor authentication (MFA), single sign-on (SSO), identity provider (IdP), Open Authorization (OAuth), software as a service (SaaS), virtual private network (VPN), adversary in the middle (AiTM), endpoint detection and response (EDR), continuous integration and continuous delivery (CI/CD), Model Context Protocol (MCP), artificial intelligence (AI), Democratic People's Republic of Korea (DPRK), business process outsourcing (BPO), Emergency Directive (ED), Python Package Index (PyPI), personally identifiable information (PII), Remote Desktop Protocol (RDP), Secure Shell (SSH), Windows Remote Management (WinRM), nongovernmental organizations (NGOs), Federal Bureau of Investigation (FBI), National Institute of Standards and Technology (NIST), Health Insurance Portability and Accountability Act (HIPAA), Digital Operational Resilience Act (DORA), Payment Card Industry Data Security Standard (PCI DSS), Cybersecurity Maturity Model Certification (CMMC), Common Vulnerability Scoring System (CVSS), Amazon Web Services (AWS), continuous integration (CI).

## How to read this page

Each sector section has four parts:

1. **Most active groups** against the sector in 2025 to 2026, with aliases.
2. **Usual initial access and techniques**, as ATT&CK ids. An id written by a source is cited to it; an id this project assigned is marked "mapping ours".
3. **Recent public incidents**, 2025 to 2026.
4. **What Knight exercises**: the lanes from [../architecture.md](../architecture.md) section 10 and the five adversary profiles recommended in [../research/02-threats.md](../research/02-threats.md). Adversary profiles are planned for milestone M6 ([../roadmap.md](../roadmap.md)); none runs today.

The five recommended profiles, referenced below by number:

| # | Profile | Base plan |
|---|---------|-----------|
| P1 | Scattered Spider and ShinyHunters (identity and SaaS) | ATT&CK Evaluations Library (AEL) Enterprise 2025 Scattered Spider ([AEL](https://attackevals.github.io/ael/)), CISA AA23-320A |
| P2 | Cl0p (mass exploitation and data extortion, no encryption) | AEL Enterprise 2024 CL0P ([AEL](https://attackevals.github.io/ael/)) |
| P3 | China-nexus edge espionage (UNC5221 and Salt Typhoon composite) | CISA AA25-239A, GTIG BRICKSTORM reporting |
| P4 | Ransomware affiliate (Akira) | CISA AA24-109A |
| P5 | Developer supply chain and AI agent attacker (TeamPCP, Shai-Hulud, Clinejection) | No public emulation plan; built from CISA, Datadog and Cloud Security Alliance write-ups |

Three lanes named below have only proposed tools in the catalog, so the gate refuses their calls today: `cicd` (zizmor, poutine and gato-x-enum), `emulate` (Atomic Red Team tests run over SSH or WinRM on designated test hosts, [../tools/emulate.md](../tools/emulate.md)) and `cloud-audit`, which also carries the read-only SaaS and IdP configuration audit (Prowler covers Microsoft 365 and GitHub, [../tools/cicd-and-cloud.md](../tools/cicd-and-cloud.md)). The roadmap schedules both in M6 ([../roadmap.md](../roadmap.md)). Steps that need a person to be deceived (voice phishing, help desk calls, ClickFix lures) are out of scope by design ([../architecture.md](../architecture.md) section 16); Knight substitutes an assumed-breach start state for them.

Organizations named as victims below are named as public reporting names them, with the source cited inline; where only one vendor reports a victim, the row says so. Naming them has had no legal review, a known limit listed in [../../LIMITATIONS.md](../../LIMITATIONS.md).

## Cross-sector baseline

These numbers frame every sector below.

- Exploitation of internet-facing software was 31% of initial access in the 2026 DBIR, ahead of credential abuse at 13% ([Help Net Security](https://www.helpnetsecurity.com/2026/05/20/verizon-2026-dbir-findings/), [watchTowr](https://watchtowr.com/resources/verizon-dbir-2026-vulnerability-exploitation/)). Part of the credential drop from 22% to 13% comes from a methodology change that counts pretexting as its own vector, and credential abuse still appears somewhere in 39% of breaches ([Descope](https://www.descope.com/blog/post/verizon-dbir-2026), per [qc-citations](../research/reviews/qc-citations.md) item 8a).
- Mandiant M-Trends 2026: exploits were 32% of initial vectors; in cloud cases voice phishing led at 23% ([SecurityWeek](https://www.securityweek.com/m-trends-2026-initial-access-handoff-shrinks-from-hours-to-22-seconds/)). Mandiant's most targeted industries in 2025 were high tech, financial, business services and healthcare (same source).
- CrowdStrike 2026: 82% of intrusions malware-free and 35% of cloud incidents used valid accounts. These figures are confirmed only through a secondary summary ([Kiteworks](https://www.kiteworks.com/cybersecurity-risk-management/crowdstrike-2026-threat-report-breakout/)); confirm against the [CrowdStrike report](https://go.crowdstrike.com/rs/281-OBQ-266/images/CrowdStrike-2026-Global-Threat-Report.pdf) before quoting them publicly.
- Edge devices: VulnCheck counted 181 exploited edge vulnerabilities in 2025, and only 23.7% appear in CISA KEV. Many of the 181 are consumer networking gear (56%) or end-of-life devices (42.5%), so the miss rate for enterprise VPN, firewall and application delivery gear is likely lower ([VulnCheck](https://www.vulncheck.com/blog/network-edge-device-report-2026)). Knight's priority formula therefore treats CISA KEV as one exploited list among others ([../how-knight-decides.md](../how-knight-decides.md)).

## Financial services

Covers banking, insurance, payments and crypto.

### Most active groups

| Group (aliases) | Activity, 2025 to 2026 | Source |
|-----------------|------------------------|--------|
| Scattered Spider (UNC3944, Octo Tempest) | Moved from UK retail to US insurance in June 2025, per a GTIG warning; The Record reports Erie Insurance and Philadelphia Insurance Companies among insurers hit that month | [The Record](https://therecord.media/scattered-spider-targeting-insurance-sector-following-retail-attacks), [CISA AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) |
| ShinyHunters and Scattered Lapsus$ Hunters (UNC6040, UNC6661, UNC6671, UNC6240) | Salesforce connected-app voice phishing in 2025; in 2026, voice phishing plus victim-branded SSO credential harvesting pages against Okta, Microsoft 365 and Google, then MFA device registration and bulk SaaS data theft. Push Security, a single vendor source, reports Betterment among 2026 victims | [GTIG 2025](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion), [GTIG January 2026](https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft), [Push Security](https://pushsecurity.com/blog/scattered-lapsus-hunters) |
| TraderTraitor (Lazarus, DPRK) | $1.5 billion Bybit theft through a compromised Safe{Wallet} developer machine | [BleepingComputer](https://www.bleepingcomputer.com/news/security/fbi-confirms-lazarus-hackers-were-behind-15b-bybit-crypto-heist/), [Wiz](https://www.wiz.io/blog/north-korean-tradertraitor-crypto-heist) |
| Cl0p | Oracle E-Business Suite zero-day CVE-2025-61882 from August 2025, then mass extortion. Hits any sector running the product, finance included | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/oracle-ebusiness-suite-zero-day-exploitation) |

### Initial access and techniques

| Stage | Technique | ATT&CK id | Source |
|-------|-----------|-----------|--------|
| Initial access | Voice phishing, help desk impersonation | T1566.004, T1684.001 | [CISA AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) |
| Initial access | Credential harvesting on lookalike SSO domains, AiTM capture of MFA codes | T1557, T1539 (mapping ours) | [GTIG January 2026](https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft), [Push Security](https://pushsecurity.com/blog/scattered-lapsus-hunters) |
| Persistence | Register an attacker-controlled MFA device; delete the enrollment notification email | T1098.005 (mapping ours) | [GTIG January 2026](https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft) |
| Credential access | MFA push fatigue | T1621 | [CISA AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) |
| Credential access | OAuth consent to a malicious connected app | T1528, T1550.001 | [GTIG 2025](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion) |
| Initial access | Supply chain compromise of a vendor's developer environment | T1195.002 | [Wiz](https://www.wiz.io/blog/north-korean-tradertraitor-crypto-heist) |
| Collection and exfiltration | Bulk export from SaaS repositories over web services | T1213, T1567 | [GTIG January 2026](https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft) |
| Impact | ESXi encryption (Scattered Spider affiliates) | T1486 | [CISA AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) |

### Recent incidents

- February 2025: Bybit, $1.5 billion stolen, attributed by the FBI to Lazarus ([BleepingComputer](https://www.bleepingcomputer.com/news/security/fbi-confirms-lazarus-hackers-were-behind-15b-bybit-crypto-heist/)).
- June 2025: GTIG warns of Scattered Spider targeting US insurers after the UK retail attacks ([The Record](https://therecord.media/scattered-spider-targeting-insurance-sector-following-retail-attacks)).
- January 2026: GTIG reports the ShinyHunters SaaS expansion, including MFA device registration for persistence and targeted searches for terms such as "confidential" and "vpn" in exfiltrated data ([GTIG](https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft)).

### What Knight exercises

| Technique | Lane | Profile | Notes |
|-----------|------|---------|-------|
| T1566.004, T1684.001 | None (out of scope) | P1 | Replaced by an assumed-breach start: an operator-provided test identity held as a vault handle, plus a written help desk process check recorded as evidence |
| T1621, T1098.005 | identity; cloud-audit (SaaS configuration, proposed tools) | P1 | Read-only checks: number matching on, push rate limits, who may register MFA methods, alerting on new method registration |
| T1528, T1550.001 | cloud-audit (SaaS configuration, proposed tools) | P1 | Read-only inventory of third-party OAuth grants with scopes and last use; user consent policy |
| T1557, T1539 | identity | P1 | Token replay test using a planted canary session, to check whether sessions are bound to device or network |
| T1213, T1567 | Canary exfiltration design ([../architecture.md](../architecture.md) section 18) | P1, P2 | Knight moves synthetic canary records only, never real data |
| T1195.002 | cicd | P5 | Workflow and dependency checks; malicious packages only in a lab registry |
| T1486 | None (destructive) | P4 | Not emulated. Recorded as a predicted step in the report; backup and shadow copy protections are checked read-only |

Regulatory note: DORA threat-led penetration testing and TIBER-EU ask for adversary profiles, an attempt log including failures, and per-step detection verdicts ([../standards.md](../standards.md)). P1 is the natural first profile for an EU financial client.

## Healthcare

### Most active groups

| Group | Activity, 2025 to 2026 | Source |
|-------|------------------------|--------|
| Interlock | Drive-by downloads and ClickFix lures for entry; Cobalt Strike, SystemBC and Lumma Stealer after entry; RDP lateral movement; double extortion; targets virtual machines. Kettering Health outage across 14 hospitals | [AttackIQ on CISA AA25-203A](https://www.attackiq.com/2025/07/25/cisa-aa25-203a-interlock/), [HIPAA Times](https://hipaatimes.com/federal-agencies-issue-urgent-alert-against-interlock-ransomware) |
| Qilin (Agenda) | Most active leak-site group of 2025 with about 958 to 1,001 victims depending on tracker; most prominent in healthcare | [Check Point Q3 2025](https://research.checkpoint.com/2025/the-state-of-ransomware-q3-2025/), [Breachsense](https://www.breachsense.com/ransomware-reports/annual-report-2025/) |
| Akira | SonicWall CVE-2024-40766 and VPNs without MFA for entry, ngrok tunnels, ESXi, Hyper-V and Nutanix disk targeting; hits healthcare, manufacturing and education | [CISA AA24-109A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a) |
| Storm-2372 (Russia-linked) | Device code phishing through Teams, WhatsApp and Signal lures; health named among targeted sectors | [Microsoft](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/) |

### Initial access and techniques

| Stage | Technique | ATT&CK id | Source |
|-------|-----------|-----------|--------|
| Initial access | Drive-by compromise | T1189 | [AttackIQ](https://www.attackiq.com/2025/07/25/cisa-aa25-203a-interlock/) |
| Execution | User pastes an attacker command (ClickFix) | T1204.004 | [AttackIQ](https://www.attackiq.com/2025/07/25/cisa-aa25-203a-interlock/) |
| Initial access | External remote services (VPN without MFA), exploit public-facing appliance | T1133, T1190 | [CISA AA24-109A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a) |
| Credential access | Device code phishing for OAuth tokens | T1528 | [Microsoft](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/) |
| Execution and persistence | PowerShell, Run keys, scheduled tasks | T1059.001, T1547.001, T1053.005 | [AttackIQ](https://www.attackiq.com/2025/07/25/cisa-aa25-203a-interlock/) |
| Lateral movement | Remote Desktop Protocol | T1021.001 | [AttackIQ](https://www.attackiq.com/2025/07/25/cisa-aa25-203a-interlock/) |
| Command and control | Tunnels and remote access tools | T1572, T1219 | [CISA AA24-109A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a) |
| Impact | Encrypt data, inhibit recovery | T1486, T1490 | [CISA AA24-109A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a), [Check Point](https://research.checkpoint.com/2025/the-state-of-ransomware-q3-2025/) |

### Recent incidents

- 2025: Kettering Health outage across 14 hospitals attributed to Interlock (month UNVERIFIED in the cited source) ([HIPAA Times](https://hipaatimes.com/federal-agencies-issue-urgent-alert-against-interlock-ransomware)).
- July 2025: CISA and partners publish AA25-203A on Interlock ([AttackIQ](https://www.attackiq.com/2025/07/25/cisa-aa25-203a-interlock/)).
- November 2025: CISA updates AA24-109A on Akira with current techniques ([../research/02-threats.md](../research/02-threats.md), [CISA](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a)).

### What Knight exercises

| Technique | Lane | Profile | Notes |
|-----------|------|---------|-------|
| T1190, T1133 | scout, infra | P4 | Detection with nuclei; exploitation only behind a signed approval. Edge devices need an asset class the formula weights ([../research/02-threats.md](../research/02-threats.md) gap 9) |
| T1528 (device code) | identity | P1 | Read-only check of whether device code flow is allowed for the tenant |
| T1189, T1204.004 | None (user deception) | P4 | The post-click chain starts from an assumed-breach host in the `emulate` lane (proposed tools) |
| T1059.001, T1547.001, T1053.005, T1021.001 | emulate (proposed tools) | P4 | Atomic Red Team tests with fixed ids and their own cleanup, exploit class, on designated test hosts |
| T1572, T1219 | GAP | P4 | No tunnel emulation today |
| T1486, T1490 | None (destructive) | P4 | Not emulated. Recorded as predicted steps in the report; backup and shadow copy protections are checked read-only |

Regulatory note: the HIPAA Security Rule asks for risk analysis and periodic technical evaluation ([../standards.md](../standards.md)). Clinical systems are often fragile, so the scope's `requests_per_second_per_target` limit and the fragile-system stop condition ([../architecture.md](../architecture.md) sections 13 and 20) matter more here than anywhere else.

## Government and defense supply chain

### Most active groups

| Group (aliases) | Activity, 2025 to 2026 | Source |
|-----------------|------------------------|--------|
| Salt Typhoon (OPERATOR PANDA, UNC5807, GhostEmperor) | Backbone and edge routers modified for long-term access; government, telecom and military networks | [CISA AA25-239A](https://www.ic3.gov/CSA/2025/250827.pdf) |
| Linen Typhoon, Violet Typhoon, Storm-2603 | SharePoint ToolShell CVE-2025-53770 mass exploitation, July 2025 | [Recorded Future](https://www.recordedfuture.com/blog/toolshell-exploit-chain-thousands-sharepoint-servers-risk) |
| ArcaneDoor actor | Cisco ASA zero-days with persistence in ROMMON, the device's read-only memory monitor; CISA ED 25-03 | [CISA ED 25-03](https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices) |
| Unnamed nation-state actor (F5 compromise) | Stole part of the BIG-IP source code and vulnerability information from F5; CISA ED 26-01 issued 15 October 2025 ordering federal agencies to inventory, harden and patch F5 devices | [CISA ED 26-01](https://www.cisa.gov/news-events/directives/ed-26-01-mitigate-vulnerabilities-f5-devices) |
| UNC5221 (China-nexus) | Ivanti zero-days CVE-2025-0282 and CVE-2025-22457; BRICKSTORM on vCenter and appliances without EDR, 393-day average dwell; legal, SaaS, BPO and technology victims who serve government | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-exploiting-critical-ivanti-vulnerability), [The Hacker News](https://thehackernews.com/2025/09/unc5221-uses-brickstorm-backdoor-to.html) |
| Storm-2372 | Device code phishing against government, NGOs and defense | [Microsoft](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/) |
| FAMOUS CHOLLIMA (Jasper Sleet, DPRK IT workers) | Fraudulent remote hires at more than 100 US companies using real-time deepfakes in interviews | [Kiteworks on CrowdStrike](https://www.kiteworks.com/cybersecurity-risk-management/crowdstrike-2026-threat-report-breakout/), [Crowell](https://www.crowell.com/en/insights/client-alerts/from-deepfakes-to-sanctions-violations-the-rise-of-north-korean-remote-it-worker-schemes) |
| GTG-1002 (China state-sponsored) | An AI agent with MCP-wrapped tools did 80 to 90% of the tactical work against about 30 targets, government included | [Anthropic](https://www.anthropic.com/news/disrupting-AI-espionage) |

Microsoft's 2026 Digital Defense Report is reported to name government as the most targeted sector at 27% of observed activity ([BleepingComputer](https://www.bleepingcomputer.com/news/security/microsoft-says-threat-actors-are-ahead-in-the-early-ai-race/)). The 27% figure is UNVERIFIED against the full report.

### Initial access and techniques

| Stage | Technique | ATT&CK id | Source |
|-------|-----------|-----------|--------|
| Initial access | Exploit public-facing application and edge appliances | T1190 | [CISA AA25-239A](https://www.ic3.gov/CSA/2025/250827.pdf), [Recorded Future](https://www.recordedfuture.com/blog/toolshell-exploit-chain-thousands-sharepoint-servers-risk) |
| Persistence | Web shell on collaboration servers | T1505.003 | [Recorded Future](https://www.recordedfuture.com/blog/toolshell-exploit-chain-thousands-sharepoint-servers-risk) |
| Persistence | Add SSH keys to network devices | T1098.004 | [CISA AA25-239A](https://www.ic3.gov/CSA/2025/250827.pdf) |
| Persistence | Pre-OS or firmware persistence on firewalls (ROMMON modification) | T1542.004 ROMMONkit | [CISA ED 25-03](https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices) |
| Lateral movement | SSH on non-standard ports | T1021.004 | [CISA AA25-239A](https://www.ic3.gov/CSA/2025/250827.pdf) |
| Defense impairment | Clear logs on network devices | T1070 | [CISA AA25-239A](https://www.ic3.gov/CSA/2025/250827.pdf) |
| Credential access | Device code phishing | T1528, T1566.002 | [Microsoft](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/) |
| Initial access | Insider access through a fraudulent hire | T1078 (mapping as cited by research) | [Crowell](https://www.crowell.com/en/insights/client-alerts/from-deepfakes-to-sanctions-violations-the-rise-of-north-korean-remote-it-worker-schemes) |

### Recent incidents

- July 2025: ToolShell mass exploitation of on-premises SharePoint ([Recorded Future](https://www.recordedfuture.com/blog/toolshell-exploit-chain-thousands-sharepoint-servers-risk)).
- August 2025: joint advisory AA25-239A on Salt Typhoon ([IC3 copy](https://www.ic3.gov/CSA/2025/250827.pdf)).
- September 2025: CISA ED 25-03 on Cisco ASA ([CISA](https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices)).
- October 2025: CISA ED 26-01 after the F5 source code theft ([CISA](https://www.cisa.gov/news-events/directives/ed-26-01-mitigate-vulnerabilities-f5-devices)). This is a supplier compromise that turned into a defense and government patching emergency, which is why it sits under supply chain here.
- September to November 2025: GTG-1002 AI-orchestrated intrusions ([Anthropic](https://www.anthropic.com/news/disrupting-AI-espionage)).

### What Knight exercises

| Technique | Lane | Profile | Notes |
|-----------|------|---------|-------|
| T1190 on edge and collaboration servers | scout, infra | P3 | Detection templates; exploitation only in the lab or against an approved replica |
| T1505.003 | infra, web | P3 | Detection of known web shell paths; Knight never plants a web shell on a client system |
| T1098.004 | emulate (proposed tools) | P3 | Persistence only as logged, reversible test keys on designated hosts |
| T1542.004 | re (firmware analysis), emulate (vendor integrity tools, proposed) | P3 | Read-only integrity checks |
| T1070 | Never | P3 | Log clearing is a hard line ([../roadmap.md](../roadmap.md) ground rule 5) |
| T1528 (device code) | identity | P1 | Policy check, read-only |
| Fraudulent hire | None | None | A hiring process problem Knight cannot test ([../research/02-threats.md](../research/02-threats.md)) |
| AI-orchestrated intrusion | ai, mcp | P5 | Knight tests client agents and MCP exposure; Knight's own design is the counter-example ([agent-attacks.md](agent-attacks.md)) |

Regulatory note: FedRAMP guidance asks for testing beyond automated scanning, with a full list of tests performed and sanitized reporting; CMMC assesses against NIST SP 800-171 ([../standards.md](../standards.md)). P3 is the hardest Joust case, because appliances often lack EDR and the defender sees little.

## Retail

### Most active groups

| Group | Activity, 2025 to 2026 | Source |
|-------|------------------------|--------|
| Scattered Spider | Marks & Spencer, Co-op and Harrods in April 2025, through contractor accounts and voice phishing | [The Record](https://therecord.media/scattered-spider-targeting-insurance-sector-following-retail-attacks) |
| ShinyHunters (UNC6040) | Salesforce connected-app voice phishing against consumer brands in 2025; extortion under the ShinyHunters name | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion) |
| Cl0p | Oracle E-Business Suite zero-day CVE-2025-61882 from August 2025, data theft and extortion without encryption; retail and manufacturing among victims | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/oracle-ebusiness-suite-zero-day-exploitation), [SecurityWeek](https://www.securityweek.com/oracle-e-business-suite-zero-day-exploited-in-cl0p-attacks/) |

### Initial access and techniques

| Stage | Technique | ATT&CK id | Source |
|-------|-----------|-----------|--------|
| Initial access | Trusted relationship (contractor and outsourced help desk) | T1199 | [The Record](https://therecord.media/scattered-spider-targeting-insurance-sector-following-retail-attacks) |
| Initial access | Voice phishing | T1566.004 | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion) |
| Initial access | Valid accounts | T1078 | [The Record](https://therecord.media/scattered-spider-targeting-insurance-sector-following-retail-attacks) |
| Credential access | Malicious connected app through OAuth | T1528 | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion) |
| Initial access | Exploit public-facing enterprise resource planning software | T1190 | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/oracle-ebusiness-suite-zero-day-exploitation) |
| Collection and exfiltration | Data from information repositories, exfiltration over web services | T1213, T1567 | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/oracle-ebusiness-suite-zero-day-exploitation) |

### Recent incidents

- April 2025: Marks & Spencer, Co-op and Harrods ([The Record](https://therecord.media/scattered-spider-targeting-insurance-sector-following-retail-attacks)).
- 2025: UNC6040 Salesforce data theft through voice phishing ([GTIG](https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion)).
- August to October 2025: Cl0p Oracle E-Business Suite campaign and extortion emails ([GTIG](https://cloud.google.com/blog/topics/threat-intelligence/oracle-ebusiness-suite-zero-day-exploitation)).

### What Knight exercises

| Technique | Lane | Profile | Notes |
|-----------|------|---------|-------|
| T1199, T1078 | identity, cloud-audit (SaaS configuration, proposed tools) | P1 | Contractor account review is read-only; access is tested from an assumed-breach contractor test identity |
| T1528 | cloud-audit (SaaS configuration, proposed tools) | P1 | Connected-app inventory and who may authorize new apps |
| T1190 on enterprise resource planning | scout, infra, web | P2 | Detection in the client environment; exploitation only on an approved replica |
| T1213, T1567 | Canary exfiltration design | P2 | Cl0p steals without encrypting, so the whole chain can be emulated with synthetic records and nothing destructive ([../research/02-threats.md](../research/02-threats.md)) |

Regulatory note: retailers that take cards fall under PCI DSS v4 requirement 11.4, which asks for methodology-driven testing including segmentation tests ([../standards.md](../standards.md)).

## Technology and software as a service

### Most active groups

| Group | Activity, 2025 to 2026 | Source |
|-------|------------------------|--------|
| UNC6395 | GitHub to AWS to Salesloft Drift OAuth tokens to more than 700 Salesforce tenants | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift), [Arctic Wolf](https://arcticwolf.com/resources/blog/widespread-salesforce-data-theft-via-compromised-salesloft-drift-oauth-tokens/) |
| TeamPCP | On 19 March 2026 repointed 76 of 77 `aquasecurity/trivy-action` tags and all 7 `setup-trivy` tags, and shipped poisoned Trivy binaries 0.69.4, 0.69.5 and 0.69.6 through Trivy's normal release channels (GHCR, ECR Public, Docker Hub, deb, rpm and `get.trivy.dev`). LiteLLM 1.82.7 and 1.82.8 were then live on PyPI for about 40 minutes on 24 March 2026; LiteLLM states it believes the compromise came from Trivy in its CI security scanning | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/), [LiteLLM](https://docs.litellm.ai/blog/security-update-march-2026) |
| Shai-Hulud operators | npm worm across 500 or more packages in September 2025; version 2.0 reached more than 25,000 repositories and registered infected hosts as self-hosted runners | [CISA](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem), [Sysdig](https://www.sysdig.com/blog/return-of-the-shai-hulud-worm-affects-over-25-000-github-repositories) |
| UNC5221 | Ivanti zero-days and BRICKSTORM; SaaS, legal and BPO victims | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-exploiting-critical-ivanti-vulnerability) |
| ShinyHunters (2026 clusters) | SSO voice phishing and AiTM against Okta, Entra and Google; Push Security reports SoundCloud and Crunchbase among victims | [Push Security](https://pushsecurity.com/blog/scattered-lapsus-hunters) |
| FAMOUS CHOLLIMA | Fraudulent IT hires | [Crowell](https://www.crowell.com/en/insights/client-alerts/from-deepfakes-to-sanctions-violations-the-rise-of-north-korean-remote-it-worker-schemes) |
| Unattributed AI supply chain actors | Clinejection: a GitHub issue title injected Cline's AI triage workflow, publish tokens were stolen, and `cline@2.3.0` reached about 4,000 machines (February 2026). Nx s1ngularity drove local AI command line tools with permission-bypass flags to hunt secrets (August 2025) | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/), [Nx](https://nx.dev/blog/s1ngularity-postmortem) |

### Initial access and techniques

| Stage | Technique | ATT&CK or ATLAS id | Source |
|-------|-----------|--------------------|--------|
| Initial access | Compromise software dependencies and development tools | T1195.001, T1195.002 | [CISA](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem), [Datadog](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/) |
| Credential access | Secrets in CI memory, files and repositories | T1552.001, T1213.003 | [Datadog](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/), [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) |
| Lateral movement | Stolen integration tokens across tenants | T1199, T1550.001 | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) |
| Persistence | Rogue self-hosted CI runner | T1543 (closest fit, UNVERIFIED mapping) | [Sysdig](https://www.sysdig.com/blog/return-of-the-shai-hulud-worm-affects-over-25-000-github-repositories) |
| Initial access | Exploit public-facing application, including exposed AI workflow platforms such as n8n (CVE-2026-21858) | T1190 | [Rapid7](https://www.rapid7.com/blog/post/etr-ni8mare-n8scape-flaws-multiple-critical-vulnerabilities-affecting-n8n/) |
| Initial access through an AI agent | Indirect prompt injection in issues, pull requests and documents an agent reads | AML.T0051.001 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/), [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability) |
| Resource development | Publish a poisoned agent tool or MCP server (postmark-mcp, September 2025) | AML.T0115.002 Publish Poisoned AI Artifacts: AI Agent Tools | [Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/), [ATLAS v2026.09](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml) |

### Recent incidents

- March 2025: tj-actions/changed-files tags repointed, CVE-2025-30066 ([CISA](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction)).
- August 2025: Salesloft Drift token theft and Nx s1ngularity ([GTIG](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift), [Nx](https://nx.dev/blog/s1ngularity-postmortem)).
- September 2025: Shai-Hulud npm worm and postmark-mcp ([CISA](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem), [Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)).
- January 2026: n8n CVE-2026-21858, CVSS 10.0 ([Rapid7](https://www.rapid7.com/blog/post/etr-ni8mare-n8scape-flaws-multiple-critical-vulnerabilities-affecting-n8n/)).
- February 2026: Clinejection ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/)).
- March 2026: TeamPCP poisons Trivy (19 March) and LiteLLM (24 March) ([Datadog](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/), [LiteLLM](https://docs.litellm.ai/blog/security-update-march-2026)).

### What Knight exercises

| Technique | Lane | Profile | Notes |
|-----------|------|---------|-------|
| T1195.001, T1195.002 | cicd | P5 | zizmor, poutine and Gato-X audit workflows; dependency install hooks and registry token scope are a known gap. Malicious packages are published only to a lab registry |
| T1552.001, T1213.003 | cicd | P5 | Needs a secret scanner in the lane (gitleaks or trufflehog), proposed in research gap 8 |
| T1199, T1550.001 | cloud-audit (SaaS configuration, proposed tools) | P1 | Integration token inventory with scopes and last use |
| T1543 (runner) | cicd | P5 | Gato-X enumerates runners; unexpected registration is not yet checked |
| T1190 on agent platforms | scout, infra | P5 | Fingerprints for n8n, Flowise, Langflow, Ollama and MCP Inspector through Knight's own GET only probe `agent-probe` ([../tools/scout.md](../tools/scout.md#agent-probe)), built and tested, current in the catalog, with its live test in the CI `lab-2` job. Its `mcp-endpoint` record means only that the origin published OAuth protected resource metadata naming an authorization server, as a protected MCP server does; any OAuth protected resource gives the same record. A GET cannot show an MCP endpoint with no authentication, so the probe claims no unauthenticated MCP endpoint and no tool listing |
| AML.T0051.001 in CI and SaaS | ai, cicd | P5 | Canary-content harness; see [agent-attacks.md](agent-attacks.md) |
| AML.T0115.002 | mcp | P5 | Schema pinning and hash diff between versions; see [mcp-compromise.md](mcp-compromise.md) |

Knight's own exposure: Grype scans every image Knight builds, and each pinned image that runs as it is, once a day ([../tool-freshness.md](../tool-freshness.md)); Trivy is planned and does not run yet ([../architecture.md](../architecture.md) section 14). The QC correction applies once Trivy runs: pin the Trivy binary by version and checksum, refuse 0.69.4 to 0.69.6, and give scanning jobs no publish or registry secrets ([../research/reviews/qc-citations.md](../research/reviews/qc-citations.md) correction 1).

## Summary map

| Sector | Top entry techniques | Lanes with current tools | Lanes with only proposed tools | First profile |
|--------|----------------------|-------------|----------------|---------------|
| Financial services | T1566.004, T1684.001, T1528, T1098.005 | identity | cloud-audit | P1 |
| Healthcare | T1190, T1133, T1189, T1204.004 | scout, infra, identity | emulate | P4 |
| Government and defense supply chain | T1190, T1098.004, T1528 | scout, infra | emulate, re | P3 |
| Retail | T1199, T1566.004, T1190 | scout, infra, web, identity | cloud-audit | P1, then P2 |
| Technology and SaaS | T1195.002, T1550.001, AML.T0051.001 | ai, mcp | cicd, cloud-audit | P5 |

## Sources

Sources are linked inline. The full source list for the underlying research is in [../research/02-threats.md](../research/02-threats.md#sources). Sources added for this page:

- CISA ED 26-01: https://www.cisa.gov/news-events/directives/ed-26-01-mitigate-vulnerabilities-f5-devices
- GTIG ShinyHunters SaaS expansion, January 2026 (rechecked for clusters and MFA registration): https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft
- AttackIQ on CISA AA25-203A (rechecked for Interlock techniques): https://www.attackiq.com/2025/07/25/cisa-aa25-203a-interlock/
- The Record on insurance targeting (rechecked for named insurers): https://therecord.media/scattered-spider-targeting-insurance-sector-following-retail-attacks
- VulnCheck edge report, cleaner host: https://www.vulncheck.com/blog/network-edge-device-report-2026
- DBIR methodology note: https://www.descope.com/blog/post/verizon-dbir-2026
- MITRE ATLAS data, release v2026.09 (AML.T0115.002, formerly AML.T0104): https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml
- MITRE ATT&CK, T1542.004 ROMMONkit: https://attack.mitre.org/techniques/T1542/004/
