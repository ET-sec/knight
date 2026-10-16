# Standards and regulated use

Status: design. The policy gate, scope and approval signing, `knight doctor`, the bundled lab and `knight run` for the nmap scout profile, the Scrapling fetch crawl and the ZAP baseline scan in the web lane run today; the [roadmap](roadmap.md) is the record of what is built.

## What Knight is and is not

Acronyms: National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS), Open Worldwide Application Security Project (OWASP), Web Security Testing Guide (WSTG), application programming interface (API), large language model (LLM), Common Weakness Enumeration (CWE), Common Vulnerability Scoring System (CVSS), Exploit Prediction Scoring System (EPSS), Cybersecurity and Infrastructure Security Agency (CISA), Known Exploited Vulnerabilities (KEV), Payment Card Industry Data Security Standard (PCI DSS), Digital Operational Resilience Act (DORA), Threat Intelligence-Based Ethical Red Teaming (TIBER-EU), Health Insurance Portability and Accountability Act (HIPAA), Federal Risk and Authorization Management Program (FedRAMP), Cybersecurity Maturity Model Certification (CMMC).

Knight is not certified, accredited, endorsed or approved by any regulator, standards body or certification scheme. Using Knight does not make an organization compliant with anything.

Knight is an instrument a qualified tester can use. It is designed so that the work done with it produces the records those regimes ask testers for: scope and authorization, methodology, every attempt and its outcome, evidence, and a signed report. Whether a given engagement satisfies a given regime is decided by the organization, its assessor and its regulator.

The testing regimes reviewed here (PCI DSS requirement 11.4, DORA threat-led penetration testing and FedRAMP penetration test guidance) call for a qualified tester, and PCI DSS and DORA also call for organizational independence. HIPAA and CMMC do not prescribe penetration testing in the same way. Knight assumes a qualified human tester is named on every engagement.

## Methodology references

| Reference | How Knight uses it |
|-----------|--------------------|
| NIST SP 800-115 | Planning, discovery, attack and reporting phases; rules of engagement template |
| PTES | Pre-engagement, threat modeling, vulnerability analysis, exploitation and reporting steps |
| MITRE ATT&CK and ATLAS | Technique ids on every step and finding; Navigator export |
| OWASP WSTG, API Top 10, LLM Top 10 | Test cases for the web and ai lanes |
| CWE, CVSS, EPSS, CISA KEV | Weakness classes and the priority formula |
| NIST SP 800-53 CA-8 and RA-5 | Penetration testing and vulnerability monitoring controls the report can be filed against |

## Regulated industries

| Sector | Regime | What it asks of testing | What Knight is designed to record | What a person must do |
|--------|--------|------------------------|----------------------------|-----------------------|
| Any organization that stores, processes or transmits payment card data | PCI DSS v4 requirement 11.4 | Penetration testing to a defined methodology, including segmentation testing, by a qualified and independent tester | Methodology, scope, every test performed, segmentation checks, retained results | Be the qualified, independent tester; sign the report |
| Financial services (EU) | DORA threat-led penetration testing, TIBER-EU | Threat-intelligence-led red teaming with a control team, leg-ups recorded, and red and blue team reports | Adversary profiles, attempt log including failures, leg-up records, per-step detection verdicts | Run the engagement under the regulator's framework with testers who meet the regulator's requirements for threat-led testing |
| Healthcare | HIPAA Security Rule | Risk analysis and periodic technical evaluation | Findings mapped to assets and risk, evidence, remediation tracking | Perform the risk analysis and decide on safeguards |
| Government | FedRAMP penetration test guidance, NIST SP 800-53 | Testing beyond automated scanning across defined attack vectors, with a full list of tests performed and sanitized reporting | Attack vector coverage, attempt log, sanitized report tier | Be the assessor or work under one |
| Defense supply chain | CMMC | Assessment against NIST SP 800-171 practices | Evidence for vulnerability and testing practices | Be or work with an authorized assessor |

## How to talk about Knight

Accurate, in the future tense until the features are built: "designed to produce the records PCI DSS 11.4 testers are asked for," "designed to record what DORA red team reports ask for," "designed to map findings to NIST SP 800-53 CA-8."

Not accurate, and not to be used anywhere: "PCI compliant," "FedRAMP approved," "HIPAA certified," "DORA ready," or any wording that suggests a regulator has reviewed Knight. If an organization or assessor ever formally evaluates Knight, that evaluation can be cited by name, with its date and scope.
