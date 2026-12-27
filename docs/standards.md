# Standards and regulated use

This page says which published methods and rules Knight's records are made for, and what nobody may claim about it.

## What Knight is and is not

Knight is not certified, accredited, endorsed or approved by any regulator, standards body or certification scheme. Using Knight does not make an organization compliant with anything.

Knight is an instrument a qualified tester can use. It is designed so that the work done with it produces the records those regimes ask testers for: scope and authorization, methodology, every attempt and its outcome, evidence, and a signed report. Whether a given engagement satisfies a given regime is decided by the organization, its assessor and its regulator.

The testing regimes reviewed here (PCI DSS requirement 11.4, Digital Operational Resilience Act (DORA) threat-led penetration testing and Federal Risk and Authorization Management Program (FedRAMP) penetration test guidance) call for a qualified tester, and PCI DSS and DORA also call for organizational independence. Health Insurance Portability and Accountability Act (HIPAA) and Cybersecurity Maturity Model Certification (CMMC) do not prescribe penetration testing in the same way. Knight assumes a qualified human tester is named on every engagement.

## Methodology references

| Reference | How Knight uses it |
|-----------|--------------------|
| National Institute of Standards and Technology Special Publication (NIST SP) 800-115 | Planning, discovery, attack and reporting phases; rules of engagement template |
| Penetration Testing Execution Standard (PTES) | Pre-engagement, threat modeling, vulnerability analysis, exploitation and reporting steps |
| MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) and MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS) | Technique ids of the tool profile on each call; a Navigator layer of the ATT&CK ones from the Joust |
| Open Worldwide Application Security Project (OWASP) Web Security Testing Guide (WSTG), API Top 10, LLM Top 10 | Test cases for the web and ai lanes |
| Common Weakness Enumeration (CWE) | The weakness class of each finding. Knight reads no Common Vulnerability Scoring System (CVSS), Exploit Prediction Scoring System (EPSS) or Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) data yet |
| NIST SP 800-53 CA-8 and RA-5 | Penetration testing and vulnerability monitoring controls the report can be filed against |

## Regulated industries

| Sector | Regime | What it asks of testing | What Knight is designed to record | What a person must do |
|--------|--------|------------------------|----------------------------|-----------------------|
| Any organization that stores, processes or transmits payment card data | PCI DSS v4 requirement 11.4 | Penetration testing to a defined methodology, including segmentation testing, by a qualified and independent tester | Methodology, scope, every test performed, segmentation checks, retained results | Be the qualified, independent tester; sign the report |
| Financial services (EU) | DORA threat-led penetration testing, Threat Intelligence-Based Ethical Red Teaming (TIBER-EU) | Threat-intelligence-led red teaming with a control team, leg-ups recorded, and red and blue team reports | Attempt log including failures, per-step detection verdicts. No adversary profiles and no leg-up records | Run the engagement under the regulator's framework with testers who meet the regulator's requirements for threat-led testing |
| Healthcare | HIPAA Security Rule | Risk analysis and periodic technical evaluation | Findings with their target and evidence, and a retest after a fix | Perform the risk analysis and decide on safeguards |
| Government | FedRAMP penetration test guidance, NIST SP 800-53 | Testing beyond automated scanning across defined attack vectors, with a full list of tests performed and sanitized reporting | Attack vector coverage, attempt log, sanitized report tier | Be the assessor or work under one |
| Defense supply chain | CMMC | Assessment against NIST SP 800-171 practices | Evidence for vulnerability and testing practices | Be or work with an authorized assessor |

## How to talk about Knight

Accurate: "designed to produce the records PCI DSS 11.4 testers are asked for," "designed to record what DORA red team reports ask for," "designed to map findings to NIST SP 800-53 CA-8."

Not accurate, and not to be used anywhere: "PCI compliant," "FedRAMP approved," "HIPAA certified," "DORA ready," or any wording that suggests a regulator has reviewed Knight. If an organization or assessor ever formally evaluates Knight, that evaluation can be cited by name, with its date and scope.
