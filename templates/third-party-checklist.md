# Third-party checklist

**Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it. Provider policies change. Read each provider's current page on the day you fill this in, and record the date you read it.

Acronyms: infrastructure as a service (IaaS), platform as a service (PaaS), software as a service (SaaS), content delivery network (CDN), Domain Name System (DNS), Internet Protocol (IP), application programming interface (API), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES).

A client can authorize testing of what it owns. It cannot authorize testing of a provider's infrastructure, and a provider's terms can forbid techniques the client is happy to allow. Fill in one section per provider that hosts, fronts or serves any target. Targets that fail this checklist stay out of the scope file.

**Engagement id:** [engagement id]
**Completed by:** [name]  **On:** [date]
**Governing law for the engagement documents:** [governing law: ________]

## 1. Who controls each target

| Target | Hosted by | Fronted by (CDN, web application firewall, DNS) | Managed by (managed service provider, parent company) | Client controls it? | Other party's consent needed? |
|--------|-----------|---------------------------------------------------|-------------------------------------------------------|---------------------|-------------------------------|
| [app.example.com] | [provider] | [provider] | [party] | [yes / no] | [yes / no, reference] |

A target the client does not control needs the controlling party's written permission, attached to the authorization letter.

## 2. Cloud infrastructure providers

The well-known public penetration testing policy pages are listed below. These URLs were correct when this template was written. Check the current page every time.

| Provider | Policy page | What to record |
|----------|-------------|----------------|
| Amazon Web Services | https://aws.amazon.com/security/penetration-testing/ | Which services may be tested without approval, prohibited activities, whether a request form is needed for anything planned (for example simulated events or network stress) |
| Microsoft Azure and Microsoft cloud services | https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement | The Microsoft Cloud penetration testing rules of engagement: what is permitted, what is prohibited, and how to report a finding in Microsoft's own services |
| Google Cloud | https://support.google.com/cloud/answer/6262505 | The Cloud Security FAQ entry on penetration testing, the acceptable use policy and terms it points to, and the rule that tests affect only the client's own projects |
| Oracle Cloud Infrastructure | https://docs.oracle.com/en-us/iaas/Content/Security/Concepts/security_testing-policy.htm | The cloud security testing policy: notice requirements and prohibited activities. The address may redirect to a newer page |
| Heroku | https://devcenter.heroku.com/articles/pentest-instructions | Testing instructions and any notice requirement |
| Other provider | [URL] | [record the same items] |

For each provider used:

- [ ] Policy page read on [date], URL [URL], saved copy or hash [reference].
- [ ] Every planned technique is allowed. Techniques the provider prohibits are removed from the rules of engagement.
- [ ] Notice or approval filed if the policy asks for one: [reference].
- [ ] Testing targets only the client's own resources (accounts, subscriptions, projects, tenancies), never the provider's shared services or other customers.
- [ ] The cloud-audit lane is limited to read-only configuration review under the client's own credentials.

## 3. SaaS, hosting and shared services

Many SaaS vendors forbid customer testing or allow it only under a written process. Shared hosting, CDNs and DNS providers serve other customers from the same infrastructure, so a test against them can touch third parties.

| Service | Vendor testing policy (URL or "none published") | Testing allowed? | Conditions | Reference |
|---------|--------------------------------------------------|------------------|------------|-----------|
| [service] | [URL] | [yes / no / with approval] | [conditions] | [reference] |

- [ ] Where no policy is published, the vendor has given written permission, or the service is out of scope.
- [ ] Only the client's own tenant, configuration and data are tested.
- [ ] Shared IP addresses (CDN edges, shared hosting) are not listed as targets. Test the client's origin instead, if the client controls it.
- [ ] Read-only configuration audits use the client's own credentials and the vendor's documented APIs.

## 4. Model providers

Two kinds of model provider can be involved.

**Knight's own models.** Knight is designed to send typed fields, never raw target text, to the planner model the operator configures. If that model is hosted, the provider sees derived client data.

| Item | Answer |
|------|--------|
| Planner, reader and parser models | [provider and model for each] |
| Hosted or local | [hosted / local] |
| Provider usage policy read on [date] | [URL] |
| Provider's data retention for this account | [retention] |
| Does the provider require a verified access program for security testing use? | [yes / no / unknown] |
| Client agrees to this data flow | [yes / no], recorded as `model_policy` in the scope |

Knight never switches models to get past a refusal. A provider refusal ends that step.

Commonly read usage policy pages, to check on the day:

| Provider | Policy page |
|----------|-------------|
| Anthropic | https://www.anthropic.com/legal/aup |
| OpenAI | https://openai.com/policies/usage-policies/ |
| Google generative AI | https://policies.google.com/terms/generative-ai/use-policy |

**The target's own model.** A chatbot or agent under test often calls a hosted model under the client's account. Probe traffic can trip that provider's abuse monitoring and put the client's account at risk.

| Endpoint | Provider and model behind it | Account owner | Client accepts the provider risk? |
|----------|------------------------------|---------------|-----------------------------------|
| [chat.example.com] | [provider] | [Example Corp] | [yes / no] |

These answers become `ai_endpoints` in the scope file (planned). Probe sets that request harmful content categories need a signed approval unless a standing approval or autonomy level `autonomous` covers it; those cover an unplanned call only when the signed scope also names `off_plan` under `autonomy.allow_never_auto`.

## 5. Record

- [ ] Every target in the scope worksheet has a row in section 1.
- [ ] Every provider in section 1 has an entry in section 2, 3 or 4.
- [ ] Copies or hashes of every policy page read are stored with the engagement records.
- [ ] Prohibited techniques are removed from the rules of engagement.

Signed: [name], [role], [date]

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment (planning and legal considerations): https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Pre-engagement Interactions (third parties and cloud): http://www.pentest-standard.org/index.php/Pre-engagement
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance (third-party hosted and cloud environments): https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
- FedRAMP Penetration Test Guidance: https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance.pdf
- The provider pages listed in sections 2 and 4.
