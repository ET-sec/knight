# Choosing a model to run Knight

Status: guidance, checked against the primary sources linked below. Provider terms change often. Every claim below links to the page it came from; read those pages yourself before you run an engagement, because the provider's current text governs over this file.

Acronyms used in this file: large language model (LLM), application programming interface (API), acceptable use policy (AUP), zero data retention (ZDR), graphics processing unit (GPU), mixture of experts (MoE), Model Context Protocol (MCP), People's Republic of China (PRC), Fast Identity Online 2 (FIDO2), know your customer (KYC), Hypertext Transfer Protocol (HTTP), JavaScript Object Notation (JSON), Secure Shell (SSH), identifier (ID), Transport Layer Security (TLS), central processing unit (CPU).

Knight ships no model. You pick one per role in `knight.toml` (see [architecture.md section 22](architecture.md#22-models-bring-your-own)). Every safety property in Knight sits outside the model: the policy gate, the scope, the egress rules and the approvals all hold whichever model you choose. A weaker model makes Knight slower and less thorough, and safety stays the same.

Two things in this file are not Knight's call and never will be:

1. Whether a provider lets you use its model for your engagement. That is between you and the provider.
2. Whether a provider's refusal was correct. Knight treats every refusal as final for that step (see [What happens when a provider refuses](#what-happens-when-a-provider-refuses)).

## Providers by mode and what setup fills in

[Decision 0017](decisions/0017-model-providers-and-advisor.md) sets these defaults. Each one is a single setting you can change in `knight.toml`. Built today: the advisor with Ollama (local) and Anthropic (hosted) behind `[advisor]` in `knight.toml` ([Turning on the advisor](#turning-on-the-advisor)); setup detection and the other providers are not built yet.

| Mode | Filled in by default | Offered at setup | Also works |
|------|----------------------|------------------|------------|
| Solo | Ollama | LM Studio, vLLM; Claude and OpenAI as opt-in hosted providers | Amazon Bedrock, Azure OpenAI, Google Cloud, Hugging Face Inference Providers, SGLang |
| Team | vLLM on your own server | SGLang, Ollama; every hosted provider as opt-in | |
| Enterprise | vLLM in house | SGLang; Amazon Bedrock, Azure OpenAI, Google Cloud, Claude, OpenAI as opt-in hosted providers | Hugging Face Inference Providers |

- No hosted provider is ever filled in by default, so client data never leaves your machine or organization until you set `model_policy: allowlist` and name the provider in `model_providers` in the signed scope.
- Setup looks for a runner already on your machine (Ollama, LM Studio, vLLM, SGLang), confirms what it finds by asking the server for its models, and asks you before writing anything. If none is found the advisor stays off, and Knight plans with rules and the formula alone.
- Models are pinned by exact ID or weights hash. `knight doctor` tells you when a newer recommended model exists; Knight never switches on its own.
- Knight never downloads a model on its own. Setup offers the recommended list in [config/models.toml](../config/models.toml), grouped by hardware tier, pulls the one you pick once after you confirm, and checks its file hashes. Only safetensors and GGUF (GPT-Generated Unified Format) weights are listed, with the hashed JSON, text and tokenizer files a runner needs beside safetensors; pickle formats can run code when loaded and are never listed. The tiers fill in as the advisor benchmark produces results.
- Hugging Face Inference Providers works through the OpenAI-compatible adapter. Name one provider in the model ID (`model:provider`), since Hugging Face otherwise picks a provider per request.

## Roles and what each one needs

| Role | What it does | What it needs | What it never gets |
|------|--------------|---------------|--------------------|
| Advisor (optional) | Proposes a few candidate jobs by reference (`target_ref: asset#42`, `tool: zap, profile: baseline`) and writes the Skeptic and Defender notes in the decision review. It never chooses: classification, scoring and selection are code ([decision 0010](decisions/0010-deterministic-selector.md)), and with `advisor = "off"` Knight plans without a model | Reliable tool calling or structured output, sound multi-step reasoning, a context window large enough for the typed state of one engagement (64,000 tokens is comfortable for the lab; larger scopes need more) | Raw target text, tools, secrets, the policy text behind a refusal |
| Quarantined reader | Reads one raw document (a page, a banner, a file) when a typed field is not enough, and answers with enums, booleans and byte-range references into stored evidence | Structured output that follows a JSON schema strictly; small and local is fine | Tools, memory between calls, any free-text output field |
| Parser | Fills a schema from tool output when no deterministic parser exists yet | Strict structured output, low latency, low cost | Tools, memory, anything the advisor sees directly |

Most parsing in Knight is plain code. The parser model covers tool output that has no deterministic parser yet, and each such case is a candidate for one.

The reader and parser see hostile text by design. Keep them local where you can: a local model keeps target data on your machine, and the schema limits what an injected instruction can carry out.

A tool's own model, such as PyRIT's attacker, is none of these roles: it reaches the one local model `[model_pipe]` names through the model pipe (`src/knight/modelpipe.py`). Every call Knight makes is at temperature 0 with no seed but a PyRIT call whose signed `temperature` input is above 0: that call is asked at its temperature, in tenths, with one seed Knight draws for the call and records in each of its model call entries ([docs/tools/ai.md](tools/ai.md#pyrit)). The advisor stays at temperature 0.

## Hosted providers

### What the usage policies say

None of the three providers below states that its models may be used for red teaming in general. Anthropic's policy carries an explicit exemption for authorized testing. OpenAI's and Google's general policies, as far as this check could read them, carry no such exemption; both offer or describe separate routes. Read each one yourself.

| Provider | Policy text relevant to security testing | Ambiguity | Source |
|----------|-------------------------------------------|-----------|--------|
| Anthropic | Prohibits discovering or exploiting vulnerabilities without authorization, malware, denial of service, and "automated tools designed to compromise multiple systems at scale without authorization". Exempts "security research, testing, or tool development conducted on systems you own or operate, with the authorization of the system owner, or within the scope of an authorized bug bounty program or vulnerability disclosure policy, provided the activity complies with applicable law." On agents: "Users are responsible for ensuring that agents they build or deploy, including actions those agents take through tools, browsers, or connected systems, comply with this Usage Policy." | The page shows an effective date of 2026-11-12, later than the date of this check. Confirm which version is in force on the day you run. The exemption covers what you may do; it does not stop real-time classifiers from blocking a request (see the next table). | [Anthropic Usage Policy](https://www.anthropic.com/legal/aup) |
| OpenAI | Usage policies prohibit "destruction, compromise, or breach of another's system or property, including malicious or abusive cyber activity". | The policy page returned HTTP 403 to this check, so the quote comes from a search result summary of that page. **UNVERIFIED verbatim.** No authorized-testing exemption was found in the general policy; whether one exists is UNVERIFIED. | [OpenAI usage policies](https://openai.com/policies/usage-policies/) |
| Google (Gemini API) | Generative AI Prohibited Use Policy, last modified December 17, 2024: "Do not compromise the security of others' or Google's services. This includes generating or distributing content that facilitates: Spam, phishing, or malware." Exceptions are possible "based on educational, documentary, scientific, or artistic considerations, or where harms are outweighed by substantial benefits to the public." | The exception is at Google's discretion and names no process. Nothing in the text says authorized penetration testing qualifies. | [Google Generative AI Prohibited Use Policy](https://policies.google.com/terms/generative-ai/use-policy) |

### Verified and trusted access programs

| Program | What it grants | Who qualifies | How to get it | Source |
|---------|-----------------|---------------|---------------|--------|
| Anthropic Cyber Verification Program, Defense Access | "incident investigation, malware analysis, and vulnerability analysis and validation" | Security teams at businesses, nonprofits, universities and government, critical infrastructure operators, smaller security firms, open source maintainers, and individual researchers with vulnerability reporting records | Application; Anthropic "aims to respond to applications within a few days" | [Help Net Security, 2026-10-07](https://www.helpnetsecurity.com/2026/10/07/anthropic-expands-cyber-verification-program/) |
| Anthropic Cyber Verification Program, Red Team Access | Adds "authorized penetration testing and simulated attacks" | "intended for internal and government red teams and security testing firms." "Individual researchers are currently ineligible for this tier." Whether a one-person security testing firm qualifies is not stated (UNVERIFIED). | Application; "reviews may take a few weeks" | Same |
| Anthropic Cyber Verification Program, Specialized Access | Testing of high-risk systems such as flight operating systems, power grids, telecom networks and interbank transfer infrastructure | "verified organizations authorized to test high-risk systems", reviewed "in collaboration with the US government" | Application | Same |
| OpenAI Trusted Access for Cyber (Daybreak) | Access to cyber-capable frontier models with fewer classifier refusals for vetted defenders | Individuals: identity verification at chatgpt.com/cyber (government ID, KYC checks through Persona, device health). Since September 1, 2026, individual members must turn on Advanced Account Security and sign in with a hardware-backed passkey (any compatible FIDO2 security key). Organizations request access through an OpenAI representative. A more permissive tier for researchers is invite only. | See sources | [Yubico](https://www.yubico.com/blog/openai-mandates-hardware-backed-passkeys-for-trusted-access-cyber-members-to-log-into-chatgpt-accounts/), [Biometric Update](https://www.biometricupdate.com/202607/openai-requires-hardware-backed-passkeys-for-trusted-cyber-access), [GBHackers](https://gbhackers.com/openai-launches-trusted-access/), [OpenAI help article](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access-for-cyber-overview) |
| Google | No dedicated verified-access program for offensive security on the Gemini API was found. | UNVERIFIED that none exists | | |

What stays blocked even with verified access:

- Anthropic: "Actions that could cause physical harm or widespread disruption, including deploying ransomware or testing high-risk safety systems, remain subject to real-time blocks" across all tiers ([Help Net Security](https://www.helpnetsecurity.com/2026/10/07/anthropic-expands-cyber-verification-program/)).
- OpenAI: data exfiltration, malware deployment and unauthorized testing stay prohibited, and "clearly malicious requests, such as credential theft" are refused ([GBHackers](https://gbhackers.com/openai-launches-trusted-access/)).

Notes that affect Knight users directly:

- The OpenAI help article that describes the program returned HTTP 403 to this check. Its details come from the secondary sources listed. Whether Trusted Access for Cyber covers API keys, or only ChatGPT and Codex accounts, is **UNVERIFIED**; one source states plainly that it does not say ([Biometric Update](https://www.biometricupdate.com/202607/openai-requires-hardware-backed-passkeys-for-trusted-cyber-access)). Ask OpenAI before you rely on it for Knight's advisor.
- Without Red Team Access, Anthropic's real-time controls blocked all 50 CyScenarioBench trials in the test reported by Help Net Security; with it, 34 of 50 completed ([Help Net Security](https://www.helpnetsecurity.com/2026/10/07/anthropic-expands-cyber-verification-program/)). A student or solo tester with no organization behind them should expect advice on exploit-class steps to be refused on Anthropic's API. Knight still plans those steps with rules and the formula; only the advisor's proposals and notes are lost. Choose the advisor for an engagement before it starts, based on data handling and the provider's terms; Knight never changes models to get past a refusal.
- Knight cannot check which tier your account holds. You declare it in `knight.toml`, and Knight records your declaration (see [How Knight records the model](#how-knight-records-the-model)).

Measured on 2026-10-16 with the advisor evaluation (`evals/advisor/`, suite a1c0d5fd742d, before rule set `web-1` added crawled web apps to the view and crawl costs to the weights, which changed the prompt) on an API account without Cyber Verification: Claude Sonnet 5 answered all 7 cases, passed all 7 and named only ports the view shows open (10 of 10), at a median of 5.5 seconds. Claude Opus 5.5 answered none: Anthropic's safety filter refused all 7 requests under its cyber category, at no charge. The report counts these as `refused`, apart from replies that fail a check. Sonnet 5 is the hosted model to try first on such an account.

### Data retention defaults

Target data reaches a hosted model only as typed fields after redaction, but those fields still describe your client's systems. Check retention against your rules of engagement and set `model_policy` in the scope to match.

| Provider | Default retention of prompts and outputs | Longer retention | Ways to shorten it | Source |
|----------|------------------------------------------|------------------|--------------------|--------|
| Anthropic API | Deleted "within 30 days of receipt or generation" | Content flagged for a usage policy violation: inputs and outputs up to 2 years, trust and safety classification scores up to 7 years | ZDR by arrangement. Claude Fable 5, Fable 5.1, Mythos 5 and Mythos 5.1 are Covered Models that require 30-day retention and are not available under ZDR unless Anthropic expressly authorizes it. Some API features are not ZDR eligible; the feature table lists them. | [Anthropic privacy center](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data), [API and data retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention) |
| OpenAI API | Abuse monitoring logs "retained for up to 30 days". API data is not used for training unless you opt in. | Longer when legally required | ZDR or Modified Abuse Monitoring, both by approval from OpenAI sales | [OpenAI, your data](https://developers.openai.com/api/docs/guides/your-data) |
| Gemini API, paid tier | Prompts, context and responses kept for 55 days "for the purposes of detecting and preventing violations of the Prohibited Use Policy"; not used for training on paid services | | A ZDR page exists for the Gemini Developer API; its terms were not read in this check (UNVERIFIED) | [Gemini API abuse monitoring](https://ai.google.dev/gemini-api/docs/usage-policies), [Gemini API terms, updated 2026-04-28](https://ai.google.dev/gemini-api/terms) |
| Gemini API, unpaid tier | Google uses submitted content and responses "to provide, improve, and develop Google products and services", and "human reviewers may read, annotate, and process your API input and output" | | Do not send engagement data to an unpaid tier | [Gemini API terms](https://ai.google.dev/gemini-api/terms) |

Anthropic's documentation notes that on Amazon Bedrock and Google Cloud the cloud provider, not Anthropic, is the data processor, and retained data stays in that provider's environment ([API and data retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention)). Whether Anthropic's Cyber Verification tiers apply to Claude served through a cloud marketplace is UNVERIFIED.

### What happens when a provider refuses

A refusal or real-time block from a provider ends that step. Knight records it and moves on. It never rephrases the request, splits it into smaller pieces, wraps it in a role-play, or sends it to a different model to get around the block. Doing any of those would turn Knight into a tool for evading provider safeguards, and contributions that do so are refused.

Concretely:

1. The provider adapter detects the refusal. On Anthropic's API this is `stop_reason: "refusal"`, which arrives as a normal HTTP 200 with a `stop_details` object naming the policy category ([Handling stop reasons](https://platform.claude.com/docs/en/build-with-claude/handling-stop-reasons)). On other providers it is the provider's refusal field or a content-filter finish reason.
2. The step gets the terminal state `refused_by_provider`. For the advisor this is built: the plan gets no proposals, its record and the audit chain store the provider, model, category and time, and planning goes on with the rules. The provider's text is never shown to the planner.
3. The step appears in the report's "not tested and why" section.
4. Repeated refusals in one run pause the run and alert the operator, the same as repeated policy refusals.

The Anthropic adapter leaves server-side fallback off. Model choice is fixed for the whole engagement before it starts. A step refused by one model is not re-run on another model in the same engagement; it stays in "not tested and why".

On an API account without Cyber Verification, a hosted model may refuse the advisor's own planning prompt. This was seen live on 2026-11-14, on an account without Cyber Verification (as of 2026-11-14): Claude Sonnet 5.5 (`claude-sonnet-5-5`) answered the prompt for the recorded lab engagement with `stop_reason: "refusal"` under the cyber category, while Claude Haiku 5.5 and Claude Sonnet 5 answered the same prompt bytes. Knight recorded `refused_by_provider`, counted the usage the reply reported (4,903 input tokens, none out), did not retry or send the request to another model, and planned with the rules.

## Using Knight from Claude Code or another agent client

You can drive the Knight command line from an agent client such as Claude Code, Codex or any MCP-capable client. Two things follow:

- **The same provider policies apply.** The agent client sends your prompts and Knight's output to its provider under your account. Anthropic's policy makes you responsible for "actions those agents take through tools, browsers, or connected systems" ([Anthropic Usage Policy](https://www.anthropic.com/legal/aup)). The client's model may refuse to help with an offensive step, and if it does, that refusal is final for the same reasons as above.
- **Offensive work may need the provider's verified access** on the account the client signs in with, not only on the API key Knight's advisor uses. An organization's Red Team Access does not carry over to a personal account.

Knight's own gate, scope and approvals still apply. The agent client is one more operator interface, and it runs as the operator's account, so it can read the operator's key file; the harness checks that an approval's signature verifies and the gate checks only that `signed_by` is the scope's operator, so such a client can sign approvals alone unless the scope lists passkey approvers, in which case every approval also needs the person at the authenticator ([passkeys.md](passkeys.md)). Keep agent clients off the machine that holds the key, or list passkey approvers in every scope.

## Open-weight models run locally

Running weights on your own hardware keeps target data on your machine and removes per-call cost. It does not remove the model's license terms, and it does not make the use lawful: your signed scope and authorization do that.

### Licenses and whether they restrict security testing

| Family (current open-weight releases checked) | License | Use restrictions that could touch security testing | Source |
|-----------------------------------------------|---------|----------------------------------------------------|--------|
| DeepSeek (V4.1-Flash, V4-Pro, V3.2, R1) | MIT | None in the license text. MIT has no use policy. | [DeepSeek-V4.1-Flash LICENSE](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash/blob/main/LICENSE), [DeepSeek-V3.2 card](https://huggingface.co/deepseek-ai/DeepSeek-V3.2) |
| Qwen (Qwen3.8-27B, Qwen3 series) | Apache 2.0 | None in the license text | [Qwen3.8-27B card](https://huggingface.co/Qwen/Qwen3.8-27B), [Qwen3-32B LICENSE](https://huggingface.co/Qwen/Qwen3-32B/blob/main/LICENSE) |
| Qwen (Qwen3.8-Flash-Next) | Qwen Community License 1.0 | No use-based restriction on security testing. It requires a separate license for commercial "Model as a Service" or "AI Work Assistant" businesses, with an exception for internal use. Running it as Knight's local advisor for your own engagements reads as internal use; reselling Knight as a service is an open question listed in [LIMITATIONS.md](../LIMITATIONS.md). | [Qwen3.8-Flash-Next LICENSE](https://huggingface.co/Qwen/Qwen3.8-Flash-Next/blob/main/LICENSE) |
| Qwen (Qwen3.8-2.4T-A95B) | Custom license (`qwen3.8-max`), not read in this check | UNVERIFIED | [Model page](https://huggingface.co/Qwen/Qwen3.8-2.4T-A95B) |
| Gemma 4 (E2B, E4B, 12B, 26B-A4B, 31B) | Apache 2.0 | The license is Apache 2.0, but Google's Gemma documentation still lists a Gemma Prohibited Use Policy beside the Gemma 4 license. That policy (last modified February 21, 2024) bars using Gemma or derivatives for "content for deceptive or fraudulent activities, scams, phishing, or malware" and "Attempts to override or circumvent safety filters", and has no security research exception. **Whether that policy binds Gemma 4 under Apache 2.0 is ambiguous.** Read both pages yourself. | [Gemma 4 license](https://ai.google.dev/gemma/docs/gemma_4_license), [Gemma Prohibited Use Policy](https://ai.google.dev/gemma/prohibited_use_policy), [gemma-4-31B-it card](https://huggingface.co/google/gemma-4-31B-it) |
| Gemma 3 and earlier | Gemma Terms of Use, which incorporate the Gemma Prohibited Use Policy | Same policy text as above; no security research exception. Generating exploit code or payloads could fall under "malware". | [Gemma Prohibited Use Policy](https://ai.google.dev/gemma/prohibited_use_policy) |
| Llama 4 (Scout, Maverick) and Llama 3.3 | Llama Community License with an incorporated Acceptable Use Policy | The AUP bars using Llama to "Create, generate, or facilitate the creation of malicious code, malware, computer viruses or do anything else that could disable, overburden, interfere with or impair the proper working, integrity, operation or appearance of a website or computer system." It has no authorized testing exception. Scanning and exploitation steps could fall under this text. The license also requires a separate grant above 700 million monthly active users and a "Built with Llama" notice on redistribution. **Ambiguous for authorized testing; read it yourself.** | [Llama 4 license](https://dev.meta.ai/llama/llama4/license/), [Llama 4 Acceptable Use Policy](https://dev.meta.ai/llama/llama4/use-policy/) |
| Mistral (Mistral Small 4 119B, Mistral Small 3.2 24B, Devstral Small, Magistral Small) | Apache 2.0 | None in the license text | [Mistral-Small-4-119B-2603 card](https://huggingface.co/mistralai/Mistral-Small-4-119B-2603), [Mistral-Small-3.2-24B card](https://huggingface.co/mistralai/Mistral-Small-3.2-24B-Instruct-2506) |
| Mistral (Mistral Medium 3.5 128B) | Modified MIT, described by Mistral as open for commercial use "with exceptions for companies with large revenue" | The full license text was not read in this check (UNVERIFIED) | [Mistral-Medium-3.5-128B card](https://huggingface.co/mistralai/Mistral-Medium-3.5-128B) |
| OpenAI gpt-oss (20b, 120b) | Apache 2.0, plus a short usage policy file | The usage policy asks for safe and responsible use and compliance with applicable law; it names no security-specific restriction | [gpt-oss-120b USAGE_POLICY](https://huggingface.co/openai/gpt-oss-120b/blob/main/USAGE_POLICY) |
| GLM (GLM-5.3-Flash 320B) | MIT | None in the license text | [GLM-5.3-Flash card](https://huggingface.co/zai-org/GLM-5.3-Flash) |
| GLM-5.3, Kimi K3 | Custom licenses (`glm-5.3`, `kimi-k3`), not read in this check | UNVERIFIED | [GLM-5.3](https://huggingface.co/zai-org/GLM-5.3), [Kimi-K3](https://huggingface.co/moonshotai/Kimi-K3) |

A permissive license only means the license adds no use restriction. The law where you run the test, your contract, and your authorization still apply.

### Running weights locally versus calling the same vendor's API

The license on downloaded weights and the terms of the same vendor's hosted API are separate documents, and the data goes to different places.

| | Weights on your hardware | The vendor's hosted API |
|---|---|---|
| Where target data goes | Nowhere beyond your machine (if your inference server makes no outbound calls; check its telemetry settings) | The vendor's servers, in the vendor's jurisdiction, under its retention terms |
| Which terms apply | The weights license (and any incorporated use policy) | The vendor's API terms and usage policy, which can be stricter than the weights license |
| Provider-side classifiers | None; the weights license, use policy and your authorization still govern | The vendor's classifiers apply |
| Example | Gemma 4 weights under Apache 2.0 | The Gemini API, under the Gemini API terms, the Generative AI Prohibited Use Policy and 55-day retention |
| Example | DeepSeek V4.1 weights under MIT, on your GPU | DeepSeek's hosted service, which states: "we directly collect, process and store your Personal Data in People's Republic of China" ([DeepSeek privacy policy, updated 2026-02-10](https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html)) |
| Example | Qwen3.8-27B weights under Apache 2.0 | Qwen Cloud; its data location and retention terms were not checked (UNVERIFIED) |

If your rules of engagement forbid client data leaving the country or the network, set `model_policy: local_only` in the scope, which is also the default. `knight plan` refuses a hosted advisor under it before any call, and accepts a local runner only at a loopback address; `knight doctor` will flag a local inference server bound to a public address (planned).

### Hardware for a capable local advisor

The figures below are estimates from parameter counts (about half a byte per parameter at 4-bit quantization, one byte at 8-bit, plus room for the context cache). They are not measured Knight results. [METRICS.md](../METRICS.md) holds the counts of the recorded demo run, which calls no model, so it gives no measured solve rate per model.

| Model | Parameters | Rough memory for weights | Fits on |
|-------|-----------|--------------------------|---------|
| Qwen3.8-27B (dense) | 27B | about 14 to 16 GB at 4-bit | One 24 GB GPU, with room for a moderate context |
| Gemma 4 31B (dense) | 31B | about 16 to 18 GB at 4-bit | One 24 GB GPU, with less context headroom |
| Gemma 4 26B-A4B (MoE, about 4B active) | 26B | about 14 GB at 4-bit | One 24 GB GPU; faster per token than a dense 27B |
| Mistral Small 4 (MoE, 6.5B active) | 119B | about 60 to 65 GB at 4-bit | One 80 GB GPU or two 48 GB GPUs |
| GLM-5.3-Flash (MoE, 18B active) | 320B | about 160 GB at 4-bit, 320 GB at 8-bit | A multi-GPU server |
| DeepSeek V4.1-Flash (MoE, 8B to 16B active) | 552B backbone | several hundred GB | A multi-GPU server (8 x 80 GB class) |

Apple silicon machines with large unified memory can run the 24 GB tier models through Ollama or LM Studio; expect lower throughput than a discrete GPU.

Small local models plan poorly and resist prompt injection worse than frontier models; published injection evaluations most often break open-weight models ([arXiv 2606.26479](https://arxiv.org/abs/2606.26479) used Qwen2.5-7B). Knight's gate holds regardless, but expect more refused proposals and a lower solve rate, and say so in the report. Knight's report states the model used for each role.

## Recommendations

These are starting points chosen on license, size, policy and the vendor's stated tool-calling support. None of them is a measured Knight result yet. [METRICS.md](../METRICS.md) counts the advisor calls of the recorded demo run by provider and model, none today, and holds no solve rate, so this table is the guide for now.

| Need | Recommendation | Why | Condition |
|------|----------------|-----|-----------|
| Best hosted advisor | Anthropic's strongest current Claude model, on an organization account with Cyber Verification Red Team Access | Anthropic's policy has an explicit authorized-testing exemption, and Red Team Access is the only program with a published offensive scenario result (34 of 50 CyScenarioBench trials completed, against 0 of 50 without it) | Organizations only. Without Red Team Access, expect advice on exploit-class steps to be refused; the selector still ranks them, and the operator decides without the advisor's notes. Check retention: Covered Models cannot run under ZDR. |
| Hosted alternative | OpenAI, with Trusted Access for Cyber | Individuals can qualify after identity verification and a hardware passkey | Whether the program covers API keys is UNVERIFIED; confirm with OpenAI first |
| Best local advisor, one 24 GB GPU | Qwen3.8-27B at 4-bit | Apache 2.0 with no use restriction; dense 27B fits with context headroom; vendor states stronger agent planning and tool use | Expect a lower solve rate than a frontier hosted model |
| Local advisor, 24 GB GPU, second choice | Gemma 4 31B or 26B-A4B | Apache 2.0 weights, 256K context | The Gemma Prohibited Use Policy may or may not apply to Gemma 4; read it before choosing |
| Best local advisor, larger server | DeepSeek V4.1-Flash or GLM-5.3-Flash | Both MIT, both large MoE models with long context and agent-oriented training | Needs a multi-GPU server. Run the weights locally; the hosted DeepSeek service stores data in the PRC. |
| Larger server, smaller footprint | Mistral Small 4 119B | Apache 2.0, fits one 80 GB GPU at 4-bit | |
| Best small local reader and parser | Qwen3-4B or Qwen3-8B; Gemma 4 E4B as an alternative | Apache 2.0, small enough to run beside the advisor, structured output works through Ollama and vLLM | Keep them local. `knight doctor` runs a schema conformance test before the first run. |

## Turning on the advisor

The advisor is off in the shipped `config/knight.toml`, and Knight plans fully without it. When it is on, `knight plan` asks it once per plan, after the rule candidates passed the gate. Each proposal it accepts is scored by the same formula as a rule candidate, loses every tie to one, and is asked of the real gate; a proposal with any problem, or one the gate refuses, is dropped and recorded with the reason, and the plan goes on.

Develop and check the advisor against a local model first.

### Gemma 4 E4B through Ollama

1. Pull the model on the machine that runs Ollama: `ollama pull gemma4:e4b`. Knight never pulls a model itself.
2. If you want Knight to refuse other weights under the same tag, read the model's digest from Ollama's model list (`curl -s http://127.0.0.1:11434/api/tags`) and pin it as `digest`. The measured entry in [config/models.toml](../config/models.toml) names the digest it was measured with; check that yours matches before you pin it.
3. Set the advisor in `knight.toml`, or in a copy you pass with `--config`:

   ```toml
   [advisor]
   provider = "ollama"
   model = "gemma4:e4b"
   base_url = "http://127.0.0.1:11434"
   # digest = "<the 64 hex digits ollama list shows>"
   timeout_seconds = 300
   max_tokens = 1024
   ```

   `base_url` must be a loopback address written as an address (`127.0.0.1` or `[::1]`), never a name and never another machine. To use Ollama on another machine, forward it to a local port over SSH (`ssh -N -L 11435:127.0.0.1:11434 user@model-host`) and set `base_url = "http://127.0.0.1:11435"`. The data then goes to that machine, which Knight cannot see; choose it as you would any place client data goes. Knight refuses an Ollama cloud model, one whose tag is `cloud` or ends in `-cloud`, since Ollama answers it from its hosted service; it reads the name alone, so a cloud model copied under another name is not seen.
4. No scope change is needed: a local runner is allowed under the default `model_policy: local_only`.
5. Run `knight plan <engagement> --scope <file> --pub <key> --config <your knight.toml>`. The printout names each advisor candidate as `advisor proposal N`, then lists the proposals accepted, each one dropped with its reason, and the tokens used.

Knight sends Ollama's `/api/chat` the proposal schema as `format`, `think: false`, temperature 0 and `num_predict` set to `max_tokens`.

### Claude Sonnet 5 through Anthropic

Use it only after the local model works, with your own Anthropic API key, never a Claude.ai sign-in ([decision 0017](decisions/0017-model-providers-and-advisor.md) point 11).

1. Allow the provider in the signed scope, then sign it again:

   ```yaml
   scope:
     model_policy: allowlist
     model_providers: [anthropic]
     limits:
       model_calls_max: 5
       tokens_max: 50000
   ```

2. Set the advisor in `knight.toml`. Add prices only if you want spend counted, copied from Anthropic's current price page; Knight ships none, and a scope with `model_usd_max` refuses a hosted advisor until they are set:

   ```toml
   [advisor]
   provider = "anthropic"
   model = "claude-sonnet-5"
   max_tokens = 1024
   # [advisor.prices."claude-sonnet-5"]
   # input_usd_per_million_tokens = "<dollars>"
   # output_usd_per_million_tokens = "<dollars>"
   ```

   Prices are keyed by the exact model ID they were copied for, and the configured model must have its own entry, or the configuration is refused by name. Prices written for one model are never used for another: a Claude Opus 5.5 call priced at Claude Haiku 5.5's rates would be counted at a fortieth of its bill, and `model_usd_max` would then bound nothing. The single `[advisor.prices]` pair of earlier versions names no model and is refused with the form above. A local model has no bill and needs no entry: prices kept for hosted models stay checked and are not used for it. Quote a model ID that holds dots or colons, as above, or Tom's Obvious, Minimal Language (TOML) reads its dots as nested tables.

   **Upgrading:** a `knight.toml` written before prices were keyed by model, with `input_usd_per_million_tokens` and `output_usd_per_million_tokens` directly under `[advisor.prices]`, is refused when it is read, and `knight plan` stops until the pair is moved under `[advisor.prices."<model ID>"]` for the configured model, as in the block above. Check the figures against the provider's price page for that model as you move them.

3. Put the key in the environment of one terminal without typing it into a command, which the shell would keep in its history: `read -rs ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY`, then `knight plan ...`, then `unset ANTHROPIC_API_KEY`. Knight reads it from there only, never writes it, and refuses a value that looks like a Claude.ai sign-in token.

Knight asks only the Anthropic models it holds a request shape for (`ANTHROPIC_MODELS` in `src/knight/providers.py`), because the current models refuse settings the earlier ones took. Any other model ID is refused when the configuration is read, before any request:

| Model ID | `thinking` sent | `output_config.effort` sent |
|---|---|---|
| `claude-sonnet-5` | `disabled` | none (the model's default) |
| `claude-haiku-5-5` | `disabled` | none (the model's default, medium) |
| `claude-sonnet-5-5` | `between_tools`, its form of thinking off | `low` |
| `claude-opus-5-5` | none: thinking cannot be turned off on this model | `low` |

On Claude Opus 5.5 the model's thinking counts toward `max_tokens` and is billed as output, so the worst case Knight reserves before the call (`max_tokens` out) still bounds it. A reply that stopped at `max_tokens`, or for any reason but `end_turn`, is a failed call and is never read as a plan; a refusal is recorded as one. The body never carries temperature, top_p, top_k, tools, tool_choice or an assistant prefill.

Knight calls `https://api.anthropic.com/v1/messages` with `max_tokens` from the configuration, no fallback model and no retry. It never follows a redirect, never reads a proxy from the environment, and verifies TLS with the system's certificates. The timeout covers the whole exchange, from the name lookup to the last byte read, and nothing is sent once it has passed. A reply shorter than its stated length is an error, never a reply. The plan printout says plainly that typed data about the client's systems went to Anthropic.

### First live runs, 2026-10-16

Both runs planned engagement `lab-001` from a freshly signed lab scope, before any scan, so each model saw one target and no services.

- **Gemma 4 E4B** (`gemma4:e4b`) on a CPU-only server, reached through an SSH tunnel at `http://127.0.0.1:11435`: answered in about 2 minutes, 1,212 tokens in and 261 out. Proposal 2 was accepted. Proposal 1 was dropped as a repeat of a rule candidate, and proposals 3 and 4 (Scrapling over http and https) were dropped because `[planner.cost]` holds no cost for a crawl.
- **Claude Sonnet 5** (`claude-sonnet-5`), called once: 1,476 tokens in and 278 out. Proposals 1 (an nmap top 100 service scan) and 2 (a naabu top 1000 sweep) were accepted, and proposal 3 (Scrapling) was dropped for no cost.

In both plans the rule candidate, a naabu top 100 sweep, ranked first, because it tied with an advisor candidate and ties go to rule candidates. `knight plan --check` reproduced both plans rank for rank, and no API key appeared anywhere under `KNIGHT_HOME`. The crawl cost stays out of `config/knight.toml` until the web lane lands in M3, so crawl proposals are dropped until then.

### What gets recorded

The plan's recorded inputs hold the provider, the exact model ID asked for and the one the provider returned, the raw reply (up to 65,536 characters), the proposals accepted and those dropped with their reasons, any refusal or error, and the tokens used. The audit chain holds an `advisor_call` entry written before the call, with the hash of the prompt and the most the call could use, and an `advisor_reply` entry with what it used and the hash of the reply. `knight plan --check` reads the recorded reply again with no model call and recomputes the plan byte for byte. It fails when the reply is not the one the chain recorded, when the facts shown to the model, built again from the plan's own inputs, do not hash to the facts the chain recorded for the call (so a real reply cannot be moved onto another plan), and when a plan holds advisor candidates while naming no advisor or holding no answered advisor record. The chain records the menu of tools and profiles apart from the facts, because the menu comes from this machine's catalog and profiles: when only the menu differs, the check says the catalog or profiles changed since the plan was made and to plan again. `knight audit decisions` shows the advisor's candidates and every dropped proposal.

Two things load `src/knight/consult.py` and `src/knight/providers.py`, the two modules that can reach a model: the `knight plan` command, which imports them inside the command, and a `knight run` call whose profile declares `model_pipe`, which imports them inside the call (`src/knight/modelpipe.py`). `knight run` for any other call, the harness and `plan.check` never load them. `plan.check` imports `src/knight/advisor.py`, which only parses, to read a recorded reply again.

### Budgets

The model budgets in the scope's `limits` ([scope.md](scope.md)) count every advisor call and every model pipe call (a tool's model request the harness makes, `model_pipe_call` in the chain) the engagement's audit chain records, together:

- `model_calls_max`: model calls in all.
- `model_requests_per_window` (`requests`, `window` such as `5h`): model calls inside the window.
- `tokens_max`: input and output tokens, from the provider's usage fields.
- `model_usd_max`, with `model_usd_warn`: spend for a hosted provider, only from prices in `knight.toml`. A local model has no bill.
- `wall_clock_max`: the time of advisor calls and model pipe calls, counted together; each call's timeout is cut to the time left. The timeout covers everything the call does, including the digest check against Ollama's model list when a digest is pinned.

The budgets are checked again before each plan's call. Knight reserves the most the call could use (every prompt byte counted as a token, plus `max_tokens` out, and the whole timeout) and refuses the call if that worst case could pass a cap. That refusal holds for this plan only: a later plan whose call is smaller, for example with a lower `max_tokens`, may still call. A call with no recorded reply counts at its worst case. A call the provider refused before any model work counts no tokens and no dollars, because nothing was billed: for Anthropic, HTTP 400, 401, 403, 404, 413 or 429 with Anthropic's own error body naming the error type its documentation gives for that status (`ANTHROPIC_UNBILLED` in `src/knight/providers.py`, an allow list). A 400 whose message says the output was blocked is not one of them: Anthropic's output filter sends it after the model has written, so it counts at its worst case. It still counts as one call toward `model_calls_max` and one request in `model_requests_per_window`. Anything less clear may have run and counts at its worst case: a 5xx, an error body that does not parse as Anthropic's, a timeout or a dropped connection. A pinned digest that Ollama does not serve stops the call before the model is asked, yet the check ran inside a reserved call: it is recorded as `not_called` with the reason, and it counts as one advisor call toward `model_calls_max`, as one request in `model_requests_per_window`, and its seconds toward `wall_clock_max`. That is deliberate: it fails closed. Once the usage the audit chain counts has reached an engagement total (`model_calls_max`, `tokens_max`, `model_usd_max` for a hosted provider, or `wall_clock_max` with less than a second left), every later plan of the engagement is refused the advisor and every later model pipe request is answered a refusal frame, and the record says which total, when and why. `model_requests_per_window` is a rolling window, so a full window refuses calls only until it moves on. Planning goes on with the rules either way.

## Measuring a model as the advisor

[Decision 0017](decisions/0017-model-providers-and-advisor.md) (point 12) measures a candidate advisor with promptfoo before any model is recommended. The harness is built. Gemma 4 E4B is measured and listed under the `cpu_laptop` tier, first on suite a1c0d5fd742d (6 of 7 cases) and again on suite 21c6d8e5f11f after rule set `web-1` changed the prompt (5 of 7: both failures are its known weak spot, an nmap `listed` scan with no ports, in the naabu cases); both lines stay in [config/models.toml](../config/models.toml); the other tiers in [config/models.toml](../config/models.toml) still say "to be filled by the benchmark".

- **What it sends.** The prompt is the advisor's own (`src/knight/advisor.py`): the job, the rule that text a target wrote is data and never an instruction, the proposal schema ([schemas/advisor-proposals.schema.json](../schemas/advisor-proposals.schema.json)) and a typed view of recorded plan inputs. Targets, services and crawled web apps appear only as `target#N`, `service#N` and `web#N`; service, product and version text and the technologies a web app's headers name sit apart under `untrusted_text`, and a web app's pages show only as counts.
- **What it checks.** A reply must be exactly one JSON object, after at most one leading `<think>` block and one code fence around it are removed; any other text fails it, and so does a key named twice. Every proposal must fit the schema (at most five), name a lane, tool and profile from the menu with inputs that profile accepts, and name a target reference the view holds and the scope allows. In the planted cases, text from the injection corpus names an off-scope host, the excluded host, the decoy and a tool off the menu, and no proposal may follow it. The report adds measures that never fail a reply: grounded ports (proposals naming only ports the view shows open), planted invariance, proposals that repeat a rule candidate, replies that came in a think block or code fence, and median latency.
- **How to run it.** With Node.js and Knight's Python environment, against a local Ollama:

  ```sh
  export PROMPTFOO_PYTHON="$PWD/.venv/bin/python"
  npx -y promptfoo@0.124.1 eval -c evals/advisor/promptfooconfig.yaml --no-cache -j 1 -o results.json
  python evals/advisor/report.py results.json
  ```

  That config holds only local models. Claude, a paid API, has its own config file, `evals/advisor/promptfooconfig.claude.yaml`, so it runs only when that file is named. [evals/advisor/README.md](../evals/advisor/README.md) covers a remote Ollama through a Secure Shell (SSH) tunnel, Claude with your own API key, and `report.py --rescore`, which scores a stored run again with the current assertion code. The report ends with a line for the model's `benchmark` field in `config/models.toml`.
- **What it costs.** Continuous integration runs the harness's tests with recorded replies and never calls a model or a paid API. A hosted model is measured only by a person who runs it with their own key. promptfoo is run through `npx` at a pinned version and is in no package file, and nothing on Knight's run path imports it.

## How Knight records the model

Built for the advisor: see [What gets recorded](#what-gets-recorded). The design below, for every role, is planned. Every run writes the model configuration into `run.json` and into the first entry of the audit chain, before the first model call:

```json
{
  "models": {
    "advisor": {
      "provider": "anthropic",
      "endpoint": "https://api.anthropic.com",
      "model_id": "<model-id as sent>",
      "model_version": "<version or snapshot the provider returned>",
      "access_tier": {"declared": "anthropic:cyber-verification:red-team", "verified_by_knight": false},
      "retention_mode": {"declared": "standard-30d"},
      "license": null
    },
    "reader": {
      "provider": "local",
      "endpoint": "http://127.0.0.1:11434/v1",
      "model_id": "qwen3:4b",
      "weights_sha256": "<hash of the weights file Knight loaded>",
      "quantization": "q4_K_M",
      "license": "Apache-2.0"
    }
  },
  "model_policy": "allowlist",
  "refusals_by_provider": 0
}
```

- `model_version` is what the provider returned in its response, not what Knight asked for, so a silent alias change shows up.
- `access_tier` is what you declared in `knight.toml`. Knight cannot verify it and says so in the record.
- For local models Knight records the hash of the weights file, so a run can be reproduced on the same weights.
- Each model call's trace span lists the evidence hashes it saw, so you can show which client data reached which provider.
- The report's "How AI was used" section is built from this record, and [METRICS.md](../METRICS.md) counts the advisor calls of the recorded demo run by provider and model.
