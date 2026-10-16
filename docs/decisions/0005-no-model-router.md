# 0005: Provider SDKs plus one OpenAI-compatible endpoint, no model router

Status: accepted, 2026-10-13. Amended 2026-10-16: the advisor's first adapters, Anthropic and Ollama, speak HTTP through the Python standard library, because Knight does not pin a provider SDK yet; Ollama is reached at its own chat endpoint, not the OpenAI-compatible one ([decision 0017, As built](0017-model-providers-and-advisor.md#as-built-2026-10-16)). No router is a dependency.

Acronyms: software development kit (SDK), application programming interface (API), continuous integration and continuous delivery (CI/CD), Python Package Index (PyPI), Coordinated Universal Time (UTC), continuous integration (CI).

## Context

Users choose a model per role ([models.md](../models.md)). Knight needs to reach Anthropic, OpenAI, Google and local servers such as Ollama, vLLM and LM Studio. A model router library such as LiteLLM offers one interface to all of them, and practitioners have asked for LiteLLM support (synthesis, conflict 1).

A model client sits on Knight's most sensitive path: it holds API keys and sees every prompt, which carries typed data about the client's systems.

In March 2026 the PyPI packages `litellm==1.82.7` and `litellm==1.82.8` were published with malicious code. They were live on March 24, 2026 from 10:39 UTC for about 40 minutes before PyPI quarantined them. Version 1.82.8 added a `.pth` file that runs at interpreter start. LiteLLM states it believes the compromise came from the Trivy dependency in its CI/CD security scanning workflow; users of the official proxy Docker image, which pins dependencies, were not affected ([LiteLLM security update](https://docs.litellm.ai/blog/security-update-march-2026), [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/)). LiteLLM has since shipped clean releases from a rebuilt pipeline; the concern is the size of the trusted base, and the incident is cited as an example of that risk.

## Decision

Knight talks to models through:

1. The official SDK of each supported hosted provider (Anthropic, OpenAI, Google), each behind a small Knight adapter that normalizes structured output, refusal detection and usage accounting.
2. One generic OpenAI-compatible adapter with a configurable base URL. It covers Ollama, vLLM, LM Studio and most gateways.

No third-party model router is a dependency. A user who wants a gateway, LiteLLM included, runs it themselves and points the OpenAI-compatible base URL at it. Their gateway is then their supply chain, outside Knight's.

## Alternatives considered

**LiteLLM as a library dependency.** Why not: it would put a very broad package, which imports clients for many providers Knight does not use, into the process that holds every API key and sees every prompt. The March 2026 incident showed what a compromise at that point does: code that runs at interpreter start in every process that installs it. Pinning by hash protects against a later bad release but not against the size of what Knight has to review on every upgrade.

**LiteLLM proxy as a bundled service.** Why not: it adds a service, a database and a configuration surface to solo mode, and Knight's adapters would still need to detect refusals per provider, since a proxy's normalized error does not always preserve the provider's refusal category.

**Only the OpenAI-compatible endpoint, no provider SDKs.** Why not: provider-specific behavior that Knight depends on (Anthropic's `refusal` stop reason and `stop_details`, retention and fallback settings, usage fields) is not always carried through compatibility layers.

## Consequences

- Knight maintains three provider adapters and one generic one. Each has contract tests against recorded responses, including refusals.
- Adding a provider means adding an adapter, reviewed like any other code on the trusted path.
- Users get gateway features (central keys, spend dashboards) by running their own gateway behind the generic adapter.
- `knight doctor` reports which adapter each role uses and whether refusal detection is supported for it.
