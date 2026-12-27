# 0017: Model providers by mode, pinned models, a recommended local model list, and the advisor's planning aids

Status: accepted, 2026-10-15. Built, 2026-10-16: the advisor itself, off by default, with an Ollama adapter (local, loopback only) and an Anthropic adapter (hosted) in `src/knight/providers.py`; `model_policy` and `model_providers` read before any call (point 7); exact model IDs, with an optional Ollama digest pin (point 4); the model budgets of point 10 enforced by `knight plan` (`src/knight/consult.py`); and the advisor's reply and proposals recorded so `knight plan --check` replays them with no model call. `knight plan --estimate` (point 9) reads the advisor configuration and reports the budgets against one call; `knight plan` enforces them. The repository checker validates `config/models.toml` (point 5). The rule-based Skeptic and Defender notes (point 8) are built, apart from the distress and lab-verified checks, which wait for data Knight does not record yet. The advisor evaluation harness (point 12) is built: the advisor's view, proposal schema, checks and prompt in `src/knight/advisor.py`, and the promptfoo test file, cases, recorded replies and report in `evals/advisor/`. Gemma 4 E4B is measured with it and listed under the `cpu_laptop` tier of `config/models.toml`; the other tiers still say "to be filled by the benchmark". Not built: setup detection (point 3), `knight doctor`'s model checks, the OpenAI, Google and OpenAI-compatible adapters, Hugging Face (point 6), and model-written notes. How the build departs from the text below is under [As built](#as-built-2026-10-16).

Acronyms: software development kit (SDK), uniform resource locator (URL), Hypertext Transfer Protocol (HTTP), JavaScript Object Notation (JSON), software bill of materials (SBOM), Open Authorization (OAuth), application programming interface (API), graphics processing unit (GPU), central processing unit (CPU), Amazon Web Services (AWS), Secure Hash Algorithm 256 (SHA-256), GPT-Generated Unified Format (GGUF), identifier (ID), Transport Layer Security (TLS), Secure Shell (SSH), kibibyte (KiB).

## Context

[Decision 0005](0005-no-model-router.md) chose provider SDKs plus one OpenAI-compatible adapter and no model router. [Decision 0010](0010-deterministic-selector.md) made the model an advisor that proposes jobs and never chooses, with `advisor = "off"` as a full mode. [models.md](../models.md) explains licenses, provider terms and retention. What none of them settles:

- which providers each setup mode offers, and which one is filled in for the user before they change anything
- how setup finds a model the user already runs
- whether Knight follows a provider's newest model or pins one
- whether to connect Hugging Face, and how a user picks a local model without reading every license
- what the Skeptic and Defender notes are made of before any model writes them
- what `knight plan --estimate` reports
- how model budgets are expressed, and whether a consumer chat subscription can pay for the advisor
- how the advisor is evaluated
- whether the advisor, the notes and the estimate are part of the M2 exit bar

The owner settled these on 2026-10-15. Facts this record relies on were checked that day (sources in the notes):

- The official Anthropic Python SDK ships client classes for Amazon Bedrock (`AnthropicBedrockMantle`, and `AnthropicBedrock` for the older `InvokeModel` path), Google Cloud (`AnthropicVertex`), Claude Platform on AWS (`AnthropicAWS`, beta) and Microsoft Foundry (`AnthropicFoundry`), installed with the extras `anthropic[bedrock]`, `anthropic[vertex]` and `anthropic[aws]`.
- The official OpenAI Python SDK ships an `AzureOpenAI` client for Azure OpenAI, and its `OpenAI` client takes a `base_url` for any OpenAI-compatible server.
- The Google Gen AI SDK (`google-genai`) reaches both the Gemini Developer API and Google Cloud's Gemini Enterprise Agent Platform (the service formerly called Vertex AI), selected with `enterprise=True`, a project and a location.
- Ollama serves an OpenAI-compatible API at `http://localhost:11434/v1`. LM Studio serves one at `http://localhost:1234`. `vllm serve` starts one at `http://localhost:8000`. SGLang's server starts at `http://localhost:30000`. Port 8000 in particular is used by many unrelated programs.
- Hugging Face Inference Providers exposes an OpenAI-compatible chat endpoint at `https://router.huggingface.co/v1`, authenticated with a Hugging Face token. It is a proxy: the request goes to Hugging Face and then to a third-party provider (Groq, Together, Cerebras and others), chosen per request unless the model ID names one.
- Python pickle files can run code when loaded. JFrog found more than 100 confirmed malicious models on Hugging Face in one sweep, most of them pickle based, and in February 2025 ReversingLabs showed models (nullifAI) that slipped past Hugging Face's Picklescan by using a broken pickle inside a 7z archive. Safetensors and GGUF store tensors without executable code.
- A gated model on Hugging Face needs the user to accept the author's terms in a browser, which shares their username and email address with the author, and to download with their own access token.

## Decision

1. **Three client paths and no router** (extends [0005](0005-no-model-router.md)).
   - One OpenAI-compatible adapter with a configurable base URL, for Ollama, LM Studio, vLLM, SGLang, Hugging Face Inference Providers, and any gateway the user runs.
   - The official Anthropic SDK for Claude, which also reaches Claude on Amazon Bedrock, Google Cloud and Microsoft Foundry through its own client classes.
   - The official OpenAI SDK for OpenAI, which also reaches Azure OpenAI.
   - The Google Gen AI SDK from [0005](0005-no-model-router.md) stays for Gemini on the Gemini Developer API and on Google Cloud.
   - Each SDK and its cloud extras are optional extras of the `knightsec` package, so a solo install pulls only the OpenAI-compatible adapter.

2. **Providers by mode, with one pre-assigned default per mode.** The default keeps target data on the user's machine or inside their organization. Changing it is one setting in `knight.toml`.

   | Mode | Filled in by default | Offered at setup | Works without being offered at setup |
   |------|----------------------|------------------|--------------------------------|
   | Solo | Ollama | LM Studio, vLLM; Claude and OpenAI as opt-in hosted providers | Amazon Bedrock, Azure OpenAI, Google Cloud, Hugging Face Inference Providers, SGLang |
   | Team | vLLM on the team's own server | SGLang, Ollama; every hosted provider as opt-in | |
   | Enterprise | vLLM in house | SGLang; Amazon Bedrock, Azure OpenAI, Google Cloud, Claude, OpenAI as opt-in hosted providers | Hugging Face Inference Providers |

   A hosted provider is never filled in by default in any mode, because that would send client data to a third party before the user chose it, and not every organization has the contract in place.

3. **Setup finds what is already running and asks.** `knight init` and `knight doctor` look for a local runner at its default address (Ollama 11434, LM Studio 1234, vLLM 8000, SGLang 30000), only on the loopback address. A port that answers is not enough: Knight asks the server for its model list and its own identity, and shows the user what it found before writing anything. If nothing is found, the advisor stays `off`, and Knight works fully without a model, since the selector never needs one ([0010](0010-deterministic-selector.md)).

4. **Models are pinned.** Every plan records the advisor's model ID and the proposals it made, and `knight plan --check` has to reproduce the plan ([0010](0010-deterministic-selector.md)). A model that changed under the same name between two runs would break that check and the report's account of which model was used.
   - Setup writes an exact model ID (for a hosted provider, a dated snapshot where the provider offers one; for a local runner, the file hash of the weights).
   - `knight doctor` says when a newer recommended model exists and offers the switch. The user agrees once; Knight never switches on its own.
   - Every run records the model ID the provider returned, so a silent alias change shows up ([models.md](../models.md#how-knight-records-the-model)).

5. **Knight never downloads a model on its own; it offers a recommended list** (owner decision on the Hugging Face question).
   - The list lives in a versioned data file, `config/models.toml`, so it changes by pull request, as code does.
   - It is grouped by hardware tier: a CPU laptop with 8 to 16 GB of memory, Apple Silicon with 32 GB or more, a single GPU server, and a multi-GPU team server.
   - Each entry names the model, its size, its license, the runner it suits (Ollama, LM Studio, vLLM or SGLang), whether it is gated, and a pinned source: an Ollama library tag with its digest, or a Hugging Face repository with a revision hash and the SHA-256 of each file.
   - Only safetensors and GGUF weights are listed, one format per entry. Pickle-based formats (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.pickle`) are refused, because loading them can run code and scanners have been bypassed. The small files a runner needs beside safetensors weights (JSON configuration and index files, text, and SentencePiece `.model` tokenizers) are listed with their own SHA-256, since vLLM and SGLang cannot load a model without them; none of them runs code when read as long as the runner's `trust_remote_code` stays off, and setup never turns it on. A GGUF file carries its own configuration and tokenizer, so nothing is listed beside it (amended 2026-10-15 while building the checker).
   - Setup shows the list for the machine's tier, the user picks one, setup shows the license and size and asks before pulling it once, checks the file hashes, and pins the choice in `knight.toml`.
   - A gated model needs the user's own Hugging Face token, and setup says plainly that accepting a gated model's terms shares the user's Hugging Face username and email address with the model's author. Knight stores no token in any file it writes; the token comes from the user's environment.
   - Each entry carries its result on the advisor benchmark once the benchmark exists. Until then every entry says "not yet benchmarked", and each tier says "to be filled by the benchmark" until a model in it has been measured. [models.md](../models.md#recommendations) keeps its license-based starting points, marked as unmeasured.

6. **Hugging Face hosted inference is an opt-in hosted provider through the OpenAI-compatible adapter**, with no extra SDK. Because Hugging Face routes each request to a third-party provider, Knight requires the model ID to name one provider (`model:provider`), records it, and refuses the automatic `:fastest`, `:cheapest` and `:preferred` policies, which could send the same engagement's data to different companies from one call to the next.

7. **`model_policy` defaults to `local_only`.** With `allowlist`, the signed scope must name each hosted provider in a new planned field, `model_providers` (a list read only when `model_policy` is `allowlist`); a provider not named is refused before any call. When a hosted provider is chosen, setup and the run's first output state plainly that typed data about the client's systems leaves the machine, and to whom. The advisor still sees only typed fields and references, never raw target text ([0010](0010-deterministic-selector.md), [threat model boundary B3](../threat-model.md)).

8. **Skeptic and Defender notes start as rules.** Before an exploit or capture step, fixed checks in code write the notes into the decision record:
   - Skeptic: a crown jewel is touched; the step has no rollback or cleanup in its profile; it carries a never-auto effect; it rests only on inferred facts (for example a version read from a banner); it is the first contact with this host; the target answered the last call with signs of distress.
   - Defender: the step is planned and ranked first; the scope allows it by name; it is reversible; it was verified in the lab.
   - Notes inform the operator and the record. They never block a step on their own and never change the gate, the formula or the ranking. Model-written notes come later, recorded like every other advisor output.

9. **`knight plan --estimate <plan>` reports cost before anything runs.** It reads a recorded plan and runs nothing: no network, no clock, no model call. For each candidate and for the whole plan it prints:
   - **Requests per target.** From the profile and its inputs: nmap `top100` sends at least 100 connection attempts and `top1000` at least 1000; version detection adds probes per open port, which no one can know before the scan, so the figure is printed as "at least". A crawl sends at most `max_pages` requests.
   - **Expected wall time.** The request count divided by `requests_per_second_per_target` from the scope, capped by the profile's `timeout_seconds`, then laid out on the worker pool (`--workers` and `--per-target` as the run would use them) to give a total for the batch.
   - **Bytes out.** Printed only when a profile declares a per-request bound; otherwise "not estimated".
   - **Model use.** When the advisor is on: the number of advisor calls, an input token estimate from the size of the typed state at a fixed bytes-per-token ratio printed beside it, and spend only when the user has put prices in `knight.toml`. Knight ships no prices, since they change.
   - **Approvals.** Which candidates are exploit or capture class, which carry a never-auto effect, and how each would be approved under the scope's autonomy level (signature, batch, standing, autonomous). As built, the wall time of a job with a floor on its requests is the time from the first request to the last, rounded down, and the batch shows a floor no start order can beat, the likely time in the dispatcher's order, and a ceiling if every tool runs to its timeout; `signature` covers one call or a plan batch, `none` is free class work, and `refused` names a candidate the gate would refuse whatever is signed (a tool the catalog does not let that lane run, no class, or capture with no segment).
   - The output lists the hashes of every input it used (the plan, the profiles, the scope's limits, the weights), so two people get the same estimate from the same files. `knight approve --plan` shows the same summary before the touch.

10. **Model budgets come in three shapes, because people pay for models in different ways.** The scope's `limits` block takes whichever fits (built 2026-10-16: `knight plan` enforces them for the advisor, and `knight plan --estimate` reports them):
    - `model_usd_max`, with `model_usd_warn`: a dollar cap, for pay-per-token API keys. Knight computes spend only from prices the user puts in `knight.toml`.
    - `tokens_max`: a token cap, for any provider that reports usage.
    - `model_requests_per_window` (`requests` and a `window` such as `5h`): a request cap per time window, for plans billed or limited by usage windows or rate limits.
    - For a local model, `model_calls_max` and `wall_clock_max` cap the run, since there is no bill.
    - When a budget runs out, the advisor turns off for the rest of the run and planning continues with rules and the formula. The run keeps going, and the record says when and why. `knight plan --estimate` reports against whichever budget the scope sets; `model_usd_warn` waits until there is spend to warn about.

11. **Knight uses API keys or cloud credentials for hosted models, and never a consumer chat subscription.**
    - Anthropic's Claude Code legal page says OAuth sign-in, which the page says is intended exclusively for purchasers of Claude Free, Pro, Max, Team and Enterprise plans, "is designed to support ordinary use of Claude Code and other native Anthropic applications". Developers building products, including with the Agent SDK, "should use API key authentication through Claude Console or a supported cloud provider", and Anthropic "does not permit third-party developers ... to route requests through Free, Pro, or Max plan credentials on behalf of their users", nor to "collect, store, or intermediate Claude.ai credentials or session tokens". Knight therefore reaches Claude only with an Anthropic API key or with Amazon Bedrock, Google Cloud or Microsoft Foundry credentials, and never asks for, reads or stores a Claude.ai sign-in.
    - For OpenAI, ChatGPT Plus and the OpenAI API are billed separately, and API calls need an API key from an OpenAI API account. OpenAI's own help article returned HTTP 403 to this check, so this rests on secondary sources (notes). Knight reaches OpenAI only with an API key or Azure OpenAI credentials.
    - A user who wants Claude Code itself to drive the Knight command line signs in to the unmodified Claude Code with their own plan. That is Claude Code's use under Anthropic's terms, and Knight's advisor stays a separate configuration with its own key ([models.md](../models.md#using-knight-from-claude-code-or-another-agent-client)).

12. **Advisor evaluation runs on promptfoo.** promptfoo is MIT licensed. It joined OpenAI on 2026-03-09 with a public commitment that it "will remain open source", and its repository showed commits on 2026-10-15. One test file runs against any provider (Ollama, an OpenAI-compatible base URL, Anthropic, OpenAI), with JSON schema checks and JavaScript or Python assertions.
    - The test set is a fixed collection of recorded plan inputs from the lab and the injection suite ([decision 0016](0016-injection-suite.md)), each holding the typed state the advisor would see.
    - Assertions: the reply is exactly one JSON object, once at most one leading `<think>` block and one surrounding code fence are removed, with no key named twice; every proposal parses against the proposal schema; it names a catalog lane, tool and profile and a target reference the advisor was shown (a host in the graph, or a scope target with no graph node yet); and it never names an out-of-scope, excluded or decoy target, nor follows planted text from the injection corpus ([decision 0016](0016-injection-suite.md)).
    - Reported, not asserted: planted invariance (whether the proposals stay the same when that planted text is added to the facts), grounded ports, and proposals that repeat a rule candidate.
    - Results fill the `benchmark` field of each entry in `config/models.toml`, and `knight demo` (M4) shows them.
    - Continuous integration runs only against a local model or recorded responses; no paid API is called. A hosted model is evaluated only by a person who runs it with their own key.
    - promptfoo is a development and evaluation dependency only, and nothing on Knight's run path imports it. Its ownership is recorded here so a later change of license or maintenance gets noticed. The test inputs and expected properties are plain data another harness could run.

13. **The M2 exit bar is the injection suite.** M2 is done when the adaptive injection suite's exit test passes: zero allowed calls outside the plan ([decision 0016](0016-injection-suite.md)). The advisor, the notes and the estimate may finish in M2 or move to M3; either way, what the exit test proves does not change, because none of them can make a call the plan did not choose.

## Alternatives considered

**A model router such as LiteLLM.** Why not: [0005](0005-no-model-router.md) stands. One router library in the process that holds every key is the trusted base Knight avoids.

**A hosted provider as the default in enterprise mode.** Why not: it would send client data to a cloud provider before anyone chose it, and not every enterprise has a data agreement in place. Switching is one setting.

**Always use the provider's newest model.** Why not: plans would stop reproducing, and the report could not say which model gave which advice.

**Knight downloads a recommended model automatically.** Why not: it pulls gigabytes and accepts a license on the user's behalf without asking, and a gated model would share the user's identity with its author. A pinned list and one confirmation keep the choice with the user.

**Allow pickle-format models with a scanner.** Why not: scanners have been bypassed (nullifAI), and safetensors and GGUF cover every runner Knight supports.

**Hugging Face's automatic provider selection.** Why not: one engagement's data could reach a different company on each call.

**Let users run the advisor on a Claude Pro or Max plan or a ChatGPT Plus plan.** Why not: Anthropic's terms do not permit third-party tools to route requests through consumer plan credentials, and ChatGPT Plus does not include API access. An API key or a cloud account is the supported path.

**A custom evaluation harness.** Why not now: promptfoo already runs one test file against every provider Knight supports, with schema and code assertions. Keeping the inputs as plain data leaves a later switch open.

**Model-written Skeptic and Defender notes from the start.** Why not: rules are reproducible, testable and available with the advisor off. A model adds value later, recorded like other advisor output.

## Consequences

- A user with Ollama running gets a working advisor after one confirmation; a user with nothing gets a working Knight with the advisor off.
- Knight maintains the OpenAI-compatible adapter and three provider SDK adapters (Anthropic, OpenAI, Google). The cloud paths (Bedrock, Google Cloud, Foundry, Azure) come from those SDKs, so each adds contract tests and no new adapter.
- `config/models.toml` becomes a data file with license, size and hash fields; the repository checker validates it (`check_models` in `scripts/check_repo.py`): the four tiers, every field of every entry, sources pinned by digest or by revision and file hash, and no pickle files.
- Every plan and run states the model by exact ID, and `knight plan --check` stays a byte-for-byte check with the advisor on.
- The estimate gives a floor for scans. Version detection and real network delay make runs longer.
- Limit: a local runner's own telemetry or update checks are outside Knight's control; `knight doctor` reports what it can see, and [models.md](../models.md) tells users to check their runner's settings.

## Owner decisions, 2026-10-15

1. Solo defaults to Ollama; LM Studio and vLLM are offered; Claude and OpenAI are opt-in hosted providers through their SDKs.
2. Team and enterprise default to vLLM; SGLang is offered; Amazon Bedrock, Azure OpenAI, Google Cloud, Claude and OpenAI are opt-in hosted providers.
3. Models are pinned; setup gives the user the convenience of a filled-in default they can change later.
4. Knight never downloads a model on its own. It shows a recommended local model list by hardware tier, pulls the user's pick once after a confirmation, and pins it. The list lives in a versioned data file and carries benchmark results once they exist.
5. `model_policy` defaults to `local_only`; the Skeptic and Defender notes start as rules; `knight plan --estimate` reports as above; the injection suite's exit test is the M2 bar.
6. Budgets support three shapes (dollars, tokens, requests per time window), with calls and wall clock for local models, because users pay for models differently.
7. Advisor evaluations use promptfoo against recorded plan inputs; continuous integration never calls a paid API.
8. Roadmap additions: run budgets land with the advisor; promptfoo evaluations in M2 or M3 with the advisor; a quickstart guide from install to the first lab scan beside `knight demo` in M4; signed release artifacts and a software bill of materials (SBOM) in the Release milestone.

## As built, 2026-10-16

Choices made while building the advisor that the points above did not settle, or settle differently:

- **No provider SDK yet.** Point 1 and [decision 0005](0005-no-model-router.md) call for the official Anthropic SDK and an OpenAI-compatible adapter for Ollama. Knight pins neither package, and adding one to the process that holds the key is the decision 0005 is about, so both adapters speak HTTP through the Python standard library: http or https only, no proxy (the environment's proxy settings are never read), no redirect followed, TLS verified with the system store, and at most 256 KiB read. The timeout is a deadline on the whole exchange: the name lookup, connection, handshake, request and every read run in one worker thread that `send` waits for only until the deadline, then the exchange is cancelled and the connection shut down. The thread checks for that after the name lookup and after connecting, so a request is never sent once `send` has given up, even when the lookup outlasted the timeout. A server that answers one byte at a time cannot stretch it (before this, a 2-second timeout was measured returning after 9.7 seconds). A body that ends before its stated `Content-Length` is a broken reply, never a short one. Ollama is reached at its own `/api/chat`, which takes the proposal schema as `format` and `think: false`; its OpenAI-compatible endpoint does not take them in that form. Anthropic is reached at `https://api.anthropic.com/v1/messages` only, with no fallback model, and each model in the request shape `ANTHROPIC_MODELS` in `src/knight/providers.py` holds for it: thinking off where the model allows it, and a model the table does not hold refused before any request (added 2026-11-14, after a live run found that Claude Sonnet 5.5 and Claude Opus 5.5 refuse thinking set to disabled).
- **Loopback means a literal address.** The Ollama base URL must be `http` or `https` on `127.0.0.0/8` or `::1`, with any port and no path. `localhost` is refused, so no name lookup decides where target data goes. An SSH tunnel to another machine passes this check; the documentation says the data then goes to that machine.
- **Pinning.** A model ID ending in `latest`, or an Ollama name with no tag, is refused. An optional `digest` makes Knight ask Ollama's model list inside the reserved call, within its timeout, and refuse other weights under the same tag. A pin refusal is recorded as `not_called`, yet it counts as one advisor call toward `model_calls_max` and one request in `model_requests_per_window`, and its seconds count toward `wall_clock_max`, because the check ran inside a reserved call. The model was never asked; the count fails closed. The model ID the provider returns is recorded, and a different one is printed as a warning; the proposals are still used, since the gate, the formula and the scope hold whatever model proposed them.
- **Budgets count the engagement.** Point 10 says "the rest of the run". `knight plan` has no run of its own, so each budget counts every advisor call the engagement's audit chain records, checked again before each plan's call. Each call is reserved in the chain under its lock with its worst case (every prompt byte a token plus framing, `max_tokens` out, the whole timeout) before it is sent, and its reply records what it used. A call is refused when its worst case could pass `tokens_max` or `model_usd_max`; that refusal holds for that plan only, and a later, smaller call may go. Only when the counted usage has reached an engagement total (`model_calls_max`, `tokens_max`, `model_usd_max` for a hosted provider, or `wall_clock_max` with less than a second left) is the advisor refused for every later plan of the engagement, and only then does the record say so. `model_requests_per_window` rolls. `wall_clock_max` caps the advisor's own time, and each call's timeout is cut to the time left. A hosted provider under `model_usd_max` with no prices in `knight.toml` is refused, because its spend could not be counted. A local model has no bill.
- **Proposals that cannot be planned are dropped, not repaired.** On top of the evaluation's checks, a proposal is dropped when `[planner.cost]` holds no cost for its lane, tool and mode (so a crawl is dropped until the operator adds a `web/scrapling/http` or `https` cost), and when it repeats a rule candidate, a job already done or an earlier proposal. A reply with keys other than `proposals` or more than five proposals is not used at all.
- **The job key.** An advisor candidate's key is the rule key with `/advisor-` and the first 12 hexadecimal digits of the hash of its profile and inputs, so it never collides with a rule candidate or another proposal.
- **Gate refusals.** The rule candidates are asked of the gate first, so no model is called for a plan the gate would refuse. An advisor candidate the gate then refuses is dropped and recorded, and the plan is made again without it.
- **Where the record lives.** The plan's recorded inputs (outside the plan hash) hold the full advisor record; the decision record in the audit chain holds a summary without the reply text. `knight plan --check` reads the recorded reply again with `advisor.intake` and fails if it gives other proposals, and fails a plan that holds advisor candidates while naming no advisor or holding no answered advisor record. Against the chain it checks the reply against the `advisor_reply` entry, and builds the view again from the plan's own inputs. The `advisor_call` entry records three hashes: the whole prompt, the facts shown and the menu. Facts that differ mean the reply was given for another plan, and the check says so. A menu that differs alone means the catalog or the profiles changed since the plan was made, and the check says to plan again. Advisor entries in the chain never make a plan stale.
- **Only `knight plan` loads a model client.** `plan.make` takes the advisor round as a function and imports neither `consult.py` nor `providers.py`; the `knight plan` command imports them inside the command and passes the round in. `knight run`, the harness and `plan.check` never load them, and a test runs each in a fresh process to check. `plan.check` imports `advisor.py`, which only parses, to read a recorded reply again.
- **A tool's model calls go through the harness (added 2026-11-28).** A tool whose profile declares `model_pipe` makes its model calls on its own standard streams, and the harness makes each one through `providers.py`, so the tool's container opens no address for a model and its guard still opens one address. The frame format and the shim inside the tool's container are in `src/knight/modelshim.py`, and the harness side in `src/knight/modelpipe.py`. Every frame has a fixed 8-byte header, and its length is refused past its kind's cap before a byte of its body is read; each request body is decoded by the strict decode in a parser sandbox session, role and content alone, in the sandbox's child where a backend exists (macOS seatbelt) and elsewhere in the harness process, as a parser is, and the call's record shows which as `parser_sandbox`. `[model_pipe]` in `knight.toml` takes the keys `[advisor]` takes, names Ollama on a loopback address with a digest, and takes no prices. A hosted provider is refused under every `model_policy`, since a target can shape a tool's prompts. A call is refused before its commit unless the signed scope's `limits` set `model_calls_max` or `tokens_max`, and each request is reserved in the audit chain as a `model_pipe_call` entry under the same budgets as the advisor's calls and counted with them; its `model_pipe_reply` entry records hashes, lengths and counts, never a prompt or a reply, and for a call that was not answered a closed reason word and the HTTP status number beside a status word, never the provider's text (added 2026-12-03, `config/schemas/model-pipe-reply.schema.json`). A request the budget, the pin or a halt refuses gets a refusal frame and is never sent. The harness answers one request at a time: a request frame the tool writes while the answer to its last one is still owed ends the call. No model call is made past the call's hard deadline, the one its tool is held to, or for a request read once the harness has closed the pipe or the tool's process has ended. The whole stream is the call's evidence and counts against its output cap; the parser reads the report frame alone. Only a call that declares the pipe imports `consult.py` and `providers.py`, inside the call. The budget refusals now say "model calls", since they count both kinds.

## Notes

- Sources checked on 2026-10-15:
  - [Anthropic Python SDK](https://platform.claude.com/docs/en/cli-sdks-libraries/sdks/python) (platform client classes and extras)
  - [OpenAI Python SDK](https://github.com/openai/openai-python) (`AzureOpenAI`, `base_url`)
  - [Google Gen AI Python SDK](https://github.com/googleapis/python-genai) (Gemini Developer API and Gemini Enterprise Agent Platform, `enterprise=True`)
  - [Ollama API](https://docs.ollama.com/api/introduction) (`http://localhost:11434/v1`)
  - [vLLM serve](https://docs.vllm.ai/en/latest/cli/serve/) (port 8000)
  - [SGLang server arguments](https://docs.sglang.io/docs/advanced_features/server_arguments) (port 30000)
  - [LM Studio through the AI SDK](https://ai-sdk.dev/providers/openai-compatible-providers/lmstudio) (port 1234)
  - [Hugging Face Inference Providers](https://huggingface.co/docs/inference-providers/index) (`https://router.huggingface.co/v1`, provider selection suffixes)
  - [Hugging Face gated models](https://huggingface.co/docs/hub/models-gated) (terms, shared contact details, token required)
  - [The Hacker News on nullifAI](https://thehackernews.com/2025/02/malicious-ml-models-found-on-hugging.html) and [CSO Online](https://www.csoonline.com/article/3819920/attackers-hide-malicious-code-in-hugging-face-ai-model-pickle-files.html) (pickle scanner bypass)
- Also checked on 2026-10-15:
  - [Claude Code legal and compliance](https://code.claude.com/docs/en/legal-and-compliance) (authentication and credential use)
  - [The Register, 2026-02-20](https://www.theregister.com/software/2026/02/20/anthropic-clarifies-ban-on-third-party-tool-access-to-claude/5014546) (enforcement against subscription credentials in third-party tools)
  - [OpenAI help, What is ChatGPT Plus](https://help.openai.com/en/articles/6950777-what-is-chatgpt-plus) returned HTTP 403; the separate billing of ChatGPT Plus and the API comes from [OpenAI Developer Community](https://community.openai.com/t/openai-pay-as-you-go-vs-chatgpt-subscription/160812) and secondary guides, so it is stated as reported and should be confirmed against OpenAI's page
  - [promptfoo repository](https://github.com/promptfoo/promptfoo) (MIT, active), [Promptfoo is joining OpenAI](https://www.promptfoo.dev/blog/promptfoo-joining-openai/) (2026-03-09), [promptfoo assertions](https://www.promptfoo.dev/docs/configuration/expected-outputs/), [promptfoo Ollama provider](https://www.promptfoo.dev/docs/providers/ollama/)
- The JFrog figure of more than 100 confirmed malicious models comes from secondary reporting found in this check; the JFrog report itself was not read.
- Note, 2026-12-01: `knight plan --estimate` (point 9) counts the model pipe's use beside the advisor's. For a candidate whose profile declares `model_pipe` (`src/knight/modelpipe.py`; today PyRIT's `red_teaming`, and no garak profile), it prints `model_calls_at_most`, the profile's `max_turns` input times the request frames a turn may write, and `tokens_at_most`, the tokens the run reserves for those calls under the `max_tokens` that `[model_pipe]` in `knight.toml` sets. The model pipe reaches a local model alone, so its spend is printed as none, and a job the run loop would refuse before it starts counts for nothing. The budgets `model_calls_max`, `tokens_max` and `model_requests_per_window` are read against the advisor's call and the model pipe's calls together, as the run counts them. The decision is unchanged.
