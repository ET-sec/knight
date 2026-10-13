# 0001: Knight runs its own harness on standard parts

Status: accepted, 2026-10-13

Acronyms: large language model (LLM), Open Policy Agent (OPA), Model Context Protocol (MCP), software development kit (SDK).

## Context

Every safety property Knight claims depends on one rule: only the harness runs tools. A model can propose a call, and code decides whether it runs. The harness checks each proposal against a schema, the taint and reference rules, the OPA gate and the budget, then runs the tool itself with a fixed argument vector, stores the evidence and writes the audit chain ([architecture.md section 3](../architecture.md#3-the-harness-loop)).

Research for Knight found that no model-level defense against prompt injection survives an adaptive attacker, and that the designs that hold up do so because they move control out of the model ([research 04](../research/04-ai-agent-security.md)). Whoever owns the loop that turns a model's output into a tool call owns Knight's safety.

Three ways to get that loop were on the table.

## Decision

Knight writes its own dispatcher, a small loop in plain Python, and builds it from standard, replaceable parts: OPA for the gate, Postgres for state, OpenTelemetry for traces, containers for lanes, and the providers' own SDKs for model calls. The model sees a tool catalog built from Knight's own tool profiles and returns a proposal as structured output. The model is never handed a callable tool.

Planner logic (classify, decide, assign) may use a graph library for state and checkpoints (see [0002](0002-planner-framework.md)), but that library never executes a tool. The only code path that starts a process against a target is the harness.

## Alternatives considered

**OpenClaw as the runtime.** OpenClaw is an MIT-licensed personal assistant gateway that connects models to chat channels and devices, with swappable model and harness plugins ([repository](https://github.com/openclaw/openclaw)). Why not: it is built to let an assistant act on the user's behalf across many channels, which is the opposite of a narrow, gated executor. Its skill and plugin model gives the model direct tool use, and its trust boundary is the user's own device, not a signed scope. Retrofitting a per-call policy gate, reference-only arguments and an evidence chain onto it would mean forking the part that matters most. It also brings a Node.js runtime and a large dependency tree into the trusted base.

**Letting an agent framework own the loop** (LangGraph prebuilt agents, the OpenAI Agents SDK, the Claude Agent SDK, Pydantic AI agents). These frameworks run the model, parse its tool calls and invoke the tools. Why not: in each of them the model's tool call is executed by framework code that Knight does not control line by line. Policy hooks exist in some, but a hook is an opt-in callback on a path the framework owns; a framework upgrade can add a new path that skips it. Knight needs the opposite default: no tool runs unless Knight's own code decided to run it. The Claude Agent SDK also bundles the Claude Code command line tool, which is proprietary ([SDK README](https://github.com/anthropics/claude-agent-sdk-python), [Claude Code license](https://github.com/anthropics/claude-code/blob/main/LICENSE.md)).

**Writing everything from scratch,** including a policy language and a trace format. Why not: novelty belongs only where it buys safety (design principle 7). A homemade policy language or trace format would cost reviewers time and buy nothing.

## Consequences

- Knight owns a few hundred lines of dispatcher code that must be tested hard: every refusal path, every fail-closed path, fuzzed parsers.
- Swapping a model, a framework or a provider never changes what can run on a target.
- Contributors cannot add a tool by registering a function with a framework; they add a tool profile, which goes through the gate and its tests.
- Knight gives up framework conveniences such as automatic tool-call retries and multi-agent handoffs. Those are features Knight would have to disable anyway.
