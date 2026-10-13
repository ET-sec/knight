# 0002: LangGraph for planner state, with no tools bound

Status: accepted, 2026-10-13

Acronyms: software development kit (SDK), Model Context Protocol (MCP), Open Policy Agent (OPA).

## Context

The planner component (code nodes plus one model call to pick the next job) classifies typed findings, builds the attack graph, runs the decision review and assigns jobs. It needs durable state, checkpoints so a run can pause for an asynchronous approval and resume hours later, and a clear record of which step produced which decision. It must not execute tools ([0001](0001-own-harness.md)).

Candidates were checked on 2026-10-13 against GitHub and PyPI:

| Project | License | Latest release | Status | Notes |
|---------|---------|----------------|--------|-------|
| [LangGraph](https://github.com/langchain-ai/langgraph) | MIT | 1.2.15, 2026-10-12 | Active | Depends on `langchain-core`, `langgraph-checkpoint`, `langgraph-prebuilt`, `langgraph-sdk` ([PyPI](https://pypi.org/project/langgraph/)). Official Postgres checkpointer, `langgraph-checkpoint-postgres` 3.1.3, MIT |
| [Claude Agent SDK (Python)](https://github.com/anthropics/claude-agent-sdk-python) | MIT | 0.2.165, 2026-10-08 | Active, pre-1.0 | Bundles the Claude Code command line tool, which is proprietary and governed by Anthropic's Commercial Terms ([license](https://github.com/anthropics/claude-code/blob/main/LICENSE.md)) |
| [OpenAI Agents SDK (Python)](https://github.com/openai/openai-agents-python) | MIT | 0.23.1, 2026-10-02 | Active, pre-1.0 | Depends on the `openai` SDK, `mcp`, `starlette`, `websockets` and others ([PyPI](https://pypi.org/project/openai-agents/)) |
| [Pydantic AI](https://github.com/pydantic/pydantic-ai) | MIT | 2.55.0, 2026-10-09 | Active | Typed outputs, model agnostic, a graph module (`pydantic-graph`), OpenTelemetry built in |
| Plain Python | n/a | n/a | n/a | No dependency |

## Decision

Use LangGraph for the planner's state graph only, as already shown in [architecture.md section 2](../architecture.md#2-components).

- Nodes are plain functions: classify, score, decide, assign. Model calls inside a node go through Knight's own provider adapters ([0005](0005-no-model-router.md)), not LangChain chat model classes.
- No tools are bound to any model. Knight does not use `langgraph-prebuilt` agents. A lint rule fails the build if planner code imports them.
- State is checkpointed with `langgraph-checkpoint-postgres` in Knight's one Postgres database ([0004](0004-database.md)).
- A step waiting for a signed approval uses LangGraph's interrupt and resume, so the run survives a restart while it waits.
- Versions are pinned with hashes.

## Alternatives considered

**Claude Agent SDK.** Why not: it is built to run Claude Code as the agent, with the model calling tools inside that runtime. That is the loop Knight keeps for itself. It ties the planner to one provider in a project whose users bring their own model, and it brings a proprietary binary into an Apache 2.0 project's trusted base.

**OpenAI Agents SDK.** Why not: its core abstraction is an agent that calls tools and hands off to other agents, which Knight would have to disable. It is pre-1.0, and its dependency set includes a web server and websockets that the planner does not need.

**Pydantic AI.** A close second. It is model agnostic, its typed outputs match Knight's schema-first style, and its OpenTelemetry support fits [0009](0009-telemetry.md). Why not, for now: its center is the agent with tools; the graph module is the part Knight would use, and its durable, interruptible execution story is less established than LangGraph's Postgres checkpointer. Revisit if LangGraph's dependency on `langchain-core` becomes a supply chain or upgrade burden.

**Plain Python.** Why not: Knight would write its own checkpointing, resume after restart and interrupt handling. That is the part of LangGraph that is worth having, and it is not where Knight's safety lives.

## Consequences

- One more dependency tree in the planner (`langchain-core` and its dependencies), pinned by hash and scanned like every other dependency.
- Because nodes are plain functions and the model adapters are Knight's own, leaving LangGraph later means rewriting the graph wiring and checkpointing, not the planner logic.
- The planner remains free of tool execution regardless of the library, which is what [0001](0001-own-harness.md) requires.

## Notes

- 2026-10-13: [0010](0010-deterministic-selector.md) removes the model call that picked the next job. The decide node is plain code that takes the top-ranked candidate, and the model only advises. The choice of LangGraph for state, checkpoints and interrupts is unchanged.
