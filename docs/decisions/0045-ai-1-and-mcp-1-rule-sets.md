# 0045: Rule sets `ai-1` and `mcp-1` plan web-1's work, the agent fingerprint probe, and scan work on the endpoints and servers the signed scope lists, each new candidate with a hypothesis, and no exploit candidate

Status: proposed, 2026-11-23, and built with this record in M5 pull request 8. Code: `src/knight/rules/agents.py`, `src/knight/rules/ai_1.py`, `src/knight/rules/ai_1_set.py`, `src/knight/rules/mcp_1.py`, `src/knight/rules/mcp_1_set.py`, the registry in `src/knight/rules/__init__.py`, the `scope_lists` node and the advisor refusal in `src/knight/plan.py`, and `knight plan --rules` in `src/knight/cli.py`. The owner accepts or changes it.

Acronyms: architecture decision record (ADR), artificial intelligence (AI), Model Context Protocol (MCP), Hypertext Transfer Protocol (HTTP), Hypertext Transfer Protocol Secure (HTTPS), Secure Hash Algorithm 256 (SHA-256), Open Policy Agent (OPA), Python Risk Identification Tool (PyRIT), milestone (M).

## Context

Milestone M5 gives Knight an ai lane (garak's fixed probes against a model endpoint) and an mcp lane (mcp-scan's inspect of a Model Context Protocol server's tool definitions), and M5 pull request 7 gives the scout lane an agent fingerprint probe. Until this record no rule planned any of them: `web-1` was the only registered rule set, and `knight plan` always planned with it ([how-knight-decides.md](../how-knight-decides.md#built-today)).

Three rules bound what a new set can be:

- **D15.** The owner's milestone decision D15 takes two rule set ids by convention, `ai-1` and `mcp-1`, matching `web-1`, and says never to edit `web-1`.
- **One id per plan.** A plan names one rule set id in its hashed `rules` field, and records the SHA-256 of every module that set declares (`rule_modules`) and one hash over them all (`rules_sha256`). Planning both lanes in one plan needs one set that holds both.
- **A shipped set is frozen.** The registry holds each set to a table of its modules' hashes, `knight plan --check` names a module whose hash moved, and a change to a shipped set belongs in a new set with a new id ([decision 0010](0010-deterministic-selector.md)). A row left out of a set now cannot be added to it later.

The planner's frozen `web-1` code fixes two more limits. A job rule is handed only the target, the jobs done, the graph's nodes and the failed jobs, so it cannot read the signed scope. And `common._rank` builds each candidate from a fixed list of keys, so a rule cannot hang a new key on its own jobs.

## Decision

1. **Two sets that share one module, with web-1's rules carried by import.** `ai-1` plans what `web-1` plans, the agent fingerprint probe on each HTTP and HTTPS port nmap found, and garak's fixed probes on each ai endpoint the signed scope lists. `mcp-1` plans what `web-1` plans, the same fingerprint probe, and one mcp-scan inspect call of each MCP server the signed scope lists. Each calls `web_1._rule_jobs` and keeps its output whole, so its frozen table holds web-1's own hashes for web-1's modules, and the score and weights schema are web-1's as well. Each reads its own weights table, `[rules."ai-1".planner]` or `[rules."mcp-1".planner]`, with web-1's keys and the new jobs' cost keys. What the two sets share, the fingerprint rule, the reader of the scope's lists, the hypothesis table, the outcome words and the failure cap, lives in `knight.rules.agents`, which both declare.
2. **A failure cap on the new jobs.** Each set declares a failure cap of 2 (`agents.FAILURE_CAP`) and a cap key of lane, tool, target, port and, for garak, the module. A new job that failed twice for a cause the target produced (`tool_exit` or `parser`) is not proposed again, and the skipped list names it. Per plan and target the sets propose at most 16 fingerprint probes, 4 garak calls and 8 inspect calls; the rest wait for the next plan. web-1's own crawl cap stays web-1's code.
3. **The signed scope's lists reach the rules as one plain node.** `plan.compute` appends one `scope_lists` node holding a copy of the recorded scope's `ai_endpoints` and `mcp_servers` lists and nothing else. `knight.rules.agents` reads and checks every entry; an entry it cannot read, or one the gate would refuse, is a skipped note. web-1 reads only service nodes, so its plans are byte for byte what they were.
4. **No exploit candidate.** The fingerprint probe is recon, and garak's fixed probes and mcp-scan's inspect are scan. Neither set plans a job of catalog class `exploit` or `capture`. The gate makes a planned exploit call `needs_signature` at autonomy `ask`, but at autonomy `autonomous` it lets one through unsigned unless the tool carries a never-auto effect the scope has not allowed by name, and a frozen set could never take such a row back. Exploit calls stay the operator's, written by hand.
5. **A found MCP endpoint is a skipped note.** The gate refuses an mcp lane call unless the signed scope's `mcp_servers` names that target and port, and one refused rule candidate stops the whole plan. So an MCP endpoint the fingerprint probe found and the scope does not list is never a candidate: `mcp-1` adds a skipped note that says to list it and sign the scope again. `ai-1` does the same for an Ollama responder on a port the scope's `ai_endpoints` list does not name.
6. **A hypothesis on every new candidate.** Each set's advisor filter, the one hook after the ranking, adds a `hypothesis` object to each candidate of the three new rules and leaves web-1's candidates alone. It holds `expects`, one fixed sentence; `cheapest_call`, the job key of the lowest cost candidate of the same rule on the same target and port; `refuted_by`, the record fields, keys and comparisons that would prove it wrong, from closed sets; and `budget`, the rule's cap on jobs per target, the candidate's cost and the failure cap. It is built from constants and whole numbers only, and sits inside the hashed plan with the candidate.
7. **What a finished call teaches, in typed words.** A finished garak module or inspect call is not planned again and gets a skipped note from the graph's whole numbers and closed words, ending `supported`, `refuted` or `undetermined`. The notes rank nothing and start no other work.
8. **The advisor sees no new text.** Its view keeps service and web app nodes only, so the new agent platform, ai endpoint and MCP server nodes never reach it, and no ai or mcp entry of its menu is of class `exploit` or `capture`.
9. **The advisor is refused under the new sets.** The advisor's view and checks read web-1's rules whatever set a plan names, so under `ai-1` or `mcp-1` they would read the wrong candidates and weights. `plan.make` refuses an advisor round under any set but `web-1` before it reads anything, `knight plan` refuses while `[advisor]` names a provider other than `off`, and `knight plan --check` refuses a plan under another set that records an advisor round.
10. **The operator chooses the set.** `knight plan --rules <id>` names the set, and with no flag `knight plan` plans with `web-1`, so every earlier command and plan is unchanged. The id never comes from the scope, the graph, a record or a model. `knight plan --check` and `--estimate` read the set from the plan file and refuse `--rules`.

## Editions

One codebase, three setup modes ([decision 0011](0011-editions-one-package-three-modes.md)). Solo is the only mode with code; team and enterprise are design only, not built.

| Mode | How a rule set is chosen and what it plans |
|------|---------------------------------------------|
| Solo (built in M5 pull request 8) | The operator names `ai-1` or `mcp-1` with `knight plan --rules`, and the set plans from the engagement's own chain and the signed scope, with the advisor off |
| Team (design only, not built) | Nothing moves: the sets, their frozen tables, the `scope_lists` node, the hypothesis and the refusal are the same code, and the operator who plans names the set |
| Enterprise (design only, not built) | The team shape; nothing moves |

## Alternatives considered

**One combined set that plans both lanes.** One plan would then serve an engagement with both ai endpoints and MCP servers. Why not: D15 takes two ids, and the plan kept both, so each lane's rules can be replaced by a new set without moving the other's.

**Copying web-1's discovery into the new sets.** Why not: the fingerprint probe needs the HTTP ports web-1's naabu sweep and nmap scan find, and a copy of that code would be a second sweep, a second nmap cap and a second crawl cap with nothing tying them to the first. Importing the frozen modules keeps one source, and a later fix to it is a new set.

**The scope's entries as graph nodes.** Why not: the graph builds every node from a record the audit chain vouches for, and a listed endpoint nobody has called has no record. The `scope_lists` node is handed to the job rules alone and never enters the graph.

**Exploit candidates in `ai-1`.** Why not: at autonomy `autonomous` the gate would let a planned exploit call run unsigned unless a never-auto effect applies, no exploit profile of the ai lane had a runnable file at this base, and a frozen set cannot drop a row once shipped. A later set can add exploit rows for profiles that carry a never-auto effect.

## Consequences

- An engagement with both ai endpoints and MCP servers plans twice, once under each id. The second plan finds the first's discovery, crawl and fingerprint jobs among the jobs done and proposes them nowhere.
- No advisor round runs under `ai-1` or `mcp-1`. Their plans are made by rules and the formula alone, and the advisor sees the new nodes only once a later change threads the set's id through its view, its checks and its replay.
- The gate's autonomy rule still lets a planned exploit call run unsigned at autonomy `autonomous` when no never-auto effect applies. These sets plan none, and a set that does must answer that first ([known-gaps.md](../engineering/known-gaps.md)).
- An MCP endpoint or Ollama responder the probe finds waits for the operator to list it and sign the scope again.
- The sets are frozen at their modules' hashes: a change to `knight.rules.agents`, to either set's modules or to a web-1 module they import fails their frozen table, and belongs in new sets with new ids.
