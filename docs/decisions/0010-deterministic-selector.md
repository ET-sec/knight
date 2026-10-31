# 0010: A deterministic selector picks the next job, and the model only advises

Status: accepted, 2026-10-13

## Context

Until this record, the design had code decide what is allowed, a published formula rank the options, and one model call pick the next job from the top of the ranked list ([how-knight-decides.md](../how-knight-decides.md), [0002](0002-planner-framework.md)). That model choice was the only step in planning that was not deterministic. Every model call was recorded so a run could be replayed, but the choice itself could still differ between runs, providers and model versions, and a planted instruction could still steer which allowed job ran next ([threat model residual risk 3](../threat-model.md#6-residual-risks)).

The M2 exit test already asks for a ranked plan reproducible from the same inputs.

## Decision

The owner decided on 2026-10-13 that choosing the next job is deterministic.

1. **The selector is code.** The next job is the top-ranked candidate under the published formula. Ties break by estimated cost, then origin (rule before advisor), then the job key in plain text order, so the order is total.
2. **The attack graph is built only from parsed tool output.** No model text becomes a node, an edge or a factor of the score.
3. **The model is an advisor.** It may propose a few typed candidate jobs per round, summarize prose into typed fields through the quarantined reader, and write Skeptic and Defender notes. It never chooses.
4. **Advisor proposals earn their place.** A proposal must name a catalog lane, tool and profile and a target reference already in the graph. It is scored from the same graph facts as every other candidate and passes through the same gate. It runs only if it ranks first.
5. **The advisor is optional.** With `advisor = "off"`, Knight plans with rules and the formula alone.
6. **Same inputs are defined.** A plan record stores hashes of the signed scope, the graph, the knowledge base snapshot, the `knight.toml` weights, the candidate rule version and the advisor's recorded proposals. `knight plan --check` recomputes the plan and fails on any difference.

## Alternatives considered

**Keep the model choosing among the top of the ranked list.** Why not: the choice is not reproducible, it is the one place a planted instruction can still steer an allowed step, and an auditor cannot recompute it by hand.

**Let the model choose, with temperature 0.** Why not: temperature 0 is not deterministic. Output can still change across runs, hardware, batching and model versions, and a provider can update a model under the same name.

**Pure formula with no model at all.** Why not, as the only mode: candidate rules find only the paths they describe. An advisor that proposes candidates keeps most of a model's ability to spot an unusual chain without letting it choose. The pure mode remains available as `advisor = "off"`.

## Consequences

- The M2 exit test "ranked plan reproducible from the same inputs" becomes a byte-for-byte check, not a replay of recorded choices.
- Residual risk 3 in the threat model narrows. A planted instruction can at most cause the advisor to propose a job, which still has to win on the formula. Hostile targets can still shape the parsed facts themselves (fake banners, decoy services), which is why banner versions carry `basis: inferred` and decoys stop the lane.
- Solve rate depends more on the candidate rules. A creative path the rules rank low runs only when the operator adds a rule or runs it by hand with a signed approval. Decision records list advisor proposals that lost, so rule gaps are visible.
- Sealing a plan file under the engagement's key ([decision 0022](0022-evidence-sealed-per-engagement.md)) changes no plan hash: the hash is over the document without its `sha256` and `recorded` fields, and the sealed file holds the whole document's bytes, `recorded` included, whose SHA-256 the chain's `plan` entry keeps as `file_sha256`.
- The model role formerly called planner in `knight.toml` and [models.md](../models.md) is renamed advisor. The planner component stays: code that classifies, scores, builds the graph and selects.
- LangGraph ([0002](0002-planner-framework.md)) stays for state, checkpoints and interrupts while a step waits for approval. The decide node is plain code.
