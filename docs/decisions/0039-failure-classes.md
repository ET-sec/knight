# 0039: Every refusal names its failure class, and the run credential and the injection pause count only by it

Status: proposed, 2026-10-29. Slice 1.6 is built, all twelve commits and the fixes that followed. Items 1 to 7 are built in commit 1; the later commits add classes to the name lookup, the owner's proof, the renewal and the window end. Commit 3 adds the name lookup's row under `infra_transient`. Commit 4 adds the owner's proof that could not be checked under `infra_transient`; a call killed when that proof went stale is a halt after a run stop, `policy`, with the cause `proof_stale`. Commit 5 records a renewal that failed on Knight's own infrastructure as `credential_renew_failed`, `infra_transient`, and retries it before it revokes. Commit 6 caps a tool at the window end; a tool killed there is a halt, `policy`, with the cause `window_closed`. Commit 2 bounds every lock wait, so a chain lock another writer holds past its limit is a refusal of class `infra_transient`. Commits 7 to 10 harden the chain's writes and the halt, which write no class. Commit 11 keeps the output of a tool that finished while its guard's removal was not confirmed: the call stays `done`, marked `unstopped` with the reason in `cleanup`. Commit 12 refuses a lookup as `infra_fatal` when a bundled suffix list or bootstrap file cannot be read. The fixes that followed make these changes: the retry of an unknown proof runs only when its pause and one whole check end by decision 0014's bound, and renewals keep a fixed rate, while a check already in flight at the bound finishes first, up to the request deadline per resolver, as that decision's note says; a tool's window cap is measured once its guard is up, and no tool starts after the window end; a bad certificate and a reply that breaks HTTP stay counted DNS errors, never transport; a bundled bootstrap file that does not parse is `infra_fatal`; a `proof_unknown` entry that cannot be written stays owed and is written by the next check; and a chain lock timeout at the call's start entry refuses the claimed call as `infra_transient`, with its plan.

Acronyms: architecture decision record (ADR), Open Policy Agent (OPA), open source intelligence (OSINT), Domain Name System (DNS), DNS over HTTPS (DoH), Hypertext Transfer Protocol (HTTP).

## Context

Until slice 1.6 a refused call carried a status and up to seven marks (`credential.UNCOUNTED`): a lost plan claim, a decoy, a stopped lane, a stopped run, a stopped source, a lab name Knight would not look up, and a family Knight does not connect over yet. Every other refusal counted at the run credential's renewal, and every gate refusal that was neither a decoy stop nor run-wide counted toward the injection pause ([decision 0016](0016-injection-suite.md), point 6).

That left Knight's own failures counted as a target's doing. An `opa` that exited 1 returned the refusal "gate error: ...", which the dispatcher read as a gate refusal, so three of them in a batch paused the run as likely injection. A gate that did not answer within its limit raised `TimeoutExpired` out of `run.execute`, with no chain entry. A Docker daemon that did not answer refused the call with no mark, so the next renewal revoked the run's credential. A call that raised out of its lane was turned into a refusal by the dispatcher and recorded nowhere.

The system design names nine failure classes (section 14.1) and says which reader counts each. The owner decided on 2026-10-29 that all nine are defined now and seven may be written. No code path writes `operator` yet, and `infra_disruption` and `unknown_outcome` are reserved for slice 1.7 and later, since nothing Knight runs today can produce them.

## Decision

1. **One leaf module names the classes.** `src/knight/failure.py` holds the nine names in the design's order: `target_caused`, `decoy`, `policy`, `infra_transient`, `infra_fatal`, `infra_disruption`, `tool`, `operator`, `unknown_outcome`. It is held to strict typing with the other security modules.
2. **Every refusal and every failed or halted call this version writes carries one class** in its `call` or `osint_query` entry, as `failure_class`. A `done` entry carries none, so its shape is unchanged. The run loop's sites:

   | Where | Class |
   |---|---|
   | The gate refused, for a reason a target could steer | `target_caused` |
   | The gate refused with `stop_lane`, or a refusal follows a lane stop | `decoy` |
   | The gate refused as `run_wide`; a halt, a run stop or a pause; an approval, a batch, a nonce, a plan claim, a profile, a grandfathered tool or the rootless rule | `policy` |
   | The backend, its daemon or the daemon's identity did not answer; a guard or a container the daemon could not confirm; docker run's own exits 125 to 127; a gate that cannot answer at all (item 4); a name lookup refused only because Knight could not ask a resolver (unreachable, its deadline, an HTTP error status) or ran past its budget, or a screen that could not read Knight's own networks ([decision 0023](0023-network-modes.md) items 6 and 13); a chain lock another writer still holds past its 60 second limit (`audit.LockTimeout`, read through `failure.of_error`, wherever the run loop or the dispatcher catches it, the call's start entry included); a gate refusal whose one reason is an owner's proof Knight could not check ([decision 0014](0014-proof-of-authorization.md), note of 2026-10-29) | `infra_transient` |
   | An image or a guard image that cannot be built; a lab name Knight will not look up; a bundled suffix list or bootstrap file that Knight cannot read or parse (`osint.BundledFileError` among them); a call that raised out of its lane | `infra_fatal` |
   | A tool that finished while the removal of its guard was not confirmed | stays `done`, marked `unstopped` with `cleanup` and no class; its start stays open for the next halt. A name lookup in that state still fails the call, so no tool starts beside the guard |
   | The tool's own exit, its timeout or its output cap; a source that answered 403 or 429 earlier in the run | `tool` |
   | Any other name lookup, screen or address that refused the call; output the parser refused or that names another host | `target_caused` |

   The OSINT lane follows the same table: a withheld subject is `target_caused`, a destination name that cannot be resolved is `infra_transient`, a fetch cut off at its timeout is `tool`. No code writes `operator` yet.
3. **One function counts.** `failure.counted(data)` is the only reader of a refusal for the run credential (`credential.refused_since`). It counts a refusal whose class is `target_caused` or `policy` and that carries none of the seven marks. Those two classes keep the marks, because a plan claim, a run stop and an untested family are policy refusals a renewal has never counted. Every other class is never counted. An entry with no class, which is every entry written before slice 1.6, is read by its marks alone, as before. A class the module does not name is counted, so an unexpected value never leaves a refusal out. Each mark has a class (`failure.MARKS`), and `credential.UNCOUNTED` keeps its seven names.
4. **A gate error is infrastructure only when a pinned question fails too.** When `opa` times out, exits with an error or prints no decision, `gate.ask` asks the same `opa` command one fixed question: a scan of a lab name under a scope whose window closed in 2000, read from only the gate and the catalog. Its whole answer, as the harness reads it, is pinned in `gate.py`. If that question fails or gets another answer, the refusal is `infra_transient`. If it gets its pinned answer, the error belongs to the call and the refusal is an ordinary gate refusal, counted as any. A target that can steer a call into an OPA error therefore cannot use it to dodge the pause. An `opa` missing from the path still raises.
5. **The injection pause counts only `target_caused`.** `dispatch.pause_if_due` counts a gate refusal of class `target_caused` or a withheld lookup, as before; a decoy stop, a run-wide refusal and a gate that cannot answer do not count.
6. **A gate that cannot answer judges nothing.** The planner stops with "the gate could not be asked" for any candidate, an advisor's included, so no candidate is dropped on an answer the gate never gave. `knight gate check` prints "the gate could not answer" and exits 2.
7. **The dispatcher records what escapes.** A call that raises out of `run.execute` or `osint.execute` is refused, and when it names an engagement and a run id it is recorded as a refused `call` or `osint_query` entry of class `infra_fatal`. `knight run --calls` prints how many calls were refused as infrastructure and not counted, and `knight audit attempts` prints each refusal's class.

## Alternatives considered

**Treat every gate error as infrastructure.** Simple, and wrong: a call a target can shape into an OPA error would then never count, so the pause could be dodged on purpose. The health question costs one more `opa` run, only when the first one failed.

**Pin the gate's whole package value for the health question.** `data.knight.gate` holds the whole catalog among its rules, so the pin would break on every catalog change. The pin covers the decision the harness reads: allow, the reasons, the decoy, the approval basis, run-wide and needs-signature.

**Replace the marks with classes alone.** Entries written before slice 1.6 carry only marks, and the chain is never rewritten, so the marks must still be read. Keeping both on new entries costs a few bytes and keeps one reading rule for old and new entries.

## Consequences

- A run against a daemon that stays down, or a gate that stays down, refuses every call and keeps its credential until the operator stops it ([LIMITATIONS.md](../../LIMITATIONS.md)). Dispatch that stops itself on repeated infrastructure failures comes with slice 2.3.
- A change to the gate's rules that changes the health question's answer fails `tests/test_gate.py`, and the pin is updated with the rules.
- The parity fixtures gained `failure_class` on their refused, failed and halted entries.

## Notes

- Note, 2026-10-29: slice 1.7 writes `unknown_outcome`, so eight of the nine classes may be written. `knight reconcile` writes it on the `abandoned` outcome of a call whose process died after its commit and before its outcome (`src/knight/reconcile.py`); no run credential counts it, and the injection pause does not. `operator` is still written by no code path, and `infra_disruption` is reserved for a later slice.
