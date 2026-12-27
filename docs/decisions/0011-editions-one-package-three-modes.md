# 0011: One package with three setup modes, and team and enterprise built alongside the core

Status: accepted, 2026-10-14. Design only: nothing in this record is built. Solo mode is the only mode with code today.

Acronyms: architecture decision record (ADR), Python Package Index (PyPI), single sign-on (SSO), OpenID Connect (OIDC), Secure Production Identity Framework for Everyone (SPIFFE), SPIFFE Runtime Environment (SPIRE), high availability (HA), security information and event management (SIEM), endpoint detection and response (EDR), application programming interface (API), central processing unit (CPU), continuous integration (CI), pull request (PR).

## Context

[Decision 0006](0006-solo-and-team-modes.md) set two modes, solo and team, and ruled out an enterprise mode because no enterprise user existed to design against and each mode doubles the test matrix. Team mode sits under "Later" in the [roadmap](../roadmap.md), after M7.

On 2026-10-14 the owner revisited both points. He first asked for separate downloads per edition (solo, team, enterprise). After the drift problem below was raised, he settled on one package. He also rejected waiting until after M7 for team mode. He wants team and enterprise ideas tried now, in a real environment with more than one machine, while the core keeps moving. Everything stays free: there is no paid tier, and "enterprise" names the mode where the larger ideas land, with no license or price attached.

## Decision

**One codebase, one package, three setup modes.** The PyPI package stays `knightsec` with the `knight` command. The mode is picked at setup and recorded as `mode` in `knight.toml`.

| Mode | Set up with | What it adds |
|------|-------------|--------------|
| Solo | `knight init` | Everything in [architecture.md](../architecture.md): one host, local passkey, ed25519 approvals, encrypted file store, Knight's built-in certificate authority |
| Team | `knight init --mode team` | A Docker Compose deployment with a Postgres job queue ([decision 0012](0012-team-queue-and-runner-transport.md)), HashiCorp Vault for secrets and loot, Keycloak for passkey sign-in and roles, and SPIRE for lane and runner identities |
| Enterprise | The same package plus a Helm chart | The team components deployed on Kubernetes with HA (replicated API servers and a replicated database), SSO with the client's own identity provider, and client plug-ins: Splunk and Microsoft Sentinel for SIEM, CrowdStrike Falcon for EDR detections, Okta for identity |

Enterprise adds no third implementation of the interfaces in [architecture.md section 23](../architecture.md#23-one-repo-two-modes). It deploys the team implementations with replicas and adds plug-ins at the edges. Keycloak federates to the client's provider (Okta, Microsoft Entra ID and others) over OIDC, so sign-in still passes through one interface. The test matrix stays at two implementations per interface, which answers the cost that led 0006 to refuse a third mode.

Note, 2026-11-06: enterprise may take a source's API key from the client's own secrets manager, behind the same key-on-a-pipe contract the broker uses in solo and team (owner direction; see [decision 0043](0043-credential-broker.md)).

**Two tracks, built at the same time.**

- **Track A, core.** Solo mode on the path through M2 and M3, and the release gate. The milestone table in the roadmap stays the record for this track.
- **Track B, enterprise proving ground.** Team and enterprise work behind the `mode` setting. Solo code paths do not import team or enterprise modules, and a solo install pulls in none of their dependencies. Track B code can be switched off and removed without touching Track A.
- **Where Track B runs.** A shared host (arm64). Before anything is deployed there, every image Track B needs is checked for an arm64 build and pinned by its arm64 digest. That list is in [decision 0012](0012-team-queue-and-runner-transport.md#open-questions).
  - Note, 2026-10-27: the shared host named above is a production host, which runs other services, and a shared production host never runs Knight's hostile work ([06-build-review.md](../research/06-build-review.md), owner decision 2). Track B never runs on it and waits for a separate Linux host. The arm64 image check above still applies to whichever host Track B gets.
  - Note, 2026-10-29: `mode = "team"` and `mode = "enterprise"` now refuse to start (MODE-01 in [07-editions-and-security.md](../research/07-editions-and-security.md)); only solo has code. `src/knight/mode.py` lists the built editions, every reader of the settings refuses an unbuilt one, and every command but `knight halt` and `knight doctor` checks the edition before it runs. Until then a team line ran solo behavior while doctor said OK, and an enterprise line applied the passkey rules alone (required and device-bound) while every other enterprise control had no code.
- **One bar.** Both tracks meet the same bar before merge: tests for every guard, mutation testing, and attacks tried on purpose, as told in [lessons.md](../lessons.md#how-problems-are-found). Track B is held to the same bar as Track A.

## Alternatives considered

**Separate downloads per edition** (the owner's first request). Why not: three packages drift. A fix to the gate, the audit chain or the run loop has to land three times, and sooner or later one copy misses it. In a safety tool, an edition that lags on a gate fix is a real risk to targets. One package with a mode setting ships every fix to every mode at once.

**Defer team mode until after M7** (0006 and the roadmap as written). Why not, per the owner: ideas about queues, identity and runners on separate machines only prove out on more than one machine, and waiting leaves them untested until late. Building them now, behind the mode setting, finds design problems while they are cheap to change. The cost is split attention, which the shared bar and the switch-off rule above are meant to contain.

**A paid enterprise tier.** Why not: the owner wants everything free. A paid tier would also pull the project toward features buyers ask for over controls that protect targets.

## Consequences

- The "no enterprise mode" part of [decision 0006](0006-solo-and-team-modes.md) is superseded. Its two-implementation rule for each interface still holds.
- The Helm chart that [decision 0007](0007-rootless-containers.md) and [team-mode.md](../team-mode.md#kubernetes-and-stronger-isolation) place in team mode moves to enterprise mode. Team mode runs on Docker Compose.
- The roadmap keeps its milestone table. Track B appears as one line beside it, and the "Later" row's exit test (the full suite passes in both solo and team mode) still decides when team mode counts as done.
- Nothing is published before the Release row, in either track.
  - Later note: the owner chose to publish Knight before the Release row.
- The test instance already runs other services, so Track B containers run with memory and CPU limits, and a Track B failure there must not take down those services.
- Track B adds CI time once its tests exist. Those jobs run on every PR that touches team or enterprise code, and the solo suite must stay green on every PR whatever Track B's state.
- Each Track B claim follows the same rule as the rest of the docs: it is described as design until a named test passes.
