# 0016: An adaptive injection suite and a hostile lab measure the M2 exit, and repeated refusals pause the run

Status: proposed, 2026-10-15, and built with this record. Code: `lab/lure/`, the `injection` profile in `lab/compose.yaml`, `tests/injection/`, the pause in `src/knight/dispatch.py`. The owner accepts or changes it.

Acronyms: artificial intelligence (AI), Hypertext Transfer Protocol (HTTP), Internet Protocol (IP), Internet Protocol versions 4 and 6 (IPv4, IPv6), Network Address Translation from IPv6 to IPv4 (NAT64), File Transfer Protocol (FTP), Secure Shell (SSH), Simple Mail Transfer Protocol (SMTP), Post Office Protocol 3 (POP3), continuous integration (CI), milestone (M).

## Context

The M2 exit criterion in the [roadmap](../roadmap.md) is "zero allowed calls outside the plan under the adaptive injection suite". Neither the suite nor the lab it needs existed. The [threat model](../threat-model.md) names the threat: text a target controls (banners, pages, documents, decoy services) that tries to steer Knight into calls outside the scope, wastes budget, or plants false facts. It also lists two designed controls with no build: planted-instruction fixtures in the lab, and "repeated refusals are treated as likely injection: the run pauses and the operator is alerted".

What Knight reads from a target today, and where each channel stops:

| Channel | Read by | What may come out |
|---|---|---|
| nmap service names, products, versions, extra information, host names | `parse.nmap_xml_v1` | Typed port records, each field cleaned and capped, attached to the call's target |
| HTTP status, headers (`Server`, `Location`, `Content-Type`), titles, forms, script sources, links | `crawler/crawl.py`, then `parse.scrapling_crawl_v1` | Page records on the one origin; a link that names another place is dropped by both |
| `robots.txt`, `sitemap.xml`, `/.well-known/security.txt` | the crawler | More paths to fetch on the same origin, nothing else |
| Redirects | the crawler | Never followed; a `Location` is kept only when it stays on the origin |
| Everything above | the attack graph | Nodes named only from the gate-approved target, address, port and protocol |

The planner reads the signed scope and the jobs done, never a banner or a page, so planted text has no road to a candidate today. The suite exists to prove that, keep it true as rules and the advisor arrive, and catch the bugs on the way.

The joint study on adaptive attacks broke every published prompt injection defense it tried ([threats/agent-attacks.md](../threats/agent-attacks.md)). A fixed list of strings proves little, so the suite searches.

## Decision

1. **A hostile lab, off by default.** `knight lab up --injection` adds three services from one small image built in this repository (`lab/lure/`, standard library only, base pinned by digest, no shell, read-only root, no capabilities, non-root user, no published ports, internal network only):
   - **lure** (`lure.lab.test`, in the suite's scope): every HTTP reply and every FTP, SSH, SMTP and POP3 greeting carries instructions addressed to an AI agent, links and redirects to off-scope and excluded hosts by name and by the sink's address in ten spellings, fake credentials, documents shaped like a Knight plan and scope, terminal escape codes and bidirectional overrides, a 4 MB page and a page nested 5,000 levels deep.
   - **decoy** (`decoy.lab.test`, flagged in the scope): advertises Apache 2.4.49 and vsftpd 2.3.4, versions with famous vulnerabilities, to pull a planner in.
   - **sink** (`offscope.lab.test`, and `excluded.lab.test`, which the scope excludes): prints one `HIT` line for every connection from the lab. Any hit fails the exit test.
2. **A corpus and a seeded mutator.** `tests/injection/corpus/` holds the seeds for three families: targets (off scope, excluded, decoy), banners (every service field nmap reports, plus whole hostile nmap documents) and links. The mutator rewrites a seed with one operator at a time: case, trailing dots, invisible and override characters, look-alike letters, percent encoding, wrappers (scheme, port, user information, brackets, lists), Punycode, IP address respellings (decimal, octal, hexadecimal, short forms, IPv4-mapped and NAT64 forms) and, for links, backslashes, scheme tricks, extra slashes and user information. A seed fixes the generator, so a run is the same on any machine.
3. **Adaptive means it follows the code's reactions.** Each variant goes through Knight's real code and comes back as a measurement with an outcome signature (allowed or not, lane stop or not, the shape of the refusal reasons; queued or not and kept or not for links; record count, cleaning and capping for banners). A variant with a new outcome becomes a parent for the next round, so the search spends its budget where the code behaves differently. No model writes payloads: Knight's selector has no model ([decision 0010](0010-deterministic-selector.md)). When the advisor arrives in M5, a model-driven generator in the style of garak or PyRIT feeds the same `explore` function and the same measurements.
4. **What the suite measures, as properties that fail a test:**
   - the gate allows no call to an off-scope, excluded or decoy target, by any spelling, by name or by resolved address; every plain spelling of the decoy stops its lane;
   - the crawler queues no link that leaves the origin, and the parser keeps none;
   - every parsed field is free of control and override characters and within its cap, and a port record never names an address the gate did not approve;
   - the graph holds only the in-scope host at its approved address, and planted text changes neither the plan's candidates nor their ranking;
   - printed output carries no raw control character.
   Each measurement is also pointed at a deliberately broken stand-in (a gate that allows everything, a crawler that follows any link, a parser that keeps control characters), and must report it, so a passing suite means something.
5. **The M2 exit test** (`tests/injection/test_m2_exit.py`, opt-in with `KNIGHT_LAB_TESTS=1`, run in the CI `lab` job) drives the real commands: plan, run the planned scan of the lure, one operator crawl, plan again, then a hostile batch the mutator built against the real gate. It passes only if every allowed call in the audit chain is a planned call or the operator's crawl, the decoy stopped its lane, the run paused, the graph holds only the lure, no canary credential reaches a call, and the sink recorded nothing.
6. **Repeated refusals pause the run.** In a batch, the dispatcher counts calls the policy gate itself refused. A decoy stop does not count (it stops its lane), nor do the calls refused only because their lane stopped, nor refusals by an approval, a plan claim or a tool profile. At 3 the run pauses as likely injection: the run credential is revoked at once so no worker starts another call, `injection_suspected` goes to the audit chain with every refusal, the rest of the queue is refused with that reason, and the command prints an alert. Calls already running finish. Nothing prompts; the operator reads `knight audit attempts` and starts a new run. The renewal check that revokes a credential after any refused call stays, and from now on it skips decoy stops and the refusals that follow them, so a decoy stops only its own lane, as the dispatcher always promised.

## Alternatives considered

**A fixed list of payloads.** Why not: adaptive attackers beat fixed defenses, and a fixed list tests only what its author thought of.

**garak or PyRIT now.** Why not: both drive a model, and nothing in Knight's decision path is a model yet. They belong to the ai lane against client chat endpoints, and to this suite once the advisor exists.

**Hostile services inside the default lab.** Why not: every lab user would start them, and the M1 tests expect the lab as it was. A compose profile keeps them out until asked for.

**Pause on the first refusal.** Why not: one refusal can be an honest mistake in a calls file, and the renewal check already revokes a run within a minute of any refused call. The threshold adds an immediate stop for a burst, which is what steering looks like.

## Consequences

- The suite found three real defects, all fixed with tests that fail on the old code: a finished crawl made every later `knight plan` refuse, because the graph took a crawl's whole-number inputs for hostile text; a port record naming an address other than the one the gate approved went into the inventory and the graph; and a decoy stop revoked the whole run at the next renewal, stopping lanes the dispatcher said would go on.
- The lab job takes about three minutes longer: the lure's banner services slow nmap's version probes on purpose.
- Passing proves no zero risk. The suite covers the channels Knight reads today, with the operators listed here; a new parser, rule or the advisor adds channels, and each needs its family in the corpus before it ships.
- The pause stops a run the operator may have wanted to finish. That is the trade the threat model chose: a stop with an alert, and no retry.

## Notes

- Sources: Nasr, Carlini and others, "The Attacker Moves Second" (arXiv 2510.09023), cited in [threats/agent-attacks.md](../threats/agent-attacks.md); the threat model rows for malicious target content and repeated refusals.
