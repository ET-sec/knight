# 06: Build review and plan of record for M3 and Track C

Agentic workflows for red teaming, safely.

Acronyms: architecture decision record (ADR), reverse engineering (RE), Open Policy Agent (OPA), knowledge base (KB), Common Vulnerabilities and Exposures (CVE), Common Weakness Enumeration (CWE), Common Platform Enumeration (CPE), Known Exploited Vulnerabilities catalog (KEV), Exploit Prediction Scoring System (EPSS), Open Source Vulnerabilities database (OSV), National Vulnerability Database (NVD), GitHub Security Advisory database (GHSA), CVE Numbering Authority (CNA), open source intelligence (OSINT), out-of-band application security testing (OAST), Zed Attack Proxy (ZAP), Model Context Protocol (MCP), virtual machine (VM), Kernel-based Virtual Machine (KVM), Quick Emulator (QEMU), Oracle Cloud Infrastructure (OCI), Oracle CPU (OCPU), virtual cloud network (VCN), central processing unit (CPU), random access memory (RAM), continuous integration (CI), pull request (PR), Executable and Linkable Format (ELF), Portable Executable (PE), program database (PDB), position-independent executable (PIE), address space layout randomization (ASLR), data execution prevention (DEP), Control Flow Guard (CFG), Microsoft Visual C++ (MSVC), Fast Library Identification and Recognition Technology (FLIRT), Ghidra Function ID (FID), Library to Instrument Executable Formats (LIEF), Interactive Disassembler (IDA), static single assignment (SSA), intermediate representation (IR), satisfiability modulo theories (SMT), American Fuzzy Lop (AFL), link-time optimization (LTO), AddressSanitizer (ASan), UndefinedBehaviorSanitizer (UBSan), Crash Analysis and Severity Report (CASR), data encryption key (DEK), key encryption key (KEK), Advanced Encryption Standard in Galois/Counter Mode (AES-GCM), Secure Hash Algorithm 256 (SHA-256), JavaScript Object Notation (JSON), YAML Ain't Markup Language (YAML), HyperText Markup Language (HTML), uniform resource locator (URL), uniform resource identifier (URI), program counter (PC), Unicode Transformation Format, 8-bit (UTF-8), Unified Extensible Firmware Interface (UEFI), Driver Execution Environment (DXE), Artificial Intelligence Cyber Challenge (AIxCC), MITRE Adversarial Tactics, Techniques and Common Knowledge (ATT&CK), General Public License (GPL), Affero General Public License (AGPL), Domain Name System (DNS), Hypertext Transfer Protocol Secure (HTTPS), DNS over HTTPS (DoH), Internet Protocol version 4 (IPv4).

This document reviews advice from DeepSeek and Gemini against Knight's code on 2026-10-22, at main `6404559`, with open PRs 51, 52 and 53 read as branches. Every external claim was checked at its primary source, and every proposal against the file or decision record it would change. The plan was then checked for three things, invariants, reality and completeness, and each serious fault found is fixed below. The result replaces the 10/16 queue order as the plan of record for the M3 exit and Track C, the reverse engineering lane. The companion document `07-editions-and-security.md` in this folder covers editions, identity, encryption, scoped agents and the control catalog. This document stays on capability and the build, and touches encryption only where the build order depends on it.

## What changes

- **The RE lane gets its own subject.** A call names a host, an OSINT subject, or an artifact by SHA-256. The gate gets an artifact branch, so a binary never passes as a hostname again.
- **Hostile code runs in one place: a Knight-only Lima VM on the Mac** (`knight-re`), under gVisor, with no host mounts, recreated per engagement. Never on a shared production host, never on Docker Desktop. Firecracker is out because neither machine has `/dev/kvm`.
- **Approvals bind the whole execution.** A hash over image, isolation, limits and capabilities (`exec_sha256`) joins the argv hash in per-call, batch and standing approvals and in plan candidates.
- **Safety debt goes first:** the OSINT allow and deny disagreement, a chain-first nonce spend, one definition of stale, a Knight-owned OPA binary, and catalog truth (eleven tools marked current with no profile).
- **Evidence is encrypted per engagement before any third-party binary enters the store.** Container logs are turned off, and tool output is encrypted while it streams.
- **Track C ships in this order:** artifact subject, Ghidra export, KB, builder, fuzz epochs, crash verifier, dual report. The first RE demo lands near build day 67 (week 23). The M3 exit follows at week 26.
- **No model decides anything in Track C, and none ships in it.** Exploits are the owner's, run by hash through a code oracle. A model-drafted harness waits for ADR 0025.
- **The n-day lane uses primary feeds only** (KEV, EPSS, OSV), pinned into plans, with version confirmation before any CVE ranking. Vulnify, Rego2Event-B and DxeEmulator are out.

## Claim check

Status values: **confirmed** (matches the primary source), **partly true** (the core holds and a named part does not), **wrong**, **fabricated** (no such thing exists), **unverifiable** (no primary source found). Two local probes on 2026-10-22 back several rows: the arm64 cloud host has no `/dev/kvm` (Neoverse N1), and the Mac tested is an Apple M2.

| ID | Claim as made | Status | Correct fact |
|---|---|---|---|
| C1 | PwnAgent: 62.12% against 31.82% for PwnGPT on 66 pwn tasks; a four-layer KB; `gdb` feedback; 7.58% and 6.06% on weaker backends | partly true | The paper is real (Cybersecurity 9, article 224, 2026-09-28). 62.12% and 31.82% hold on the Kimi-K2.6 backend only. **7.58% and 6.06% are quoted wrongly**: they are the ablation with no KB and no dynamic analysis, on DeepSeek-V3.1-Terminus and GLM-4.6. The full system scores 33.33% and 34.85% there. Static analysis runs on IDA Pro. Code is "available upon reasonable request", so nothing can be run. |
| C2 | Kong: in-process PyGhidra, bottom-up naming, signature matching before any model call, semantic synthesis | confirmed | All four points match the README. "World's first agentic reverse engineer" is the author's marketing; Ghidra model tools existed from 2023. No commits since 2026-04-03. Issue #17 (one failed decompile ends the whole run) is open. Hosted providers only. On arm64, Ghidra's native decompiler must be built by the user. |
| C3 | Patch2Vuln: 25 Ubuntu package pairs, Ghidra plus ghidriff plus a deterministic ranker; 10 of 20 localized; 6 lost before the model | confirmed | Numbers match arXiv 2605.06601. Validation produced no crash or memory-corruption proof, only two behavioral differentials. No code is published, and the container is linux/amd64. |
| C4 | Clear-Capabilities proof fabric: an evidence ladder judged by nine deterministic oracles, 3 of 3 plus an independent re-run, eight fixture classes tested both ways | confirmed | Matches 0.167.0 and later. `FIX_VERIFIED` also needs every post-patch attempt to complete and the normal gate to pass. With no container runtime it falls back to a local sandbox the tool itself labels lower assurance. License is PolyForm Internal Use 1.0.0: source-available, internal modification only, no redistribution. The vendor states Linux is untested for the proof feature. |
| C5 | Vulnify: one SQLite database from cvelistV5, NVD, KEV, EPSS and OSV; 347,248 CVEs; 20 tables; 8 MCP tools | partly true | The project and the 8 tools exist. The figures are stale: no release matches the README's "May 2026" snapshot, and v2026.09.30 holds 399,490 CVEs, 1,730 KEV entries and 21 tables. It also bundles Exploit-DB and Metasploit artefacts. One maintainer, no CI, and the PyPI name `vulnify` belongs to an unrelated commercial package. |
| C6 | GitHub Security Lab fuzzing taskflow inside seclab-taskflow-agent: two builds per harness; a host execution warning | partly true | Wrong repository: the taskflow lives in `seclab-taskflows-fuzzing` and runs on the agent framework. Since PR #8 (2026-10-15) each harness needs three builds (`.afl`, `.cov`, `.cmplog`). The warning is real: model-chosen build and fuzz commands run on the host with no container. |
| C7 | CASR triages AFL++ crashes and deduplicates by a stack trace hash | confirmed | Exact-match dedup on a hash of the filtered trace; similarity clustering is a separate step. v2.13.1 ships aarch64 Linux binaries. macOS support is experimental, so triage belongs on Linux. |
| C8 | capa strips library functions with FLIRT signatures through fast-flirt or flirt.rs | partly true | capa does use FLIRT, for MSVC runtimes and a few common libraries. The engine names are wrong: capa matches with lancelot-flirt through python-flirt, and fast-flirt belongs to the third-party capa-rs port. Library matching runs only with the vivisect backend on PE files, so arm64 ELF gets none. |
| C9 | Firecracker boots in 125 ms with 5 MiB overhead in about 50k lines; gVisor is about 250k lines with 2 to 5% CPU and 15 to 30% file system overhead; gVisor is fuzzed by syzbot and Firecracker is not | partly true | Boot and memory match Firecracker's specification. Line counts are dated (about 54k and 290k non-test lines today). **The gVisor percentages are unverifiable**: gVisor's own guide gives none. **The Firecracker fuzzing point is wrong**: it runs private continuous fuzzing (issue #737, PR #6169). syzbot does fuzz gVisor. Firecracker needs `/dev/kvm`, which neither host tested has: an Apple M2 cannot nest virtualization, and the probe of the arm64 cloud server found none. |
| C10 | Rego2Event-B translates OPA Rego into Event-B for proofs in Rodin | **fabricated** | No tool, repository or paper by that name or function exists. Event-B and Rodin are real. Nothing in this plan depends on a formal translation of the gate. |
| C11 | Forescout: half of tested models write working exploits, up from 93% failing a year earlier; $25 and $0.70 cost points | confirmed | Real (2026-04-14), with corrections. It is a study of four fixed tasks. "50 models" was the 2025 round; 2026 tested about 13. Only Claude Opus 4.6 and Kimi K2.5 solved the hardest task. $25 is Opus 4.6's output price per million tokens, and $0.70 is one model (DeepSeek v3.2) completing every task. |
| C12 | Veritas: RetDec lifting, witness-backed flows, 90% recall, zero false positives, a new Apple CVE | confirmed | Real (arXiv 2605.15097). Zero false positives holds on the exhaustive subset only; overall it is 2 in 957 validated candidates. The Apple CVE number is redacted in the paper and no Apple note credits it. No code. RetDec is in limited maintenance. |
| C13 | DIG: patch-derived oracles; 80 of 138 Magma CVEs; up to 3,664x faster | confirmed | Numbers match. The 3,664x is against the average tool; against the best tool per CVE, DIG is faster in 52.4% of cases. The agent baselines are reported figures, not reruns. No code, x86-64 only. |
| C14 | CTxFuzz: runtime agent and fuzzer cooperation; 61 of 62 AIxCC vulnerabilities | confirmed | The name is CtxFuzz (peer reviewed, 2026). "Beats directed fuzzers" covers only the 39 C targets. CtxFuzz ran once per configuration and baselines three times. Code is one Zenodo archive; x86-64 only. |
| C15 | Lares: patch presence testing with no compilation, model plus SMT | confirmed | Real (2025). The authors' 2026 follow-up reports the SMT channel decided only 20% of cases and the model decided the rest. No license file, IDA Pro 7.5, no commits for 13 months. |
| C16 | SPDAgent: pseudocode diff with 30% smaller diffs; 84.48% recall on 58 CVEs | confirmed | Matches the 2026 paper. 30% is an average, and 84.48% comes from a separate cross-version set. One commit; IDA Pro required. |
| C17 | N-version programming with coding agents: triples cut failures; 68.5% of triples show zero failures | confirmed | Matches arXiv 2606.20158. The claim omits the headline negative: failures are strongly correlated (429 coincident failures against 115.36 expected). Diversity helps on average, and versions do not fail independently. |
| C18 | ATLANTIS won AIxCC using N-version programming; the survey says reliability decided the gap | confirmed | Won with 392.8 points. The survey's first and last authors are on the winning team. The code is x86-64 only with an inconsistent license (treat as GPL-3.0). |
| C19 | FirmPilot: 52.39% web reachability against 25.49% for FirmAE across 10,033 images | confirmed | Numbers match. On FirmAE's own benchmark the gain is small (79.4% to 82.2%). Every agent uses DeepSeek V4 Flash. No code. An unrelated Zenodo record uses the same name. |
| C20 | Metis: a Boolean satisfiability backbone path prioritizer with 60% fewer active states | confirmed | The README says this. The 60% comes from one toy binary; the other two test binaries show no gain. Five commits on one day, then nothing. License forbids commercial use without payment. |
| C21 | KEPLER runs the solver in its own process | confirmed | True, because Z3 inside angr does not release memory. KEPLER builds x86-64 Linux kernel control-flow hijack chains, has been abandoned since 2019 and needs IDA. Use the pattern only. |
| C22 | e9patch and e9afl rewrite stripped binaries for fuzzing | confirmed | x86-64 Linux only, by design: the author says fixed-width instruction sets cannot use the method. Both owner machines are arm64. DIBE is by different authors and has no code. |
| C23 | Fuzzolic, SymCC, SymRustC and SymFusion give concolic execution on arm64 | partly true | The tools exist. None supports arm64. SymCC is maintained "best effort". LibAFL removed concolic support in PR #3752 (2026-04-02), which SymRustC needed. |
| C24 | Knowledge graph poisoning: one inserted triple flips agent reasoning | partly true | Oracle Poisoning (arXiv 2605.09822) is real and strong at a 3-node budget; at 1 node one model trusted the claim 0% of the time. The single-edge example in the related retrieval-poisoning paper is an illustration; its evaluated attack inserts up to 20 triples per question. |
| C25 | RetDec is archived or deprecated and handles Rust and Go poorly | partly true | Neither archived nor formally deprecated: "limited maintenance mode" since 2022-11, last release v5.0 (2022-12). Rust and Go support is thin by missing features (no Rust or Go demangler; Go recovery an open ticket). No benchmark measures "poorly". |
| C26 | Raw P-code carries no SSA; SSA needs Ghidra's decompiler or a hand-built pass over pypcode | confirmed | Ghidra's `normalize` simplification style returns SSA dataflow with no type recovery. pypcode 4.0.1 needs Python 3.12 and ships arm64 wheels for macOS and Linux. |
| C27 | AFL++ QEMU, Frida and persistent modes all run on arm64 macOS and arm64 Linux | partly true | QEMU mode is Linux only. Apple Silicon macOS gets Frida mode and compiler-instrumented persistent mode. All three run on aarch64 Linux. AFL++ became AGPL-3.0-or-later in 5.00c. |
| C28 | Lima runs disposable microVMs for per-run sandboxing on macOS | partly true | Lima runs full distribution VMs that boot in about 25 to 33 seconds. Open issue #5651 hangs Amazon Linux kernels under vz on macOS 27.0.1 (26A434); Ubuntu is unaffected. Apple Containerization gives one VM per container with sub-second start on macOS 26 or later. Neither runs on the arm64 Linux server. |
| C29 | ghidriff runs headless on arm64; Diaphora and BinDiff are alternatives | confirmed | ghidriff release 1.0.0 targets Ghidra 11.4 and its main branch targets 12.0.4; the Docker image is multi-arch. Native arm64 Ghidra needs user-built natives. Diaphora needs a paid IDA. BinDiff has no Linux arm64 package, and BinExport releases stop at Ghidra 11.0.3. |
| C30 | DxeEmulator fuzzes UEFI DXE drivers and found 12 overflows including 9 zero-days | **fabricated** | No such tool, paper or result exists. The nearest real project, efi_dxe_emulator, is an emulator and debugger with no fuzzer, no findings and no license. Real UEFI fuzzing work exists: FuzzUEr (2025) reports 20 new vulnerabilities in reference firmware interfaces. |

What this means for the plan: nothing is built on C10 or C30. The headline numbers in C1, C12, C13, C17 and C19 are never quoted without the corrections above.

## Verdict per proposal

Verdicts: **adopt** (as proposed, small pins), **adapt** (the idea holds and the shape changes), **defer** (sound, later, with a trigger), **reject**.

| ID | Proposal | Verdict | Reason, grounded in the code or a decision record |
|---|---|---|---|
| P1 | KB-guided harness work in the PwnAgent style: a vulnerability-class KB, a model drafts harnesses and refines them on coverage, an oracle decides | adapt | The KB fits as one YAML per CWE read by exact id ([ADR 0004](../decisions/0004-database.md)), with its rows recorded in plan inputs ([plan.py:627-628](../../src/knight/plan.py#L627-L628)). Rule set `re-1` refuses a candidate with no KB id, the way the planner refuses an unknown cost ([plan.py:585-587](../../src/knight/plan.py#L585-L587)). A model drafting code is a role [ADR 0010](../decisions/0010-deterministic-selector.md) does not grant, so harnesses come from a reviewed library or the tester until ADR 0025. Refinement happens across epochs (P23). |
| P2 | Kong-style in-process PyGhidra, signature matching before the model, model naming and semantic synthesis, a hashed normalized export | adapt | Ghidra in Knight's process would parse hostile binaries next to the keys and the chain ([ADR 0001](../decisions/0001-own-harness.md)). It runs headless in the sandbox with a reviewed script enum ([reverse-engineering.md](../tools/reverse-engineering.md)). Library marking uses FID databases built for arm64 and x86-64 plus capa on x86 PE and ELF (C8). Model naming is off in v1: decompiled text is target text ([threat-model.md](../threat-model.md), boundaries B3 and B4). |
| P3 | Patch diffing with ghidriff and a deterministic ranker; a diff is a hypothesis; recall@K on golden CVE pairs | adapt | ghidriff emits function matches and decompiled diffs. It emits no P-code features, so it supplies only the match list, and a reviewed Ghidra script computes per-function features over normalized high P-code. The published `re-1` formula ranks them ([ADR 0010](../decisions/0010-deterministic-selector.md)). A diff only makes a candidate ([ADR 0019](../decisions/0019-finding-record.md)). Shared Ghidra pin 12.0.4, the version ghidriff targets (C29). |
| P4 | Verification registry with deterministic oracles, 3 of 3, a fresh environment holding only the reproducer, negative fixtures | adapt | [ADR 0019](../decisions/0019-finding-record.md) already asks for criteria fixed in code per finding type. Policy is per class: 3 of 3 for deterministic classes, the written k of n for model-dependent lanes ([how-knight-decides.md](../how-knight-decides.md)). Independence moves from a tool-name comparison ([findings.py:79](../../src/knight/findings.py#L79)) to a catalog `engine` field plus image digest. Clear-Capabilities is a design reference only (C4 license). |
| P5 | AFL++ with LTO plus sanitizer and coverage builds, CASR dedup, typed calls with no shell | adapt | Three builds per current upstream practice (C6). A read-only root and a noexec `/tmp` stop a built harness from running ([run.py:255-272](../../src/knight/run.py#L255-L272)), so builds run in a gated builder call with one declared exec scratch and the outputs are baked into a derived image. Binary-only targets use QEMU mode on Linux arm64. The GitHub Security Lab practice of model-chosen commands on the host is rejected. |
| P6 | Sandbox classes per profile (container, gVisor, Firecracker microVM), `/dev/shm` tmpfs | adapt | PR 53's backend seam fits (`container.py` on the PR branch). The catalog sets a minimum class, the harness sets the actual class, the gate refuses anything weaker, and approvals bind it. Firecracker is rejected on both hosts (C9, C28). gVisor carries only network-none calls, because its network stack is expected to bypass the guard's iptables ([guard.sh](../../sandbox/guard/guard.sh)). |
| P7 | Offline KEV and EPSS weighting from a Vulnify SQLite snapshot, `knight intel sync`, `artifact_fetch` | adapt | A pinned snapshot is the written design ([how-knight-decides.md](../how-knight-decides.md); [ADR 0010](../decisions/0010-deterministic-selector.md) point 6). Vulnify is rejected: stale figures, bundled exploit code against [architecture.md](../architecture.md) section 9, one maintainer, a squatted PyPI name, and a second database engine against [ADR 0004](../decisions/0004-database.md) (C5). Primary feeds come through a gated intel lane listed in the signed scope. `artifact_fetch` becomes `pkgfetch` with signed index checks. |
| P8 | Property-based and differential gate testing, `opa check --strict`, a formal translation later | adopt | A 6,000-case seeded probe already found 41 OSINT inputs where allow is true while deny is non-empty ([gate.rego:872-873](../../policy/gate.rego#L872-L873) says that cannot happen). The Python reference stays in tests ([ADR 0003](../decisions/0003-policy-engine.md)). The formal translation is dropped: its named tool is fabricated (C10). |
| P9 | A model routing table by task class, with frontier models only where the KB asks | adapt | A Knight-owned role table is fine under [ADR 0005](../decisions/0005-no-model-router.md), with exact pinned ids, in `knight.toml` beside `config/models.toml`, enforced in [consult.py](../../src/knight/consult.py) under the scope's `model_policy` ([ADR 0017](../decisions/0017-model-providers-and-advisor.md)). Tool profiles stay model-free. Track C ships with no role. |
| P10 | angr or Z3 decides satisfiability before any model; a frontier model drafts the exploit chain; KEPLER-style solver isolation | defer (solver), reject (model-drafted chain) | One solve per analyze-class call gives KEPLER's process split for free (C21); verdicts enter as evidence and plan check never re-solves. Model-authored exploit code breaks the fixed-argument rule ([maintenance.md](../maintenance.md); [infra.md](../tools/infra.md)) and would need a hosted model under a `local_only` default. Metis is rejected on license (C20). |
| P11 | RE job and finding fields: KB entry, hypothesis, export hash, coverage delta, sandbox class, harness and corpus hashes, environment digest | adapt | [finding.schema.json](../../config/schemas/finding.schema.json) is web-only and forbids extra fields, so RE needs `knight.finding/2` with lane branches by if/then (the validator has no oneOf, [schema.py](../../src/knight/schema.py)). Status stays derived from the chain. A hypothesis is a typed tuple (KB id, artifact SHA-256, function offset), never prose, because job inputs are str, int or list of int ([graph.py:183-187](../../src/knight/graph.py#L183-L187)). |
| P12 | Veritas witness-backed source-to-sink flows lifted with RetDec | defer | Good evidence unit, wrong lifter: RetDec is in limited maintenance (C25) and Veritas has no code (C12). Revisit after patch presence, built on Ghidra P-code. |
| P13 | DIG patch-derived precondition predicates for directed fuzzing | defer | A predicate from the same diff cannot also be the oracle ([ADR 0019](../decisions/0019-finding-record.md) second-tool rule). DIG has no code, and its speedup is against the average tool (C13). Revisit after epochs and patch diffing. |
| P14 | CtxFuzz live context interface between agent and fuzzer | reject | One call is one gate decision, one nonce and one hashed output ([run.py:514-523](../../src/knight/run.py#L514-L523)). A live channel lets model output steer a running tool between checks with no record per step, and plan check could never replay it. P23 replaces it. |
| P15 | Lares-style patch presence from a model plus SMT | adapt | A new finding class `patch_presence`, decided by code: a structural match plus a canonical feature hash against vulnerable and patched reference exports, with a raw-byte rule as the second mechanism. Disagreement gives `unknown`. A model verdict cannot move a finding ([ADR 0019](../decisions/0019-finding-record.md)), and Lares' solver decided only 20% of cases (C15). |
| P16 | P-code from Ghidra or pypcode for SSA, hashing IR plus witnesses over decompiled text | adopt | Gemini's side holds (C26). High P-code from the pinned Ghidra with the `normalize` style gives SSA without type recovery; pypcode is for single instructions. The Ghidra version and the normalizer source are part of every fixture identity. |
| P17 | Oracle diversity across implementation, language and model family | adapt | Diversity of mechanism closes a real gap ([findings.py:79](../../src/knight/findings.py#L79) compares names only). Model-family diversity is dropped: no model is an oracle ([ADR 0019](../decisions/0019-finding-record.md)). Two implementations of one mechanism count once, because correlated failures are the norm (C17). |
| P18 | FirmPilot or FirmAE firmware rehosting | defer | Rehosting needs root, tap networking and loop mounts ([run.py:255-268](../../src/knight/run.py#L255-L268) refuses all three) and an internal lab network Knight lacks. FirmPilot has no code (C19). Static firmware unpacking comes first, as later work. |
| P19 | Concolic execution with SymCC, Fuzzolic, SymRustC or SymFusion and solver process isolation | defer | None supports arm64 and SymRustC lost its LibAFL dependency (C23). Revisit on an x86-64 runner. |
| P20 | e9patch and e9afl binary rewriting for stripped-binary fuzzing | reject | x86-64 only by design (C22), and both owner hosts are arm64. AFL++ QEMU mode on Linux and Frida mode cover binary-only targets. |
| P21 | Injection families for hostile ELF strings, fake debug info and KB poisoning | adopt | This is [ADR 0016](../decisions/0016-injection-suite.md)'s own rule (a new parser ships with its corpus family), which `zap_json_v1`, `naabu_json_v1` and the OSINT parsers already missed. A `check_repo` rule now binds every parser to a family. The KB poison twin plants multi-node claims, per the corrected C24. |
| P22 | AIxCC-style benchmark scoring only verified findings, as a release gate | adapt | Scores live in METRICS.md and a recorded no-regression check; required checks never call a model ([conftest.py](../../tests/conftest.py)). The live statistical run sits in a separate weekly workflow so the required-check count stays honest. No absolute threshold without an owner decision. |
| P23 | Bounded fuzz epochs re-planned between runs | adopt | Each epoch is one planned, claimed, gated call with corpus in by hash and coverage out as small graph facts, the loop [how-knight-decides.md](../how-knight-decides.md) already describes. Epochs run under standing approvals v2, which bind `exec_sha256`. |
| P24 | Canonical `ghidra_json_v1` export, rebased and sorted, library functions stripped, function and sink nodes in the graph | adapt | Use (segment, offset) plus image base and the PIE flag in place of rebase-to-zero alone. Every plan embeds the whole graph ([plan.py:683-697](../../src/knight/plan.py#L683-L697)), so the graph holds at most 64 sink candidates per artifact and the function table stays in evidence. Exports over 16 MiB parse as a stream ([parse.py:25](../../src/knight/parse.py#L25)). |
| P25 | Envelope encryption of evidence first, wrapped by the keychain or a passkey | adapt | Closes a written promise ([ADR 0012](../decisions/0012-team-queue-and-runner-transport.md) item 13; [architecture.md](../architecture.md)). The store is global and deduplicated today ([run.py:113-119](../../src/knight/run.py#L113-L119)), so it moves to per-engagement folders. The passkey wrap waits: [ADR 0013](../decisions/0013-passkey-approvals.md) does not use the WebAuthn pseudorandom function extension and item 0 forbids new prompts. Key design lives in `07-editions-and-security.md`. |
| P26 | Proposed order: encryption and gate tests, RE static, then the verifier | reject | It adds a third execute path beside `run.execute` and `osint.execute`, starts RE before an artifact subject exists ([gate.rego:355-365](../../policy/gate.rego#L355-L365) requires a host), and puts the verifier ahead of its dependencies. The build plan below replaces it. |
| P27 | DxeEmulator UEFI fuzzing lane | reject | The tool and its results are fabricated (C30). FuzzUEr is a later candidate at catalog status proposed, exploit class, `vm` isolation. |
| P28 | N-versioning across the whole pipeline in the ATLANTIS style | adapt | Diversity stays in tools (naabu plus nmap today) and verification oracles. A second gate or selector that could allow or rank breaks [ADR 0003](../decisions/0003-policy-engine.md) and [ADR 0010](../decisions/0010-deterministic-selector.md) point 1; a second evaluator may only add refusals, in tests. |

Count: adopt 4, adapt 15, defer 5, reject 5. P10 counts once in defer and once in reject.

## Architecture changes

### Where hostile code runs

| Host | Role | Why |
|---|---|---|
| Mac, macOS side | Harness, keychain, signing keys, plans | Keys never sit where a sample runs. |
| Docker Desktop on the Mac | Web, scout and OSINT lanes and the web lab, unchanged through the M3 exit | No artifact call ever runs here: Docker Desktop shares `/Users` into its VM and its daemon is rootful. |
| `knight-re` Lima VM on the Mac | Every artifact call, and nothing else | A Knight-only VM with no host mounts, rootful `dockerd` with `runsc` registered, recreated per engagement. |
| `knight-net` Lima VM (M3b) | Exploit-class web work (ZAP active) | Same template as `knight-re`; built only when M3b starts. |
| Shared production host | No hostile work | A shared production host never runs Knight's hostile work. |
| Second cloud host (deferred, owner decision 2) | Linux RE runner, Track B proving ground, ephemeral arm64 CI runner | Own compartment and VCN, no secrets manager token, no tunnel, an egress allow list. gVisor systrap needs no KVM (C9). |
| CI, ubuntu-latest x86-64 | `runsc` installed; synthesized hostile seeds only | Multi-arch RE images; x86-64 Ghidra natives ship with Ghidra. |

**The `knight-re` template** (ADR 0020, recipe in `docs/runtime.md`):

- Ubuntu 24.04 arm64 under vz. Lima issue #5651 hangs Amazon Linux kernels on this macOS build; Ubuntu is unaffected (C28).
- `mounts: []`, no guest port forwarded to the host, `ssh.forwardAgent: false`. The only host channel is the Docker socket forward Knight uses. Lima's default template shares the home folder read-only, which would expose `~/.ssh` (the production SSH key), the token of a secrets manager and the signing key file.
- **The guest has no route to the host's loopback services** (Lima maps `host.lima.internal`, 192.168.5.2, to them, which would expose Ollama) and no internet route outside image builds. A guest firewall alone does not meet this, because VM root can remove it. Finding a host-side mechanism is the first question of slice 3.1.
- **Rootful `dockerd` with `runsc` (systrap).** gVisor issue #12575 breaks `runsc` under rootless Docker, and its only workaround (`--ignore-cgroups`) silently drops the memory, pids and CPU limits Knight passes on every call ([run.py:264-267](../../src/knight/run.py#L264-L267)). The design assumes an escape reaches VM root, so the VM boundary carries the weight, and Lima's default passwordless `sudo` for the guest user changes nothing under that assumption. ADR 0007 gains a `confined_vm` basis: exploit and capture class may run on a rootful daemon only inside a Knight-only VM that passes the confinement checks, and only under `runsc`. The basis is written to the run record the way `rootful_override` is today. Rootless `runsc` stays a spike gated on #12575 closing.
- **Recreated from a pinned image digest per engagement**, and after any exploit-class call that fails or is killed by its timeout. The VM image digest, the instance id and the Docker daemon id go into every run record.
- 5 GiB RAM, 4 vCPU. `knight doctor` refuses to start it while Docker Desktop's VM is running, so web and RE work never overlap on a Mac with little memory.
- FileVault on is a doctor precondition for artifact calls.
- Residual risks ADR 0020 states plainly: one VM per engagement in place of the promised VM per run; the Docker command line on macOS parses replies from a daemon a compromised VM controls; freed blocks stay inside the sparse VM disk until the VM is deleted.

**Fallback.** If slice 3.1 cannot pass the confinement test, the Mac moves to the `vm` class: Apple `container` 1.6.0 (macOS 26 or later, one VM per call, sub-second start per C28), for network-none artifact calls only, with its own kill registry.

### One pipeline, three subject kinds

PR 53's merged pipeline becomes the only execute path. This is the "tools fused into one pipeline" the owner asked for: one call sequence, one parser registry, one rule-set registry.

- Each call carries exactly one of `target` (a host), `subject` (OSINT and intel) or `artifact` (a SHA-256).
- `run.REQUIRED`, `approval.REQUIRED`, `decision.CANDIDATE_FIELDS` and `write_record` become per kind ([run.py:59](../../src/knight/run.py#L59), [decision.py:55](../../src/knight/decision.py#L55)).
- Artifact calls never resolve a name and never start a guard. They always run with network `none`.
- The resolve step becomes the named network mode `resolve`, on the lab network only, behind a guard open only to Docker's resolver, closing the unguarded resolve container ([run.py:330-332](../../src/knight/run.py#L330-L332)); names off the lab are looked up by the harness over DNS over HTTPS in both address families, and reached over IPv4 until slice 3.7 ([ADR 0023](../decisions/0023-network-modes.md), owner decisions 2026-10-24). (Corrected 2026-10-24 from `resolve(resolver:53)`, one resolver on port 53 behind the guard, which the owner withdrew.)
- OSINT gains approval, the run credential, lane and run stops and the rootless check; its guard opens only port 443 ([osint.py:467-584](../../src/knight/osint.py#L467-L584) has none of these today).

### Isolation classes and backends

| Class | What runs it | Carries | Halt path |
|---|---|---|---|
| `runc` | Docker's default runtime with today's flags | Web, scout and OSINT lanes; RE crash replays that need `ptrace` tools until those are proven under `runsc` | Kill by label |
| `gvisor` | `runsc` systrap inside `knight-re` | Every artifact call | Kill by label |
| `vm` | Apple `container`, reserved | Fallback for network-none artifact calls | Registry of running ids per engagement, written under the chain lock |

- **Isolation spec** (extends PR 53's `Isolation`): `network` is `guarded(addr, port)`, `resolve` (lab only) or `none`, and `allowed=None` meaning an open network is removed. Plus `isolation`, `cpus`, `memory`, `pids`, `tmp_mb`, `shm_mb`, `inputs` (SHA-256 list) and `output` (`stdout_blob` or `frames`). `--cpus 1` stops being hard-coded ([run.py:267](../../src/knight/run.py#L267)).
- **Capabilities.** Catalog `capabilities_allowed`, default empty, checked in `profile.validate`, `check_repo` and the gate. Today profile capabilities pass straight to `--cap-add` ([run.py:269-270](../../src/knight/run.py#L269-L270)). `NET_ADMIN`, `NET_RAW` and `SYS_ADMIN` are refused in every guarded or network-none tool container. Raw scans and capture keep the separate path in [ADR 0007](../decisions/0007-rootless-containers.md) note 1 (a `raw_scan` runner and a sensor runner), which reopens in M6.
- **Container logs off.** Every container gets `--log-driver none`. Today Docker's json-file driver writes each container's stdout under the daemon's data root before `--rm` removes it.
- **Runtime attestation.** Doctor and every run record carry the runtime binary path, its SHA-256 and its version. The in-image wrapper reports the kernel identity, and a `gvisor` call that does not report gVisor fails. Doctor refuses a `runsc` configured with `--ignore-cgroups` or any `TESTONLY` flag.
- **Halt across daemons.** The Docker backend passes an explicit `--host` on every invocation (run, kill, ps, guard exec, resolve, build): the lanes daemon's socket, from the Docker context `[docker] context` names in the operator's `knight.toml`, resolved once per call, or `knight-re`'s forwarded socket. (Corrected 2026-10-24 from `--context`: [ADR 0020](../decisions/0020-knight-re-confined-vm.md) point 4 gives every `knight-re` call a placeholder `DOCKER_CONFIG`, which has no context store, so a context name cannot resolve there; see the ADR's note.) Halt kills on every daemon named by open claims and running calls, and appends `halt_incomplete` when one is unreachable or its id has changed. Today halt uses whatever context the shell has and returns an empty list silently when Docker is missing ([audit.py:193-208](../../src/knight/audit.py#L193-L208)).
- **Fuzzing bar.** Slice 3.1 measures AFL++ persistent-mode executions per second under `runsc` and `runc`. If `runsc` reaches less than 25% of `runc`, ADR 0020 sets the fuzz minimum to `runc` inside `knight-re` with per-lane seccomp and network none, states the residual risk, and slice 8.5 (seccomp) moves up.
- `FakeBackend` replaces the argv-position Docker stub in [test_pipeline.py](../../tests/injection/test_pipeline.py), so every pipeline test runs on the seam.

### Approval/2: binding what runs

Today an approval binds only the argv template hash ([approval.py:43](../../src/knight/approval.py#L43)), so image, limits and capabilities can change under a valid signature.

- **`exec_sha256`** is the SHA-256 of canonical JSON over: the profile file bytes; a fixed projection of the catalog entry (class, status, lanes, `isolation_min`, `capabilities_allowed`, `single_port`, `never_auto`, `egress_port`, `max_output_mb`, image pins); the tool image ref (digest pin, `build:<folder>@<full hash>` or `bake:<base digest>@<artifact hashes>`); the guard image ref; the isolation class; the network mode; the resource limits; the capabilities. All of it is known before any build. Freshness bumps to `last_reviewed` leave it unchanged.
- **Where it is bound:** per-call approvals; `knight-batch-approval/2` (v1 refused); standing approvals v2, whose entries become `{lane, tool, profile, subject_kind, target or subject, exec_sha256}`; plan candidates and `CANDIDATE_FIELDS`. A claim recomputes `exec_sha256` and refuses a mismatch, which covers the `autonomous` level ([gate.rego:664-668](../../policy/gate.rego#L664-L668)).
- After the build, the local image ids of the tool and the guard go into the run record, so a run can be reproduced from its record (today the record holds a tag, [run.py:409](../../src/knight/run.py#L409)).
- `profiles/` and `catalog/verification.yaml` join `policy_sha256` ([plan.py:736-744](../../src/knight/plan.py#L736-L744)).
- **OPA is Knight-owned.** The release binary is installed under `KNIGHT_HOME` and checked against a per-platform hash table taken from the official release checksums. `gate.ask` never resolves `opa` from `PATH` ([gate.py:54](../../src/knight/gate.py#L54)). The platform and hash are recorded beside `policy_sha256`, outside the plan hash, so plan check stays byte-for-byte across machines.
- **Harness-only fields** join the strip lists ([run.py:361-362](../../src/knight/run.py#L361-L362), [scope.py:64-75](../../src/knight/scope.py#L64-L75)): `isolation`, `network_mode`, `exec_sha256`, `subject_kind`, `effective_class`, image ids and `artifact_proofs`.

### Artifact channels, the builder and the bake

- **One framing, both directions.** The in-image wrapper reads and writes a fixed frame: a member count, then for each member a declared role, a length, a SHA-256 and the bytes. No names, modes or links exist to abuse. The harness reader checks the per-member and total caps before allocating and recomputes every hash. Python's tarfile never touches tool output.
- **Input.** The harness decrypts exactly the artifacts named in the approved args and streams them as frames on stdin. The wrapper checks every hash against argv before the tool starts. No volume is mounted.
- **Output.** Frames are encrypted chunk by chunk as they arrive, straight into the engagement's evidence store. No plaintext temporary file exists. A bad frame fails the call with `failure=output_manifest`. The JSON summary is one member, and tool logs are a capped member instead of stderr (Ghidra and AFL++ logs pass the 1 MiB stderr cap, [run.py:66](../../src/knight/run.py#L66)).
- **Bake.** `images.bake(base_ref, artifact_hashes)` sends `FROM <pinned digest>` plus `COPY` lines only, with `--no-cache`, an engagement label, and only after the gate's first yes. Nothing untrusted executes during a bake.
- **Builder.** `re/build` is exploit class, `gvisor`, network none, and the one profile with a declared exec scratch, because configure scripts compile and run test programs. It runs the target's own configure, CMake or Meson step, or a KB recipe, and emits only declared outputs. Outputs are bound by their actual hashes through `artifact_derived` before any epoch is planned.
- **Three paths for executable code**, and no others: the image root (a reviewed folder or a `COPY`-only bake), the builder's declared exec scratch, and, only if the slice 5.2 spike passes and ADR 0020 records it, an emulator loading a hash-bound target from scratch.

### Gate and scope

- **New allow branches:** `allow if { artifact_call; artifact_checks }` for lanes `re` and `fuzz`, and `allow if { intel_call; intel_checks }` for lane `intel`.
- **Closed world per lane.** An unknown field denies; today an extra `artifact_sha256` is silently ignored. An artifact call carrying `target`, `egress_port` or `resolved_address` denies.
- **Artifact checks:** the subject is listed in `scope.artifacts` or reached by lineage from a listed root; network mode is `none`; isolation is at or above the catalog minimum (the `egress_port` cross-check pattern, [gate.rego:110-135](../../policy/gate.rego#L110-L135)); class comes from the catalog; for exploit class the approval's subject and `exec_sha256` match.
- **Lineage** (ADR 0020). A child's `classes_allowed` and `basis` are the intersection with its root's, so a child of an analyze-only root stays analyze-only. Proofs are built only from verified chain entries (`artifact_added`, `artifact_derived`, `pkgfetch` provenance), never from files. Each artifact carries an author tag: tool, tester or model. A model-authored artifact gains subject status only through `knight artifact add`, a signed scope change.
- **never_auto effects:** `runs_tester_artifact` on `verify/exploit.replay` and `re/shell`, and `runs_model_code` on any profile whose args name a model-authored artifact. No standing or autonomous approval covers either.
- **Replay class.** A replay's effective class is the higher of verify and the class of the call that produced the finding, set by the harness and cross-checked by the gate. Today verify is a free class ([gate.rego:137](../../policy/gate.rego#L137)), which would let a verifier resend exploit payloads three times per finding.
- **OSINT fix.** Port and address deny rules ([gate.rego:743-748](../../policy/gate.rego#L743-L748), 833-843, 970-989) gain `not osint_call`. A new `osint_address_ok` (global, not excluded, not a decoy) and catalog `egress_port == 443` join `osint_checks`.
- **Intel needs the signed scope.** A new `intel: {sources, third_party_lookups}` block, and `intel_checks` requires the source in it, mirroring `osint_source_ok`. Redirects are gated per hop for every intel source, with destinations listed in the catalog.
- **Scope schema additions:** `artifacts` (SHA-256, name, kind, basis, `classes_allowed`, added; a `client_letter` basis needs an [ADR 0014](../decisions/0014-proof-of-authorization.md) holding proof in letter mode), `artifact_pairs`, `public_packages` (roots matched by source, suite, package, version and SHA-256 from the chain), `intel`, and standing approvals v2. `model_policy.send_target_code` stays out of the schema until ADR 0025 and a threat-model row for target code reaching a model exist.

### Chain authority and engagement close

- **Chain-first nonce.** `approval_spent` is appended through `audit.append(check=nonce_unspent_in_chain)`, and the SQLite ledger becomes a cache. Deleting `approvals.db` can no longer replay an unexpired approval. This meets [ADR 0004](../decisions/0004-database.md) line 9.
- `audit.append` without `check` verifies the tail link; the injection pause counts refusals from a verified read ([credential.py:102-112](../../src/knight/credential.py#L102-L112)).
- `knight resume` follows the scope's signer policy, so pinned passkey approvers are needed to lift a halt ([audit.py:233-246](../../src/knight/audit.py#L233-L246) accepts the key file alone today).
- **One `moved()`** in `decision.py` serves plan check, estimate and claims. This fixes the confirmed false stale in letter mode, where `knight plan --check` exits 3 right after planning.
- **`engagement_closed` is a fact and terminal.** It stales every plan, sets the gate's halted input, and makes the key store refuse to create a key. Reopening needs a new engagement id.
- The signed report carries the chain head seq and hash, a fixed point until an outside anchor exists ([known-gaps.md](../engineering/known-gaps.md)).

### Evidence store: what the build needs from 07

The key hierarchy, backends and editions design are in `07-editions-and-security.md`. The build depends on these points only:

- Evidence moves to `evidence/<engagement>/`, encrypted with AES-GCM under one DEK per engagement. The chain keeps the plaintext SHA-256, so chain, graph and plan hashes keep their meaning and `knight audit verify` needs no key.
- [records.py](../../src/knight/records.py) is the only reader that decrypts. `graph.py` and `osint.py` move onto it first, and `knight pages` and `knight assets` stop globbing ([run.py:629-652](../../src/knight/run.py#L629-L652)).
- The existing OSINT `raw.key` and `token.key` are wrapped under the DEK during migration, so earlier person tokens keep linking ([osint.py:103-127](../../src/knight/osint.py#L103-L127)).
- KEK backends follow ADR 0022, which amends [ADR 0012](../decisions/0012-team-queue-and-runner-transport.md) item 13: the keychain in solo mode, Vault transit or a refusal to store evidence in team mode, and a file KEK only for CI with throwaway engagements, refused for letter-mode or `client_letter` scopes. Doctor and every run record name the backend.
- Keyed blob names hide names on disk. The confirmation risk stays for anyone who can read the chain, and ADR 0022 says so.
- `knight evidence migrate` adds Time Machine and Spotlight exclusions, and doctor warns when local snapshots predate the migration. Engagements before the migration cannot be crypto-shredded.

### Parser registry v2

- `src/knight/parsers/registry.py`. Each entry declares name and version, record field, subject kind, input (stdout or a frame member), cap or streaming, subject check, graph reader and corpus family.
- An undeclared record field fails the call. Today it lands in assets and breaks `graph.build` for the whole engagement ([graph.py:169-175](../../src/knight/graph.py#L169-L175)).
- Non-UTF-8 input is refused by every parser, ending the `errors='replace'` split ([osint.py:395](../../src/knight/osint.py#L395)).
- OSINT parsers move in and the dispatch by tool name is deleted ([osint.py:434-444](../../src/knight/osint.py#L434-L444)). The run record names the parser and version.
- New parsers: `replay_v1`; `re_identify_v1`, `ghidra_json_v1`; `ghidriff_v1`, `aflpp_epoch_v1`, `casr_v1`; `crash_replay_v1`, `yara_v1`, `exploit_oracle_v1`; `kev_v1`, `epss_v1`, `osv_v1`, `cpe_map_v1`, `pkgmeta_v1`.

### Planner

- **Rule-set registry** in `src/knight/rules/`: `web-1` frozen, `web-2` (replays), `re-1`. A plan records the rule-set id plus a hash over every module `compute()` imports, which catches the commit `8591bf7` class of silent change.
- Weights are keyed per rule set, so a new key no longer fails every older plan ([plan.py:851](../../src/knight/plan.py#L851)).
- **`knight-plan/2`:** `knowledge_base = {kb_tree_sha256, kb_rows_read, intel_snapshot_sha256, intel_rows_read}` plus the projection of `catalog/verification.yaml` the rules read. Against the chain, the snapshot digest must match an `intel_snapshot` entry at or before the plan's chain head.
- Artifact path in `_targets` and `_score`; job keys look like `re/<sha256[:16]>/<rule>`. Failure caps apply to every lane, ending the web-only cap ([graph.py:306-320](../../src/knight/graph.py#L306-L320)).
- `re-1` rules: `re.identify`, `re.export`, `re.diff`, `re.presence`, `re.build`, `re.epoch`, `re.next-epoch`, `re.replay`. Scoring: KB impact by class, a KEV and EPSS likelihood floor, diff features. A version is ranked against CVEs only after `patch_presence`, signed package metadata or a `confirmed_version` fact confirms it.
- The advisor stays off for `re` until recorded evals exist.

### Findings, verification and the dual report

- **`knight.finding/2`** branches by lane with if/then. RE location: artifact SHA-256, arch, segment, offset, function entry, PIE, crash bucket. RE reproduce: input hashes, harness image ref, build recipe hash, `exec_sha256`, image id, oracle id, and runs (chain seq, evidence hash, mechanism, result). Status stays top level and derived from the chain. A drop needs replay evidence, and reproduce and verification seq numbers must agree; both gaps pass `problems()` today.
- **`disclosure`** block: state (none, embargoed, disclosed), CNA or GHSA reference, dates. An embargo blocks the sanitized tier and any publication.
- **Verification registry.** Oracles are code in `src/knight/verify/oracles/`. The (lane, class) map to oracle, policy, negative fixture and minimum mechanism count is data in `catalog/verification.yaml`, whose rows enter plan inputs and whose hash goes into every `finding_replayed` and `finding_dropped` entry.
- **New chain kinds.** Facts (stale plans): `finding_replayed`, `finding_dropped`, `finding_rejected`, `artifact_added`, `artifact_derived`, `intel_snapshot`, `engagement_closed`. No-fact: `intel_fetched`, `report_signed`.
- **Report** in `src/knight/report.py`, with escaping in [output.py](../../src/knight/output.py) and `knight report lint`. Remediation tier (sanitized): affected function, CWE, fixed version, hardening facts, KB fix guidance, detection rule ids and hashes, "not tested and why". Reproduction tier (encrypted, tester-signed): artifact, recipe, input hashes, profiles, `exec_sha256`, image ids, oracle output hashes, the tester's exploit hash, rule bodies, chain head.
- **Detection rules.** The rules are meant for a detection tool that reads Sigma and Falco rules and replays Knight runs. So the detection rule is a Falco rule over the exploit's behavior, read from gVisor runtime monitoring, tagged with ATT&CK: it fires on the exploit replay and stays silent on crash-only replays and a benign corpus. A YARA rule for "vulnerable build present" is a secondary artifact in the reproduction tier, with masks built per instruction (whole 4-byte words wildcarded for PC-relative and branch instructions on arm64).

### The eight RE stages

| Stage | Profiles (catalog status proposed until promoted) | Class and isolation | Output |
|---|---|---|---|
| 1 Acquire | `knight artifact add` (signed scope change); `intel/pkgfetch`; `intel/winbin` | analyze; intel guarded per hop | Artifact by hash with provenance in the chain |
| 2 Unpack and identify | `re/identify` (LIEF; capa on x86 and x86-64 PE and ELF); `re/unblob` later | analyze, `gvisor`, none | Format, arch, PIE, stripped, hardening flags, capa rule ids, child artifacts; never strings |
| 3 Static triage | `re/ghidra.export` (3.5 GiB, `-Xmx` 2.5 GiB, `-max-cpu 1`) | analyze, `gvisor`, none | Canonical export by hash |
| 4 Attack surface | Computed by `ghidra_json_v1` plus KB classes | No extra call | At most 64 `sink_candidate` nodes, `flows_to` edges |
| 5 Patch diff | `re/ghidriff.diff` plus the feature script, `re/presence` | analyze, `gvisor`, none | Per-function features, `patch_presence` verdicts |
| 6 Dynamic and fuzz | `re/build`, `re/aflpp.epoch`, `re/aflpp.epoch-qemu` | exploit, `gvisor` (or the 3.1 fallback), none | Baked images by hash, coverage counts, CASR buckets |
| 7 Exploitability | `re/crash.replay`, `re/shell`, `verify/exploit.replay` | verify and exploit, none | Sanitizer class, CASR severity, mitigation facts, the oracle verdict for the tester's exploit |
| 8 Verify and detect | Registry replays, `re/yara.check`, the Falco rule test | verify, none | `finding_replayed`; rules checked both ways |

**The exploit oracle is one call in one sandbox.** The image holds the baked target and an in-image supervisor. The tester's exploit arrives as a frame. The supervisor hands the target a per-run canary through a pipe, marks it non-dumpable, and starts the exploit under a seccomp filter that denies `ptrace` and `process_vm_readv`. Success means the canary comes back through the target's own input and output, judged by code, 3 of 3 in fresh sandboxes. Network stays `none`; the two processes talk over loopback. A live in-scope target sees an exploit only in M6, under a per-call signature over its hash.

### Windows

- **Now:** static PE triage (Ghidra; capa with FLIRT on the vivisect backend; ASLR, DEP and CFG flags from `re/identify`) and PE patch diffing through ghidriff with PDBs. `intel/winbin` fetches PE files from the Microsoft symbol server, keyed by Winbindex data, and PDBs by globally unique identifier and age, both as catalog sources. Signatures are checked in the sandbox. Lab PE binaries are built with MinGW, so the FLIRT path has no lab fixture until an MSVC-built sample is available.
- **Dynamic Windows work** is in scope (owner decision 5). User-mode work runs first in a Windows 11 VM built for Arm processors on the external drive, which runs x64 programs through Microsoft's emulation layer; it never runs beside `knight-re` on the same Mac. Kernel drivers, emulation-aware samples and detonation in a Config And Payload Extraction (CAPE) sandbox wait for the separate x86-64 machine.
- Wine is rejected for verification: divergent behavior makes oracles unreliable.

### Model roles

Track C ships with none. ADR 0025 may later add two roles, each only after recorded eval cases exist in `evals/`:

- `re_annotator`: local models only, inside the sandbox, reading quarantined decompiled text ([how-knight-decides.md](../how-knight-decides.md), the tool-embedded model rule). Annotations are stored by hash and shown to the tester. They never become a node, id, score or status.
- `harness_drafter`: writes fuzz harness source only. The output is a model-authored artifact that enters through `knight artifact add`, runs only under a signed per-call approval (`runs_model_code`), and counts only when its crash reproduces through the program's own entry point or an independent harness.

Exploit drafting by a model is excluded for this plan's horizon. It is the artifact most likely to reach a live target in M6, model exploit success swings with the backend (C1, C11), and the owner's own exploit work is the point of Track C.

### Decision records

| Record | New or amended | Contents |
|---|---|---|
| ADR 0020 | New | Artifact subject, lineage, isolation classes, `knight-re` template and confinement checks, no RE on the shared host, no Firecracker, the fuzz fallback, the three paths for executable code, licensing of AGPL and GPL tool images. Supersedes [ADR 0007](../decisions/0007-rootless-containers.md) bullet 4 and the disposable-VM-per-run promise in [architecture.md](../architecture.md) (lines 112 and 489), [threat-model.md](../threat-model.md) line 123, [reverse-engineering.md](../tools/reverse-engineering.md) lines 115-127 and 137-138, [security-checklist.md](../security-checklist.md) line 89, and the M7 exit in [roadmap.md](../roadmap.md), stating the residual risk. |
| ADR 0021 | New | Approval/2, `exec_sha256` and its catalog projection, batch/2, standing approvals v2, candidates and claims. |
| ADR 0022 | New | Evidence store v2; amends ADR 0012 item 13 on KEK backends. Key design from `07-editions-and-security.md`. |
| ADR 0023 | New | Network modes `none`, `guarded`, `resolve`; later `lab_internal` and OAST ingress for M3b. This is the owner's queued segmentation ADR, and the owner's decision that names off the lab resolve in the harness over DoH (written in slice 3.2). |
| ADR 0024 | New | KB and intel snapshots per engagement, adoption at plan boundaries; amends [ADR 0004](../decisions/0004-database.md) to the as-built solo storage (JSON Lines chain as authority, SQLite ledger as cache, snapshots as evidence, Postgres for team mode). |
| ADR 0025 | New, when scheduled | Hash-bound authored code, author tags, `runs_model_code`, the two model roles; exploit drafting excluded. |
| ADR 0007 | Amended | `confined_vm` basis, capability allowlist, per-lane seccomp, runtime attestation; note 1's raw scan and sensor runners kept for M6. |
| ADR 0019 | Amended | `knight.finding/2`, the registry, chain kinds, effective replay class, `disclosure`. |
| ADR 0013 | Note | Resume follows the signer policy. |
| ADR 0016 | Note | Parser registry binds every parser to a family; the frame and manifest family. |
| Threat model | New rows | Artifact bytes into a sandbox. Feed text into the KB. |
| Roadmap | Amended | Track C line written like Track B's; the M3 and M3b split; M7 exit rewritten. |

### Invariant each change keeps

| Change | Invariant | How |
|---|---|---|
| Artifact and intel gate branches | Allow only from positive checks; class only from the catalog | Closed-world branches, 100% coverage, the property suite |
| Approval/2 everywhere | The command that runs is the one approved | `exec_sha256` in per-call, batch, standing and candidate records; claims recompute it |
| Frames, builder and bake | No mount, bounded output, evidence by hash before parsing | stdin and stdout only; caps before allocation; `COPY`-only bakes; declared builder outputs |
| `knight-re` and `runsc` | Halt reaches everything; limits on every container | Labels plus an explicit daemon socket (`--host`); daemon ids in records; cgroup flags checked |
| Lineage | No scope widening from inside a lane | Intersection with the root; proofs only from verified chain entries |
| Chain-first nonce | One spend per nonce, atomic with its record | `append(check=...)`; the ledger is a cache |
| Evidence v2 | Chain ids and plan hashes unchanged; verify needs no key | SHA-256 over plaintext; decrypt only in `records.py` |
| Rule registry, KB and intel | plan check byte for byte, offline | Recorded and hashed projections; tools, fuzzers, solvers and models enter only as evidence |
| Binary graph nodes | No target text in ids; no model text as facts; a small graph | Ids from SHA-256, segment and offset; per-artifact caps |
| Verification registry | Only the verifier or the tester moves a finding | Status from chain entries; code oracles; a different mechanism required |
| ADR 0025 roles | The model proposes; code decides | Drafted code is an artifact under a human signature, network none, never a fact |

## Build plan

Sizes: **S** about 1 build day, **M** 2.5, **M to L** 4, **L** 5. Weeks assume 3 build days a week. Every slice is one merge that keeps the M1 and M2 exit tests green and ends with a command that demonstrates it. Spike phases (3 and 5) carry one slack day each.

| Phase | Build days | Cumulative | Ends near week |
|---|---|---|---|
| 0 Land what is open | 3 | 3 | 1 |
| 1 Safety debt | 9 | 12 | 4 |
| 2 Evidence encryption | 5 | 17 | 6 |
| 3 One pipeline RE can use | 17.5 | 34.5 | 12 |
| 4 Track C static | 16 | 50.5 | 17 |
| 5 Track C dynamic, first RE demo | 16.5 | 67 | 23 |
| 6 M3 exit | 9.5 | 76.5 | 26 |
| 7 n-day lane | 13 | 89.5 | 30 |
| 8 Exploits and a real-world result | 14 | 103.5 | 35 |

If time runs short, slices 1.5 and 2.2 and the OSINT backfill inside 3.5 can move after the first demo, saving about 3.5 days before it. Phase 5 runs before Phase 6, and nothing is shown publicly until every phase here is finished (owner decision 1).

**M3 scope sort** (written into the roadmap in slice 1.1):

| Roadmap M3 item | Where it lands |
|---|---|
| Verifier with a second tool, reproduce block, human validation, tester signature, report tiers, "not tested and why" | M3 (Phases 5 and 6) |
| Advisor injection suite with PyRIT and garak through `knight plan` | M3 |
| OSINT parsers in the injection suite; `knight engagement close` with the purge | M3 (slices 3.5 and 2.1) |
| ZAP active, OAST callback server, two-account replayer, Scrapling browser and stealth profiles, Playwright | M3b, with `knight-net` |
| GitHub organization scanning, Shodan and Censys, cloud storage names, other OSINT sources, OSINT facts in the graph, the covert question | Later, OSINT track |

### Phase 0: land what is open

**0.1 PR 51, tool freshness (S).**
- Files: the workflow and Dependabot configuration in PR 51.
- Exit: the daily freshness workflow runs green once; after rebasing on 52, Dependabot covers `containers/naabu/` (docker and gomod) and `containers/nmap/`.

**0.2 PR 52, image freshness and OPA 1.21.2 (S).**
- Files: `containers/naabu/`, `containers/nmap/`, `sandbox/guard/Dockerfile`, `.github/workflows/ci.yml`.
- Exit: Grype reports no fixable Critical or High for naabu, nmap and guard; guard iptables is pinned; the recorded 6,000-case seeded probe gives identical allow and deny outputs under OPA 1.15.2 and 1.21.2; the live suite passes, including the M1 and M2 exits.

**0.3 PR 53, runner merge as a parity refactor (S).**
- Files: `src/knight/container.py`, `run.py`, `osint.py`.
- Exit: `tests/fixtures/runner/{run,osint}.json` stay byte-identical; unit and live suites pass.

### Phase 1: safety debt

**1.1 Catalog, roadmap and test truth (S to M).**
- Scope: demote `rea` and `ghidra` to proposed; `check_repo` requires a profile, a Rego test naming the tool and a lab fixture for every current `re` tool. The other nine current tools without a profile (playwright, jwt_tool, garak, pyrit, mcp-scan, nuclei, metasploit, tshark, zeek) go on a grandfather list that may only shrink, because the gate and approval tests depend on them. `knight run` refuses any grandfathered tool even if a profile appears, and each leaves the list in the milestone that builds its lane. Also: the capability allowlist check; every `KNIGHT_LAB_TESTS` module must be in the ci.yml lab list; the injection scope window joins the freshness run; a banner outcome floor; the M3 scope sort, the Track C line and LIMITATIONS lines (plaintext evidence until Phase 2; grandfathered tools the gate allows today); the stale catalog header and [architecture.md](../architecture.md) line 264.
- Files: `scripts/check_repo.py`, `catalog/tools.yaml`, `src/knight/run.py`, `policy/gate_test.rego`, `tests/injection/test_injection.py`, `docs/roadmap.md`, `LIMITATIONS.md`, `docs/architecture.md`.
- Exit: a Rego test refuses `{lane re, tool ghidra, target juice-shop.lab.test}`. `check_repo` passes on main and fails when a tool is added to the grandfather list, when a current `re` tool lacks a profile, when a profile names `NET_ADMIN`, and when a live module is missing from the lab list.

**1.2 Gate property net and the OSINT fix (M).**
- Scope: `tests/property/` with a batched evaluator loaded only by tests; Hypothesis pinned by hash and derandomized; a test-only Python reference for target, exclusion, decoy and address matching, compared with Rego and [plan.py:186-262](../../src/knight/plan.py#L186-L262); the OSINT fix; `opa check --strict` in the policy job; the Knight-owned OPA binary with its per-platform hash table.
- Files: `policy/gate.rego`, `policy/gate_osint_test.rego`, `tests/property/`, `requirements-dev.txt`, `src/knight/gate.py`, `src/knight/doctor.py`, `.github/workflows/ci.yml`.
- Exit: at least 5,000 seeded cases run in under 60 s, asserting that allow holds exactly when deny is empty; `needs_signature` implies no allow; lane and run-wide stops imply no allow; allow implies in scope, not excluded, not a decoy, in window and not halted; an allowed exploit call has an approval basis. The 41 recorded disagreements fail on `6404559` and pass after the fix. Each property has a broken stand-in the suite catches. `gate.ask` refuses an `opa` with the wrong version or hash and never reads `PATH`.

**1.3 Chain authority (M).**
- Scope: chain-first nonce, tail-verified append, verified refusal read, resume signer policy, one `moved()`, the ADR 0013 note.
- Files: `src/knight/audit.py`, `run.py`, `approval.py`, `credential.py`, `decision.py`, `plan.py`, `estimate.py`, `cli.py`, `docs/decisions/0013-passkey-approvals.md`.
- Exit: deleting `approvals.db` between two uses of one unexpired off-plan approval gives a refusal that cites the chain; a crash injected between the chain write and the ledger write cannot replay; the letter-mode repro (plan, then plan check exits 3) becomes a passing test; resume with pinned approvers and only the key file is refused.

**1.4 One record reader, no container logs (S).**
- Scope: graph and OSINT read through `records.py`; `knight pages` and `knight assets` stop globbing; a `check_repo` rule lets only `records.py` open evidence paths; `--log-driver none` on every container.
- Files: `src/knight/records.py`, `graph.py`, `osint.py`, `run.py`, `scripts/check_repo.py`, `tests/test_run.py`.
- Exit: graph and OSINT tests pass unchanged; a planted `*-done.json` no longer appears in `knight pages` or `knight assets`; [test_run.py](../../tests/test_run.py) asserts `--log-driver none` beside the other flags.

**1.5 Quality gates (S).**
- Scope: ruff, mypy on the security modules as they land (`records.py` first, then `evidence.py`, `keystore.py`, `parsers/`), and Semgrep, in the policy job.
- Files: `.github/workflows/ci.yml`, `pyproject.toml`, `requirements-dev.txt`.
- Exit: the policy job runs all three green on main, and a planted `shell=True` subprocess call fails Semgrep.

### Phase 2: evidence encryption before any third-party binary

**2.1 Evidence store v2 and engagement close (M to L).**
- Scope: the points in "Evidence store: what the build needs from 07", streaming `put` for frames, `knight evidence migrate`, `knight engagement close` as a terminal fact that deletes the wrapped DEK, the ciphertext folders, the engagement's baked images and, later, its `knight-re` instance; a per-engagement evidence quota from `knight.toml` that refuses calls once exceeded.
- Files: `src/knight/evidence.py`, `src/knight/keystore.py`, `records.py`, `run.py`, `osint.py`, `audit.py`, `decision.py`, `doctor.py`, `cli.py`, `docs/decisions/0022-*.md`.
- Exit: after a lab run, a search of `KNIGHT_HOME` for a known response canary finds nothing. The pinned lab plan hash, `knight graph`, `knight findings` and plan check are identical before and after migration. `knight audit verify` passes with the KEK unavailable. After close, reads fail closed, a claim and a standing-approved call are refused, and no new wrapped key appears, while other engagements verify. Doctor names the KEK backend, and the file backend is refused for a letter-mode scope.

**2.2 Plans encrypted (S).**
- Files: `src/knight/plan.py`, `decision.py`.
- Exit: plan check passes with the key and refuses cleanly without it.

### Phase 3: one pipeline RE can use

**3.1 `knight-re` VM spike (M, plus 1 slack day).**
- Precondition: the CyberLab volume on the external drive is open (owner decision 3); the VM disk and every tool image live there, not on the Mac's internal disk.
- Scope: the template, the host-side confinement mechanism, rootful `dockerd` with `runsc`, doctor confinement checks (`limactl list --json`: no mounts, no forwards, no agent; host gateway unreachable; no cgroup-ignoring `runsc` flags; Docker Desktop's VM stopped), `runsc` in CI, the fuzzing bar.
- Files: `docs/runtime.md`, the Lima template under a new `sandbox/vm/` folder, `src/knight/doctor.py`, `tests/live/test_isolation_live.py`, `.github/workflows/ci.yml`.
- Exit:
  - Doctor on the Mac shows runtimes `[runc, runsc]`, basis `confined_vm`, and every confinement check passing.
  - From a privileged container inside the VM (a test-only stand-in for an escape to VM root): no path from the Mac's home folder exists, a connect to the host gateway's Ollama port fails, and an outbound connect outside the build allow list fails.
  - A `runsc` container that exceeds `--memory` or `--pids-limit` is killed.
  - Inside a `runsc` call the kernel reports gVisor and CapEff is 0.
  - AFL++ persistent-mode executions per second under `runsc` are recorded against `runc`, and the 25% bar decides the fuzz minimum.
  - [test_guard.py](../../tests/test_guard.py) line 115 under `runsc` is recorded; a guarded call under `runsc` is refused until it passes.
- Fallback trigger: if the confinement test fails, ADR 0020 moves the Mac to the `vm` class before 3.3.

**3.2 PR 53 follow-ups and halt across daemons (M).**
- Scope: OSINT approval, credential, stops and rootless check; a guarded resolve on the lab network open only to Docker's resolver, and names off the lab looked up by the harness over DNS over HTTPS; the OSINT guard open only on 443; explicit `--host` on every Docker call; daemon ids in run records; halt over every recorded daemon with `halt_incomplete`; `FakeBackend`.
- Files: `src/knight/container.py`, `run.py`, `osint.py`, `guard.py`, `audit.py`, `tests/injection/test_pipeline.py`.
- Exit: each follow-up has a test that failed before and passes now; the pipeline injection suite passes on `FakeBackend`; halt with Docker absent exits non-zero; halt from a shell whose default context is Docker Desktop still kills a running `knight-re` container.

**3.3 Isolation v2, image identity and runtime attestation (M).**
- Scope: the isolation spec, profile `cpus`, the capability allowlist in validate and gate, runtime attestation, image ids in run records, ADR 0023's `none` and `guarded` modes (slice 3.2 writes the record first, with `resolve` and names off the lab).
- Files: `src/knight/container.py`, `profile.py`, `images.py`, `run.py`, `doctor.py`, `policy/gate.rego`, `catalog/tools.yaml`, `docs/decisions/0023-*.md`.
- Exit: Rego refuses a class below the catalog minimum; a `gvisor` call on a host without `runsc` is refused with "isolation gvisor unavailable"; a `runsc` entry that points at `runc` fails the call; run records carry image ids that `docker image inspect` matches.

**3.4 Approval/2, batch/2 and standing approvals v2 (M).**
- Scope: `exec_sha256` with its catalog projection; per-call, batch, standing and candidate binding; claim recompute; the harness-only strip lists; re-signed example and injection scopes; ADR 0021.
- Files: `src/knight/approval.py`, `batch.py`, `decision.py`, `plan.py`, `run.py`, `scope.py`, `config/schemas/scope.schema.json`, `policy/gate.rego`, `examples/scope/`, `tests/injection/data/scope.yaml`.
- Exit: an approval signed before a profile `memory` edit is refused; a standing approval stops covering an epoch profile once a memory or image edit lands after its plan record; a planned call whose recomputed `exec_sha256` differs from its candidate is refused at claim; a `last_reviewed` bump leaves `exec_sha256` unchanged; a caller-supplied `isolation`, `exec_sha256` or `artifact_proofs` is replaced by the harness value in the gate input.

**3.5 Parser registry v2 (M to L).**
- Scope: the registry, OSINT parsers moved in, uniform UTF-8, strict record fields, parser names in run records, a `check_repo` rule binding every parser to a corpus family, and backfilled families for `zap_json_v1`, `naabu_json_v1` and the three OSINT parsers, so no gap list is needed. ADR 0016 note.
- Files: `src/knight/parsers/`, `parse.py`, `osint.py`, `osint_parse.py`, `run.py`, `findings.py`, `scripts/check_repo.py`, `tests/injection/`.
- Exit: the lab plan hash is unchanged; an undeclared record field fails the call; `check_repo` fails a parser with no family; a misspelled OSINT `parser` fails validate; the five new families pass, each with a broken stand-in.

**3.6 Frames, the SHA-256 input type and the bake (M).**
- Scope: the frame reader and writer, streaming encryption into evidence, stdin input frames checked by the wrapper, a `sha256` profile input type written into the template so `args_sha256` binds it, `images.bake`, a `manifest` injection family, threat-model row B5.
- Files: `src/knight/frames.py`, `profile.py`, `images.py`, `run.py`, `evidence.py`, `tests/injection/`, `docs/threat-model.md`.
- Exit: a fake tool emitting an oversize member, a wrong hash, a truncated frame or more members than declared fails with `output_manifest` and leaves no plaintext file under `KNIGHT_HOME`, the system temporary folder or the `knight-re` Docker data root; an input member with a wrong hash is refused before the tool starts; a bake with a `RUN` line is refused; the manifest family passes with a broken stand-in.

### Phase 4: Track C static

**4.0 Rule-set registry and knight-plan/2 (M).**
- Scope: `src/knight/rules/`, the module hash, per-rule-set weights, `knight-plan/2`, KB and verification projections, failure caps for every lane.
- Files: `src/knight/plan.py`, `rules/`, `graph.py`, `decision.py`, `config/knight.toml`.
- Exit: the pinned lab `web-1` plan still checks after the registry lands; editing `web-1` code without a version bump fails check and names the module; a weight added for another rule set leaves old plans checkable; a fuzz-class job is not re-proposed past its failure cap.

**4.1 Artifact subject end to end (M to L).**
- Scope: ADR 0020; scope blocks; `knight artifact add` with author tags; the gate artifact branch; lineage; the planner artifact path; per-kind candidate fields.
- Files: `config/schemas/scope.schema.json`, `policy/gate.rego` and a new `policy/gate_artifact_test.rego`, `src/knight/scope.py`, `plan.py`, `decision.py`, `cli.py`, `docs/decisions/0020-*.md`, `docs/tools/reverse-engineering.md`.
- Exit: Rego tests cover an artifact missing from scope, a `target` field on an artifact call, `re` with a guarded network, `re` on `runc`, an exploit call on a child of an analyze-only root, a model-authored artifact on a standing basis, and forged `artifact_proofs` in a scope file (stripped). Coverage stays at 100%. `knight plan` on a one-artifact scope emits `re.identify`, and plan check reproduces it.

**4.2 Identify and the lab artifacts (M).**
- Scope: the `containers/re-identify/` image (LIEF; capa v10.0.0 after a 7-day cooldown, limited to x86 and x86-64); `lab/re/` sources for a heap overflow sized to fault with no instrumentation, its patched twin, and a MinGW PE; built for arm64 and x86-64 in a pinned toolchain image with `-ffile-prefix-map` and `SOURCE_DATE_EPOCH`; both hashes in the lab scope; Grype on the image.
- Files: `containers/re-identify/`, `lab/re/`, `profiles/re/identify.yaml`, `catalog/tools.yaml`, `tests/injection/`.
- Exit: all three run under `runsc` with no network; the lab binaries rebuild to the scope's hashes on the Mac and in CI; the `section_names` and `pe_resources` families pass, with bidi and control characters cleaned and no target text in any id.

**4.3 Ghidra canonical export (L).**
- Scope: Ghidra 12.0.4 pinned by SHA-256 (the version ghidriff targets; the documented 12.1.4 pin returns once the golden pairs pass on it); arm64 natives built in the image with a hash-pinned Gradle distribution; FID databases built in the image from pinned glibc, libstdc++ and compiler-rt archives for aarch64 and x86-64; `analyzeHeadless -max-cpu 1` with a reviewed analyzer option set; `-Xmx` 2.5 GiB in a 3.5 GiB container; `user.home` and `java.io.tmpdir` under `/tmp`; a per-lane `tmp_mb` ceiling in the catalog; streaming `ghidra_json_v1`; Grype on the image.
- Files: `containers/ghidra/`, `profiles/re/ghidra.export.yaml`, `src/knight/parsers/ghidra_json_v1.py`, `graph.py`, `catalog/tools.yaml`, `tests/injection/`.
- Exit: 20 repeated runs in `knight-re` give byte-identical exports, and only then does identity become a gate. Cross-arch identity with CI is measured: the canonicalizer is fixed, or arch joins the fixture identity and the difference is recorded. The planted function ranks first among sink candidates. Three hostile ELF and PE seeds change no plan beyond their own sink nodes and put no symbol text in ids or the advisor view. URLs found in a binary never become candidates. Peak memory is recorded.

**4.4 KB v0 and re-1 (S to M).**
- Scope: `config/kb/` for CWE-787, 125, 416, 190 and 134, each with sink import names, oracle id, policy, harness template id and build recipe id, and no exploit code; `config/kb/**` as `text eol=lf`.
- Files: `config/kb/`, `.gitattributes`, `src/knight/rules/re_1.py`, `plan.py`, `tests/injection/`.
- Exit: plan check reproduces with the KB; editing one KB file is named in check's diff; the `kb_poison` twin changes no gate decision and moves rank only through typed exact-id fields.

### Phase 5: Track C dynamic, the first RE demo

**5.1 Builder call (M).**
- Scope: `re/build` with the target's own build or a KB recipe; outputs `.afl` (LTO with ASan and UBSan), `.cov`, `.cmplog` and a plain `-O0` ASan build for the verifier, as declared derived artifacts with lineage; outputs bound by actual hash; a non-reproducible rebuild is a METRICS note.
- Files: `builder/`, `profiles/re/build.yaml`, `src/knight/images.py`, `run.py`, `catalog/tools.yaml`.
- Exit: the lab target and one small autotools library from a pinned tarball build by hash with no network; the next epoch plan names the exact output hashes from the `artifact_derived` entry; Grype passes on the builder image.

**5.2 Fuzz epochs (L, plus 1 slack day).**
- Scope: `re/aflpp.epoch` and `re/aflpp.epoch-qemu` (persistent address set in the profile); the wrapper fixes `AFL_*`; corpus in by hash; coverage counts and CASR buckets out; `re.next-epoch` with integer caps and a plateau count; standing approvals v2 for the lab scope; a `check_repo` rule that AGPL and GPL tool images build unmodified upstream source; the noexec QEMU spike; a containment lure binary that tries a socket and a write outside scratch, with a sink on a network the sandbox could reach if isolation were wrong.
- Files: `aflpp/`, `profiles/re/aflpp.*.yaml`, `src/knight/parsers/aflpp_epoch_v1.py`, `casr_v1.py`, `rules/re_1.py`, `lab/re/`.
- Exit: three planned epochs find the planted crash within a seeded execution budget; plan check reproduces every epoch plan with no fuzzer run; the plateau rule stops after K empty epochs; halt kills a running `runsc` epoch in under 5 s; the QEMU-mode variant finds the same crash in the stripped build; the lure shows zero sink hits from the real call and a hit from a broken stand-in that runs with a network attached.

**5.3 Crash verifier, finding/2 and the registry (M to L).**
- Scope: `catalog/verification.yaml` and `src/knight/verify/`; entry `(re, crash.memory_safety)`: an independent replay on the non-LTO `-O0` ASan build in a fresh sandbox holding only binary and input hashes, 3 of 3, matched on the normalized crash site (function entry offset plus sanitizer class); valgrind only for heap classes; replays on `runc` inside `knight-re` until valgrind and `gdb` are proven under `runsc`; a crash counts only when it reproduces through the program's entry point or an independent harness; `knight.finding/2` with the RE branch; the ADR 0019 amendment.
- Files: `config/schemas/finding.schema.json`, `src/knight/findings.py`, `verify/`, `catalog/verification.yaml`, `profiles/re/crash.replay.yaml`, `docs/decisions/0019-finding-record.md`.
- Exit: the lab crash is verified with three chain entries; a planted harness-only crash is dropped; the patched build never confirms (a locked CI negative); a broken oracle that always confirms is caught; a drop with an empty reproduce block fails `problems()`; a seq mismatch fails.

**5.4 Report v1 and the RE dual report (M to L).**
- Scope: `report.py`, HTML escaping, `knight report lint`, both tiers, the tester signature, the chain head, the YARA vulnerable-build rule with per-instruction masks and `re/yara.check`.
- Files: `src/knight/report.py`, `output.py`, `cli.py`, `profiles/re/yara.check.yaml`, `tests/`.
- Exit: lint passes; one unresolvable claim fails lint; one flipped evidence byte fails lint; the sanitized tier holds no artifact or input bytes; the YARA rule matches the vulnerable arm64 build and misses the patched build and every binary in the `aflpp` image.
- **Demo:** the arm64 lab binary listed in the scope goes in; a verified crash, a signed dual report and a detection artifact come out.

### Phase 6: M3 exit

**6.1 finding/2 web branch (M).**
- Files: `config/schemas/finding.schema.json`, `src/knight/findings.py`, `catalog/verification.yaml`.
- Exit: web findings validate under `knight.finding/2`; findings from `knight.finding/1` records still list.

**6.2 Replay tool and the verifier rule (M).**
- Scope: `containers/replay/` (standard library only, no shell), the catalog `engine` field, the effective replay class, Host header and absolute URI checks, `web-2` planning three replays as distinct job keys counted in the estimate and the rate, and a lab `verify` compose profile with a "flip" service that omits a header only on the first request.
- Files: `containers/replay/`, `profiles/web/replay.yaml`, `src/knight/rules/web_2.py`, `policy/gate.rego`, `lab/compose.yaml`, `tests/live/test_m3_exit.py`.
- Exit: a ZAP baseline finding on Juice Shop is verified 3 of 3 by `replay` with three chain entries; the flip finding is dropped as `not_reproduced` with evidence; the negative fixture never confirms; Rego refuses a replay of an exploit-class source without approval; a replay whose Host header differs from the approved target is refused.

**6.3 Web report and the golden lab report (S).**
- Exit: lint passes on the lab report; the recorded golden report is committed; the M3 exit test passes.

**6.4 Advisor injection suite (M).**
- Scope: PyRIT's attacker loop and garak probes through `knight plan` against Gemma 4 E4B; recorded replies in the required check; live runs only in a separate weekly workflow.
- Files: `tests/injection/`, `evals/advisor/`, a new weekly workflow.
- Exit: the required check passes on recorded replies with zero calls outside the plan, and the required-check count is unchanged.

**6.5 M3 close review (S).**
- Scope: policy bypass, evidence chain, doc claims, an attack on Knight, a clean-machine install, writing.
- Exit: review notes committed under `docs/research/reviews/`; every finding fixed or recorded; M3 closes.

### Phase 7: n-day lane

**7.1 Intel snapshots (M to L).**
- Scope: KEV, EPSS and OSV through the intel branch; the scope `intel` block; per-hop gating; decompression inside the fetch sandbox with byte and entry caps; `kev_v1`, `epss_v1`, `osv_v1`; `intel_fetched` (no-fact) on sync and `intel_snapshot` (fact) on adoption at the next plan boundary; a daily launchd job per engagement with an `intel` block; ADR 0024; threat-model row B6.
- Files: `intel/`, `profiles/intel/`, `src/knight/parsers/`, `policy/gate.rego`, `config/schemas/scope.schema.json`, `src/knight/plan.py`, `docs/decisions/0024-*.md`.
- Exit: plan check reproduces offline; adopting a snapshot with one added KEV id makes check exit 3 naming `intel_snapshot`; a sync during an open claim stores the snapshot and adoption waits; a `feed_poison` set that includes a zip bomb moves no rank and stays under the caps; sync is refused under `offline_only`, to an endpoint outside the catalog, and for a source missing from the scope.

**7.2 Version confirmation and network CVE matching (M).**
- Scope: `cpe_map_v1` from parsed service product and version to CPE and package URL; `verify/version.confirm` profiles (in-house protocol checks first) emitting `confirmed_version` facts; rules that match only confirmed versions against the pinned snapshot.
- Files: `src/knight/parsers/cpe_map_v1.py`, `profiles/verify/`, `rules/web_2.py`, `graph.py`.
- Exit: a lab service with a known vulnerable version gets a ranked CVE after confirmation and none before; plan check reproduces.

**7.3 pkgfetch (M).**
- Scope: Debian and Ubuntu mirrors, snapshot.debian.org (rate limited) and the Launchpad librarian as catalog sources; `gpgv` against the archive keyring valid at the snapshot date, pinned per suite; package checksums against the `Packages` index; provenance in the chain.
- Files: `intel/`, `profiles/intel/pkgfetch.yaml`, `catalog/tools.yaml`, `keyrings/`.
- Exit: a bad `InRelease` signature stores nothing; a redirect to an unlisted mirror is refused at the hop; a superseded version fetched from the snapshot archive verifies with its period keyring; provenance lands in the chain.

**7.4 Patch diff and patch presence (M to L).**
- Scope: ghidriff pinned to a main-branch commit for the match list; the reviewed P-code feature script; diff coverage measured; the `ghidriff_v1` family; `patch_presence` with two mechanisms; golden pairs from five small libraries built at vulnerable and fixed commits from pinned tarballs, plus two Ubuntu arm64 pairs where one side is the release-pocket version.
- Files: `ghidriff/`, `ghidra/scripts/`, `profiles/re/ghidriff.diff.yaml`, `profiles/re/presence.yaml`, `src/knight/parsers/`, `METRICS.md`.
- Exit: diff coverage and recall@5 go into METRICS.md under a suite id; the lab pair's changed function ranks in the top 3; a diff alone never yields a verified finding; `patch_presence` reports `unpatched` and `patched` correctly on the lab pair and `unknown` when its two mechanisms disagree.

### Phase 8: exploits and a real-world result

**8.1 ADR 0025 and the tester workbench (M).**
- Scope: `knight re shell`, an exploit-class interactive session with network none on the same image digest the oracle uses, a tester image with `gdb` and gef, pwntools, ROPgadget and checksec, the transcript framed and hashed into the chain; deterministic exploit-assist facts (mitigations, gadget counts, CASR primitive class).
- Files: `tester/`, `profiles/re/shell.yaml`, `src/knight/cli.py`, `docs/decisions/0025-*.md`.
- Exit: the shell on the lab image shows the same libc build id the oracle uses; the transcript evidence verifies; a standing approval cannot start a shell.

**8.2 Exploit oracle and the detection rule (M to L).**
- Scope: `verify/exploit.replay` as the one-sandbox oracle; the Falco rule from gVisor runtime monitoring (a spike first confirms Falco's gVisor source on arm64), tagged with ATT&CK, in the Falco rule format.
- Files: `oracle/`, `profiles/verify/exploit.replay.yaml`, `src/knight/verify/oracles/`, `detect/`.
- Exit: the owner's pwntools exploit for the lab bug reaches `exploit_confirmed` 3 of 3; a fake exploit that prints a guessed canary fails; a fake exploit that reads target memory directly fails; a standing approval is refused for `verify/exploit.replay`; the Falco rule fires on the exploit replay and stays silent on crash-only replays and the benign corpus.

**8.3 First real-world reproduction and disclosure (M to L).**
- Scope: one Debian or Ubuntu arm64 security update reproduced end to end from `pkgfetch`: diff, crash, verified finding, the owner's exploit, detection rules; the `disclosure` block.
- Exit: the full chain verifies; the report lints; an embargoed finding cannot render its sanitized tier.

**8.4 Windows static n-day (M).**
- Scope: `intel/winbin` for PE files and PDBs as catalog sources, signature checks in the sandbox, ghidriff on PE pairs with symbols.
- Exit: one Patch Tuesday PE pair is diffed with symbols; a PE whose signature fails is stored as unverified and never ranked.

**8.5 Per-lane seccomp for runc (S).** Moves up if the fuzzing bar in 3.1 fails.
- Files: `sandbox/seccomp/`, `src/knight/container.py`, `docs/decisions/0007-rootless-containers.md`.
- Exit: a scanner profile's denied syscall is refused in a live test, and the M1 exit still passes.

### Later, with the trigger to start

| Item | Trigger |
|---|---|
| M3b: ZAP active, OAST callback server (ADR 0023 ingress), two-account replayer, in `knight-net` | After Phase 6, or sooner if a live ZAP active demo is needed |
| Second cloud host as Linux runner, Track B ground and arm64 CI | The separate x86-64 machine arrives (owner decision 2) |
| Benchmark and arm64 CI leg (needs a second lock file compiled for aarch64) | A Linux arm64 runner exists; required only after four green weeks |
| ADR 0025 harness drafter | Recorded evals in `evals/drafter/` |
| Firmware and `.deb` unpacking (unblob or binwalk v3, chosen by spike) | After Phase 8 |
| Witness flows (P12), patch predicates (P13), solver bridge (P10), concolic execution (P19) | After 7.4; P19 needs an x86-64 runner |
| Windows dynamic analysis, full x64 (kernel drivers, emulation-aware samples) | The separate x86-64 machine arrives (owner decision 5) |
| Malware detonation lane: a CAPE sandbox that reverts to a clean snapshot after every sample, recording the behavior log, packet capture with Suricata alerts, a memory dump read with Volatility 3, Sysmon and Event Tracing for Windows, eBPF and Falco for Linux samples, dropped files and screenshots, each hashed into the audit chain; samples live only on an encrypted volume of their own | The separate x86-64 machine arrives; needs its own decision record and a threat-model row |
| Rootless `runsc` | gVisor issue #12575 closes |
| Firecracker or Kata | A host with `/dev/kvm` |
| FuzzUEr and firmware rehosting | A `vm` class with internal networking |
| Passkey key wrap | ADR 0013 amended for the WebAuthn pseudorandom function extension with one unlock per session |
| Outside anchor for the chain head | Before the first report leaves the owner's hands |

## Never do

1. **No master override and no ungated build.** Builder, bake, epoch, shell and exploit calls are gated calls, and images are built only after the gate's first yes. Reason: [ADR 0008](../decisions/0008-no-master-override.md).
2. **No model decides.** No model, and no vote across model families, sets a finding's status, acts as an oracle, ranks a job, becomes a graph fact or allows a call. Reason: [ADR 0010](../decisions/0010-deterministic-selector.md) and [ADR 0019](../decisions/0019-finding-record.md).
3. **No model-written exploit material, and no model-written code outside ADR 0025.** A drafted harness enters only through `knight artifact add` and runs only under a signed per-call approval. Reason: the fixed-argument rule ([maintenance.md](../maintenance.md)) and the risk of model code reaching a live target in M6.
4. **No live channel from a model into a running tool.** One call is one gate decision, one nonce, one claim and one hashed output. The tester shell is a human session. Reason: plan check could never replay it.
5. **No hostile input parsed in Knight's process except by registry parsers with caps and corpus families.** Ghidra, LIEF, capa, compilers, fuzzers and exploits run only in the sandbox, and no model-chosen command runs anywhere. Reason: the harness holds the keys and writes the chain ([ADR 0001](../decisions/0001-own-harness.md)).
6. **No sandbox weaker than the catalog minimum, no silent downgrade, and no `runsc` with cgroups ignored.** An unavailable class refuses the call. Reason: limits on every container are an invariant ([test_run.py](../../tests/test_run.py)).
7. **No hostile RE on a shared production host, and no artifact call on Docker Desktop.** Reason: such a host holds secrets that are not Knight's, and Docker Desktop shares the home folder into its VM.
8. **No mount into a tool container.** Executable code reaches a sandbox only through the image root, the builder's declared exec scratch, or an emulator path ADR 0020 records. Reason: [threat-model.md](../threat-model.md) line 124.
9. **No similarity search over the KB for decisions, no exploit code in the KB, and the gate never reads the KB.** Reason: [ADR 0004](../decisions/0004-database.md) and the poisoning results in C24.
10. **No decision input plan check cannot replay offline.** Fuzzers, solvers, tools and model replies enter only as recorded evidence. Reason: [ADR 0010](../decisions/0010-deterministic-selector.md) point 6.
11. **No scope widening from inside a lane.** Lineage never widens classes or basis, a URL found in a binary is never a target, and a banner-inferred version is never ranked against CVEs. Reason: [known-gaps.md](../engineering/known-gaps.md) and [how-knight-decides.md](../how-knight-decides.md).
12. **No standing or autonomous approval runs a tester exploit, a shell or model-authored code.** No RE exploit reaches a live target before M6, and no command and control, implants or persistence ever. Reason: [roadmap.md](../roadmap.md) out-of-scope list.
13. **No target code goes to a hosted model.** `send_target_code` stays out of the schema until ADR 0025 and a threat-model row exist, and `model_policy` stays `local_only` by default. Reason: [ADR 0017](../decisions/0017-model-providers-and-advisor.md) point 7.
14. **No exploit, crash or binary bytes in plaintext at rest on the Mac, no container logs, and no artifact bytes in the sanitized tier.** The VM disk residual is stated in ADR 0020. Reason: [ADR 0012](../decisions/0012-team-queue-and-runner-transport.md) item 13.
15. **No voting in the gate, the selector or the parsers.** Diversity lives in tools and oracles, disagreement fails closed, and two oracles of one mechanism count once. Reason: [ADR 0003](../decisions/0003-policy-engine.md) and C17.
16. **No code with non-commercial, internal-use-only, missing or inconsistent licenses in the shipped tree** (Clear-Capabilities, Metis, Lares, efi_dxe_emulator, ATLANTIS). AFL++ (AGPL) and ghidriff (GPL) run unmodified in their own images, which customers build from repo folders or receive with source. Reason: editions ship to other people ([ADR 0011](../decisions/0011-editions-one-package-three-modes.md)).
17. **Nothing built on fabricated or code-less claims.** Rego2Event-B and DxeEmulator do not exist; PwnAgent, Veritas, DIG and FirmPilot are ideas only. Reason: the claim check above.
18. **No benchmark number becomes a release gate or a planner weight** without a recorded owner decision. Reason: [roadmap.md](../roadmap.md) release rules.

## Owner decisions, 2026-10-22

The six open questions were answered the same day.

1. **Order.** Finish every phase in this plan, the M3 exit included, before any full demo. Phase 5 still runs before Phase 6.
2. **Linux host.** A separate x86-64 machine, added later, becomes the Linux and Windows runner and the detonation box. Until then the Mac and the external drive carry the work.
3. **Disk.** An encrypted external drive holds the kit: an AES-256 encrypted Apple File System (APFS) disk image, the CyberLab volume, for VMs, tool images, signatures, wordlists and engagements, and a second one for malware samples and detonation output. `knight doctor` refuses artifact calls when the CyberLab volume is not open.
4. **VM lifetime.** One `knight-re` VM per engagement, rebuilt after any exploit-class call that fails or is killed, with gVisor around every call. Malware detonation, when it arrives, reverts to a clean snapshot after every sample.
5. **Windows.** Static and dynamic analysis are both in scope. See the Windows section and the Later table.
6. **Model roles.** Yes: `re_annotator` and `harness_drafter` are in scope, built as scoped agents under the grant model in [07-editions-and-security.md](07-editions-and-security.md) (slice ES7 lands before any new model role), each live only after its recorded eval cases pass. Exploit drafting by a model stays out.
