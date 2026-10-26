# re lane (reverse engineering)

Status: design. REA and Ghidra have `status: proposed` in the tool catalog for the `re` lane ([catalog/tools.yaml](../../catalog/tools.yaml)), so the gate refuses both. Each stays proposed until it has a profile, a policy test that allows it in the lane and a lab fixture, which `scripts/check_repo.py` requires of any runnable `re` tool. Track C runs Ghidra headless, and Ghidra becomes a runnable tool again later. The profiles, parsers and disposable virtual machine are planned (roadmap milestone M7) and do not run yet.

## What this lane tests

The re lane takes binaries, mobile apps, desktop apps and firmware images that are in scope and analyzes them statically: hardcoded credentials and keys, hidden endpoints, unsafe functions, weak cryptography, and differences between versions. It works on copies inside a disposable virtual machine (VM) and sends no traffic to any target. Findings feed other lanes as references, for example an application programming interface (API) endpoint found in an app becomes a candidate for the web lane once the operator adds it to scope.

Reverse engineering has no tactic of its own in MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK). Its findings map to ATT&CK tactics TA0006 Credential Access (T1552.001 Unsecured Credentials: Credentials In Files, T1552.004 Private Keys) and TA0007 Discovery, and they support TA0001 Initial Access findings (T1190) by locating the vulnerable code behind them.

## Default tools

### REA

**What it does.** REA ("Reverse engineer anything with agents") is a local Model Context Protocol (MCP) server that exposes reverse engineering operations as tools, with Ghidra, Hopper, IDA Pro and JEB as backends. It is MIT licensed and published on npm as `rea-agents`; version 6.4.0 was the one checked [1]. Its tools include `open_binary`, `binary_overview`, `list_strings`, `procedure_pseudo_code` and many more, some of which run or observe code dynamically [1].

**Why this one.** Knight's lanes are MCP servers, and REA already speaks MCP with typed tools and structured evidence in its results, so it fits the harness without a wrapper. It can switch backends, which makes the paid upgrade a configuration change. The project is maintained under a single GitHub account whose organization is UNVERIFIED, and its license was read from its npm package, so Knight pins a reviewed version and keeps Ghidra headless as a fallback.

**Gate class.** `analyze`. The profile exposes only REA's static tools. Its dynamic tools (device control over Android Debug Bridge, process and browser capture, package install) are not in any profile.

**Typed action and parsed fields.**

```yaml
action: rea.binary_overview
in:
  artifact_ref: artifact#7        # a binary copied into the VM, stored by SHA-256
out:
  artifact_sha256: 5f0e...
  format: Mach-O
  architectures: [arm64]
  entry_point: "0x100003f20"
  imports_count: 212
  signed: true
  basis: observed
---
action: rea.list_strings
in:
  artifact_ref: artifact#7
  filter: secrets_and_urls        # enum: secrets_and_urls, crypto_constants, all_capped
out:                              # one record per match
  address: "0x100008a10"
  kind: url                       # url, key_like, password_like
  value_ref: loot#21              # key-like strings go to the vault; URLs become tainted candidates
  basis: observed
```

### Ghidra

**What it does.** The National Security Agency's reverse engineering suite: disassembly, decompilation and scripting for many processor families. Version 12.1.4 (2026-09-21), Apache 2.0 license [2][3]. The release ships `analyzeHeadless` for automated, non-interactive analysis with scripts [3].

**Why this one.** It is the most capable free decompiler, it runs headless, and it is the backend REA uses by default in Knight. radare2 and Rizin with Cutter are free alternatives with good scripting; Ghidra's decompiler output is generally easier to read.

**Gate class.** `analyze`.

**Typed action and parsed fields.**

```yaml
action: ghidra.headless_script
in:
  artifact_ref: artifact#7
  script: dangerous_calls         # enum of reviewed scripts shipped in the lane image
out:                              # one record per call site
  function: parse_header
  address: "0x100004c88"
  callee: strcpy
  basis: observed
```

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| Ghidra backend | IDA Pro | Long-standing disassembler and decompilers, batch mode and `idalib` for headless scripting [5][6] | Public: Essential EUR 1,099, Expert EUR 4,999, Ultimate EUR 8,599 per year; "IDA Pro Headless" for automated workflows is contact for pricing [4] | When decompiler quality on a specific architecture or obfuscated code matters, and you license Headless for server use |
| Ghidra backend | Binary Ninja | Modern API and intermediate languages; headless API in Commercial and above [7] | Public: Commercial $1,799, Ultimate $3,499; Free and Personal have no headless [7] | When you script heavy batch analysis and want a cleaner API than Ghidra's |
| Ghidra backend for Android | JEB | Strong Android and Dalvik decompiler | Public: Pro $2,000 per user per year; Pro original equipment manufacturer (OEM) $8,000 per server per year for backend use [8] | When the scope is mostly Android apps; use the OEM license for unattended server use |

REA supports IDA Pro and JEB as backends [1], so switching is a backend setting plus a license the user installs. Knight never ships these products.

## Trade-offs

| Factor | Free (REA with Ghidra) | Paid (IDA Pro, Binary Ninja, JEB) |
|--------|-----------------------|-----------------------------------|
| Coverage | Wide processor support, good decompiler | Better results on some architectures and obfuscated code (widely reported; not measured here) |
| Accuracy | Decompiler output needs human reading for subtle bugs | Same; paid tools differ in readability, not certainty |
| Automation API | REA MCP tools; Ghidra headless and scripts | idalib, Binary Ninja headless API, JEB back-end API |
| License terms for automated use | MIT and Apache 2.0, no limits | Server and unattended use needs specific editions: IDA Pro Headless, Binary Ninja Commercial or Ultimate, JEB Pro OEM [4][7][8] |
| Cost | Free | From $1,799 to EUR 8,599 a year per seat, or quote |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: rea.static
tool: rea
lane: re
class: analyze
image: <registry>/knight-rea@sha256:<digest>
version: "6.4.0"
license: MIT
backend: ghidra                   # ghidra (default), ida, jeb; paid backends need a user-supplied license handle
runtime: vm                       # disposable VM, not a container
network: none
mcp_tools_allowed: [open_binary, binary_overview, list_strings, list_procedures,
                    procedure_pseudo_code, xrefs, inspect_macho, inspect_signature, close_binary]
inputs:
  artifact_ref: {type: artifact_ref, required: true}
timeout: 2h
parser: rea_evidence_v1
evidence: [tool_results_json]
```

To add or replace a tool:

1. Write the profile. For an MCP-based tool, list the allowed MCP tool names; every other tool the server offers is refused by the harness.
2. Pin the image or VM template by hash, and record version and license. A paid backend is installed and licensed by the user inside the VM template.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [re]`, `class`, `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`. Artifacts use an in-scope artifact id as the gate's `target`, so the fixture scope needs one:

```rego
re_scope := object.union(scope, {"targets": array.concat(scope.targets, ["artifact-7"])})

ida_call := object.union(recon, {"lane": "re", "tool": "ida", "target": "artifact-7"})

test_re_may_run_ida if allowed_with(ida_call, re_scope)

test_web_may_not_run_ida if not allowed_with(object.union(ida_call, {"lane": "web"}), re_scope)

test_ida_class_is_analyze if data.catalog.tools.ida.class == "analyze"
```

6. Run `opa test policy catalog`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **The sample attacks the analyst.** Reverse engineering tools parse hostile files and have had flaws that let input or exposure lead to code execution: Ghidra before 9.0.1 bound its debug port to all interfaces in debug mode [9], CVE-2019-13623 was a path traversal from a crafted archive [10], CVE-2019-17664 an untrusted search path [11], and CVE-2019-16941 code execution from a modified XML file in experimental mode [12]. The lane runs in a disposable VM per run (Lima on macOS, Kernel-based Virtual Machine (KVM) or Firecracker on Linux) with no network, and the VM is destroyed afterward.
- **Static only by default.** The profile never runs the sample. REA's dynamic tools are excluded. Dynamic analysis, if ever added, gets its own tool id, its own VM and an exploit-class approval.
- **Strings attack the planner.** Strings, symbol names and decompiled comments are attacker-controlled. They are stored by hash; the planner sees addresses, kinds and references, and the quarantined reader handles prose.
- **Found endpoints are not scope.** A uniform resource locator (URL) found in a binary is tainted. It reaches another lane only after the operator adds it to the signed scope.
- **Secrets in binaries are loot.** Key-like strings go to the vault, are redacted from traces and model calls, and are reported by location and hash.
- **License and legal limits.** Some software licenses and laws restrict reverse engineering. The scope's authorization must cover the artifacts; the operator confirms this when the artifact is added.
- **Supply chain of the tools.** REA and Ghidra versions are pinned and scanned before they enter the VM template ([roadmap.md](../roadmap.md) M7).

## Sources

1. REA repository: https://github.com/morluto/rea
2. Ghidra 12.1.4 release: https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.4_build
3. Ghidra repository: https://github.com/NationalSecurityAgency/ghidra
4. Hex-Rays pricing: https://hex-rays.com/pricing
5. IDA command line and batch mode: https://docs.hex-rays.com/idadoc/417
6. idalib: https://docs.hex-rays.com/user-guide/idalib
7. Binary Ninja purchase: https://binary.ninja/purchase/
8. JEB pricing: https://www.pnfsoftware.com/jeb/buy
9. Ghidra issue 6, debug port binding: https://github.com/NationalSecurityAgency/ghidra/issues/6
10. CVE-2019-13623: https://cveawg.mitre.org/api/cve/CVE-2019-13623
11. CVE-2019-17664: https://cveawg.mitre.org/api/cve/CVE-2019-17664
12. CVE-2019-16941: https://cveawg.mitre.org/api/cve/CVE-2019-16941
