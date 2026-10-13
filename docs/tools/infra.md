# infra lane

Status: design. nuclei and Metasploit are in the tool catalog today ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads. The profiles and parsers below are planned (roadmap milestone M6) and do not run yet.

## What this lane tests

The infra lane checks network services found by the scout lane for known vulnerabilities, default credentials, exposed admin panels and misconfigured message brokers, then proves the few findings that matter with a controlled exploit after a human signs off. It turns "this banner says version X" into "this service is vulnerable, and here is the evidence".

Coverage maps to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) tactics TA0043 Reconnaissance (T1595.002 Vulnerability Scanning), TA0001 Initial Access (T1190 Exploit Public-Facing Application, T1078 Valid Accounts for default credentials), TA0002 Execution, TA0004 Privilege Escalation (T1068) and TA0008 Lateral Movement (T1210 Exploitation of Remote Services).

## Default tools

### nuclei

**What it does.** Template-driven scanning: each YAML Ain't Markup Language (YAML) template describes requests and matchers for one known issue. Version 3.11.1 (2026-08-08), MIT license [1][2]. JavaScript Object Notation (JSON) Lines output (`-jsonl`) carries `template-id`, `info` (with `name`, `severity`, `classification`), `host`, `matched-at`, `extracted-results`, `matcher-name`, `curl-command`, `timestamp` and more [3][4]. Default rate limit is 150 requests per second [5].

**Why this one.** It has the largest free, community-maintained check library, its templates are readable YAML, and each result includes a reproduction command, which feeds Knight's `reproduce` block. Greenbone OpenVAS (GNU General Public License v2 for the scanner) is the main free alternative [6]; it is heavier to run and better suited to authenticated host checks than to Hypertext Transfer Protocol (HTTP) services.

**Gate class.** `scan`.

**Typed action and parsed fields.**

```yaml
action: nuclei.scan
in:
  target_ref: asset#12            # an in-scope service from the inventory
  template_set: cves_high_kev     # enum mapped to a pinned template release and a tag filter
out:                              # one record per match
  template_id: CVE-2024-XXXXX     # placeholder id
  severity: high
  cve: CVE-2024-XXXXX
  cwe: CWE-22
  matched_at_ref: url#88          # the URL is stored; the planner sees a reference
  matcher_name: version-check
  reproduce_sha256: 5a7f...       # the curl command, stored as evidence
  basis: derived                  # a matcher hit; the verifier must still reproduce it
```

### Metasploit Framework

**What it does.** Exploit modules with a separate `check` method that tests whether a target is vulnerable without exploiting it. `check` returns Safe, Detected, Appears (passive evidence such as a version), Vulnerable (active proof), Unknown or Unsupported [7]. Knight drives it through `msfrpcd`, the MessagePack Remote Procedure Call (RPC) service, which exposes calls such as `module.check` and `module.execute` [8]. BSD 3-Clause license; the master branch reports version 6.5.7-dev, and the latest tagged release is UNVERIFIED [9][10].

**Why this one.** It is the most widely used free exploit framework, with a stable module interface and an RPC service that avoids screen scraping a console. Standalone proof-of-concept scripts from the internet are not used: they are unreviewed code and break the fixed-argument rule.

**Gate class.** `exploit`. The class comes from the tool, so even `check` needs a signed approval while Metasploit is one tool id. A separate `metasploit-check` id in class `scan` is possible, but `check` quality varies by module, so it is not proposed until each allowed module's check has been reviewed.

**Typed action and parsed fields.**

```yaml
action: metasploit.check
in:
  target_ref: asset#12
  module_ref: module#17           # from the scope's pre_approved module list, never model text
  options_ref: options#17         # typed options fixed in the profile (RPORT, SSL, TARGETURI)
out:
  check_code: vulnerable          # appears gives basis inferred; vulnerable gives observed
  module: exploit/<path>          # resolved from module_ref
  rpc_job_id: 41
  basis: observed
```

Running `module.execute` follows the same shape, with an approval bound to the argument hash. Allowed payloads are single-command payloads that run a canary command and exit (see safety notes).

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| nuclei | ProjectDiscovery Cloud | Hosted scanning, asset tracking and team features from nuclei's maintainer | Public: free tier, then $200, $400 or $800 per seat per month pay as you go; enterprise on request [11] | When the same team wants continuous scanning between engagements |
| nuclei | Nessus Professional | Large commercial plugin library and authenticated host checks | $4,790 for one year on the Tenable store, tax included [12] | For manual use only: Tenable's docs say the Nessus scanning application programming interface (API) may not be used to configure or launch scans outside its enterprise platforms [13], so Knight cannot drive it |
| Metasploit Framework | Metasploit Pro | Workflow automation, reporting and a Representational State Transfer (REST) API (v2) that needs a Pro license [14] | Quote only [15] | When a team already runs Rapid7 tools and wants the Pro API in its pipeline |
| Metasploit Framework | Core Impact (Fortra) | Commercial exploit library with vendor quality assurance | Not public; vendor pages did not load (UNVERIFIED) [16] | When an engagement requires vendor-supported exploits |

## Trade-offs

| Factor | Free (nuclei, Metasploit Framework) | Paid (ProjectDiscovery Cloud, Nessus Professional, Metasploit Pro, Core Impact) |
|--------|-----------------------------------|----------------------------------------------------------------------------------|
| Coverage | Community templates and modules; new Common Vulnerabilities and Exposures entries (CVEs) often land fast, quality varies | Vendor-curated content; Nessus is strong on authenticated checks |
| Accuracy | Matcher hits can be version guesses; Knight's verifier must reproduce | Vendor quality assurance, still not a substitute for verification |
| Automation API | Command line (nuclei) and MessagePack RPC (Metasploit) | ProjectDiscovery Cloud and Metasploit Pro have application programming interfaces (APIs) [11][14]; Nessus Professional scan automation is not permitted [13] |
| License terms for automated use | MIT and BSD 3-Clause, no restriction on automated use | Per contract; read Tenable's API restriction before planning automation |
| Cost | Free | From $200 per seat per month to quote-only enterprise pricing |

## Swapping a tool

A tool profile is a YAML file that fixes how a tool runs. The planned layout is `profiles/<lane>/<tool>.yaml`.

```yaml
id: nuclei.cves_high_kev
tool: nuclei
lane: infra
class: scan
image: ghcr.io/knight/nuclei@sha256:<digest>
version: "3.11.1"
templates: {release: "<pinned tag>", sha256: "<archive hash>"}
license: MIT
attack: [T1595.002]
inputs:
  target_ref: {type: asset_ref, required: true}
  template_set: {type: enum, values: [cves_high_kev, default_logins, exposed_panels]}
argv: [nuclei, -u, "{target_url}", -t, "{template_dir}", -tags, "{template_set.tags}",
       -rl, "{limits.requests_per_second_per_target}", -jsonl, -silent]
template_policy: {protocols_denied: [code, headless, file], tags_denied: [dos, intrusive]}
forbidden_flags: [-update-templates, -code, -t-url]
timeout: 60m
parser: nuclei_jsonl_v1
evidence: [stdout_jsonl]
```

The exact nuclei flags for out-of-band callbacks and protocol filtering are checked against the pinned version's help output when the profile is written; the names above are illustrative (UNVERIFIED).

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only.
2. Pin the image and any content (templates, modules) by hash, and record version and license.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures it must reject.
4. Add or change the tool\'s entry in `catalog/tools.yaml`: `lanes: [infra]`, `class`, `status`, `license`, `upstream` and `last_reviewed`. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`. For an exploit-class tool such as a Core Impact adapter:

```rego
impact_call := object.union(recon, {"lane": "infra", "tool": "core-impact"})

test_core_impact_needs_signoff if not allowed(impact_call)

test_scout_may_not_run_core_impact if not allowed(object.union(impact_call, {"lane": "scout"}))

test_core_impact_class_is_exploit if gate.tool_class["core-impact"] == "exploit"
```

   Then add the matching approval test, following `test_exploit_with_signoff_allowed`.
6. Run `opa test policy` and `conftest verify --policy policy`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **Exploits can crash services.** Even a `check` can hang a fragile service. Exploit-class steps need a signed approval for the exact command, run inside the engagement window, and stop on any sign of distress.
- **No implants, no persistence.** Command and control frameworks are out of scope ([roadmap.md](../roadmap.md)). Profiles allow only single-command payloads that write a canary value and exit. Staged interactive payloads, post-exploitation modules and persistence modules are not in any profile. Any session that opens is closed and logged in the change log for cleanup.
- **Template supply chain.** CVE-2024-43405 let a crafted template bypass nuclei's signature check and run code through code-protocol templates; it was fixed in 3.3.2 [17][18]. Knight pins nuclei and the template release by hash, denies code, headless and file protocol templates, and never updates templates during a run.
- **Out-of-band callbacks.** Some templates confirm blind bugs through a callback server. Callbacks go to Knight's own canary listener or are disabled, so target data never reaches a public callback service.
- **Rate limits.** nuclei defaults to 150 requests per second [5]. The profile replaces that with the scope's per-target limit.
- **RPC exposure.** `msfrpcd` listens on a network port with credentials [8]. It binds to loopback inside the lane container, its password is a per-run vault handle, and no other lane can reach it.
- **Hostile output.** Matched responses and extracted values are target data. They are stored by hash; the planner sees template ids, severities and references.

## Sources

1. nuclei latest release: https://api.github.com/repos/projectdiscovery/nuclei/releases/latest
2. nuclei repository metadata: https://api.github.com/repos/projectdiscovery/nuclei
3. nuclei output fields: https://raw.githubusercontent.com/projectdiscovery/nuclei/dev/pkg/output/output.go
4. nuclei info fields: https://raw.githubusercontent.com/projectdiscovery/nuclei/dev/pkg/model/model.go
5. Running nuclei: https://docs.projectdiscovery.io/opensource/nuclei/running
6. Greenbone openvas-scanner repository metadata: https://api.github.com/repos/greenbone/openvas-scanner
7. Metasploit, how to write a check method: https://docs.metasploit.com/docs/development/developing-modules/guides/how-to-write-a-check-method.html
8. Metasploit MessagePack RPC: https://docs.metasploit.com/docs/using-metasploit/advanced/RPC/how-to-use-metasploit-messagepack-rpc.html
9. Metasploit Framework license: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/LICENSE
10. Metasploit Framework version file: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/lib/metasploit/framework/version.rb
11. ProjectDiscovery pricing: https://projectdiscovery.io/pricing
12. Tenable store: https://www.tenable.com/buy
13. Tenable Nessus API key documentation: https://docs.tenable.com/nessus/Content/GenerateAnAPIKey.htm
14. Metasploit Pro REST API: https://docs.rapid7.com/metasploit/rest-api/
15. Metasploit editions: https://www.rapid7.com/products/metasploit/download/editions/
16. Core Impact: https://www.coresecurity.com/products/core-impact
17. nuclei advisory GHSA-7h5p-mmpp-hgmm: https://github.com/projectdiscovery/nuclei/security/advisories/GHSA-7h5p-mmpp-hgmm
18. Wiz write-up of the signature bypass: https://www.wiz.io/blog/nuclei-signature-verification-bypass
