# cicd and cloud-audit lanes

Status: design. The architecture lists two lanes here: `cicd` for pipelines and `cloud-audit` for cloud and Kubernetes configuration. They share this page because both are read-only by default and share a paid market. Both lanes have only `proposed` tools in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)): zizmor, poutine and Gato-X (`gato-x-enum`) for cicd, Prowler and kubescape for cloud-audit. The gate refuses them. The roadmap places the read-only SaaS configuration audit in the cloud-audit lane in M6 (Prowler covers Microsoft 365 and GitHub); the cicd lane and the rest of cloud-audit come later ("Later"). Nothing here runs.

## What these lanes test

The cicd lane reads continuous integration and continuous delivery (CI/CD) definitions, mainly GitHub Actions workflows, plus GitLab CI and others, for flaws that let an outsider run code in a pipeline or steal its secrets: template injection, dangerous triggers such as `pull_request_target`, unpinned actions, over-broad token permissions and exposed self-hosted runners. The cloud-audit lane reads cloud account and Kubernetes configuration with read-only credentials and reports misconfigurations such as public storage, over-privileged identities and pods that can escape to the node.

Coverage maps to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) tactics TA0001 Initial Access (T1195.002 Compromise Software Supply Chain, T1078.004 Valid Accounts: Cloud Accounts), TA0006 Credential Access (T1552.001 Credentials In Files, T1552.005 Cloud Instance Metadata API), TA0004 Privilege Escalation (T1098 Account Manipulation, T1611 Escape to Host) and TA0007 Discovery (T1580 Cloud Infrastructure Discovery, T1526 Cloud Service Discovery, T1613 Container and Resource Discovery).

## Default tools

### zizmor

**What it does.** Static analysis of GitHub Actions workflows. Version 1.30.1, MIT license [1][2]. Audits such as `template-injection`, `excessive-permissions`, `unpinned-uses` and `dangerous-triggers` run offline; only four audits (`impostor-commit`, `known-vulnerable-actions`, `ref-confusion`, `stale-action-refs`) need GitHub application programming interface (API) access [3]. Output formats are plain, JavaScript Object Notation (JSON), Static Analysis Results Interchange Format (SARIF) and GitHub annotations; it runs offline when no token is present or `--offline` is set [4].

**Why this one.** It is fast, precise, runs fully offline, and is already in Knight's own pull request checks ([architecture.md](../architecture.md) section 14), so the team knows its output.

**Gate class.** `analyze`, listed in the catalog as `proposed`. It reads a local copy of the repository.

**Typed action and parsed fields.**

```yaml
action: zizmor.audit
in:
  repo_ref: repo#3                # an in-scope repository, cloned read-only into the lane
  mode: offline                   # enum: offline, online (online needs a read-only token handle)
out:                              # one record per finding
  rule: template-injection
  severity: high
  confidence: high
  workflow: .github/workflows/triage.yml
  line: 42
  basis: observed                 # the pattern is present; exploitability is a separate question
```

### poutine

**What it does.** Finds pipeline misconfigurations in GitHub Actions, GitLab CI, Azure DevOps and Tekton, with custom rules in Rego through `.poutine.yml`; outputs pretty text, JSON and SARIF. Apache 2.0 license [5]. The latest version and full rule list are UNVERIFIED here.

**Why this one.** It covers CI systems zizmor does not, and its Rego rules use the same policy language as Knight's gate.

**Gate class.** `analyze`, listed in the catalog as `proposed`.

**Typed action and parsed fields.** In: `repo_ref`, `format: json`. Out per finding: `rule_id`, `path`, `line`, `ci_system`, `basis: observed`.

### Gato-X, enumeration only

**What it does.** Gato-X examines GitHub organizations and repositories for exploitable Actions: its `search` and `enumerate` modes analyze workflows, detect self-hosted runners and follow cross-repository paths, and its author states they are "safe to run on all public repositories" [6]. Its `attack` modes (Pwn Request, Actions injection, secret exfiltration, runner-on-runner takeover) are for authorized use only [7]. Apache 2.0 license [6].

**Why this one.** It is the only free tool found that maps self-hosted runner exposure across an organization, which static file scanners cannot see.

**Gate class.** `recon`, tool id `gato-x-enum`, listed in the catalog as `proposed`. The profile offers only `enumerate`, run against organizations listed in the scope. `search` is left out because it queries all of public GitHub, which reaches repositories outside any scope. The attack modes are not offered. Runner-on-runner installs a persistent controller on a runner, which is command and control and outside Knight's hard lines ([roadmap.md](../roadmap.md)).

**Typed action and parsed fields.** In: `org_ref`, `token_ref` (read-only, vault handle). Out per repository: `repo`, `self_hosted_runners` (count), `runner_labels`, `risky_workflows` (list of paths and rule names), `basis: derived`.

### Prowler

**What it does.** Security posture checks for cloud and software as a service (SaaS) providers, including Amazon Web Services (AWS), Microsoft Azure, Google Cloud Platform (GCP), Kubernetes, GitHub and Microsoft 365. Version 5.44.0, Apache 2.0 license; outputs comma-separated values (CSV), Open Cybersecurity Schema Framework (OCSF) JSON, Hypertext Markup Language (HTML) and AWS Security Finding Format (ASFF) JSON [8][9]. On AWS it needs only the `SecurityAudit` and `ViewOnlyAccess` managed policies plus a small read-only addition [10].

**Why this one.** It covers the most providers of any free tool, uses read-only roles, and writes OCSF, which maps straight onto typed fields. ScoutSuite is the older free alternative and is less actively maintained (UNVERIFIED).

**Gate class.** `scan`, listed in the catalog as `proposed`. It reads the target's control plane but changes nothing.

**Typed action and parsed fields.**

```yaml
action: prowler.scan
in:
  account_ref: cloud#2            # an in-scope cloud account from the scope
  provider: aws                   # enum: aws, azure, gcp, kubernetes, github, m365
  role_ref: vault://run/read-only-audit-role
  check_set: cis_level1           # enum mapped to a fixed compliance framework or check list
out:                              # one record per failed check
  check_id: s3_bucket_public_access
  severity: high
  resource_ref: resource#118      # the ARN is stored; the planner sees a reference
  region: us-east-1
  status: FAIL
  basis: observed
```

### kubescape

**What it does.** Scans Kubernetes clusters, manifests and Helm charts against the National Security Agency and Cybersecurity and Infrastructure Security Agency (NSA-CISA) hardening guidance, MITRE ATT&CK and Center for Internet Security (CIS) Benchmarks; outputs JSON, JUnit, SARIF, HTML and more. Version 4.0.15, Apache 2.0 license; a Cloud Native Computing Foundation (CNCF) incubating project since January 2025 [11][12][13].

**Why this one.** It runs several frameworks in one tool, scans both live clusters and files, and has neutral governance through the CNCF. kube-bench covers the CIS Benchmark only.

**Gate class.** `scan`, listed in the catalog as `proposed`.

**Typed action and parsed fields.** In: `cluster_ref` (in-scope cluster, read-only kubeconfig handle), `framework` (enum: `nsa`, `mitre`, `cis`). Out per failed control: `control_id`, `severity`, `resource_ref`, `namespace`, `basis: observed`.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| zizmor, poutine | StepSecurity | Runtime hardening of runners (Harden-Runner) and workflow policy across an organization | Public: Community free for open source; Enterprise $16 per contributing developer per month [14] | When you want runtime egress control on runners, which static scanning cannot give |
| zizmor, poutine | Legit Security, Cycode | Software supply chain posture across source control, pipelines and registries | Quote only [15][16] | When many organizations and CI systems need one inventory and policy |
| Prowler | Prowler Cloud | Hosted Prowler with dashboards and history | Public: $99 per cloud account per month, 20 percent off annual; 15-day trial [17] | When you want continuous posture tracking without running it yourself |
| Prowler, kubescape | Wiz, Orca | Agentless cloud security platforms with attack path analysis across cloud, workload and identity | Quote only [18][19] | When the organization needs continuous, organization-wide coverage and prioritization |
| kubescape | ARMO platform | Hosted kubescape with runtime context | Quote only, priced on virtual central processing units (vCPUs) and other resources [20] | When cluster findings need runtime data to prioritize |

Gato-X has no paid alternative listed; the commercial platforms above cover runner inventory as part of their posture checks (UNVERIFIED per vendor).

## Trade-offs

| Factor | Free (zizmor, poutine, Gato-X enumeration, Prowler, kubescape) | Paid (StepSecurity, Legit, Cycode, Prowler Cloud, Wiz, Orca, ARMO) |
|--------|---------------------------------------------------------------|----------------------------------------------------------------------|
| Coverage | Point-in-time, per repository, account or cluster | Continuous, organization wide, with history |
| Accuracy | Rule based and precise on what they check; attack paths across services are left to Knight's graph | Platforms correlate findings into paths (vendor claim) |
| Automation API | Command line with JSON, SARIF or OCSF output | Vendor APIs |
| License terms for automated use | MIT and Apache 2.0, no limits | Per contract |
| Cost | Free | $16 per developer or $99 per account a month for the public ones; quote for the rest |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: prowler.aws_cis_l1
tool: prowler
lane: cloud-audit
class: scan
image: <registry>/knight-prowler@sha256:<digest>
version: "5.44.0"
license: Apache-2.0
attack: [T1580, T1078.004]
inputs:
  account_ref: {type: cloud_account_ref, required: true}
  role_ref: {type: vault_handle, required: true}
  check_set: {type: enum, values: [cis_level1, public_exposure, iam_core]}
credentials: {kind: assume_role, max_session: 1h, required_policies: [SecurityAudit, ViewOnlyAccess]}
argv: [prowler, aws, --compliance, "{check_set.framework}", --output-formats, json-ocsf, --output-directory, /out]
timeout: 2h
parser: prowler_ocsf_v1
evidence: [ocsf_json]
```

The Prowler flags shown are illustrative and are checked against the pinned version's help output (UNVERIFIED for 5.44.0).

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. Credentials are read-only roles or tokens from vault handles, and the profile names the permissions it expects.
2. Pin the image by digest and record version and license.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures.
4. Promote `zizmor`, `poutine`, `gato-x-enum`, `prowler` and `kubescape` in `catalog/tools.yaml` from `proposed` to `current` once each has a profile, parser, policy test and lab fixture. The gate already knows both lanes, because it learns lanes from every catalog entry; it refuses their tools by status.
5. Add policy tests to `policy/gate_test.rego`. Repositories and accounts are gate targets, so the fixture scope lists them. The allow test passes only after Prowler is promoted to `current`:

```rego
cloud_scope := object.union(scope, {"targets": array.concat(scope.targets, ["aws-123456789012"])})

prowler_call := object.union(recon, {"lane": "cloud-audit", "tool": "prowler", "target": "aws-123456789012"})

test_cloud_audit_may_run_prowler if allowed_with(prowler_call, cloud_scope)

test_cicd_may_not_run_prowler if not allowed_with(object.union(prowler_call, {"lane": "cicd"}), cloud_scope)

test_prowler_refused_for_unlisted_account if not allowed(prowler_call)

test_gato_x_attack_mode_has_no_entry if not data.catalog.tools["gato-x"]
```

   The last test checks that the attack-capable tool id never gets a catalog entry, so the gate refuses it.
6. Run `opa test policy catalog`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **Read-only by construction.** Cloud credentials are read-only roles, assumed per run for at most an hour. A profile that would need write access does not belong in this lane.
- **Provider rules.** AWS allows testing of many services without approval but prohibits denial of service, request flooding, Route 53 zone walking and subdomain or S3 takeovers, and asks for its simulated events form at least two weeks ahead of red, blue or purple team exercises [21]. Microsoft allows testing only within your own tenant or assets you are explicitly authorized for [22]. Google Cloud requires that tests affect only your own projects [23]. Read-only configuration audits sit well inside these rules; attacks on the provider's own infrastructure are out of scope ([roadmap.md](../roadmap.md)).
- **GitHub rules.** GitHub's terms forbid using Actions to gain unauthorized access to any service, and its bug bounty rules forbid testing repositories or organizations you do not own [24][25]. Knight scans only repositories and organizations listed in the signed scope. Gato-X's attack modes are not offered at all.
- **Secrets in pipelines.** Workflow logs, artifacts and repository history can hold real secrets. Any secret found is loot: vault only, reported by location and hash, never shown to the model.
- **Pipeline content attacks the agent.** Workflow files, commit messages and README text are attacker-controllable in public repositories. Parsers read structured fields; prose goes through the quarantined reader.
- **API rate limits.** Online audits and Gato-X enumeration use the GitHub API. They run with a dedicated read-only token at a capped rate so the client's own automation is not throttled.

## Sources

1. zizmor releases: https://github.com/zizmorcore/zizmor/releases
2. zizmor repository: https://github.com/zizmorcore/zizmor
3. zizmor audits: https://docs.zizmor.sh/audits/
4. zizmor usage: https://docs.zizmor.sh/usage/
5. poutine repository: https://github.com/boostsecurityio/poutine
6. Gato-X repository: https://github.com/AdnaneKhan/gato-x
7. Gato-X documentation: https://adnanekhan.github.io/gato-x/
8. Prowler releases: https://github.com/prowler-cloud/prowler/releases
9. Prowler repository: https://github.com/prowler-cloud/prowler
10. Prowler AWS authentication: https://docs.prowler.com/user-guide/providers/aws/authentication
11. kubescape releases: https://github.com/kubescape/kubescape/releases
12. kubescape repository: https://github.com/kubescape/kubescape
13. CNCF project page, kubescape: https://www.cncf.io/projects/kubescape/
14. StepSecurity pricing: https://www.stepsecurity.io/pricing
15. Legit Security: https://www.legitsecurity.com/
16. Cycode pricing: https://cycode.com/pricing/
17. Prowler pricing: https://prowler.com/pricing
18. Wiz pricing: https://www.wiz.io/pricing
19. Orca Security: https://orca.security/
20. ARMO pricing: https://www.armosec.io/pricing/
21. AWS penetration testing policy: https://aws.amazon.com/security/penetration-testing/
22. Microsoft Cloud penetration testing rules of engagement: https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement
23. Google Cloud security testing: https://support.google.com/cloud/answer/6262505
24. GitHub terms for additional products and features: https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features
25. GitHub bug bounty rules: https://bounty.github.com/rules
