# cicd and cloud-audit lanes

Status: design. The architecture lists two lanes here: `cicd` for pipelines and `cloud-audit` for cloud and Kubernetes configuration. They share this page because both are read-only by default and share a paid market. Both lanes have only `proposed` tools in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)): zizmor, poutine and Gato-X (`gato-x-enum`) for cicd, Prowler and kubescape for cloud-audit. The gate refuses them. A wider cloud, container, database and backend platform toolset is also proposed (below). The roadmap places the read-only SaaS configuration audit in the cloud-audit lane in M6 (Prowler covers Microsoft 365 and GitHub); the cicd lane and the rest of cloud-audit come later ("Later"). Nothing here runs.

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

## Cloud, container, database and backend platform tools (proposed)

Owner decision 2026-10-15: these tools are planned for M6 (cloud, containers, databases and backend platforms) and M4 (emulation and lab ranges). Every one is `proposed`: no profile, parser or policy test exists, and the gate refuses them. Of these tools only Stratus Red Team, CloudGoat and Identity and Access Management (IAM) Vulnerable have catalog entries, as `stratus-red-team`, `cloudgoat` and `iam-vulnerable`, catalogued as `proposed` in lane `emulate`; the rest have none. Licenses and last activity were read from the GitHub API on 2026-10-15 [26]. Read-only tools sit in the `cloud-audit` lane. Tools that change state or attempt an escape cannot sit in a read-only lane; they need a separate exploit-class cloud lane, named when its first profile is written, where every call needs an approval and each never-auto effect asks unless the scope allows it by name.

Every cloud call names an account, subscription or project the signed scope lists; see [Cloud rules of engagement](#cloud-rules-of-engagement).

### cloud_enum

**What it does.** Discovers public storage and services across AWS, Azure and GCP by trying name variations built from keywords. MIT license, last push 2026-10-04 [27].

**Why this one.** One tool covers the three main clouds, and it is still maintained.

**Gate class.** `recon`, active: it sends requests to the providers' public endpoints. The keywords come from the scope, and a hit counts only when it belongs to a cloud account the scope names.

**Typed action and parsed fields.** In: `keyword_set_ref` (from the scope), `account_ref`. Out per hit: `provider`, `service`, `resource_name`, `access` (enum: public, authenticated, none), `basis: observed`.

### S3Scanner

**What it does.** Checks named Amazon Simple Storage Service (S3) buckets for existence and their read, write and access control list permissions; works with S3-compatible providers. MIT license, last push 2026-08-03 [28].

**Why this one.** It goes deeper than cloud_enum on S3 permissions, which are the most common cloud storage exposure.

**Gate class.** `recon` for existence and read checks against buckets the scope's accounts own. Its write-permission test writes an object, so that check is not offered.

**Typed action and parsed fields.** In: `bucket_ref`, `account_ref`. Out per bucket: `exists`, `readable`, `acl_readable`, `region`, `basis: observed`.

### CloudFox

**What it does.** Finds attack paths in AWS, Azure and GCP from inside an account: who can assume which role, which secrets and endpoints are reachable, and where a foothold leads. MIT license, last push 2026-08-20 [29].

**Why this one.** It answers "what can this identity reach" with read-only calls, which feeds Knight's attack graph directly.

**Gate class.** `scan`, read-only, run with a read-only role from a vault handle.

**Typed action and parsed fields.** In: `account_ref`, `provider`, `role_ref`, `module` (enum of read-only modules). Out per row: `principal_ref`, `resource_ref`, `relation` (for example `can_assume`, `can_read_secret`), `basis: derived`.

### Pacu

**What it does.** An AWS exploitation framework with modules for enumeration, privilege escalation, persistence and data access. BSD 3-Clause license, last push 2026-05-19 [30].

**Why this one.** It is the most complete free AWS attack framework, and its modules are named, so each can be classed one by one.

**Gate class.** Per module. Enumeration modules are `scan`, read-only. Every module that changes state (creates users or keys, attaches policies, modifies resources) is `exploit` class and carries its never-auto effect (`privilege_escalation`, `persistence`, `credential_use` or `data_change`). The profile lists modules by name; a module not listed has no profile and cannot run.

**Typed action and parsed fields.** In: `account_ref`, `role_ref`, `module` (enum of listed modules). Out: the module's typed results, for example `permission`, `resource_ref`, `escalation_path`, with `basis` per field.

### ROADtools

**What it does.** Collects Microsoft Entra ID (formerly Azure AD) objects through Microsoft Graph into a local database for offline review: users, groups, applications, roles and policies. MIT license, last push 2026-08-05 [31].

**Why this one.** It gathers the tenant once and lets every later question run offline, which keeps calls against the tenant low.

**Gate class.** `recon`, read-only, against a tenant the scope names, with a read-only token handle.

**Typed action and parsed fields.** In: `tenant_ref`, `token_ref`. Out per object: `object_type`, `object_ref`, `role_assignments`, `app_permissions`, `basis: observed`.

### AzureHound

**What it does.** Collects Azure and Entra ID data for BloodHound attack path analysis. GPL 3.0 license, last push 2026-10-07 [32].

**Why this one.** BloodHound's path model is the standard for identity attack paths, and AzureHound is its maintained Azure collector.

**Gate class.** `recon`, read-only.

**Typed action and parsed fields.** In: `tenant_ref`, `token_ref`. Out: nodes and edges as graph facts (`principal_ref`, `edge_type`, `target_ref`), `basis: observed`.

### GraphRunner

**What it does.** Post-compromise tooling for Microsoft Graph with a user's token: searching mail, Teams and SharePoint, adding permissions and creating applications. MIT license, last push 2026-04-09 [33].

**Why this one.** It shows what a stolen Microsoft 365 token reaches, which configuration audits do not show.

**Gate class.** `exploit`. Searching content is `credential_use` and data access; adding permissions or apps is `persistence`. Each needs an approval, and Microsoft's own rules limit post-compromise actions (see [Cloud rules of engagement](#cloud-rules-of-engagement)).

**Typed action and parsed fields.** In: `tenant_ref`, `token_ref`, `action` (enum of listed read actions). Out: `resource_ref`, `hit_count`, `evidence_hash`; content stays in the evidence store as loot and never reaches the model.

### gcp_scanner

**What it does.** Lists what a GCP credential can access across projects and services. Apache 2.0 license, last push 2025-12-05 [34].

**Why this one.** It is Google's own open source access scanner, read-only, and the most direct GCP counterpart to CloudFox.

**Gate class.** `scan`, read-only.

**Typed action and parsed fields.** In: `project_ref`, `credential_ref`. Out per resource: `service`, `resource_ref`, `access_level`, `basis: observed`.

### kube-bench and Peirates

**What they do.** kube-bench checks a Kubernetes node against the CIS Kubernetes Benchmark; Apache 2.0, last push 2026-10-05 [35]. Peirates is a Kubernetes penetration testing tool that steals service account tokens, reaches cloud metadata and escapes to nodes; GPL 2.0, last push 2026-10-14 [36]. They sit beside kubescape.

**Why these.** kube-bench is the reference CIS check on nodes, which kubescape covers less deeply; Peirates shows what a compromised pod can reach.

**Gate class.** kube-bench `scan`. Peirates `exploit`, each action carrying its never-auto effect (`credential_use`, `privilege_escalation`).

**Typed action and parsed fields.** kube-bench in: `cluster_ref`, `node_ref`; out per check: `check_id`, `status`, `basis: observed`. Peirates in: `cluster_ref`, `action` (enum); out: `token_ref` (vault handle), `reached_ref`, `basis: observed`.

### trufflehog

**What it does.** Finds secrets in repositories, file systems and cloud storage, and can check whether a found secret is live. AGPL 3.0 license, last push 2026-10-14 [37].

**Why this one.** It has the widest detector set of the free scanners and can tell a live secret from a dead one.

**Gate class.** Finding is `analyze`. Checking whether a secret is live is the never-auto `credential_use` step and needs the scope to name the provider or account the secret belongs to, as [decision 0018](../decisions/0018-osint-lane.md) sets.

**Typed action and parsed fields.** In: `source_ref`, `verify: false` by default. Out per finding: `detector`, `location`, `secret_hash` (the secret goes to the vault only), `verified` (only when verification was approved), `basis: observed`.

### Containers: Trivy, docker-bench-security, deepce and CDK

- **Trivy** scans images, file systems and repositories for vulnerable packages, misconfigurations and secrets. Apache 2.0, last push 2026-10-15 [38]. Gate class `scan`. In: `image_ref` or `path_ref`; out per finding: `package`, `installed_version`, `cve`, `severity`, `basis: observed`.
- **docker-bench-security** checks a Docker host against the CIS Docker Benchmark. Apache 2.0, last push 2026-06-04 [39]. Gate class `scan`. In: `host_ref`; out per check: `check_id`, `status`.
- **deepce** enumerates a container for escape paths (mounted sockets, capabilities, privileged mode). Apache 2.0, last push 2025-12-21 [40]. Enumeration is `scan`; any escape attempt it offers is `exploit` and never-auto (`privilege_escalation`).
- **CDK** is a container penetration toolkit with evaluation and exploit modules. Apache 2.0, last push 2026-05-01 [41]. Its `evaluate` mode is `scan`; every exploit module is `exploit` class and never-auto.

### Databases: sqlmap, NoSQLMap and exposed services

- **sqlmap** finds and exploits Structured Query Language (SQL) injection. Licensed under the GNU General Public License version 2 or later "with the clarifications and exceptions described" in its license file, which also offers commercial licenses for embedding in proprietary software [42]. Last push 2026-10-11. Gate class `exploit`, in the web lane; data extraction carries `data_change` or data access effects and asks. In: `endpoint_ref`, `parameter`; out: `injectable`, `technique`, `dbms`, `basis: observed`.
- **NoSQLMap** tests MongoDB and other NoSQL back ends for injection and default configurations. GPL 3.0, last push 2026-10-13 [43]. Gate class `exploit`.
- **Exposed database services** (open MongoDB, Redis, Elasticsearch, PostgreSQL and similar) are found by the nmap service scan Knight runs today and by nuclei network templates; nuclei is already planned in M6 [44].

### Backend platforms: Supabase, Firebase, Vercel and Netlify

The open source scanners dedicated to these platforms are small and young: on 2026-10-15 agneyastra (Firebase) had 49 stars and no license, ModernPentest/supabomb (Supabase) 34 stars and no license, supabase-pwn 21 stars, and the larger firepwn-tool (Firebase, GPL 3.0) 675 stars [45]. None is a safe default. Knight plans instead:

- **nuclei-templates** (MIT, last push 2026-10-15) for exposed keys and misconfigurations on these platforms [46].
- **Small in-house checks** (catalog `origin: in_house`) for the two misconfigurations that matter most: Supabase tables with row level security turned off, read with the project's public anonymous key, and Firebase databases and storage whose security rules allow open reads. Both are read-only probes against the client's own project, which the scope must name.

## Cloud rules of engagement

These hold for every tool on this page.

- **Each provider's testing policy applies, and the operator reads it before the engagement.**
  - AWS prohibits denial of service and flooding of ports, protocols or requests (login and API request flooding included), Route 53 zone walking, Domain Name System (DNS) hijacking and pharming, and S3 bucket and subdomain takeovers. Red, blue or purple team exercises need AWS's Simulated Events form at least two weeks ahead [21].
  - Microsoft prohibits denial of service under all circumstances, testing tenants you do not own or have explicit permission to test, phishing Microsoft employees, using credentials that are not your own, and post-compromise actions such as dumping secrets or lateral movement when testing touches Microsoft's services [22].
  - Google Cloud needs no notice, and tests must affect only your own projects [23]. Firebase projects are Google Cloud projects; no separate Firebase testing policy was found on 2026-10-15.
  - Vercel allows Pro and Enterprise customers to test their own applications without notice, forbids targeting Vercel's hosting infrastructure, and allows high-volume testing only for Enterprise customers who notify Vercel first [47].
  - Supabase allows testing of a customer's own project components without prior approval, prohibits denial of service, request flooding and attacks on other customers, and asks that vulnerabilities in Supabase products be reported within 24 hours of the test ending [48].
  - Netlify publishes no testing policy page; its Trust Center offers a customer penetration testing policy on request, and Netlify staff on its support forum describe advance written permission and Enterprise plans only [49]. Treat that as unverified and get Netlify's written policy before testing.
- **Every call names a scoped account.** A cloud call names an account, subscription or project the signed scope lists, and the gate refuses any other.
- **Read-only by default.** Read-only roles, assumed per run. Every state change is exploit class and carries its never-auto effect.
- **Short-lived credentials.** Cloud credentials come from Vault or OpenBao as short-lived leases ([decision 0015](../decisions/0015-pluggable-signers.md)). Long-lived keys in files are refused.
- **Cost and alert noise.** Scans cost money and raise alerts in AWS GuardDuty, Microsoft Defender for Cloud and Google Security Command Center. Coordinate with the client's white cell, or raise them on purpose in a purple team exercise and score them in the Joust.
- **Per-account API rate limits.** Cloud APIs throttle per account; Knight keeps a capped rate so the client's own automation is not throttled.
- **Labs only in throwaway accounts.** CloudGoat, IAM Vulnerable and Stratus Red Team run only in a sandbox account created for the purpose and torn down after.

## Emulation and lab ranges (M4)

- **Stratus Red Team** runs granular cloud attack techniques mapped to MITRE ATT&CK (AWS, Azure, GCP, Kubernetes), each with warm-up, detonation and cleanup. Apache 2.0, last push 2026-10-15 [50]. It feeds the Joust with known techniques and is meant only for a sandbox or throwaway account.
- **CloudGoat** (BSD 3-Clause, last push 2026-10-14) and **IAM Vulnerable** (MIT, last push 2026-03-12) deploy deliberately vulnerable AWS scenarios with Terraform [51][52]. They become lab ranges in a throwaway account.

## Optional tools

- **Cartography** builds a graph of cloud assets and their relations in Neo4j; Apache 2.0, last push 2026-10-15, a CNCF project [53]. It could feed Knight's attack graph later, at the cost of running Neo4j.
- **ScoutSuite** is a multi-cloud configuration audit for a second opinion beside Prowler; GPL 2.0, last push 2025-09-23 [54].
- **MicroBurst** is a PowerShell toolkit for Azure discovery and attacks; BSD 3-Clause, last push 2026-06-29 [55]. Its attack functions are exploit class.
- **KubiScan** finds risky Kubernetes role-based access control (RBAC) permissions; GPL 3.0, last push 2025-05-25 [56].

## Not planned (considered)

- **GCPBucketBrute:** no push since 2023-05-26 [57].
- **kube-hunter:** no push since 2024-03-19 [58].
- **PMapper:** no push since 2024-08-02 [59]; CloudFox and Pacu cover its AWS privilege paths.
- **enumerate-iam:** no push since 2024-02-05 [60]; Pacu has a permission brute-force module.
- **masscan:** it scans whole ranges at once, which bypasses Knight's per-address exclusion and decoy checks, and its internet-scale speed is something Knight does not need [61].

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
26. GitHub REST API, repository metadata (license and pushed_at), read 2026-10-15: https://docs.github.com/en/rest/repos/repos#get-a-repository
27. cloud_enum: https://github.com/initstring/cloud_enum
28. S3Scanner: https://github.com/sa7mon/S3Scanner
29. CloudFox: https://github.com/BishopFox/cloudfox
30. Pacu: https://github.com/RhinoSecurityLabs/pacu
31. ROADtools: https://github.com/dirkjanm/ROADtools
32. AzureHound: https://github.com/SpecterOps/AzureHound
33. GraphRunner: https://github.com/dafthack/GraphRunner
34. gcp_scanner: https://github.com/google/gcp_scanner
35. kube-bench: https://github.com/aquasecurity/kube-bench
36. Peirates: https://github.com/inguardians/peirates
37. trufflehog: https://github.com/trufflesecurity/trufflehog
38. Trivy: https://github.com/aquasecurity/trivy
39. docker-bench-security: https://github.com/docker/docker-bench-security
40. deepce: https://github.com/stealthcopter/deepce
41. CDK: https://github.com/cdk-team/CDK
42. sqlmap license: https://github.com/sqlmapproject/sqlmap/blob/master/LICENSE
43. NoSQLMap: https://github.com/codingo/NoSQLMap
44. nuclei: https://github.com/projectdiscovery/nuclei
45. agneyastra: https://github.com/JA3G3R/agneyastra; supabomb: https://github.com/ModernPentest/supabomb; supabase-pwn: https://github.com/BobTheShoplifter/supabase-pwn; firepwn-tool: https://github.com/0xbigshaq/firepwn-tool
46. nuclei-templates: https://github.com/projectdiscovery/nuclei-templates
47. Vercel, penetration testing on Vercel: https://vercel.com/kb/guide/penetration-testing-on-vercel
48. Supabase, security testing of your Supabase projects: https://supabase.com/docs/guides/security/security-testing
49. Netlify Trust Center: https://www.netlify.com/trust-center/; Netlify support forum, request for a penetration test: https://answers.netlify.com/t/request-for-a-penetration-test/69595
50. Stratus Red Team: https://github.com/DataDog/stratus-red-team
51. CloudGoat: https://github.com/RhinoSecurityLabs/cloudgoat
52. IAM Vulnerable: https://github.com/BishopFox/iam-vulnerable
53. Cartography: https://github.com/cartography-cncf/cartography
54. ScoutSuite: https://github.com/nccgroup/ScoutSuite
55. MicroBurst: https://github.com/NetSPI/MicroBurst
56. KubiScan: https://github.com/cyberark/KubiScan
57. GCPBucketBrute: https://github.com/RhinoSecurityLabs/GCPBucketBrute
58. kube-hunter: https://github.com/aquasecurity/kube-hunter
59. PMapper: https://github.com/nccgroup/PMapper
60. enumerate-iam: https://github.com/andresriancho/enumerate-iam
61. masscan: https://github.com/robertdavidgraham/masscan
