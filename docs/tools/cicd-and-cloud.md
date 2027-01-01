# cicd and cloud-audit lanes

Status: design for `cicd`; `cloud-audit` has its first reader. The architecture lists three lanes here: `cicd` for pipelines, `cloud-audit` for the settings of a cloud account and `cluster-audit` for a recorded file of a Kubernetes cluster. They share this page because all are read-only by default and share a paid market. **Two tools of this page run:** kubescape reads a recorded file of a cluster you own, and no lab job has passed with it yet. `github-org` reads a GitHub organization of your own under a signature for each call: it is written and tested without a real account, from its requests to the finding and the verdict ([below](#what-the-cloud-audit-lane-reports)). Which key to give it, and what to do with the key afterwards, is in [the scope guide](../scope.md#cloud-subjects). The others are `proposed` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate refuses: zizmor, poutine and Gato-X (`gato-x-enum`) for cicd, and Prowler for cloud-audit. Prowler has one planned profile, `github`; Microsoft 365, which the roadmap names, has no profile. The cicd lane, the other providers and the wider cloud, container, database and backend platform toolset (proposed, below) come later.

The `cicd` lane is meant for build pipelines: workflow files that let a stranger run code or read a secret. The `cloud-audit` lane is meant for cloud accounts and Kubernetes clusters: settings that leave data open or give too much power. Both are meant to read and never to change.

| Tool | Lane | What it is for |
|------|------|----------------|
| [zizmor](https://github.com/zizmorcore/zizmor) | cicd | Reads GitHub Actions workflows for known mistakes |
| [poutine](https://github.com/boostsecurityio/poutine) | cicd | The same, for more build systems |
| [Gato-X](https://github.com/AdnaneKhan/gato-x), its listing mode only | cicd | Finds workflows and build machines a stranger could reach |
| [Prowler](https://github.com/prowler-cloud/prowler) | cloud-audit | Checks the settings of a cloud account |
| [kubescape](https://github.com/kubescape/kubescape) | cluster-audit | Checks the settings of a Kubernetes cluster from a file its owner recorded |

[The roadmap](../roadmap.md) has these lanes. Knight's own workflows are checked with zizmor on every pull request; that is a check of this repository and no part of a test you run.

## What Knight does today

`knight osint run` can ask public sources what an organization shows to the world, without touching its systems ([osint.md](osint.md)). It looks into no pipeline and no cloud account.

## If you run these tools yourself

- **Use a role that can only read,** and one that ends with the engagement.
- **Follow the cloud provider's rules for testing.** Each has its own, and some want to be told first.
- **Test only the accounts and repositories the scope lists.** GitHub forbids testing those of others.
- **Logs and old commits hold real secrets.** Report where a secret is, and never the secret.
- **A workflow file is text a stranger can write.** If an AI reads it, treat what it says as hostile.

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

### github-org

**What it does.** Knight's own reader, in `containers/github-org/`: it reads one GitHub organization and changes nothing. It is the cloud lane's first step, since every other tool here is somebody else's program, which would hold the token.

**Gate class.** `analyze`, tool id `github-org`, listed in the catalog as `current`, with two profiles: `settings` ([profiles/cloud-audit/github-org.settings.yaml](../../profiles/cloud-audit/github-org.settings.yaml)) and `repositories` (below). Each call runs on its own signed approval, in `internal` mode alone. A call names the organization as its `subject`; each profile reaches port 443 alone, and the parser of `settings` is `github_org_v1`.

**The client of `settings`.** It sends two requests to `api.github.com` alone: `GET /orgs/{organization}` and, once that was answered whole for the organization asked about, `GET /orgs/{organization}/actions/permissions/workflow`. The organization is the call's `subject`, and no argument names a host. It starts the second no sooner than the signed scope's `limits.requests_per_second_per_target` allows. It dials the approved address over TLS on the pinned bundle alone, follows no redirect, and takes nothing but a whole 200 with one JSON object from each. Anything else ends the call with one word and no output: a 404 on the first request says there is no such organization, or that the token cannot see it.

**What it prints.** One line of JSON with the host, the organization's `login`, eight settings of the first reply and two of the second, each as GitHub sent it: whether two-factor authentication is required, the members' default repository permission, whether members may create repositories (all, public, private, internal) or delete them, whether the domain is verified, the default permission of a workflow's token, and whether a workflow may approve pull requests. GitHub leaves out what a token may not see, so a setting it did not send is left out too and reads as "GitHub did not say", never as good or bad. The rest of the replies, the billing address and the plan among it, is neither printed nor kept. No repository is read.

**The second profile, `repositories`** ([profiles/cloud-audit/github-org.repositories.yaml](../../profiles/cloud-audit/github-org.repositories.yaml)). Its client is `containers/github-org/github_repos.py`, in the same image; its parser is `github_repos_v1`, whose run record holds GitHub's own number of at most 5,000 repositories, each once for each setting (a longer list ends the read with nothing kept). It sends one request at a time, waits for each answer, and starts each no sooner than the signed scope's `limits.requests_per_second_per_target` allows, within that one call. At 1 a second, 500 requests take more than eight minutes, and a read not done within ten ends with nothing kept. The three reads that check a finding ask up to 1,500 more, one after another, so for an organization of hundreds of repositories sign each with `--ttl 30` and check one organization at a time (one `knight verify` run, with `--finding` once for each finding of that organization); `knight approve --call` prints these numbers before it signs. It asks `api.github.com` alone, by GET alone, and at most 500 times in one call:

| Request | What it is for | What a fine-grained token needs, by GitHub's own pages |
|---|---|---|
| `GET /orgs/{organization}` | the login, and how many repositories GitHub counts | nothing for the public count; an owner's token for the private one |
| `GET /orgs/{organization}/repos`, each page, before and after the rest | the repositories and their default branches | [Metadata, read](https://docs.github.com/en/rest/repos/repos#list-organization-repositories) |
| `GET /repos/{organization}/{name}/rules/branches/{branch}` | the rules in force on the default branch | [Metadata, read](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch) |
| `GET /repos/{organization}/{name}/branches/{branch}/protection`, unless the rules alone already ask for a review and a status check and stop forced pushes and deletion | the older branch protection, which the rules do not hold | [Administration, read](https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection), which opens no code |

A token without the last right is no fault: the call goes on, and the older protection of each branch reads as "not said", with the right that was missing. Only the reply `404` with the words "Branch not protected" says that a branch has none of it, and GitHub gives that reply for a branch a ruleset protects too: only where the rules were read whole and are empty beside it does it say anything of the branch. Even then it says no more than this: no ruleset holds the branch, and no older rule by its own name. Whether an older rule written for a pattern, such as `ma*`, covers it is not known, so a finding says those words and no more. Any other `404` means "not found or not visible", since GitHub [answers one for what a token may not see](https://docs.github.com/en/rest/using-the-rest-api/troubleshooting-the-rest-api#404-not-found-for-an-existing-resource) as well; a repository with no commit yet, whose default branch is a name alone, may read so too. GitHub's page of that request names one `404`, "Resource not found", and not those words; both replies were read from GitHub on 2026-12-25 and stand in `tests/fixtures/github-org/`. What is not settled is in [known-gaps.md](../engineering/known-gaps.md).

It prints one line of JSON on which every repository of GitHub's list stands with a word for how it was read. A repository it may not read, or did not reach within the 500 requests, says so and is never left out; an archived one, which takes no commit, is asked nothing. The list goes from the oldest repository to the newest, and each takes up to two requests, so where the 500 run out, from some 245 repositories on, the newest repositories are never reached, and another run stops at the same place. A list that is not read whole, or that reads otherwise at the end, and a rate limit each end the call with no output. Of a repository it prints the number, the name, whether it is private or archived and the two secret scanning settings; of a rule its type and one count; of the older protection the approvals, how many checks it names, whether it holds administrators too, and whether it allows a forced push or a deletion. A setting that passes says that a rule stands: who may pass a rule by was not read. A repository's reply holds `temp_clone_token`, a key to clone it: that is never printed.

### Prowler

**What it does.** Security posture checks for cloud and software as a service (SaaS) providers, including Amazon Web Services (AWS), Microsoft Azure, Google Cloud Platform (GCP), Kubernetes, GitHub and Microsoft 365. Version 5.44.0, Apache 2.0 license; outputs comma-separated values (CSV), Open Cybersecurity Schema Framework (OCSF) JSON, Hypertext Markup Language (HTML) and AWS Security Finding Format (ASFF) JSON [8][9]. On AWS it needs only the `SecurityAudit` and `ViewOnlyAccess` managed policies plus a small read-only addition [10].

**Why this one.** It covers the most providers of any free tool, uses read-only roles, and writes OCSF, which maps straight onto typed fields. ScoutSuite is the older free alternative and is less actively maintained (UNVERIFIED).

**Gate class.** `scan`, listed in the catalog as `proposed`. It reads the target's control plane but changes nothing.

**The one profile.** `github`, planned in the catalog: it has no profile file yet, so `knight run` refuses it, and the gate refuses the tool while it is `proposed`. It is to read one GitHub organization from one host, `api.github.com`, on port 443, behind the egress guard. The organization is the call's `subject`, which the signed scope lists in `cloud_subjects`, and never an input. The profile must pass `--no-github-actions`, since Prowler otherwise clones each repository from `github.com`, a second host, with the token in the address. Prowler's other providers have no profile: GitHub is the one Knight reads from one host. Two things come before the file: a road that takes the credential to Prowler's requests without handing it to Prowler, and Knight's own build of the image. The shape below is the whole tool's, as first planned.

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

**What it does.** Scans Kubernetes clusters, manifests and Helm charts against the National Security Agency and Cybersecurity and Infrastructure Security Agency (NSA-CISA) hardening guidance, MITRE ATT&CK and Center for Internet Security (CIS) Benchmarks; outputs JSON, JUnit, SARIF, HTML and more. Version 4.0.23 (the one Knight builds), Apache 2.0 license; a Cloud Native Computing Foundation (CNCF) incubating project since January 2025 [11][12][13].

**Why this one.** It runs several frameworks in one tool, scans both live clusters and files, and has neutral governance through the CNCF. kube-bench covers the CIS Benchmark only.

**Gate class.** `scan`, listed in the catalog as `current`, in a lane of its own, `cluster-audit`. A call of that lane names one recorded file by its SHA-256 and nothing else: no target, no address, no account and no network. The gate allows it only when a `self_owned` scope lists that file once under `cluster_files` ([scope.md](../scope.md#cluster-files)), and never for a cluster the scope excludes or flags as a decoy. A client's cluster waits: no proof exists yet that a client owns the cluster a file was recorded from.

**Typed action and parsed fields.** In: the file's SHA-256 and `framework`, one of the 18 the image holds. Knight never speaks to the cluster: the operator records it with their own `kubectl`. The file may hold 2,500 objects of 42 kinds; a `Secret` or a `ConfigMap` refuses it, since both can hold passwords.

**The parser.** `kubescape_json_v1` reads what Knight's script in kubescape's image prints of one recorded cluster file: the script's own line, then kubescape's result. Its records, one for each control, go under the record field `cluster_controls`. run.py keeps them for a call of the `cluster-audit` lane alone, and only when they are of the framework that call named and of the cluster whose `kube-system` uid the signed scope states for the file (`parse.kube_check`). A scan in which kubescape judged no object by any control fails and keeps nothing, and one that judged some says how many controls it did not judge. The profile is [profiles/cluster-audit/kubescape.yaml](../../profiles/cluster-audit/kubescape.yaml). The gate allows a call for a cluster of your own alone, and no lab job has passed with one yet. Of each control it keeps:

- **The control:** its id, the framework, the severity and one of three words, `failed`, `passed` or `skipped`. It is `passed` only when kubescape says so, at least one object passed, none was left unjudged and kubescape's own counts are its objects'. An object passed only when it has rules and each of them says so too. kubescape itself says passed of a control that found nothing to look at: here it is `skipped`, which means not judged, with kubescape's word for why. So is a control whose pass says nothing: one whose list the release ships empty or whose mode it ships switched off, and one that asks for something no recorded file holds, such as an image scan, a config map, a secret or the name of the cloud (`parse.KUBE_PASS_SAYS_NOTHING`). Four controls answer the same whatever the file holds, and neither of their words is kept (`parse.KUBE_SAYS_NOTHING`): C-0236 and C-0237 want an image's registry, and C-0078 and C-0304 an empty list of allowed registries, which every image fails. An object that failed is never behind a control that passed.
- **The objects:** how many failed, passed or were not judged. A Deployment, its ReplicaSets and their Pods count as one finding. The object named is the highest of them that failed itself, with how many failed objects it stands for, so a bad Pod under a clean Deployment is named. An owner is the cluster's own word, so the count of every failed object stands beside the joined one.
- **The list:** at most 50 objects by namespace, kind and name, one of each kind and then the next of each. Whoever fills the cluster chooses which of one kind come first; the counts and a hash take every one.
- **A kind nobody recorded:** many controls look one kind up beside another (`parse.KUBE_BESIDE`). Every cluster has namespaces, pods, services and service accounts, so where the file holds none of one of those, neither word of such a control is kept. Without roles or bindings it is not passed, and a failure in those the file does hold stands. Each record names the kinds its control looks up that the file did not hold (`not_held`). [docs/scope.md](../scope.md#recording-a-cluster-file) gives the command that records them all.
- **What kubescape left out:** it drops a control made for a live cluster without a word. The script names every control of the framework, so each that did not come back has a record, `skipped`, with "left out" for why.
- **How much was looked at:** how many objects the file held, how many of them the framework asks nothing about and how many any control judged. A result in which kubescape says that it could not read a setting or an object is refused. A result that names more objects of a kind than the file held is refused.
- **Not named:** an object whose name is not in Kubernetes' own letters, and a subject of the cluster's roles, is counted and not named.
- **Never kept:** the value kubescape quotes from an object's settings, which can be a password. Nor is a control's title, a rule or a path. The whole output is kept as sealed evidence, as every tool's is, and may hold such a value.

kubescape 4.0.23 ran for Knight on 2026-12-30 on a made-up cluster of nine objects, once by each of its 18 frameworks, and the parser read each output as it came. No recording of a real cluster has been judged yet. An output off the form is refused whole.

**The finding.** Each control that failed is one candidate finding of type `cluster.control_failed`: the control by its id and its makers' name, on how many objects it failed, the framework and kubescape's severity, or "unrated" where it gives none. It names no object: the run record does, at most 50. Two frameworks that hold one control find one thing when it failed on the same objects. The recorded file is part of the id, so a rejection stands for that file alone. No verdict judges one, since the same file always gives the same answer: mend the cluster, record it again and read the new file. Section 7 of the report says of each scan how many controls failed, how many passed and how many nobody judged, and why, and names the kinds the controls look up that the file held none of. C-0059 can fail where a mend stands in a config map, which no recorded file holds, and its finding says to look there first.

## What the cloud-audit lane reports

The lane asks one question of a client's account: which settings leave it open? Today that is one GitHub organization, read by `github-org`. Two reads look at 13 settings:

- **`settings`** reads 7 of the organization itself.
- **`repositories`** reads 6 of each repository the token may see, the archived ones aside.

Each bad setting is one finding for the whole account, however many repositories it is bad on. Its severity is the word Prowler 5.55.0 gives its check of the same setting, but for `review_required`: Prowler says medium there and asks for two approvals, and Knight says high and asks for one. Prowler itself does not run.

| Setting | What is bad | Severity | What settles it |
|---|---|---|---|
| `two_factor_required` | members may sign in with a password alone | critical | three fresh reads |
| `default_repository_permission` | every member may write to every repository | high | three fresh reads |
| `repository_creation` | members may create public repositories, or only private and internal ones | high, or low | three fresh reads |
| `repository_deletion` | members who administer a repository may delete it or give it away | high | three fresh reads |
| `verified_domain` | the organization has verified no domain | medium | three fresh reads |
| `workflow_token_permission` | a workflow's own token may write unless the workflow says otherwise | high | three fresh reads |
| `workflow_may_approve` | a workflow may approve a pull request | medium | three fresh reads |
| `review_required` | no rule known asks for a review on a default branch | high | a person looks once |
| `status_checks_required` | no rule known asks for a passing check there | high | a person looks once |
| `force_push_blocked` | no rule known keeps the history there from being rewritten | high | a person looks once |
| `branch_deletion_blocked` | no rule known keeps the branch from being deleted | medium | a person looks once |
| `secret_scanning` | a repository is not scanned for secrets | high | three fresh reads |
| `push_protection` | a repository takes a push that holds a secret | high | three fresh reads |

**What becomes of a finding.** `knight verify` has the same read made three more times.

- **It is verified** when each of the three says the setting is still bad.
- **It is dropped** when each of the three says plainly that it is mended, or bad only in a lesser way, which is a finding of its own. For a finding on repositories that means each of its own repositories; others neither close it nor hold it open.
- **It stays open** in every other case. A setting GitHub leaves out is neither good nor bad, and a repository that is archived or gone is not a mended one.

**The four settings of a branch are never verified.** What is known is that no ruleset holds the default branch, and no older rule by its own name. An older rule written for a pattern may hold it, and three reads would only say the same again. So a person looks once, and leaves the finding open when such a rule holds the branch today: a rejection is for good.

**Where that person looks.** `knight findings repositories ENGAGEMENT FINDING_ID` prints, at a terminal alone, GitHub's own number of each repository of the finding, as `repositories/NUMBER`. GitHub's interface answers that path with the name, for whoever may see it. No finding and no run record holds a name. Do not write a repository's name in the notes when a shareable copy will be made: [report lint](../report.md#what-lint-checks) refuses that copy (rule 14).

**When the repositories change.** A finding names one set of repositories by a hash, so another set is another finding beside it. The older one then says that it is an older set and that the newest read names another.

**What the token must be able to read,** by GitHub's own pages, and never a right to write:

| Question | What GitHub asks for | Without it |
|---|---|---|
| the organization's own settings | an owner's token | GitHub leaves settings out, and each reads as not said |
| what a workflow's token may do | the organization's own Administration, read | without it the `settings` read ends with nothing kept |
| the list of repositories, and the rules in force | Metadata, read | GitHub may list fewer repositories; where its own count shows that, nothing is called good |
| the older protection of a branch | Administration, read, of the repository | it reads as not said |
| secret scanning and push protection | an administrator of the repository, or an owner or security manager of the organization | they read as not said |

The `repositories` read goes on without the last two, and section 7 of the report names each right that was missing.

**How it is tested.** [lab/answers/cloud.yaml](../../lab/answers/cloud.yaml) is the lane's answer key: a made up organization with planted weaknesses and clean controls. The answers are GitHub's own example replies with the planted values laid on top (`tests/githubanswers.py`), and a stand-in on loopback serves them to both readers. Every planted weakness must come out, and nothing else. **No real organization has been read,** so nothing here shows that GitHub answers as its pages say.

**What is still missing.** The report prints a cloud finding from `knight.report/19` on, and no real account stands behind one yet. What the lane does not look at, and what is not settled, is in [known-gaps.md](../engineering/known-gaps.md).

## Cloud, container, database and backend platform tools (proposed)

Owner decision 2026-10-15, moved on 2026-12-31: these tools are planned for M6b, the row of the [roadmap](../roadmap.md) that names each of them. Every one is `proposed`: no profile, parser or policy test exists, and the gate refuses them. Of these tools only Stratus Red Team, CloudGoat and Identity and Access Management (IAM) Vulnerable have catalog entries, as `stratus-red-team`, `cloudgoat` and `iam-vulnerable`, catalogued as `proposed` in lane `emulate`; the rest have none. Licenses and last activity were read from the GitHub API on 2026-10-15 [26]. Read-only tools sit in the `cloud-audit` lane. Tools that change state or attempt an escape cannot sit in a read-only lane; they need a separate exploit-class cloud lane, named when its first profile is written, where every call needs an approval and each never-auto effect asks unless the scope allows it by name.

Every cloud call names an account, subscription or project the signed scope lists; see [Cloud rules of engagement](#cloud-rules-of-engagement).

### cloud_enum

**What it does.** Discovers public storage and services across AWS, Azure and GCP by trying name variations built from keywords. MIT license, last push 2026-10-04 [27].

**Why this one.** One tool covers the three main clouds, and it is still maintained.

**Gate class.** `recon`, active: it sends requests to the providers' public endpoints. The keywords come from the scope, and a hit counts only when it belongs to a cloud account the scope names.

**Typed action and parsed fields.** In: `keyword_set_ref` (from the scope), `account_ref`. Out per hit: `provider`, `service`, `resource_name`, `access` (enum: public, authenticated, none), `basis: observed`.

### S3Scanner

**It runs, in the osint lane:** one bucket the signed scope names a call, as [osint.md](osint.md#s3scanner) tells. The rest of this section is the design from before it was built.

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

**What it does.** Collects Microsoft Entra ID (formerly Azure Active Directory) objects through Microsoft Graph into a local database for offline review: users, groups, applications, roles and policies. MIT license, last push 2026-08-05 [31].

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

**What it does.** Finds secrets in repositories, file systems and cloud storage, and can check whether a found secret is live. GNU Affero General Public License (AGPL) 3.0, last push 2026-10-14 [37].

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
- **Exposed database services** (open MongoDB, Redis, Elasticsearch, PostgreSQL and similar) are found by the nmap service scan Knight runs today. nuclei's network templates could check them further; the sets Knight's nuclei image holds have none [44].

### Backend platforms: Supabase, Firebase, Vercel and Netlify

The open source scanners dedicated to these platforms are small and young: on 2026-10-15 agneyastra (Firebase) had 49 stars and no license, ModernPentest/supabomb (Supabase) 34 stars and no license, supabase-pwn 21 stars, and the larger firepwn-tool (Firebase, GPL 3.0) 675 stars [45]. None is a safe default. Knight plans instead:

- **nuclei-templates** (MIT, last push 2026-10-15) for exposed keys and misconfigurations on these platforms [46].
- **Small in-house checks** (catalog `origin: in_house`) for the two misconfigurations that matter most: Supabase tables with row level security turned off, read with the project's public anonymous key, and Firebase databases and storage whose security rules allow open reads. Both are read-only probes against the client's own project, which the scope must name.

## Cloud rules of engagement

These hold for every tool on this page that reaches a provider. kubescape reads a recorded file and reaches none.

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

## Emulation and lab ranges (M6b)

- **Stratus Red Team** runs granular cloud attack techniques mapped to MITRE ATT&CK (AWS, Azure, GCP, Kubernetes), each with warm-up, detonation and cleanup. Apache 2.0, last push 2026-10-15 [50]. It feeds the Joust with known techniques and is meant only for a sandbox or throwaway account.
- **CloudGoat** (BSD 3-Clause, last push 2026-10-14) and **IAM Vulnerable** (MIT, last push 2026-03-12) deploy deliberately vulnerable AWS scenarios with Terraform [51][52]. They become lab ranges in a throwaway account.

## Four more tools (M6b)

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
4. Promote `zizmor`, `poutine`, `gato-x-enum` and `prowler` in `catalog/tools.yaml` from `proposed` to `current` once each has a profile, parser, policy test and lab fixture. The gate already knows all three lanes, because it learns lanes from every catalog entry; it refuses their tools by status.
5. Add policy tests to `policy/gate_cloud_test.rego`. A cloud-audit call names its account as `subject`, with `subject_kind: cloud_subject`; the scope lists the account once under `cloud_subjects`; and the target is the provider's one host. One test needs no scope:

```rego
test_gato_x_attack_mode_has_no_entry if not data.catalog.tools["gato-x"]
```

   It checks that the attack-capable tool id never gets a catalog entry, so the gate refuses it.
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
26. GitHub representational state transfer (REST) API, repository metadata (license and pushed_at), read 2026-10-15: https://docs.github.com/en/rest/repos/repos#get-a-repository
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
