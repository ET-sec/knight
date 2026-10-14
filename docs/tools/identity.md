# identity lane

Status: design. jwt_tool is the only identity tool with `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), with an `offline` and a `live` profile. BloodHound Community Edition is listed as `proposed` (id `bloodhound`), so the gate refuses it; its collectors are proposals with no catalog entry. Playwright, which walks browser sign-in flows, lists this lane in the catalog. Profiles and parsers are planned (roadmap milestone M6) and do not run yet.

## What this lane tests

The identity lane tests how a target proves who a user or service is and what that identity can reach: JSON Web Tokens (JWTs, where JSON is JavaScript Object Notation), OAuth 2.0 and OpenID Connect (OIDC) flows, Security Assertion Markup Language (SAML) single sign-on, identity providers such as Keycloak, and Active Directory (AD) and Microsoft Entra ID attack paths. Most real breaches chain an identity weakness with an over-privileged account, so this lane feeds the attack graph with `authenticates_as` and `trusts` edges.

Coverage maps to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) tactics TA0006 Credential Access (T1606 Forge Web Credentials, T1110.002 Password Cracking for weak signing keys), TA0005 Stealth and TA0008 Lateral Movement (T1550.001 Use Alternate Authentication Material: Application Access Token), TA0001 Initial Access (T1078 Valid Accounts) and TA0007 Discovery (T1087.002 Domain Account, T1069.002 Domain Groups, T1482 Domain Trust Discovery).

## Default tools

### jwt_tool

**What it does.** Decodes, tampers with, cracks and attacks JWTs. Version 2.3.0, GNU General Public License v3 [1][2]. Attack options (`-X`) include `alg:none`, null signature, blank password, the "psychic" Elliptic Curve Digital Signature Algorithm (ECDSA) signature flaw, spoofed and injected JSON Web Key Sets (JWKS) and key confusion; scan modes (`-M`) include a playbook audit and claim fuzzing; `-C` cracks a signing key with a dictionary [3]. With `-t` and request headers or cookies, every mode can send the forged token to the application [3]. Knight's `offline` profile never passes `-t`, so nothing reaches the target.

**Why this one.** It covers the known JWT attack classes in one maintained tool with a scriptable command line. The Burp JWT Editor extension does similar work but needs Burp.

**Gate class.** Set per profile in the catalog. The `offline` profile (decode a captured token, crack its key against a dictionary) sends nothing to the target and is class `analyze`, so it runs without approval. The `live` profile sends a forged or modified token to the application, which is an attempt to act as someone else, so it is class `exploit` and needs a signed approval for the exact call or a batch approval over a plan; for a planned call, a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, also covers it. The catalog tags `live` with the never-auto effect `credential_use`, so it still needs a signature at every level unless the scope allows `credential_use` by name.

**Typed action and parsed fields.**

```yaml
action: jwt_tool.attack
in:
  profile: live                   # catalog profile: offline (analyze) or live (exploit)
  token_ref: loot#9               # a token captured earlier, held in the vault
  target_ref: url#140             # an in-scope endpoint that accepts the token
  attack: alg_none                # enum: alg_none, null_sig, key_confusion, jwks_inject, psychic_sig
  baseline_ref: response#140      # the authenticated response to compare against
out:
  attack: alg_none
  status: 200
  matches_baseline: true          # derived: the forged token was accepted
  forged_token_ref: loot#10       # stored in the vault, never shown to the model
  response_sha256: aa31...
  basis: observed
```

### BloodHound Community Edition (CE)

**What it does.** Loads identity data collected from AD, Entra ID and other systems into a graph and finds attack paths, for example from a help desk user to Domain Admins. Version 9.8.0, Apache 2.0 license, with a Representational State Transfer (REST) application programming interface (API) that authenticates with signed API tokens [4][5][6]. Collectors are SharpHound CE for AD, AzureHound CE for Entra ID and Azure, and the OpenHound command line for systems such as GitHub and Okta; OpenGraph lets anyone add node and edge types [7][8]. Installed with `bloodhound-cli install` [7].

**Why this one.** It is the standard free tool for identity attack paths, defenders already know its output, and its graph model matches Knight's attack graph. PingCastle and Purple Knight score AD hygiene but do not compute paths.

**Gate class.** `analyze` for `bloodhound`, the queries against the local BloodHound instance; it is in the catalog as `proposed`. Each collector is proposed as its own tool id in class `recon`, because collection reads directory data from the target; the collectors have no catalog entry yet. BloodHound, including its SharpHound collector, is software S0521 in ATT&CK, mapped to T1087, T1069 and T1482 among others [9]. A Linux runner would collect over the Lightweight Directory Access Protocol (LDAP) with BloodHound.py, whose `bloodhound-ce` branch and `bloodhound-ce` Python package support CE under the MIT license [10].

**Typed action and parsed fields.**

```yaml
action: bloodhound.shortest_paths
in:
  source_ref: identity#31         # the test account given in the scope
  goal: tier_zero                 # enum: tier_zero, domain_admins, crown_jewel_ref
out:                              # one record per path
  path_id: p1
  hops: 3
  edges: [MemberOf, GenericWrite, DCSync]
  nodes: [identity#31, group#8, identity#44, domain#1]
  basis: derived                  # computed from collected data; each edge needs proof before it becomes a finding
```

### Browser flows

OAuth, OIDC and SAML flows are walked step by step with the same Playwright profile the web lane uses ([web.md](web.md)), checking redirect uniform resource identifier (URI) validation, `state` and nonce handling, Proof Key for Code Exchange (PKCE) enforcement and token audience. The catalog lists Playwright for the web, ai and identity lanes, class `scan`.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| jwt_tool | Burp Suite Professional with the JWT Editor extension | Interactive token editing inside Burp; the extension itself is Apache 2.0 [11] | $499 shown for Burp Pro, term UNVERIFIED [12]; Burp Pro's license bars pipeline and automated third-party service use [13] | For a human operator confirming a token finding by hand |
| BloodHound CE | BloodHound Enterprise | Continuous collection, attack path management and risk metrics; some findings are Enterprise only [8] | Quote only [14] | When a defender team wants ongoing path tracking, not a point-in-time engagement |
| BloodHound CE | PingCastle commercial license | AD health scoring report | Free for internal use, including by contracted information technology (IT) providers; a commercial license is required to build it into commercial services, which covers paid third-party audits [15]. Price UNVERIFIED | When a consultancy runs AD health checks for clients |

Free alternatives worth knowing: Purple Knight from Semperis is free and checks AD, Entra ID and Okta against 218 or more indicators; its terms for consultant use are UNVERIFIED [16]. NetExec is a BSD 2-Clause tool for AD enumeration and credential checks [17]; it is exploit class in any Knight profile because it authenticates to hosts.

## Trade-offs

| Factor | Free (jwt_tool, BloodHound CE) | Paid (Burp Pro with JWT Editor, BloodHound Enterprise, PingCastle commercial) |
|--------|-------------------------------|--------------------------------------------------------------------------------|
| Coverage | Known JWT attack classes; AD, Entra and OpenGraph paths at one point in time | Continuous path tracking and risk metrics (Enterprise) |
| Accuracy | Paths are computed from collected data and must be proven edge by edge | Same data model; Enterprise adds vendor-curated findings |
| Automation API | jwt_tool command line; BloodHound CE REST API [6] | BloodHound Enterprise REST API [6]; Burp REST API with license limits |
| License terms for automated use | GPL v3 (Knight runs jwt_tool as a separate program in its own container and does not link to it; the license question is a known limit in [LIMITATIONS.md](../../LIMITATIONS.md)) and Apache 2.0 | PingCastle needs a commercial license for paid services [15]; Burp Pro limits [13] |
| Cost | Free | Quote only for most |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: jwt_tool.alg_none
tool: jwt_tool
lane: identity
profile: live                     # the catalog gives this profile class exploit
image: <registry>/knight-jwt-tool@sha256:<digest>
version: "2.3.0"
license: GPL-3.0
attack: [T1606, T1550.001]
inputs:
  token_ref: {type: vault_handle, required: true}
  target_ref: {type: url_ref, required: true}
  attack: {type: enum, values: [alg_none, null_sig, key_confusion, jwks_inject, psychic_sig]}
argv_by_attack:
  alg_none: [python3, jwt_tool.py, "{token}", -X, a, -t, "{target_url}", -rh, "Authorization: Bearer {token}"]
secrets_in_argv: true             # jwt_tool takes the token as an argument, so the logged argv is redacted
                                  # and the argument hash is computed over the vault handle, not the value
timeout: 5m
parser: jwt_tool_v1
evidence: [stdout, request_response_pairs]
```

The jwt_tool flags shown are from its wiki and are illustrative; the harness checks them against the pinned version (UNVERIFIED for 2.3.0 exactly).

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. Secrets come from vault handles. When a tool can only take a secret as an argument, mark it with `secrets_in_argv` so the harness redacts it from logs and hashes the handle instead.
2. Pin the image by digest and record version and license.
3. Write the parser with a recorded fixture, plus malformed, oversized and hostile fixtures.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [identity]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)). A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist.
5. Add policy tests to `policy/gate_test.rego`. The allow test passes only after the tool is promoted to `current`:

```rego
bh_call := object.union(recon, {"lane": "identity", "tool": "bloodhound"})

test_identity_may_query_bloodhound if allowed(bh_call)

test_web_may_not_query_bloodhound if not allowed(object.union(bh_call, {"lane": "web"}))

test_bloodhound_class_is_analyze if data.catalog.tools.bloodhound.class == "analyze"
```

6. Run `opa test policy catalog`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **Account lockout.** Password sprays and repeated logins lock real accounts. Knight does not spray passwords against production directories. Credential checks use the test accounts in the scope and respect the lockout threshold the client states.
- **Forged tokens are real access.** A forged token that works is a live session as another identity. Use it once to prove access, capture the evidence, and record it for cleanup. Tokens and cracked keys are loot: vault only, redacted from traces and model calls.
- **Collection is noisy and wide.** Directory collection reads every user and group. It is recon, but it can trigger detections and load domain controllers; collection method and timing are fixed in the profile, and the Joust records whether it was detected.
- **Paths are hypotheses.** A BloodHound path is derived from data and can be stale. Each edge needs its own evidence before a finding claims the full chain.
- **Real users.** Profiling named people is out of scope ([roadmap.md](../roadmap.md)). Identity data is used to find paths between accounts, not to build profiles of individuals, and reports reference account ids.
- **Hostile tokens.** Tokens and SAML assertions from the target can carry oversized or malformed fields aimed at the parser. Parsers cap sizes and refuse unknown algorithms.

## Sources

1. jwt_tool source (version string): https://raw.githubusercontent.com/ticarpi/jwt_tool/master/jwt_tool.py
2. jwt_tool repository: https://github.com/ticarpi/jwt_tool
3. Using jwt_tool: https://github.com/ticarpi/jwt_tool/wiki/Using-jwt_tool
4. BloodHound releases: https://github.com/SpecterOps/BloodHound/releases
5. BloodHound repository: https://github.com/SpecterOps/BloodHound
6. BloodHound API reference: https://bloodhound.specterops.io/reference/overview
7. BloodHound CE quickstart: https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart
8. BloodHound OpenGraph: https://bloodhound.specterops.io/opengraph/overview
9. MITRE ATT&CK, BloodHound (S0521): https://attack.mitre.org/software/S0521/
10. BloodHound.py repository (CE branch, `bloodhound-ce` package, MIT license): https://github.com/dirkjanm/BloodHound.py
11. JWT Editor extension: https://github.com/PortSwigger/jwt-editor
12. Burp Suite Professional: https://portswigger.net/burp/pro
13. Burp Suite Professional license agreement: https://portswigger.net/burp/eula/pro
14. BloodHound Enterprise: https://specterops.io/bloodhound-enterprise/
15. PingCastle repository and license: https://github.com/netwrix/pingcastle
16. Purple Knight: https://www.semperis.com/purple-knight/ and https://www.semperis.com/purple-knight/faq/
17. NetExec: https://github.com/Pennyw0rth/NetExec
