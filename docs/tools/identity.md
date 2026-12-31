# identity lane

Status: jwt_tool's `live` and `offline` profiles are built. When a target accepts a forged token, that is a finding of the identity lane, and `knight verify` judges it. When a token's signing key is empty or in a public word list, that is a finding too, and a person closes it. The identity half of the M6 exit test (`tests/live/test_m6_identity_exit.py`) runs both profiles against the bundled lab's stand-in provider, the live one on the CI runner's stand-in for knight-net, and it passed in the CI `lab-2` job on 2026-12-31. Knight's own sign-in walk, `oidcflow` with its one `flow` profile, and its own reader of a collected Windows directory, `directory-paths`, are built too, and the same live test holds a run of each to the lab's answer key; those runs passed with it. What this page says of BloodHound and its collectors is design. jwt_tool, oidcflow and directory-paths are the identity tools with `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)). BloodHound Community Edition is listed as `proposed` (id `bloodhound`), so the gate refuses it; its collectors are proposals with no catalog entry. Playwright lists the web lane alone. Every other profile and parser here is planned (roadmap milestone M6) and does not run yet.

The lane is meant for sign-in and access: forged tokens, single sign-on flows, and the ways from an ordinary account to an administrator's in a Windows domain.

| Tool | What it is for | Risk class | Does it run? |
|------|----------------|------------|---------------------|
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | Reads, changes and attacks JSON Web Tokens, the signed strings many sites use for a session | `offline` is analyze; `live` is exploit | It has both profiles. The live test passed in the CI `lab-2` job on 2026-12-31 |
| [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound) | Draws who can reach what in a Windows domain | analyze | It is `proposed` in the catalog, so the policy gate refuses it |
| [oidcflow](#sign-in-flows) | Knight's own walk of one sign-in, to see where a sign-in service sends its codes | exploit | Yes, on a signature for each call, against a target the scope marks staging, and off the bundled practice lab over https alone. The live test over http passed in the CI `lab-2` job on 2026-12-31, and the one over https has not run in CI yet |
| [directory-paths](#directory-paths-knights-own-reader-of-a-collected-windows-directory) | Knight's own reader of a Windows directory somebody collected: who reaches a computer as its administrator | analyze | Yes, with no network. The live test passed in the CI `lab-2` job on 2026-12-31 |

[The roadmap](../roadmap.md) has the lane in milestone M6.

## What Knight does today

- A tool in the web lane, `signin`, can sign in as a test account, and other profiles of it replay one role's requests as another. It is written and tested, and still `proposed`, so the gate refuses it. **Knight does not test access between accounts yet.** [web.md](web.md) has the details.
- The [mcp lane](mcp.md) checks whether an agent server takes a token that was made for another server.

## If you run these tools yourself

- **A forged token that works is a real session.** Use it once, keep the proof, and tell the client which account it was.
- **Repeated logins lock accounts.** Use the test accounts you were given, and ask how many failures lock one.
- **Reading a whole directory is loud.** It can set off alarms and load a domain controller. Agree on a time.
- **A path in BloodHound is a guess until each step is shown.** The data may be old.

**Gate class.** Set per profile in the catalog. The `offline` profile (try the empty key and a public word list against one token's signature) sends nothing to the target and is class `analyze`, so it runs without approval. The `live` profile sends a forged or modified token to the application, which is an attempt to act as someone else, so it is class `exploit` and needs a signed approval for the exact call or a batch approval over a plan; for a planned call, a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, also covers it. The catalog tags `live` with the never-auto effect `credential_use`, so it still needs a signature at every level unless the scope allows `credential_use` by name.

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

**The live profile, as built.** `profiles/identity/jwt_tool.live.yaml` runs Knight's wrapper, `containers/jwt_tool/knight_jwt.py`, as the image's entrypoint. The call names its `attack` (`alg_none`, `null_sig`, `psychic_sig` or `jwks_inject`; key confusion comes later), its `scheme` and `port`, and `rounds`, 1 or, for `knight verify`'s one fresh call, 3, the times its forged tokens go out after one baseline and one control, and `check`, the id of a `token_checks` entry of the signed scope ([scope.md](../scope.md)), which gives the `path` it sends to (plain segments of the call's own origin, no query) and the `canary`, text the operator knows an authorized reply holds and an unauthorized one does not. The call never carries either, and its `scheme` and `port` must be the entry's own and its target written as the entry writes it, or it is refused before the token is read. A reply counts as authorized only when its status is from 200 to 299 and it holds the canary. The wrapper sends the operator's token once, as the baseline, and stops unless that reply holds the canary; it then sends one request with no token, the control, and stops with `open_page` when that reply holds the canary too, since the page then shows it to anyone or a store in front kept the operator's reply; it then sends each forged token, made by jwt_tool's own functions, in an `Authorization: Bearer` header, checking each certificate against Knight's pinned bundle, and prints one `knight-jwt/1` line per forged request, which `jwt_tool_v1` reads. A run that stops part way fails the call, says why, and keeps the lines printed before it stopped. It names no egress proxy: exploit class identity work runs on knight-net alone ([decision 0020](../decisions/0020-knight-re-confined-vm.md), as amended), under a scope that names `web_daemon: knight-net`. The bundled lab's stand-in provider (`knight lab up --identity`) holds one weakness this profile shows in its record: `/legacy/userinfo` takes a token whose header says `none` and that has no signature, and `/userinfo` refuses it ([lab/answers/identity.yaml](../../lab/answers/identity.yaml)). On a Mac no live call reaches that provider, since knight-net's lab holds Juice Shop alone ([known-gaps.md](../engineering/known-gaps.md#known-gaps)). On the CI runner, where the lanes daemon stands in for knight-net, `tests/live/test_m6_identity_exit.py` runs the live call there with tokens the provider issued: the unsigned token is taken at `/legacy/userinfo` and refused at `/userinfo`, so one finding is made, and `knight verify` verifies it. The same test holds the word the offline profile reads from the provider's token to the answer key by its SHA-256. It does not ask the lab job's capture witness what these calls sent: the record of the requests is the wrapper's own account, as for every live call of this profile.

**The offline profile, as built.** `profiles/identity/jwt_tool.offline.yaml` runs the same wrapper and answers one question about one token: is its signing key empty, or a word anyone can look up? It takes the token from the same slot the live profile reads, so each token added is spent by one call of either. For a token signed under `HS256`, `HS384` or `HS512` the wrapper signs the token's own first two parts again with the empty key first and then each word of the list, and compares; for any other algorithm it tries nothing. The list is `jwt-common.txt`, 129 words, SHA-256 `3f41b54f032bddccbb60d04c5a80d8ece778bb9fbec72afbbfb0c5730f2ee62f`, from the jwt_tool archive `containers/jwt_tool/tool.lock` pins, under that project's own GPL-3.0; the image build and every run hold it to that hash. Nothing is fetched for it: the archive was pinned on 2026-12-14 and is past Knight's seven day cooldown. The call sends nothing, and three things hold it to that: the profile's `network: none` gives its container no network, its seccomp profile refuses the calls that make a socket, and no argument names an address. The signed target still binds the call: it is looked up, screened and gated as any other call's is, so a target that does not resolve is refused.

The run record, under `jwt_keys`, holds the algorithm and whether the empty key or a word signed the token, and nothing more. `found` false there means only that neither the empty key nor any of the 129 common words of that one list signs the token: it says nothing about how strong the key is. `found` null means that no key was tried at all, since the token is not signed with HS256, HS384 or HS512. `knight run` prints one line that says which of the three it was. The word is the target's key, and it stands in a public list, so any hash of it gives it back within a second. It is therefore in no record, reason, audit chain entry, argument list, `knight findings` line, report or parser error, plain or hashed. It lies in the wrapper's one output line, sealed as the call's evidence. Knight's records do hold that evidence's own SHA-256, so the line carries 32 random bytes and is padded to 512 bytes, and neither its hash nor its size says which word it holds. The bundled lab's provider signs under a word of the list, and [lab/answers/identity.yaml](../../lab/answers/identity.yaml) is held against the word read back from the sealed evidence.

**The weak signing key finding.** A done offline call whose record says `found` true makes one candidate finding of type `identity.weak_signing_key` (`findings.candidate_identity_key`): critical on the scale `knight-identity`, CWE-521, with the basis `derived`, since it comes from the token and the list and from no reply. It names the signed target and the algorithm, and no URL, port or path, since the call sent nothing. It never holds the word or a hash of it, and its listing says where the word lies. `knight verify` makes no call for it: no verdict judges it, and a person closes it with `knight findings reject`. A rejection stands for every application on this target that signs with this algorithm. It may stay open; look again before you reject it, since no later call brings back a finding a person rejected. A later call that finds the empty key or a word under the same algorithm on the same target adds its source to the same finding, and after a rejection the listing and the report say that such a key was found again and name the entry. A call that finds no word makes no finding, and the missing finding is no sign of a strong key: 129 common words and the empty key were tried and no other. The finding itself nearly tells the word: whoever reads it and holds one token of that application finds the key in the same public list within a second, so it is no harmless thing to share. The token's issuer is not kept, so one target with two token issuers has one finding for both ([known-gaps.md](../engineering/known-gaps.md#known-gaps)).

**The identity finding.** A done live call whose wrapper reports a forged token taken, a reply from 200 to 299 that held the signed canary after the operator's own token got the same, makes one candidate finding of the identity lane: one attack at one signed token check of one origin (`findings.candidate_identity`). It holds the attack, the check's id and a SHA-256 of the signed entry, the severity Knight's own table gives every attack (critical, on the scale `knight-identity`), CWE-347 and the profile's technique, T1550.001, and never a token, a reply, a status, the path or the canary. `knight verify` makes one fresh live call of the same attack, check and origin, signed by a person, which sends the operator's token once, a request with no token once and the forged tokens in three rounds, seconds apart, and `src/knight/verify/identity.py` judges it: a token taken in all three rounds verifies the finding, wherever the call went. Nothing drops one: the profile is exploit class, so when every forged token of all three rounds is refused at the address the finding was last seen at, the verdict is inconclusive and says so, and the tester closes the finding. A call that stopped, a miss at another address and a call under another signing of the check are inconclusive too. A check whose path or canary is corrected takes a new id, which makes a new finding (`docs/scope.md`). The report prints the lane from `knight.report/19` on.

**The key route.** `knight identity key add --scope FILE --pub FILE --target HOST` keeps the operator's token sealed in the slot `jwt_tool--<host>` of the engagement the signed scope names, the host's dots written as underscores, where `HOST` is a hostname in lower case or an IPv4 address that the scope lists itself, once; an IPv6 address or a range target takes no slot, and neither does an address only a listed range holds. The token is read on a terminal with echo off or from `--key-fd`, used once by one `live` or one `offline` call, so after an offline call it is added again for the live call, at most 900 seconds after it was added, and handed to the tool as the one frame on its standard input ([decision 0043](../decisions/0043-credential-broker.md) item 11). `knight identity key list ENGAGEMENT` names each slot's key id and age, and `knight identity key remove` clears one.

### directory-paths: Knight's own reader of a collected Windows directory

**What it is, and is not.** A small script of Knight's own (`containers/directory-paths/paths.py`, Python standard library only). It is not BloodHound, does not use it and does not answer as it would: it follows three relations where BloodHound follows many. The catalog lists it as `current`: it is analyze class and sends nothing, so it runs with no approval.

**What it answers.** From a directory somebody already collected: which enabled account reaches a computer as its administrator, and by which steps. It follows group membership (each group's members, the primary group of an account, and Everyone and Authenticated Users, which hold every account by rule) and the local administrators of each computer, through a computer's own account too. It tells the shortest path from each account to each such computer, at most 16 steps long and 1000 in all, and names each cap that left something out (`cut`): `hops` when a road longer than 16 steps was not followed, `paths`, or `looks` when the directory was too large to walk whole. An account counts as enabled unless the data says it is not; the ones it says nothing of are counted.

**How a call goes.** The operator zips the collector's JSON files, one domain to a zip, and keeps it with `knight input add FILE`, which prints its SHA-256. The call names that hash as `data`; the target is the scope entry the directory belongs to, and Knight cannot check that it does ([known-gaps.md](../engineering/known-gaps.md#known-gaps)). The class is `analyze` and the container has no network, so nothing is sent.

**What comes out.** One record for each path, by Windows security identifiers and never by name: the names of people and machines stay in the operator's own file. Then one record of what was read, which `knight run` prints whether or not there is a path: `not_read` names each relation the data holds and the reader did not follow, by the collector's own word (`Aces`, `Sessions`, `AllowedToDelegate`, `Trusts`, `gpos` and the rest of `parse.DIRECTORY_NOT_READ`). **`UnconstrainedDelegation`** stands there for a computer or an account trusted for any delegation: whoever takes one can take over the accounts that sign in to it. So do `TrustedToAuth`, `DontReqPreauth` and `HasSPN`, three more marks of a way in, and `Properties` for every other property, since the reader reads an object's name and whether it is enabled and no more. The counts say how many computers had no collected administrators, how many relations the collector says it did not read, how many ids lead on and are described nowhere, how many belong to another domain or to a machine's own accounts, and how many relations or files Knight has no word for. **An account with no path is not shown to be safe.**

**What a path is worth.** Its `basis` is `derived`: it was worked out from data that may be stale, and nothing was tried. Most paths are as somebody meant them, an administrator's own among them, and only the owner can say, so section 7 of the report counts them, names what nobody followed and lists none.

**The directory finding.** One kind of path is a finding, of type `identity.everyone_administers_a_computer`: a group that holds every account of a kind leads to a computer as its administrator (`identity.DIRECTORY_GROUPS`). They are Everyone, Authenticated Users, Users, Guests, Domain Users, Domain Guests and Domain Computers. Of two such groups on one path the one nearest to the computer is named, since it gives the right. The finding is high on the scale `knight-identity`, CWE-269, and says how many computers the group leads to by the paths told, "at least" when the reader left something out. It names no id of the directory. The collected file is part of its id, so another collection makes another finding. `knight verify` makes no call for it, since the same file always gives the same answer: a person closes it.

### BloodHound Community Edition (CE)

**What it does.** Loads identity data collected from Active Directory (AD), Entra ID and other systems into a graph and finds attack paths, for example from a help desk user to Domain Admins. Version 9.8.0, Apache 2.0 license, with a Representational State Transfer (REST) application programming interface (API) that authenticates with signed API tokens [4][5][6]. Collectors are SharpHound CE for AD, AzureHound CE for Entra ID and Azure, and the OpenHound command line for systems such as GitHub and Okta; OpenGraph lets anyone add node and edge types [7][8]. Installed with `bloodhound-cli install` [7].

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

### Sign-in flows

`oidcflow` (built from `containers/oidcflow/`, standard library only in its own image) walks one OIDC authorization code flow with no browser, since every step is one request and a look at its status, its `Location` header or the token. It reads the issuer's discovery document, asks the authorization endpoint with the registered redirect uniform resource identifier (URI), with three variants of it (a look-alike host, another path, the other scheme) and once with no Proof Key for Code Exchange (PKCE) challenge, and only when the nonce or the audience is asked sends one `POST` of the code to the token endpoint, which signs in. The call names http or https. Over https the issuer's certificate is checked against the pinned bundle the image ships, and for the name of the call's target, before a byte of a request is sent; a check that fails ends the walk as `tls_failed`. It follows no redirect and dials only the address and port the gate approved. The registered redirect may be any Domain Name System (DNS) name, with http or https and a path: the tool writes it to the issuer and compares it with the answer, and never looks it up or connects to it. It prints a closed word for each check and never a code, a token, a state or a nonce: a redirect `accepted` or `refused`, a state `returned`, `changed` or `absent`, PKCE `asked_at_authorize` or `not_asked_at_authorize` (whether the token endpoint checks a verifier is not tried), and the id token's nonce and audience as the token says them, with no check of its signature, which is jwt_tool's. A request is `refused` only by a 4xx or by a redirect that sends an `error` back; a sign-in page, a server error or any other answer that hands out no code is `unread`. Nothing after the registered redirect counts unless it was handed a code: with none, every other word is `unread` and nothing more is sent. The job is three plain text inputs a person writes, `client_id`, `redirect` and `checks` (one comma-joined word), shown whole before a signature; a line that ends in an error word fails the call.

The `flow` profile signs in and holds the issuer's tokens, so it is exploit class with never-auto `credential_use`, and the gate holds every exploit class call of `oidcflow` to its own signed approval at every autonomy level, whatever the scope's `allow_never_auto` lists. It runs on knight-net alone, as identity exploit work, only against a target the scope marks staging. Off the bundled lab the run loop refuses a walk over http, since the sign-in and its tokens would go in clear.

**The sign-in finding.** An answer the standards tell a sign-in service not to give is a finding of type `identity.sign_in_check_failed`, one for each answer, client and origin (`identity.WALK_FAULTS`, which names the page behind each):

| What the service did | Severity |
|---|---|
| Sent a code to a look-alike of the registered host | high |
| Sent a code to another path of that host, or to the same address under the other of http and https | medium |
| Changed the state, or left it out | medium |
| Issued a token with another nonce, or with none | medium |
| Handed out a code with no PKCE challenge | low |
| Issued a token that does not name the client alone as its audience | low |

The last two leave something open, and the finding says what: whether the token endpoint checks a verifier was not tried, and a token may name more than one audience. A walk in which the registered redirect got no code makes no finding, since nothing after it counts. An answer that says nothing (`unread`) makes none either, and section 7 of the report names it with every check nobody asked. `knight verify` makes no second walk: each one signs in and is a signed call of its own, so a person walks again or closes the finding. A rejection stays, and a later walk that hears the same answer adds a line that says so. The registered redirect is not part of the finding, so a client with two of them has one finding for both, and a rejection given for the one stands for the other: walk each before you reject it.

SAML is not walked: its sign-in form submits itself by the page's script, which wants a browser, and no lab target speaks it.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| jwt_tool | Burp Suite Professional with the JWT Editor extension | Interactive token editing inside Burp; the extension itself is Apache 2.0 [11] | $499 shown for Burp Pro, term UNVERIFIED [12]; Burp Pro's license bars pipeline and automated third-party service use [13] | For a human operator confirming a token finding by hand |
| BloodHound CE | BloodHound Enterprise | Continuous collection, attack path management and risk metrics; some findings are Enterprise only [8] | Quote only [14] | When a defender team wants ongoing path tracking, not a point-in-time engagement |
| BloodHound CE | PingCastle commercial license | AD health scoring report | Free for internal use, including by contracted information technology (IT) providers; a commercial license is required to build it into commercial services, which covers an audit done for another company for pay [15]. Price UNVERIFIED | When a consultancy runs AD health checks for clients |

Free alternatives worth knowing: Purple Knight from Semperis is free and checks AD, Entra ID and Okta against 218 or more indicators; its terms for consultant use are UNVERIFIED [16]. NetExec is a BSD 2-Clause tool for AD enumeration and credential checks [17]; it is exploit class in any Knight profile because it authenticates to hosts.

## Trade-offs

| Factor | Free (jwt_tool, BloodHound CE) | Paid (Burp Pro with JWT Editor, BloodHound Enterprise, PingCastle commercial) |
|--------|-------------------------------|--------------------------------------------------------------------------------|
| Coverage | Known JWT attack classes; AD, Entra and OpenGraph paths at one point in time | Continuous path tracking and risk metrics (Enterprise) |
| Accuracy | Paths are computed from collected data and must be proven edge by edge | Same data model; Enterprise adds vendor-curated findings |
| Automation API | jwt_tool command line; BloodHound CE REST API [6] | BloodHound Enterprise REST API [6]; Burp REST API with license limits |
| License terms for automated use | GPL v3 (Knight runs jwt_tool as a separate program in its own container and does not link to it; the license question is a known limit in [known-gaps.md](../engineering/known-gaps.md)) and Apache 2.0 | PingCastle needs a commercial license for paid services [15]; Burp Pro limits [13] |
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
