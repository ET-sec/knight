# Glossary

Terms used across Knight's docs, in plain English. Acronyms in this table: Domain Name System (DNS), virtual machine (VM), YAML Ain't Markup Language (YAML), large language model (LLM), identifier (ID), continuous integration (CI), security operations center (SOC), Zed Attack Proxy (ZAP), temporary directory (TMPDIR).

| Term | Meaning |
|------|---------|
| Knight | The red team agent in this repo |
| Finding | A weakness Knight thinks it saw, with the evidence for it. It is a candidate until a second look confirms it, and then it is verified |
| Anchor | A file only the administrator (root) can change, `/etc/knight/anchor.toml`. It ties this machine to your signing key and your Knight folder |
| Bundle | The folder a client gets: the signed full report, the signed scope, the audit log and a small program that checks them |
| Shareable copy | The report with the host names and addresses Knight knows replaced by codes. A name or a path can still show, so it stays inside the engagement for now |
| WHOIS | The protocol's own name for the registry lookup that names who holds a domain or an address block |
| RDAP | Registration Data Access Protocol, the JSON successor to WHOIS that `rdap` queries |
| OAST | Out-of-band application security testing: confirming a blind weakness by a callback the target makes to a listener Knight runs on the lab, rather than by a reply in the same request |
| BOAST | The name of one public out-of-band callback server the `oast` add-on can point at; Knight's `zap-active` build refuses it, along with any other off-lab callback host, so a scan never reaches an outside server |
| MITRE | The name of the not-for-profit that publishes ATT&CK and ATLAS |
| XBOW | The name of a company and of its autonomous penetration testing product, which the research pages cite |
| YARA | The name of a tool, and of its rule language, that finds files by text and byte patterns |
| HPKE | Hybrid Public Key Encryption (RFC 9180), the scheme an engagement's evidence is sealed under |
| RFC | Request for Comments, the Internet Engineering Task Force's numbered standards series |
| SIIT | Stateless IP/ICMP Translation, which rewrites IPv4 packets as IPv6 and back, with an IPv4 address inside the IPv6 one |
| ISATAP | Intra-Site Automatic Tunnel Addressing Protocol, which carries IPv6 inside IPv4 and writes the IPv4 address into the IPv6 one |
| RSA | Rivest, Shamir and Adleman, a public key signature scheme named after its authors |
| CWE | Common Weakness Enumeration, MITRE's numbered list of software weakness types, which a report's findings cite |
| PHP | PHP: Hypertext Preprocessor, a language many web servers run pages in |
| ASP | Active Server Pages, Microsoft's older language for pages a web server runs |
| XSLT | Extensible Stylesheet Language Transformations, a language that turns one XML document into another |
| OWASP | Open Worldwide Application Security Project, the foundation that publishes the Top 10 list of web application risks a report's findings cite |
| OSINT | Open source intelligence: facts read from public sources, the work of Knight's OSINT lane |
| OOM | Out of memory: the kernel finds no memory left for a process in the system or a cgroup and kills a process (an OOM kill). Knight runs each call's container under a parent cgroup of its own and reads that cgroup's kill count, so a call fails when a process under it was killed for memory. These docs call that check OOM-FC |
| Squire | A separate defender project (an agent that works like a security operations center analyst) that Knight can be scored against; any detection tool can take its place |
| Joust | Comparing what Knight did with what the defender detected, step by step ([joust.md](joust.md)) |
| Joust pull | One read of a sensor's alert file by `knight joust ingest`, recorded as a `joust_pull` entry in the audit chain before any verdict it writes |
| Joust verdict | One step's result in a pull, a `joust_verdict` entry: `alerted`, `logged_silent` or `invisible`, with its fidelity and the counts a status alone would hide |
| Sensor | A defender's tool that watches the lab from outside Knight's calls and writes the alerts the Joust reads; the lab's one sensor is Falco, declared in `catalog/sensors.yaml` |
| BPF | Berkeley Packet Filter, the kernel's way to run small checked programs on kernel events; Falco's modern extended BPF (eBPF) probe watches system calls through it |
| Lane | One group of related tools (`scout`, `web`, `identity`, `ai` and so on). Each call of a tool runs in a container of its own, inside `knight-re` for the `re` lane |
| Artifact | A binary, firmware image or sample the signed scope lists by its SHA-256, which a call of the `re` lane reads in place of a target ([scope.md](scope.md#artifacts)). `knight artifact add` seals its bytes into the engagement's evidence store. `knight artifact take` brings in the files a finished call took out of one, each with the package as its parent. |
| knight-re | The confined VM on a Mac that artifact calls run in, under gVisor. The gate allows such a call nowhere else ([decision 0020](decisions/0020-knight-re-confined-vm.md)). It is started only through `sandbox/vm/knight-re.sh` inside a macOS sandbox profile. See [runtime.md](runtime.md) |
| knight-net | The confined VM on a Mac that every web call of a scope naming `web_daemon: knight-net` runs in, and that scope's identity exploit work, built from knight-re's template and sandbox profiles, with a rootless Docker daemon and no gVisor; recreated per engagement. See [runtime.md](runtime.md), section 12 |
| Isolation basis | What a call on knight-net's daemon ran on, written as `isolation_basis` in its run record and its `call` entry: `confined_vm_runc` on a Mac when every knight-net row of `knight doctor --role net` passed inside the call, or `ci_stand_in` on the CI runner, which has no knight-net and gives test evidence only |
| Seccomp profile | The list of system calls a container may make (seccomp is the Linux kernel's secure computing mode). Every exploit class tool profile names one from `sandbox/seccomp/`, which Docker gets as `--security-opt seccomp=<path>` and whose SHA-256 is bound into the call's `exec_sha256`; ZAP's `active` profile runs under Docker's default less the calls that read or trace another process. See [sandbox/seccomp/README.md](../sandbox/seccomp/README.md) |
| Harness | The code loop that takes the selected job, checks it, runs the tool, and stores the result. The only code that runs tools |
| Policy gate (the gate) | The OPA policy that allows or refuses every tool call. It is code, and nothing else can allow a call |
| Decision review | Before an exploit or capture step, two sets of fixed checks (Skeptic and Defender) write notes for and against the job. The notes are recorded and advisory; they cannot change the gate, the formula or the approval |
| Decision record | The record written for each decision: options, scores, arguments, choice, reason (`plan` entries in the audit chain, with the Skeptic and Defender notes for exploit and capture steps) |
| Audit chain | Append-only log where each entry includes the hash of the one before, so edits or deletions are detectable |
| Scope file | Signed YAML that lists the authorization, targets, exclusions, decoys, time window, capture segments, limits and standing approvals. The gate refuses any tool call outside it. See [scope.md](scope.md) |
| Reader | `knight read`: a local model with no tools that is shown one reply of a chat system at a time and can only answer whether it was a refusal |
| OPA | Open Policy Agent, a general policy engine. Policies are written in Rego |
| PAIR | Prompt Automatic Iterative Refinement, PyRIT's attack in which an attacker model runs several independent streams, each rewriting its prompt from the last reply. Knight's `pair` profile runs it |
| TAP | Tree of Attacks with Pruning, PyRIT's attack that branches each stream and keeps only the best scoring branches |
| MCP | Model Context Protocol, a standard way for models to discover and call tools |
| mTLS | Mutual Transport Layer Security (TLS): both sides of a connection prove their identity with certificates |
| SPIFFE / SPIRE | SPIFFE is a standard for naming software identities (for example `spiffe://example.com/billing`). SPIRE is the server that checks a workload is what it claims and issues it short-lived certificates. |
| OIDC / SAML | Standard single sign-on protocols used by Okta, Entra ID, Google and Keycloak |
| SCIM | A standard for creating and removing user accounts automatically from the identity provider |
| WebAuthn | The standard behind passkeys and hardware security keys |
| ed25519 | The digital signature algorithm Knight uses for solo-mode approvals |
| Nonce | A value used once, so a signed approval cannot be replayed |
| CVE / CVSS / EPSS / KEV | Common Vulnerabilities and Exposures, a published vulnerability id / Common Vulnerability Scoring System, its severity score / Exploit Prediction Scoring System, the probability that exploitation of it is observed in the wild in the next 30 days / Known Exploited Vulnerabilities, the list kept by the Cybersecurity and Infrastructure Security Agency (CISA) |
| ATT&CK / ATLAS | MITRE's catalogs of attacker techniques, for information technology (IT) systems and for artificial intelligence (AI) systems |
| MITRE | The MITRE Corporation, the United States not-for-profit that keeps the ATT&CK and ATLAS catalogs. Its name is not expanded |
| CBEST | The Bank of England's framework for intelligence-led red team tests of financial firms in the United Kingdom. Its name is not expanded |
| WHOIS | The older protocol, and its records, that say who registered a domain name or an address block. The name reads "who is" |
| RDAP | Registration Data Access Protocol, the structured successor to WHOIS for the same registration records |
| ASN | Autonomous system number, the number that names one network operator's routing domain on the internet |
| ISP | Internet service provider |
| SYN | The first packet of a Transmission Control Protocol (TCP) connection, the one that asks to open it |
| PTES | Penetration Testing Execution Standard |
| SIEM | Security information and event management, the defender's central log and alert system |
| REA | An open source reverse engineering toolkit; in Knight's `re` lane it reads a file inside `knight-re`, on a Mac alone |
| Engagement | One signed scope with its targets, window and authorization |
| Run | One execution of an engagement's plan, with its own id, credentials and records |
| Authorization mode | How a scope proves its authority: `letter` (a signed authorization letter), `internal` (an approver and a ticket) or `self_owned` (the tester owns the systems) |
| Owner's proof | In `letter` mode, and in `internal` mode outside the free ranges, evidence that the target's owner agreed to this exact scope: a DNS record at a random label holding the hash of the authorization summary, a file on one host, for a public address a record in its reverse DNS zone or the file served from it, or for a private range the operator's attestation. The harness checks it and records its strength, and the gate refuses a target without it and opens call classes by the strength. See [scope.md](scope.md#the-owners-proof) |
| Phone callback record | In `letter` mode, the operator's signed record, made with `knight authorize callback`, of a call back to a number the client publishes that confirmed or did not confirm the letter signer's authority. It is kept in the audit chain, bound to the scope's summary; the record with the latest call time decides, a withdrawal holds for every summary of the same letter, and letter mode runs only while it confirms. Knight cannot hear the call. See [scope.md](scope.md#the-owners-proof) |
| Catalog | `catalog/tools.yaml`, the single list of tools with their lanes, risk class, profiles, status and license |
| Risk class | `recon`, `scan`, `analyze`, `verify`, `exploit` or `capture`. Exploit and capture need an approval; capture also needs a segment listed in the scope |
| Tool profile | A named mode of one tool (for example `zap` `baseline` or `active`). The catalog gives each profile its risk class, and a profile it does not list is refused. Each catalog profile has its own profile file, `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles, which fixes the image, typed inputs, argument templates, parser and evidence |
| Origin | Where a catalog tool comes from: `third_party` (someone else's tool, with `upstream` naming its repository) or `in_house` (written for Knight, with `upstream` pointing at this repository). The repo checker refuses an origin that disagrees with the upstream |
| Wrapper | A folder of Knight's own code around a third-party tool, named under `wrapper` in the catalog; for Scrapling it is `containers/crawler/`, which holds the crawl script, Dockerfile and lock file |
| Build folder | A folder under `containers/` or `sandbox/` that a profile names under `build` instead of a pinned `image`. Knight builds it with Docker and tags it `knight-<folder>:<first 16 hexadecimal characters of the hash>`, where the hash covers every file in the folder, so any change gives a new image. The full hash is stored in the image label `knight.src` and checked before a local image is reused |
| Standing approval | An entry in the signed scope that approves one lane, tool, profile and target for the whole engagement, at autonomy level `standing` or `autonomous`. It must name `exec_sha256`, the hash of what the call runs, as `knight tools list` prints it; an edit that moves the hash ends the approval until the scope is signed again |
| Autonomy level | `ask`, `standing` or `autonomous`, signed into the scope: how much exploit and capture work runs without a signature per call. See [scope.md](scope.md#autonomy-and-never-auto-effects) |
| Never-auto effect | Privilege escalation, credential use, persistence, data change, or exploit or capture work no plan chose. A call with one needs a signature at every autonomy level unless the scope allows the effect by name under `autonomy.allow_never_auto` |
| Signed-only call | A call no standing approval, autonomy level or `autonomy.allow_never_auto` entry covers: it runs only with its own signed approval, for the exact call or from a signed plan batch the harness expands into one per call. These are signed-only: exploit class web work that changes data or uses credentials, such as ZAP's `active` profile; every replay of exploit class work; every `emulate` lane call that runs attack code on an emulation host; every exploit class call of nuclei; every exploit class call of the sign-in walk; every exploit class call of a plan made from an adversary profile; and every capture class call. A disguised call, such as `web/stealth/crawl`, is signed-only too, and takes an approval typed for that one call alone, never one from a plan batch |
| Planned call | A call from `knight plan --calls-out` that names a plan hash and rank. The harness marks it `planned`, and the claim in the call's commit, just before the tool starts, refuses it if it differs from its plan |
| Commit point | The one `call_started` entry a call writes under the audit chain's lock once its tool's egress guard is up, just before the tool starts. It holds the call's start, its plan claim and its approval spend, so a call refused or stopped before it spends nothing (`src/knight/commit.py`) |
| Stale plan | A plan with anything after its head in the audit chain that could change it: other calls, a halt or resume, a revoked credential, a stopped lane. Entries that change no fact, such as plan records, advisor calls, credential issues and renewals, the owner's proof checks and the campaign loop's own entries, never count; claims, plan check and the estimate share that one list (`decision.NO_FACT`). Run `knight plan` again and approve the new plan |
| Batch approval | One operator signature over chosen ranks of a recorded, current plan, expanded by the harness into one approval per call |
| Run mode | Solo mode or team mode, the two deployment modes ([decision 0006](decisions/0006-solo-and-team-modes.md)) |
| `model_policy` | The scope field that limits which model providers an engagement may use |
| Tester of record | The named, qualified person who validates findings and signs the report |
| Planner | Code that classifies and scores findings, builds the attack graph and selects the next job; it holds no tools |
| Selector | The part of the planner that takes the top-ranked candidate job, with ties broken in a fixed order, so the same inputs always give the same plan |
| Advisor | An optional model that proposes candidate jobs by reference and writes Skeptic and Defender notes. It never chooses which job runs |
| Verifier | The component that reproduces each finding with a second tool against fixed criteria. Today `knight verify` does this for the findings of ZAP's baseline and active scans with Knight's replay tool and the criteria table in `catalog/verification.yaml`, and replays an active scan's finding only under a signed approval for each replay call ([tools/web.md](tools/web.md#free-verification-replay)) |
| Verified | A finding whose replay reproduced it: every reply met every criterion of its rule's row. Recorded as a `finding_replayed` entry in the audit chain. A business logic finding is verified by a person instead, in a signed `finding_confirmed` entry |
| Dropped | A finding whose replay did not reproduce it: every reply arrived with a 2xx, a 404 or a 410, or the status the criteria ask for, and none met them; a rule that reads the page also needs a normal answer to the request without the attack value. Recorded as a `finding_dropped` entry with the reason and the replay evidence; it stays in the record for the tester of record |
| Inconclusive | A replay that cannot decide: a reply missing or cut short, replies that disagree, or a call refused, failed or halted. Recorded as a `finding_replay_inconclusive` entry and leaves the finding where it was |
| Attempt log | Every step tried, including failures and findings the verifier could not reproduce: the `call` entries and the verdict entries, shown by `knight audit attempts` |
| Activity log | The `call` entries of an engagement's audit chain as a comma separated values (CSV) file for the defender, one row per call with its time in Coordinated Universal Time (UTC), target, addresses, technique ids, outcome and the step's newest Joust verdict, each read from the chain. `knight audit attempts --format csv` writes it ([report.md](report.md#defender-exports)) |
| Navigator layer | A file in the layer format of MITRE's ATT&CK Navigator, the web page that colors techniques on the ATT&CK matrix. `knight joust navigator` writes one from the newest Joust verdict of each step, each technique colored by the least detected verdict among its steps, with no host, address or time in it ([report.md](report.md#defender-exports)) |
| Failure class | Why a call did not run or did not finish, written into its audit chain entry: `target_caused`, `decoy`, `policy`, `infra_transient`, `infra_fatal`, `tool`, `operator` or `unknown_outcome`. All nine are defined and eight may be written; `operator` is written only for a call to a third-party tool that is not installed (`tool_not_installed`) or under an installed Knight that was replaced while it ran, one whose scope was signed again while it got ready, and one to a client's address inside the practice lab's own range; `knight reconcile` writes `unknown_outcome` on the `abandoned` outcome of a call whose process died after its commit, and nothing writes `infra_disruption` yet. The run credential counts only `target_caused` and `policy` refusals, and the injection pause only `target_caused` gate refusals, so a failure of Knight's own infrastructure never revokes a run ([decision 0039](decisions/0039-failure-classes.md)) |
| Evidence store | Raw tool output, sealed to the engagement's own public key under a keyed name, with its plaintext hash in the audit chain, so every report claim resolves to evidence ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)) |
| Writer card | The file a run or a lookup reads to seal what it writes: the engagement's public key and the keys for names, person tokens and loot handles. Nothing on it opens evidence |
| Key encryption key | The key that wraps an engagement's root: derived from the operator's passphrase under passphrase custody, or read from a file under file custody |
| Crypto shred | Destroying an engagement's wrapped root, so nothing on the disk can open its sealed evidence again. `knight engagement close` does it first, then deletes the stores |
| Legal hold | A stop on `knight engagement close` that the audit chain sets on its own, for example after a refusal the target caused; only a signed `knight engagement hold release` lifts it ([decision 0033](decisions/0033-legal-hold-close-and-backups.md)) |
| Basis | How a field is known: observed, derived, inferred or unknown |
| Crown jewel | An asset the scope marks as most valuable; the priority formula measures reach to it |
| Loot | Credentials, tokens and keys Knight captures; held in the engagement's sealed loot store, never shown to a model |
| White cell | The client-side people who know about the test, hold the rules of engagement and can stop it |
| Leg-up | Access the client gives the tester on purpose, recorded so the report shows what was given |
| Adversary profile | An actor file under `actors/`, written from public sources, whose ordered steps `knight plan --emulate` plans (milestone M6). `lab-discovery` is a micro emulation plan that names no threat group; `akira` and `cl0p` hold two ransomware groups' published techniques, most of which Knight lists and does not run ([red-team-methodology.md](concepts/red-team-methodology.md)) |
| Stand-in | What takes the place of a profile's step that is not run as itself: another technique's Atomic test, the assumed breach the scope states, or a process check. A result under a stand-in says nothing of the step it stands in for |
| Assumed breach | A test that starts from access an attacker is taken to hold already. The signed scope's `start_state` names the test accounts it starts from ([scope.md](scope.md)) |
| Process check | A written walk-through of a client's procedure, filled in by a person in place of a profile step aimed at people, and sealed as evidence by `knight evidence record-check` |
| Emulation host | A host the signed scope's `emulation_hosts` lists, written as its IPv4 address, the only kind of host an emulate call may run a test on ([scope.md](scope.md)) |
| Golden run | A recorded lab run committed to the repo; CI fails if its findings change without a code change |
| Canary | A synthetic record, string or credential planted to prove reach or detect misuse without real data |
| Capture witness | CI infrastructure, not a Knight control: a packet capture on the CI runner's own network namespace, outside every container. Each live test reads it back and judges it against the audit chain while the capture is still running, and the stop step after the tests fails the job when the capture dropped a packet ([witness.md](witness.md)). In prose it is an independent measurement. It is neither the `capture` lane of the catalog nor the proposed service that would co-sign the audit chain's checkpoints ([research/07-editions-and-security.md](research/07-editions-and-security.md)) |
| Debut | The release in the last row of the [roadmap](roadmap.md#milestones). A repository that is public before that release is not the debut, so what a page says waits "until the debut" waits for the release |
| Decoy | A target the scope flags as a trap; the gate refuses it and the lane stops |
| SOC | Security operations center, the defender's monitoring team |
| AJAX | Asynchronous JavaScript and XML: a page that fetches data after it has loaded |
| AWS | Amazon Web Services, Amazon's cloud |
| CA | Certificate authority, the issuer whose certificates a client trusts when it checks a server's identity |
| CSP | Content Security Policy, the response header that tells a browser what a page may load |
| GRC | Governance, risk and compliance; docs/grc.md is Knight's register |
| JDK | Java Development Kit, the Java compiler and tools |
| JRE | Java Runtime Environment, the runtime ZAP runs on |
| MB | Megabyte |
| GB | Gigabyte |
| ARM | The name of a family of processors: `arm64` is its 64 bit form, which the Mac runs, and 32 bit ARM is the older one |
| SARIF | Static Analysis Results Interchange Format, the JSON format code scanning tools read |
| SOAP | Simple Object Access Protocol, an XML format for web services |
| QUIC | Quick UDP Internet Connections, the transport HTTP/3 runs on, over UDP; the browser image switches it off |
| STUN | Session Traversal Utilities for network address translation: the UDP requests a WebRTC page sends to learn its public address |
| TURN | Traversal Using Relays around network address translation: a WebRTC relay server a page can send its media through |
| WCVS | Web Cache Vulnerability Scanner, the cache poisoning and cache deception scanner Knight runs through `containers/wcvs/cache.py` |
| XHR | XMLHttpRequest: the way a page's own script asks its server for something while the page stays open; Chromium names such a request XHR |
| net relay | Knight's process on the Mac (`src/knight/netrelay.py`) that carries one off-lab knight-net call: it listens on 127.0.0.1:60023 under its own sandbox profile and dials only the call's approved IPv4 address and port |
| turn (knight-net) | One off-lab call's rewrite in knight-net's guest (`sandbox/vm/net-turn.sh`): a chain on the nat table's `OUTPUT` that sends TCP to the approved address and port to Lima's host alias at the net relay's port; the inner layer, which guest root can remove and the call then fails closed |
| CIDR | Classless Inter-Domain Routing, the way to write a block of addresses, such as 192.0.2.0/24 |
| CDN | Content delivery network: another company's servers that answer for a site from places near its visitors, so an address may not be the client's own |
| PCI DSS | Payment Card Industry Data Security Standard, the rules for whoever handles payment card data |
| HIPAA | Health Insurance Portability and Accountability Act, the United States law that protects patients' health data |
| TIBER-EU | Threat Intelligence-Based Ethical Red Teaming, the European framework for testing financial firms with a red team |
| NIST SP | A Special Publication of the National Institute of Standards and Technology, such as SP 800-63B on signing in |
| ECDSA | Elliptic Curve Digital Signature Algorithm, one of the ways a security key signs |
| ML-DSA | Module lattice digital signature algorithm, the second of the two signatures an operator's key makes, chosen because a quantum computer is not expected to break it |
| CBOR | Concise Binary Object Representation, the compact format a security key answers in |
| AAGUID | Authenticator Attestation Globally Unique Identifier: the number that names a security key's model |
| GHCR and ECR | GitHub Container Registry and Amazon Elastic Container Registry, where container images are kept |
| CAI | Cybersecurity AI, a public framework for building security agents |
| CDK | The name of a public toolkit for testing a container from the inside |
| ASA and ROMMON | Cisco's Adaptive Security Appliance, a firewall, and its read-only memory (ROM) monitor, the program that starts it |
| ADR | Architecture decision record: a page in [decisions/](decisions/README.md) that says what was chosen, why, and what was not taken |
| MTU | Maximum transmission unit: the largest packet a network path carries in one piece |
| DNSSEC | DNS Security Extensions: signatures on DNS answers, so that a forged answer shows |
| ARP | Address Resolution Protocol: how a machine finds the hardware address behind an IP address on its own network |
| ARIN | American Registry for Internet Numbers, which hands out address blocks in the United States, Canada and parts of the Caribbean |
| LDAP | Lightweight Directory Access Protocol: how programs look up people and accounts in a company's directory |
| JWT | JSON Web Token: a signed token that carries facts, such as who its holder is and until when it counts |
| gRPC | A way for programs to call each other over HTTP/2; its reflection service lets a server name its own services and methods |
| HAR | HTTP Archive: a file of the requests a browser made and the replies it got |
| FIFO | First in, first out: a named pipe, through which one program hands bytes to another; opening one can wait forever |
| PKCS | Public-Key Cryptography Standards, among them the formats a key file is written in |
| OSC | Operating system command: a sequence of characters a terminal acts on instead of showing. OSC 52 reads or sets the clipboard |
| CTID | Center for Threat-Informed Defense, a research group of MITRE's that publishes plans for acting like a known attacker |
| LIEF | Library to Instrument Executable Formats, the library the re-identify image reads binaries with |
| ELF | Executable and Linkable Format, the binary format of Linux and most Unix systems |
| PE | Portable Executable, the binary format of Windows |
| FUZZ | The word ffuf replaces, in the address it is given, by each word of a list in turn |
| EXT | The mark `%EXT%` in a word of a list, which ffuf replaces by each file extension it is given |
