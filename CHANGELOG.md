# Changelog

Each line is one merged pull request, with its merge date and a link to its last commit. New changes go on top.

## First public version

### Added

- Knight's own parameter finder is on. It asks one page whether it honors query parameter names that no link shows, from a public list of 6,453 names. Each call needs your signature, and it runs only on a target the scope marks as staging.
- `knight report coverage` shows what was tested, what was not, and what nobody asked for.
- smugglex, the web cache scanner and race calls file findings of their own, and `knight verify` tests them again.
- A copy of Knight installed from a wheel builds its tools.
- nuclei's detect run is on. It recognizes seven services with 14 GET requests at most, signs in nowhere, and records what it recognized. It makes no finding yet.
- The static API map is on. After a crawl of the same site, Knight lists the API paths that the site's own scripts name, and names each script it did not read whole. The map made with a browser stays off until its live test has passed.
- Knight signs in to the bundled lab as a test account, walks the steps you typed, and walks them again with one step left out. It also reads one object as two accounts. Each call needs your signature, and a person confirms these findings.
- The disguised crawl runs in the bundled lab. Each call needs a signature typed for that one call.
- `knight read` counts a model's verdict on a reply only when the words it quotes are found in that reply.
- `knight campaign watch` shows a running engagement on one screen, and `knight pause` holds a campaign loop until you continue it.
- On Linux, Knight reads a tool's output in a separate process with limits, and the kernel refuses all but 19 system calls for it.
- Reports show the request behind each confirmed web attack, what the check compared, and the cleanup still owed.
- The approval screen shows the whole command before you sign it, and names a large input file by its size and hash.

### Changed

- Reports say how much of what was asked got an answer, say when an address range or a name was tested only in part, and name an open port that no rule took.
- A request that a destructive API scan found is sent again only to a target the scope marks as staging.
- Updated garak to 0.18.0, Snyk Agent Scan to 0.7.4 and naabu to 2.8.0, and replaced a library with a known critical flaw in garak's image.
- A plan names the open ports that nmap looked at and Knight will not test, so you can look by hand.
- The report names a ZAP baseline scan that was cut short, and `knight pages` names a crawl that was.
- `knight halt` starts killing running tools at once and no longer waits for the audit log.
- Updated the Python and Go base images and PyRIT's packages for published security fixes, removed a flawed package from the garak image, and moved to Playwright 1.66.1.
- Updated the tools that check this repository: Semgrep, zizmor, ruff and mypy.
- `knight tools install` names each tool as it starts and finishes, and its consent screen shows each build folder by its path in the repository.

### Fixed

- garak and PyRIT keep what they found when a later answer fails.
- A client who withdraws permission now stops what is running, also when the scope itself has just ended the run.
- The report no longer says that every finding was verified when the results of a scan were not used. It names each scan that failed, was cut short or was abandoned.
- On a Mac with Python from python.org or Homebrew, the relay that carries one call's traffic starts again. Its sandbox had ended it before it opened its port.
- The sign-in tool keeps the status of a reply that is longer than it reads, so the change log says that a change was answered when it was.
- The browser tools wait for a new container's network addresses to settle before Chromium starts, so a page no longer loses its style sheet or its data and a click no longer waits out 30 seconds.
- A header line with a long run of spaces no longer holds the broker for over a second.
- Four security fixes. Knight checks a client's signature with the system's own `ssh-keygen` and never with one found on `PATH`. The signing page takes only an answer its own page asked for. An error from the policy engine is cut to 2,000 characters in a refusal. How a finding is replayed is read from the verified audit chain alone.
- Twenty three fixes to refusals, records and tool handling. Among them: an excluded organization, network or account now refuses a public lookup, no tool container leaves a core file, and a second look settles a web finding only at an address it was seen at.
- A stop signal now always ends the relay and Knight's background service. In rare cases it went unheard and the process had to be killed, which could lose its last record.
- A scope that excludes a system by name must list its addresses, and Knight refuses those too.
- When a refused call holds a secret of a kind Knight knows, the secret stays out of the audit log, the report and the bundle.
- The shareable report hides more of a client's host names. Some can still appear.
- One clean second look no longer drops a poisoned tool description found on an MCP server.

## December 2026

### Added

- 2026-12-19: Added browser runs with Playwright and Chromium, request smuggling checks and web cache poisoning checks. ([`4a6f1b3e`](https://github.com/ET-sec/knight/commit/4a6f1b3eeef360d30b928a9bc275444e5088e98e))
- 2026-12-15: Added race condition requests and retests of findings, plus a still disabled access test using two accounts. ([`fe783a80`](https://github.com/ET-sec/knight/commit/fe783a80ba57209e47de7f41bf9e49f9bc577c98))
- 2026-12-12: Added organization briefs for AI attacks and tests that try to obtain a secret named in the scope. ([`913c849e`](https://github.com/ET-sec/knight/commit/913c849e0ac042436eff29d7708787554333e9a2))
- 2026-12-10: Added a fourth CI lab job to shorten the run time of the others. ([`ffc00de7`](https://github.com/ET-sec/knight/commit/ffc00de7b175331fe1a32418b54d1dc4ccaa24df))
- 2026-12-07: Added sealed notes that carry over between PyRIT attacks, and setup documentation for Model Context Protocol servers. ([`f470708b`](https://github.com/ET-sec/knight/commit/f470708bcf8f302e529caa99d5c4ec1b15f64c91))
- 2026-12-07: Added ZAP API scans, PyRIT attacks planned from a signed menu, and a still disabled account sign-in tool. ([`364e5f2a`](https://github.com/ET-sec/knight/commit/364e5f2a141110fbed7999aefa3ed9565bd4590e))
- 2026-12-06: Added stronger PyRIT strategies, and changed every signature Knight writes to a hybrid post-quantum pair. ([`17f876e0`](https://github.com/ET-sec/knight/commit/17f876e0d13e8a7920b19b5e31b9b24f803a7b81))
- 2026-12-04: Added verification of Model Context Protocol fuzz findings, including tool definitions that change after approval. ([`1d1c55c7`](https://github.com/ET-sec/knight/commit/1d1c55c7f5ea181db0267fe0ede424ddd08a8245))
- 2026-12-04: Added HTTPS support for AI and Model Context Protocol tools, using only pinned certificate authorities. ([`141d615c`](https://github.com/ET-sec/knight/commit/141d615cfc747f402671c31f8ecf7c86d3561f92))
- 2026-12-04: Added the campaign loop, which plans and runs one round after another until its rules are done. ([`b1162da4`](https://github.com/ET-sec/knight/commit/b1162da4e08015341f9fc0b276c5fffdbdd44ce1))
- 2026-12-04: Added an engagement bundle that clients can check without Knight, and fixed handling of stale leases. ([`5cc1d36f`](https://github.com/ET-sec/knight/commit/5cc1d36fe85466a6afc247d534bafecc523ecd15))
- 2026-12-04: Added support for paired Ed25519 and ML-DSA-65 signatures and a Transport Layer Security (TLS) 1.3 minimum. ([`7da6ff58`](https://github.com/ET-sec/knight/commit/7da6ff58a3436d08fd5e02273841cc59bd726c1e))
- 2026-12-03: Added a garak profile that appends a fixed suffix from the operator to each prompt. ([`206f2905`](https://github.com/ET-sec/knight/commit/206f290529edab7091da036bdcae17bd61b63e02))
- 2026-12-03: Added an origin check to the Model Context Protocol fuzz tool. ([`05f486fa`](https://github.com/ET-sec/knight/commit/05f486fa8b1a431535b21947365fb290e32c89bb))
- 2026-12-03: Added stack dumps for hung lab tests and a larger buffer for packet captures. ([`54483941`](https://github.com/ET-sec/knight/commit/54483941dac85d3b227ae46484f22ed9db205449))
- 2026-12-03: Added AI findings to reports, SARIF export and metrics. ([`50cd4a17`](https://github.com/ET-sec/knight/commit/50cd4a176e978be772af4b4fde87be77217ae097))
- 2026-12-02: Added a garak run for harmful content and findings for AI targets. ([`a99dc1fa`](https://github.com/ET-sec/knight/commit/a99dc1faa2a4477636a431c07e1d905ab840f089))
- 2026-12-02: Added PyRIT red teaming, canary planting and a controlled connection to model providers. ([`4bef841a`](https://github.com/ET-sec/knight/commit/4bef841aa178ff4c542d6a6f24f355456be8b3ac))
- 2026-12-01: Added replay of requests that change state, a change log, and callback confirmation of blind findings. ([`164aa124`](https://github.com/ET-sec/knight/commit/164aa12497d8d7be05e37b3fb4bf3461d939bd87))
- 2026-12-01: Added a daily check that fails when Alpine no longer serves a pinned package version. ([`9348395d`](https://github.com/ET-sec/knight/commit/9348395dcc30c57d992dec92c6b62802ff07f98c))
- 2026-12-01: Added ZAP active scans on a confined Docker daemon, and fixed exit status handling for framed tools. ([`ddf27eac`](https://github.com/ET-sec/knight/commit/ddf27eac8ab30275e83f30b3843a2c9256b7756b))
- 2026-12-01: Added an agent platform scout and new planner rule sets, and fixed repeat jobs across tool profiles. ([`024e5bab`](https://github.com/ET-sec/knight/commit/024e5babaac4446c8993aba8c70b34c87a158fa0))
- 2026-12-01: Added Model Context Protocol tools, an egress proxy and two parsers, and fixed keystore and memory handling. ([`09bc52bd`](https://github.com/ET-sec/knight/commit/09bc52bd1e068f57fda2b8df03d7e0bffb6690e5))

### Changed

- 2026-12-16: Changed the repository check to accept an optional fifth lab job in CI. ([`e0476883`](https://github.com/ET-sec/knight/commit/e0476883d499b4d2be32e102ecb56334c3bb382c))
- 2026-12-04: Changed audit entries for model calls to give a fixed failure reason without text from the provider. ([`7a3e5208`](https://github.com/ET-sec/knight/commit/7a3e52087501a1755b3ecf3032e7e2ce10b46e02))
- 2026-12-04: Changed the repository check to require hang dumps and the larger capture buffer in every lab job. ([`494d0f0e`](https://github.com/ET-sec/knight/commit/494d0f0e37d465b0ddf70b3a1ed6456a8a7fc2e6))
- 2026-12-03: Changed the CI lab jobs to balance their run times, and prepared checks for hang diagnostics. ([`b9f4c7ea`](https://github.com/ET-sec/knight/commit/b9f4c7ea4560125a8f2e93d831e96addf6018772))
- 2026-12-03: Changed the CI unit tests to run in five groups of up to 60 minutes each. ([`fd9b8d53`](https://github.com/ET-sec/knight/commit/fd9b8d534b3cf648a6b8339294f8c3082ce033e9))
- 2026-12-03: Changed the repository check to accept five groups of unit tests in CI. ([`0ff8fe2f`](https://github.com/ET-sec/knight/commit/0ff8fe2f9b874309ede3b4b08a77bd15b2edeec6))
- 2026-12-01: Changed the repository check to accept an optional third lab job in CI. ([`14a503a8`](https://github.com/ET-sec/knight/commit/14a503a844784b34576559946cb84520f3cdecec))
- 2026-12-01: Changed the CI unit tests to run in four groups of up to 45 minutes each. ([`1040fdf0`](https://github.com/ET-sec/knight/commit/1040fdf0e8a922ee0329c5634b13d9ab89c166c6))
- 2026-12-01: Changed the repository check to accept three or four groups of unit tests in CI. ([`d1602d4b`](https://github.com/ET-sec/knight/commit/d1602d4ba17c69cf77e668e13e39c7b4c9e053a1))

### Fixed

- 2026-12-25: Fixed the guard image build, and changed retests to record fixed findings that come back. ([`454174fa`](https://github.com/ET-sec/knight/commit/454174faaced732aa7b4f4c313ee81ea043f90c9))
- 2026-12-15: Fixed sanitized reports to mask names missing from the catalog, and made recorded signed continues need valid signatures. ([`14d82bc0`](https://github.com/ET-sec/knight/commit/14d82bc013a8fd0f556c239782a96480069374ee))
- 2026-12-04: Fixed interrupted image builds to stop every process they started, on macOS and Linux. ([`eb7b2681`](https://github.com/ET-sec/knight/commit/eb7b26810f0dba030561ec19a6c0277141b46567))
- 2026-12-04: Fixed runs to free a target address once their leftover containers are confirmed gone. ([`580e9849`](https://github.com/ET-sec/knight/commit/580e9849d7e8fcd4db5121628cf0e2ee7f4ca551))
- 2026-12-04: Fixed ten weakened tests and added a check for names defined twice in a test file. ([`c993848a`](https://github.com/ET-sec/knight/commit/c993848aa4d08990fc47910a8c833528d0dfb662))
- 2026-12-03: Fixed waits after a tool exits to have time limits, and stopped threads reading closed file descriptors. ([`c65e42c5`](https://github.com/ET-sec/knight/commit/c65e42c50db3184195a7765ad27869327e39c947))
- 2026-12-02: Fixed the callback listener to record only complete requests and never treat a body as another request. ([`052c29bb`](https://github.com/ET-sec/knight/commit/052c29bb0834cef8fbfa915d3dba3bb482a45418))
- 2026-12-01: Fixed the callback listener to refuse incomplete requests, and repaired three plan tests. ([`251992a9`](https://github.com/ET-sec/knight/commit/251992a9fc5ce6fdca1d832c158f9b7765f4a93c))
- 2026-12-01: Fixed the live halt test to wait for scan packets, and set Falco's memory limit to 1 GB. ([`aa83cd4e`](https://github.com/ET-sec/knight/commit/aa83cd4e2c82482ac06f665a3cdaed03a2d6dd5a))

### Updated dependencies and images

- 2026-12-04: Updated the documentation to match current features and list the live tests that lab jobs skip. ([`672969a0`](https://github.com/ET-sec/knight/commit/672969a0c44ca72845b793286fe330af77a422ef))

## November 2026

### Added

- 2026-11-20: Added garak probes for artificial intelligence (AI) endpoints and mcp-scan inventories for Model Context Protocol servers. ([`b5e1a8ce`](https://github.com/ET-sec/knight/commit/b5e1a8ce98ca85cf96526c75195ff338cddc523f))
- 2026-11-20: Added a locked policy test check that runs the main branch's script on each pull request. ([`bc57d3d6`](https://github.com/ET-sec/knight/commit/bc57d3d6bbf3fd449edf651e19e514cb034075f6))
- 2026-11-20: Added a confined Docker daemon for web tools that serves one engagement at a time. ([`61a46631`](https://github.com/ET-sec/knight/commit/61a4663133bb158d74862de966f2bfcd6e32322c))
- 2026-11-19: Added the Joust lab with a Falco sensor, and its live test in CI. ([`dd33789e`](https://github.com/ET-sec/knight/commit/dd33789e767b825c8cf5303e8905eb5f31d3a0cd))
- 2026-11-19: Added process locks to the knightd daemon and its intake of new calls. ([`e13a41a4`](https://github.com/ET-sec/knight/commit/e13a41a4b1846adcd615b09bb064905de405c1aa))
- 2026-11-19: Added MITRE ATLAS technique ids to tool profiles. ([`3a7d7da8`](https://github.com/ET-sec/knight/commit/3a7d7da83a3e678da7364c38ca0b9fb901c08eda))
- 2026-11-16: Added Joust results to reports, a metrics page, a data map and a data status command. ([`2585e1b3`](https://github.com/ET-sec/knight/commit/2585e1b33768871ba5c3e12c22494e96871ca920))
- 2026-11-15: Added warnings when a call may have left a container running, and documented stack and core dump gaps. ([`b943894f`](https://github.com/ET-sec/knight/commit/b943894f64b32061f4ec528c5dc40fa4447d229a))
- 2026-11-15: Added the core of Joust, with attack technique ids on every call entry in the audit log. ([`d6c0055b`](https://github.com/ET-sec/knight/commit/d6c0055b445c916d34f4aa13bd4bb4ff93b7758a))
- 2026-11-14: Added a quickstart guide with a checker for its commands, and pinned the CI lab jobs. ([`fde25cf1`](https://github.com/ET-sec/knight/commit/fde25cf125b3e1889b6c35c0c3203d8fd6d57b1a))
- 2026-11-10: Added staging and production labels for scope targets, and time and memory limits for parsing open source intelligence. ([`53479b8c`](https://github.com/ET-sec/knight/commit/53479b8c0113ca69722e284e944d4e6a3ab664e0))
- 2026-11-10: Added parsers for browser HTTP Archive (HAR) files and WebSocket captures, not yet fed by any tool. ([`933ff75b`](https://github.com/ET-sec/knight/commit/933ff75bf972c738b54c3eea2f4b33d6cd50c08d))
- 2026-11-10: Added dry runs for call batches, plans and CI jobs, and listed cloud range tools as proposed. ([`cbec81af`](https://github.com/ET-sec/knight/commit/cbec81afbaf03056d324ad5a956826696cae91cb))
- 2026-11-10: Added knight demo, which builds signed sample reports from a recorded lab engagement without running any tool. ([`82fe8f44`](https://github.com/ET-sec/knight/commit/82fe8f440988806683df92e5977637b10be4f800))
- 2026-11-09: Added open source intelligence parsers to the prompt injection test suite. ([`0737563b`](https://github.com/ET-sec/knight/commit/0737563be27a533b0f33ddecffe24230d76fc7a2))
- 2026-11-07: Added Shodan lookups, API key budgets and removal of encoded keys from replies. ([`d7c8177d`](https://github.com/ET-sec/knight/commit/d7c8177dc2a61f5907bc53bf0b7699f8aba6bb33))
- 2026-11-07: Added input delivery, streamed output and recorded kill reasons to the wrapper inside tool images. ([`a982cbd9`](https://github.com/ET-sec/knight/commit/a982cbd9b958b9faae2d99bded8fe56d5ef36b3a))
- 2026-11-07: Added JSON and watch output to knight status, a knightd stack dump, and new doctor checks. ([`68e011d9`](https://github.com/ET-sec/knight/commit/68e011d9062a1b0e7ce9470ab9e913a50157d59b))
- 2026-11-06: Added a broker that keeps API keys away from tools, with Censys host lookups as the first source. ([`71d6f3fe`](https://github.com/ET-sec/knight/commit/71d6f3fecff8e3fa764fb08a8594ed9c666ac37a))
- 2026-11-06: Added repository checks for outdated references to planned work and for acronyms that are not spelled out. ([`da210c93`](https://github.com/ET-sec/knight/commit/da210c930fe349f6f6332ab1d8a0fa1248bcd7d2))
- 2026-11-06: Added a versioned event format with fixed categories, and a log writer that emits only those events. ([`d5da45b6`](https://github.com/ET-sec/knight/commit/d5da45b6340459d0eaf0f4f7d474036d5605e502))
- 2026-11-05: Added a wrapper inside the nmap and naabu images that frames output and enforces deadlines. ([`18d64832`](https://github.com/ET-sec/knight/commit/18d64832c122575e8b104a1f6cc3d98ba5e544dc))
- 2026-11-05: Added a workflow guard that checks each pull request's workflows against the rules on the main branch. ([`1abc00dd`](https://github.com/ET-sec/knight/commit/1abc00dddfa0adf17cc021ed5b45ccccaef86ef9))
- 2026-11-05: Added a minimum test count in CI, so tests that are switched off cause a failure. ([`9822d887`](https://github.com/ET-sec/knight/commit/9822d8878b6f3eacece7a5132ec823348953ce55))
- 2026-11-05: Added encryption for queued calls, queue removal at engagement close, and signed continues after a crash. ([`3c7c752a`](https://github.com/ET-sec/knight/commit/3c7c752aceb899a32f19f494094811409ff70873))
- 2026-11-04: Added a registry of planning rule sets, with module hashes recorded in each plan. ([`c7af9192`](https://github.com/ET-sec/knight/commit/c7af9192b58551ef19d0afe88106a7195f73bf86))
- 2026-11-04: Added in-flight commands to knight status and a dead man's switch ping from knightd. ([`39c3e9af`](https://github.com/ET-sec/knight/commit/39c3e9afc8cda455c887a51bf4118c7208a5c290))
- 2026-11-04: Added verified tool installs from official sources, with consent and pinned image ids. ([`220b3a26`](https://github.com/ET-sec/knight/commit/220b3a26a9a0a0f30bf469d02bfb3df646bb5871))
- 2026-11-04: Added a knightd scheduler that orders calls by priority class and runs submissions side by side. ([`7ddf79fb`](https://github.com/ET-sec/knight/commit/7ddf79fb680ee291c0d0d6c06225b77ad2fc4228))
- 2026-11-03: Added a second version of the finding format for web findings, while older records still list. ([`8a6fb701`](https://github.com/ET-sec/knight/commit/8a6fb701f563dce32f4bfdd308448f7a9cced025))
- 2026-11-03: Added the knightd queue daemon with pause, continue, crash recovery and detached runs. ([`4049f17f`](https://github.com/ET-sec/knight/commit/4049f17f0871601aa622559e6244a16b22be2930))
- 2026-11-03: Added Static Analysis Results Interchange Format (SARIF) 2.1.0 export and the knight ci command. ([`adbd07c1`](https://github.com/ET-sec/knight/commit/adbd07c1b1139ad233c51024f96268ec3215729b))
- 2026-11-03: Added a shared test fixture that waits for every thread a test started. ([`bec5bdfb`](https://github.com/ET-sec/knight/commit/bec5bdfb803d66c7ef130fb8f7990dad4572f506))
- 2026-11-02: Added client limits on allowed techniques and a signed phone callback before testing under an authorization letter. ([`f2d27e7e`](https://github.com/ET-sec/knight/commit/f2d27e7e0a51eca413db4e641d4749b814edd557))
- 2026-11-01: Added IPv6 connections for calls where the network and the host provide a path. ([`ab0003e6`](https://github.com/ET-sec/knight/commit/ab0003e6dfece46448bbf17c77a19d4f0615271e))
- 2026-11-01: Added output limits for each call and encryption of evidence while it is written to the store. ([`a0dc83db`](https://github.com/ET-sec/knight/commit/a0dc83dbb2f5b0bce19dfbe7169a8634e922954c))
- 2026-11-01: Added required expiry times for standing approvals and an output size limit in the tool catalog. ([`34596f40`](https://github.com/ET-sec/knight/commit/34596f40e120a910987b1797dd2f4728c0d3f065))
- 2026-11-01: Added IPv6 rules to the gate and an address family to every call that reaches a target. ([`84bfca6d`](https://github.com/ET-sec/knight/commit/84bfca6d3103340cb7c7fa32f10088338b15181f))

### Changed

- 2026-11-20: Changed failed open source intelligence lookups to keep their error text encrypted for the key holder. ([`00c7cf0c`](https://github.com/ET-sec/knight/commit/00c7cf0ca0a5dee175e51e99ba678afabfba5980))
- 2026-11-19: Changed the CI lab jobs to restart Docker once, with one retry and a configuration check. ([`57b0f01b`](https://github.com/ET-sec/knight/commit/57b0f01b46b5879be4b6390e13493f4995181a46))
- 2026-11-19: Changed the repository check to accept a new Docker restart sequence in the lab jobs. ([`6351aa4b`](https://github.com/ET-sec/knight/commit/6351aa4b304247cce93134f2b21ed137fd82ead3))
- 2026-11-19: Changed the repository checks to allow a wider list of tests in the lab job. ([`b855abb0`](https://github.com/ET-sec/knight/commit/b855abb0a35fb0f75de0b94fc0c85be7faf04338))
- 2026-11-14: Changed advisor prices to be set for each model, so spending limits never use another model's rates. ([`5dec3b42`](https://github.com/ET-sec/knight/commit/5dec3b42f145ef6d2b6bb99a1307f1c051388d27))
- 2026-11-14: Changed Knight to refuse a KNIGHT_HOME setting that is not an absolute path, except when halting. ([`6da713b3`](https://github.com/ET-sec/knight/commit/6da713b3178ab91e2aeda2601cdbf897dd7c39d9))
- 2026-11-14: Changed findings to use a table of tool categories, and fixed request formats for hosted advisor models. ([`5cdf2a7b`](https://github.com/ET-sec/knight/commit/5cdf2a7b9ba145d226a316a502614d511f9e6a7c))
- 2026-11-05: Changed CI to run full unit tests daily on the main branch and skip them on pull requests. ([`e6cffdd4`](https://github.com/ET-sec/knight/commit/e6cffdd470a6865d77966c17c6079dbc487eb2a8))
- 2026-11-05: Changed dropped findings to reopen on newer scans, and let the guard accept path MTU errors. ([`717e79e0`](https://github.com/ET-sec/knight/commit/717e79e005d96f0dcbdc7f65fa39d103a039f82b))
- 2026-11-05: Changed the CI workflow audit to run zizmor online and ignore settings that hide findings. ([`36fd62e0`](https://github.com/ET-sec/knight/commit/36fd62e0b5e1af57c47d4a29df02e0d4691e2d52))
- 2026-11-05: Changed the CI Semgrep scan to fail on rule timeouts or errors and to read files of any size. ([`757d4539`](https://github.com/ET-sec/knight/commit/757d4539fb2c4f846569ea0cc0d152e1a3c1009c))
- 2026-11-05: Changed the CI unit tests to run in three groups that must all pass. ([`ecf6143b`](https://github.com/ET-sec/knight/commit/ecf6143b0276e5421a05be17528bd0931a9a5d16))
- 2026-11-04: Changed the time limit of the CI policy job to 45 minutes. ([`69422337`](https://github.com/ET-sec/knight/commit/69422337f35580ce5d612f7fb1a1738a7b2b047f))
- 2026-11-04: Changed phone callback records to encrypt personal details and keep only a salted hash in the audit log. ([`6859bb31`](https://github.com/ET-sec/knight/commit/6859bb31cd2726f909ab5c46b458d30e30b1cecf))
- 2026-11-04: Changed the Semgrep rule for unsafe YAML loading to catch loaders built by hand. ([`a177b4dd`](https://github.com/ET-sec/knight/commit/a177b4dded2d6c324556b9d43af8ea45532d97d3))
- 2026-11-04: Changed reports to cite every replay entry behind a verified finding. ([`26887400`](https://github.com/ET-sec/knight/commit/2688740002d84e959df13e67290084b55dc7d900))
- 2026-11-04: Changed web finding verification to require three replay calls, all cited in the verdict. ([`15e9db4e`](https://github.com/ET-sec/knight/commit/15e9db4eae93c755d47d0cc18115c9f796633a70))
- 2026-11-03: Changed the time limit of the CI lab job to 45 minutes. ([`9e0cc5bc`](https://github.com/ET-sec/knight/commit/9e0cc5bc89c963329e0503abd40bc05b9c29c961))
- 2026-11-03: Changed the time limit of the CI policy job to 30 minutes. ([`0206de75`](https://github.com/ET-sec/knight/commit/0206de75f6b62d928e6a4ae6f2ea1a5708da25b1))

### Fixed

- 2026-11-20: Fixed the gate so that keys in the tool catalog cannot overwrite the signed scope. ([`854f2801`](https://github.com/ET-sec/knight/commit/854f28011b693f869e565a1418c335aaf3f25c23))
- 2026-11-19: Fixed live memory limit tests to accept either process the kernel chooses to kill. ([`8d3a8bba`](https://github.com/ET-sec/knight/commit/8d3a8bba0389455b97c31f454654450cd4a82fba))
- 2026-11-19: Fixed engagement close so that an unreadable closed marker counts as closed. ([`72d41595`](https://github.com/ET-sec/knight/commit/72d41595aece041282c3a86d3aa236e627d249e9))
- 2026-11-19: Fixed outdated MITRE ATLAS and ATT&CK technique ids in the documentation. ([`dcca57d9`](https://github.com/ET-sec/knight/commit/dcca57d9916deb94f8382830817d69d9babb528a))
- 2026-11-19: Fixed keystore handling when the audit log is missing, and added a leak test for sanitized reports. ([`09b71518`](https://github.com/ET-sec/knight/commit/09b71518d16ec854537b1762af04bfed8662a270))
- 2026-11-16: Fixed crawls that reach nothing to fail instead of reporting zero pages, and added commit message secret scans. ([`46bb96ae`](https://github.com/ET-sec/knight/commit/46bb96ae6102aaacb442a6c496b01cf295ae314c))
- 2026-11-16: Fixed calls that ran out of memory being recorded as finished, and tightened secret scans before each push. ([`fc61059e`](https://github.com/ET-sec/knight/commit/fc61059e8d0afb36bb7b131e5edce0fcf59487bc))
- 2026-11-15: Fixed ZAP baseline scans that never reach the target to fail instead of reporting an empty result. ([`49d29294`](https://github.com/ET-sec/knight/commit/49d29294c8942917c200b091206c793b79edc0e3))
- 2026-11-15: Fixed the knightd idle check and a dispatch test that waited on worker slots. ([`2a5d80e4`](https://github.com/ET-sec/knight/commit/2a5d80e417fd9e035f342c02ba55383de5c9e12a))
- 2026-11-14: Fixed advisor budgets to count no tokens or cost for requests the provider refused without billing. ([`86e11e69`](https://github.com/ET-sec/knight/commit/86e11e690ef0b0ae126b1b8830d8f9a8af263055))
- 2026-11-13: Fixed knight run to fail calls whose parsed results have no place, instead of recording them as assets. ([`dfb22649`](https://github.com/ET-sec/knight/commit/dfb22649ae90819d58705c7d62bc3e2a41d04e3a))
- 2026-11-10: Fixed how open source intelligence lookups read registry and certificate answers, and two tests. ([`7bc4d82b`](https://github.com/ET-sec/knight/commit/7bc4d82b145ade996cdd8a541dd23cfc86b3285a))
- 2026-11-07: Fixed the tool wrapper to run only as the container's first process and report unfinished output as failure. ([`36fca576`](https://github.com/ET-sec/knight/commit/36fca5761bec68951cba5dcbbf430ef0d23ce3b6))
- 2026-11-07: Fixed a timing-dependent test of the dead man's switch. ([`aaaff46e`](https://github.com/ET-sec/knight/commit/aaaff46ec3f62dc6146fcc5a701619e2f29e89a1))
- 2026-11-07: Fixed test isolation from the real Knight home folder and added repository checks that enforce it. ([`8585b8a2`](https://github.com/ET-sec/knight/commit/8585b8a27fd3b0eb347d6970a2b189298b53b656))
- 2026-11-07: Fixed limits on running batches and the handling of worker threads that cannot start. ([`5363bfd3`](https://github.com/ET-sec/knight/commit/5363bfd3303642161231c92b0ab74b5224ffab37))
- 2026-11-06: Fixed the CI test count to include only passed tests, and blocked hooks that rewrite results. ([`8a259ce5`](https://github.com/ET-sec/knight/commit/8a259ce537a209954098f20a9921d83a0532cfc6))
- 2026-11-05: Fixed tests that could reach the real Knight home folder, and added a check that catches them. ([`0ab1eede`](https://github.com/ET-sec/knight/commit/0ab1eedea3ccd56f7c4385ce9065d9687cc28e3c))
- 2026-11-05: Fixed tool installs to match locked versions to file names and to limit the install lock wait. ([`6b7a1b46`](https://github.com/ET-sec/knight/commit/6b7a1b4637a452f7cf185b1cbbfe17dd4d311c03))
- 2026-11-05: Fixed authorization renewal to recheck every summary in use, and hid phone callback answers on the terminal. ([`e062c7c8`](https://github.com/ET-sec/knight/commit/e062c7c80db07cc477f604226461e37f2322f197))
- 2026-11-05: Fixed knightd to limit running batches per engagement and to report a stopped queue worker in status. ([`e960caf0`](https://github.com/ET-sec/knight/commit/e960caf0fd81062094fd8b91da274b1ac36bc6dc))
- 2026-11-05: Fixed the CI Semgrep scan so ignore files cannot narrow it, and pinned each rule by digest. ([`e97b93eb`](https://github.com/ET-sec/knight/commit/e97b93ebd701547b94cf1fd1325c46fc11841be4))
- 2026-11-04: Fixed the plan advisor to see failed jobs, so it cannot propose crawls past the limit. ([`fa3f935c`](https://github.com/ET-sec/knight/commit/fa3f935c32329bb09147f352bfc08f179e2a07b0))
- 2026-11-04: Fixed the queue so a pause stops every call that has not started yet. ([`6ce497b7`](https://github.com/ET-sec/knight/commit/6ce497b7d832bd13c5d9764010a48e8007e45ac9))
- 2026-11-03: Fixed two timing-dependent tests for lookup rate limits and audit log timeouts. ([`073cefbd`](https://github.com/ET-sec/knight/commit/073cefbda3f954b707ac15a8e3888fdb6a633399))
- 2026-11-03: Fixed the record reader to refuse deeply nested JSON on every Python version. ([`b2b64622`](https://github.com/ET-sec/knight/commit/b2b646224824d3f144e3f4d33b7f2ec472b100a6))

### Removed

- 2026-11-19: Removed pip and its bundled installer from the six Python images. ([`eafdc08a`](https://github.com/ET-sec/knight/commit/eafdc08a46e7c301d2f2f37f35fc5e02538804eb))
- 2026-11-05: Removed command and control frameworks and implants from the documented out of scope lists. ([`e17f4713`](https://github.com/ET-sec/knight/commit/e17f471357caf04a1f81e3243d669add40dd2883))

### Updated dependencies and images

- 2026-11-19: Updated Alpine to 3.24.4 in the guard, naabu and nmap images. ([`6a263f8c`](https://github.com/ET-sec/knight/commit/6a263f8c46e01028be51d53adabe789b8979ae28))
- 2026-11-14: Updated ruff, dnspython and semgrep, and fixed a Semgrep test that failed on timeouts under heavy load. ([`dd928710`](https://github.com/ET-sec/knight/commit/dd92871062aaa842427aaf8c1b456b089670cd7e))
- 2026-11-13: Updated development tools and added a commit message hook that checks for dashes. ([`b68c8f9d`](https://github.com/ET-sec/knight/commit/b68c8f9d8f7b5aeded3407abdf5667f6c6c74f2c))
- 2026-11-07: Updated zlib to 1.4-r0 in the nmap, naabu and guard images. ([`134d133f`](https://github.com/ET-sec/knight/commit/134d133fc98d7522d772b189d53b7e2b86131ccf))
- 2026-11-06: Updated dnspython, pytest, ruff, mypy and hypothesis to newer versions. ([`228ddeec`](https://github.com/ET-sec/knight/commit/228ddeeca0d4ae85f368a6ada2caf38b540e83c1))
- 2026-11-06: Updated semgrep to 1.183.0. ([`10d39ebf`](https://github.com/ET-sec/knight/commit/10d39ebf40cad4fac3c7b442bb29896183a202ac))
- 2026-11-06: Updated zaproxy/zaproxy to a newer build of the 2.17.0 image. ([`9ff4952f`](https://github.com/ET-sec/knight/commit/9ff4952fc16fa753ee9e48164303984b7c3b73b9))
- 2026-11-04: Updated the naabu image build to Go 1.27.3, pinned by digest. ([`a472ce93`](https://github.com/ET-sec/knight/commit/a472ce93a4c28d8dcea960e4b4bb0624d754f15b))
- 2026-11-02: Updated naabu, ZAP, the policy engine and Python base images with security fixes. ([`28119db7`](https://github.com/ET-sec/knight/commit/28119db794e8a049ea3140962dc2f716b04e8186))
- 2026-11-01: Updated actions/setup-python to 7.1.0. ([`c6aba586`](https://github.com/ET-sec/knight/commit/c6aba5860e3ec06d2f1e19f919e660f6c279e393))
- 2026-11-01: Updated certifi to 2026.10.18. ([`cba9827f`](https://github.com/ET-sec/knight/commit/cba9827fe94d89f020239097c9db6480c6e88f79))
- 2026-11-01: Updated playwright to 1.64.1. ([`b85b682e`](https://github.com/ET-sec/knight/commit/b85b682e67c71b180da1004559d8a4cd850d0f91))
- 2026-11-01: Updated zizmor to 1.31.1. ([`9c83b917`](https://github.com/ET-sec/knight/commit/9c83b917ef5b743677ce27d77814297813972b91))
- 2026-11-01: Updated github.com/klauspost/compress to 1.18.7. ([`6b2cc528`](https://github.com/ET-sec/knight/commit/6b2cc528f36ab4e9ae714465953235e952864e88))

## October 2026

### Added

- 2026-10-31: Added isolation classes checked by the gate, a mode without network, and gVisor runtime checks. ([`7214f7ea`](https://github.com/ET-sec/knight/commit/7214f7ea58fd231225b90163690c1538df3b09b9))
- 2026-10-31: Added a confined child process for tool parsers on macOS, without network or file writes. ([`535ba3ed`](https://github.com/ET-sec/knight/commit/535ba3ed27a8566e508e67eb9359967126a5897c))
- 2026-10-31: Added a recorded prompt injection suite that tests the plan advisor with planted text. ([`ca733a38`](https://github.com/ET-sec/knight/commit/ca733a387d09766a9c8db4970d17df4597be5817))
- 2026-10-31: Added a framed tool output format that checks each file's hash, and a SHA-256 input type. ([`0ffc4cfa`](https://github.com/ET-sec/knight/commit/0ffc4cfa0898f03226145574a6b1ca77c48cc05f))
- 2026-10-30: Added evidence encryption with a separate key for each engagement, legal holds and engagement close. ([`736d91b5`](https://github.com/ET-sec/knight/commit/736d91b55d1aaae1f33c6ed246cc97f07a8815dc))
- 2026-10-30: Added proof of authorization for public addresses through reverse DNS or a file served from the address. ([`dfb6bdd9`](https://github.com/ET-sec/knight/commit/dfb6bdd9a7167f295f612bb162c87ccc5e07ed80))
- 2026-10-30: Added a root-owned anchor file that pins the operator key, state folder and passkeys. ([`cce81843`](https://github.com/ET-sec/knight/commit/cce818438549a14f44a862c7fc334e3a2c3e51c0))
- 2026-10-30: Added a parser registry with declared record fields and strict UTF-8 checks on all tool output. ([`6c50e7d4`](https://github.com/ET-sec/knight/commit/6c50e7d470da425d697dadb9250d8a55deb27730))
- 2026-10-30: Added full and sanitized reports whose claims link to evidence, with commands to lint and sign them. ([`47f97a80`](https://github.com/ET-sec/knight/commit/47f97a804b6b4ce05632497e0605e387607af345))
- 2026-10-29: Added a verifier that replays each ZAP finding and records its verdict in the audit log. ([`850c39e1`](https://github.com/ET-sec/knight/commit/850c39e1288fa95909be2f9b763f093665516302))
- 2026-10-29: Added a named failure class to every refusal, with only target failures counting toward pauses. ([`a1618576`](https://github.com/ET-sec/knight/commit/a161857602f01ef95b0ba86fbe13071b589c15c7))
- 2026-10-29: Added refusals for unbuilt team and enterprise modes, a disk encryption check and a store for found secrets. ([`8928bfea`](https://github.com/ET-sec/knight/commit/8928bfeac2da8cb8f7ade1bc4914a62c30321765))
- 2026-10-29: Added independent packet captures that compare lab test traffic with the audit log. ([`710095e1`](https://github.com/ET-sec/knight/commit/710095e1f3f178c62dfba9c8c5d23a74e03ba59f))
- 2026-10-29: Added quality checks, property tests for the gate and a single reader for audit log records. ([`246d8ff2`](https://github.com/ET-sec/knight/commit/246d8ff2bef070cec8639898777c7f09c0caa0fc))
- 2026-10-26: Added AGENTS.md with the commands, conventions and limits for coding agents. ([`d375bc57`](https://github.com/ET-sec/knight/commit/d375bc57a5cfa6a600747082ac2d0ada02187234))
- 2026-10-23: Added a confined virtual machine for analyzing untrusted artifacts, with checks of its isolation. ([`cecb2b0a`](https://github.com/ET-sec/knight/commit/cecb2b0af2f49bfcdc920f61f44fc098b912a699))
- 2026-10-23: Added a daily check for outdated tool versions and Dependabot coverage for every Dockerfile. ([`8a56f05e`](https://github.com/ET-sec/knight/commit/8a56f05ed6776600b568ec3e29faa66dea4097e3))
- 2026-10-16: Added open source intelligence lookups from certificate logs, domain registration data and DNS mail records. ([`c1c4b8d6`](https://github.com/ET-sec/knight/commit/c1c4b8d6b5776e79ab4ae34c10625efac1ed6c77))
- 2026-10-16: Added Zed Attack Proxy (ZAP) baseline scans, a finding record format and the knight findings command. ([`8a7f6db3`](https://github.com/ET-sec/knight/commit/8a7f6db3f5a8cb535d9e18d0b577142299f858ff))
- 2026-10-16: Added crawled pages to the attack graph and a planning rule that crawls discovered web services. ([`6eb0c2d5`](https://github.com/ET-sec/knight/commit/6eb0c2d503eb53b57935d55b7a9a1a7500c0ab16))
- 2026-10-16: Added an optional model advisor to knight plan, with every proposal scored and checked by the gate. ([`70e3070e`](https://github.com/ET-sec/knight/commit/70e3070ea8cd28d48ab598ce63edf991971900ad))
- 2026-10-16: Added Gemma 4 E4B as the laptop advisor model and counted safety filter refusals separately. ([`26b971fe`](https://github.com/ET-sec/knight/commit/26b971feb7440e95369b1a3d182b2d6e1542893b))
- 2026-10-16: Added an evaluation harness that measures advisor models against a shared set of cases. ([`0647cd54`](https://github.com/ET-sec/knight/commit/0647cd546f41f07062ca1d16a0cc54cfd1539a1d))
- 2026-10-15: Added naabu port sweeps, with nmap identifying services only on the ports naabu found. ([`c48f24c3`](https://github.com/ET-sec/knight/commit/c48f24c31f3a783fd6e1fb58c9a9f6be63c8baae))
- 2026-10-15: Added Skeptic and Defender notes, written by fixed checks, to exploit and capture steps in a plan. ([`8c228585`](https://github.com/ET-sec/knight/commit/8c22858585e264e99fdf9d123d9b1df6855f9c08))
- 2026-10-15: Added repository checks for the model configuration file, covering tiers, licenses, sizes and runners. ([`3572dd65`](https://github.com/ET-sec/knight/commit/3572dd65be2ae38b4a2e564e4e74e5e72fcdeff3))
- 2026-10-15: Added knight plan --estimate, which reports requests, time and approvals before anything runs. ([`e3c5f45b`](https://github.com/ET-sec/knight/commit/e3c5f45bc0c5db148607928c4c5b4b00db1e785a))
- 2026-10-15: Added a prompt injection test suite with lure and decoy lab services, and a pause on repeated refusals. ([`2ea3fce4`](https://github.com/ET-sec/knight/commit/2ea3fce443904a35da65af5635e67eb9f53fe708))
- 2026-10-15: Added decision records for signing options, model providers and open source intelligence tools. ([`756ba302`](https://github.com/ET-sec/knight/commit/756ba30256ef8c0fe74478a261fdcf6b5d0d6a94))
- 2026-10-15: Added DNS proof of authorization, which the gate requires before testing targets under an authorization letter. ([`07d3782b`](https://github.com/ET-sec/knight/commit/07d3782bef307ba7f5c418a8d543efe3a36ec7a6))
- 2026-10-15: Added passkeys as an optional second signature on scopes, approvals and plan batches. ([`74a64892`](https://github.com/ET-sec/knight/commit/74a64892cf097d5efddbda3ace633e9ae1be9494))
- 2026-10-14: Added a decision record for proof of authorization, an internal approval template and printable forms. ([`0c8cb94d`](https://github.com/ET-sec/knight/commit/0c8cb94d7cf79a7b61aaf4128a7e88d017ca4c13))
- 2026-10-14: Added a decision record for passkeys, optional in solo and team modes and required in enterprise mode. ([`0d29e649`](https://github.com/ET-sec/knight/commit/0d29e649a00ed83ed239fa161b3fd5ae7a16a1c6))
- 2026-10-14: Added a check that keeps repeated facts in the documentation in step with their source. ([`ab2f795f`](https://github.com/ET-sec/knight/commit/ab2f795f3079ce96828a29ad69f81f75011e0963))
- 2026-10-14: Added a Scrapling web crawler, generic tool profiles, and commands to list and build tools. ([`66eef001`](https://github.com/ET-sec/knight/commit/66eef001b3ad4ad4c8d709e18d190f8f8050512e))
- 2026-10-14: Added one signed approval for a whole plan, autonomy levels, and effects that always need approval. ([`46fec88f`](https://github.com/ET-sec/knight/commit/46fec88f78aeebb8cff76379f3fb150c87a998ee))
- 2026-10-14: Added audit log records for plans, and commands that list decisions and attempts. ([`4454e226`](https://github.com/ET-sec/knight/commit/4454e2264d19b0988938a2570445add0ab17ef1c))
- 2026-10-14: Added decision records for solo, team and enterprise setup modes and for the team job queue. ([`9951d19d`](https://github.com/ET-sec/knight/commit/9951d19d81f0f91532fca1855f20a5866167e852))
- 2026-10-14: Added priority order for batch runs, a stop after decoy refusals, and refusal of stale plans. ([`88140f7f`](https://github.com/ET-sec/knight/commit/88140f7f8a98e1aa2c038c9a6aa95cc8dd15461c))
- 2026-10-14: Added knight plan, which ranks the next jobs by fixed rules, and a check that recomputes a plan. ([`6325a814`](https://github.com/ET-sec/knight/commit/6325a814eb9e3ab411bdb224a37eca9032c63922))
- 2026-10-14: Added a document of lessons from building Knight, with the fix and test for each problem. ([`339c9649`](https://github.com/ET-sec/knight/commit/339c9649b75103d458a161c91e9ce4abd205d4f7))
- 2026-10-14: Added knight graph, which builds an attack graph from records checked against the audit log. ([`1f2d230c`](https://github.com/ET-sec/knight/commit/1f2d230ca1901d097673f371c07d3b5c09c11857))
- 2026-10-13: Added a decision record: code picks the next job and the model only advises. ([`6b78d9fd`](https://github.com/ET-sec/knight/commit/6b78d9fd3de1314d54afc3c6c837d55fd7a86965))
- 2026-10-13: Added domain proof of authorization to the roadmap and stated what a scope signature does not prove. ([`584a24ed`](https://github.com/ET-sec/knight/commit/584a24ed382f4e62082bfeedd4bd21b6e562eacc))
- 2026-10-13: Added an end-to-end lab test and a live lab job in continuous integration (CI). ([`bed1547c`](https://github.com/ET-sec/knight/commit/bed1547c5e7b24aaa605a05026cc53be9ea43d84))
- 2026-10-13: Added package builds that bundle the policy and catalog, and scope schema checks at run time. ([`0e056f38`](https://github.com/ET-sec/knight/commit/0e056f38276553a83563b5b139dfcb5d57502c71))
- 2026-10-13: Added run credentials that last 15 minutes and renew only after scope and halt checks pass. ([`8f566700`](https://github.com/ET-sec/knight/commit/8f566700f2c8c0597f9856feb37e2c6f94327b3b))
- 2026-10-13: Added an egress guard that limits each tool container to its approved target address. ([`f6235352`](https://github.com/ET-sec/knight/commit/f62353527cf776da05d02a62491fa09ba6f740ca))
- 2026-10-13: Added parallel runs with a worker pool and a limit on calls per target. ([`8c5b9153`](https://github.com/ET-sec/knight/commit/8c5b91538f4db24553b75b4c588d31d22c81ffec))
- 2026-10-13: Added a hash-chained audit log and the knight halt kill switch. ([`174265de`](https://github.com/ET-sec/knight/commit/174265deede0d1f07c3d1aad26a7be18a761b1b4))
- 2026-10-13: Added an nmap output parser and knight assets, which lists the hosts and services found. ([`687e7fb9`](https://github.com/ET-sec/knight/commit/687e7fb9b504f3cf8fd131e727ea693da6181761))
- 2026-10-13: Added black, gray and white box knowledge levels to the scope and corrected outdated documentation. ([`b9e22d14`](https://github.com/ET-sec/knight/commit/b9e22d14911d4534a4eb68773ea2f15672ceec43))
- 2026-10-13: Added knight run, which checks approvals and the gate, runs tools in locked-down containers and stores evidence. ([`e718020e`](https://github.com/ET-sec/knight/commit/e718020e4fbd7ee71e84780412ce35dec602bb02))
- 2026-10-13: Added a governance, risk and compliance overview with a risk register and a control catalog. ([`1b501ba1`](https://github.com/ET-sec/knight/commit/1b501ba1fad0b4cda9e608d9f761167f8ad748fe))
- 2026-10-13: Added a release plan to the roadmap. ([`881ff045`](https://github.com/ET-sec/knight/commit/881ff045f8deb5f8c451ceb54f8e32974dabe3df))
- 2026-10-13: Added knight doctor, which checks Python, the policy engine, Docker, the lab and file permissions. ([`37fcda86`](https://github.com/ET-sec/knight/commit/37fcda862c88e55ccc89204597665992ff17955c))
- 2026-10-13: Added knight lab up, down and status to run Juice Shop on an isolated network. ([`46cdbdfd`](https://github.com/ET-sec/knight/commit/46cdbdfd36d511205cc5372609e38dd7f12f72bc))
- 2026-10-13: Added signed approvals that cover one exact tool call and can be spent only once. ([`008fbaad`](https://github.com/ET-sec/knight/commit/008fbaad5653a00ffc5c7b7554f00c2cd098007a))
- 2026-10-13: Added the knight command, which signs and verifies scope files and asks the policy gate about calls.
- 2026-10-13: Added a scope specification, a scope schema and an engagement kit, and rewrote the README.

### Changed

- 2026-10-31: Changed plan files to be encrypted under the engagement key and opened only through the audit log. ([`462c41c2`](https://github.com/ET-sec/knight/commit/462c41c2892a6114e15d4d519487bd9bdb17208e))
- 2026-10-30: Changed approvals to bind a hash of the profile, image, isolation and limits of a call. ([`a3a6b8a4`](https://github.com/ET-sec/knight/commit/a3a6b8a4189a0b2baa929660238c8a07e7d33ec0))
- 2026-10-30: Changed a call's claim, approval spend and start to one audit log entry, and added reconciliation after crashes. ([`b6eed643`](https://github.com/ET-sec/knight/commit/b6eed643f3ebde74d0b1b2f1808455bcd5ac7b90))
- 2026-10-29: Changed the gate to load only named rule files and a policy engine binary checked by hash. ([`4d12d45c`](https://github.com/ET-sec/knight/commit/4d12d45cbf9de55c5bd7b7e8643444ec33218580))
- 2026-10-29: Changed the unit tests to run on every processor core with pytest-xdist. ([`852f98ff`](https://github.com/ET-sec/knight/commit/852f98ff4177e0276b3914d2da9bf12a0fd2e542))
- 2026-10-29: Changed AGENTS.md to let coding agents push their own branch and open a draft pull request when asked. ([`7282eeec`](https://github.com/ET-sec/knight/commit/7282eeec1b4c830cf5c43d3b866d984a79710d7c))
- 2026-10-25: Changed name lookups outside the lab to DNS over HTTPS with DNS Security Extensions (DNSSEC) checks. ([`c5dd865b`](https://github.com/ET-sec/knight/commit/c5dd865b1f7b28ada63157487f8a3bfb08a403ee))
- 2026-10-24: Changed the kill switch to cover every Docker daemon, and added stop checks to intelligence lookups. ([`a4dcd313`](https://github.com/ET-sec/knight/commit/a4dcd313c1499c67366f95926a7285e98fe712f2))
- 2026-10-23: Changed tool runs and open source intelligence lookups to share one container pipeline. ([`de58299c`](https://github.com/ET-sec/knight/commit/de58299c2b0c76fd7aa84652cfb37e357106fcc6))
- 2026-10-23: Changed naabu and nmap to images built from source on Alpine 3.24, and updated the guard image. ([`aa0959e1`](https://github.com/ET-sec/knight/commit/aa0959e156e8ad3e205a39bef2b8c96f41e1a0b2))
- 2026-10-16: Changed the secrets scan to allow reserved IPv4 address blocks that the gate rules name. ([`f8b37a9d`](https://github.com/ET-sec/knight/commit/f8b37a9d8c74b6730a3b60acc48cfe24d6ddcbb1))
- 2026-10-13: Changed approvals to a shorter default lifetime and documented short run credentials with regular renewal. ([`78e08e9a`](https://github.com/ET-sec/knight/commit/78e08e9aa2d9ab52555398b4c5ecdcc14091e73c))

### Fixed

- 2026-10-31: Fixed the build folder hash so that two different folders cannot produce the same input. ([`b31dba18`](https://github.com/ET-sec/knight/commit/b31dba18756462ff0f5005582a958db1da6f62d0))
- 2026-10-30: Fixed tests that read the installed anchor file from Python processes they start. ([`51ca7db4`](https://github.com/ET-sec/knight/commit/51ca7db41cbee24438c24e1b75eba6758d916797))
- 2026-10-29: Fixed crawler problems found while reviewing the Scrapling 0.5 release. ([`7c61294b`](https://github.com/ET-sec/knight/commit/7c61294be3d09403958d9db291b2bd6d0e3ba1a6))
- 2026-10-26: Fixed the nmap parser to refuse XML entities and any encoding other than UTF-8. ([`02172695`](https://github.com/ET-sec/knight/commit/021726954d20d802b3234a67b6b30d41a999495d))
- 2026-10-26: Fixed the git hooks to find the private author list and secret scan rules from linked worktrees. ([`77a5ccb7`](https://github.com/ET-sec/knight/commit/77a5ccb76507cad9d7e60e293b56e60b89efa256))
- 2026-10-25: Fixed halts to keep tracking calls whose container kill or guard removal was not confirmed. ([`b713971a`](https://github.com/ET-sec/knight/commit/b713971ab112aa0b93e5aae1166a347cbf073612))
- 2026-10-23: Fixed the nmap image build after Alpine replaced a pinned libssh2 package. ([`6fb98953`](https://github.com/ET-sec/knight/commit/6fb98953f1ddb73416167dc487f9709a7f1cee84))
- 2026-10-23: Fixed authorization tests that failed once the test scope's time window had passed. ([`67d1ea5c`](https://github.com/ET-sec/knight/commit/67d1ea5ce312a983a01aebd36dbcf5aef0545ad4))
- 2026-10-15: Fixed planning so exploit and capture steps can be planned before anyone has signed them. ([`bf76fe92`](https://github.com/ET-sec/knight/commit/bf76fe92a30277eee616501658d7fcb362310e5f))
- 2026-10-14: Fixed the gate to refuse non-ASCII targets, so look-alike names cannot match names in scope. ([`59738243`](https://github.com/ET-sec/knight/commit/5973824390d294db9ed66be73b58df917edb72b8))
- 2026-10-13: Fixed the policy gate to refuse unverified scopes and require one named host per call.

### Updated dependencies and images

- 2026-10-31: Updated pycparser to 3.12. ([`abf92585`](https://github.com/ET-sec/knight/commit/abf92585f76ecaa4bc25c1157e5ba6dbe83073ef))
- 2026-10-31: Updated semgrep to 1.182.1. ([`517dd28a`](https://github.com/ET-sec/knight/commit/517dd28a41cc9c803b555b028a1470c3e256b5bb))
- 2026-10-31: Updated hypothesis to 6.170.8. ([`f71a0737`](https://github.com/ET-sec/knight/commit/f71a073733b79756c61c2a6e46ad43a59588dd70))
- 2026-10-25: Updated the ZAP 2.17.0 image to a newer build and pinned its network and retire add-ons again. ([`ade3c64c`](https://github.com/ET-sec/knight/commit/ade3c64ce9d4770ebcd25626344afc8d268cf992))
- 2026-10-25: Updated pluggy to 1.7.0. ([`382a1d7e`](https://github.com/ET-sec/knight/commit/382a1d7ea57113e71cde1e11df5ecda70d3b0eb1))
- 2026-10-13: Updated pyyaml to 6.0.3. ([`ce46809e`](https://github.com/ET-sec/knight/commit/ce46809e096d2e8b49a21f768833426c71afa6a4))
