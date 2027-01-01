# How Knight handles your data

This page is for the person at a client who answers for security and privacy. It says what Knight keeps during a test of your systems, how it is protected, how long it lives, and what leaves the tester's machine. Lines marked "Not yet" are gaps today; each stays here until the change that closes it lands. The engagement's own terms are set in the data handling form, [templates/data-handling.md](../templates/data-handling.md), which your counsel and the tester's should review. This page is not legal advice.

## The short version

- Knight runs on the tester's machine. It has no cloud service of its own and sends no telemetry.
- What your systems send back to a tool is encrypted on disk with a key made for your engagement alone.
- Closing the engagement destroys that key and the encrypted store.
- A record of what was done, with names, addresses and hashes but no content your systems sent, is kept as proof.
- Nothing goes to an AI model provider outside the tester's machine unless your signed scope allows it.

## What Knight keeps, in six classes

| Class | What it is | How it is protected | How long it lives |
|---|---|---|---|
| A. Your content | Tool output, responses from your systems, secrets a scan came across, test plans built from what your systems reported | Encrypted to a key held for your engagement only. One call's output is capped at 64<!--fact:harness_output_cap_mb--> MiB. | Until the engagement is closed. Close destroys the key and the store. |
| B. The proof record | The audit chain: which tool ran against which target, who approved it, and hashes of the evidence | Hash linked, so a changed or missing entry shows. An owner-only file. It holds target names and addresses, and no content your systems sent. | Kept after close, by design. It is what proves the test stayed in scope. |
| C. Your deliverables | The report, in a full form and a sanitized form, and exports | Owner-only files, not encrypted by Knight | They are yours. See "What close leaves". |
| D. Operations files | The daemon's log, event logs, scheduling records | Owner-only files. Event logs take only fixed words, ids and hashes, and each file is cut at 8<!--fact:event_log_mib--> MiB. | Kept on the tester's machine. |
| E. Keys | The engagement key, wrapped under a key file or the tester's passphrase | Owner-only files, never written to a log | The engagement key is destroyed at close. |
| F. What leaves the machine | Listed in full below | | |

## What leaves the tester's machine

| Destination | What is sent | When |
|---|---|---|
| Your own systems | The test traffic itself | Only targets in the signed scope |
| Public registries and search sources | The subject and question of a lookup, such as a domain name | Only sources and subjects your scope lists |
| Public name resolvers | Names being checked for ownership or reachability, and each host name a lookup asks about with a made up name below it | During a run |
| A cloud's storage service | The name of a bucket, with no key and no file | Only buckets your scope lists, at the service it names |
| The cloud provider your scope names, such as GitHub | The name of the organization being read, and the key the tester was given for it | Only for an organization your scope lists, each read under a signed approval of its own |
| An AI model provider outside the tester's machine | Typed facts only: a numbered stand-in for each target with its tier, your own ranking from the scope; port and service details; counts from crawled web apps; the jobs already done on each target, as lane, tool, catalog profile and typed inputs; and the product and version strings and header technologies your systems reported. See the paragraph below the table. | Off by default. Only when your signed scope names the provider. A model on the tester's own machine is the other choice and needs no scope line. |
| The tester's own alert address | The words "alive" or "end", nothing else | If the tester set one |

Knight writes no host name, address or URL of yours into what it sends: each target is a numbered stand-in. The product, version and header strings are your systems' own words. Knight removes control characters and cuts each at 256 characters, and does not read what they say: if one of them contains a host name, an address or a secret, it is sent as written. Page content, loot and evidence are never sent. The audit chain keeps the hashes of each model call; the model's raw reply is kept in the encrypted store when it is at most 65,536 characters, and a longer one leaves only its hash and length.

Knight sends nothing else about your engagement. Its own tool downloads come from pinned sources and carry no engagement data. If the tester drives Knight through an AI coding assistant, that assistant sends the tester's prompts and Knight's output to its own provider, under the tester's account and outside Knight.

## Personal data

Lookups in public sources can return people's names and contact details. Knight turns those fields into tokens or drops them when it reads the reply. Raw replies are kept only if your scope asks for them, and then only in the encrypted store.

## Closing an engagement

Close is one signed command, and it cannot be undone. It is refused while a legal hold stands. It destroys the engagement key, the encrypted store, queued work and stored lookups, and it keeps the proof record.

### What close leaves

Knight says this on every close, and says it here too:

- Reports and exports already written. Not yet: close does not ask what to do with each report.
- The daemon's log and the engagement's event log. Not yet: the daemon's log has no size cap, and one kind of line in it can quote a line of a file you named.
- The scheduler journal and the approvals ledger, which hold ids and times, not your content.
- The key file, when the engagement key was kept under one. Not yet: close does not remove it.
- Plans written before plans were sealed, which close names as kept.
- Backups or disk snapshots taken before the store was excluded from them.
- Chat transcripts, if the tester drove Knight through an AI coding assistant, wherever those quoted tool output.
- Anything copied out by hand.

## Retention

Retention periods are set per engagement, in the data handling form, before any test starts. No default period exists yet.

Not yet: Knight deletes nothing by age. Data goes when the tester runs close. There is no command yet that prints how much is stored for an engagement.

A legal hold overrides any period: close is refused while one stands.

## Known limits, stated plainly

- The sanitized report can still print some target values. Do not forward it outside the engagement until that is fixed.
- There is no total size limit on evidence for one engagement, only the cap on each call.
- If a crash collector is active on the tester's machine, a crash file kept by the operating system can hold secrets from a run.

## Your choices

These are set in the signed scope and the data handling form before any test starts:

1. Which targets and which public sources are in scope.
2. Whether any AI model provider outside the tester's machine may be used, and which.
3. Whether raw lookup replies are kept.
4. Retention periods for each class.
5. Who receives the report, and in which form.
