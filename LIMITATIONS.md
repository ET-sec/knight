# Limitations

<a id="known-gaps"></a>
Gaps that can affect a real test. The full technical list is in the [engineering notes](docs/engineering/known-gaps.md).

## Before a test

- Knight cannot check that the person who gave permission had the authority to. Call the company.
- `192.0.2.5/24` in a scope means all 256 addresses. Write a single address without a slash.
- nmap's version check ignores your request rate. Put printers, medical devices and machine controllers under `excluded`.
- Without a request rate in the scope, most tools send up to 50 requests a second.
- On a badly built site, following a plain link can delete or send something. Test a copy.
- Knight tests one address of a name that has several. List each one, and list a range address by address.
- Knight does not notice when an excluded system changes address. Look it up again on the day.
- Excluding a company, a network number or a cloud account does not stop public record lookups about it. Remove it from the `osint` list too.
- An approval written into the scope covers every input that tool accepts.
- Any `autonomy` level above `ask` lets some attacks start without your approval.
- Nothing enforces these scope fields yet: `steps_per_job_max`, `no_progress_steps`, `bytes_out_per_target_max`, `concurrent_lanes`, `cpu_per_lane`, `memory_per_lane`.
- A client's permission does not cover the company that hosts their AI model. Ask that company too.

## During a test

- When the client says stop, run `knight halt NAME --reason "why"`, with the engagement's name from your scope file. If it says INCOMPLETE, a tool may still be running: follow the message and halt again.
- If Knight crashes, a tool can keep running. Run `knight halt`, then check `docker ps`.
- A running tool does not notice a new scope. Halt before you change it.
- ZAP's active and API scans, the browser and resending a request that changes data go outside the practice lab by a road that has not been shown on a Mac in this version. So do smugglex and the web cache scanner, only against a target the scope marks staging.
- On a Mac, start the practice lab once on each new `knight-net` and leave it up. Until then Knight refuses every target given as an address.
- Knight reads what a target sends back inside a sandbox. A fault in the kernel could still let it out, so use a machine that holds nothing else.
- Documents planted to test a chatbot can stay behind. Section 9 of the report names them.

## Reading the results

- A crawl that was cut short, or a ZAP or port scan that a firewall blocked, can count as tested, and section 7 does not list it. Section 10 of the full report counts the pages each crawl kept, and `knight pages` says when one stopped early.
- "Verified" means Knight saw the problem again. Check it by hand before you report it.
- A login page or a filter can make Knight drop a real problem. `knight findings --status dropped` lists them.
- A repeated request can reach a different server behind the same name. Section 10 shows the addresses.
- `knight ci` can pass when a ZAP scan was cut short.

## Handling client data

- The shareable report hides the host names and addresses Knight knows. A client's name or a path can still appear in it, so keep it inside the engagement.
- A bundle holds the whole audit log, with every target. Give it to that client only.
- Evidence can hold real passwords that Knight did not hide.
- Passwords and API keys you store for a test open without your passphrase. Guard every copy of the engagement's folder.
- A coding assistant that runs Knight, or a hosted AI model, sends details of the client's systems to its provider. Check your agreement first.
- Reports are plain text. Use an encrypted disk.
- Closing an engagement leaves its reports, bundles and backups on disk. Delete those you no longer need and keep the audit log.
- A signature shows which key signed. Someone with your computer and your key could rewrite the log and sign again.

More: [scope](docs/scope.md#before-you-sign), [tools](docs/tools/README.md), [reports](docs/report.md#before-you-hand-it-over), [quickstart](docs/quickstart.md).
