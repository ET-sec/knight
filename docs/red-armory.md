# The Red Armory

Capabilities Knight has looked at and chosen not to wire in. Nothing here is wired into the harness, the catalog or the gate. Each entry says what it is, how it works, why it stays on the shelf, and what would have to be true to bring it in.

An entry leaves the armory only through the normal path: a catalog entry, a tool profile, a policy test, a lab fixture and a review (see [maintenance.md](maintenance.md)). Listing something here approves nothing.

| Entry | Source | Status | Why it is on the shelf |
|-------|--------|--------|------------------------|
| [Proxy rotation](#proxy-rotation) | Scrapling `ProxyRotator`, any proxy provider | Shelved | Breaks the egress guard and the audit trail |
| [Stealth against sites outside the scope](#stealth-against-sites-outside-the-scope) | Scrapling `StealthyFetcher` | Shelved | Not authorized; likely breaks the site's terms |
| [Scrapling MCP server](#scrapling-mcp-server) | `scrapling mcp` | Shelved, looked at in 0.5.1 | Hands raw page text to a model |
| [CAPTCHA and anti-bot token services](#captcha-and-anti-bot-token-services) | Paid third-party APIs | Shelved | Sends engagement data to a third party; costs money per call |
| [Crawl checkpoints](#crawl-checkpoints) | Scrapling spider `crawldir` | Shelved | Loads files with Python `pickle` |

Stealth against an in-scope target is Knight's own disguised browser driver, the `stealth` tool's `crawl` profile ([web.md](tools/web.md)), not a Scrapling profile. It is exploit class and signed only: the gate runs it on an approval typed for that one call, never from a plan, a plan batch, a standing entry or the scope's autonomy level, and only on a target the signed scope names under `disguise_accepted`, the client's word that it accepted the disguise. It opens only the paths the operator types, on one origin, through the call's read-only recording relay, at the call's share of the signed rate. The target still sees a browser whose cookie jar is cleared before each request, so no cookie leaves and the crawl goes on past a page that sets one, and that sends no body, from the lab's or the runner's address, at a steady pace. In this version it runs in the practice lab alone, since its browser is old. The plain crawler says who it is in every request.

## Proxy rotation

**What it is.** A list of proxy servers, and a rule for picking the next one. Each request leaves through a different proxy, so the target sees many source addresses instead of one.

**How it works.** The crawler holds a list of proxies, and Scrapling's `ProxyRotator` sends each request through the next one. The proxy opens the real connection to the target, so the target logs the proxy's address instead of the crawler's. Residential proxy services rent out addresses that belong to home internet connections, which makes the traffic look like ordinary users and gets past limits keyed on address.

**Why it stays on the shelf.**
- The egress guard lets each job reach exactly one address the gate approved. A job that talks to a proxy talks to an address the gate never saw, and the proxy then reaches the target from somewhere Knight cannot see or stop.
- The audit trail stops being true: Knight could no longer say which address touched the target, and the client could no longer match Knight's traffic to their own logs. The Joust needs that match.
- An authorized test does not need it. The client allowlists the tester's address or accepts the rate limit. A tester under a signed scope has no reason to hide where traffic comes from.
- Residential proxy pools often run on devices whose owners did not knowingly agree to carry the traffic.

**What would have to be true to bring it in.** A scope field naming the proxies by address, so the gate approves each one; the guard opening to the proxy and the proxy opening only to the approved target; proxies the client or the operator controls, never a rented residential pool; the proxy's address recorded on every call. A likely use: testing how a client's own rate limiting and bot detection hold up against traffic from many addresses, with proxies the client provides.

## Stealth against sites outside the scope

**What it is.** Scrapling's `StealthyFetcher` drives a real Chromium browser that hides the signs of automation, and can pass Cloudflare's Turnstile check.

**How it works.** It drives a real browser changed to remove the signals sites use to tell a script from a person, and presents itself as a common consumer browser, so bot checks such as Cloudflare's Turnstile treat it as a person.

**Why it stays on the shelf for out-of-scope sites.** Sites of third parties, such as job boards, are not the client's systems, and the client cannot authorize testing their defenses. Getting past their bot protection is outside Knight's authorization and likely against their terms. Knight's open source intelligence (OSINT) lane asks public databases and crawls no such site.

**Against an in-scope site it is not built.** Getting past a client's own bot protection tests one of their controls, so the client would have to sign that into the scope.

**What would have to be true to bring it in.** Nothing: Knight never tests defenses the client cannot authorize.

## Scrapling MCP server

**What it is.** `scrapling mcp` exposes Scrapling as Model Context Protocol (MCP) tools an artificial intelligence (AI) agent calls directly: in 0.4.15 its fetchers, and in 0.5.1 a wider set that also drives a browser (see the 0.5.1 look below).

**First look (2026-10-14, version 0.4.15).** Runs over stdio by default. The HTTP transport requires a bearer token unless started with `--no-auth`, and has DNS rebinding protection only when started with `--allowed-host`. The package makes no `eval` or `exec` calls, but its `scrapling shell` command is an IPython console that runs whatever code it is given. One helper runs two fixed `playwright install` commands without a shell, and one of them installs operating system packages. Its extract commands have an `--ai-targeted` mode that strips hidden elements, comments and zero-width characters to reduce prompt injection.

**0.5.1 (2026-11-23, from the source of the pinned wheel).** Still stdio by default; `--http` turns on the streamable-http transport (`scrapling/cli.py`). That transport still refuses to start without a bearer token unless `--no-auth` is passed, as the first look noted of 0.4.15; the genuinely new part is that the token can come from the `SCRAPLING_MCP_AUTH_TOKEN` environment variable, which keeps it out of the process list, or from `--auth-token`, which does not, and it is checked in constant time (`scrapling/core/ai/server.py`, `_StaticTokenVerifier`). DNS rebinding protection is still only on with `--allowed-host`. The package still makes no `eval` or `exec` call, `scrapling shell` is still an IPython console that runs whatever code it is given (`scrapling/core/shell.py`), and the install helper still runs two fixed `playwright` commands without a shell, `install chromium` and `install-deps chromium`, the second installing operating system packages (`scrapling/cli.py`). The breaking change is the tool set: instead of fetchers alone the server registers seventeen tools. Three are host-side capabilities the model, and so an injected page, can drive, none of them a fetch the gate would see: `browser_save_state` and `browser_load_state` write and read a caller-supplied file path on the MCP server host (Playwright `storage_state`, new in 0.5.1); `browser_open` with a `cdp_url` attaches to an existing browser's default context (new in 0.5.1), which together with save state writes that browser's cookies to disk; and a per-call `executable_path` on `browser_open` and `browser_fetch_once` overrides the server default, so the model can start any program on the host (since 0.4.15). The rest include persistent browser sessions, `browser_actions` that drives the page, `browser_evaluate` that runs JavaScript the caller supplies in the page, `make_request` and `session_make_request` that send arbitrary requests, and `browser_extract` whose output is plain text, page markup, a Markdown rendering or a searchable snapshot (`scrapling/core/ai/server.py`, `scrapling/core/_types.py`). The 0.4.15 `--ai-targeted` strip mode is not gone: the CLI still registers `--ai-targeted` and the MCP extract and fetch tools still default `main_content_only` to true, which runs the sanitizer; but the default `browser_extract` output is an Accessible Rich Internet Applications (ARIA) snapshot the sanitizer ignores, so the default browser output reaches the model unsanitized.

**Why it stays on the shelf.** Knight's rule is that a model never reads raw target text; tool output goes through a parser into typed fields (see [how-knight-decides.md](how-knight-decides.md)). The MCP server gives the model the page itself, and the model then chooses what to fetch next, which moves a decision from the deterministic selector to the model. 0.5.1 widens that gap rather than closing it: `browser_evaluate` runs caller-supplied JavaScript in the page and `browser_actions` drives it, so the server would hand the model the page and a way to act on it, and its default `browser_extract` snapshot reaches the model unsanitized, even though the `--ai-targeted` strip mode (the MCP `main_content_only` default) survives.

**What would have to be true to bring it in.** A full review of the server and its dependencies at a pinned version, with no malicious or hidden behavior found; the server never reachable from the planner; every fetch it makes still asking the gate, inside the egress guard; and, because the three host-side capabilities above are not fetches the gate sees, `executable_path`, `cdp_url` and the save-and-load-state file paths fixed by the operator or those tools disabled, with the server run with no writable host filesystem beyond a scratch directory. A likely use: the advisor reading a page summary when a human asks for it.

## CAPTCHA and anti-bot token services

**What they are.** Paid services that return a valid Completely Automated Public Turing test to tell Computers and Humans Apart (CAPTCHA) answer or a valid anti-bot token for commercial bot protection products through an API call, with no browser.

**Why they stay on the shelf.** Each call sends the target's address and challenge data to a third party, which leaks engagement data outside the client's agreement, and each call costs money. A client who wants their bot protection tested can turn on a test mode or allowlist the tester.

**What would have to be true to bring it in.** Nothing planned; a client test mode or an allowlist covers the need.

## Crawl checkpoints

**What it is.** Scrapling spiders can pause and resume, saving progress to a folder (`crawldir`).

**Why it stays on the shelf.** Checkpoints are read back with Python `pickle`, which runs code when it loads a crafted file. Anyone who can write to that folder can run code inside the crawler. Knight's crawler runs with no checkpoint folder; a job that stops is planned again instead. A planned pause in Knight would drain the queue and need no checkpoint.

**What would have to be true to bring it in.** A checkpoint format that does not run code when loaded, such as JSON, in a folder only the crawler can write.

## Adding to the armory

Add an entry when a capability is worth remembering and not worth wiring in yet. Give it the same four parts: what it is, how it works, why it stays on the shelf, and what would have to be true to bring it in. Never put a capability here to get around the gate; anything that can reach a target goes through the catalog.
