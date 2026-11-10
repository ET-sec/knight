# The Red Armory

Acronyms used in this file: Model Context Protocol (MCP), open source intelligence (OSINT), Completely Automated Public Turing test to tell Computers and Humans Apart (CAPTCHA), application programming interface (API), artificial intelligence (AI), Hypertext Transfer Protocol (HTTP), Domain Name System (DNS).

Capabilities Knight has looked at and chosen not to wire in. Nothing here is wired into the harness, the catalog or the gate. Each entry says what it is, how it works, why it stays on the shelf, and what would have to be true to bring it in.

An entry leaves the armory only through the normal path: a catalog entry, a tool profile, a policy test, a lab fixture and a review (see [maintenance.md](maintenance.md)). Listing something here approves nothing.

| Entry | Source | Status | Why it is on the shelf |
|-------|--------|--------|------------------------|
| [Proxy rotation](#proxy-rotation) | Scrapling `ProxyRotator`, any proxy provider | Shelved | Breaks the egress guard and the audit trail |
| [Stealth against sites outside the scope](#stealth-against-sites-outside-the-scope) | Scrapling `StealthyFetcher` | Shelved | Not authorized; likely breaks the site's terms |
| [Scrapling MCP server](#scrapling-mcp-server) | `scrapling mcp` | Shelved, first look done | Hands raw page text to a model |
| [CAPTCHA and anti-bot token services](#captcha-and-anti-bot-token-services) | Paid third-party APIs | Shelved | Sends engagement data to a third party; costs money per call |
| [Crawl checkpoints](#crawl-checkpoints) | Scrapling spider `crawldir` | Shelved | Loads files with Python `pickle` |

Stealth against an in-scope target is planned as the `stealth` profile of the Scrapling tool, at exploit class, so it needs an approval or the scope's autonomy level.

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

**Why it stays on the shelf for out-of-scope sites.** Knight has no OSINT lane yet. A planned OSINT task would read public pages of third parties such as job boards. Those sites are not the client's systems, and the client cannot authorize testing their defenses. Getting past their bot protection is outside Knight's authorization and likely against their terms. That task would use only the plain `fetch` profile, slowly, and would stop when a site says no.

**Against an in-scope site it is planned.** Getting past a client's own bot protection tests one of their controls, and the client signs that into the scope.

**What would have to be true to bring it in.** Nothing: Knight never tests defenses the client cannot authorize.

## Scrapling MCP server

**What it is.** `scrapling mcp` exposes Scrapling's fetchers as MCP tools, so an AI agent can fetch and read pages directly.

**First look (2026-10-14, version 0.4.15).** Runs over stdio by default. The HTTP transport requires a bearer token unless started with `--no-auth`, and has DNS rebinding protection only when started with `--allowed-host`. The package makes no `eval` or `exec` calls, but its `scrapling shell` command is an IPython console that runs whatever code it is given. One helper runs two fixed `playwright install` commands without a shell, and one of them installs operating system packages. Its extract commands have an `--ai-targeted` mode that strips hidden elements, comments and zero-width characters to reduce prompt injection.

**0.5 (2026-11-09).** Scrapling 0.5 made breaking changes to the MCP server, so the first look above describes 0.4.15 only. The assessment is redone when Knight's Scrapling pin moves to 0.5.1.

**Why it stays on the shelf.** Knight's rule is that a model never reads raw target text; tool output goes through a parser into typed fields, and prose goes only to the quarantined reader (see [how-knight-decides.md](how-knight-decides.md)). The MCP server gives the model the page itself, and the model then chooses what to fetch next, which moves a decision from the deterministic selector to the model. `--ai-targeted` lowers the injection risk but leaves some.

**What would have to be true to bring it in.** A full review of the server and its dependencies at a pinned version, with no malicious or hidden behavior found; the server reachable only from the quarantined reader, never from the planner; every fetch it makes still asking the gate, inside the egress guard. A likely use: the advisor reading a page summary when a human asks for it.

## CAPTCHA and anti-bot token services

**What they are.** Paid services that return a valid CAPTCHA answer or a valid anti-bot token for commercial bot protection products through an API call, with no browser.

**Why they stay on the shelf.** Each call sends the target's address and challenge data to a third party, which leaks engagement data outside the client's agreement, and each call costs money. A client who wants their bot protection tested can turn on a test mode or allowlist the tester.

**What would have to be true to bring it in.** Nothing planned; a client test mode or an allowlist covers the need.

## Crawl checkpoints

**What it is.** Scrapling spiders can pause and resume, saving progress to a folder (`crawldir`).

**Why it stays on the shelf.** Checkpoints are read back with Python `pickle`, which runs code when it loads a crafted file. Anyone who can write to that folder can run code inside the crawler. Knight's crawler runs with no checkpoint folder; a job that stops is planned again instead. A planned pause in Knight would drain the queue and need no checkpoint.

**What would have to be true to bring it in.** A checkpoint format that does not run code when loaded, such as JSON, in a folder only the crawler can write.

## Adding to the armory

Add an entry when a capability is worth remembering and not worth wiring in yet. Give it the same four parts: what it is, how it works, why it stays on the shelf, and what would have to be true to bring it in. Never put a capability here to get around the gate; anything that can reach a target goes through the catalog.
