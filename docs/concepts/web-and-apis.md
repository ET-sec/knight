# Web and APIs

## What this layer is and why an attacker cares

Most of what an organization exposes to the internet is a web application or an Application Programming Interface (API). A web application serves pages to a browser. An API serves data to other programs: a mobile app, a single-page app running in the browser, a partner's server, or an artificial intelligence (AI) agent. Both speak the Hypertext Transfer Protocol (HTTP).

An attacker cares because this is where business logic lives. The web layer decides who can see which invoice, who can change which password, and which internal service gets called with which input. A mistake in that logic is often more valuable to an attacker than any network weakness, because it hands over exactly the data or action the application was built to protect.

## HTTP requests and responses

HTTP is a request and response protocol. A client sends a request; the server sends back one response. Each exchange is independent: the protocol itself remembers nothing between requests.

A request, as it travels on the wire in HTTP/1.1:

```http
POST /api/orders HTTP/1.1
Host: shop.example.com
Content-Type: application/json
Cookie: session=7f3a9c...
Content-Length: 39

{"product_id": 1042, "quantity": 2}
```

- The **request line** has the method (`POST`), the path (`/api/orders`) and the version.
- **Headers** carry metadata: which site (`Host`), the body format (`Content-Type`), credentials (`Cookie` or `Authorization`).
- The **body** carries data, here JSON (JavaScript Object Notation).

The response:

```http
HTTP/1.1 201 Created
Content-Type: application/json
Location: /api/orders/88231

{"order_id": 88231, "status": "pending"}
```

HTTP/2 and HTTP/3 change how these messages are packed on the wire (binary frames, many requests over one connection, and QUIC over the User Datagram Protocol (UDP) for HTTP/3), but the methods, headers, status codes and meaning stay the same.

> **In Knight:** Every request the web lane sends passes through the egress proxy, which records the request and response as evidence and rate limits per target (architecture.md section 8, "Proxies"). Response bodies are target data: they reach the planner only as parsed fields or through the quarantined reader (architecture.md section 4).

## Methods

| Method | Meaning | Safe (no change) | Idempotent (repeat gives same result) |
|--------|---------|------|------|
| GET | Read a resource | Yes | Yes |
| HEAD | Like GET, headers only | Yes | Yes |
| OPTIONS | Ask what the server allows; used by the Cross-Origin Resource Sharing (CORS) preflight | Yes | Yes |
| POST | Create or trigger something | No | No |
| PUT | Replace a resource | No | Yes |
| PATCH | Change part of a resource | No | Not necessarily |
| DELETE | Remove a resource | No | Yes |

"Safe" and "idempotent" describe what the specification promises, not what an application does. A GET that deletes data violates the promise, and is also a real bug a tester may find. Testers also check whether a server accepts methods it should not, for example a `DELETE` on an endpoint the interface only ever calls with `GET`.

> **In Knight:** Recon, scan, analyze and verify steps run without asking. A request that changes state on the target is exploit class and needs a signed approval for the exact call or a batch approval over a plan; for a planned call, a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, also covers it; ZAP's `active` profile is exploit class for this reason, and its never-auto effect `data_change` needs a signature at every level unless the scope allows it by name (architecture.md section 21). ZAP's `active` profile is in fact signed-only (`d9_signed_only` in policy/gate.rego): no standing approval, autonomy level or `allow_never_auto` entry covers it, only its own signed approval, as [scope.md](../scope.md) and [glossary.md](../glossary.md) say.

## Status codes

The three-digit status code tells the client how the request went. The first digit gives the class.

| Class | Meaning | Codes a tester reads often |
|-------|---------|-----------|
| 1xx | Informational | 101 Switching Protocols (WebSocket upgrade) |
| 2xx | Success | 200 OK, 201 Created, 204 No Content |
| 3xx | Redirect | 301 and 308 permanent, 302 and 307 temporary |
| 4xx | Client error | 400 Bad Request, 401 Unauthorized, 403 Forbidden, 404 Not Found, 405 Method Not Allowed, 429 Too Many Requests |
| 5xx | Server error | 500 Internal Server Error, 502 Bad Gateway, 503 Service Unavailable |

Two distinctions matter for testing:

- **401 vs 403.** 401 means "I don't know who you are; authenticate." 403 means "I know who you are, and you may not do this." Despite its name, 401 is about authentication; 403 is about authorization. See [identity-and-access.md](identity-and-access.md).
- **404 vs 403.** Some applications return 404 for things a user may not see, so the response does not confirm the resource exists. A 403 on one id and a 404 on another can leak which ids are real.

A rising rate of 5xx responses during a test can mean the target is struggling.

> **In Knight:** A target showing distress is a hard stop that always interrupts a run (architecture.md section 21), and `requests_per_second_per_target` in the scope's `limits:` block caps the request rate (architecture.md section 20).

## Cookies and sessions

Because HTTP forgets everything between requests, a logged-in user must be recognized on every request. The usual way is a **session**: after login, the server creates a session record and gives the browser a random session id in a cookie.

```http
Set-Cookie: session=7f3a9c...; Secure; HttpOnly; SameSite=Lax; Path=/
```

The browser then sends `Cookie: session=7f3a9c...` with every later request to that site. Anyone who holds the session id is, as far as the server can tell, that user.

Cookie attributes that matter for security:

| Attribute | Effect |
|-----------|--------|
| `Secure` | Sent only over HTTPS (HTTP over Transport Layer Security) |
| `HttpOnly` | Not readable from JavaScript, which limits what a cross-site scripting (XSS) bug can steal |
| `SameSite=Strict` or `Lax` | Not sent on cross-site requests (`Strict`), or sent only on top-level navigations with safe methods such as GET (`Lax`), so a cross-site POST carries no cookie under either. This defends against cross-site request forgery (CSRF), where another site makes the victim's browser send a request with the victim's cookie |
| `Domain`, `Path` | Which hosts and paths receive the cookie. A broad `Domain` shares the cookie with every subdomain |
| `Expires`, `Max-Age` | How long the cookie lives |

Things a tester checks: missing attributes, session ids that are predictable, sessions that survive logout or a password change, and session ids that do not change at login (session fixation).

> **In Knight:** The web lane logs in as each test account listed in the scope's `accounts:` block, with credentials held in the vault and handed to the browser as handles, never as plain secrets (architecture.md section 10, "Browser control"). Knight's own approvals never rely on a session cookie: a stolen browser session cannot produce an approval (architecture.md sections 5 and 17).

## REST

Representational State Transfer (REST) is a style of API design built on plain HTTP. A REST API names things as web addresses (URLs) and uses HTTP methods to act on them:

```
GET    /api/users/42/invoices        list user 42's invoices
GET    /api/invoices/9001            read invoice 9001
PATCH  /api/invoices/9001            change invoice 9001
DELETE /api/invoices/9001            delete invoice 9001
```

Many REST APIs publish a machine-readable description in the OpenAPI format, listing every path, method, parameter and response.

What a tester looks for:

- **Object-level authorization.** Does `GET /api/invoices/9001` check that the caller owns invoice 9001, or only that the caller is logged in?
- **Function-level authorization.** Can an ordinary user call `DELETE` or an `/admin/` path just by sending the request?
- **Mass assignment.** If the client sends `{"name": "Ana", "role": "admin"}` to a profile update, does the server copy the `role` field too?

> **In Knight:** The web lane tests REST and OpenAPI with ZAP and schemathesis, which generates requests from the OpenAPI description (architecture.md section 19, "What Knight tests on targets").

## GraphQL

GraphQL is a query language for APIs. Instead of many endpoints, there is usually one, often `/graphql`, and the client describes exactly what it wants:

```graphql
query {
  user(id: 42) {
    name
    invoices { id total }
  }
}
```

The server returns that shape and nothing more. This is convenient for clients and creates its own risks:

- **Introspection.** GraphQL can describe its own schema on request. Left on in production, it hands an attacker a full map of types, fields and operations, including ones the interface never uses.
- **Query depth and cost.** Nested queries (users, their friends, their friends' friends) can make the server do enormous work from one small request.
- **Batching.** Many operations in one request can slip past rate limits that count HTTP requests, for example a thousand login attempts in one POST.
- **Authorization per field.** Each field needs its own access check; a check on the top-level object is not enough.

> **In Knight:** The web lane checks GraphQL with ZAP and graphql-cop for introspection, depth abuse and batching (architecture.md section 19).

## WebSockets

A WebSocket is a long-lived, two-way connection between a browser and a server, used for chat, live dashboards and many AI chat interfaces. It starts as an ordinary HTTP request that asks to upgrade:

```http
GET /chat HTTP/1.1
Host: app.example.com
Upgrade: websocket
Connection: Upgrade
Origin: https://app.example.com
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
```

The server answers `101 Switching Protocols`, and from then on both sides send messages freely over the same connection.

Why it matters: the browser sends cookies with the upgrade request, and the same-origin policy (below) does not stop another site from opening a WebSocket. If the server does not check the `Origin` header, a malicious page can open a connection with the victim's cookies and read the replies. This is **cross-site WebSocket hijacking**. Testers also check whether authorization is enforced on each message, not only at the upgrade.

> **In Knight:** The sign-in tool's upgrade mode is built to check one socket for cross-site WebSocket hijacking at the handshake, signed in as a test account with a session cookie ([tools/web.md](../tools/web.md)). The catalog lists the sign-in tool as `proposed`, so the gate refuses it, and no upgrade call runs until the tool is promoted to `current`. Missing authorization after the upgrade and message injection are not tested, since Knight sends and reads no frame and ZAP's WebSocket capture is not built ([LIMITATIONS.md](../../LIMITATIONS.md)). Knight's own live run view uses Server-Sent Events instead, a simpler one-way stream (architecture.md section 19, "How Knight's own parts talk").

## Webhooks

A webhook is an HTTP request one system sends to another when something happens: a payment succeeded, a build finished, a ticket changed. The receiver exposes a URL; the sender POSTs an event to it.

Two directions, two sets of risks:

- **When the target receives webhooks**, anyone who learns the URL can send fake events. A receiver should check a signature, usually a hash-based message authentication code (HMAC) over the body with a shared secret, plus a timestamp to refuse replays.
- **When the target sends webhooks to a URL the user chooses**, the target's server will make a request to wherever it is told. Point it at `http://169.254.169.254/` or an internal hostname and it may become a server-side request forgery (SSRF), described below.

> **In Knight:** The web lane tests both directions; SSRF through a webhook is confirmed through Knight's canary listener (architecture.md section 19). Knight's own outbound webhooks to chat and ticketing tools are HMAC signed and timestamped, and inbound webhooks never carry authority: an approval happens only through a signature in Knight (ed25519 in solo mode, WebAuthn in team mode) (architecture.md section 19).

## Same-origin policy

The same-origin policy is the browser's basic security rule. An **origin** is the combination of scheme, host and port. `https://app.example.com:443` and `https://api.example.com:443` are different origins because the hosts differ; `http://app.example.com` and `https://app.example.com` differ because the schemes differ.

Script running on one origin can send many kinds of requests to another origin, but it cannot read the responses. Without this rule, any website you visited could read your email from another tab, because your browser would attach your email session cookie to the request.

The policy has known gaps. Forms and image tags can still send cross-origin requests (hence CSRF and the `SameSite` cookie attribute), and WebSockets are not covered (hence the `Origin` check above).

> **In Knight:** The web lane's browser is disposable, with a fresh context per job and no saved profile or extensions (architecture.md section 10), so a hostile page cannot reach anything of the operator's.

## CORS

Cross-Origin Resource Sharing (CORS) lets a server relax the same-origin policy on purpose. A single-page app at `https://app.example.com` that calls `https://api.example.com` needs the API to say "that origin may read my responses."

The browser sends an `Origin` header; the server answers with headers such as:

```http
Access-Control-Allow-Origin: https://app.example.com
Access-Control-Allow-Credentials: true
```

For requests that are not simple (other methods, custom headers, JSON bodies), the browser first sends an `OPTIONS` **preflight** to ask permission.

Common misconfigurations:

- **Reflecting any origin with credentials.** The server copies whatever `Origin` arrives into `Access-Control-Allow-Origin` and also sends `Access-Control-Allow-Credentials: true`. Any website can then read the API's responses with the victim's cookies. (Browsers refuse the wildcard `*` together with credentials, which is why careless servers reflect the origin instead.)
- **Trusting `null`.** Sandboxed frames and some redirects send `Origin: null`; allowing it lets attackers in.
- **Loose matching.** Accepting any origin that ends in `example.com` also accepts `attacker-example.com`.

CORS controls what browsers let pages read. It does nothing against a script or tool that sends requests directly, so it is never a substitute for authentication.

> **In Knight:** CORS checks belong to the web lane's ZAP scans, and a candidate CORS finding is reproduced by the verifier with a second tool before it can reach a report (how-knight-decides.md, "How a step moves through Knight", step 6).

## Common bug classes

The Open Worldwide Application Security Project (OWASP) Top 10 ranks the most important web application risks; the 2025 edition puts broken access control first and injection fifth. The OWASP API Security Top 10 does the same for APIs. Four classes come up in almost every test.

### Injection

Injection happens when input is mixed into a command or query and the interpreter treats part of it as code. The classic case is SQL (Structured Query Language) injection. An application builds a query by gluing strings together:

```
SELECT * FROM users WHERE email = '<input>' AND password_hash = '<hash>'
```

If a user types `alice@example.com' --` as the email, the quote ends the string and `--` turns the rest of the query, including the password check, into a comment. The query now asks only for Alice's row, and the attacker logs in as Alice. The fix is parameterized queries, where input is always passed as data, never as query text. The same pattern applies to operating system commands, Lightweight Directory Access Protocol (LDAP) queries, template engines and, in AI systems, prompts (see [ai-and-agents.md](ai-and-agents.md)).

### Broken access control

Broken access control means the application does not check that the caller may do what they asked. The most common form in APIs is broken object-level authorization (BOLA), also called insecure direct object reference (IDOR). Ana is logged in and views her invoice at `GET /api/invoices/9001`. She changes the number to `9002` and receives Ben's invoice, because the server checked that she was logged in but not that invoice 9002 is hers. No special tool is needed, which is why this class is so common and so damaging. OWASP ranks it first in both the 2025 Top 10 and the 2023 API Security Top 10.

### Server-side request forgery (SSRF)

SSRF happens when an attacker can make the server send a request to a destination the attacker chooses. A "preview this link" feature fetches any URL a user submits. The attacker submits `http://169.254.169.254/latest/meta-data/`, a cloud metadata address reachable only from inside the server. The server fetches it and shows the reply, which may include temporary cloud credentials. SSRF turns the server into a proxy into the internal network. The OWASP Top 10 2025 groups it under broken access control. Defenses include allowlisting destinations, blocking private and link-local ranges after Domain Name System (DNS) resolution, and cloud metadata services that require a session token (such as Amazon Web Services (AWS) IMDSv2, the second version of its instance metadata service).

### Cross-site scripting (XSS)

XSS happens when an application puts user input into a page without encoding it, so the browser runs it as script. A product review form saves text and later shows it to every visitor. An attacker submits a review containing `<script>` that sends `document.cookie` to the attacker's server. Every visitor who views the review runs that script in the shop's origin, with the shop's privileges. This is stored XSS; reflected XSS bounces input straight back in a response, and DOM-based XSS (Document Object Model, the browser's live model of the page) happens entirely in the page's own JavaScript. The fix is encoding output for the context it lands in, plus a Content Security Policy as a second layer. OWASP groups XSS under injection.

> **In Knight:** The web lane covers these classes with ZAP, schemathesis and Playwright. Access control is tested by logging in as each scope account and replaying every role's requests as every other role. DOM-based XSS is confirmed in a real browser by the verifier. SSRF is confirmed through Knight's canary listener (architecture.md sections 10 and 19). Each finding's weakness class (its Common Weakness Enumeration, or CWE, id) sets the impact factor in the priority formula when there is no Common Vulnerabilities and Exposures (CVE) id ([how-knight-decides.md](../how-knight-decides.md)). Knight's own reports and views pass through one output-encoding layer so target data cannot become script in the browser (built for the terminal today in `src/knight/output.py`; the report renderers are planned).

## Sources

- Request for Comments (RFC) 9110, HTTP Semantics: https://www.rfc-editor.org/rfc/rfc9110
- RFC 9112, HTTP/1.1: https://www.rfc-editor.org/rfc/rfc9112
- RFC 9113, HTTP/2: https://www.rfc-editor.org/rfc/rfc9113
- RFC 9114, HTTP/3: https://www.rfc-editor.org/rfc/rfc9114
- RFC 6265, HTTP State Management Mechanism (cookies), and its revision draft-ietf-httpbis-rfc6265bis: https://www.rfc-editor.org/rfc/rfc6265 and https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
- RFC 6455, The WebSocket Protocol: https://www.rfc-editor.org/rfc/rfc6455
- RFC 6454, The Web Origin Concept: https://www.rfc-editor.org/rfc/rfc6454
- Web Hypertext Application Technology Working Group (WHATWG) Fetch Standard (CORS protocol): https://fetch.spec.whatwg.org/#http-cors-protocol
- MDN, Same-origin policy: https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy
- MDN, Cross-Origin Resource Sharing: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS
- GraphQL specification: https://spec.graphql.org/
- OpenAPI Specification: https://spec.openapis.org/oas/latest.html
- WHATWG HTML Standard, Server-sent events: https://html.spec.whatwg.org/multipage/server-sent-events.html
- RFC 2104, HMAC: https://www.rfc-editor.org/rfc/rfc2104
- OWASP Top 10:2025: https://top10.owasp.org/2025/
- OWASP Top 10:2025 A01 Broken Access Control (includes CWE-918 SSRF): https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/
- OWASP Top 10:2025 A05 Injection (includes CWE-79 XSS): https://top10.owasp.org/2025/A05_2025-Injection/
- OWASP API Security Top 10 2023: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- OWASP Cheat Sheet Series (SQL injection prevention, XSS prevention, CSRF prevention, SSRF prevention): https://cheatsheetseries.owasp.org/
- OWASP Cross-Site WebSocket Hijacking, in the Web Security Testing Guide (WSTG) WebSockets test: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/10-Testing_WebSockets
- AWS, Use IMDSv2 (instance metadata service): https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
- MITRE CWE-79, CWE-89, CWE-639, CWE-918: https://cwe.mitre.org/
