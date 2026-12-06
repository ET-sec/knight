# Identity and access

## What this layer is and why an attacker cares

Identity is how a system knows who is making a request, and access control is how it decides what that caller may do. The caller can be a person, a service, a build pipeline or an artificial intelligence (AI) agent. Modern systems hand most of this work to an identity provider (IdP) such as Okta, Microsoft Entra ID, Google Workspace or Keycloak, which signs users in once and vouches for them to many applications.

An attacker cares because a valid identity is the most reliable way in. A stolen session or token does not trip exploit detection, because it is not an exploit: it is the system working as designed for the wrong person. Many serious breaches involve no software vulnerability at all, only credentials, tokens or permissions that were broader than anyone realized. The identity layer is also where one mistake spreads: a single IdP misconfiguration can open every application that trusts it.

## Authentication and authorization

These two words are often confused, and the difference drives how bugs are classified.

| Property | Authentication (authn) | Authorization (authz) |
|---|---|---|
| Question | Who are you? | What may you do? |
| Evidence | Password, passkey, certificate, token | Roles, groups, ownership, policy |
| Hypertext Transfer Protocol (HTTP) failure code | 401 Unauthorized | 403 Forbidden |
| Typical bug | Login bypass, weak reset flow, token not verified | One user reads another's data, a user reaches admin functions |

A system can authenticate perfectly and still authorize badly. The broken object-level authorization example in [web-and-apis.md](web-and-apis.md), where Ana reads Ben's invoice, is an authorization failure by a correctly authenticated user.

> **In Knight:** Knight applies the same split to itself. Operators, approvers and auditors authenticate through single sign-on, and each role is authorized for different actions: an auditor can read the audit chain but not loot, and an approver can approve but not start runs (architecture.md section 5).

## Passwords and MFA

A password is a shared secret, and its weaknesses are well known: people reuse them, pick guessable ones, and type them into phishing pages. Attackers exploit this through credential stuffing (trying leaked username and password pairs on other sites), password spraying (trying a few common passwords against many accounts to avoid lockouts) and phishing.

Multi-factor authentication (MFA) requires more than one kind of evidence:

| Factor | Examples |
|--------|----------|
| Something you know | Password, personal identification number (PIN) |
| Something you have | Phone app, hardware security key, smart card |
| Something you are | Fingerprint, face |

MFA methods differ in strength:

| Method | Weakness |
|--------|----------|
| Text message (Short Message Service, SMS) or voice codes | SIM swapping (moving the victim's number to an attacker's subscriber identity module), interception, phishable |
| One-time codes from an authenticator app | Phishable: a fake login page can ask for the code and relay it in real time |
| Push approval | Push fatigue: attackers send prompts until the user taps "approve" |
| Fast Identity Online 2 (FIDO2) and WebAuthn (passkeys, hardware keys) | Phishing-resistant: the browser binds the signature to the real site's origin, so a look-alike page gets nothing usable |

Phishable MFA protects only the login. An adversary-in-the-middle proxy that sits between the user and the real site can relay a password and a one-time code and then steal the session cookie. FIDO2 and WebAuthn stop this, because the signature is bound to the real site's origin; a session stolen after login, for example by malware on the user's machine, is still a risk.

> **In Knight:** In solo mode the operator signs each approval with the signer pair, an Ed25519 key and a module lattice digital signature algorithm (ML-DSA) key, ML-DSA-65, that both sign, and can add a passkey signature from a security key, Windows Hello or Touch ID ([passkeys.md](../passkeys.md)). Team mode is designed to require a WebAuthn signature (hardware key or passkey) over the exact approval payload, with 15-minute idle sessions for approvers ([team-mode.md](../team-mode.md), "Human identity"). This is why "a stolen browser session cannot produce an approval" (architecture.md section 5).

## Sessions and tokens

After authentication, the system needs a way to recognize the caller on each later request. There are two broad approaches.

| Property | Server-side session | Self-contained token |
|---|---|---|
| What the client holds | A random id, usually in a cookie | A signed token, usually a JWT, often in an `Authorization: Bearer` header |
| Where the truth lives | A session store on the server | Inside the token, protected by its signature |
| Revocation | Delete the session record; takes effect at once | Hard; the token stays valid until it expires unless the server checks a denylist |
| Typical use | Browser apps | Application programming interfaces (APIs), mobile apps, service-to-service calls |

A **bearer token** works for whoever bears it, the way cash does. That is why tokens are kept short-lived, sent only over Transport Layer Security (TLS), and never put in web addresses (URLs), which end up in logs and browser history. Refresh tokens, which obtain new access tokens, live longer and need more protection. Sender-constrained tokens fix the bearer problem by binding the token to a key the client holds: Demonstrating Proof of Possession (DPoP) and mutual TLS are the two standard ways.

> **In Knight:** In team mode, Knight's own sessions are designed to last at most 8 hours, with refresh tokens rotated and tokens bound to the client with DPoP where the IdP supports it ([team-mode.md](../team-mode.md), "Human identity"). Lanes receive short-lived, run-scoped tokens that are useless outside their run (architecture.md section 5).

## JWT structure

A JSON Web Token (JWT, often said "jot"; JSON is JavaScript Object Notation) is a compact, signed set of claims. It has three parts, each Base64url encoded, joined by dots:

```
eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0 . eyJpc3MiOi... . SflKxwRJSMeKKF2Q...
            header                                       payload        signature
```

Decoded, the header and payload are plain JSON:

```json
{ "alg": "RS256", "typ": "JWT", "kid": "k1" }
```

```json
{
  "iss": "https://idp.example.com",
  "sub": "user-42",
  "aud": "https://api.example.com",
  "exp": 1767225600,
  "iat": 1767222000,
  "scope": "invoices:read"
}
```

| Claim | Meaning | What the receiver must check |
|-------|---------|----------|
| `iss` | Issuer: who made the token | It is an issuer this service trusts |
| `sub` | Subject: who the token is about | |
| `aud` | Audience: who the token is for | It names this service; otherwise a token for another service is being replayed here |
| `exp`, `nbf`, `iat` | Expiry, not-before, issued-at, in seconds since 1970 | The token is in date |
| `jti` | A unique id | Optional replay detection |

The signature covers the header and payload. Base64url is an encoding with no key, so anyone who holds the token can read the payload. Never put secrets in a JWT.

Common JWT bugs a tester checks:

- **Signature not verified** at all, so any edited payload is accepted.
- **`alg: none` accepted**, which declares the token unsigned.
- **Algorithm confusion.** The server expects RS256 (an RSA signature: signed with a private key, checked with a public key) but accepts HS256 (a hash-based message authentication code, HMAC, with a shared secret). An attacker signs a token with HS256 using the server's *public* key as the secret, and a naive library verifies it.
- **Weak HS256 secrets** that can be guessed offline.
- **Missing `aud` or `iss` checks**, so a token from another application or tenant works here.
- **Untrusted key lookup**, where header fields like `kid` or `jku` point the server at a key the attacker controls.

> **In Knight:** The identity lane tests JWT handling with jwt_tool (architecture.md section 10). Knight's own API server checks every token's signature, issuer, audience, expiry and role claims (architecture.md section 17, "Policy enforcement points").

## OAuth 2 and OIDC

OAuth 2.0 is a framework for **delegated authorization**: letting an application act on a user's behalf at another service without learning the user's password. "Let this calendar app read my Google Calendar" is OAuth. OpenID Connect (OIDC) is a thin layer on top of OAuth that adds **authentication**: an ID token that tells the application who the user is. "Sign in with Google" is OIDC.

The roles:

| Role | Who | Example |
|------|-----|---------|
| Resource owner | The user | Ana |
| Client | The application asking for access | A calendar app |
| Authorization server | Issues tokens after the user consents | The IdP |
| Resource server | The API that accepts the tokens | The calendar API |

**Scopes** name what the client may do (`calendar.read`). The **access token** is what the client presents to the API. With OIDC, the client also receives an **ID token**, a JWT about the user, meant for the client only and never to be sent to an API as an access token.

### Authorization code flow with PKCE

This is the recommended flow for nearly every client, including browser apps, mobile apps and command-line tools. Proof Key for Code Exchange (PKCE, said "pixie") stops a stolen authorization code from being usable by anyone else.

1. The client makes a random secret, the `code_verifier`, and hashes it with SHA-256 (Secure Hash Algorithm, 256-bit) to get the `code_challenge`.
2. The client sends the user's browser to the authorization server with its `client_id`, the `redirect_uri`, the requested `scope`, a random `state` value, and the `code_challenge`.
3. The user signs in (with MFA) and consents.
4. The authorization server redirects the browser back to the `redirect_uri` with a short-lived, one-time **authorization code** and the same `state`.
5. The client checks `state` matches, then sends the code and the original `code_verifier` to the token endpoint, server to server.
6. The authorization server hashes the verifier, checks it matches the challenge from step 2, and returns the access token (plus a refresh token and, with OIDC, an ID token).

An attacker who intercepts the code in step 4 cannot redeem it without the verifier, which never left the client.

What a tester checks: redirect uniform resource identifier (URI) validation (exact match, or does `https://app.example.com.attacker.net` slip through?), whether `state` is checked (otherwise login cross-site request forgery, or CSRF), whether PKCE is actually enforced, whether codes can be reused, which scopes a client can obtain, and whether the API checks the token's audience.

### Device authorization flow

Some devices have no browser or keyboard: smart TVs, command-line tools on remote servers. The device authorization grant, often called the device code flow, works like this:

1. The device asks the authorization server for a `device_code` and a short `user_code`.
2. The device shows: "Go to `https://idp.example.com/device` and enter `WDJB-MJHT`."
3. The user does so on their phone or laptop, signs in and consents.
4. Meanwhile the device polls the token endpoint with its `device_code` until it receives the tokens.

The risk is **device code phishing**. An attacker starts the flow themselves, then sends the victim the real IdP URL and the attacker's user code, with a pretext such as "enter this code to join the meeting." The victim signs in on the genuine IdP, with genuine MFA, and the attacker's polling device receives the victim's tokens. Organizations that do not need the flow often block it with conditional access policies.

> **In Knight:** The identity lane walks OAuth, OIDC and SAML flows step by step with the same Playwright browser profile the web lane uses; the catalog lists Playwright for the identity lane (architecture.md section 10). Testing device code phishing against real people would be automated social engineering, which is an explicit non-goal (architecture.md section 16), so Knight checks whether the flow is enabled and how it is restricted. Humans sign in to Knight itself through OIDC (architecture.md section 17).

## SAML at a high level

Security Assertion Markup Language (SAML) 2.0 is an older single sign-on standard, still common in enterprises. It uses signed Extensible Markup Language (XML) documents instead of JSON tokens.

- The **identity provider (IdP)** signs users in.
- The **service provider (SP)** is the application.
- After login, the IdP sends the user's browser back to the SP with a signed **assertion**: who the user is (`NameID`), their attributes (email, groups), who the assertion is for (`Audience`), and how long it is valid.
- The SP checks the signature and the conditions and starts a session.

SAML bugs usually come from XML processing: **signature wrapping** (the SP checks the signature on one element but reads the user identity from another, unsigned one), accepting unsigned assertions, missing audience or expiry checks, XML external entity (XXE) parsing, and comments or whitespace that make different parsers read different user names.

> **In Knight:** The identity lane covers SAML flows. In team mode, Knight itself accepts SAML only through the IdP's OIDC bridge, so its own code never parses SAML XML ([team-mode.md](../team-mode.md)).

## Directory services, briefly

Inside many organizations, Microsoft Active Directory (AD) holds users, groups and computers, and authenticates them with Kerberos and the older NT LAN Manager (NTLM) protocol. AD is a graph of who is a member of what, who can log in where and who can change which object. Attackers map that graph to find a chain of small permissions that ends at domain admin, without exploiting any software.

> **In Knight:** The identity lane uses BloodHound Community Edition (CE) to map AD relationships (architecture.md section 10), and Knight's planner reasons over its own attack graph with edges such as `authenticates_as` and `trusts` (architecture.md section 7).

## Service accounts and workload identity

Many identities belong to software. Services, scheduled jobs, build pipelines and AI agents also authenticate. Traditionally they used **service accounts** with long-lived secrets: an API key in a config file, a password in an environment variable, a cloud access key in a CI (continuous integration) setting. Those secrets get copied, committed to repositories and forgotten. They rarely have MFA and often hold broad permissions.

**Workload identity** replaces stored secrets with identity the platform proves at run time:

- Cloud platforms give a virtual machine or container an identity from its environment, and it fetches short-lived credentials from the metadata service. (This is why server-side request forgery, SSRF, to `169.254.169.254` is so damaging.)
- Workload identity federation lets an outside system exchange its own signed token for cloud credentials. A GitHub Actions job, for example, gets an OIDC token from GitHub and exchanges it for cloud credentials that last an hour, with trust pinned to one repository and branch.
- The Secure Production Identity Framework for Everyone (SPIFFE) names workloads (`spiffe://knight/lane/web`) and its reference server, SPIRE, checks each workload and issues it certificates that last minutes.
- OAuth 2.0 Token Exchange, defined in Request for Comments (RFC) 8693, lets a service trade one token for another, narrower one for a specific downstream call.

Attackers look for the old pattern (long-lived keys in code, CI variables and images) and for loose trust in the new one (a federation rule that accepts any repository, or any branch).

> **In Knight:** In solo mode, every Knight component and lane run gets a short-lived certificate from Knight's built-in certificate authority (architecture.md section 17, "Workload identity"). In team mode, each gets a SPIFFE identity with minutes-long certificates and exchanges it for a run-scoped vault token through RFC 8693 token exchange ([team-mode.md](../team-mode.md), "Workload identity"). The cicd lane looks for weak pipeline identity with zizmor, poutine and Gato-X, and the cloud-audit lane reviews cloud identity configuration read-only with Prowler (architecture.md section 10).

## Least privilege

Least privilege means every identity gets only the access it needs, for only as long as it needs it. It limits the **blast radius**: how much an attacker gains by taking over one identity.

In practice:

| Practice | Example |
|----------|---------|
| Narrow scopes and roles | A reporting service gets `invoices:read`, not `invoices:*` |
| Short lifetimes | Tokens measured in minutes or hours, not months |
| Just-in-time access | Admin rights granted for one task and removed afterward |
| Separation of duties | The person who requests a risky change is not the person who approves it |
| Audience binding | A token for one API is rejected by every other API |

Attackers measure their progress in privilege. A finding that grants read access to one user's data is serious; a path from that user to a role that can read every user's data is the story a report has to tell.

> **In Knight:** "Least privilege per lane, per run" is design principle 5 (architecture.md section 1). Each lane can call only its own tools, against only in-scope targets, with credentials that name its run (architecture.md section 5). In team mode the two-person rule stops an operator from approving their own request (architecture.md sections 5 and 23). The priority formula's `reach` factor rewards findings that sit close to a crown jewel ([how-knight-decides.md](../how-knight-decides.md)).

## Sources

- National Institute of Standards and Technology (NIST) SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management: https://pages.nist.gov/800-63-4/sp800-63b.html
- World Wide Web Consortium (W3C) Web Authentication (WebAuthn) Level 3: https://www.w3.org/TR/webauthn-3/
- FIDO Alliance, FIDO2 overview: https://fidoalliance.org/fido2/
- Cybersecurity and Infrastructure Security Agency (CISA), Implementing Phishing-Resistant MFA (fact sheet): https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf
- RFC 6749, The OAuth 2.0 Authorization Framework: https://www.rfc-editor.org/rfc/rfc6749
- RFC 6750, OAuth 2.0 Bearer Token Usage: https://www.rfc-editor.org/rfc/rfc6750
- RFC 7636, Proof Key for Code Exchange (PKCE): https://www.rfc-editor.org/rfc/rfc7636
- RFC 8628, OAuth 2.0 Device Authorization Grant: https://www.rfc-editor.org/rfc/rfc8628
- RFC 9700, Best Current Practice for OAuth 2.0 Security: https://www.rfc-editor.org/rfc/rfc9700
- The OAuth 2.1 Authorization Framework (Internet Engineering Task Force, IETF, draft): https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
- RFC 8693, OAuth 2.0 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
- RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP): https://www.rfc-editor.org/rfc/rfc9449
- RFC 8705, OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens: https://www.rfc-editor.org/rfc/rfc8705
- RFC 7519, JSON Web Token (JWT): https://www.rfc-editor.org/rfc/rfc7519
- RFC 7515, JSON Web Signature (JWS): https://www.rfc-editor.org/rfc/rfc7515
- RFC 8725, JSON Web Token Best Current Practices: https://www.rfc-editor.org/rfc/rfc8725
- OpenID Connect Core 1.0: https://openid.net/specs/openid-connect-core-1_0.html
- OASIS (Organization for the Advancement of Structured Information Standards), SAML 2.0 Technical Overview and Core specification: https://docs.oasis-open.org/security/saml/v2.0/
- Open Worldwide Application Security Project (OWASP) SAML Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html
- OWASP JSON Web Token Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html
- Microsoft, Conditional Access authentication flows (blocking device code flow): https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows
- SPIFFE concepts: https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/
- GitHub Docs, About security hardening with OpenID Connect: https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect
- NIST SP 800-207, Zero Trust Architecture: https://csrc.nist.gov/pubs/sp/800/207/final
- MITRE ATT&CK, Valid Accounts (T1078) and Steal Application Access Token (T1528): https://attack.mitre.org/techniques/T1078/ and https://attack.mitre.org/techniques/T1528/
