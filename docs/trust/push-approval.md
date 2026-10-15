# Push approval through the organization's identity provider

Status: on hold, owner decision on 2026-10-15 in [decision 0015](../decisions/0015-pluggable-signers.md) item 8. Not in the build order. Reason: the vendor check below found no CIBA support in Microsoft Entra ID or Duo, CIBA in Okta only through a custom app built on the Okta Devices SDK, and no provider that confirmed binding its signed token to one exact approval. The findings and the design are kept here for when that changes.

Acronyms: identity provider (IdP), OpenID Connect (OIDC), Client Initiated Backchannel Authentication (CIBA), JSON Web Token (JWT), JavaScript Object Notation (JSON), JSON Web Key Set (JWKS), application programming interface (API), multi-factor authentication (MFA), Cybersecurity and Infrastructure Security Agency (CISA), National Institute of Standards and Technology (NIST), software development kit (SDK), identity token (ID token), Hypertext Transfer Protocol Secure (HTTPS), Secure Hash Algorithm 256 (SHA-256).

## What it is

Knight asks the organization's identity provider to send a push to the approver's phone. The phone shows what is being approved, the approver taps approve, and the IdP tells Knight the answer. The approver never touches the machine running Knight.

The open standard for this is OIDC CIBA (Client Initiated Backchannel Authentication), approved by the OpenID Foundation in 2021. Knight sends the request with a `binding_message` that carries a short form of the approval, and receives a signed ID token when the person approves.

## Who uses it

Most enterprises use push for sign-in already. Support for the CIBA flow Knight needs is uneven, so each IdP is listed with what was found:

| IdP | What was found on 2026-10-15 |
|-----|------------------------------|
| Keycloak | Supports CIBA. An administrator sets a CIBA policy per realm, and the push itself goes through an authentication channel provider, a plug-in point Keycloak leaves to the deployment. Knight's team mode already plans Keycloak. |
| Okta | Supports CIBA with a custom authenticator built on the Okta Devices SDK; the guide does not offer stock Okta Verify for it. `poll` is the only delivery mode, and `binding_message` is shown on the device. |
| Auth0 | Supports CIBA with Auth0 Guardian push on Enterprise plans; `binding_message` is required, up to 64 characters. |
| Duo | No CIBA found. The Duo Auth API sends a push with `pushinfo` key and value pairs that Duo Mobile displays, and Verified Duo Push makes the person type a code. Its answer is a plain HTTPS response with no signed token Knight can keep. A Duo path would sit behind Keycloak or another IdP that speaks CIBA. Unverified beyond the public docs. |
| Microsoft Entra ID | No CIBA support found in Microsoft's documentation. Microsoft Authenticator enforces number matching on every push since May 2023. An Entra path would sit behind Keycloak federation. Unverified beyond the public docs. |

## How Knight would verify it, if taken off hold

Knight checks the IdP's ID token offline against the IdP's signing keys (JWKS), fetched and pinned when the IdP is enrolled: issuer, audience, expiry, the approver's subject, and a claim that ties the token to this request. Knight records the token and the request ID in the audit chain. The binding message is short (Auth0 allows 64 characters from a small character set), so it carries a brief summary and the first characters of the approval's SHA-256 for the person to compare, and the request binds the full hash where the IdP accepts extra request data. Which IdPs return that binding inside the signed token is unverified, so each IdP path needs a test showing a token issued for one approval cannot be used for another before it ships. What the IdP checked on the phone is the IdP's word: Knight cannot see it.

## Phishing resistant

No, even with number matching. NIST SP 800-63B-4 says authenticators that involve manual entry of an output, such as out-of-band and one-time code authenticators, shall not be considered phishing resistant. CISA ranks push with number matching as an interim step for organizations that cannot yet use phishing-resistant MFA. So even off hold it could not meet the enterprise default for exploit approvals; see [decision 0015](../decisions/0015-pluggable-signers.md).

## Modes and default

None while on hold. The design, if it is taken off hold: solo mode never (it sends data off the machine); team and enterprise off until an administrator turns it on; number matching (or a typed code) and the approval summary required in every push; never the only approval for exploit, capture or never-auto work in enterprise mode.

## What leaves the machine

The approver's identity hint, the binding message (a short summary of the approval and its hash), and Knight's client credentials for the IdP. The IdP and the phone vendor's push service see the summary. The scope, targets and evidence do not leave.

## What it stops, and what it does not

- It lets an approver approve from a phone, away from the machine running Knight.
- It uses the organization's own account controls: removing someone in the IdP removes their ability to approve.
- It does not stop an approver who taps approve without reading. MFA fatigue (repeated pushes until someone gives in) is the known attack, which is why number matching and a visible summary are required.
- It shifts trust to the IdP. A compromised IdP can approve anything Knight lets push approve.
- It needs the IdP to be reachable.

## Sources

Checked 2026-10-15.

- OpenID Connect Client-Initiated Backchannel Authentication Flow, Core 1.0: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html
- Keycloak Server Administration Guide (CIBA policy, authentication channel provider): https://www.keycloak.org/docs/latest/server_admin/index.html
- Okta, "Transactional verification using CIBA": https://developer.okta.com/docs/guides/configure-ciba/main/
- Auth0, "Mobile Push Notifications with CIBA": https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow/mobile-push-notifications-with-ciba
- Duo Auth API (`pushinfo`): https://duo.com/docs/authapi ; Duo OIDC Auth API (redirect flow, no CIBA described): https://duo.com/docs/oauthapi
- Microsoft, number matching in Authenticator push notifications: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match
- CISA, "Implementing Number Matching in MFA Applications", October 2022.
- NIST SP 800-63B-4, August 2025, phishing resistance.
