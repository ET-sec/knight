# Who the operator is: sign-in for team and enterprise mode

Status: design. Team and enterprise mode are Track B ([decision 0011](../decisions/0011-editions-one-package-three-modes.md)); nothing on this page is built. The full design is in [team-mode.md](../team-mode.md) and [decision 0012](../decisions/0012-team-queue-and-runner-transport.md).

Acronyms: single sign-on (SSO), identity provider (IdP), OpenID Connect (OIDC), Security Assertion Markup Language (SAML), System for Cross-domain Identity Management (SCIM), mutual Transport Layer Security (mTLS), Secure Production Identity Framework for Everyone (SPIFFE), SPIFFE Runtime Environment (SPIRE), Web Authentication (WebAuthn), multi-factor authentication (MFA).

## What it is

Signing in answers who is asking. Approving answers who agreed to this exact step. Knight keeps the two apart: a session never approves anything on its own.

| Mode | People | Machines |
|------|--------|----------|
| Solo | One operator on one machine, no sign-in; the key file and passkey identify the approver | One machine |
| Team | Keycloak, with passkey sign-in and roles (`knight-operator`, `knight-approver`, `knight-auditor`, `knight-viewer`, `knight-policy-admin`) | Every runner and lane run gets a short-lived certificate from SPIRE, and every hop is TLS 1.3 with both sides authenticated (mTLS) |
| Enterprise | The same, with Keycloak federated to the organization's own IdP (Okta, Microsoft Entra ID and others) over OIDC; SAML through the IdP's OIDC bridge | The same, deployed with replicas |

## Phishing resistant

Depends on what the organization's IdP requires at sign-in. Knight recommends passkeys for sign-in, and an approval always needs its own signature from an approval signer, so a phished session alone cannot approve exploit work.

## What leaves the machine

In team and enterprise mode, sign-in goes to the organization's own IdP, as any company app does. Nothing goes to Knight's authors.

## What it stops, and what it does not

- Removing someone in the IdP (with SCIM provisioning) removes their Knight access within minutes.
- Short sessions, and a WebAuthn signature over the approval payload for every approval ([team-mode.md](../team-mode.md#human-identity)).
- It does not decide what someone may approve. The signed scope's approver list and the gate do that.

## Sources

- [team-mode.md](../team-mode.md), [decision 0011](../decisions/0011-editions-one-package-three-modes.md) and [decision 0012](../decisions/0012-team-queue-and-runner-transport.md), with their own sources.
