# Sigstore keyless signing

Status: rejected for approvals, [decision 0015](../decisions/0015-pluggable-signers.md).

Acronyms: OpenID Connect (OIDC), multi-factor authentication (MFA).

## What it is

Sigstore signs with a short-lived key and a certificate from its Fulcio service that ties the key to the signer's sign-in, such as a GitHub or Google account. Every signature is recorded in Rekor, a public transparency log. Open-source projects use it to sign releases.

## Why it is rejected

Fulcio puts the signer's email address from the identity provider into the certificate, and the certificate goes into a public log, even when that address is not otherwise public. Sigstore's own privacy post says so. For Knight that would publish who approved a security test, and when, which breaks the rule that nothing about the user leaves the machine in solo mode and would expose engagements in every mode. Sigstore plans to store identities as hashes in a future log format, which would reduce but not remove what is published.

## Phishing resistant

Depends on the sign-in behind the certificate. Sigstore inherits whatever the identity provider checked.

## The only way it could fit

A private Sigstore deployment (its own Fulcio and Rekor) run by the organization, with the log kept inside the organization. That is a team or enterprise option at most, and no one has asked for it.

## Sources

Checked 2026-10-15.

- Sigstore Blog, "Privacy in Sigstore": https://blog.sigstore.dev/privacy-in-sigstore-57cac15af0d0/
- Sigstore, Rekor overview: https://docs.sigstore.dev/logging/overview/
- Sigstore, Cosign signing overview: https://docs.sigstore.dev/cosign/signing/overview/
