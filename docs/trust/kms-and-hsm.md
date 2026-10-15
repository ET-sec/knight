# Key services and hardware security modules

Status: planned, first in the build order of [decision 0015](../decisions/0015-pluggable-signers.md) (accepted). Nothing on this page is built.

Acronyms: Open Source Security Foundation (OpenSSF), key management service (KMS), hardware security module (HSM), Amazon Web Services (AWS), identity and access management (IAM), application programming interface (API), Elliptic Curve Digital Signature Algorithm (ECDSA), Edwards-curve Digital Signature Algorithm (EdDSA), RSA (Rivest, Shamir and Adleman, the algorithm's authors), Public-Key Cryptography Standards (PKCS), Federal Information Processing Standards (FIPS), Business Source License (BSL), Mozilla Public License (MPL), multi-factor authentication (MFA), Organization for the Advancement of Structured Information Standards (OASIS), identifier (ID), Secure Hash Algorithm 256 (SHA-256).

## What it is

A service holds the private key inside managed hardware and signs on request. Knight sends the hash of the document, the service checks that the caller is allowed to use the key, signs, and returns the signature. The key never leaves the service. The options Knight plans to support:

| Service | Signing key types that fit Knight | Notes |
|---------|-----------------------------------|-------|
| HashiCorp Vault Transit and OpenBao Transit, through one `transit` signer | `ed25519`, `ecdsa-p256`, `rsa-2048` and larger | For ECDSA and RSA keys the `sign` endpoint takes the hash with `prehashed=true`. For Ed25519 keys Knight sends the 32-byte document hash as the message with `prehashed=false`, because `prehashed=true` on Ed25519 means Ed25519ph, a Vault Enterprise feature that Knight's verifier does not accept. The endpoint returns `vault:v1:<signature>`. Vault moved to the BSL 1.1 in August 2023; OpenBao is the MPL 2.0 fork, stewarded by the Open Source Security Foundation (OpenSSF) under the Linux Foundation, and keeps the same Transit API, so continuous integration tests the one signer against both images. OpenBao users include NVIDIA, SAP's ApeiroRA, Broadcom (VMware Cloud Foundation 9.0 vSphere Supervisor's Secret Store service), GitLab (its native secrets manager) and Fermilab. Managed keys backed by an HSM are a Vault Enterprise feature. |
| AWS KMS | `ECC_NIST_P256` (ECDSA with SHA-256), RSA 2048 and larger, `ECC_NIST_EDWARDS25519` | For ECDSA and RSA keys `Sign` takes the digest with `MessageType: DIGEST`. For Ed25519 keys Knight sends the 32-byte document hash as the message with `MessageType: RAW` and `ED25519_SHA_512`, because `DIGEST` on an Ed25519 key selects `ED25519_PH_SHA_512` (Ed25519ph), which the `cryptography` library Knight verifies with cannot check. Every call is recorded in AWS CloudTrail. AWS states its KMS HSMs hold a FIPS 140-3 Security Level 3 certificate. |
| Azure Key Vault Managed HSM | `EC-HSM` P-256 with `ES256`, `RSA-HSM` | The sign operation is "sign hash" only, so Knight hashes locally. Microsoft states new keys are created on FIPS 140-3 Level 3 HSMs. |
| Google Cloud KMS | `EC_SIGN_P256_SHA256`, `RSA_SIGN_PKCS1_2048_SHA256` and larger | P-256 and RSA keys can use the `HSM` protection level. `EC_SIGN_ED25519` exists at the `SOFTWARE` level only. |
| Any PKCS #11 HSM (Thales Luna, Entrust nShield, YubiHSM 2 and others) | Whatever the module offers; Knight accepts P-256, RSA 2048 and larger with exponent 65537, and Ed25519 | PKCS #11 is the OASIS standard interface to HSMs and smart cards; version 3.1 was published in July 2023. Product support for each algorithm is the vendor's to state and is unverified here. |

## Who uses it

Companies that already keep signing keys in a cloud KMS or an HSM, and teams that run Knight on shared machines where no single laptop should hold the organization's key.

## How Knight would verify it

Offline. Knight records the key's public key in the signed scope when the key is enrolled, and checks each returned signature against it with the `cryptography` library, the same way it checks the key file today. The service's own answer is never trusted on its own. The signer records the key ID, the service, the key version and the request ID in the audit chain, so the service's own log (for example CloudTrail) can be matched against Knight's.

## Phishing resistant

No, and it is not multi-factor authentication. A key service proves that a caller with permission to use the key asked for a signature. That caller can be a script, a server or a stolen token. It never shows that a person approved anything, so it never counts as the human factor.

## Modes and default

| Mode | Default |
|------|---------|
| Solo | Not offered. It would send data off the machine. |
| Team | Off; an administrator turns it on |
| Enterprise | Off; an administrator turns it on |

Best use: the organization's scope-signing key and the control plane's keys. For exploit and capture approvals it is paired with a human factor (a passkey), because the key service alone does not prove a person approved.

## What leaves the machine

The SHA-256 hash of the document being signed, the key ID, and the caller's credentials for the service. The service logs the call. The document itself does not leave.

## What it stops, and what it does not

- It stops theft of the key itself: there is no file to copy.
- It gives access rules the organization already manages (IAM policies, Vault policies) and a second log of every signature.
- It does not stop anyone who holds credentials allowed to call `Sign`. Stolen cloud credentials sign as well as real ones.
- It does not prove a person was present.
- It depends on the service being reachable. If it is down, nothing that needs it can be signed, and Knight refuses with the reason.

## Key strength

RSA at least 2048 bits with exponent 65537, ECDSA on P-256, and Ed25519 with small-order public keys refused, the same floor as passkeys. A key whose type or size falls outside this is refused at enrollment, with the reason.

## Sources

Checked 2026-10-15.

- HashiCorp, Vault Transit secrets engine and Transit API (sign endpoint, `prehashed`, key types): https://developer.hashicorp.com/vault/docs/secrets/transit and https://developer.hashicorp.com/vault/api-docs/secret/transit
- OpenBao: https://github.com/openbao/openbao and the ecosystem page https://openbao.org/ecosystem/ (Fermilab, Adfinis and others)
- TechTarget, "Nvidia adopts OpenBao, open source fork of HashiCorp's Vault": https://www.techtarget.com/it-infrastructure/news/366644831/Nvidia-adopts-OpenBao-open-source-fork-of-HashiCorps-Vault
- Broadcom TechDocs, Secret Store service with vSphere Supervisor (VCF 9.0), which uses OpenBao: https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-service-administration-and-development/9-0/using-supervisor-services/using-secret-store-service-with-vsphere-supervisor.html
- GitLab Secrets Manager, built on OpenBao: https://about.gitlab.com/gitlab-secrets-manager/
- iTWire on NVIDIA, SAP (ApeiroRA) and GitLab backing OpenBao: https://itwire.com/guest-articles/company-news/openbao-gains-enterprise-traction-as-nvidia-sap-and-gitlab-back-open-source-secrets-management
- AWS KMS key spec reference (`ECC_NIST_P256`, `ECC_NIST_EDWARDS25519`, `MessageType`): https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html
- AWS Security Blog, "AWS KMS is now FIPS 140-3 Security Level 3": https://aws.amazon.com/blogs/security/aws-kms-now-fips-140-2-level-3-what-does-this-mean-for-you/
- Microsoft, Azure Key Vault key types, algorithms and operations: https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details
- Google Cloud KMS key purposes and algorithms (protection levels per algorithm): https://docs.cloud.google.com/kms/docs/algorithms
- OASIS PKCS #11 Specification Version 3.1, July 2023: https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html
