# Keys held by the Trusted Platform Module

Status: planned, second in the build order of [decision 0015](../decisions/0015-pluggable-signers.md) (accepted). Nothing on this page is built.

Acronyms: Trusted Platform Module (TPM), Trusted Computing Group (TCG), Cryptography API: Next Generation (CNG), key storage provider (KSP), Public-Key Cryptography Standards (PKCS), Elliptic Curve Digital Signature Algorithm (ECDSA), RSA (Rivest, Shamir and Adleman, the algorithm's authors), multi-factor authentication (MFA), Cybersecurity and Infrastructure Security Agency (CISA), National Institute of Standards and Technology (NIST), Fast Identity Online (FIDO), Web Authentication (WebAuthn), personal identification number (PIN), elliptic curve cryptography (ECC), personal computer (PC).

## What it is

Most laptops and desktops sold in the last several years carry a TPM 2.0, a chip that can create a key and sign with it without ever letting the private key out. Knight would create an approval key inside the TPM and ask the TPM to sign each document hash, gated by a PIN or the operating system's sign-in.

- **Windows:** the Microsoft Platform Crypto Provider, a CNG key storage provider backed by the TPM.
- **Linux:** `tpm2-tools`, or `tpm2-pkcs11`, which exposes the TPM as a PKCS #11 token and supports RSA 2048 and ECDSA P-256 keys.

The TCG PC Client profile makes RSA 2048 and ECC P-256 mandatory for a TPM 2.0 in a PC.

## Who uses it

Windows shops that bind keys to managed laptops, Linux fleets that seal secrets to a machine, and anyone who wants a device-bound key without buying a security key.

## How Knight would verify it

Offline, against the public key recorded in the signed scope at enrollment, with the `cryptography` library. If the TPM offers key attestation (Windows documents it for RSA keys), enrollment records the attestation and the chain to the TPM maker's root, under the same rules as passkey attestation.

## Phishing resistant

No by default. The key cannot be copied off the chip, which meets the non-exportable part of NIST's highest level. Phishing resistance is a separate property, of the protocol around the key. Neither CISA, the Office of Management and Budget nor NIST names a raw TPM signing key as phishing resistant, and any program running as the operator can ask the TPM to sign whatever it chooses once the PIN is entered. Windows Hello already uses the same chip as a FIDO platform authenticator, and Knight reaches that today through [passkeys](passkeys.md), which is the phishing-resistant way to use a TPM with Knight.

## Modes and default

| Mode | Default |
|------|---------|
| Solo | Optional |
| Team | Optional; the team may require it |
| Enterprise | Optional; does not satisfy the phishing-resistant rule by itself |

## What leaves the machine

Nothing. The key stays in the chip.

## What it stops, and what it does not

- It stops copying the key: a stolen backup or disk image has no usable key.
- It ties approvals to one machine.
- It does not prove a person approved unless the PIN or sign-in check is set, and even then any program running as the operator after that check can ask for a signature.
- A lost or replaced machine loses the key. As with passkeys, there is no recovery code ([decision 0008](../decisions/0008-no-master-override.md)).

## Key strength

RSA at least 2048 bits with exponent 65537, or ECDSA on P-256. TPMs that only offer RSA 1024 are refused.

## Sources

Checked 2026-10-15.

- TCG PC Client Platform TPM Profile Specification for TPM 2.0 (mandatory algorithms): https://trustedcomputinggroup.org/wp-content/uploads/PC-Client-Specific-Platform-TPM-Profile-for-TPM-2p0-Version-1p06_pub.pdf
- Microsoft, CNG key storage providers: https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers
- Microsoft, TPM key attestation: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation
- tpm2-software, tpm2-pkcs11: https://github.com/tpm2-software/tpm2-pkcs11
- NIST SP 800-63B-4, August 2025, phishing resistance and AAL3.
