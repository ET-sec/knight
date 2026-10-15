# Smart cards (PIV and CAC)

Status: not planned (considered). Owner decision on 2026-10-15, recorded in [decision 0015](../decisions/0015-pluggable-signers.md).

Acronyms: Personal Identity Verification (PIV), Common Access Card (CAC), Federal Information Processing Standards (FIPS), National Institute of Standards and Technology (NIST), Public-Key Cryptography Standards (PKCS), Fast Identity Online 2 (FIDO2), Web Authentication (WebAuthn), Cybersecurity and Infrastructure Security Agency (CISA), Office of Management and Budget (OMB), multi-factor authentication (MFA), personal identification number (PIN).

## What it is

A PIV card is the United States federal government's identity card, defined by FIPS 201-3 with its card interface in NIST SP 800-73. The Department of Defense CAC follows the same model. The card carries a digital signature key that is generated on the card, never exported, and needs the PIN for every signature (the "PIN always" rule in SP 800-73). YubiKeys also carry a PIV application.

## Why it is not planned

The owner decided not to build a card reader path. FIDO2 security keys used as device-bound passkeys already give phishing-resistant, hardware-bound approval, and Knight verifies them today. CISA and OMB M-22-09 name WebAuthn beside PIV as phishing resistant, and M-22-09 lets agencies use FIDO2 and WebAuthn authenticators where PIV is not supported. A smart card path would add a PKCS #11 or operating system smart card dependency, certificate chain handling and revocation checks for one more way to reach the same assurance.

## Phishing resistant

Yes. CISA names smart cards tied to a public key infrastructure as phishing resistant, and OMB M-22-09 names PIV. This would have been a phishing-resistant method; it is left out for the reason above.

## What would bring it back

A client or user who must use PIV or CAC and cannot use a FIDO2 security key, for example because their rules ban any other hardware token. The design would follow the plug-in shape in [decision 0015](../decisions/0015-pluggable-signers.md): PKCS #11 through OpenSC, the digital signature key, and the certificate chain checked against the client's own roots.

## Sources

Checked 2026-10-15.

- NIST FIPS 201-3, Personal Identity Verification of Federal Employees and Contractors: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.201-3.pdf
- NIST SP 800-73 part 1, Interfaces for Personal Identity Verification: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt1-5.pdf
- NISTIR 7863, Cardholder Authentication for the PIV Digital Signature Key ("PIN always"): https://nvlpubs.nist.gov/nistpubs/ir/2015/nist.ir.7863.pdf
- Yubico, YubiKey and PIV: https://developers.yubico.com/PIV/Introduction/YubiKey_and_PIV.html
- CISA, "Implementing Phishing-Resistant MFA", October 2022; OMB M-22-09, January 2022.
