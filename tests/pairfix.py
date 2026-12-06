"""Signatures the tests write by hand, in the shapes a right and a wrong one take.

Each site signs its statement with the operator's signer pair and stores the format 2 document whole; each reader
checks an entry by its place against the chain's signer_pair entry. These helpers make the documents a test needs to
show both: the pair's own, one whose module lattice digital signature algorithm (ML-DSA) half is stripped, one whose
ML-DSA half comes from another pair that shares the operator's Ed25519 key, and the Ed25519 hex Knight stored before
the pair.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from knight import audit, scope, signer


def pair_signed(kind: str, statement: bytes, private: Path) -> dict[str, Any]:
    """The operator's format 2 document over `statement` as a document of `kind`."""
    return signer.sign(kind, statement, scope.private_pair(private))


def twin(private: Path) -> signer.PrivatePair:
    """A pair holding the operator's Ed25519 key beside a new ML-DSA-65 key."""
    return signer.PrivatePair(scope.private_pair(private).ed25519, signer.generate().mldsa65)


def twin_signed(kind: str, statement: bytes, private: Path) -> dict[str, Any]:
    """A format 2 document signed by `twin`: its Ed25519 half signs for the operator, its ML-DSA half does not."""
    return signer.sign(kind, statement, twin(private))


def stripped(kind: str, statement: bytes, private: Path) -> dict[str, Any]:
    """The operator's document with its ML-DSA half removed."""
    document = pair_signed(kind, statement, private)
    del document[signer.MLDSA65]
    return document


def ed25519_hex(statement: bytes, private: Path) -> str:
    """What Knight stored before the pair: the Ed25519 half's signature over the bare statement, as 128 hex digits."""
    return scope.private_pair(private).ed25519.sign(statement).hex()


def as_written(engagement: str, kind: str, statement: bytes, private: Path) -> dict[str, Any] | str:
    """What Knight stores for `statement` if it were written to the engagement's chain now: the pair's document. The
    Ed25519 hex of the history counts only before the signer_pair entry that says history true, which
    only `knight scope keygen --upgrade` writes, so a chain these tests build holds none and the hex counts nowhere in
    it. The engagement is kept in the signature so a call site reads as it did."""
    del engagement
    return pair_signed(kind, statement, private)


def place(engagement: str, private: Path, public: Path, operator: str = "op", *, history: bool = True) -> dict[str, Any]:
    """Append the engagement's signer_pair entry: by default as `knight scope keygen --upgrade` writes it after the
    history signed by Ed25519 alone (history true), and with history=False as append_signed's lead. It
    names the chain's head under the lock as the entry it follows."""
    pair = scope.private_pair(private)
    assert scope.public_pair(public) == pair.public()
    data: dict[str, Any] = {}

    def signed_for_the_head(chain: list[dict[str, Any]]) -> None:
        data.update(audit.pair_data(engagement, operator, pair, history=history, follows=audit.pair_follows(chain)))

    return audit.append(engagement, audit.SIGNER_PAIR, data, check=signed_for_the_head)


def write_twin_key(private: Path, out: Path) -> Path:
    """A private key file at `out` holding `twin(private)`, owner-only from its first byte, as scope.generate_key writes one."""
    ed_private, _, ml_private, _ = signer.pems(twin(private))
    out.touch(mode=0o600, exist_ok=False)
    out.write_bytes(ed_private + ml_private)
    return out


def scope_sig_text(document: dict[str, Any]) -> str:
    """A scope's `.sig` file as scope.sign writes it: the format 2 document as one line of compact JSON."""
    return signer.dumps(document) + "\n"


def sign_scope_file(path: Path, private: Path) -> Path:
    """The `.sig` beside the scope at `path` as scope.sign writes it, over the same canonical bytes with the same pair,
    made without sign's checks, to show that verify refuses such a scope on its own."""
    out = scope.signature_path(path)
    out.write_text(scope_sig_text(pair_signed("scope", scope.canonical_bytes(scope.load(path)), private)), encoding="ascii")
    return out


def before_pair_scope_sig(path: Path, private: Path) -> str:
    """The `.sig` text Knight wrote before the pair: the Ed25519 half's signature over the scope's canonical bytes, in
    base64, on one line."""
    import base64

    return base64.b64encode(scope.private_pair(private).ed25519.sign(scope.canonical_bytes(scope.load(path)))).decode("ascii") + "\n"


FORGED = {"the ML-DSA half stripped": stripped, "the ML-DSA half of another pair": twin_signed}
