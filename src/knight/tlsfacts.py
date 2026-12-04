"""What a Transport Layer Security (TLS) link agreed, in closed words: its version, the class of its key exchange
group, and the class of the far end's certificate key.

The owner's rule: a far end Knight does not choose is never refused for what it speaks; what it agreed is recorded.
This module gives the words such a record holds and reads them off a connected socket. It sends nothing and refuses
nothing.

A record is `{"version": ..., "group": ..., "key": ...}`, each a word of VERSIONS, GROUP_CLASSES and KEY_CLASSES, and
`"group_name"` only when the agreed group is one GROUPS names, in GROUPS' own spelling. Nothing the far end sends is
kept as text: a group name the table does not hold is the class `other`, and a certificate key whose algorithm the
table does not hold is `other` too. Where the runtime cannot read a fact, the word is `unknown`, which never reads as
fine: Python 3.12, which the harness runs, has no reader for the agreed group, so every group read there
is `unknown`.

The certificate reader parses bytes the far end chooses. It reads the Distinguished Encoding Rules (DER) form of the
leaf down to the subject public key's algorithm identifier and nothing more: at most MAX_DER bytes, a fixed number of
elements, no recursion, and it returns a word for any input without raising (Q2).
"""

from __future__ import annotations

import types
from collections.abc import Mapping

VERSIONS = ("tls1.3", "tls1.2", "other", "none", "unknown")
GROUP_CLASSES = ("hybrid", "classical", "pq_alone", "other", "unknown")
KEY_CLASSES = ("rsa", "ecdsa", "eddsa", "ml_dsa", "other", "unknown")

# What the ssl module's version() says, to Knight's word. Any other text is `other`; no text at all is `unknown`.
_VERSION_NAMES: Mapping[str, str] = types.MappingProxyType({"TLSv1.3": "tls1.3", "TLSv1.2": "tls1.2"})

# The key exchange groups Knight names, in one spelling each, and their class. A hybrid joins a post-quantum key
# encapsulation (ML-KEM) and a classical exchange; pq_alone is ML-KEM with no classical half.
GROUPS: Mapping[str, str] = types.MappingProxyType({
    "X25519MLKEM768": "hybrid",
    "SecP256r1MLKEM768": "hybrid",
    "SecP384r1MLKEM1024": "hybrid",
    "x25519": "classical",
    "x448": "classical",
    "secp256r1": "classical",
    "secp384r1": "classical",
    "secp521r1": "classical",
    "ffdhe2048": "classical",
    "ffdhe3072": "classical",
    "ffdhe4096": "classical",
    "ffdhe6144": "classical",
    "ffdhe8192": "classical",
    "MLKEM512": "pq_alone",
    "MLKEM768": "pq_alone",
    "MLKEM1024": "pq_alone",
})
# Other spellings of the same groups, to the one in GROUPS.
_ALIASES: Mapping[str, str] = types.MappingProxyType({
    "prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1", "p-521": "secp521r1",
})
_BY_FOLD: Mapping[str, str] = types.MappingProxyType(
    {**{name.casefold(): name for name in GROUPS}, **{alias: name for alias, name in _ALIASES.items()}})
# A group name longer than any Knight names is not looked up at all.
_MAX_GROUP_NAME = 32

# The subject public key's algorithm identifier, as the hex of its encoded object identifier, to its class:
# Rivest-Shamir-Adleman (RSA) and its probabilistic signature scheme form, elliptic curve public keys, Ed25519 and
# Ed448, ML-DSA-44, ML-DSA-65 and ML-DSA-87.
KEY_ALGORITHMS: Mapping[str, str] = types.MappingProxyType({
    "2a864886f70d010101": "rsa",
    "2a864886f70d01010a": "rsa",
    "2a8648ce3d0201": "ecdsa",
    "2b6570": "eddsa",
    "2b6571": "eddsa",
    "608648016503040311": "ml_dsa",
    "608648016503040312": "ml_dsa",
    "608648016503040313": "ml_dsa",
})

# The most bytes of a certificate the reader looks at; a larger one is `unknown` unread.
MAX_DER = 64 * 1024
# The tags the reader walks: a sequence, an integer, an object identifier, and the [0] that holds a certificate's
# version.
_SEQUENCE, _INTEGER, _OID, _VERSION_TAG = 0x30, 0x02, 0x06, 0xA0
# A certificate's to-be-signed part holds at most this many elements (version, serial, signature algorithm, issuer,
# validity, subject, subject public key and three optional ones); the walk stops there.
_MAX_ELEMENTS = 10

NOT_TLS: Mapping[str, str] = types.MappingProxyType({"version": "none", "group": "unknown", "key": "unknown"})
_FIELDS = frozenset({"version", "group", "key"})


def version_word(said: object) -> str:
    """The word for the version the ssl module reported: `unknown` when it reported none or not exactly a string (a
    subclass's own methods are never called)."""
    if type(said) is not str:
        return "unknown"
    return _VERSION_NAMES.get(said, "other")


def _group_name(name: object) -> str | None:
    """GROUPS' own spelling of `name`, or None when the table does not hold it."""
    if type(name) is not str or len(name) > _MAX_GROUP_NAME:
        return None
    return _BY_FOLD.get(name.casefold())


def group_class(name: object) -> str:
    """The class of the agreed group: `unknown` when none was read (or not exactly a string), `other` for a name the
    table does not hold."""
    if type(name) is not str:
        return "unknown"
    found = _group_name(name)
    return "other" if found is None else GROUPS[found]


def _element(data: bytes, at: int, end: int) -> tuple[int, int, int] | None:
    """(tag, start, end) of the value of the element at `at` inside data[:end], or None when it does not fit: a
    high tag number, an indefinite length, a length of more than three bytes or one past `end`."""
    if at < 0 or end > len(data) or at + 2 > end:
        return None
    tag, first = data[at], data[at + 1]
    if tag & 0x1F == 0x1F:
        return None
    at += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 3 or at + count > end:
            return None
        length = int.from_bytes(data[at:at + count], "big")
        at += count
    if length > end - at:
        return None
    return tag, at, at + length


def _inside(data: bytes, outer: tuple[int, int, int] | None, tag: int) -> tuple[int, int, int] | None:
    """The first element inside `outer`, when it has `tag`."""
    if outer is None:
        return None
    found = _element(data, outer[1], outer[2])
    return found if found is not None and found[0] == tag else None


def key_class(der: object) -> str:
    """The class of the subject key in a leaf certificate's DER: `unknown` when the bytes are no certificate the
    reader can walk, `other` for an algorithm KEY_ALGORITHMS does not hold. Never raises."""
    if type(der) is not bytes or not der or len(der) > MAX_DER:
        return "unknown"
    certificate = _element(der, 0, len(der))
    if certificate is None or certificate[0] != _SEQUENCE:
        return "unknown"
    signed = _inside(der, certificate, _SEQUENCE)
    if signed is None:
        return "unknown"
    elements: list[tuple[int, int, int]] = []
    at = signed[1]
    while at < signed[2] and len(elements) < _MAX_ELEMENTS:
        found = _element(der, at, signed[2])
        if found is None:
            return "unknown"
        elements.append(found)
        at = found[2]
    if elements and elements[0][0] == _VERSION_TAG:
        elements = elements[1:]
    # serial, signature algorithm, issuer, validity, subject, then the subject public key info.
    if len(elements) < 6 or [e[0] for e in elements[:6]] != [_INTEGER] + [_SEQUENCE] * 5:
        return "unknown"
    algorithm = _inside(der, elements[5], _SEQUENCE)
    identifier = _inside(der, algorithm, _OID)
    if identifier is None:
        return "unknown"
    return KEY_ALGORITHMS.get(der[identifier[1]:identifier[2]].hex(), "other")


def _ask(sock: object, name: str, **kwargs: object) -> object:
    """What a socket's method `name` returns, or None when the socket has no such method, or when looking the method up
    or calling it raises any exception: facts gives a record for any object, and never an exception into a
    proof or the egress proxy's loop."""
    try:
        method = getattr(sock, name, None)
        said = method(**kwargs) if callable(method) else None
    except Exception:  # noqa: BLE001 - any exception the asked object raises reads as nothing said
        said = None
    return said


def facts(sock: object) -> dict[str, str]:
    """The record of what the connected TLS socket `sock` agreed; NOT_TLS for None (a plain HTTP link)."""
    if sock is None:
        return dict(NOT_TLS)
    said = _ask(sock, "group")
    record = {
        "version": version_word(_ask(sock, "version")),
        "group": group_class(said),
        "key": key_class(_ask(sock, "getpeercert", binary_form=True)),
    }
    name = _group_name(said)
    if name is not None:
        record["group_name"] = name
    return record


def valid(record: object) -> bool:
    """Whether `record` holds the closed words alone, as facts gives them: a reader refuses any other."""
    if type(record) is not dict or not _FIELDS <= set(record) <= _FIELDS | {"group_name"}:
        return False
    if record["version"] not in VERSIONS or record["group"] not in GROUP_CLASSES or record["key"] not in KEY_CLASSES:
        return False
    if "group_name" in record:
        name = record["group_name"]
        return isinstance(name, str) and name in GROUPS and GROUPS[name] == record["group"]
    return True
