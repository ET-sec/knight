"""Cut the signature verification values of the National Institute of Standards and Technology (NIST) for the module
lattice digital signature algorithm (ML-DSA) at its 65 level, for the checker's tests, out of NIST's own file.

NIST's Automated Cryptographic Validation Protocol (ACVP) server publishes its test values in the repository usnistgov/ACVP-Server, under
gen-val/json-files/ML-DSA-sigVer-FIPS204. Of that folder only internalProjection.json holds the inputs together with
whether each must verify and why. Save it by hand from the commit named below, then run:

    python scripts/acvp_fixture.py SAVED_FILE > tests/fixtures/checker/acvp-mldsa65-sigver.json

It refuses a saved file whose SHA-256 is not the one named here, so the fixture is cut from that file and no other,
and the same file always gives the same bytes. It keeps the one test group Knight's signer pair matches: ML-DSA-65,
the external interface, pure (no pre-hash), with no external mu, and of each case the fields a verify needs, its
answer and its reason, never the private key. This script reads one file and writes standard output only.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SOURCE = "https://github.com/usnistgov/ACVP-Server/blob/{commit}/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json"
COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
SHA256 = "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"
GROUP = {"parameterSet": "ML-DSA-65", "signatureInterface": "external", "preHash": "pure", "externalMu": False}
FIELDS = ("tcId", "testPassed", "pk", "message", "context", "signature", "reason")


class CutError(Exception):
    """The saved file is not the one this script cuts, or not in the shape it reads."""


def cut(doc: dict[str, Any], sha256: str) -> dict[str, Any]:
    """The fixture: where it came from, then the one group's cases with FIELDS alone."""
    groups = [g for g in doc.get("testGroups", []) if all(g.get(key) == value for key, value in GROUP.items())]
    if doc.get("algorithm") != "ML-DSA" or doc.get("mode") != "sigVer" or doc.get("revision") != "FIPS204" or len(groups) != 1:
        raise CutError("the file is not NIST's ML-DSA sigVer file for FIPS 204 with one ML-DSA-65 external pure group")
    tests = groups[0].get("tests", [])
    if not tests or any(set(FIELDS) - set(test) for test in tests):
        raise CutError("a case of the group lacks a field the fixture keeps")
    return {
        "source": SOURCE.format(commit=COMMIT),
        "commit": COMMIT,
        "sha256": sha256,
        "tgId": groups[0]["tgId"],
        **GROUP,
        "tests": [{field: test[field] for field in FIELDS} for test in tests],
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python scripts/acvp_fixture.py SAVED_internalProjection.json", file=sys.stderr)
        return 2
    raw = Path(argv[1]).read_bytes()
    found = hashlib.sha256(raw).hexdigest()
    try:
        if found != SHA256:
            raise CutError(f"the file's SHA-256 is {found}, not {SHA256}: save internalProjection.json from commit {COMMIT}")
        fixture = cut(json.loads(raw), found)
    except (CutError, ValueError) as exc:
        print(f"acvp_fixture: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(fixture, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
