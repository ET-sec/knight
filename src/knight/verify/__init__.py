"""The verifier's rules and judges: whether a second tool's evidence reproduces what a scanner reported.

`web` judges a web finding from ZAP's baseline against what Knight's replay
tool got back, by the criteria table in catalog/verification.yaml. Every
judge here is pure: it reads a finding and a parsed record, never the
network, the audit chain or a model, so the same evidence always gets the
same verdict and `findings.collect` can judge every verdict again as it reads.
"""

from __future__ import annotations


class VerifyError(Exception):
    """The criteria table is missing or malformed, so no replay is judged."""
