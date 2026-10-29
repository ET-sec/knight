"""The edition Knight runs as (decision 0011), and which editions have code.

`MODES` lists what the `mode` line of `knight.toml` may say: solo, team or
enterprise. `BUILT` is the subset this version of Knight can run. Any other
mode refuses to start (07 MODE-01, threat T-165): an edition that silently
fell back to solo behavior would tell its operator that rules with no code
behind them were being enforced. `passkey._table` applies the refusal to
both settings files, so every reader of the mode refuses, and `cli.main`
applies it to every command but `halt`, which never reads settings, and
`doctor`, which shows the refusal as a row.
"""

from __future__ import annotations

from pathlib import Path

MODES = ("solo", "team", "enterprise")
BUILT = ("solo",)


def refusal(mode: str, where: Path) -> str | None:
    """Why `mode`, read from the settings file at `where`, cannot run, or None when it is built."""
    if mode in BUILT:
        return None
    return f"{where}: mode {mode!r} is not built in this version of Knight. Only solo runs; remove the mode line or set mode = \"solo\"."
