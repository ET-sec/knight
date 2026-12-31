"""Run by tests/test_installed.py in a Python that sees only a laid-out installed copy: what that copy answers, as JSON.

Standard input holds the calls to hash, each a lane, a tool, a catalog profile or null, and its inputs. A refusal is
written in place of the answer it stands for, so one missing folder never hides what the others give."""
import json
import sys


def said(ask):
    try:
        return ask()
    except Exception as exc:  # noqa: BLE001 - the answer is what the installed copy says, a refusal as much as a hash
        return f"{type(exc).__name__}: {exc}"


def main() -> None:
    import knight
    from knight import binding, gate, images, kb, lab, supply, tools

    calls = json.load(sys.stdin)
    json.dump({
        "package": knight.__file__,
        "root": str(gate.repo_root()),
        "installed": gate._installed_bundle(gate.repo_root()),
        "hashes": {"/".join(part for part in call[:3] if part): said(lambda c=call: binding.exec_sha256(*c)) for call in calls},
        "screen": said(lambda: supply.screen().lock_sha256),
        "folders": {name: said(lambda n=name: images.source_sha256(n)) for name in tools.folders()},
        "compose": [lab.compose_file().is_file(), lab.ipv6_file().is_file()],
        "knowledge": said(lambda: kb.read()[1]),
        "param_names": said(lambda: sorted(tools.param_names())),
    }, sys.stdout)


if __name__ == "__main__":
    main()
