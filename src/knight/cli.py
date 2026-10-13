"""The `knight` command.

Today it covers what M1 needs first: making a signing key, signing and
verifying a scope, and asking the gate about one call against a verified
scope. Nothing here runs a tool.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from knight import __version__, gate, scope


def _keygen(args: argparse.Namespace) -> int:
    scope.generate_key(Path(args.private), Path(args.public))
    print(f"wrote {args.private} (keep it private) and {args.public}")
    return 0


def _sign(args: argparse.Namespace) -> int:
    out = scope.sign(Path(args.scope), Path(args.key))
    print(f"signed {args.scope}; signature in {out}")
    return 0


def _verify(args: argparse.Namespace) -> int:
    scope.verify(Path(args.scope), Path(args.pub))
    print(f"signature on {args.scope} is valid")
    return 0


def _check(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    call = json.loads(Path(args.call).read_text(encoding="utf-8"))
    decision = gate.ask(call, verified)
    if decision.allow:
        print("allow")
        return 0
    print("refuse")
    for reason in decision.reasons:
        print(f"  - {reason}")
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="knight", description=__doc__)
    parser.add_argument("--version", action="version", version=f"knight {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scope_cmd = sub.add_parser("scope", help="sign and verify scope files")
    scope_sub = scope_cmd.add_subparsers(dest="action", required=True)

    keygen = scope_sub.add_parser("keygen", help="make an ed25519 signing key pair")
    keygen.add_argument("--private", required=True, help="path for the private key")
    keygen.add_argument("--public", required=True, help="path for the public key")
    keygen.set_defaults(func=_keygen)

    sign = scope_sub.add_parser("sign", help="sign a scope file")
    sign.add_argument("scope")
    sign.add_argument("--key", required=True, help="the operator's private key")
    sign.set_defaults(func=_sign)

    verify = scope_sub.add_parser("verify", help="verify a scope file's signature")
    verify.add_argument("scope")
    verify.add_argument("--pub", required=True, help="the operator's public key")
    verify.set_defaults(func=_verify)

    gate_cmd = sub.add_parser("gate", help="ask the policy gate about one call")
    gate_sub = gate_cmd.add_subparsers(dest="action", required=True)
    check = gate_sub.add_parser("check", help="verify the scope, then ask the gate")
    check.add_argument("--scope", required=True)
    check.add_argument("--pub", required=True, help="the operator's public key")
    check.add_argument("--call", required=True, help="JSON file with one proposed call")
    check.set_defaults(func=_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except scope.ScopeError as exc:
        print(f"refuse: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
