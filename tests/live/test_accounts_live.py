"""The lab's two test accounts sign in through Knight, and no password reaches anything Knight writes.

lab.up(accounts=True) brings the lab up and runs its account seeder, which registers a customer and an administrator
of the lab shop at addresses under lab.test, each with a password it makes as it runs, and hands both back in memory.
The test seals each with accounts.add under its own engagement (livelab.engagement), zeroes what the lab handed back,
and runs one call of the sign-in tool (signin, profile account) per account through run.execute and the real gate,
each under an approval signed with the throwaway operator key livelab.signed made in the test's own temporary
directory. The lab lock is the session's (tests/conftest.py _lab_lock), taken once for every live test.

The catalog keeps signin at status proposed, which the gate refuses, so each test reads a copy of the catalog with
signin set to current, as tests/test_binding.py reads a reclassed one (tools.catalog_path); the repository's catalog
is not changed. Each sign-in still needs a signed approval for the call alone (profile_never_auto: credential_use).

The search covers the test's whole Knight home and temporary folder, every run record and every evidence file of the
engagement opened with its key, every plan, the chain's bytes, every docker command Knight built and the environment
it ran each with (daemons.Daemon.argv and Daemon.env, which every docker command Knight sends goes through), and the
test process's own environment, for each password and each whole `<address>:<password>` secret: raw,
percent-encoded, and in base64 at the three offsets in both alphabets. A session's value is not searched for, since
the test never holds one: the session lives in the sign-in tool's container for its call alone, and the harness and
its records keep only its SHA-256, which is all a session can be checked by here.

What live run 2 showed. The shop's sign-in answer holds its token one level down, at `authentication.token`, which
the scope's sign-in step below names and the sign-in tool's bearer rule follows as a dotted path (containers/signin/signin.py
_bearer): both accounts signed in. The shop's /rest/user/whoami read the session from a cookie named token alone, and
answered the check the tool sent with an `Authorization: Bearer` header with `{"user":{}}`, the page of no user, for
both roles, so test_each_lab_account_signs_in_and_reaches_its_roles_page failed in its own words. The scope's session
now says `send: cookie` with `cookie_name: token`, and the tool sends the token as that cookie at the check.

Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-2 job. Only the maintainer runs it, with the lab, and with --tb=short, as
CI's step does (scripts/check_repo.py SHORT_TRACEBACK_MODULES holds the step to it): pytest's long form prints each
frame's arguments and a fixture's locals, and these hold the lab's seeded accounts.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
import sealed
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import accounts, approval, audit, daemons, lab, records, run, tools

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

TARGET = "juice-shop.lab.test"
# How the lab shop takes a sign-in: a JSON body to its login path, a bearer token at authentication.token in its
# answer, sent back at the check as the cookie token, and the page that says who the session belongs to.
# The lab shop serves http alone, so the step writes http, as a signed scope must for a password to go over it;
# a step that names no scheme signs in over https.
# This check path answers 200 to a request with no session too. The sign-in alone, which this file runs, never asks that.
# A two-account call with these accounts would: its seed mode ends check_open, and no refusal of its swap counts,
# so such a test needs another check path.
SIGNIN = {"kind": "json", "path": "/rest/user/login", "username_field": "email", "password_field": "password",
          "session": {"kind": "bearer", "name": "authentication.token", "send": "cookie", "cookie_name": "token"},
          "check_path": "/rest/user/whoami", "port": 3000, "scheme": "http"}
# One scope entry per role the seeder makes, named by its role.
ACCOUNTS = [{"id": role, "target": TARGET, "role": role, "credential_ref": f"lab-{role}", "signin": SIGNIN}
            for role in lab.ACCOUNT_ROLES]
# A scope that hands the tester test accounts is not black box: the gate refuses a black_box scope that lists any
# (policy/gate.rego black_box_with_material), so the lab scope's knowledge level is raised to gray_box beside them.
KNOWLEDGE = {"level": "gray_box"}


def signed_scope(tmp_path: Path, eng: str, **changes: Any) -> tuple[Path, Path, dict[str, Any]]:
    """The scope the world fixture signs: the lab scope with ACCOUNTS at KNOWLEDGE, signed by a new throwaway operator
    key (livelab.signed). tests/test_run_signin.py asks the real gate with this very builder, so a scope the gate
    refuses is caught with no lab; `changes` are for that test's refused case alone."""
    return livelab.signed(tmp_path, eng, **{"accounts": ACCOUNTS, "knowledge": KNOWLEDGE, **changes})


@dataclass
class World:
    """One test's engagement, its signed scope, the passwords it sealed, and what the docker spies saw. Its repr leaves
    the passwords out, since a failing test's traceback can print it as the test's argument."""

    tmp: Path
    eng: str
    public: Path
    verified: dict[str, Any]
    secrets: dict[str, bytearray] = field(repr=False)
    argv: list[list[str]] = field(default_factory=list)
    env: list[dict[str, str]] = field(default_factory=list)
    opened: list[str] = field(default_factory=list)


def forms(secret: bytes) -> list[bytes]:
    """`secret` as a writer could leak it: raw; percent-encoded as quote writes it and with every byte escaped, in upper
    and in lower case; and base64 in both alphabets as the stable core at each of the three offsets a prefix can leave
    it at, which a padded, an unpadded and an embedded copy each hold (sandbox/broker/serve.py base64_cores)."""
    found = [secret, urllib.parse.quote_from_bytes(secret, safe="").encode("ascii"),
             "".join(f"%{b:02X}" for b in secret).encode("ascii"), "".join(f"%{b:02x}" for b in secret).encode("ascii")]
    for offset in (0, 1, 2):
        start, end = (8 * offset + 5) // 6, 8 * (offset + len(secret)) // 6
        core = base64.b64encode(bytes(offset) + secret)[start:end]
        found += [core, core.translate(bytes.maketrans(b"+/", b"-_"))]
    return found


def password(secret: bytearray) -> bytes:
    """The password half of a seeded `<address>:<password>` secret."""
    return bytes(secret).split(b":", 1)[1]


@pytest.fixture
def current_signin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every catalog read with no root of its own reads a copy of the checkout's catalog with signin set to current."""
    real = tools.catalog_path
    doc = yaml.safe_load(real().read_text(encoding="utf-8"))
    doc["catalog"]["tools"]["signin"]["status"] = "current"
    path = tmp_path / "catalog" / "tools.yaml"
    path.parent.mkdir()
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(tools, "catalog_path", lambda root=None: path if root is None else real(root))


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, current_signin: None) -> Iterator[World]:
    """The lab up with its two fresh test accounts, both sealed under this test's engagement, and the spies on."""
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    eng = livelab.engagement("acct")
    _, public, verified = signed_scope(tmp_path, eng)
    _, made = lab.up(accounts=True)
    try:
        kept = {role: bytearray(made.secret(role)) for role in made.roles}
        for role in made.roles:
            accounts.add(eng, role, made.secret(role), verified)
    finally:
        made.zero()
    w = World(tmp_path, eng, public, verified, kept)
    real_argv, real_env, real_resolve = daemons.Daemon.argv, daemons.Daemon.env, accounts.resolve

    def argv(self: daemons.Daemon, *args: str) -> list[str]:
        w.argv.append(list(args))
        return real_argv(self, *args)

    def env(self: daemons.Daemon) -> dict[str, str]:
        given = real_env(self)
        w.env.append(dict(given))
        return given

    def resolve(engagement: str, account_id: str, verified_scope: dict[str, Any]) -> Any:
        w.opened.append(account_id)
        return real_resolve(engagement, account_id, verified_scope)

    monkeypatch.setattr(daemons.Daemon, "argv", argv)
    monkeypatch.setattr(daemons.Daemon, "env", env)
    monkeypatch.setattr(accounts, "resolve", resolve)
    try:
        yield w
    finally:
        for secret in kept.values():
            secret[:] = bytes(len(secret))


def signin_call(w: World, role: str, run_id: str) -> dict[str, Any]:
    return {"engagement": w.eng, "run_id": run_id, "lane": "web", "tool": "signin", "profile": "account",
            "target": TARGET, "account": role, "inputs": {"scheme": "http", "port": 3000}}


def approved(w: World, call: dict[str, Any]) -> dict[str, Any]:
    """An approval for exactly `call`, signed with the throwaway operator key livelab.signed made for the engagement,
    from the dry run's call as `knight approve` signs it."""
    dry = run.execute(dict(call), w.verified, w.public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    doc: dict[str, Any] = approval.sign(dry.call, w.verified["operator"], w.tmp / f"{w.eng}.key")
    return doc


def sign_in_each(w: World) -> dict[str, run.Result]:
    """One approved sign-in call per account, each done, by role."""
    results = {}
    for role in lab.ACCOUNT_ROLES:
        call = signin_call(w, role, f"signin-{role}")
        result = run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call))
        assert result.status == "done", (role, result.status, result.reasons)
        results[role] = result
    return results


def test_each_lab_account_signs_in_and_reaches_its_roles_page(world: World) -> None:
    results = sign_in_each(world)
    pages = {}
    for role, result in results.items():
        assert result.signins and len(result.signins) == 1, (role, result.signins)
        (line,) = result.signins
        assert line["error"] is None and line["session_sha256"] and line["check_body_sha256"], (role, line)
        pages[role] = line["check_body_sha256"]
    assert world.opened == list(lab.ACCOUNT_ROLES)
    assert roles_read_their_own_pages(pages), pages


def roles_read_their_own_pages(pages: dict[str, str]) -> bool:
    """Whether each role read a page of its own: the check bodies' SHA-256, by role, are all different. Two roles that
    read one page, such as the shop's `{"user":{}}` for a session it did not read, fail this."""
    return len(set(pages.values())) == len(pages)


def _run_records(eng: str) -> list[Path]:
    """Every run record the engagement's chain names."""
    found = []
    for entry in audit.read(eng):
        data = entry.get("data")
        if isinstance(data, dict) and data.get("record") and data.get("run_id") and data.get("record_sha256"):
            found.append(records.run_dir(eng, data["run_id"]) / data["record"])
    return found


def _evidence_digests(eng: str) -> set[str]:
    """The SHA-256 of every evidence file the engagement's chain names."""
    found = set()
    for entry in audit.read(eng):
        data = entry.get("data")
        if isinstance(data, dict):
            found |= {data[key] for key in ("evidence_sha256", "stderr_sha256") if isinstance(data.get(key), str)}
    return found


def test_no_secret_or_session_is_anywhere_in_the_home_the_records_the_evidence_the_arguments_or_the_chain(world: World) -> None:
    results = sign_in_each(world)
    eng = world.eng
    texts: dict[str, bytes] = {
        "the chain": audit.chain_path(eng).read_bytes(),
        "the chain's entries": json.dumps(audit.read(eng)).encode(),
        "the results": repr([(r.argv, r.signins, r.reasons) for r in results.values()]).encode(),
        "the docker arguments": json.dumps(world.argv).encode(),
        "the docker environments": json.dumps(world.env).encode(),
        "the test's environment": json.dumps(dict(os.environ)).encode(),
    }
    # Every file under the test's folder, the Knight home among them, as it lies on disk.
    texts |= {f"file {p.relative_to(world.tmp)}": p.read_bytes() for p in sorted(world.tmp.rglob("*")) if p.is_file()}
    # Every run record, opened with the engagement's key.
    named = _run_records(eng)
    assert {results[role].record for role in results} <= set(named)
    texts |= {f"record {p.parent.name}/{p.name}": sealed.raw(p) for p in named}
    # Every evidence file, opened with the engagement's key; each one on disk is one the chain names.
    digests = _evidence_digests(eng)
    assert digests, "the sign-in calls stored no evidence"
    opened = {sealed.evidence_file(eng, d): sealed.evidence_bytes(eng, d) for d in sorted(digests)}
    folder = next(iter(opened)).parent
    assert sorted(p for p in folder.iterdir() if p.is_file()) == sorted(opened)
    texts |= {f"evidence {p.name}": data for p, data in opened.items()}
    # Every plan, sealed and from before plans were sealed; a sign-in call writes none, so each folder is most likely empty.
    plans = records.plans_dir(eng)
    texts |= {f"plan {p.name}": json.dumps(records.read_plan(p)).encode()
              for p in (sorted(q for q in plans.iterdir() if q.is_file()) if plans.is_dir() else [])}
    old = records.plaintext_plans(eng)
    texts |= {f"plaintext plan {p.name}": p.read_bytes() for p in (sorted(old.rglob("*")) if old.is_dir() else []) if p.is_file()}
    assert world.argv and world.env, "no docker command went through the spies"
    for role, secret in world.secrets.items():
        for value in (password(secret), bytes(secret)):
            found = [where for where, text in texts.items() for form in forms(value) if form in text]
            assert found == [], (role, found)


def test_a_signin_call_without_its_approval_is_refused_and_sends_nothing(world: World) -> None:
    # The gate refuses a sign-in that carries no signed approval, before the password is opened and before any
    # container starts, so no request reaches the shop and the seeded account sees no sign-in. The shop keeps no log
    # of sign-ins Knight can read, so that is read from Knight's side: the password never opened and no docker
    # command that starts a container.
    sent = len(world.argv)
    result = run.execute(signin_call(world, "customer", "signin-unapproved"), world.verified, world.public)
    assert result.status == "refused" and result.gate_refused, (result.status, result.reasons)
    assert any('signs in as test account "customer"' in r and "needs a signed approval" in r for r in result.reasons), result.reasons
    assert world.opened == []
    started = [args for args in world.argv[sent:] if args and args[0] in ("run", "create", "start", "exec")]
    assert started == []
