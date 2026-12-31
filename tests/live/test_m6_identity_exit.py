"""The M6 exit test's identity half: jwt_tool's two profiles and Knight's own sign-in walk against the bundled lab's
stand-in identity provider, idp.lab.test, and Knight's own directory reader on the lab's collected directory, each held to
lab/answers/identity.yaml. jwt_tool is given tokens the provider itself issued.

The lab's identity profile is started once for the module through livelab.identity_profile, which removes the provider
after it, since the lab jobs' pinned down line does not name that profile. Each test then runs under an engagement and a
throwaway operator key of its own, through the knight command, and takes its operator token from the provider's own
sign-in: /authorize gives a code, /token turns it into an access token, asked inside the provider's container, since it
publishes no port. A token is spent by one call, so each call is given one of its own.

- Offline: the profile's call takes the provider's token and reads its signing key. Its record says HS256 and found, a
  weak signing key finding of the lane follows, and the word read back from the call's sealed evidence is the one the
  answer key names by its SHA-256. Nothing here prints the word.
- Live, on the CI runner's stand-in for knight-net (tests/test_m3b_exit.py's knight_net fixture, `ci_stand_in`): one
  signed `alg_none` call at the token check the answer key names, /legacy/userinfo with the lab's account record as its
  canary, has the first of its four forged tokens taken, the spelling `none`, which is the first run of jwt_tool's own forging functions against
  a server, and makes one identity finding. The control: the same attack at a check of /userinfo, which the answer key
  says refuses that token, is a done call with every forged token refused and no finding, so the finding depends on the
  path and this test can fail. Then `knight verify` makes its one fresh call of three rounds, signed by the operator's
  key, and each round has a token taken, so the finding is verified.

- The sign-in walk, on the same stand-in: one signed `oidcflow.flow` call with every check asked, for the client and redirect
  the answer key registers, is handed a code at the look-alike redirect the key names, and the walk signs in. Its three bad
  answers are three findings. The control: the same walk for a client the provider does not know is refused at the first
  authorize request, reads nothing more and makes no finding. The same walk over https reads the same, against a certificate of the lab's own
  authority, and an https call to the provider's http port ends as `tls_failed` with no walk.
- The directory reader, on any lanes daemon and with no network: `knight input add` keeps the lab's dataset as one zip, and the
  call's one path is the answer key's, by the ids the dataset gives those names, and is no finding. Two controls: the same
  dataset with that computer's administrators taken out has no path and is still not called safe, and one where Everyone
  administers the computer is a finding. Then a made-up directory of as many objects as the reader takes ends done in its container.

A token finding that does not come back is inconclusive, never dropped, and
tests/test_findings_identity.py holds that verdict, since nothing moves the lab's provider between two calls.

Exploit class identity work runs on knight-net alone, and the stand-in's daemon is rootful, so each live call takes the
override knight_net hands back (--allow-rootful), as any rootful daemon needs. The real knight-net on a Mac starts Juice
Shop alone and refuses the identity profile, so the live tests skip there (docs/engineering/known-gaps.md); the offline test and the
directory reader's run on any lanes daemon. Opt in with KNIGHT_LAB_TESTS=1; CI's lab-2 job sets it. Its step prints short tracebacks
(scripts/check_repo.py SHORT_TRACEBACK_MODULES), since pytest's long form prints each frame's arguments and
toolkey.add takes the provider's token as one.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from opabin import needs_opa

import livelab
import sealed
import test_directory_paths as directories
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_m3b_exit import approve, call_entries, knight_net  # noqa: F401 - a fixture and helpers
from test_run import home  # noqa: F401 - fixture
from knight import cli, daemons, findings, lab, records, run, toolkey
from knight.verify import identity

ROOT = Path(__file__).resolve().parents[2]
KEY = yaml.safe_load((ROOT / "lab" / "answers" / "identity.yaml").read_text(encoding="utf-8"))
TARGET = KEY["host"]
(OFFLINE_ROW,) = [row for row in KEY["findings"] if row["tool"] == "jwt_tool" and row["profile"] == "offline"]
(LIVE_ROW,) = [row for row in KEY["findings"] if row["tool"] == "jwt_tool" and row["profile"] == "live"]
(WALK_ROW,) = [row for row in KEY["findings"] if row["tool"] == "oidcflow"]
(PATH_ROW,) = KEY["paths"]
DATASET = ROOT / KEY["dataset"]
# The two signed token checks: the path the answer key says takes the unsigned token, and the one it says refuses it,
# each with the account record userinfo adds of its own as the canary.
CHECKS = {"legacy": LIVE_ROW["path"], "userinfo": LIVE_ROW["refused_at"]}
# Which of the forged tokens one `alg_none` call sends in one round (parse.JWT_SENDS) the provider takes, in the order sent:
# jwt_tool writes the spelling `none` first, and the provider takes that spelling alone, the one LIVE_ROW names.
ROUND = [True, False, False, False]
# Asked inside the provider's container with its own Python: the authorization code for the one registered client and
# redirect, then the access token for it, printed alone. No redirect is followed, so nothing leaves the container.
SIGN_IN = """
import http.client, json, sys, urllib.parse
port, client, redirect = int(sys.argv[1]), sys.argv[2], sys.argv[3]
c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
c.request("GET", "/authorize?" + urllib.parse.urlencode({"response_type": "code", "client_id": client, "redirect_uri": redirect,
                                                        "state": "m6-exit", "nonce": "m6-exit"}))
r = c.getresponse()
r.read()
assert r.status == 302, r.status
(code,) = urllib.parse.parse_qs(urllib.parse.urlsplit(r.getheader("Location")).query)["code"]
form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "client_id": client, "redirect_uri": redirect})
c.request("POST", "/token", form, {"Content-Type": "application/x-www-form-urlencoded"})
r = c.getresponse()
body = r.read()
assert r.status == 200, r.status
sys.stdout.write(json.loads(body)["access_token"])
"""

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running to start the lab with the identity provider",
)


@pytest.fixture(scope="module")
def identity_lab(tmp_path_factory: pytest.TempPathFactory) -> Iterator[daemons.Daemon]:
    """The lab with its identity profile, once for the module, on the lanes daemon resolved here, before any test links
    knight-net's socket to it; the provider is removed after the last test, whatever it did.

    A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so the start and the
    removal each run under a home of their own (livelab.module_home): lab.up asks daemons.lanes, which reads the home's
    knight.toml. The tests run outside it, under their own, since the knight-net stand-in reads the runner's marker in
    the folder the tripwire guards."""
    started = contextlib.ExitStack()
    with livelab.module_home(tmp_path_factory, "identity-lab"):
        started.enter_context(livelab.identity_profile())
        try:
            lanes = daemons.lanes()
        except BaseException:
            started.close()
            raise
    try:
        yield lanes
    finally:
        with livelab.module_home(tmp_path_factory, "identity-lab-down"):
            started.close()


def provider_token(lanes: daemons.Daemon) -> bytearray:
    """One access token the provider issued now, by its own sign-in (SIGN_IN), as bytes the caller zeroes. A failure
    quotes the command's standard error alone, never its output, which holds the token."""
    out = livelab.docker("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.IDENTITY, "exec", "-T", "idp",
                         "/usr/local/bin/python", "-c", SIGN_IN, str(KEY["port"]), KEY["client"]["id"], KEY["client"]["redirect"], daemon=lanes)
    token = bytearray(out.stdout.strip().encode("ascii"))
    out.stdout = ""
    assert out.returncode == 0 and token.count(b".") == 2, f"the provider gave no access token: {out.stderr.strip()[-300:]}"
    return token


def keep(eng: str, verified: dict[str, Any], lanes: daemons.Daemon) -> None:
    """Seal one fresh provider token in the engagement's jwt_tool slot for the target, for the one call that spends it."""
    token = provider_token(lanes)
    try:
        toolkey.add(eng, "jwt_tool", TARGET, token, verified)
    finally:
        token[:] = bytes(len(token))


def vouched(eng: str, run_id: str, tool: str = "jwt_tool") -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """The (entry data, record body) of each finished call of `tool` in `run_id` the chain vouches for."""
    _head, rows = records.open(eng).vouched_records(statuses=("done", "failed"), run_id=run_id)
    return [(data, body) for _entry, data, body in rows if data.get("tool") == tool]


def identity_findings(eng: str) -> list[dict[str, Any]]:
    return [f for f in findings.collect(eng) if f["lane"] == "identity"]


# --- offline: the provider's own token gives up its word, held to the answer key ---------------------------------------


@live
@needs_opa
def test_the_providers_own_token_is_signed_with_the_word_the_answer_key_names(identity_lab, home, tmp_path, capsys):  # noqa: F811
    eng = livelab.engagement("m6-idkey")
    path, public, verified = livelab.signed(tmp_path, eng, targets=[TARGET])
    keys = ["--scope", str(path), "--pub", str(public)]
    keep(eng, verified, identity_lab)
    call = tmp_path / "offline.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": "idp-offline", "lane": "identity", "tool": "jwt_tool", "profile": "offline",
                                "target": TARGET, "inputs": {"list": "common"}}))
    assert cli.main(["run", *keys, "--call", str(call)]) == 0, capsys.readouterr().out
    ((data, body),) = vouched(eng, "idp-offline")
    assert (data["status"], [(r["alg"], r["found"]) for r in body["jwt_keys"]]) == ("done", [(OFFLINE_ROW["alg"], True)])
    # The word's one place is the call's sealed evidence; it is compared by its hash, and never printed.
    word = json.loads(sealed.evidence_bytes(eng, data["evidence_sha256"]))["word"]
    assert hashlib.sha256(word.encode()).hexdigest() == OFFLINE_ROW["hmac_word_sha256"], "the word the call found is not the answer key's"
    (weak,) = identity_findings(eng)
    assert (weak["standards"]["type"], weak["status"], weak["target"]) == ("identity.weak_signing_key", "candidate", TARGET), weak["standards"]
    assert OFFLINE_ROW["hmac_word_sha256"] not in json.dumps(findings.collect(eng)) + json.dumps(body)


# --- live, on the CI stand-in for knight-net: found, refused at the control, verified ----------------------------------


def jwt_call(tmp: Path, eng: str, run_id: str, check: str) -> Path:
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET,
                                "inputs": {"scheme": KEY["scheme"], "port": KEY["port"], "attack": LIVE_ROW["attack"], "check": check}}))
    return call


def taken(eng: str, run_id: str) -> list[bool]:
    """Whether each forged token of the one done live call of `run_id` was taken, in the order it was sent."""
    ((data, body),) = vouched(eng, run_id)
    assert data["status"] == "done", (data["status"], data.get("reasons"))
    assert {r["attack"] for r in body["jwt_checks"]} == {LIVE_ROW["attack"]}
    return [r["matches_baseline"] is True for r in body["jwt_checks"]]


@live
@needs_opa
def test_an_unsigned_token_the_legacy_path_takes_is_found_refused_at_userinfo_and_verified(identity_lab, knight_net, tmp_path, capsys):  # noqa: F811
    if sys.platform == "darwin":
        pytest.skip("knight-net on a Mac starts Juice Shop alone and refuses the identity profile (docs/engineering/known-gaps.md); the CI stand-in runs this")
    _net, flags, lanes = knight_net
    eng = livelab.engagement("m6-idlive")
    checks = [{"id": name, "target": TARGET, "scheme": KEY["scheme"], "port": KEY["port"], "path": where, "canary": LIVE_ROW["canary"]}
              for name, where in CHECKS.items()]
    path, public, verified = livelab.signed(tmp_path, eng, web_daemon="knight-net", targets=[TARGET], token_checks=checks)
    keys = ["--scope", str(path), "--pub", str(public)]

    # 1. The legacy path takes one of the four forged tokens, and the done call makes one identity finding.
    keep(eng, verified, lanes)
    call = jwt_call(tmp_path, eng, "idp-legacy", "legacy")
    signed = approve(path, public, call, tmp_path / "idp-legacy-approval.json")
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0, capsys.readouterr().out
    (entry,) = call_entries(eng, "idp-legacy")
    assert entry["data"]["isolation_basis"] == "ci_stand_in", entry["data"].get("isolation_basis")
    assert taken(eng, "idp-legacy") == ROUND
    (found,) = identity_findings(eng)
    assert (found["standards"]["attack"], found["standards"]["check"], found["status"]) == (LIVE_ROW["attack"], "legacy", "candidate"), found["standards"]
    assert (found["location"]["host"], found["location"]["port"], found["location"]["path"]) == (TARGET, KEY["port"], "/"), found["location"]

    # 2. The control: /userinfo refuses every forged token of the same attack, so the done call makes no finding.
    keep(eng, verified, lanes)
    control = jwt_call(tmp_path, eng, "idp-userinfo", "userinfo")
    signed = approve(path, public, control, tmp_path / "idp-userinfo-approval.json")
    assert cli.main(["run", *keys, "--call", str(control), "--approval", str(signed), *flags]) == 0, capsys.readouterr().out
    assert taken(eng, "idp-userinfo") == [False] * len(ROUND)
    assert [f["id"] for f in identity_findings(eng)] == [found["id"]]

    # 3. knight verify: one fresh call of three rounds, signed by the operator's key, a token taken in each round.
    keep(eng, verified, lanes)
    calls, approvals = tmp_path / "idp-verify-calls", tmp_path / "idp-verify-approvals"
    argv = ["verify", eng, *keys, "--run-id", "idp-verify", "--finding", found["id"], "--workers", "1"]
    assert cli.main([*argv, "--emit-calls", str(calls)]) == 0
    (emitted,) = sorted(calls.iterdir())
    held = json.loads(emitted.read_text())
    assert (held["tool"], held["profile"], held["target"], held["inputs"]) == (
        "jwt_tool", "live", TARGET, {"scheme": KEY["scheme"], "port": KEY["port"], "check": "legacy", "attack": LIVE_ROW["attack"], "rounds": "3"}), held
    approvals.mkdir()
    approve(path, public, emitted, approvals / emitted.name)
    capsys.readouterr()
    code = cli.main([*argv, "--approvals", str(approvals), *flags])
    out = capsys.readouterr().out
    assert code == 0 and "1 reproduced, 0 not reproduced, 0 inconclusive" in out, out
    assert taken(eng, "idp-verify") == 3 * ROUND
    now = {f["id"]: f for f in findings.collect(eng)}[found["id"]]
    assert now["status"] == "verified" and findings.problems(now) == [], now["verification"]


# --- the sign-in walk, on the CI stand-in for knight-net: the redirect the answer key names, and a client nobody registered -


# What the walk reads at the lab's provider with every check asked: weakness 1, the prefix, hands a code to the look-alike and to
# another path of the host, and nothing else of the redirect; the other answers are the provider's good ones, but for the challenge.
WALKED = {("redirect", "registered"): ("accepted", 302), ("redirect", "lookalike_host"): ("accepted", 302), ("redirect", "other_path"): ("accepted", 302),
          ("redirect", "other_scheme"): ("refused", 400), ("state", None): ("returned", 302), ("pkce", None): ("not_asked_at_authorize", 302),
          ("nonce", None): ("matches", 200), ("audience", None): ("matches", 200)}
WALK_FINDINGS = {("redirect", "lookalike_host"), ("redirect", "other_path"), ("pkce", None)}


@live
@needs_opa
def test_the_sign_in_walk_is_handed_a_code_at_the_look_alike_and_an_unknown_client_is_not(identity_lab, knight_net, tmp_path, capsys):  # noqa: F811
    if sys.platform == "darwin":
        pytest.skip("knight-net on a Mac starts Juice Shop alone and refuses the identity profile (docs/engineering/known-gaps.md); the CI stand-in runs this")
    _net, flags, _lanes = knight_net
    eng = livelab.engagement("m6-idwalk")
    path, public, _verified = livelab.staging_signed(tmp_path, eng, web_daemon="knight-net", targets=[TARGET],
                                                     environments=[{"target": TARGET, "environment": "staging"}])
    keys = ["--scope", str(path), "--pub", str(public)]

    def walk(run_id: str, client: str) -> dict[tuple[str, str | None], tuple[str, int | None]]:
        """One signed walk for `client`, every check asked: each check's answer and the status it was read from."""
        call = tmp_path / f"{run_id}.json"
        call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "identity", "tool": "oidcflow", "profile": "flow", "target": TARGET,
                                    "inputs": {"scheme": KEY["scheme"], "port": KEY["port"], "client_id": client, "redirect": WALK_ROW["registered"],
                                               "checks": "redirect,state,pkce,nonce,audience"}}))
        signed = approve(path, public, call, tmp_path / f"{run_id}-approval.json")
        capsys.readouterr()
        assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0, capsys.readouterr().out
        ((data, body),) = vouched(eng, run_id, "oidcflow")
        assert (data["status"], data["isolation_basis"]) == ("done", "ci_stand_in"), (data["status"], data.get("reasons"))
        rows = body["sign_in_walks"]
        assert len({(r["check"], r["variant"]) for r in rows}) == len(rows), rows
        return {(r["check"], r["variant"]): (r["outcome"], r["status"]) for r in rows}

    # 1. The registered client: every answer, and a finding for each bad one alone, none of them judged by a verdict.
    assert WALK_ROW["registered"] == KEY["client"]["redirect"]
    assert walk("idp-walk", KEY["client"]["id"]) == WALKED
    found = identity_findings(eng)
    assert {(f["standards"]["check"], f["standards"]["variant"]) for f in found} == WALK_FINDINGS and len(found) == len(WALK_FINDINGS), found
    assert {(f["standards"]["type"], f["status"], f["target"], f["location"]["port"]) for f in found} == {(identity.WALK_TYPE, "candidate", TARGET, KEY["port"])}, found

    # 2. The control: a client the provider does not know is refused at the first authorize request, and nothing more is asked or found.
    nobody = walk("idp-walk-nobody", "nobody-registered-this")
    assert nobody.pop(("redirect", "registered")) == ("refused", 400)
    assert set(nobody) == set(WALKED) - {("redirect", "registered")} and set(nobody.values()) == {("unread", None)}, nobody
    assert {f["id"] for f in identity_findings(eng)} == {f["id"] for f in found}


# --- the directory reader, with no network: the answer key's one path, two controls, and the most objects it takes ------------


def read_directory(tmp: Path, eng: str, keys: list[str], run_id: str, data: bytes, capsys: pytest.CaptureFixture[str]) -> tuple[list[dict[str, Any]], str]:
    """The records of one done call that read `data`, kept first by `knight input add`, and what `knight run` printed."""
    file, call = tmp / f"{run_id}.zip", tmp / f"{run_id}.json"
    file.write_bytes(data)
    assert cli.main(["input", "add", str(file)]) == 0
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "identity", "tool": "directory-paths", "target": TARGET,
                                "inputs": {"goal": "computer_admin", "data": hashlib.sha256(data).hexdigest()}}))
    capsys.readouterr()
    code = cli.main(["run", *keys, "--call", str(call)])
    out = capsys.readouterr().out
    assert code == 0, out
    ((entry, body),) = vouched(eng, run_id, "directory-paths")
    assert entry["status"] == "done", (entry["status"], entry.get("reasons"))
    return body["directory_paths"], out


@live
@needs_opa
def test_the_directory_reader_tells_the_answer_keys_one_path_and_no_path_is_not_called_safe(identity_lab, home, tmp_path, capsys):  # noqa: F811
    eng = livelab.engagement("m6-iddir")
    path, public, _verified = livelab.signed(tmp_path, eng, targets=[TARGET])
    keys = ["--scope", str(path), "--pub", str(public)]
    docs = {kind: json.loads((DATASET / f"{kind}.json").read_text(encoding="utf-8")) for kind in ("domains", "users", "groups", "computers")}
    # The ids the dataset gives the key's three names. A group every domain has alike stands there behind the domain's name.
    ids = {row["Properties"]["name"]: row["ObjectIdentifier"].removeprefix("lab.test-") for doc in docs.values() for row in doc["data"]}

    # 1. The lab's own directory: the one path, by ids, which no verdict and no finding stands on.
    (one, end), said = read_directory(tmp_path, eng, keys, "dir-lab", directories.lab_zip(), capsys)
    assert (one["line"], one["nodes"], one["edges"]) == ("path", [ids[PATH_ROW[k]] for k in ("from", "member_of", "to")], ["MemberOf", PATH_ROW["edge"]])
    assert (end["line"], end["paths"], end["cut"], end["users"], end["groups"], end["computers"]) == ("read", 1, [], 3, 3, 2), end
    assert " MemberOf ".join(one["nodes"][:2]) in said and "is not shown to be safe" in said and not any(name in said for name in ids), said
    assert identity_findings(eng) == []

    # 2. The control: the same directory with nobody left to administer that computer has no path, and is not called safe.
    (goal,) = [row for row in docs["computers"]["data"] if row["Properties"]["name"] == PATH_ROW["to"]]
    goal["LocalAdmins"]["Results"] = []
    (none,), said = read_directory(tmp_path, eng, keys, "dir-mended", directories.packed(list(docs.values())), capsys)
    assert (none["line"], none["paths"], none["computers"]) == ("read", 0, 2) and "is not shown to be safe" in said, (none, said)
    assert identity_findings(eng) == []

    # 3. The same directory where Everyone administers it: each enabled account has a path, and the group is one finding.
    goal["LocalAdmins"]["Results"] = [{"ObjectIdentifier": "lab.test-S-1-1-0", "ObjectType": "Group"}]
    (*paths, last), _said = read_directory(tmp_path, eng, keys, "dir-everyone", directories.packed(list(docs.values())), capsys)
    enabled = {row["ObjectIdentifier"] for row in docs["users"]["data"] if row["Properties"]["enabled"]}
    assert {(p["nodes"][0], *p["nodes"][-2:]) for p in paths} == {(who, "S-1-1-0", ids[PATH_ROW["to"]]) for who in enabled} and last["paths"] == len(enabled), paths
    (open_door,) = identity_findings(eng)
    assert (open_door["standards"]["type"], open_door["standards"]["group"], open_door["status"]) == (identity.DIRECTORY_TYPE, "everyone", "candidate"), open_door


@live
@needs_opa
def test_a_directory_of_as_many_objects_as_the_reader_takes_ends_done_in_its_container(identity_lab, home, tmp_path, capsys):  # noqa: F811
    eng = livelab.engagement("m6-idbig")
    path, public, _verified = livelab.signed(tmp_path, eng, targets=[TARGET])
    data, counts = directories.most_objects()
    assert counts == directories.MOST
    (*paths, end), _said = read_directory(tmp_path, eng, ["--scope", str(path), "--pub", str(public)], "dir-most", data, capsys)
    assert {k: end[k] for k in counts} == counts and (len(paths), end["paths"], end["cut"]) == (1000, 1000, ["paths"]), end


# --- the sign-in walk over https, last, since the provider is made new for it and removed after it -----------------------------


@pytest.fixture
def https_lab(identity_lab, tmp_path, monkeypatch):
    """The provider over https, started before knight_net links knight-net's socket to the lanes daemon, under the home knight_net gives
    the test, so the run loop finds the authority's certificate where `knight lab up --https` keeps it."""
    if sys.platform == "darwin":
        pytest.skip("knight-net on a Mac starts Juice Shop alone and refuses the identity profile (docs/engineering/known-gaps.md); the CI stand-in runs this")
    with monkeypatch.context() as own:
        own.setenv("KNIGHT_HOME", str(tmp_path / "home"))
        started = contextlib.ExitStack()
        started.enter_context(livelab.identity_https())
    try:
        yield
    finally:
        with monkeypatch.context() as own:
            own.setenv("KNIGHT_HOME", str(tmp_path / "home"))
            started.close()


@live
@needs_opa
def test_the_sign_in_walk_over_https_reads_the_same_and_sends_nothing_where_no_certificate_passes(https_lab, knight_net, tmp_path, capsys):  # noqa: F811
    _net, flags, _lanes = knight_net
    eng = livelab.engagement("m6-idtls")
    path, public, _verified = livelab.staging_signed(tmp_path, eng, web_daemon="knight-net", targets=[TARGET],
                                                     environments=[{"target": TARGET, "environment": "staging"}])

    def walk(run_id: str, port: int) -> tuple[int, str, dict[str, Any], dict[str, Any]]:
        """One signed https walk at `port`, every check asked: the command's exit and output, the entry's data and the record."""
        call = tmp_path / f"{run_id}.json"
        call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "identity", "tool": "oidcflow", "profile": "flow", "target": TARGET,
                                    "inputs": {"scheme": "https", "port": port, "client_id": KEY["client"]["id"], "redirect": WALK_ROW["registered"],
                                               "checks": "redirect,state,pkce,nonce,audience"}}))
        signed = approve(path, public, call, tmp_path / f"{run_id}-approval.json")
        capsys.readouterr()
        code = cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), "--approval", str(signed), *flags])
        ((data, body),) = vouched(eng, run_id, "oidcflow")
        return code, capsys.readouterr().out, data, body

    # 1. Every answer the http walk reads, over a connection whose certificate the lab's own authority signed.
    code, out, data, body = walk("idp-tls", lab.HTTPS_PORT)
    assert code == 0 and data["status"] == "done", (out, data.get("reasons"))
    assert {(r["check"], r["variant"]): (r["outcome"], r["status"]) for r in body["sign_in_walks"]} == WALKED
    found = identity_findings(eng)
    assert {(f["standards"]["check"], f["standards"]["variant"]) for f in found} == WALK_FINDINGS, found
    assert {(f["location"]["scheme"], f["location"]["port"]) for f in found} == {("https", lab.HTTPS_PORT)}, found

    # 2. The control: at the provider's http port no certificate passes, so the call fails in the walk's own word and finds nothing.
    code, out, data, _body = walk("idp-tls-http-port", KEY["port"])
    assert code != 0 and data["status"] == "failed" and run.WALK_SENTENCES["tls_failed"] in json.dumps(data), (out, data)
    assert {f["id"] for f in identity_findings(eng)} == {f["id"] for f in found}
