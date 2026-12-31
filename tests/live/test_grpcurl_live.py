"""grpcurl's list profile against the bundled lab's gRPC server (lab/grpc/server.py), held to its answer key.

Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-7 job.
"""

from __future__ import annotations

import hashlib
import os
import shutil
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

import livelab
import sealed
from knight import lab, parse, paths, run
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_run import home, verified  # noqa: F401 - fixtures

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

KEY = yaml.safe_load((Path(__file__).resolve().parents[2] / "lab" / "answers" / "grpc.yaml").read_text(encoding="utf-8"))
REFLECTION = {f"/grpc.reflection.{version}.ServerReflection/ServerReflectionInfo" for version in ("v1", "v1alpha")}


@pytest.fixture(scope="module")
def grpc_lab(tmp_path_factory):
    """The gRPC server up over https too, under a Knight home of its own, since a module's fixture stands outside each test's; the
    certificate of the lab's authority."""
    with pytest.MonkeyPatch.context() as own:
        own.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("grpc-lab-home")))
        with livelab.grpc_profile(https=True):
            yield (lab.tls_folder() / lab.AUTHORITY_CERT).read_bytes()


def listed(home, name, scheme, port, authority):  # noqa: F811
    """One list call through run.execute, and the server's count of the calls it got by (port, method) meanwhile. `authority` is kept in
    this test's home first, where `knight lab up --https` keeps it. Failed before: it stood in another home, so the program trusted
    no certificate of the lab's, and the call for the wrong name was refused for that and not for its name."""
    paths.private_dir(lab.tls_folder())
    paths.replace_private(lab.tls_folder() / lab.AUTHORITY_CERT, authority)
    eng = livelab.engagement("grpc")
    _, public, scope_doc = livelab.signed(home.parent, eng, targets=["juice-shop.lab.test", KEY["host"], KEY["other_name"]])
    since = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    result = run.execute({"run_id": "grpc", "engagement": eng, "lane": "web", "tool": "grpcurl", "profile": "list", "target": name,
                          "inputs": {"scheme": scheme, "port": port}}, scope_doc, public)
    out = livelab.docker("logs", "--since", since, f"{lab.PROJECT}-grpc-1")
    assert out.returncode == 0, out.stderr
    lines = [line.split() for line in (out.stdout + out.stderr).splitlines() if line.startswith("CALL ")]
    # Over https the program read the pinned trust list with the lab's authority after it.
    handed = hashlib.sha256(lab.bundle()).hexdigest() if scheme == "https" else None
    assert sealed.body(result.record).get("lab_bundle_sha256") == handed, result.reasons
    return result, Counter((int(at), method) for _, at, method in lines)


def held_to_the_key(result, certificate):
    """The record is the answer key: every service, method, kind of stream, message and field, and nothing beside."""
    assert result.status == "done", result.reasons
    head, *rest = result.grpc_api
    assert (head["record"], head["reflection"], head["certificate"], head["cut"]) == ("reflection", "offered", certificate, [])
    assert {(r["record"], r["state"]) for r in rest} == {("service", "read"), ("message", "read")}
    services = {r["name"]: {m["name"]: {k: v for k, v in m.items() if k != "name"} for m in r["methods"]} for r in rest if r["record"] == "service"}
    messages = {r["name"]: {f["name"]: {k: v for k, v in f.items() if k != "name"} for f in r["fields"]} for r in rest if r["record"] == "message"}
    assert services == KEY["services"] and messages == KEY["messages"]
    assert len(rest) == len(services) + len(messages) == head["calls"] - 1
    # The comment that spells a method out behind the end of a block comment made none, and its text is not kept.
    assert KEY["not_a_method"] not in str(result.grpc_api)


def only_reflection(counted, port):
    """The server was asked on this port alone, and for its reflection service alone: no method of its own was called."""
    assert counted and {at for at, _ in counted} == {port}, counted
    assert sum(count for (_, method), count in counted.items() if method not in REFLECTION) == 0, counted


@live
def test_a_list_over_clear_text_is_the_answer_key_and_calls_no_method(verified, home, grpc_lab):  # noqa: F811
    port = KEY["ports"]["clear"]
    result, counted = listed(home, KEY["host"], "http", port, grpc_lab)
    held_to_the_key(result, "none")
    only_reflection(counted, port)


@live
def test_a_list_over_tls_on_an_odd_port_checks_the_certificate(verified, home, grpc_lab):  # noqa: F811
    port = KEY["ports"]["https"]
    result, counted = listed(home, KEY["host"], "https", port, grpc_lab)
    held_to_the_key(result, "checked")
    only_reflection(counted, port)


@live
def test_a_name_the_certificate_does_not_hold_is_refused_before_a_question(verified, home, grpc_lab):  # noqa: F811
    result, counted = listed(home, KEY["other_name"], "https", KEY["ports"]["https"], grpc_lab)
    assert (result.status, result.exit_code) == ("failed", 2) and not result.grpc_api, result.reasons
    assert counted == Counter()


@live
def test_a_port_without_reflection_reads_absent(verified, home, grpc_lab):  # noqa: F811
    port = KEY["ports"]["bare"]
    result, counted = listed(home, KEY["host"], "http", port, grpc_lab)
    assert result.status == "done", result.reasons
    [head] = result.grpc_api
    assert (head["reflection"], head["certificate"], head["cut"], head["services"], head["messages"]) == ("absent", "none", [], 0, 0)
    only_reflection(counted, port)


# What Knight's program printed in its own image for the lab's server, each on a network with no way out, on 2026-12-29: the
# list in clear text, the same over https, and the port with no reflection. Held to the key as the live tests hold a run.
RECORDED = Path(__file__).resolve().parents[1] / "fixtures" / "grpcurl"


def recorded(name, **changed):
    text = (RECORDED / name).read_text(encoding="utf-8")
    for old, new in changed.items():
        assert old in text, old
        text = text.replace(old, new)
    return SimpleNamespace(status="done", reasons=[], grpc_api=parse.grpcurl_list_v1(text.encode()))


def test_the_recorded_lists_are_the_answer_key():
    held_to_the_key(recorded("lab.json"), "none")
    held_to_the_key(recorded("lab-https.json"), "checked")
    [head] = recorded("lab-bare.json").grpc_api
    assert (head["reflection"], head["services"], head["messages"], head["calls"]) == ("absent", 0, 0, 1)


@pytest.mark.parametrize("changed", [{"ReadPast": "Extra"}, {"PastRecord": "PastRecordX"}, {"uint64": "uint32"}],
                         ids=["another method", "another message", "another field type"])
def test_a_list_that_is_not_the_answer_key_is_told_from_it(changed):
    with pytest.raises(AssertionError):
        held_to_the_key(recorded("lab.json", **changed), "none")
