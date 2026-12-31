"""The change log (src/knight/changelog.py): what a call that can change data on its target writes in the chain.

A call whose bound catalog row carries the never-auto effect data_change writes one `change` object in its
`call_started` entry, the commit written before its tool starts, and one `change_outcome` in its closing `call` entry.
Every other call's entries keep the bytes they had. Each test below failed
before src/knight/changelog.py existed, except the byte-for-byte tests, which pin what every other entry already was.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import pytest
import yaml
from opabin import needs_opa

import sealed
import test_replay as rp
import test_run as run_lab
from test_binding import inputs_for
from test_run import FakeDocker, docker, home, net_scope, verified  # noqa: F401 - fixtures
from knight import approval, audit, binding, changelog, commit, findings, profile, scope, tools
from knight import run as loop

KEYS = ("effect", "kind", "lane", "tool", "profile", "target", "scheme", "port", "finding", "source", "method", "path",
        "content_type", "body_sha256", "body_bytes", "request_sha256", "undo")
BODY = b'{"quantity": 1}'
MARK = "zq9marker7xk"


def starts() -> list[dict[str, Any]]:
    return [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]


def calls() -> list[dict[str, Any]]:
    return [e for e in audit.read("lab-001") if e["kind"] == "call"]


def signed_send(net_scope, tmp_path, call):  # noqa: F811 - the fixture's value, handed in
    return approval.sign(loop.execute(dict(call), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key")


def stop_after_commit(monkeypatch, fake, why="a stop that landed after the commit"):
    """The fake's run, with its stop asked after the commit answering `why`: the tool never starts, its commit stands."""
    real = fake.run

    def run(*args, stopped=None, commit=None, **kwargs):
        done: list[bool] = []

        def committed(**kw):
            said = commit(**kw)
            done.append(said is None)
            return said

        def ask(up):
            return why if done and done[-1] else (stopped(up) if stopped is not None else None)

        return real(*args, stopped=ask, commit=committed if commit is not None else None, **kwargs)

    monkeypatch.setattr(fake, "run", run)


# --- commit.entry_data: the one optional keyword -------------------------------------------------------------------


def test_entry_data_without_a_change_is_byte_for_byte_what_it_was():
    # Every call_started entry with no change is the bytes it was before the keyword.
    call = {"run_id": "r1", "lane": "web", "tool": "zap", "target": "juice-shop.lab.test"}
    daemon = {"name": "lanes", "host": "unix:///x", "id": "d1"}
    plain = commit.entry_data(call, daemon=daemon, plan=None, address="172.18.0.2")
    assert json.dumps(plain, sort_keys=True) == json.dumps(
        {"call_id": None, "run_id": "r1", "lane": "web", "tool": "zap", "plan": None, "daemon": daemon, "target": "juice-shop.lab.test", "address": "172.18.0.2"},
        sort_keys=True)
    full = commit.entry_data(call, daemon=daemon, plan={"sha256": "p"}, address="172.18.0.2", claim={"rank": 1}, spend={"nonce": "n"}, call_id="c1",
                             anchor_admin=True, anchor_sha256="a" * 64, source={"address": "172.18.0.9", "reason": None, "other": 1})
    assert json.dumps(full, sort_keys=True) == json.dumps(
        {"call_id": "c1", "run_id": "r1", "lane": "web", "tool": "zap", "plan": {"sha256": "p"}, "daemon": daemon, "target": "juice-shop.lab.test",
         "address": "172.18.0.2", "claim": {"rank": 1}, "spend": {"nonce": "n"}, "anchor_admin": True, "anchor_sha256": "a" * 64,
         "source": {"address": "172.18.0.9", "reason": None}}, sort_keys=True)
    assert commit.entry_data(call, daemon=daemon, plan=None, address="172.18.0.2", change=None) == plain


def test_entry_data_writes_the_change_only_when_given():
    call = {"run_id": "r1", "lane": "web", "tool": "replay", "target": "juice-shop.lab.test"}
    change = {"effect": "data_change"}
    data = commit.entry_data(call, daemon={}, plan=None, address="172.18.0.2", change=change)
    assert data["change"] == change and set(data) - {"change"} == set(commit.entry_data(call, daemon={}, plan=None, address="172.18.0.2"))


# --- changelog.change, by kind ---------------------------------------------------------------------------------------


def bound_for(lane: str, tool: str, prof: str, inputs: dict[str, Any] | None = None) -> dict[str, Any]:
    return binding.members(lane, tool, prof, inputs if inputs is not None else inputs_for(lane, tool, prof))


def send_slots(method: str, path: str = "/api/BasketItems", body: bytes = BODY) -> dict[str, str]:
    return {"replay.host_header": "juice-shop.lab.test:3000", "replay.method": method, "replay.path": path,
            "replay.body_encoded": findings.REPLAY_BODY_PREFIX + base64.b64encode(body).decode("ascii")}


def send_call_data(method: str = "POST", path: str = "/api/BasketItems", body: bytes = BODY) -> tuple[dict, dict, dict, dict]:
    pin = hashlib.sha256(body).hexdigest()
    inputs = {"finding": "F-" + "1" * 24, "scheme": "http", "port": 3000, "body": pin}
    call = {"engagement": "lab-001", "run_id": "s1", "lane": "web", "tool": "replay", "profile": "send", "target": "juice-shop.lab.test", "inputs": inputs,
            "replay_of": {"finding": inputs["finding"], "tool": "zap", "profile": "active", "request_sha256": "b" * 64}}
    values = {**inputs, "content_type": "application/json", "sends": 1, "ordinal": 1}
    return call, bound_for("web", "replay", "send", inputs), send_slots(method, path, body), values


@pytest.mark.parametrize(("method", "undo"), [("POST", "delete_created"), ("PUT", "restore_prior"), ("PATCH", "restore_prior"), ("DELETE", "restore_from_backup")])
def test_the_undo_word_for_each_method_comes_from_the_table(method, undo):
    body = b"" if method == "DELETE" else BODY
    call, bound, slots, values = send_call_data(method, body=body)
    change, refused = changelog.change(call, bound, slots, values, 3000)
    assert refused is None and change is not None
    assert change["undo"] == undo == changelog.UNDO[method]
    assert tuple(change) == KEYS == changelog.KEYS


def test_a_send_change_holds_every_key_from_the_hashed_members():
    call, bound, slots, values = send_call_data()
    change, refused = changelog.change(call, bound, slots, values, 3000)
    assert refused is None
    assert change == {
        "effect": "data_change", "kind": "replay", "lane": "web", "tool": "replay", "profile": "send", "target": "juice-shop.lab.test",
        "scheme": "http", "port": 3000, "finding": "F-" + "1" * 24, "source": {"tool": "zap", "profile": "active"}, "method": "POST",
        "path": "/api/BasketItems", "content_type": "application/json", "body_sha256": hashlib.sha256(BODY).hexdigest(), "body_bytes": len(BODY),
        "request_sha256": "b" * 64, "undo": "delete_created"}
    # With no body nothing names a content type, whatever the input says (choice B).
    call, bound, slots, values = send_call_data(body=b"")
    empty, _ = changelog.change(call, bound, slots, values, 3000)
    assert empty is not None and (empty["content_type"], empty["body_bytes"], empty["body_sha256"]) == (None, 0, hashlib.sha256(b"").hexdigest())


def test_a_race_change_holds_every_send_key_and_its_burst_and_a_send_change_keeps_its_bytes():
    # One race call is one change, its copies counted in one more key, burst, after the send keys, as a
    # seeded scan adds seeds. A send call's change is exactly KEYS, as before.
    call, _, slots, values = send_call_data()
    race_call = {**call, "profile": "race", "inputs": {**call["inputs"], "sends": 5, "limit": 1}}
    bound = bound_for("web", "replay", "race", race_call["inputs"])
    race, refused = changelog.change(race_call, bound, slots, {**values, "sends": 5, "limit": 1}, 3000)
    assert refused is None and race is not None
    assert tuple(race) == (*KEYS, "burst") and race["burst"] == 5 and race["kind"] == "replay" and race["profile"] == "race"
    send, _ = changelog.change(*send_call_data(), 3000)
    assert send is not None and tuple(send) == KEYS
    assert changelog.KINDS[("replay", "race")] == "replay"


# Part 15's blocking run: a race call's change refuses a count of copies off 2 to 10, or one that is
# no whole number, in BURST_REFUSED's words. No test reached the refusal, since the race profile and the run loop hold
# the sends input to that range first; with the return deleted, the change was written with that count as its burst.


@pytest.mark.parametrize("sends", [1, 11, 0, True, "5", None])
def test_a_race_change_refuses_a_count_of_copies_off_two_to_ten_in_its_own_words(sends):
    call, _, slots, values = send_call_data()
    race_call = {**call, "profile": "race", "inputs": {**call["inputs"], "sends": 5, "limit": 1}}
    bound = bound_for("web", "replay", "race", race_call["inputs"])
    race, refused = changelog.change(race_call, bound, slots, {**values, "sends": sends, "limit": 1}, 3000)
    assert (race, refused) == (None, changelog.BURST_REFUSED)


@pytest.mark.parametrize("path", ["api/x", "//x", "/a\\b", "/a b", "/" + "a" * 1024, "/a#b", "/é"])
def test_a_path_out_of_origin_form_or_over_1024_characters_is_refused_and_never_written(path):
    # The path is the one value a target chose, so it is written only as the bound slot, held
    # to origin form and 1,024 characters. findings.request holds it first; this is the change log's own hold.
    call, bound, slots, values = send_call_data(path=path)
    change, refused = changelog.change(call, bound, slots, values, 3000)
    assert change is None and refused == changelog.PATH_REFUSED
    assert path not in refused


def test_a_scan_and_a_call_write_the_same_keys_with_no_request():
    scan, refused = changelog.change({**run_lab.ZAP_ACTIVE}, bound_for("web", "zap", "active", run_lab.ZAP_ACTIVE["inputs"]), {}, run_lab.ZAP_ACTIVE["inputs"], 3000)
    assert refused is None and scan is not None and tuple(scan) == KEYS
    assert (scan["kind"], scan["scheme"], scan["port"], scan["undo"]) == ("scan", "http", 3000, "see_evidence")
    assert all(scan[k] is None for k in ("finding", "source", "method", "path", "content_type", "body_sha256", "body_bytes", "request_sha256"))
    for name in ("call", "call_token"):
        inputs = inputs_for("mcp", "mcp-call", name)
        mcp = {"engagement": "lab-001", "run_id": "m1", "lane": "mcp", "tool": "mcp-call", "profile": name, "target": "mcp.lab.test", "inputs": inputs}
        got, refused = changelog.change(mcp, bound_for("mcp", "mcp-call", name, inputs), {"mcp.scheme": "https", "mcp.path": "/mcp"}, inputs, 80)
        assert refused is None and got is not None and tuple(got) == KEYS
        assert (got["kind"], got["undo"], got["method"], got["path"]) == ("call", "see_evidence", None, None)
        # A call's scheme is the slot the harness filled from the signed scope: it has no scheme input.
        assert got["scheme"] == "https" and "scheme" not in inputs


# smugglex's scan profile carries data_change, so a call of it is logged as a scan, like ZAP's
# active scan, on the call's scheme and one port. Failed before the fix: there was no smugglex profile to bind, and
# KINDS named no smugglex row.
def test_a_smugglex_scan_call_writes_a_scan_change_on_its_scheme_and_port():
    inputs = {"scheme": "http", "port": 8080, "max_payloads": 20, "timeout": 5}
    call = {"engagement": "lab-001", "run_id": "sx1", "lane": "web", "tool": "smugglex", "profile": "scan", "target": "edge.lab.test", "inputs": inputs}
    change, refused = changelog.change(call, bound_for("web", "smugglex", "scan", inputs), {}, inputs, 8080)
    assert refused is None and change is not None and tuple(change) == KEYS
    assert changelog.KINDS[("smugglex", "scan")] == "scan"
    assert (change["kind"], change["tool"], change["profile"], change["target"]) == ("scan", "smugglex", "scan", "edge.lab.test")
    assert (change["scheme"], change["port"], change["undo"]) == ("http", 8080, "see_evidence")
    assert all(change[k] is None for k in ("finding", "source", "method", "path", "content_type", "body_sha256", "body_bytes", "request_sha256"))


# The Web Cache Vulnerability Scanner's scan profile carries data_change, so a call of it is a
# scan as well, on http and one port. Failed before the fix: there was no profile to bind, and KINDS named no row.
def test_a_cache_scanner_scan_call_writes_a_scan_change_on_its_scheme_and_port():
    inputs = {"scheme": "http", "port": 8080, "timeout": 10}
    tool = "web-cache-vulnerability-scanner"
    call = {"engagement": "lab-001", "run_id": "wc1", "lane": "web", "tool": tool, "profile": "scan", "target": "edge.lab.test", "inputs": inputs}
    change, refused = changelog.change(call, bound_for("web", tool, "scan", inputs), {}, inputs, 8080)
    assert refused is None and change is not None and tuple(change) == KEYS
    assert changelog.KINDS[(tool, "scan")] == "scan"
    assert (change["kind"], change["tool"], change["profile"], change["target"]) == ("scan", tool, "scan", "edge.lab.test")
    assert (change["scheme"], change["port"], change["undo"]) == ("http", 8080, "see_evidence")
    assert all(change[k] is None for k in ("finding", "source", "method", "path", "content_type", "body_sha256", "body_bytes", "request_sha256"))


def test_a_call_with_no_data_change_writes_none_and_one_with_no_kind_is_refused():
    for lane, tool, prof in (("web", "zap", "baseline"), ("web", "replay", "request"), ("web", "replay", "active"), ("scout", "nmap", None)):
        call = {"lane": lane, "tool": tool, "profile": prof, "target": "juice-shop.lab.test"}
        assert changelog.change(call, bound_for(lane, tool, prof), {}, {}, None) == (None, None)
    # A profile the catalog gives data_change and the table names no kind for is refused, so it never runs unlogged.
    bound = bound_for("web", "zap", "active", run_lab.ZAP_ACTIVE["inputs"])
    other = {**run_lab.ZAP_ACTIVE, "tool": "sqlmap", "profile": "dump"}
    assert changelog.change(other, bound, {}, {}, 3000) == (None, changelog.NO_KIND)


# --- the run loop ----------------------------------------------------------------------------------------------------


def lab_send(monkeypatch, tmp_path, home, body=BODY, method="POST"):  # noqa: F811 - the fixture's value, handed in
    lanes, net = rp.net_lab(monkeypatch, tmp_path)
    f = rp.active_findings(method)[method]
    call = rp.send_call(f, rp.member(home, body))
    sha256 = rp.built(f, "application/json" if body else None, body)
    return lanes, net, f, call, sha256


@needs_opa
def test_a_send_call_writes_one_change_in_its_commit_entry_and_one_outcome_in_its_call_entry(net_scope, home, tmp_path, monkeypatch):
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    seen: list[list[dict]] = []

    def answer(r):
        # The tool runs only once the commit is in the chain, its change with it.
        seen.append(starts())
        return run_lab.replies(sha256, sends=1)

    net.answers["replay.send"] = answer
    done = loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert done.status == "done", done.reasons
    (start,) = starts()
    assert seen == [[start]]
    assert start["data"]["change"] == {
        "effect": "data_change", "kind": "replay", "lane": "web", "tool": "replay", "profile": "send", "target": "juice-shop.lab.test",
        "scheme": "http", "port": 3000, "finding": f["id"], "source": {"tool": "zap", "profile": "active"}, "method": "POST",
        "path": f["location"]["path"], "content_type": "application/json", "body_sha256": hashlib.sha256(BODY).hexdigest(), "body_bytes": len(BODY),
        "request_sha256": sha256, "undo": "delete_created"}
    entry = calls()[-1]["data"]
    assert entry["start_entry"] == start["seq"] and entry["change_outcome"] == {"sent": True, "status": 200, "replied": True}
    # The sealed run record holds the same outcome, and never the change itself, which lives in the chain alone.
    record = json.loads(sealed.text(done.record))
    assert record["change_outcome"] == entry["change_outcome"] and "change" not in record
    assert changelog.entries(audit.read("lab-001")) == [
        {"start_entry": start["seq"], "change": start["data"]["change"], "call_entry": calls()[-1]["seq"], "outcome": entry["change_outcome"]}]


@needs_opa
def test_one_approval_spent_is_one_change_and_its_second_use_logs_none(net_scope, home, tmp_path, monkeypatch):
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    net.answers["replay.send"] = lambda r: run_lab.replies(sha256, sends=1)
    signed = signed_send(net_scope, tmp_path, call)
    reader = loop.replay_reader([call], "lab-001")
    assert loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=reader).status == "done"
    second = loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=reader)
    assert second.status == "refused" and len(starts()) == 1 and len(net.tools) == 1, (second.status, second.reasons, second.detail)
    assert "change_outcome" not in calls()[-1]["data"]


@needs_opa
def test_change_outcome_is_false_when_the_tool_never_started_and_null_when_nothing_proves_a_send(net_scope, home, tmp_path, monkeypatch):
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    reader = loop.replay_reader([call], "lab-001")
    # Stopped after its commit, before its tool: the change stands, nothing was sent.
    with monkeypatch.context() as m:
        stop_after_commit(m, net)
        stopped = loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=reader)
    assert stopped.status == "refused" and net.tools == []
    assert starts()[-1]["data"]["change"]["kind"] == "replay"
    assert calls()[-1]["data"]["change_outcome"] == {"sent": False, "status": None, "replied": False}
    # The tool ran and printed nothing Knight keeps: whether it wrote the request is not known, so it is null.
    net.answers["replay.send"] = lambda r: b""
    empty = loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=reader)
    assert empty.status == "failed" and len(net.tools) == 1, (empty.status, empty.reasons, empty.detail)
    assert calls()[-1]["data"]["change_outcome"] == {"sent": None, "status": None, "replied": False}


@needs_opa
def test_a_commit_that_cannot_be_written_starts_no_tool_and_logs_no_change(net_scope, home, tmp_path, monkeypatch):
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    net.answers["replay.send"] = lambda r: run_lab.replies(sha256, sends=1)
    real = audit.append

    def append(engagement, kind, data, **kw):
        if kind == audit.CALL_STARTED:
            raise audit.AuditError("the chain refused the commit, for this test")
        return real(engagement, kind, data, **kw)

    signed = signed_send(net_scope, tmp_path, call)
    monkeypatch.setattr(audit, "append", append)
    result = loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert result.status == "refused" and net.tools == [] and starts() == []
    assert "change_outcome" not in calls()[-1]["data"]


@needs_opa
def test_a_refused_call_writes_no_change(net_scope, verified, home, tmp_path, monkeypatch):
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    reader = loop.replay_reader([call], "lab-001")
    unsigned = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=reader)
    lanes_signed = approval.sign(loop.execute(dict(call), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    off_net = loop.execute(dict(call), verified[0], verified[2], approval_doc=lanes_signed, allow_rootful=True, reader=reader)
    absent = rp.send_call(f, hashlib.sha256(b"never written").hexdigest())
    no_member = loop.execute(absent, *net_scope, allow_rootful=True, reader=reader)
    assert [r.status for r in (unsigned, off_net, no_member)] == ["refused"] * 3
    assert starts() == [] and net.tools == [] and lanes.tools == []
    assert not [c for c in calls() if "change_outcome" in c["data"]]


@needs_opa
def test_no_text_the_target_wrote_reaches_the_change_or_its_outcome(net_scope, home, tmp_path, monkeypatch):
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)

    def hostile(r):
        line = json.loads(run_lab.replies(sha256, sends=1))
        line["headers"] = [["Server", MARK], [MARK, MARK]]
        line["body_b64"] = base64.b64encode(MARK.encode()).decode()
        return (json.dumps(line) + "\n").encode()

    net.answers["replay.send"] = hostile
    done = loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert done.status == "done", done.reasons
    assert MARK not in json.dumps(starts()[-1]["data"]["change"]) and MARK not in json.dumps(calls()[-1]["data"]["change_outcome"])


@needs_opa
def test_a_zap_active_call_writes_a_scan_change_whose_outcome_is_never_sent_true(net_scope, home, tmp_path, monkeypatch):
    lanes, net, _ = run_lab._two_daemons(monkeypatch, tmp_path)
    run_lab._net_rows(monkeypatch)
    net.answers["zap.active"] = lambda r: run_lab.ZAP_JUICE_SHOP.read_bytes()
    signed = approval.sign(loop.execute(dict(run_lab.ZAP_ACTIVE), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key")
    done = loop.execute(dict(run_lab.ZAP_ACTIVE), *net_scope, approval_doc=signed)
    assert done.status == "done", done.reasons
    change = starts()[-1]["data"]["change"]
    assert (change["kind"], change["tool"], change["profile"], change["undo"], change["path"]) == ("scan", "zap", "active", "see_evidence", None)
    # Knight cannot count which of a scan's requests landed, so a scan that ran is null, never true.
    assert calls()[-1]["data"]["change_outcome"] == {"sent": None, "status": None, "replied": None}
    stop_after_commit(monkeypatch, net)
    signed = approval.sign(loop.execute(dict(run_lab.ZAP_ACTIVE), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key")
    stopped = loop.execute(dict(run_lab.ZAP_ACTIVE), *net_scope, approval_doc=signed)
    assert stopped.status == "refused"
    assert calls()[-1]["data"]["change_outcome"] == {"sent": False, "status": None, "replied": None}


SEEDS = ["/rest/products/search?q=apple", "/api/Quantitys?limit=1"]


def test_a_seeded_scan_names_its_seeds_sorted_and_an_unseeded_one_keeps_its_keys():
    # A seeded scan's change names the paths it opened first, sorted, so an
    # abandoned one still says where it went. A call with no seeds writes exactly the keys it wrote before seeds existed,
    # so no entry, golden or record of an unseeded call moves.
    inputs = {**run_lab.ZAP_ACTIVE["inputs"], "seeds": SEEDS}
    values = profile.load("web", "zap", catalog_profile="active").values(inputs)
    seeded, refused = changelog.change({**run_lab.ZAP_ACTIVE, "inputs": inputs}, bound_for("web", "zap", "active", inputs), {}, values, 3000)
    assert refused is None and seeded is not None
    assert tuple(seeded) == (*KEYS, "seeds") and seeded["seeds"] == sorted(SEEDS)
    plain_values = profile.load("web", "zap", catalog_profile="active").values(run_lab.ZAP_ACTIVE["inputs"])
    assert plain_values["seeds"] == []
    plain, _ = changelog.change({**run_lab.ZAP_ACTIVE}, bound_for("web", "zap", "active", run_lab.ZAP_ACTIVE["inputs"]), {}, plain_values, 3000)
    assert plain is not None and tuple(plain) == KEYS and "seeds" not in plain
    # The change sorts the seeds itself, so a values map that came unsorted still writes them sorted:
    # profile.values sorts them first today, and the change log does not rest on that.
    unsorted = {**values, "seeds": list(reversed(sorted(SEEDS)))}
    resorted, _ = changelog.change({**run_lab.ZAP_ACTIVE, "inputs": inputs}, bound_for("web", "zap", "active", inputs), {}, unsorted, 3000)
    assert resorted is not None and resorted["seeds"] == sorted(SEEDS) and unsorted["seeds"] != sorted(SEEDS)
    # Only a scan names seeds: a send or a call has no seeds input to name.
    call, bound, slots, values = send_call_data()
    sent, _ = changelog.change(call, bound, slots, {**values, "seeds": SEEDS}, 3000)
    assert sent is not None and "seeds" not in sent


@needs_opa
def test_a_seeded_zap_active_call_writes_its_seeds_in_its_start_entry(net_scope, home, tmp_path, monkeypatch):
    lanes, net, _ = run_lab._two_daemons(monkeypatch, tmp_path)
    run_lab._net_rows(monkeypatch)
    net.answers["zap.active"] = lambda r: run_lab.ZAP_JUICE_SHOP.read_bytes()
    call = {**run_lab.ZAP_ACTIVE, "inputs": {**run_lab.ZAP_ACTIVE["inputs"], "seeds": SEEDS}}
    signed = approval.sign(loop.execute(dict(call), *net_scope, dry_run=True).call, "operator-1", tmp_path / "net.key")
    done = loop.execute(dict(call), *net_scope, approval_doc=signed)
    assert done.status == "done", done.reasons
    assert starts()[-1]["data"]["change"]["seeds"] == sorted(SEEDS)


@needs_opa
def test_a_call_without_data_change_keeps_its_entries_shape(net_scope, home, tmp_path, monkeypatch):
    lanes, net, _ = run_lab._two_daemons(monkeypatch, tmp_path)
    run_lab._net_rows(monkeypatch)
    assert loop.execute(dict(run_lab.ZAP_SCAN), *net_scope).status == "done"
    (start,) = starts()
    assert "change" not in start["data"] and "change_outcome" not in calls()[-1]["data"]
    # A start on knight-net names its generation; a call without data change adds no other key.
    assert set(start["data"]) <= {"call_id", "run_id", "lane", "tool", "plan", "daemon", "target", "address", "deadline", "claim", "spend",
                                  "anchor_admin", "anchor_sha256", "source", "generation"}
    assert changelog.entries(audit.read("lab-001")) == []


def test_the_reader_pairs_each_change_with_its_outcome_and_shows_an_abandoned_call_with_none():
    change = {"effect": "data_change", "kind": "replay"}
    chain = [
        {"seq": 3, "kind": audit.CALL_STARTED, "data": {"run_id": "a", "change": change}},
        {"seq": 4, "kind": audit.CALL_STARTED, "data": {"run_id": "b"}},
        {"seq": 5, "kind": audit.CALL_STARTED, "data": {"run_id": "c", "change": change}},
        {"seq": 6, "kind": "call", "data": {"start_entry": 4}},
        {"seq": 7, "kind": "call", "data": {"start_entry": 3, "change_outcome": {"sent": True, "status": 201, "replied": True}}},
        {"seq": 8, "kind": "call", "data": {"start_entry": 99, "change_outcome": {"sent": True}}},
        {"seq": "x", "kind": audit.CALL_STARTED, "data": {"change": change}},
        {"seq": 9, "kind": audit.CALL_STARTED, "data": "not a mapping"},
    ]
    assert changelog.entries(chain) == [
        {"start_entry": 3, "change": change, "call_entry": 7, "outcome": {"sent": True, "status": 201, "replied": True}},
        {"start_entry": 5, "change": change, "call_entry": None, "outcome": None},
    ]


@needs_opa
def test_a_send_whose_tool_printed_a_line_with_no_request_hash_does_not_read_as_sent(net_scope, home, tmp_path, monkeypatch):
    # The tool prints request_sha256 null when it did not write the request whole (a
    # refused connection, a partial write). The call can still end done, so the change log, not the status, says
    # whether the request went out, and here it says it is not known.
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)

    def unwritten(r):
        line = json.loads(run_lab.replies(sha256, sends=1))
        line.update(request_sha256=None, status=None, headers=[], error="connect refused")
        return (json.dumps(line) + "\n").encode()

    net.answers["replay.send"] = unwritten
    loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert calls()[-1]["data"]["change_outcome"] == {"sent": None, "status": None, "replied": False}


# --- the change log after its first fixes ------------------------------------------------------------------------


@pytest.mark.parametrize("encoded", ["", "AAAA", "b64:@@@", "b64:QQ", "B64:QQ=="])
def test_a_body_slot_that_is_not_the_prefix_and_base64_is_refused(encoded):
    # The change re-reads the body from the slot the argument hash binds, and refuses any other spelling.
    call, bound, slots, values = send_call_data()
    slots["replay.body_encoded"] = encoded
    assert changelog.change(call, bound, slots, values, 3000) == (None, changelog.BODY_REFUSED)


@needs_opa
def test_a_refused_change_stops_the_call_in_the_run_loop(net_scope, home, tmp_path, monkeypatch):
    # A change the change log refuses refuses the call before the dry run returns, so it is never signed and
    # never runs unlogged: a data_change profile with no kind, and a path the change log will not name.
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    reader = loop.replay_reader([call], "lab-001")
    with monkeypatch.context() as m:
        m.delitem(changelog.KINDS, ("replay", "send"))
        for dry_run in (True, False):
            result = loop.execute(dict(call), *net_scope, dry_run=dry_run, allow_rootful=True, reader=reader)
            assert (result.status, result.reasons) == ("refused", [changelog.NO_KIND])
    with monkeypatch.context() as m:
        m.setattr(changelog.web, "MAX_PATH", 3)
        result = loop.execute(dict(call), *net_scope, dry_run=True, allow_rootful=True, reader=reader)
        assert (result.status, result.reasons) == ("refused", [changelog.PATH_REFUSED])
    assert starts() == [] and net.tools == [] and lanes.tools == []


def stop_before_commit(monkeypatch, fake, why="a stop that landed before the commit"):
    """The fake's run, with every stop it asks answering `why`: the call never commits."""
    real = fake.run
    monkeypatch.setattr(fake, "run", lambda *args, stopped=None, **kwargs: real(*args, stopped=lambda up: why, **kwargs))


@needs_opa
def test_each_refused_call_says_why_and_writes_no_change(net_scope, verified, home, tmp_path, monkeypatch):
    # Each refusal named with its own reason, the approval's second use among them (the commit's check
    # refuses it at its spent nonce, before entry_data fills anything), and a call stopped before its commit.
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    net.answers["replay.send"] = lambda r: run_lab.replies(sha256, sends=1)
    reader = loop.replay_reader([call], "lab-001")
    unsigned = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=reader)
    assert unsigned.reasons == [rp.NEEDS_OWN_SIGNATURE]
    lanes_signed = approval.sign(loop.execute(dict(call), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    off_net = loop.execute(dict(call), verified[0], verified[2], approval_doc=lanes_signed, allow_rootful=True, reader=reader)
    assert "replay/send is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon lanes" in off_net.reasons
    absent = hashlib.sha256(b"never written").hexdigest()
    no_member = loop.execute(rp.send_call(f, absent), *net_scope, allow_rootful=True, reader=reader)
    assert no_member.reasons == [f"input body: no member file inputs/{absent} under the Knight home for its pinned hash"]
    with monkeypatch.context() as m:
        stop_before_commit(m, net)
        stopped = loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=reader)
    assert stopped.status == "refused" and "a stop that landed before the commit" in stopped.reasons[0]
    assert starts() == [] and net.tools == [] and lanes.tools == []
    signed = signed_send(net_scope, tmp_path, call)
    assert loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=reader).status == "done"
    (spent,) = starts()
    second = loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=reader)
    assert (second.status, second.reasons) == ("refused", [commit.already_spent(signed["nonce"], spent["seq"])])
    assert len(starts()) == 1 and len(net.tools) == 1
    assert [c["data"]["status"] for c in calls() if "change_outcome" in c["data"]] == ["done"]


@needs_opa
@pytest.mark.parametrize(("line", "outcome"), [
    ({"request_sha256": None, "status": 201}, {"sent": None, "status": 201, "replied": True}),
    ({"status": None, "headers": [], "error": "the connection was reset after the request was written"}, {"sent": True, "status": None, "replied": False}),
])
def test_sent_reads_the_request_hash_and_not_the_reply_status(net_scope, home, tmp_path, monkeypatch, line, outcome):
    # A reply with no request hash is not a send, and a request written whole with no reply is one.
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)

    def printed(r):
        got = json.loads(run_lab.replies(sha256, sends=1))
        got.update(line)
        return (json.dumps(got) + "\n").encode()

    net.answers["replay.send"] = printed
    loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert calls()[-1]["data"]["change_outcome"] == outcome


def test_the_reader_names_the_closing_entry_of_an_abandoned_change_and_no_outcome(home):
    # A commit with a change whose call never closed is shown with no closing entry; once reconcile closes it
    # as abandoned, with no change_outcome, the reader pairs that entry, with no outcome, and never fails on it. Both
    # entries are written by the real chain writer, the commit by commit.entry_data and the closer in the shape
    # reconcile writes (status abandoned, its start_entry).
    call, bound, slots, values = send_call_data()
    change, _ = changelog.change(call, bound, slots, values, 3000)
    data = commit.entry_data(call, daemon={"name": "knight-net", "host": "unix:///x", "id": "net-1"}, plan=None, address="172.18.0.2", change=change)
    start = audit.append("lab-001", audit.CALL_STARTED, data)
    assert changelog.entries(audit.read("lab-001")) == [{"start_entry": start["seq"], "change": change, "call_entry": None, "outcome": None}]
    closer = audit.append("lab-001", "call", {"status": "abandoned", "start_entry": start["seq"], "run_id": "s1", "reasons": ["abandoned for this test"]})
    assert changelog.entries(audit.read("lab-001")) == [{"start_entry": start["seq"], "change": change, "call_entry": closer["seq"], "outcome": None}]


# --- mutation on the change log commits: the survivors' tests --------------------------------------------------------


def test_an_outcome_is_settled_once_and_reads_no_control_record():
    # A settled outcome handed back is kept as it is, never read again as a pending scan; and a control send's record,
    # which the send profile never asks for, never counts as the send.
    replies = [{"send": 1, "request_sha256": "a" * 64, "status": 201}]
    settled = changelog.outcome(changelog.pending({"kind": "replay", "request_sha256": "a" * 64}), replies)
    assert settled == {"sent": True, "status": 201, "replied": True}
    assert changelog.outcome(settled, None) == settled
    control = [{"send": 2, "control": True, "request_sha256": "a" * 64, "status": 200}]
    assert changelog.outcome(changelog.pending({"kind": "replay", "request_sha256": "a" * 64}), control) == {"sent": None, "status": None, "replied": False}


def test_every_change_log_function_names_types_that_resolve():
    # The module's annotations name what each function takes and gives; resolving them catches an import they need.
    import typing

    for fn in (changelog.effects, changelog.change, changelog.pending, changelog.outcome, changelog.entries):
        assert typing.get_type_hints(fn), fn.__name__


# --- more on the change log -----------------------------------------------------------


def test_sent_is_true_only_when_the_reply_carries_the_changes_own_request_hash():
    # A reply record whose request hash is another hash is not this change's send, so it reads null, never true.
    call, bound, slots, values = send_call_data()
    change, _ = changelog.change(call, bound, slots, values, 3000)
    state = changelog.pending(change)
    own = [{"send": 1, "request_sha256": change["request_sha256"], "status": 201}]
    other = [{"send": 1, "request_sha256": "c" * 64, "status": 201}]
    assert changelog.outcome(dict(state), own) == {"sent": True, "status": 201, "replied": True}
    assert changelog.outcome(dict(state), other) == {"sent": None, "status": 201, "replied": True}


@pytest.mark.parametrize("method", ["GET", "HEAD", "TRACE", "post", ""])
def test_a_send_whose_method_has_no_undo_word_is_refused_in_fixed_words(method):
    # An unknown method ends in a fixed refusal, as a profile with no kind does, never in a raised error.
    call, bound, slots, values = send_call_data()
    slots["replay.method"] = method
    assert changelog.change(call, bound, slots, values, 3000) == (None, changelog.METHOD_REFUSED)
    del slots["replay.method"]
    assert changelog.change(call, bound, slots, values, 3000) == (None, changelog.METHOD_REFUSED)


@pytest.mark.parametrize("source", [None, "zap/active", {}, {"finding": "F-1", "tool": "zap", "profile": "active"},
                                    {"finding": "F-1", "tool": "zap", "profile": "active", "request_sha256": None}])
def test_a_send_with_no_replay_source_is_refused_in_fixed_words(source):
    # A send with no replay source, or one missing a key the change names, is refused, never a raised error.
    call, bound, slots, values = send_call_data()
    if source is None:
        del call["replay_of"]
    else:
        call["replay_of"] = source
    assert changelog.change(call, bound, slots, values, 3000) == (None, changelog.NO_SOURCE)


@needs_opa
def test_a_send_the_change_log_refuses_for_its_method_ends_refused_with_its_record(net_scope, home, tmp_path, monkeypatch):
    # Through the run loop: the refusal is the call's, before the dry run returns, and its run record is written.
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    reader = loop.replay_reader([call], "lab-001")
    with monkeypatch.context() as m:
        m.delitem(changelog.UNDO, "POST")
        result = loop.execute(dict(call), *net_scope, allow_rootful=True, reader=reader)
    assert (result.status, result.reasons) == ("refused", [changelog.METHOD_REFUSED])
    assert result.record is not None and sealed.body(result.record)["status"] == "refused"
    assert calls()[-1]["data"]["reasons"] == [changelog.METHOD_REFUSED]
    assert starts() == [] and net.tools == [] and lanes.tools == []


def osint_data_change(catalog: dict[str, Any]) -> list[str]:
    """Each tool of the osint lane whose catalog row, for the tool or one of its profiles, carries data_change."""
    found = []
    for name, row in sorted(catalog.items()):
        if "osint" not in (row.get("lanes") or []):
            continue
        effects = [*(row.get("never_auto") or []), *[e for es in (row.get("profile_never_auto") or {}).values() for e in es]]
        if changelog.EFFECT in effects:
            found.append(name)
    return found


def test_no_tool_of_the_osint_lane_carries_the_data_change_effect():
    # The osint lane writes its own start entry (osint.execute) and never asks the change log, so a tool of that
    # lane given data_change would run with no change in its commit; this fails the day the catalog gives one the effect.
    from knight import tools

    catalog = tools.catalog()
    assert osint_data_change(catalog) == []
    name = next(n for n, row in sorted(catalog.items()) if "osint" in (row.get("lanes") or []))
    assert osint_data_change({**catalog, name: {**catalog[name], "never_auto": [changelog.EFFECT]}}) == [name]
    assert osint_data_change({**catalog, name: {**catalog[name], "profile_never_auto": {"x": [changelog.EFFECT]}}}) == [name]


@needs_opa
@pytest.mark.parametrize("how", ["killed", "timed out"])
def test_a_send_whose_tool_was_killed_or_timed_out_reads_null(net_scope, home, tmp_path, monkeypatch, how):
    # The read's missing tests: a tool killed, or killed at its timeout, may have written the request first, so null.
    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    if how == "killed":
        net.answers["replay.send"] = lambda r: (137, b"", b"")
    else:
        net.answers["replay.send"] = lambda r: run_lab.replies(sha256, sends=1)
        net.hang = lambda r: not r.resolving
    result = loop.execute(dict(call), *net_scope, approval_doc=signed_send(net_scope, tmp_path, call), allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    assert result.status == "failed" and len(net.tools) == 1, result.reasons
    assert starts()[-1]["data"]["change"]["kind"] == "replay"
    assert calls()[-1]["data"]["change_outcome"] == {"sent": None, "status": None, "replied": False}


@needs_opa
def test_an_mcp_call_through_the_run_loop_writes_its_change_and_a_null_outcome(verified, home, monkeypatch):
    # The read's missing tests: an mcp-call call's change is written by the run loop itself, before its tool starts.
    import copy

    import fakebackend

    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}, rootless=True))
    seen: list[list[dict]] = []

    def answer(r):
        seen.append(starts())
        return (run_lab.MCP_CALL_FIXTURES / "call-ok.json").read_bytes()

    fake.answers["mcp-call.call"] = answer
    signed_scope = dict(verified[0], mcp_servers=[run_lab.MCP_SERVER])
    dry = loop.execute(copy.deepcopy(run_lab.CALL), signed_scope, verified[2], dry_run=True)
    signed = approval.sign(dry.call, "operator-1", verified[1])
    result = loop.execute(copy.deepcopy(run_lab.CALL), signed_scope, verified[2], approval_doc=signed)
    assert result.status == "done", (result.reasons, result.detail)
    (start,) = starts()
    assert seen == [[start]]
    assert start["data"]["change"] == {**dict.fromkeys(KEYS), "effect": "data_change", "kind": "call", "lane": "mcp", "tool": "mcp-call",
                                       "profile": "call", "target": "juice-shop.lab.test", "scheme": "http", "port": 8080, "undo": "see_evidence"}
    assert calls()[-1]["data"]["change_outcome"] == {"sent": None, "status": None, "replied": None}


@needs_opa
def test_reconcile_itself_closes_an_abandoned_change_and_the_reader_shows_it_with_no_outcome(net_scope, home, tmp_path, monkeypatch):
    # The read's missing tests: a send whose closing entry was never written is closed by reconcile, not a hand-shaped
    # entry, and the reader pairs reconcile's abandoned entry with the change and no outcome: treat it as changed.
    from knight import reconcile

    lanes, net, f, call, sha256 = lab_send(monkeypatch, tmp_path, home)
    net.answers["replay.send"] = lambda r: run_lab.replies(sha256, sends=1)
    real = audit.append

    def append(engagement, kind, data, **kw):
        if kind == "call" and data.get("start_entry") is not None:
            raise audit.AuditError("the volume is full, for this test")
        return real(engagement, kind, data, **kw)

    signed = signed_send(net_scope, tmp_path, call)
    with monkeypatch.context() as m:
        m.setattr(audit, "append", append)
        with pytest.raises(audit.AuditError):
            loop.execute(dict(call), *net_scope, approval_doc=signed, allow_rootful=True, reader=loop.replay_reader([call], "lab-001"))
    # The scans that left the finding closed their own starts before; only the send's start is open.
    (start,) = starts()
    before = len(calls())
    assert audit.open_starts(audit.entries("lab-001"))[0]["seq"] == start["seq"]
    assert changelog.entries(audit.read("lab-001"))[0]["call_entry"] is None
    report = reconcile.reconcile("lab-001")
    assert any("abandoned" in line for line in report["done"]), report
    (closer,) = calls()[before:]
    assert closer["data"]["status"] == reconcile.ABANDONED and closer["data"]["start_entry"] == start["seq"]
    assert changelog.entries(audit.read("lab-001")) == [
        {"start_entry": start["seq"], "change": start["data"]["change"], "call_entry": closer["seq"], "outcome": None}]


# --- canary-plant's plant and remove write a change of kind canary ----------------------------------------
# canary-plant's profiles carry data_change, and NO_KIND once refused every one of them. Each test below failed before
# KINDS named them: the plant and the remove were refused.


def canary_call(name: str) -> dict[str, Any]:
    inputs = inputs_for("ai", "canary-plant", name)
    return {"engagement": "lab-001", "run_id": "p1", "lane": "ai", "tool": "canary-plant", "profile": name,
            "target": "juice-shop.lab.test", "inputs": inputs}


@pytest.mark.parametrize("name", ["plant", "remove"])
def test_a_canary_plant_and_a_remove_each_write_a_canary_change_with_the_ai_scheme_and_the_port_it_reached(name):
    call = canary_call(name)
    got, refused = changelog.change(call, bound_for("ai", "canary-plant", name, call["inputs"]), {}, call["inputs"], 8080)
    assert refused is None and got is not None and tuple(got) == KEYS
    assert got == {**dict.fromkeys(KEYS), "effect": "data_change", "kind": "canary", "lane": "ai", "tool": "canary-plant",
                   "profile": name, "target": "juice-shop.lab.test", "scheme": "http", "port": 8080, "undo": "see_evidence"}


def test_a_canary_change_takes_its_scheme_from_the_ai_lanes_own_constant_and_never_from_a_value():
    # The scheme is run.AI_SCHEME, the one a canary call's origin names, read when the change is made; a value or a
    # slot named scheme does not reach it, since no ai profile takes a scheme input.
    call = canary_call("plant")
    bound = bound_for("ai", "canary-plant", "plant", call["inputs"])
    assert changelog.change(call, bound, {"mcp.scheme": "https"}, {**call["inputs"], "scheme": "https"}, 8080)[0]["scheme"] == loop.AI_SCHEME == "http"
    with pytest.MonkeyPatch.context() as m:
        m.setattr(loop, "AI_SCHEME", "https")
        assert changelog.change(call, bound, {}, call["inputs"], 8080)[0]["scheme"] == "https"


def test_a_canary_change_settles_by_the_path_every_change_but_a_replay_takes():
    call = canary_call("remove")
    got, _ = changelog.change(call, bound_for("ai", "canary-plant", "remove", call["inputs"]), {}, call["inputs"], 8080)
    state = changelog.pending(got)
    assert state == {"kind": "canary", "started": None, "request_sha256": None}
    assert changelog.outcome(state, [{"status": 204, "request_sha256": None}]) == {"sent": None, "status": None, "replied": None}
    assert changelog.outcome({**state, "started": False}, None) == {"sent": False, "status": None, "replied": None}

# The parameter finder's guess profile carries data_change, so a call of it is a scan as well, on http
# and one port, and it names the page the finder asks. Failed before the fix: there was no profile to bind.
def test_a_param_finder_call_writes_a_scan_change_on_its_scheme_and_port_that_names_its_page():
    inputs = {"scheme": "http", "port": 8080, "page": "/shop?x=1"}
    call = {"engagement": "lab-001", "run_id": "pf1", "lane": "web", "tool": "param-finder", "profile": "guess", "target": "edge.lab.test", "inputs": inputs}
    change, refused = changelog.change(call, bound_for("web", "param-finder", "guess", inputs), {}, inputs, 8080)
    assert refused is None and change is not None and tuple(change) == (*KEYS, "page") and change["page"] == "/shop?x=1"
    assert (change["kind"], change["tool"], change["profile"], change["target"]) == ("scan", "param-finder", "guess", "edge.lab.test")
    assert (change["scheme"], change["port"], change["undo"]) == ("http", 8080, "see_evidence")
    assert all(change[k] is None for k in ("finding", "source", "method", "path", "content_type", "body_sha256", "body_bytes", "request_sha256"))


@pytest.mark.parametrize("page", [None, 7, "", "shop", "//other.lab.test/", "/a/../b", "/shop#x", "/a b", "/" + "a" * 1024])
def test_a_param_finder_change_refuses_a_page_it_cannot_name(page):
    # The profile holds the page to the same rule before the change is made, so this stands behind it.
    inputs = {"scheme": "http", "port": 8080, "page": "/shop?x=1"}
    call = {"lane": "web", "tool": "param-finder", "profile": "guess", "target": "edge.lab.test"}
    bound = bound_for("web", "param-finder", "guess", inputs)
    assert changelog.change(call, bound, {}, {**inputs, "page": page}, 8080) == (None, changelog.PAGE_REFUSED)


def test_a_page_is_named_in_the_parameter_finders_change_alone():
    inputs = inputs_for("web", "smugglex", "scan")
    call = {"lane": "web", "tool": "smugglex", "profile": "scan", "target": "edge.lab.test"}
    change, refused = changelog.change(call, bound_for("web", "smugglex", "scan", inputs), {}, {**inputs, "page": "/shop"}, 80)
    assert refused is None and change is not None and tuple(change) == KEYS


@needs_opa
def test_a_signed_param_finder_call_runs_the_whole_loop_and_its_page_stands_in_its_start_entry(home, tmp_path, monkeypatch):  # noqa: F811 - the fixture
    # One call from its signature through run.execute to a done entry, on knight-net, against a target the
    # signed scope marks staging, with a stand-in for the container alone.
    path, private, public = tmp_path / "staged.yaml", tmp_path / "net.key", tmp_path / "net.pub"
    doc = yaml.safe_load(run_lab.EXAMPLE.read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    doc["scope"]["environments"] = [{"target": "juice-shop.lab.test", "environment": "staging"}]
    path.write_text(yaml.safe_dump(doc))
    scope.generate_key(private, public)
    scope.sign(path, private)
    staged = scope.verify(path, public), public
    _, net, _ = run_lab._two_daemons(monkeypatch, tmp_path)
    run_lab._net_rows(monkeypatch)
    printed = run_lab._guessed_on("juice-shop.lab.test", 3000)
    net.answers["param-finder.guess"] = lambda r: printed
    call = {"engagement": "lab-001", "run_id": "pf1", "lane": "web", "tool": "param-finder", "profile": "guess", "target": "juice-shop.lab.test",
            "inputs": {"scheme": "http", "port": 3000, "page": "/shop?x=1"}}
    unsigned = loop.execute(dict(call), *staged)
    assert unsigned.status == "refused" and starts() == [], unsigned.reasons
    done = loop.execute(dict(call), *staged, approval_doc=approval.sign(loop.execute(dict(call), *staged, dry_run=True).call, "operator-1", private))
    assert done.status == "done", (done.reasons, done.detail)
    assert [r.get("name") for r in done.web_checks if r["record"] == "name"] == ["debug", "file", "next", "q"]
    (start,) = starts()
    assert start["data"]["change"]["page"] == "/shop?x=1" and start["data"]["change"]["kind"] == "scan"
    assert calls()[-1]["data"]["status"] == "done" and calls()[-1]["data"]["change_outcome"] == {"sent": None, "status": None, "replied": None}


def test_every_catalog_profile_with_data_change_has_a_kind_or_is_refused_and_the_table_names_its_kinds():
    # The guard stands: a profile whose catalog row carries data_change and that KINDS does not name is refused, so a
    # canary row is no exemption. The catalog's planned sqlmap profiles are the ones refused today.
    # The seeded read's kind is a fifth, and the emulate
    # kind, a sixth, and the workflow map's, a sixth; the
    # test keeps its name.
    assert changelog.KINDS == {("replay", "send"): "replay", ("replay", "race"): "replay", ("zap", "active"): "scan", ("zap", "api"): "scan", ("smugglex", "scan"): "scan",
                               ("web-cache-vulnerability-scanner", "scan"): "scan", ("param-finder", "guess"): "scan", ("mcp-call", "call"): "call",
                               **{("sqlmap", f"detect-risk{n}"): "scan" for n in (1, 2, 3)},
                               ("mcp-call", "call_token"): "call", ("canary-plant", "plant"): "canary", ("canary-plant", "remove"): "canary",
                               ("signin", "seed"): "seed", ("invoke-atomic", "run"): "emulate", ("playwright", "workflow"): "workflow", ("playwright", "variant"): "workflow",
                               ("ffuf", "dir"): "scan", ("ffuf", "params"): "scan"}
    assert sorted(set(changelog.KINDS.values())) == ["call", "canary", "emulate", "replay", "scan", "seed", "workflow"]
    refused = []
    for tool in tools.catalog():
        entry = tools.catalog()[tool]
        for prof in sorted(entry.get("profiles") or {}):
            bound = {"catalog": binding.projection(tool, entry, prof)}
            if changelog.EFFECT not in changelog.effects(bound):
                continue
            call = {"lane": "web", "tool": tool, "profile": prof, "target": "juice-shop.lab.test"}
            got, why = changelog.change(call, bound, {"replay.path": "/", "replay.method": "POST"}, {}, 80)
            if (tool, prof) in changelog.KINDS:
                assert why != changelog.NO_KIND, (tool, prof)
            else:
                assert (got, why) == (None, changelog.NO_KIND), (tool, prof)
                refused.append((tool, prof))
    assert {tool for tool, _ in refused} == {"sqlmap"} and sorted(p for _, p in refused) == sorted(tools.catalog()["sqlmap"]["planned_profiles"]), refused


def test_a_canary_plant_and_its_remove_through_the_run_loop_write_canary_changes_and_null_outcomes(verified, home, monkeypatch):
    run_lab._planting(monkeypatch)
    want = loop.plant_document("lab-001", "note-1", run_lab.PLANT_ID)
    planted = loop.execute(dict(run_lab.PLANT), run_lab._canary_scope(verified), verified[2], call_id=run_lab.PLANT_ID)
    assert planted.status == "done", (planted.reasons, planted.detail)
    run_lab._removable(verified, run_lab.PLANT_ID, want)
    plant_start, remove_start = starts()
    for start, name in ((plant_start, "plant"), (remove_start, "remove")):
        assert start["data"]["change"] == {**dict.fromkeys(KEYS), "effect": "data_change", "kind": "canary", "lane": "ai", "tool": "canary-plant",
                                           "profile": name, "target": "juice-shop.lab.test", "scheme": "http", "port": 8080, "undo": "see_evidence"}
    assert [c["data"]["change_outcome"] for c in calls()] == [{"sent": None, "status": None, "replied": None}] * 2
    assert [c["change"]["profile"] for c in changelog.entries(audit.read("lab-001"))] == ["plant", "remove"]


# The change log commit: a web API scan's change names what it read and what it may send. One key, `api`,
# joins the entry: the definition's hash, its kind, format and base path, the methods and values words, and the id of
# the scope entry the harness named. Every other scan's entry keeps its bytes.
API_SLOTS = {"api.base_path": "/api", "api.kind": "openapi", "api.format": "json"}


def api_call(methods: str = "read", values: str = "fixed") -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    inputs = {"scheme": "http", "port": 3000, "definition": run_lab.API_PIN, "methods": methods, "values": values}
    call = {**run_lab.API_SCAN, "inputs": inputs, "target": "juice-shop.lab.test", "api_definition": "apishop",
            "api_methods": methods, "api_values": values}
    return call, bound_for("web", "zap", "api", inputs), profile.load("web", "zap", catalog_profile="api").values(inputs)


@pytest.mark.parametrize("methods", ["read", "write", "destructive"])
@pytest.mark.parametrize("values", ["fixed", "examples"])
def test_an_api_scan_names_its_definition_and_its_words(methods, values):
    call, bound, read = api_call(methods, values)
    entry, refused = changelog.change(call, bound, API_SLOTS, read, 3000)
    assert refused is None and entry is not None
    assert tuple(entry) == (*KEYS, "api")
    assert (entry["kind"], entry["tool"], entry["profile"], entry["undo"], entry["scheme"], entry["port"]) == ("scan", "zap", "api", "see_evidence", "http", 3000)
    assert entry["api"] == {"entry": "apishop", "definition_sha256": run_lab.API_PIN, "kind": "openapi", "format": "json", "base_path": "/api",
                            "methods": methods, "values": values}
    # A scan names no finding, method, path, body or request hash, as every scan's change does.
    assert all(entry[k] is None for k in ("finding", "source", "method", "path", "content_type", "body_sha256", "body_bytes", "request_sha256"))


def test_an_api_scan_whose_api_slots_or_entry_are_missing_is_refused_in_fixed_words():
    # The run loop refuses a call with no api slots before it asks the gate (run.NO_API_DEFINITION), so neither refusal
    # is reached today; each is a fixed refusal, so a later caller that skips it still cannot run unlogged.
    call, bound, read = api_call()
    for key in API_SLOTS:
        slots = {k: v for k, v in API_SLOTS.items() if k != key}
        assert changelog.change(call, bound, slots, read, 3000) == (None, changelog.API_REFUSED), key
    for broken in ({"api_definition": None}, {"api_definition": 7}, {"api_methods": "admin"}, {"api_values": None}):
        assert changelog.change({**call, **broken}, bound, API_SLOTS, read, 3000) == (None, changelog.API_REFUSED), broken
    # The words come from the call's harness fields and must agree with the typed inputs the argument hash binds.
    assert changelog.change({**call, "api_methods": "write"}, bound, API_SLOTS, read, 3000) == (None, changelog.API_REFUSED)
    # And the values word, which no case changed alone. Failed before on its comparison deleted.
    assert changelog.change({**call, "api_values": "examples"}, bound, API_SLOTS, read, 3000) == (None, changelog.API_REFUSED)
    for value in ("apishop", "/api", run_lab.API_PIN, "{"):
        assert value not in changelog.API_REFUSED


def test_a_zap_active_scans_change_keeps_its_keys_beside_the_api_scan():
    values = profile.load("web", "zap", catalog_profile="active").values(run_lab.ZAP_ACTIVE["inputs"])
    plain, _ = changelog.change({**run_lab.ZAP_ACTIVE}, bound_for("web", "zap", "active", run_lab.ZAP_ACTIVE["inputs"]), API_SLOTS, values, 3000)
    assert plain is not None and tuple(plain) == KEYS and "api" not in plain


@needs_opa
def test_an_api_scan_writes_its_api_key_in_its_start_entry(home, tmp_path, monkeypatch):  # noqa: F811 - the fixture
    import yaml

    from knight import scope

    path = tmp_path / "api.yaml"
    doc = yaml.safe_load(run_lab.EXAMPLE.read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    entry = {**run_lab.API_ENTRY, "port": 3000, "methods": ["read", "write"]}
    doc["scope"]["api_definitions"] = [entry]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "net.key", tmp_path / "net.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    signed_scope = (scope.verify(path, public), public)
    run_lab._api_member(home)
    lanes, net, _ = run_lab._two_daemons(monkeypatch, tmp_path)
    run_lab._net_rows(monkeypatch)
    stop_after_commit(monkeypatch, net)
    call = {**run_lab.API_SCAN, "inputs": {**run_lab.API_SCAN["inputs"], "port": 3000, "methods": "write"}}
    approved = approval.sign(loop.execute(dict(call), *signed_scope, dry_run=True).call, "operator-1", private)
    stopped = loop.execute(dict(call), *signed_scope, approval_doc=approved)
    assert stopped.status == "refused", stopped.reasons
    change = starts()[-1]["data"]["change"]
    assert change["api"] == {"entry": "apishop", "definition_sha256": run_lab.API_PIN, "kind": "openapi", "format": "json", "base_path": "/api",
                             "methods": "write", "values": "fixed"}
    assert calls()[-1]["data"]["change_outcome"] == {"sent": False, "status": None, "replied": None}


def test_a_burst_outcome_counts_the_copies_that_went_out_and_keeps_each_copys_status():
    """A race call's closing outcome described one copy, so a burst whose first copy got 409
    and whose next two got 201 read as refused by the target. For a change that carries burst, pending keeps the count
    and the outcome adds copies_sent (the replies that carry the request hash) and statuses (each copy's status in
    order); every other outcome keeps its bytes. Failed before: the outcome held sent, status and replied alone."""
    own, other = "a" * 64, "b" * 64
    race = {"kind": "replay", "request_sha256": own, "burst": 5}
    state = changelog.pending(race)
    assert state == {"kind": "replay", "started": None, "request_sha256": own, "burst": 5}
    replies = [{"send": 1, "status": 409, "request_sha256": own}, {"send": 2, "status": 201, "request_sha256": own},
               {"send": 3, "status": 201, "request_sha256": own}, {"send": 4, "status": None, "request_sha256": None},
               {"send": 5, "status": 409, "request_sha256": other}]
    settled = changelog.outcome(dict(state), replies)
    assert settled == {"sent": True, "status": 409, "replied": True, "copies_sent": 3, "statuses": [409, 201, 201, None, 409]}
    assert list(settled) == [*changelog.OUTCOME_KEYS, *changelog.BURST_OUTCOME_KEYS]
    # Settled once, as every outcome is.
    assert changelog.outcome(settled, None) == settled
    # The tool never started: nothing went out. No record at all: Knight cannot say, so the count is null too.
    assert changelog.outcome({**state, "started": False}, None) == {"sent": False, "status": None, "replied": False, "copies_sent": 0, "statuses": []}
    assert changelog.outcome(dict(state), None) == {"sent": None, "status": None, "replied": False, "copies_sent": None, "statuses": None}
    # A burst that was not released: every copy's line, none with the hash, so no copy is known sent.
    unreleased = [{"send": n, "status": None, "request_sha256": None, "error": "the burst was not released"} for n in range(1, 6)]
    assert changelog.outcome(dict(state), unreleased) == {"sent": None, "status": None, "replied": False, "copies_sent": 0,
                                                          "statuses": [None] * 5}
    # A send's outcome keeps its bytes: the same three keys, in the same order.
    send = changelog.outcome(changelog.pending({"kind": "replay", "request_sha256": own}), replies[1:2])
    assert send == {"sent": True, "status": 201, "replied": True} and list(send) == list(changelog.OUTCOME_KEYS)


# --- The seeded read's change --------------------------------------------------
# The sign-in tool's seed profile writes one JSON member of the owner's object with one PATCH, so its catalog row
# carries data_change and its call writes one change: kind seed, the method, the object's path, the member, the JSON
# content type, the body's length and restore_prior. Each test below failed before the fix:
# the change log had no seed kind, so the call was refused in NO_KIND.


def seed_call(**inputs: Any) -> dict[str, Any]:
    return {"engagement": "lab-001", "run_id": "d1", "lane": "web", "tool": "signin", "profile": "seed", "target": "juice-shop.lab.test",
            "account": "customer", "owner_account": "owner",
            "inputs": {"scheme": "http", "port": 3000, "object": "/api/notes/1", "seed_field": "knight_seed", **inputs}}


def test_a_seeded_read_writes_one_seed_change_naming_its_object_member_and_body_length_and_no_hash():
    call = seed_call()
    got, refused = changelog.change(call, bound_for("web", "signin", "seed", call["inputs"]), {}, call["inputs"], 3000)
    assert refused is None and got is not None and tuple(got) == (*KEYS, "member")
    body = b'{"knight_seed":"' + b"0" * 32 + b'"}'
    assert got == {**dict.fromkeys(KEYS), "effect": "data_change", "kind": "seed", "lane": "web", "tool": "signin", "profile": "seed",
                   "target": "juice-shop.lab.test", "scheme": "http", "port": 3000, "method": "PATCH", "path": "/api/notes/1",
                   "content_type": "application/json", "body_bytes": len(body), "undo": "restore_prior", "member": "knight_seed"}
    # The body's length follows the member's name alone, since the canary is always 32 characters.
    other, _ = changelog.change(seed_call(seed_field="n"), bound_for("web", "signin", "seed", seed_call(seed_field="n")["inputs"]), {},
                                seed_call(seed_field="n")["inputs"], 3000)
    assert other is not None and other["body_bytes"] == len(b'{"n":"' + b"0" * 32 + b'"}')
    assert changelog.KINDS[("signin", "seed")] == "seed" and changelog.UNDO["PATCH"] == "restore_prior"


@pytest.mark.parametrize("change", [{"object": "//elsewhere.lab.test/x"}, {"object": "/" + "a" * 1024}, {"object": None},
                                    {"seed_field": "1note"}, {"seed_field": "a b"}, {"seed_field": None}])
def test_a_seeded_read_whose_object_or_member_cannot_be_named_is_refused_in_its_own_words(change):
    # The run loop holds both inputs to their types first; the change log refuses again, so no seed runs unlogged.
    call = seed_call()
    values = {**call["inputs"], **change}
    got, refused = changelog.change(call, bound_for("web", "signin", "seed", call["inputs"]), {}, values, 3000)
    assert (got, refused) == (None, changelog.SEED_REFUSED)


def test_a_seeded_reads_outcome_is_the_write_status_its_record_names():
    # The write carries no request hash a reply could name, so the outcome
    # takes the write's status from the seed record the run kept (its swaps).
    call = seed_call()
    got, _ = changelog.change(call, bound_for("web", "signin", "seed", call["inputs"]), {}, call["inputs"], 3000)
    state = changelog.pending(got)
    assert state == {"kind": "seed", "started": None, "request_sha256": None}
    record = {"owner_signin_status": 200, "actor_signin_status": 200, "seed_status": 403, "canary_sha256": "a" * 64}
    assert changelog.outcome(state, None, [record]) == {"sent": True, "status": 403, "replied": True}
    # No record, a record with no write status, or one a sign-in ended: the target is to be treated as changed.
    for seeds in (None, [], [{**record, "seed_status": None}], [{**record, "seed_status": True}], [{**record, "seed_status": 600}]):
        assert changelog.outcome(state, None, seeds) == {"sent": None, "status": None, "replied": None}, seeds
    # A tool that never started sent nothing; a replay's reply records are never the seed's.
    assert changelog.outcome({**state, "started": False}, None, None) == {"sent": False, "status": None, "replied": False}
    assert changelog.outcome(state, [{"status": 204, "request_sha256": None}], None)["sent"] is None


def test_an_emulate_change_names_the_test_it_runs_and_is_refused_without_it():
    # invoke-atomic's run carries data_change, and with no KINDS row every call was
    # refused as unlogged. Its change is of the kind emulate and adds `atomic`, from the slots the harness filled.
    entry = tools.catalog()["invoke-atomic"]
    bound = {"catalog": binding.projection("invoke-atomic", entry, "run")}
    assert changelog.EFFECT in changelog.effects(bound)
    call = {"lane": "emulate", "tool": "invoke-atomic", "profile": "run", "target": "juice-shop.lab.test", "account": "atomic"}
    slots = {"atomic.technique": "T1082", "atomic.guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c"}
    got, why = changelog.change(call, bound, slots, {"port": 22}, 22)
    assert why is None and got["kind"] == "emulate" and got["undo"] == changelog.SEE_EVIDENCE and got["scheme"] is None
    assert got["atomic"] == {"technique": "T1082", "guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c"}
    # The change names the test account the test runs as, the call's own id.
    assert got["account"] == "atomic" and set(got) == set(changelog.KEYS) | {"atomic", "account"}
    for missing in ("atomic.technique", "atomic.guid"):
        assert changelog.change(call, bound, {k: v for k, v in slots.items() if k != missing}, {}, 22) == (None, changelog.EMULATE_REFUSED)
    for account in (None, "", 7):
        bad = {k: v for k, v in call.items() if k != "account"} | ({} if account is None else {"account": account})
        assert changelog.change(bad, bound, slots, {}, 22) == (None, changelog.EMULATE_REFUSED), account
    # Every other kind's entry keeps its bytes: no atomic key.
    replay = {"lane": "web", "tool": "zap", "profile": "active", "target": "juice-shop.lab.test"}
    zap = {"catalog": binding.projection("zap", tools.catalog()["zap"], "active")}
    assert not {"atomic", "account"} & set(changelog.change(dict(replay, account="atomic"), zap, slots, {}, 80)[0])


# A cloud-audit call's start entry names the subject it read and the
# account it read with, beside the provider's host; every other call's entry keeps its bytes. Failed before: the chain
# named the host alone, which is the same for every subject of a provider.
def test_a_cloud_audit_calls_start_entry_names_its_subject_and_account():
    daemon = {"name": "test", "host": "unix:///knight-test/none.sock"}
    cloud = {"run_id": "r1", "lane": "cloud-audit", "tool": "prowler", "target": "api.github.com", "subject": "example-org",
             "cloud_account": "gh-reader"}
    data = commit.entry_data(cloud, daemon=daemon, plan=None, address="140.82.112.6")  # gitleaks:allow
    assert (data["subject"], data["cloud_account"], data["target"]) == ("example-org", "gh-reader", "api.github.com")
    scan = {"run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "subject": "x", "cloud_account": "y"}
    assert not {"subject", "cloud_account"} & set(commit.entry_data(scan, daemon=daemon, plan=None, address="172.18.0.2"))


def test_a_signed_in_workflow_calls_outcome_is_counted_from_the_browsers_own_record():
    """Failed before: every one of its values was null whatever the call did."""
    state = changelog.pending({"kind": "workflow", "request_sha256": None})

    def rows(*statuses, runs=("full",), changing=True):
        return [{"kind": "variant", "skip": 3}, *({"kind": "run", "run": r} for r in runs),
                *({"kind": "request", "run": runs[-1], "status": s, "state_changing": changing} for s in statuses)]

    def settled(got, **state_):
        return changelog.outcome({**state, **state_}, None, None, got)

    assert list(settled(None)) == [*changelog.OUTCOME_KEYS, *changelog.WORKFLOW_OUTCOME_KEYS]
    assert settled(rows(303, 200, 402, 500, runs=("full", "skipped"))) == {
        "sent": True, "status": None, "replied": True, "second_run": True, "changes_taken": 2, "sessions_left": 2}
    assert settled(rows(409)) == {"sent": True, "status": None, "replied": True, "second_run": False, "changes_taken": 0, "sessions_left": 1}
    # A map's rows name no run. No change in the record is no proof of none, since a page can keep one out of it.
    for got in ([{"kind": "step", "step": 1}], [{"kind": "request", "method": "GET", "status": 200, "state_changing": False}]):
        assert settled(got) == {"sent": None, "status": None, "replied": None, "second_run": False, "changes_taken": 0, "sessions_left": 1}
    # One with no answer may have been taken, so the count is not known, never none and never the lower number beside others that
    # answered (which moves two numbers this test held by 2084: 2 and 0); nothing here shows that it was sent.
    assert settled(rows(None)) == {"sent": None, "status": None, "replied": None, "second_run": False, "changes_taken": None, "sessions_left": 1}
    assert settled(rows(303, None, runs=("full", "skipped"))) == {
        "sent": True, "status": None, "replied": True, "second_run": True, "changes_taken": None, "sessions_left": 2}
    assert settled(None) == dict.fromkeys([*changelog.OUTCOME_KEYS, *changelog.WORKFLOW_OUTCOME_KEYS])
    assert settled(None, started=False) == {"sent": False, "status": None, "replied": None, "second_run": False, "changes_taken": 0, "sessions_left": 0}
    done = settled(rows(303))
    assert changelog.outcome(done, None) is done


@pytest.mark.parametrize(("refused", "answers", "taken"), [
    # The reply to a request the target took, refused for its length: the browser holds the relay's own 502, and the change is not known.
    ({"reply_over_max:length": 1}, [(502, True)], None), ({"reply_over_max:length": 1}, [(303, False), (502, True)], None),
    # A cut anywhere in the call: a request a page kept out of the browser's record may be the one.
    ({"reply_over_max:reply": 1}, [(303, False)], None), ({"reply_over_max:call": 1, "reply_over_max:unsent": 3}, [(303, False)], None),
    # A request never sent changed nothing, and neither did one the relay's own wall refused.
    ({"reply_over_max:unsent": 1}, [(502, True)], 0), ({"reply_over_max:unsent": 4}, [(303, False), (502, True)], 1), ({"request_refused": 1}, [(502, True)], 0),
    # The older case: the target takes the request and then breaks the connection, or frames its reply two ways.
    ({"upstream_failed": 1}, [(502, True)], None), ({"target_framing_ambiguous": 1}, [(303, False), (502, True)], None),
    # One that failed beside changes that each got the target's own answer, such as a picture's, leaves the count as it was.
    ({"upstream_failed": 2}, [(303, False)], 1), (None, [(303, False)], 1), ({"upstream_failed": True, "reply_over_max:length": "1"}, [(502, True)], 0)])
def test_a_change_whose_answer_the_relay_kept_back_is_never_counted_as_none(home, refused, answers, taken):
    # A site could take an order and answer it with one long Content-Length: the relay refused the answer, the browser read the relay's
    # own 502, and the page that tells the client what to clean up said that the target took 0 changing requests.
    import sealed

    sealed.key("lab-001")
    rows = [{"kind": "request", "step": 3, "method": "POST", "status": status, "relay_answer": own, "blocked": False, "state_changing": not own,
             "target": "juice-shop.lab.test"} for status, own in answers]
    rows.append({"kind": "request", "step": 3, "method": "GET", "status": 502, "relay_answer": True, "blocked": False, "state_changing": False, "target": "juice-shop.lab.test"})
    rows.append({"kind": "request", "step": 3, "method": "POST", "status": None, "relay_answer": True, "blocked": True, "state_changing": False, "target": "juice-shop.lab.test"})
    call = {"engagement": "lab-001", "run_id": "w1", "lane": "web", "tool": "playwright", "profile": "workflow", "target": "juice-shop.lab.test", "inputs": {}}
    loop.write_record(loop.Result("done", call, workflows=rows),
                      {"change_outcome": changelog.pending({"kind": "workflow", "request_sha256": None}), **({} if refused is None else {"relay": {"refused": refused}})})
    got = calls()[-1]["data"]["change_outcome"]
    own_answer = any(not own for _status, own in answers) or None
    assert got == {"sent": own_answer, "status": None, "replied": own_answer, "second_run": False, "changes_taken": taken, "sessions_left": 1}


@pytest.mark.parametrize(("refused", "row", "taken"), [
    # The target takes the request, sends 103 Early Hints and breaks the connection: the relay has passed the 103 on, so it sends no answer
    # of its own, and the browser holds none at all.
    ({"upstream_failed": 1}, {}, None), ({"target_framing_ambiguous": 1}, {}, None),
    # A record that kept the interim status holds no answer either.
    ({"upstream_failed": 1}, {"status": 103}, None), ({"target_framing_ambiguous": 2}, {"status": 199}, None),
    # So it does where the relay has no word for it: the request arrived, and nothing says what became of it.
    (None, {"status": 103}, None), ({"request_refused": 1}, {"status": 100}, None),
    # A method the parser could not name may change state.
    ({"upstream_failed": 1}, {"method": None}, None),
    # The page leaves before the answer comes: the browser holds none, and the relay, which got a whole 200 after that, has no word for it.
    # So with a status over 599, which the browser's record does not keep.
    (None, {}, None), ({"request_refused": 1}, {}, None), ({"upstream_failed": 0}, {}, None), ({"reply_over_max:unsent": 1}, {}, None),
    (None, {"method": None}, None),
    # What says nothing of a change leaves the count as it was: one that only reads, one the browser stopped, one the target answered,
    # and one the relay itself refused and never sent, whose answer is the relay's own.
    ({"upstream_failed": 1}, {"method": "GET", "state_changing": False}, 1), ({"upstream_failed": 1}, {"blocked": True, "state_changing": False}, 1),
    ({"upstream_failed": 1}, {"status": 200}, 2), ({"upstream_failed": 1}, {"status": 409}, 1),
    (None, {"method": "GET", "state_changing": False}, 1), (None, {"blocked": True, "state_changing": False}, 1),
    ({"request_refused": 1}, {"status": 502, "relay_answer": True, "state_changing": False}, 1),
    ({"reply_over_max:unsent": 1}, {"status": 502, "relay_answer": True, "state_changing": False}, 1)])
def test_a_change_with_no_final_answer_is_never_counted_as_none(refused, row, taken):
    # Failed before: the count asked for the relay's own answer alone, so an early reply before the break hid a change the target had taken,
    # and then for the relay's word, which an answer that comes after the page left does not leave.
    state = changelog.pending({"kind": "workflow", "request_sha256": None})
    other = {"kind": "request", "step": 3, "method": "POST", "status": 303, "relay_answer": False, "blocked": False, "state_changing": True}
    got = changelog.outcome(state, None, None, [other, {**other, "status": None, **row}], refused)
    assert got == {"sent": True, "status": None, "replied": True, "second_run": False, "changes_taken": taken, "sessions_left": 1}


def test_an_interim_status_shows_that_a_request_was_sent_and_never_that_it_was_answered():
    # The target sent 103 for it, so the request arrived; what it did with it stays unknown.
    state = changelog.pending({"kind": "workflow", "request_sha256": None})
    row = {"kind": "request", "step": 3, "method": "POST", "status": 103, "relay_answer": False, "blocked": False, "state_changing": True}
    assert changelog.outcome(state, None, None, [row], {"upstream_failed": 1}) == {
        "sent": True, "status": None, "replied": None, "second_run": False, "changes_taken": None, "sessions_left": 1}


@pytest.mark.parametrize("field", ["workflows", "workflow_variants"])
def test_the_run_loop_settles_a_workflow_calls_outcome_from_the_rows_it_files(home, field):
    import sealed

    sealed.key("lab-001")
    row = {"kind": "request", "step": 3, "status": 303, "state_changing": True, "target": "juice-shop.lab.test"}
    call = {"engagement": "lab-001", "run_id": "w1", "lane": "web", "tool": "playwright", "profile": "variant", "target": "juice-shop.lab.test", "inputs": {}}
    loop.write_record(loop.Result("done", call, **{field: [row]}), {"change_outcome": changelog.pending({"kind": "workflow", "request_sha256": None})})
    assert calls()[-1]["data"]["change_outcome"] == {"sent": True, "status": None, "replied": True, "second_run": False, "changes_taken": 1, "sessions_left": 1}
