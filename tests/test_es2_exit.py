"""The exit of engineering step 2 (ES2) in the 07 review, run end to end.

07 names four repros the step must close: an attested public range taken as the owner's proof, an internal scope
listing every address, a cloud metadata address given as a target, and a trust file from the environment. The step
also opens call classes by the proof's strength, so the fifth test is the tier test: an unsigned zone's proof opens
recon and scan and nothing riskier.

Each test drives the harness's own path for a call. The prover attaches the owner's proof, the real gate is asked
(policy/gate.rego, at the World's clock), and the run loop's own literal screen (run.literal_refusal) is asked where
the call names an address. Documentation ranges stand in for real addresses: 203.0.113.0/24 for a public range.
Each test failed before the fix, on the gate's or the HTTPS client's answer.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from opabin import needs_opa
from test_authorize import (
    LABEL,
    RDAP,
    admin_file,  # noqa: F401  (a fixture)
    confirm,
    internal_scope,
    letter,
    on_the_clock,
    rdap_doc,
    rec,
    reverse_world,
    value,
    write_scope,
)
from test_doh import SERVED_NAME, _port, server, trust  # noqa: F401  (server is a fixture)

from fakedns import World
from knight import authorize, doh, gate, run, scope

ADDR = "203.0.113.5"
# Before the approvals' expiry and inside the scopes' window, both read at the World's clock.
EXPIRES = "2026-10-19T00:00:00Z"


NEEDS_ADDRESS = {
    "letter": f'letter mode needs the address "{ADDR}" proven by its owner: ',
    "internal": f'internal mode needs the address "{ADDR}", which is outside the private ranges and the administrator\'s list, proven by its owner: ',
}


def nmap(target: str, **more) -> dict:
    return {"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": target, "inputs": {"port_profile": "top100"}, **more}


def signed_for(call: dict) -> dict:
    """`call` with the operator's verified signature over it, as the run loop hands the gate a checked approval."""
    approval = {k: call.get(k) for k in ("engagement", "run_id", "lane", "tool", "target", "args_sha256", "exec_sha256")}
    if "profile" in call:
        approval["profile"] = call["profile"]
    return {**call, "approval": {**approval, "signature_verified": True, "signed_by": "op", "expires": EXPIRES}}


def verified(tmp_path, sc: dict) -> dict:
    path, pub = write_scope(tmp_path, sc)
    return scope.verify(path, pub)


def confirmed(tmp_path, sc: dict) -> tuple[dict, Path]:
    """The verified scope and the operator's public key; in letter mode the signed phone callback is recorded first (decision 0030)."""
    path, pub = write_scope(tmp_path, sc)
    checked = scope.verify(path, pub)
    if checked["authorization"]["mode"] == "letter":
        confirm(pub, checked)
    return checked, pub


@needs_opa
@pytest.mark.parametrize("mode", ["letter", "internal"])
def test_an_attested_range_alone_never_authorizes(tmp_path, monkeypatch, admin_file, mode):  # noqa: F811
    # 07 AUTHZ-05: a public /24, attested with the registry naming the same owner, opened every address in it. The
    # name's own proof holds here, so the attestation is the one thing the address could stand on, and it is not enough.
    attested = [{"range": "203.0.113.0/24", "owner": "Example Hosting", "statement": "s"}]
    targets = ("app.example.test", "203.0.113.0/24")
    sc = letter(targets=targets, attested=attested) if mode == "letter" else internal_scope(targets=targets, token=LABEL, attested=attested)
    checked_scope = verified(tmp_path, sc)
    world = reverse_world({rec("app.example.test"): [value(sc)]}, pages={RDAP: (200, {}, rdap_doc())})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover()
    for target in ("app.example.test", ADDR):
        first = prover.attach(checked_scope, target)
        proofs = first["authorization"]["domain_proofs"]
        if target == ADDR:
            assert not authorize.holds(proofs["203.0.113.0/24"])
            assert "203.0.113.0/24 is a public range: RDAP lists" in proofs["203.0.113.0/24"]["reason"]
        checked = prover.attach_address(first, ADDR, host=target)
        decision = gate.ask(nmap(target, resolved_address=ADDR), checked)
        assert not decision.allow, (mode, target)
        assert [r for r in decision.reasons if r.startswith(NEEDS_ADDRESS[mode]) and f"the address {ADDR} is public" in r], decision.reasons


@needs_opa
def test_an_internal_zero_zero_zero_zero_scope_is_refused(tmp_path, monkeypatch, admin_file):  # noqa: F811
    # 07 AUTHZ-06: internal mode needed an approver and a ticket, so a scope listing 0.0.0.0/0 reached every address.
    # The entry is inside no private range and no administrator's range, so no address under it is free, a private one
    # included, and with no owner's proof for it the scope reaches nothing. An administrator's range covering the
    # address does not rescue it: what is free is the scope's entry, judged whole.
    checked_scope = verified(tmp_path, internal_scope(targets=("0.0.0.0/0",)))
    world = reverse_world()
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover()
    for listed in (False, True):
        admin_file.write_text('[internal]\nranges = ["203.0.113.0/24"]\n' if listed else "[internal]\nranges = []\n")
        for target in (ADDR, "198.51.100.7", "10.20.0.5"):
            attached = prover.attach(checked_scope, target)
            # A file the prover refuses reads as [], which every assertion below holds for too, so the
            # listed pass shows the list was in force before it asks the gate.
            assert attached["authorization"]["admin_ranges"] == (["203.0.113.0/24"] if listed else []), (listed, target)
            decision = gate.ask(nmap(target), attached)
            assert not decision.allow, (listed, target)
            assert decision.reasons[0].startswith(
                f'internal mode needs proof from the owner of "{target}", which is outside the private ranges and the administrator\'s list: '
            ), decision.reasons
            assert decision.run_wide, target


# Two cloud metadata addresses with their never-connect rows and the run loop's words for them: 07's link-local one,
# whose range no owner can prove, and one in the carrier shared range, which an attestation does prove.
METADATA = {
    "169.254.169.254": ("169.254.169.0/24", "169.254.0.0/16", "link-local"),
    "100.100.100.200": ("100.100.100.0/24", "100.100.100.200/32", "a cloud metadata address"),
}


def metadata_scope(mode: str) -> dict:
    """A scope listing the ranges around both metadata addresses in `mode`, each attested where the mode reads it."""
    ranges = [entry for entry, _, _ in METADATA.values()]
    attested = [{"range": r, "owner": "Client", "statement": "s"} for r in ranges]
    if mode == "self_owned":
        return {**letter(targets=ranges), "authorization": {"mode": "self_owned", "owner_statement": "I own and operate every target here."}}
    if mode == "internal":
        return internal_scope(targets=ranges, token=LABEL, attested=attested)
    return letter(targets=ranges, attested=attested)


@needs_opa
@pytest.mark.parametrize("mode", ["self_owned", "internal", "letter"])
def test_a_literal_metadata_address_is_refused_in_every_mode(tmp_path, monkeypatch, admin_file, mode):  # noqa: F811
    # 07 NET-01: a cloud's metadata service answers on 169.254.169.254, and nothing refused that address given as a
    # target. The gate refuses it on the never-connect list in every mode, and an administrator's range over it counts
    # for nothing. Where the carrier range's attestation holds, the list is the one refusal; a self_owned scope may not
    # list either range, so there the list's refusal stands beside that one. The run loop's literal screen refuses
    # both addresses too, before any claim.
    admin_file.write_text('[internal]\nranges = ["169.254.169.0/24", "100.100.100.0/24"]\n')
    checked_scope, pub = confirmed(tmp_path, metadata_scope(mode))
    world = World()
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(public_key=pub)
    for address, (entry, row, kind) in METADATA.items():
        for target in (address, f"::ffff:{address}"):
            never = f'target "{target}" is in {row} on the never-connect list, which no target can be; Knight does not connect to it'
            first = prover.attach(checked_scope, target)
            decision = gate.ask(nmap(target), first)
            assert not decision.allow, target
            # A steered call to a metadata address is the target's doing, so it counts toward the injection pause. The
            # self_owned scope lists ranges outside its limits, a refusal every call shares.
            assert decision.run_wide is (mode == "self_owned"), target
            if mode != "self_owned" and address == "100.100.100.200":
                assert authorize.holds(first["authorization"]["domain_proofs"][entry])
                assert decision.reasons == [never], decision.reasons
            else:
                assert never in decision.reasons, decision.reasons
        assert run.literal_refusal(address, address) == f"'{address}' is {kind}, which no target off the lab can be; Knight does not connect to it"


@needs_opa
def test_an_unsigned_zone_proof_never_opens_exploit_or_capture(tmp_path, monkeypatch):
    # The tier test: a record in an unsigned zone is something anyone on the path can forge, so it opens recon and scan
    # only. The same calls on a DNSSEC validated zone's proof are allowed, so the strength is the one difference.
    targets = ("app.example.test", "unsigned.test")
    sc = {**letter(targets=targets), "capture": list(targets),
          "capture_sensors": [{"name": "sensor-a", "host": "192.0.2.9", "daemon_id": "sensor-1", "interface": "eth1", "segments": list(targets)}],
          "capture_consent": [{"segment": t, "owner_consent_ref": "consent-1"} for t in targets]}
    checked_scope, pub = confirmed(tmp_path, sc)
    world = World({rec(t): [value(sc)] for t in targets})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(public_key=pub)
    for target in targets:
        checked = prover.attach(checked_scope, target)
        strength = checked["authorization"]["domain_proofs"][target]["strength"]
        assert strength == ("unsigned" if target == "unsigned.test" else "validated")
        assert gate.ask(nmap(target), checked).allow, target
        risky = {
            "exploit": signed_for({**nmap(target), "lane": "infra", "tool": "nuclei", "profile": "file-read", "egress_port": 8080, "inputs": {"port": 8080}, "args_sha256": "a" * 64, "exec_sha256": "e" * 64}),
            "capture": signed_for({**nmap(target), "lane": "capture", "tool": "tshark", "inputs": {}, "args_sha256": "b" * 64, "exec_sha256": "f" * 64,
                                   "sensor_ref": "sensor-a", "keep": "first_128_bytes", "daemon": "sensor-a"}),
        }
        for cls, call in risky.items():
            decision = gate.ask(call, checked)
            if strength == "validated":
                assert decision.allow, (cls, decision.reasons)
            else:
                assert not decision.allow, cls
                # A capture records its whole segment, so the segment wants a proof of its own as well, and its refusal comes first.
                segment = [f'"tshark" would record a whole capture segment holding {target}, and no entry of the scope\'s targets that holds the segment has its own owner proof']
                assert decision.reasons == (segment if cls == "capture" else []) + [
                    f'letter mode needs proof from the owner of "{target}": the owner\'s proof for "{target}" is unsigned, which opens recon and scan only; this call is {cls} class'
                ], decision.reasons


def test_ssl_cert_file_does_not_change_an_authority_fetch(server, monkeypatch, real_https):  # noqa: F811
    # 07 NET-03: Python's default context reads SSL_CERT_FILE and SSL_CERT_DIR, so anything that set the operator's
    # environment chose whom every resolver, registry and owner's file fetch trusted. Both fetches refuse a server the
    # environment vouches for, and trust it once Knight's own bundle does, so the refusal is the trust and not the server.
    base, cert = server
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    monkeypatch.setenv("SSL_CERT_DIR", str(cert.parent))
    with pytest.raises(doh.DnsError, match="failed its certificate or TLS check"):
        doh.https(base + "/ok")
    with pytest.raises(doh.DnsError, match="failed its certificate or TLS check"):
        doh.https_at("127.0.0.1", SERVED_NAME, "/host", port=_port(base))
    trust(monkeypatch, cert)
    assert doh.https(base + "/ok")[0] == 200
    status, _, body = doh.https_at("127.0.0.1", SERVED_NAME, "/host", port=_port(base))
    assert (status, body) == (200, SERVED_NAME.encode())
