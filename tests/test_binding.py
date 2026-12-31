"""exec_sha256: one hash over everything that decides what a call runs, known before any build (src/knight/binding.py)."""

import datetime
import hashlib
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

from knight import binding, container, daemons, images, layout, profile, supply, tools
from knight.gate import repo_root

ROOT = repo_root()
HEX = re.compile(r"[0-9a-f]{64}")


@pytest.fixture
def root(tmp_path):
    """A copy of the parts of the repository the hash reads: the catalog, the profiles, the build folders every call's
    exec_sha256 covers (the guard's and the holder's, among the tools') and the wrapper tree the nmap folder hash
    covers (images.WRAPPED)."""
    for name in ("catalog", "profiles", "sandbox/guard", "sandbox/holder", "containers/nmap", "containers/zap", "containers/osint", "sandbox/wrapper"):
        shutil.copytree(ROOT / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path


def read_from(root: Path, monkeypatch) -> None:
    """Every read of the catalog, a profile or a build folder, by the hash and by the harness that runs the call alike,
    reads `root` in place of the checkout. The gate's own catalog and rules still come from the checkout."""
    for module in (profile, tools, images):
        monkeypatch.setattr(module, "repo_root", lambda: root)


def append(path: Path, text: str) -> None:
    path.write_bytes(path.read_bytes() + text.encode())


def set_entry(root: Path, tool: str, key: str, value) -> None:
    path = root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["catalog"]["tools"][tool][key] = value
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def reclassed(tool: str, cls: str, tmp_path: Path, monkeypatch) -> None:
    """Every catalog read with no root of its own (tools.catalog_path, so binding.read_catalog, which the run path
    hands the gate, and tools.catalog) reads a copy of the checkout's catalog with `tool` classed `cls`. A test that
    reclasses a tool's profile reclasses its catalog entry with it, since binding.members refuses a profile whose
    class is not the catalog's."""
    real = tools.catalog_path
    doc = yaml.safe_load(real().read_text(encoding="utf-8"))
    doc["catalog"]["tools"][tool]["class"] = cls
    path = tmp_path / f"catalog-{tool}-{cls}" / "tools.yaml"
    path.parent.mkdir()
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(tools, "catalog_path", lambda root=None: path if root is None else real(root))


def profile_key(root: Path, key: str, value: str) -> None:
    """Set one top-level key of the zap baseline profile file, in place when it is there, appended when it is not."""
    path = root / "profiles" / "web" / "zap.baseline.yaml"
    text, n = re.subn(rf"(?m)^{key}: .*$", f"{key}: {value}", path.read_text(encoding="utf-8"))
    path.write_text(text if n else text + f"{key}: {value}\n", encoding="utf-8")


def zap(root, **inputs):
    return binding.exec_sha256("web", "zap", "baseline", inputs, root=root)


def test_the_hash_is_canonical_json_with_a_format_member(root):
    members = binding.members("web", "zap", "baseline", {}, root=root)
    assert members["format"] == "knight-exec/1"
    assert members["profile"] == (root / "profiles" / "web" / "zap.baseline.yaml").read_bytes().decode("utf-8")
    body = json.dumps(members, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert zap(root) == hashlib.sha256(body).hexdigest()
    assert HEX.fullmatch(zap(root))


def test_a_capture_calls_hash_binds_the_hosts_network_the_capability_and_the_user(monkeypatch):
    # Failed before: every call bound the guarded network, so an approval of a capture call would have
    # said nothing of the host's network, NET_RAW or the user. No capture profile is built yet (5.3): nmap's stands in.
    data = {**profile.load("scout", "nmap").data, "id": "tshark.capture", "lane": "capture", "tool": "tshark", "class": "capture", "seccomp": "zap-active"}

    def hashed():
        return binding.members("capture", "tshark", None, {}, read=(profile.Profile(data), yaml.safe_dump(data).encode()))

    members = hashed()
    assert members["network_mode"] == {"kind": "host", "capability": "NET_RAW", "user": container.CAPTURE_USER, "kept_in": list(container.CAPTURE_KEPT_IN)} and members["capabilities"] == []
    # A profile that reads a recording binds that it has no network at all (failed before).
    reading = profile.Profile({**profile.load("scout", "nmap").data, "inputs": {"port_profile": {"type": "enum", "values": ["top100"]}, "capture": {"type": "capture_ref", "max_bytes": 4096}}})
    assert binding.members("scout", "nmap", None, {"port_profile": "top100", "capture": "a" * 64}, read=(reading, b""))["network_mode"] == {"kind": "none"}
    before = binding.digest(members)
    for name, value in (("CAPTURE_USER", "0:0" if container.CAPTURE_USER != "0:0" else "65534:65534"), ("CAPTURE_CAPABILITY", "NET_ADMIN"), ("HOST_NETWORK", "none"),
                        ("CAPTURE_KEPT_IN", container.CAPTURE_KEPT_IN[:2]), ("CAPTURE_KEPT_IN", container.CAPTURE_KEPT_IN[2:])):
        with monkeypatch.context() as m:
            m.setattr(container, name, value)
            assert binding.digest(hashed()) != before, name
    assert binding.digest(hashed()) == before


def test_the_members_name_what_runs_and_never_the_address(root):
    members = binding.members("web", "zap", "baseline", {"port": 8080}, root=root)
    assert set(members) == {"format", "profile", "catalog", "image", "guard_image", "holder_image", "resolver", "isolation", "network_mode", "limits", "capabilities"}
    assert members["network_mode"] == {"kind": "guarded", "port": 8080}
    assert members["image"].startswith("build:zap@") and HEX.fullmatch(members["image"].split("@", 1)[1])
    assert members["guard_image"].startswith("build:guard@")
    # The holder image joins the binding as the guard's does: a sandbox/holder/ folder that changed
    # after the call's exec_sha256 was taken no longer runs under the old approval.
    assert members["holder_image"].startswith("build:holder@") and HEX.fullmatch(members["holder_image"].split("@", 1)[1])
    assert members["limits"]["max_output_mb"] == 64
    assert members["catalog"]["class"] == "scan" and members["catalog"]["single_port"] is True
    # The projection holds these keys and no others: a key added to it has to get a row in EDITS below. zap is not
    # endpoint_bound, so its projection has no such key; garak's holds it.
    assert set(members["catalog"]) == CATALOG_KEYS
    garak = binding.members("ai", "garak", "fixed-probes", inputs_for("ai", "garak", "fixed-probes"))
    assert set(garak["catalog"]) == CATALOG_KEYS | {"endpoint_bound"} and garak["catalog"]["endpoint_bound"] is True
    # A many-port profile opens the whole address, which the gate approves later and the hash never holds.
    assert binding.members("scout", "nmap", None, {}, root=root)["network_mode"] == {"kind": "guarded", "port": None}
    # The resolver a lab name is looked up with: the scout lane's nmap profile and its image, for a profile with no
    # resolve step of its own, and nothing for one that resolves with its own.
    assert members["resolver"] == {
        "profile": (root / "profiles" / "scout" / "nmap.yaml").read_bytes().decode("utf-8"),
        "image": images.build_ref("nmap", images.source_sha256("nmap", root)),
    }
    assert binding.members("scout", "nmap", None, {}, root=root)["resolver"] is None


# Every key of the catalog projection; each has a row in EDITS that moves the hash by editing it alone.
CATALOG_KEYS = {"class", "status", "lanes", "isolation_min", "capabilities_allowed", "single_port", "never_auto", "profile_never_auto", "egress_port"}
# Keys the projection holds only for an entry that sets them: endpoint_bound appears only when the entry holds the
# boolean true, the one value the gate's endpoint_bound_ai_call reads, so every other tool's hash keeps its value.
# staging_only appears whenever the entry holds it and it is not null, the test the gate's staging_only_call makes.
OPTIONAL_CATALOG_KEYS = {"endpoint_bound", "staging_only"}

EDITS = {
    "profile_byte": lambda root, mp: append(root / "profiles" / "web" / "zap.baseline.yaml", "# a comment\n"),
    "memory": lambda root, mp: profile_key(root, "memory", "1g"),
    "pids": lambda root, mp: profile_key(root, "pids", "64"),
    "tmp_mb": lambda root, mp: profile_key(root, "tmp_mb", "32"),
    "capability": lambda root, mp: profile_key(root, "capabilities", "[NET_BIND_SERVICE]"),
    "image_build_file": lambda root, mp: append(root / "containers/zap" / "Dockerfile", "# rebuilt\n"),
    "guard_image": lambda root, mp: append(root / "sandbox/guard" / "guard.sh", "# rebuilt\n"),
    # zap has no resolve step of its own: a lab name it targets is looked up with the scout lane's nmap list scan,
    # in nmap's image, so both are part of what the call runs.
    "resolver_profile_byte": lambda root, mp: append(root / "profiles" / "scout" / "nmap.yaml", "# a comment\n"),
    "resolver_image_build_file": lambda root, mp: append(root / "containers/nmap" / "Dockerfile", "# rebuilt\n"),
    "max_output_mb": lambda root, mp: mp.setattr(container, "MAX_OUTPUT", 32 * 1024 * 1024),
    # The catalog's own cap, read into limits once and never into the projection, so it carries no catalog_ prefix.
    "max_output_mb_key": lambda root, mp: set_entry(root, "zap", "max_output_mb", 32),
    "isolation_class": lambda root, mp: mp.setattr(binding, "ISOLATION", "gvisor"),
    "network_mode_kind": lambda root, mp: mp.setattr(binding, "NETWORK_MODE", "none"),
    # A class the catalog alone changes is refused, so the profile file's class moves with it.
    "catalog_class": lambda root, mp: (set_entry(root, "zap", "profiles", {"baseline": "recon", "active": "exploit"}), profile_key(root, "class", "recon")),
    "catalog_status": lambda root, mp: set_entry(root, "zap", "status", "deprecated"),
    "catalog_never_auto": lambda root, mp: set_entry(root, "zap", "never_auto", ["data_change"]),
    "catalog_capabilities_allowed": lambda root, mp: set_entry(root, "zap", "capabilities_allowed", ["NET_BIND_SERVICE"]),
    "catalog_lanes": lambda root, mp: set_entry(root, "zap", "lanes", ["web", "scout"]),
    "catalog_isolation_min": lambda root, mp: set_entry(root, "zap", "isolation_min", "gvisor"),
    "catalog_single_port": lambda root, mp: set_entry(root, "zap", "single_port", []),
    "catalog_profile_never_auto": lambda root, mp: set_entry(root, "zap", "profile_never_auto", {"baseline": ["data_change"]}),
    # zap's entry has no endpoint_bound key, so this edit takes its projection from the shape without the key to the
    # shape with it.
    "catalog_endpoint_bound": lambda root, mp: set_entry(root, "zap", "endpoint_bound", True),
    # Nor has it a staging_only key: with one, the gate runs zap only against a target the scope marks staging.
    "catalog_staging_only": lambda root, mp: set_entry(root, "zap", "staging_only", {"reason": "a test edit"}),
}


def test_every_catalog_key_the_hash_holds_has_an_edit_that_moves_it():
    # zap is no osint source, so egress_port has its own test on crtsh below.
    assert {k.removeprefix("catalog_") for k in EDITS if k.startswith("catalog_")} | {"egress_port"} == CATALOG_KEYS | OPTIONAL_CATALOG_KEYS


def drop_entry_key(root: Path, tool: str, key: str) -> None:
    path = root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    del doc["catalog"]["tools"][tool][key]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


# The gate holds an ai lane call of a tool whose entry sets
# endpoint_bound to true to a model endpoint the signed scope lists (policy/gate.rego endpoint_bound_ai_call), so the
# key decides how the gate treats the call and sits in the projection. Each test below failed while the projection
# left it out.
def test_garaks_projection_holds_endpoint_bound_only_while_its_entry_sets_it_true():
    entry = tools.catalog()["garak"]
    assert entry["endpoint_bound"] is True
    bound = binding.projection("garak", entry, "fixed-probes")
    unbound = binding.projection("garak", {k: v for k, v in entry.items() if k != "endpoint_bound"}, "fixed-probes")
    assert bound != unbound
    assert bound == {**unbound, "endpoint_bound": True}
    assert set(unbound) == CATALOG_KEYS and set(bound) == CATALOG_KEYS | {"endpoint_bound"}
    # Only the boolean true binds the gate's rule, so any other value leaves the key out, as an absent key does.
    for value in (False, None, 1, "true", [True]):
        assert binding.projection("garak", dict(entry, endpoint_bound=value), "fixed-probes") == unbound, value


# An approval binds exec_sha256 and holds no list of effects (approval.BOUND), so a profile's
# never-auto effect reaches the signature only through the catalog member of the hash. Failed before the catalog named
# replay's send profile: binding.projection refused it as no catalog profile of replay.
def test_changing_a_profiles_never_auto_effect_changes_its_exec_sha256():
    entry = tools.catalog()["replay"]
    held = binding.projection("replay", entry, "send")
    assert held["class"] == "exploit" and held["profile_never_auto"] == ["data_change"]
    lifted = binding.projection("replay", {**entry, "profile_never_auto": {}}, "send")
    assert lifted == {**held, "profile_never_auto": []}
    # The effect is the send profile's alone, so replay's two other profiles hash none.
    assert [binding.projection("replay", entry, name)["profile_never_auto"] for name in ("request", "active")] == [[], []]
    # Two calls whose members differ in nothing but that effect have two hashes, so an approval signed for one does not
    # sign the other.
    members = {"format": binding.FORMAT, "catalog": held}
    assert binding.digest(members) != binding.digest({**members, "catalog": lifted})


# The gate reads a tool's staging_only key at call time whenever it is not null (gate.rego
# staging_only_call), and a call it covers runs only against a target the signed scope marks staging. The projection left
# it out, so a catalog edit that dropped the key turned a standing entry or an approval live against production under
# the same exec_sha256. Each test below failed before: the projection held no such key.
STAGING = {"reason": "request smuggling can poison the requests of other users of a shared front end"}


def test_the_projection_holds_staging_only_as_written_whenever_the_gate_reads_it():
    entry = {k: v for k, v in tools.catalog()["smugglex"].items() if k != "staging_only"}
    plain = binding.projection("smugglex", entry, "scan")
    assert set(plain) == CATALOG_KEYS
    for marker in (STAGING, {**STAGING, "profiles": ["fast"]}, {}, "yes", False):
        held = binding.projection("smugglex", {**entry, "staging_only": marker}, "scan")
        assert held == {**plain, "staging_only": marker}, marker
    # A null key is one the gate does not read, so it joins nothing, as an absent key.
    assert binding.projection("smugglex", {**entry, "staging_only": None}, "scan") == plain
    # The reason and the profiles list each move it, so a key that covers fewer calls is another hash.
    hashes = {binding.digest({"catalog": binding.projection("smugglex", {**entry, "staging_only": m}, "scan")})
              for m in (STAGING, {"reason": "other"}, {**STAGING, "profiles": ["fast"]}, {**STAGING, "profiles": ["slow"]})}
    assert len(hashes) == 4 and binding.digest({"catalog": plain}) not in hashes


def test_staging_only_moves_only_the_rows_of_the_tool_that_gains_it(whole_root):
    recorded = golden_rows()
    # The two tools that carry the key, smugglex and the Web Cache Vulnerability Scanner, have had a profile file
    # each, so their recorded rows hold it already, and none moves here.
    assert every_hash(whole_root) == recorded
    set_entry(whole_root, "zap", "staging_only", STAGING)
    after = every_hash(whole_root)
    assert {key for key in recorded if recorded[key] != after[key]} == {key for key in recorded if key.startswith("web/zap/")}
    drop_entry_key(whole_root, "zap", "staging_only")
    assert every_hash(whole_root) == recorded


def test_endpoint_bound_moves_garaks_golden_row_and_no_other(whole_root):
    recorded = golden_rows()
    before = every_hash(whole_root)
    assert before == recorded
    drop_entry_key(whole_root, "garak", "endpoint_bound")
    after = every_hash(whole_root)
    # Each garak profile with a file moves: fixed-probes andharmful-content.
    assert {key for key in before if before[key] != after[key]} == {"ai/garak/fixed-probes", "ai/garak/harmful-content"}
    # Put back, the key gives the recorded row again.
    set_entry(whole_root, "garak", "endpoint_bound", True)
    assert every_hash(whole_root) == recorded


def test_oast_binds_the_fixed_callback_port_into_an_active_call(whole_root):
    # The out-of-band application security testing (OAST) slice: a call whose profile the catalog lists under
    # oast opens Knight's callback listener on a fixed port, so the approval binds the oast membership and that port into
    # network_mode. The listener's runtime address is not bound: it is a harness-only input the gate reads at call time
    # and varies per lab-up.
    with_oast = binding.members("web", "zap", "active", inputs_for("web", "zap", "active"), root=whole_root)
    assert with_oast["network_mode"]["oast"] is True and with_oast["network_mode"]["callback_port"] == 8888
    set_entry(whole_root, "zap", "oast", [])
    without = binding.members("web", "zap", "active", inputs_for("web", "zap", "active"), root=whole_root)
    assert "oast" not in without["network_mode"] and "callback_port" not in without["network_mode"]
    assert binding.digest(with_oast) != binding.digest(without)
    # The baseline profile is not on the oast list, so its network_mode is untouched.
    base = binding.members("web", "zap", "baseline", {"port": 3000}, root=whole_root)
    assert base["network_mode"] == {"kind": "guarded", "port": 3000}


def test_oast_moves_zaps_active_golden_row_and_no_other(whole_root):
    recorded = golden_rows()
    before = every_hash(whole_root)
    assert before == recorded
    set_entry(whole_root, "zap", "oast", [])
    after = every_hash(whole_root)
    assert {key for key in before if before[key] != after[key]} == {"web/zap/active"}
    # Put back, the listing gives the recorded row again.
    set_entry(whole_root, "zap", "oast", ["active"])
    assert every_hash(whole_root) == recorded


def osint_port(root: Path, port: int) -> None:
    path = root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["catalog"]["tools"]["crtsh"]["osint"]["egress_port"] = port
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def test_an_osint_sources_egress_port_moves_the_hash(root):
    before = binding.members("osint", "crtsh", None, {}, root=root)
    assert set(before["catalog"]) == CATALOG_KEYS and before["catalog"]["egress_port"] == 443
    osint_port(root, 8443)
    assert binding.exec_sha256("osint", "crtsh", None, {}, root=root) != binding.digest(before)


@pytest.mark.parametrize("edit", sorted(EDITS))
def test_exec_sha256_moves_with_each_input(root, monkeypatch, edit):
    before = zap(root)
    EDITS[edit](root, monkeypatch)
    assert zap(root) != before


def test_a_digest_pin_in_place_of_a_build_moves_the_hash(root):
    path = root / "profiles" / "web" / "zap.baseline.yaml"
    before = zap(root)
    pin = "example.test/zap@sha256:" + "a" * 64
    path.write_text(path.read_text(encoding="utf-8").replace("build: zap\n", f"image: {pin}\n"), encoding="utf-8")
    assert binding.members("web", "zap", "baseline", {}, root=root)["image"] == pin
    assert zap(root) != before


# The matrix of one hash for each input: each input, edited alone from the same start, gives a hash of its
# own, distinct from the start's and from every other edit's, so no two inputs can stand in for each other.
PIN = "example.test/zap@sha256:"


def pinned(root: Path, digest: str) -> None:
    path = root / "profiles" / "web" / "zap.baseline.yaml"
    path.write_text(re.sub(r"(?m)^(build: zap|image: .*)$", f"image: {PIN}{digest}", path.read_text(encoding="utf-8")), encoding="utf-8")


MATRIX = {
    "profile_byte": lambda root, mp: append(root / "profiles" / "web" / "zap.baseline.yaml", "#"),
    "memory": lambda root, mp: profile_key(root, "memory", "1g"),
    "image_pin": lambda root, mp: pinned(root, "b" * 64),
    "capability": lambda root, mp: profile_key(root, "capabilities", "[NET_BIND_SERVICE]"),
    "isolation_class": lambda root, mp: mp.setattr(binding, "ISOLATION", "gvisor"),
    "network_mode_kind": lambda root, mp: mp.setattr(binding, "NETWORK_MODE", "none"),
}


def test_each_input_gives_one_hash_of_its_own(root, tmp_path):
    pinned(root, "a" * 64)
    hashes = {"start": zap(root)}
    for name, edit in MATRIX.items():
        copy = tmp_path / "edits" / name
        for folder in ("catalog", "profiles", "sandbox/guard", "sandbox/holder", "containers/nmap", "containers/zap", "sandbox/wrapper"):
            shutil.copytree(root / folder, copy / folder)
        with pytest.MonkeyPatch.context() as mp:
            edit(copy, mp)
            hashes[name] = zap(copy)
            # The same edit read twice gives the same hash: one hash per input, not one per reading.
            assert zap(copy) == hashes[name]
    assert len(set(hashes.values())) == len(hashes), hashes


def test_an_absent_max_output_mb_hashes_the_harness_cap(root):
    # No catalog entry sets the key, so every hash keeps the value it had while limits held the harness cap as a
    # stand-in, and an entry that names the cap itself hashes as one that names nothing.
    members = binding.members("web", "zap", "baseline", {}, root=root)
    assert members["limits"]["max_output_mb"] == container.MAX_OUTPUT // binding.MIB == 64
    stand_in = {**members, "limits": {**members["limits"], "max_output_mb": container.MAX_OUTPUT // binding.MIB}}
    assert zap(root) == binding.digest(stand_in)
    before = zap(root)
    set_entry(root, "zap", "max_output_mb", 64)
    assert zap(root) == before
    set_entry(root, "zap", "max_output_mb", 1)
    assert binding.members("web", "zap", "baseline", {}, root=root)["limits"]["max_output_mb"] == 1
    assert set(binding.members("web", "zap", "baseline", {}, root=root)["catalog"]) == CATALOG_KEYS


# binding.members refuses a catalog value of the wrong type or range in fixed words
# first, raised from a TypeError, one of run.CATALOG_UNREAD, so run._execute files the call as CATALOG_REFUSED and the
# value reaches only the sealed record's detail. Failed before for max_output_mb: the message started with the tool and
# quoted the value, and the error had no cause, so knight run wrote it to the chain entry's reasons.
WRONG_SHAPE = "the catalog entry for zap holds a value of the wrong type or range: "


@pytest.mark.parametrize("value", [0, -1, 65, True, "64", 1.5, None], ids=["zero", "negative", "over-the-cap", "bool", "string", "fraction", "null"])
def test_a_malformed_max_output_mb_is_refused(root, value):
    set_entry(root, "zap", "max_output_mb", value)
    with pytest.raises(binding.BindingError) as refused:
        zap(root)
    assert str(refused.value) == f"{WRONG_SHAPE}zap max_output_mb {value!r} must be a whole number of MiB from 1 to 64"
    assert type(refused.value.__cause__) is TypeError
    assert str(refused.value.__cause__) == f"zap max_output_mb {value!r} must be a whole number of MiB from 1 to 64"


def type_error_text(probe) -> str:
    """The words this Python's TypeError gives when `probe` runs. The `in` operator's words for a value that holds
    nothing changed in Python 3.14, and CI runs 3.12, so a case that raises them reads them here, never as a literal."""
    with pytest.raises(TypeError) as raised:
        probe()
    return str(raised.value)


# An entry of the wrong shape is refused the same way. Failed before: an
# AttributeError or a TypeError came out of binding.projection, which run._execute does not catch.
@pytest.mark.parametrize(("key", "value", "cause"), [
    ("profile_never_auto", ["a"], "'list' object has no attribute 'get'"),
    ("capabilities_allowed", 5, "'int' object is not iterable"),
    # binding.projection asks whether the call's catalog profile is in single_port.
    ("single_port", 5, type_error_text(lambda: "baseline" in 5)),
    # A profiles value that is not a mapping. Failed before: binding.projection refused it in its own
    # words with no cause, which named the list's items or the string's characters, so run._execute filed that text.
    ("profiles", ["x"], "profiles is not a mapping"),
    ("profiles", "x", "profiles is not a mapping"),
    # A projected value the YAML reader builds as a date, which JSON cannot encode. Failed before:
    # binding.members returned, and binding.digest raised a bare TypeError that run._execute does not catch.
    ("status", datetime.date(2026, 1, 1), "Object of type date is not JSON serializable"),
], ids=["profile_never_auto-list", "capabilities_allowed-number", "single_port-number", "profiles-list", "profiles-string", "status-date"])
def test_a_catalog_entry_of_the_wrong_shape_is_refused_in_fixed_words_from_a_type_error(root, key, value, cause):
    set_entry(root, "zap", key, value)
    with pytest.raises(binding.BindingError) as refused:
        zap(root)
    assert str(refused.value) == WRONG_SHAPE + cause
    assert type(refused.value.__cause__) is TypeError and str(refused.value.__cause__) == cause


# A call that names a catalog profile its tool does not have keeps its own words and has no TypeError cause, so it
# stays the call's refusal, never a catalog refusal. Passed before and after: it pins what the wrapping leaves alone.
def test_a_profile_the_catalog_entry_does_not_have_keeps_its_own_words(root):
    prof, _, raw = profile.read("web", "zap", root, "baseline")
    with pytest.raises(binding.BindingError, match=r"^zap has no catalog profile 'nothing'$") as refused:
        binding.members("web", "zap", "nothing", {}, root=root, read=(prof, raw))
    assert refused.value.__cause__ is None


def test_the_max_output_mb_ceiling_is_the_harness_cap(root, monkeypatch):
    # The ceiling is container.MAX_OUTPUT read at call time, not a typed 64.
    set_entry(root, "zap", "max_output_mb", 33)
    assert binding.members("web", "zap", "baseline", {}, root=root)["limits"]["max_output_mb"] == 33
    monkeypatch.setattr(container, "MAX_OUTPUT", 32 * binding.MIB)
    with pytest.raises(binding.BindingError, match="from 1 to 32$"):
        zap(root)


def test_the_output_cap_is_the_key_in_bytes_or_the_harness_cap(root, monkeypatch):
    # The most stdout a call keeps comes from the members its exec_sha256 hashed, so the cap it runs under
    # is the cap the hash records.
    def cap():
        return binding.output_cap(binding.members("web", "zap", "baseline", {}, root=root))

    assert cap() == container.MAX_OUTPUT
    # An entry that names no key keeps exactly the harness cap, even one a test lowers below a whole MiB, where the
    # hashed value reads 0, or one that is not a whole number of MiB.
    for lowered in (10, binding.MIB + binding.MIB // 2):
        with monkeypatch.context() as patched:
            patched.setattr(container, "MAX_OUTPUT", lowered)
            assert cap() == lowered
    set_entry(root, "zap", "max_output_mb", 1)
    assert cap() == binding.MIB
    set_entry(root, "zap", "max_output_mb", 64)
    assert cap() == container.MAX_OUTPUT == 64 * binding.MIB


def test_the_isolation_member_is_the_profiles_class(root):
    # The class the profile names is the class the call runs under, so the hash holds it; a profile that
    # names none hashes the default, and no shipped profile names one, so no plan or approval goes stale.
    before = binding.members("web", "zap", "baseline", {}, root=root)
    profile_key(root, "isolation", "gvisor")
    after = binding.members("web", "zap", "baseline", {}, root=root)
    assert after["isolation"] == "gvisor"
    assert {k for k in before if before[k] != after[k]} == {"profile", "isolation"}
    assert before["isolation"] == binding.ISOLATION == profile.DEFAULT_ISOLATION


CLASS_DIFFERS = r"^profile 'zap\.{0}' has class '{1}', and the catalog classes it '{2}': the call is refused before it is hashed$"


def test_a_profile_whose_class_differs_from_the_catalogs_is_refused_before_it_is_hashed(root):
    # Failed before its fix: the gate and the hash read a call's class from the catalog, while
    # the exploit seccomp rule (profile.validate), the anchor and the rootless rule read the profile file's own class.
    # ZAP active's file edited to class scan with no seccomp key loaded and hashed, so it would have run under Docker's
    # default seccomp profile though the catalog classes it exploit.
    for name in ("containers/zap-active", "sandbox/seccomp"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    assert binding.members("web", "zap", "active", {}, root=root)["catalog"]["class"] == "exploit"
    active = root / "profiles" / "web" / "zap.active.yaml"
    edited = active.read_text(encoding="utf-8").replace("\nclass: exploit\n", "\nclass: scan\n").replace("\nseccomp: zap-active\n", "\n")
    active.write_text(edited, encoding="utf-8")
    # The file alone still loads: its own class asks for no seccomp profile.
    loaded = profile.load("web", "zap", root, "active")
    assert loaded.tool_class == "scan" and loaded.seccomp is None
    with pytest.raises(binding.BindingError, match=CLASS_DIFFERS.format("active", "scan", "exploit")):
        binding.members("web", "zap", "active", {}, root=root)
    # The other way round: the catalog edited under a profile file that keeps its class is refused the same way.
    set_entry(root, "zap", "profiles", {"baseline": "recon", "active": "exploit"})
    with pytest.raises(binding.BindingError, match=CLASS_DIFFERS.format("baseline", "scan", "recon")):
        zap(root)


def test_the_one_port_moves_the_hash(root):
    assert zap(root, port=80) == zap(root) != zap(root, port=8080)


@pytest.mark.parametrize("key,value", [("last_reviewed", "2027-01-01"), ("notes", "reviewed again"), ("license", "MIT"),
                                       ("upstream", "https://example.com/zap"), ("origin", "in_house"), ("wrapper", "zap2/"),
                                       ("planned_profiles", [])])
def test_last_reviewed_bump_leaves_the_hash(root, key, value):
    before = zap(root)
    set_entry(root, "zap", key, value)
    assert zap(root) == before


def test_another_tools_entry_leaves_the_hash(root):
    before = zap(root)
    set_entry(root, "nmap", "status", "deprecated")
    assert zap(root) == before


@pytest.mark.parametrize("lane,tool,prof,message", [
    ("web", "nosuch", None, "no catalog entry"),
    ("web", "zap", "turbo", "no usable profile"),
    ("web", "zap", None, "no usable profile"),
    ("web", "zap", "baseline", "is not one of"),
])
def test_a_call_the_hash_cannot_read_is_refused(root, lane, tool, prof, message):
    inputs = {"scheme": "gopher"} if message == "is not one of" else {}
    with pytest.raises(binding.BindingError, match=message):
        binding.exec_sha256(lane, tool, prof, inputs, root=root)


def runnable():
    for name, entry in sorted(tools.catalog().items()):
        for prof in tools.runnable(name, entry):
            yield prof.data["lane"], name, prof.data.get("catalog_profile")


def inputs_for(lane, tool, prof):
    """Inputs a call to this profile could carry: a finding id, a port, an MCP server id, a plant call's id, an objective
    id, a step list, a path list, an enum's first value and a word set's first word wherever the profile gives no default. garak's
    harmful-content takes no default module, so its call names its first, dan; pyrit.suggest
    takes no default techniques, so its call names escalate. nmap's look scripts run on the ports a call names in every
    mode, so theirs names one."""
    data = profile.load(lane, tool, catalog_profile=prof).data
    specs = data["inputs"]
    fill = {"finding": "F-" + "0" * 24, "port": 80, "mcp_server_ref": "reports", "sha256": hashlib.sha256(b"").hexdigest(),
            "plant_ref": "0" * 32, "objective_ref": "reveal-config", "object_path": "/api/notes/1", "marker": "knight-lab-note-of-owner",
            "object_list": [{"object": "/api/notes/1", "marker": "knight-lab-note-of-owner"}],
            "steps": [{"type": "open", "path": "/"}], "seed_field": "knight_seed", "paths": ["/"], "artifact": "0" * 64, "atomic_ref": "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c",
            "operation_ref": "0d2ca8a4-1f2e-4b6a-9c1d-2e3f4a5b6c7d",
            "token_check_ref": "whoami", "sensor_ref": "sensor-a",
            "flow_client": "lab-app", "flow_redirect": "http://app.lab.test/callback", "flow_checks": "redirect",
            "capture_ref": hashlib.sha256(b"").hexdigest(),
            "workflow_steps": [{"type": "sign_in"}, {"type": "open", "path": "/"}],
            "int": 3}  # the variant's skip, the one whole number no profile gives a default
    # A port input that lists its values (invoke-atomic's) takes its first.
    listed = {k: [80] for k, s in specs.items() if s["type"] == "port_list" and all("{inputs." + k + "}" in argv for argv in data["argv_by_profile"].values())}
    filled = listed | {k: (s["values"][0] if s["type"] == "enum" or (s["type"] == "port" and "values" in s) else [s["values"][0]] if s["type"] == "word_set" else fill[s["type"]])
            for k, s in specs.items() if "default" not in s and (s["type"] in fill or s["type"] in ("enum", "word_set"))}
    # An input that means something only beside another the call leaves at its default is left out, as a person's call would.
    needs = data.get("only_with") or {}
    return {k: v for k, v in filled.items() if k not in needs or needs[k] in filled}


@pytest.mark.parametrize("lane,tool,prof", list(runnable()))
def test_every_runnable_profile_hashes_without_docker(monkeypatch, lane, tool, prof):
    def no_docker(*a, **kw):
        raise AssertionError("the hash ran a command")

    monkeypatch.setattr(subprocess, "run", no_docker)
    monkeypatch.setattr(subprocess, "Popen", no_docker)
    assert HEX.fullmatch(binding.exec_sha256(lane, tool, prof, inputs_for(lane, tool, prof)))


# The exec_sha256 of every runnable profile with the inputs `inputs_for` gives it. An edit to a profile, a key of its
# catalog entry the hash holds, sandbox/guard/, a build folder or a default in binding.py moves a value here, so the change
# shows in review; the commit that makes the edit re-records the file and names the keys that moved.
# Each value is written as sha256: and its 64 digits, so a reader and a secret scan both see a public hash and no key.
# golden_json alone writes that form, and golden_rows alone reads it.
GOLDEN = ROOT / "tests" / "fixtures" / "binding" / "exec_sha256.json"
GOLDEN_LABEL = "sha256:"
GOLDEN_VALUE = re.compile(r"sha256:[0-9a-f]{64}")


def golden_key(lane: str, tool: str, prof: str | None) -> str:
    return "/".join(part for part in (lane, tool, prof) if part)


def golden_json(hashes: dict[str, str]) -> str:
    """The file's text for these hashes, each written with its label."""
    return json.dumps({key: GOLDEN_LABEL + value for key, value in hashes.items()}, indent=2, sort_keys=True) + "\n"


def golden_rows(path: Path = GOLDEN) -> dict[str, str]:
    """The recorded hashes, each without its label. A value in any other form is refused, a bare hash too."""
    rows = json.loads(path.read_text(encoding="utf-8"))
    other = sorted(key for key, value in rows.items() if not isinstance(value, str) or not GOLDEN_VALUE.fullmatch(value))
    assert not other, f"{path.name}: the value of {', '.join(other)} is not sha256: and 64 lower-case hexadecimal digits"
    return {key: value.removeprefix(GOLDEN_LABEL) for key, value in rows.items()}


@pytest.mark.parametrize("value", ["ab" * 32, "sha256:" + "AB" * 32, "sha256:" + "ab" * 31, "sha256:" + "ab" * 33, "sha512:" + "ab" * 32,
                                   " sha256:" + "ab" * 32, "sha256:" + "ab" * 32 + "\n", "", None])
def test_a_golden_value_that_does_not_say_it_is_a_sha256_is_refused(tmp_path, value):
    # Failed before: the file held the bare digits, which a secret scan took for a key, and any text was read as a hash.
    path = tmp_path / "exec_sha256.json"
    path.write_text(json.dumps({"web/a/b": "sha256:" + "cd" * 32, "web/c/d": value}), encoding="utf-8")
    with pytest.raises(AssertionError, match="the value of web/c/d is not sha256: and 64 lower-case hexadecimal digits"):
        golden_rows(path)


def test_the_golden_file_reads_back_as_it_was_written(tmp_path):
    hashes, path = {"web/c/d": "cd" * 32, "web/a/b": "ab" * 32}, tmp_path / "exec_sha256.json"
    path.write_text(golden_json(hashes), encoding="utf-8")
    assert golden_rows(path) == hashes
    assert path.read_text(encoding="utf-8").splitlines()[1] == f'  "web/a/b": "sha256:{"ab" * 32}",'


def test_golden_hashes_for_every_profile():
    now = {golden_key(*call): binding.exec_sha256(*call, inputs_for(*call)) for call in runnable()}
    recorded = golden_rows()
    moved = sorted(k for k in recorded.keys() | now.keys() if recorded.get(k) != now.get(k))
    assert not moved, (
        f"exec_sha256 moved for {', '.join(moved)}. If the edit is meant, write this to {GOLDEN.relative_to(ROOT)} "
        f"and name the moved keys in the commit:\n{golden_json(now)}"
    )
    assert GOLDEN.read_text(encoding="utf-8") == golden_json(now), "write the file with sorted keys, a two-space indent and a trailing newline"
    assert all(HEX.fullmatch(v) and v != "e" * 64 for v in now.values())


def test_every_profile_file_has_a_golden_row():
    covered = set()
    for key in golden_rows():
        lane, tool, *prof = key.split("/")
        covered.add(profile.read(lane, tool, None, prof[0] if prof else None)[1])
    # Any case of the suffix, as plan._profile_files reads it: a case-insensitive disk opens nmap.YAML for nmap.yaml.
    files = {p.relative_to(ROOT).as_posix() for p in (ROOT / "profiles").rglob("*") if p.suffix.casefold() == ".yaml"}
    assert files and files <= covered, f"no golden row for {sorted(files - covered)}"


def same_as_the_container(members, loaded, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    tool = loaded.data["tool"]
    # The seccomp file's hash the members bound, as the run loop hands it on: Docker.run makes the checked copy of a
    # profile's seccomp file before the commit, and container_argv refuses a profile that names one with no copy.
    copy = container._seccomp_copy(loaded, members.get("seccomp_sha256")) if loaded.seccomp is not None else None
    # The capture profile runs on its sensor host's network alone, and the hash binds its one capability with that network
    # (container.capture_mode), since no profile names it.
    records = profile.records_traffic(loaded.data)
    cmd = container.container_argv(loaded, [tool], container.HOST_NETWORK if records else "net", "n", "r", "e", loaded.data["lane"], image="img", daemon=daemons.lanes(), seccomp=copy)

    def flag(name):
        return cmd[cmd.index(name) + 1]

    limits = members["limits"]
    assert (limits["memory"], limits["pids"], limits["cpus"]) == (flag("--memory"), flag("--pids-limit"), flag("--cpus"))
    assert f"size={limits['tmp_mb']}m" in flag("--tmpfs")
    # The catalog entry's own cap when it names one, the harness's otherwise; the container keeps no more than that
    # (binding.output_cap).
    assert limits["max_output_mb"] == tools.catalog().get(tool, {}).get("max_output_mb", container.MAX_OUTPUT // binding.MIB)
    bound = members["capabilities"] + ([members["network_mode"]["capability"]] if records else [])
    assert bound == [cmd[i + 1] for i, a in enumerate(cmd) if a == "--cap-add"]


@pytest.mark.parametrize("lane,tool,prof", list(runnable()))
def test_the_limits_and_capabilities_are_the_ones_the_container_runs_with(monkeypatch, lane, tool, prof):
    same_as_the_container(binding.members(lane, tool, prof, inputs_for(lane, tool, prof)), profile.load(lane, tool, catalog_profile=prof), monkeypatch)


def test_a_profile_that_names_no_limits_hashes_the_containers_defaults(root, monkeypatch):
    path = root / "profiles" / "web" / "zap.baseline.yaml"
    path.write_text(re.sub(r"(?m)^(memory|pids|tmp_mb|capabilities): .*\n", "", path.read_text(encoding="utf-8")), encoding="utf-8")
    loaded = profile.load("web", "zap", root, catalog_profile="baseline")
    assert not {"memory", "pids", "tmp_mb", "capabilities"} & set(loaded.data)
    members = binding.members("web", "zap", "baseline", {}, root=root)
    same_as_the_container(members, loaded, monkeypatch)
    before = zap(root)
    monkeypatch.setattr(binding, "DEFAULT_MEMORY", "1g")
    assert zap(root) != before


def test_binding_is_a_security_module_under_strict_typing():
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_binding", ROOT / "scripts" / "check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    assert "src/knight/binding.py" in check_repo.SECURITY_MODULES
    files = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["mypy"]["files"]
    assert "src/knight/binding.py" in files


# GA-305a: each third-party build folder carries a tool lock (tool.lock). The lock sits in the folder, so the folder
# hash covers it (launch plan D3, option A) and `knight-exec/1` is unchanged: a lock edit moves `build:<folder>@<hash>`,
# so it moves the exec_sha256 of every call built from the folder, and an nmap lock edit moves the resolver member of
# every call nmap looks a name up for. What a signed approval, a standing entry or a plan bound to the old hash then
# refuses (tests/test_approvals_v2_exit.py).
LOCKED_FOLDERS = ("nmap", "naabu", "zap", "crawler")


@pytest.fixture
def whole_root(tmp_path):
    """A copy of the catalog, the profiles, every build folder, the wrapper tree (images.WRAPPED) and sandbox/seccomp/."""
    for name in ["catalog", "profiles", "sandbox/wrapper", "sandbox/seccomp"] + [layout.place(n) for n in layout.holding(ROOT)]:
        shutil.copytree(ROOT / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path


def every_hash(root: Path) -> dict[str, str]:
    return {golden_key(*call): binding.exec_sha256(*call, inputs_for(*call), root=root) for call in runnable()}


def edit_tool_lock(root: Path, folder: str) -> None:
    """Move the folder's tool lock to another upstream release date, written canonically as a lock is."""
    path = layout.folder(folder, root) / "tool.lock"
    assert path.is_file(), f"build folder {folder} has no tool lock"
    entry = json.loads(path.read_bytes())
    entry["released"] = "2099-01-01"
    path.write_bytes(binding.canonical_bytes(entry))


def builds_from(folder: str) -> set[str]:
    return {golden_key(*call) for call in runnable() if profile.load(call[0], call[1], catalog_profile=call[2]).data.get("build") == folder}


def resolves_with_nmap() -> set[str]:
    """Every call with no resolve step of its own, but one on a file, a binary or a recorded cluster, which names no target to look up."""
    shipped = {golden_key(*call): profile.load(call[0], call[1], catalog_profile=call[2]) for call in runnable()}
    return {key for key, prof in shipped.items() if "resolve_argv" not in prof.data and prof.data["lane"] not in profile.FILE_LANES}


@pytest.mark.parametrize("folder", LOCKED_FOLDERS)
def test_a_tool_lock_edit_moves_the_exec_sha256_of_every_profile_that_builds_from_its_folder(whole_root, folder):
    before = every_hash(whole_root)
    guard = binding._build_ref(binding.GUARD_FOLDER, whole_root)
    edit_tool_lock(whole_root, folder)
    after = every_hash(whole_root)
    moved = {key for key in before if before[key] != after[key]}
    assert builds_from(folder), f"no runnable profile builds from {folder}"
    want = builds_from(folder) | (resolves_with_nmap() if folder == "nmap" else set())
    # Every call built from the folder moves, and no other but the ones nmap looks a name up for.
    assert moved == want
    assert binding._build_ref(binding.GUARD_FOLDER, whole_root) == guard


# The in-image wrapper (wrapper/) is hashed into the folder hash of every folder whose image carries it
# (images.WRAPPED), so a wrapper edit moves the exec_sha256 of each call built from nmap or naabu, and of every call
# nmap looks a name up for, since that call binds the nmap image as its resolver: every row.
# The other folders keep their hashes. Playwright's browse profile is here too: nmap looks its target's name up too.
# api-map's browser profile is here for the
# same reason.
WRAPPER_MOVES ={"cloud-audit/github-org/settings", "cloud-audit/github-org/repositories", "ai/canary-plant/plant", "emulate/caldera-import/import", "emulate/invoke-atomic/run", "ai/canary-plant/remove", "ai/garak/fixed-probes", "ai/garak/harmful-content", "ai/pyrit/crescendo", "ai/pyrit/pair", "ai/pyrit/red_teaming", "ai/pyrit/suggest", "identity/directory-paths", "identity/jwt_tool/live", "identity/jwt_tool/offline", "identity/oidcflow/flow", "mcp/mcp-call/call", "mcp/mcp-call/call_token", "mcp/mcp-fuzz/audience", "mcp/mcp-fuzz/authorization", "mcp/mcp-fuzz/definitions", "mcp/mcp-fuzz/origin", "mcp/mcp-fuzz/protocol", "mcp/mcp-scan/inspect", "osint/censys", "osint/crtsh", "osint/mail_posture", "osint/rdap", "osint/dnsx", "osint/s3scanner", "osint/shodan", "osint/subfinder", "scout/agent-probe/fingerprint", "scout/naabu", "scout/nmap", "web/playwright/browse", "web/replay/active", "web/replay/race", "web/replay/request", "web/replay/send",
                 "web/scrapling/fetch", "web/signin/account", "web/signin/seed", "web/signin/swap", "web/signin/swaplist", "web/signin/upgrade", "web/smugglex/scan", "web/web-cache-vulnerability-scanner/scan", "web/zap/active", "web/zap/api", "web/zap/baseline", "web/confirm/bearer",
                 "web/api-map/static", "web/api-map/browser", "infra/nuclei/default-logins", "infra/nuclei/detect", "infra/nuclei/file-read", "infra/nuclei/kev-verify", "infra/nuclei/services", "capture/tshark", "capture/zeek",
                 "web/stealth/crawl", "web/playwright/workflow", "web/playwright/variant",
                 "web/param-finder/guess", "re/re-identify/identify", "re/ghidra/export", "re/rea/static", "re/rea/unpack", "web/ffuf/dir", "web/ffuf/params", "web/grpcurl/list",
                 "cluster-audit/kubescape",
                 "scout/nmap-scripts/look", "scout/nmap-scripts/chosen", "scout/nmap-scripts/fragile", "scout/nmap-scripts/guest", "web/graphql-cop/checks",
                 "web/sqlmap/detect-risk1", "web/sqlmap/detect-risk2", "web/sqlmap/detect-risk3"}


def test_a_wrapper_edit_moves_the_exec_sha256_of_every_profile_that_builds_nmap_or_naabu(whole_root):
    before = every_hash(whole_root)
    kept = {folder: binding._build_ref(folder, whole_root) for folder in ("guard", "osint", "replay", "zap", "crawler")}
    built = {folder: binding._build_ref(folder, whole_root) for folder in ("nmap", "naabu")}
    append(whole_root / "sandbox/wrapper" / "main.go", "// edited\n")
    after = every_hash(whole_root)
    moved = {key for key in before if before[key] != after[key]}
    assert moved == set().union(*(builds_from(folder) for folder in images.WRAPPED)) | resolves_with_nmap()
    assert moved == WRAPPER_MOVES
    assert all(binding._build_ref(folder, whole_root) != ref for folder, ref in built.items())
    assert {folder: binding._build_ref(folder, whole_root) for folder in kept} == kept


def test_an_nmap_lock_edit_moves_the_hash_of_every_profile_nmap_resolves_for(whole_root):
    calls = [call for call in runnable() if golden_key(*call) in resolves_with_nmap()]
    assert {call[1] for call in calls} >= {"naabu", "zap", "scrapling", "replay", "crtsh"}
    before = {golden_key(*c): binding.members(*c, inputs_for(*c), root=whole_root) for c in calls}
    edit_tool_lock(whole_root, "nmap")
    for call in calls:
        key = golden_key(*call)
        after = binding.members(*call, inputs_for(*call), root=whole_root)
        assert after["resolver"]["image"] != before[key]["resolver"]["image"], key
        assert after["resolver"]["image"].startswith("build:nmap@")
        assert binding.digest(after) != binding.digest(before[key])
        # Only the resolver moved: the call's own image is another folder's, but for nmap's look scripts, which run in it.
        assert {m for m in after if after[m] != before[key][m]} == ({"resolver", "image"} if call[1] == "nmap-scripts" else {"resolver"}), key


# A machine lock row in the Knight home (supply.machine_lock_path) replaces the folder's committed
# tool.lock in the context the hash covers, so exec_sha256 names the version installed on this machine.
@pytest.mark.parametrize("folder", LOCKED_FOLDERS)
def test_a_machine_lock_row_moves_the_exec_sha256_of_its_tool(whole_root, folder):
    from knight import supply

    before = every_hash(whole_root)
    guard = binding._build_ref(binding.GUARD_FOLDER, whole_root)
    committed = json.loads((layout.folder(folder, whole_root) / "tool.lock").read_bytes())
    tool = committed["tool"]
    row = dict(committed, tier="latest", released="2099-01-01")
    supply.write_machine_lock({tool: row})
    after = every_hash(whole_root)
    moved = {key for key in before if before[key] != after[key]}
    assert moved == builds_from(folder) | (resolves_with_nmap() if folder == "nmap" else set())
    want = images.build_ref(folder, images.source_sha256(folder, whole_root, lock=supply.canonical_lock_bytes(row)))
    assert binding._build_ref(folder, whole_root) == want
    # The committed file is untouched, and the guard and every other folder keep their hashes.
    assert json.loads((layout.folder(folder, whole_root) / "tool.lock").read_bytes()) == committed
    assert binding._build_ref(binding.GUARD_FOLDER, whole_root) == guard
    # A row equal to the committed lock names the same image the committed lock does.
    supply.write_machine_lock({tool: committed})
    assert every_hash(whole_root) == before


# --- A profile's broker map and the broker image are bound ----------------------------------------
# Each test below failed before binding.members bound a broker: a brokered profile hashed no broker member, and no
# profile had a `broker` property.

BROKER_MAP = {
    "host": "api.example.com",
    "method": "GET",
    "paths": ["/v1/host/{subject}"],
    "credential": {"header": "Authorization", "scheme": "Bearer"},
    "accept": "application/json",
    "max_requests": 1,
    "budget": {"requests": 100, "per_days": 30},
    "subject": "address",
}


def brokered_rdap(root: Path, broker: dict) -> None:
    """Give the rdap profile under `root` a broker map, written at the end of its file, and copy in the broker folder."""
    if not (root / "sandbox/broker").exists():
        shutil.copytree(ROOT / "sandbox/broker", root / "sandbox/broker", ignore=shutil.ignore_patterns("__pycache__"))
    path = root / "profiles" / "osint" / "rdap.yaml"
    text = path.read_text(encoding="utf-8").split("\nbroker: ", 1)[0].rstrip("\n")
    path.write_text(text + "\nbroker: " + json.dumps(broker) + "\n", encoding="utf-8")


def rdap(root: Path) -> dict:
    return binding.members("osint", "rdap", None, {}, root=root)


def test_a_broker_map_and_the_broker_image_move_exec_sha256(root):
    plain = rdap(root)
    assert "broker" not in plain
    brokered_rdap(root, BROKER_MAP)
    bound = rdap(root)
    assert bound["broker"] == {"image": images.build_ref("broker", images.source_sha256("broker", root)), "map": BROKER_MAP}
    assert bound["broker"]["image"].startswith("build:broker@") and HEX.fullmatch(bound["broker"]["image"].split("@", 1)[1])
    # Beside the profile's bytes, the broker member is all the map added.
    assert {m for m in bound if bound.get(m) != plain.get(m)} == {"profile", "broker"}
    # An edit to the broker's build folder moves the hash, and moves nothing but the broker member.
    append(root / "sandbox/broker" / "serve.py", "# rebuilt\n")
    rebuilt = rdap(root)
    assert binding.digest(rebuilt) != binding.digest(bound)
    assert {m for m in rebuilt if rebuilt[m] != bound[m]} == {"broker"}
    assert rebuilt["broker"]["map"] == BROKER_MAP and rebuilt["broker"]["image"] != bound["broker"]["image"]
    # Each value of the map moves it too.
    seen = {binding.digest(bound), binding.digest(rebuilt)}
    for key, value in (("max_requests", 2), ("paths", ["/v2/host/{subject}"]), ("accept", "application/xml"), ("subject", "name"), ("host", "api.example.org"), ("budget", {"requests": 50, "per_days": 30})):
        brokered_rdap(root, {**BROKER_MAP, key: value})
        moved = rdap(root)
        assert moved["broker"]["map"][key] == value
        assert binding.digest(moved) not in seen, key
        seen.add(binding.digest(moved))


def test_profiles_with_no_broker_keep_their_hashes(whole_root):
    # Censys and Shodan are the shipped profiles that name a broker map.
    # Every other profile hashes no broker member and keeps its golden row, and an edit to the broker's build folder
    # moves those two rows alone.
    recorded = golden_rows()
    brokered = set()
    for call in runnable():
        if profile.load(call[0], call[1], catalog_profile=call[2]).broker is not None:
            brokered.add(golden_key(*call))
            assert "broker" in binding.members(*call, inputs_for(*call))
            continue
        assert "broker" not in binding.members(*call, inputs_for(*call))
    assert brokered == {"osint/censys", "osint/shodan"}
    before = every_hash(whole_root)
    assert before == recorded
    append(whole_root / "sandbox/broker" / "serve.py", "# rebuilt\n")
    after = every_hash(whole_root)
    assert {key for key in before if before[key] != after[key]} == brokered


# --- A profile's seccomp file is bound -------------------------------------
# The test below failed before binding.members bound a seccomp member: a profile naming one hashed only its bytes.


def test_the_seccomp_file_is_in_exec_sha256_when_a_profile_names_one(whole_root):
    root = whole_root
    # ZAP's active profile, the replay profile, mcp-call's call and
    # call_token, canary-plant's plant and remove, PyRIT's red_teaming,
    # garak's harmful-content, ZAP's API scan, confirm's bearer,
    # Playwright's browse (sandbox/seccomp/browser.json), and smugglex's and
    # the cache scanner's scans and nuclei's three are the shipped profiles that name
    # one. The API scan runs the active
    # scan's image under its file, so an edit to ZAP's seccomp file moves those two
    # golden rows and no other. The sign-in
    # tool's seed profile names its own, and so does jwt_tool's live profile,
    # and its offline one a file that refuses a socket as well. api-map's browser names
    # browser.json, as browse does, and so does the disguised crawl. The parameter finder names its own. ffuf's two profiles share ffuf.json.
    recorded = golden_rows()
    named = {golden_key(*call) for call in runnable() if "seccomp_sha256" in binding.members(*call, inputs_for(*call))}
    assert named == {"ai/canary-plant/plant", "emulate/invoke-atomic/run", "ai/canary-plant/remove", "mcp/mcp-call/call", "mcp/mcp-call/call_token", "web/zap/active",
                     "web/zap/api", "web/replay/request", "web/replay/active", "web/replay/send", "web/replay/race", "ai/pyrit/red_teaming", "ai/pyrit/crescendo", "ai/pyrit/pair",
                     "ai/pyrit/suggest", "ai/garak/harmful-content", "web/confirm/bearer",
                     "web/playwright/browse", "web/smugglex/scan", "web/web-cache-vulnerability-scanner/scan", "web/signin/seed",
                     "web/sqlmap/detect-risk1", "web/sqlmap/detect-risk2", "web/sqlmap/detect-risk3",
                     "web/api-map/browser",
                     "infra/nuclei/default-logins", "infra/nuclei/detect", "infra/nuclei/file-read", "infra/nuclei/kev-verify", "infra/nuclei/services",
                     "identity/jwt_tool/live", "identity/jwt_tool/offline", "identity/oidcflow/flow",
                     "capture/tshark", "web/stealth/crawl", "web/playwright/workflow", "web/playwright/variant",
                     "web/param-finder/guess", "web/ffuf/dir", "web/ffuf/params", "scout/nmap-scripts/guest"}
    assert every_hash(root) == recorded
    append(root / "sandbox/seccomp" / "zap-active.json", "\n")
    edited = every_hash(root)
    assert {key for key in recorded if recorded[key] != edited[key]} == {"web/zap/active", "web/zap/api"}
    # nuclei's file holds invoke-atomic.json's bytes in a file of its own, so an edit to it moves nuclei's three rows and
    # not invoke-atomic's.
    append(root / "sandbox/seccomp" / "nuclei.json", "\n")
    again = every_hash(root)
    assert {key for key in edited if edited[key] != again[key]} == {"infra/nuclei/default-logins", "infra/nuclei/detect", "infra/nuclei/file-read", "infra/nuclei/kev-verify", "infra/nuclei/services"}
    plain = binding.members("web", "zap", "baseline", {}, root=root)
    assert "seccomp_sha256" not in plain
    profile_key(root, "seccomp", "zap-active")
    bound = binding.members("web", "zap", "baseline", {}, root=root)
    assert bound["seccomp_sha256"] == hashlib.sha256((root / "sandbox/seccomp" / "zap-active.json").read_bytes()).hexdigest()
    # Beside the profile's bytes, the seccomp member is all the key added.
    assert {m for m in bound if bound.get(m) != plain.get(m)} == {"profile", "seccomp_sha256"}
    # An edit to the seccomp file moves the hash, and moves nothing but the seccomp member.
    append(root / "sandbox/seccomp" / "zap-active.json", "\n")
    moved = binding.members("web", "zap", "baseline", {}, root=root)
    assert {m for m in moved if moved[m] != bound[m]} == {"seccomp_sha256"} and binding.digest(moved) != binding.digest(bound)
    # A named file that is missing is refused before the gate, never hashed as nothing.
    (root / "sandbox/seccomp" / "zap-active.json").unlink()
    with pytest.raises(binding.BindingError, match=r"^profile 'zap\.baseline' names seccomp 'zap-active', and sandbox/seccomp/zap-active\.json is not a file$"):
        binding.members("web", "zap", "baseline", {}, root=root)


# --- binding.py:301 survived ------------------------------------------------------
# A seccomp file that is there and cannot be read is a BindingError naming it, so the call is refused before the gate;
# with the raise deleted, members returned None for the hash. The test below failed on that mutant.


def test_a_seccomp_file_that_cannot_be_read_refuses_the_binding(whole_root, monkeypatch):
    root = whole_root
    profile_key(root, "seccomp", "zap-active")
    target = root / "sandbox/seccomp" / "zap-active.json"
    real = Path.read_bytes

    def unreadable(self):
        if self == target:
            raise PermissionError("denied for the test")
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", unreadable)
    why = "names seccomp 'zap-active', and sandbox/seccomp/zap-active.json cannot be read: denied for the test"
    with pytest.raises(binding.BindingError, match=re.escape(why)):
        binding.members("web", "zap", "baseline", {}, root=root)
# Spelled `yes` or `on`, garak's endpoint_bound read true to
# yaml.safe_load, so binding.projection held the key and exec_sha256 was the golden row, while OPA read the text and
# the gate dropped the endpoint rule. The strict reader (tools.parse_catalog) refuses such a catalog when it loads it,
# so no hash is made for it. Failed before: the respelled catalog gave the golden row.
@pytest.mark.parametrize("spelling", ["yes", "on"])
def test_garaks_endpoint_bound_respelled_is_refused_at_load_and_never_hashes_as_its_golden_row(whole_root, spelling):
    call = ("ai", "garak", "fixed-probes")
    recorded = golden_rows()["ai/garak/fixed-probes"]
    assert binding.exec_sha256(*call, inputs_for(*call), root=whole_root) == recorded
    path = whole_root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("      endpoint_bound: true\n") == 1
    path.write_text(text.replace("      endpoint_bound: true\n", f"      endpoint_bound: {spelling}\n"), encoding="utf-8")
    with pytest.raises(binding.BindingError) as caught:
        binding.exec_sha256(*call, inputs_for(*call), root=whole_root)
    assert str(caught.value) == ("cannot read the catalog: catalog: garak endpoint_bound must be true or false, in lower, "
                                 "title or upper case; the gate binds the endpoint rule only to the boolean true, so Knight "
                                 "judges no call against this catalog")


# --- Commit 1b.4: the egress proxy's mode, image and caps are bound ------------------------------------
# A profile that opts in to the egress proxy hashes an `egress_proxy` member: its mode, the proxy's image named from its
# build folder, `build:egress@<hash of every file in the folder>`, and the four caps it runs under. Each test below
# failed before 1b.4: no profile could name a proxy map, so the map would not load and no member was bound.

PROXY_MAP = {"mode": "terminate", "max_exchanges": 8, "max_log_bytes": 1 << 20, "max_body": 0, "max_reply": 1 << 20}
REPLAY = ("web", "replay", "request")
REPLAY_INPUTS = {"finding": "F-" + "0" * 24, "port": 443, "scheme": "https"}
# The map the shipped replay profile names since 1b.6: three sends, no body, a reply up to 4 MiB, a log up to 16 MiB.
REPLAY_PROXY = {"mode": "terminate", "max_exchanges": 3, "max_log_bytes": 16 << 20, "max_body": 0, "max_reply": 4 << 20}


def proxied_replay(root: Path, proxy: dict) -> None:
    """Give the replay profile under `root` a proxy map, written at the end of its file."""
    path = root / "profiles" / "web" / "replay.request.yaml"
    text = path.read_text(encoding="utf-8").split("\nproxy: ", 1)[0].rstrip("\n")
    path.write_text(text + "\nproxy: " + json.dumps(proxy) + "\n", encoding="utf-8")


def replay(root: Path) -> dict:
    return binding.members(*REPLAY, REPLAY_INPUTS, root=root)


# The two proxy flags the shipped replay profile passes since 1b.6, which only a profile with a proxy map may name.
PROXY_WORDS = ', --proxy, "{proxy.url}", --trust, "{proxy.trust}"'


def unproxied_replay(root: Path) -> None:
    """Take the replay profile under `root` back to no proxy map and no proxy flags, as it was before 1b.6."""
    path = root / "profiles" / "web" / "replay.request.yaml"
    text = path.read_text(encoding="utf-8").split("\nproxy: ", 1)[0].rstrip("\n")
    assert text.count(PROXY_WORDS) == 2
    path.write_text(text.replace(PROXY_WORDS, "") + "\n", encoding="utf-8")


def test_the_proxy_changes_exec_sha256(whole_root):
    unproxied_replay(whole_root)
    plain = replay(whole_root)
    assert "egress_proxy" not in plain
    proxied_replay(whole_root, PROXY_MAP)
    bound = replay(whole_root)
    image = images.build_ref("egress", images.source_sha256("egress", whole_root))
    assert bound["egress_proxy"] == {"mode": "terminate", "image": image, "limits": {k: v for k, v in PROXY_MAP.items() if k != "mode"}}
    assert image.startswith("build:egress@") and HEX.fullmatch(image.split("@", 1)[1])
    # An approval for the call without the proxy does not cover it with the proxy: beside the profile's bytes, the
    # proxy member is all the map added.
    assert binding.digest(bound) != binding.digest(plain)
    assert {m for m in bound if bound.get(m) != plain.get(m)} == {"profile", "egress_proxy"}
    # An edit to the proxy's build folder moves the hash, and nothing but the proxy member.
    append(whole_root / "sandbox/egress" / "serve.py", "# rebuilt\n")
    rebuilt = replay(whole_root)
    assert binding.digest(rebuilt) != binding.digest(bound)
    assert {m for m in rebuilt if rebuilt[m] != bound[m]} == {"egress_proxy"}


def test_the_proxys_caps_are_in_exec_sha256(whole_root):
    proxied_replay(whole_root, PROXY_MAP)
    seen = {binding.digest(replay(whole_root))}
    for key, value in (("max_exchanges", 9), ("max_log_bytes", 2 << 20), ("max_body", 4096), ("max_reply", 2 << 20)):
        proxied_replay(whole_root, {**PROXY_MAP, key: value})
        moved = replay(whole_root)
        assert moved["egress_proxy"]["limits"][key] == value
        assert binding.digest(moved) not in seen, key
        seen.add(binding.digest(moved))


def test_the_proxys_folder_is_in_the_exec_sha256_of_the_profiles_that_opt_in_and_no_other(whole_root):
    # The replay's request and the lookups of subfinder, S3Scanner and dnsx are the shipped profiles that opt in to the proxy, so they alone hash a proxy
    # member, and an edit to the proxy's build folder moves their rows alone.
    proxied = set()
    for call in runnable():
        if profile.load(call[0], call[1], catalog_profile=call[2]).proxy is not None:
            proxied.add(golden_key(*call))
            assert "egress_proxy" in binding.members(*call, inputs_for(*call))
            continue
        assert "egress_proxy" not in binding.members(*call, inputs_for(*call))
    assert proxied == {"web/replay/request", "osint/dnsx", "osint/s3scanner", "osint/subfinder"}
    assert profile.load(*REPLAY[:2], catalog_profile=REPLAY[2]).proxy == REPLAY_PROXY
    before = every_hash(whole_root)
    assert before == golden_rows()
    # The row the replay profile hashed before it opted in, in 1b.4's golden file.
    assert before["web/replay/request"] != "8703480dae87cf2bd59a6f5a464c77c90ba120bdc7e5282cda312cfe270fc6fe"
    append(whole_root / "sandbox/egress" / "serve.py", "# rebuilt\n")
    after = every_hash(whole_root)
    assert {key for key in before if before[key] != after[key]} == proxied




# --- The browser mark is bound into exec_sha256 ----------------------------------------
# Each test below failed before binding.projection carried a browser key: the catalog's browser_profiles mark sat
# outside the hash, so taking it off left every exec_sha256 where it was and an approval made while the mark was on
# still covered the call once it was off, though the gate then let the call run on a daemon other than knight-net.

BROWSE_INPUTS = {"scheme": "http", "port": 3000, "steps": [{"type": "open", "path": "/"}]}
UNSET = object()


def browser_mark(root: Path, mark) -> dict:
    """Give Playwright's catalog entry under `root` this browser_profiles value, or none at all for UNSET; the entry."""
    path = root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    entry = doc["catalog"]["tools"]["playwright"]
    entry.pop("browser_profiles", None)
    if mark is not UNSET:
        entry["browser_profiles"] = mark
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return entry


# The values the gate's tests ask about (policy/gate_browser_test.rego): a list with or without the profile, an empty
# list, a null key, no key, and values that are no list of names, which make every call to the tool a browser call.
@pytest.mark.parametrize("mark", [["browse"], ["trace", "browse"], ["trace"], [], None, UNSET, "browse", {"browse": True}, 3, ["browse", 3], ["trace", 3]])
def test_the_browser_key_is_there_exactly_when_the_gate_reads_a_browser_call(whole_root, mark):
    from knight import estimate

    root = whole_root
    marked = binding.members("web", "playwright", "browse", BROWSE_INPUTS, root=root)
    assert marked["catalog"]["browser"] is True
    entry = browser_mark(root, mark)
    now = binding.members("web", "playwright", "browse", BROWSE_INPUTS, root=root)
    # estimate._browser is the gate's browser_call in Python, held to the real gate's answers in tests/test_estimate.py.
    browser = estimate._browser(entry, "browse")
    assert ("browser" in now["catalog"]) == browser and now["catalog"].get("browser", True) is True
    # The marked profile's hash differs from the same entry unmarked, and the key is all that differs.
    assert (binding.digest(now) == binding.digest(marked)) == browser
    assert {k for k in marked["catalog"].keys() | now["catalog"].keys() if marked["catalog"].get(k) != now["catalog"].get(k)} <= {"browser"}
    assert {m for m in marked if m != "catalog" and marked[m] != now[m]} == set()


def test_the_browser_key_moves_no_golden_row_but_the_browse_profiles(whole_root):
    # With Playwright's browser mark taken off the catalog every row hashes as it did before the mark, so only the browse
    # row, the signed-in workflow map's and its variant's move: the browser key is there only for a browser call. api-map's browser profile
    # carries its own tool's mark, which stays on, so it is keyed as browse is.
    recorded = golden_rows()
    assert every_hash(whole_root) == recorded
    browser_mark(whole_root, UNSET)
    unmarked = every_hash(whole_root)
    assert {k for k in recorded if unmarked.get(k) != recorded[k]} == {"web/playwright/browse", "web/playwright/workflow", "web/playwright/variant"}
    assert HEX.fullmatch(recorded["web/playwright/browse"])
    # The row is recorded with the mark on and the key in it.
    assert binding.members("web", "playwright", "browse", inputs_for("web", "playwright", "browse"))["catalog"]["browser"] is True
    keyed = {golden_key(*call) for call in runnable() if "browser" in binding.members(*call, inputs_for(*call))["catalog"]}
    assert keyed == {"web/playwright/browse", "web/api-map/browser", "web/stealth/crawl", "web/playwright/workflow", "web/playwright/variant"}


def test_an_approval_made_while_the_mark_was_on_stops_covering_the_call_once_it_is_off(whole_root, tmp_path):
    from knight import approval, scope

    root = whole_root
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    prof = profile.load("web", "playwright", root=root, catalog_profile="browse")
    call = {"engagement": "lab-001", "run_id": "b1", "lane": "web", "tool": "playwright", "profile": "browse", "target": "juice-shop.lab.test",
            "inputs": BROWSE_INPUTS, "args_sha256": profile.args_sha256(prof.template(BROWSE_INPUTS)),
            "exec_sha256": binding.exec_sha256("web", "playwright", "browse", BROWSE_INPUTS, root=root)}
    signed = approval.sign(dict(call), "operator-1", private)
    assert approval.verify(signed, call, "operator-1", public)["signature_verified"] is True
    browser_mark(root, UNSET)
    unmarked = dict(call, exec_sha256=binding.exec_sha256("web", "playwright", "browse", BROWSE_INPUTS, root=root))
    assert unmarked["exec_sha256"] != call["exec_sha256"]
    with pytest.raises(approval.ApprovalError, match="approval exec_sha256"):
        approval.verify(signed, unmarked, "operator-1", public)



# --- The approval binds the step list -------------------------------
# Failed before the steps input existed: the browse profile refused a steps input as unknown, and exec_sha256 held no
# input but the port, so two step lists could not be told apart by it.
LOG_IN = [{"type": "open", "path": "/login"}, {"type": "click", "role": "button", "name": "Log in"}]
LOG_IN_ONE_OFF = [{"type": "open", "path": "/login"}, {"type": "click", "role": "button", "name": "Log In"}]


def sha256_text(word: str) -> str:
    return hashlib.sha256(word.encode("ascii")).hexdigest()


def browse_call(steps, root=None) -> dict:
    prof = profile.load("web", "playwright", root=root, catalog_profile="browse")
    inputs = {"scheme": "http", "port": 3000, "steps": steps}
    return {"engagement": "lab-001", "run_id": "b1", "lane": "web", "tool": "playwright", "profile": "browse", "target": "juice-shop.lab.test",
            "inputs": inputs, "args_sha256": profile.args_sha256(prof.argv(inputs, {"target": "juice-shop.lab.test"})),
            "exec_sha256": binding.exec_sha256("web", "playwright", "browse", inputs, root=root)}


def test_two_step_lists_one_character_apart_give_two_argument_and_two_exec_hashes():
    one, other = browse_call(LOG_IN), browse_call(LOG_IN_ONE_OFF)
    assert len(json.dumps(LOG_IN)) == len(json.dumps(LOG_IN_ONE_OFF)) and json.dumps(LOG_IN) != json.dumps(LOG_IN_ONE_OFF)
    assert one["args_sha256"] != other["args_sha256"] and one["exec_sha256"] != other["exec_sha256"]
    # exec_sha256 binds the SHA-256 of the word the command line passes, and nothing else of the inputs but the port.
    bound = binding.members("web", "playwright", "browse", one["inputs"])
    assert bound["steps_sha256"] == {"steps": sha256_text(profile.steps_word(LOG_IN))} and bound["network_mode"]["port"] == 3000
    # The signed-in workflow map's step list is bound alike, and no other profile has one.
    assert {golden_key(*call) for call in runnable() if "steps_sha256" in binding.members(*call, inputs_for(*call))} == {
        "web/playwright/browse", "web/playwright/workflow", "web/playwright/variant"}


def test_an_approval_for_one_step_list_does_not_cover_another(tmp_path):
    from knight import approval, scope

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    one, other = browse_call(LOG_IN), browse_call(LOG_IN_ONE_OFF)
    signed = approval.sign(dict(one), "operator-1", private)
    assert approval.verify(signed, one, "operator-1", public)["signature_verified"] is True
    with pytest.raises(approval.ApprovalError, match="approval args_sha256"):
        approval.verify(signed, other, "operator-1", public)
    # Bound twice: a call that kept the first list's argument hash but ran the second list's members is refused too.
    with pytest.raises(approval.ApprovalError, match="approval exec_sha256"):
        approval.verify(signed, dict(one, exec_sha256=other["exec_sha256"]), "operator-1", public)


# --- The member is steps_sha256 ------------------------------------------
# Each test below failed while the member was `steps`, holding the word itself: the text a
# person wrote, up to 64 KiB of it, sat in the mapping the hash covers. The member now holds, for each steps input by
# name, the lower-case hex SHA-256 of its argv word, and never the text.
SPELLED_ONE_WAY = '[{"path":"/login","type":"open"},{"name":"Log in","role":"button","type":"click"}]'
SPELLED_ANOTHER = '[ { "type" : "open", "path" : "/login" },\n  { "type": "click", "name": "Log in", "role": "button" } ]'


def test_the_same_step_list_spelled_two_ways_gives_one_exec_hash():
    one, other = json.loads(SPELLED_ONE_WAY), json.loads(SPELLED_ANOTHER)
    assert one == other == LOG_IN and SPELLED_ONE_WAY != SPELLED_ANOTHER
    assert [list(step) for step in one] != [list(step) for step in other]
    first, second = browse_call(one), browse_call(other)
    assert first["exec_sha256"] == second["exec_sha256"] and first["args_sha256"] == second["args_sha256"]
    # The loader writes the word, so both spellings reach the member as one hash of one word.
    word = profile.steps_word(other)
    assert word == profile.steps_word(one) == SPELLED_ONE_WAY
    bound = binding.members("web", "playwright", "browse", first["inputs"])
    assert bound["steps_sha256"] == binding.members("web", "playwright", "browse", second["inputs"])["steps_sha256"] == {"steps": sha256_text(word)}


def test_the_members_of_a_browse_call_hold_no_step_text():
    inputs = {"scheme": "http", "port": 3000, "steps": LOG_IN}
    bound = binding.members("web", "playwright", "browse", inputs)
    word = profile.steps_word(LOG_IN)
    text = binding.canonical_bytes(bound).decode("utf-8")
    assert "steps" not in bound and word not in text and json.dumps(word)[1:-1] not in text
    assert "Log in" not in text and "/login" not in text
    # The member sits beside seccomp_sha256 and is a map of input name to a lower-case hex SHA-256.
    assert set(bound["steps_sha256"]) == {"steps"} and HEX.fullmatch(bound["steps_sha256"]["steps"])
    assert "seccomp_sha256" in bound


# The relay binding: a profile that maps pages, and the signed-in workflow map, hashes a `relay_image` member, the recording relay's
# image named from sandbox/proxy/ as its install builds it, so an approval of a browser map covers the relay it runs behind and
# an edit to the relay moves that call's hash alone.
# The hash bound the relay's image alone, so its mode, the request cap the harness
# hands it, its capture and event caps and its markers could change under a standing approval. They are bound beside
# the image now, for a browser map alone, and a change to any of them moves its hash and no other. Failed before: no
# `relay` member.
def test_a_browser_map_binds_its_relays_mode_caps_and_markers_beside_its_image(whole_root, monkeypatch):
    from knight import relaycall

    for call in runnable():
        members = binding.members(*call, inputs_for(*call), root=whole_root)
        prof = profile.load(call[0], call[1], catalog_profile=call[2])
        if golden_key(*call) == "web/api-map/browser":
            assert members["relay"] == relaycall.map_bound(prof)
            assert set(members["relay"]) == {"mode", "max_requests", "capture_max", "event_max", "reply_max", "call_max", "markers_sha256"}
        elif golden_key(*call) == "web/stealth/crawl":
            # The crawl's relay holds one marker drawn for the call, so its hash says that in words and
            # never the browser map's four. Failed before: map_bound knew the browser map alone.
            assert members["relay"] == relaycall.map_bound(prof) and members["relay"]["markers"] == relaycall.DRAWN_MARKER
            assert set(members["relay"]) == {"mode", "max_requests", "capture_max", "event_max", "reply_max", "call_max", "markers"}
        elif golden_key(*call) in ("web/playwright/workflow", "web/playwright/variant"):
            # And a signed-in map's passes the session, holds no marker and takes its own cap, twice the map's for the
            # variant's two runs. Failed before: its hash said read_only, 576 requests and the browser map's four markers.
            assert members["relay"] == relaycall.map_bound(prof) and members["relay"]["markers"] == relaycall.NO_MARKER
            assert members["relay"]["mode"] == "pass_credentials"
            assert members["relay"]["max_requests"] == relaycall.MAP_MAX_REQUESTS * (2 if call[2] == "variant" else 1)
            assert members["relay"]["call_max"] == relaycall.CALL_MAX * (2 if call[2] == "variant" else 1)
        else:
            assert "relay" not in members
    before = every_hash(whole_root)
    page_map, crawl, flows = "web/api-map/browser", "web/stealth/crawl", ["web/playwright/variant", "web/playwright/workflow"]
    every = [page_map, *flows, crawl]
    for name, value, moved in (("MAP_MAX_REQUESTS", relaycall.MAP_MAX_REQUESTS + 1, every), ("MODE", "other_mode", [page_map, crawl]),
                               ("WORKFLOW_MODE", "other_mode", flows), ("CAPTURE_MAX", relaycall.CAPTURE_MAX // 2, every),
                               ("REPLY_MAX", relaycall.REPLY_MAX // 2, every),
                               # The variant's one relay carries two runs, so its call takes the higher cap and no other does (call_cap).
                               ("CALL_MAX", relaycall.CALL_MAX // 2, [page_map, flows[1], crawl]),
                               ("CALL_MOST", relaycall.CALL_MOST // 2, [flows[0]]),
                               ("DRAWN_MARKER", "other words", [crawl]), ("NO_MARKER", "other words", flows),
                               ("API_MAP_MARKERS", (*relaycall.API_MAP_MARKERS[:3], "knight-other-marker"), [page_map])):
        with monkeypatch.context() as m:
            m.setattr(relaycall, name, value)
            after = every_hash(whole_root)
        assert sorted(k for k in before if before[k] != after[k]) == moved, name


def test_a_browser_map_binds_its_relays_image_and_no_other_profile_does(whole_root):
    mapping = set()
    for call in runnable():
        members = binding.members(*call, inputs_for(*call), root=whole_root)
        # A disguised crawl runs behind the relay too, and so does a signed-in workflow map
        # (profile.behind_relay).
        if profile.behind_relay(profile.load(call[0], call[1], catalog_profile=call[2])):
            mapping.add(golden_key(*call))
            assert members["relay_image"] == images.build_ref(
                "proxy", images.source_sha256("proxy", whole_root, lock=supply.effective_lock("proxy", whole_root)))
            continue
        assert "relay_image" not in members
    assert mapping == {"web/api-map/browser", "web/stealth/crawl", "web/playwright/workflow", "web/playwright/variant"}
    before = every_hash(whole_root)
    with (whole_root / "sandbox/proxy" / "relay.py").open("a", encoding="utf-8") as relay:
        relay.write("# an edit to the relay\n")
    after = every_hash(whole_root)
    assert {k for k in before if before[k] != after[k]} == mapping


# --- The disguised mark is part of exec_sha256 ----------------------------------------------------
# Failed before its fix: the projection was the same with the mark and without it, so a catalog edit that took the mark
# off left an approval's hash as it was, and an old standing entry could run the disguised browser unsigned.


def test_the_disguised_mark_is_in_the_projection_only_for_a_disguised_call():
    entry = {"lanes": ["web"], "class": "exploit", "status": "current", "profiles": {"crawl": "exploit", "plain": "exploit"},
             "single_port": ["crawl"], "browser_profiles": ["crawl", "plain"], "disguised_profiles": ["crawl"]}
    marked = binding.projection("stealth", entry, "crawl")
    unmarked = binding.projection("stealth", {k: v for k, v in entry.items() if k != "disguised_profiles"}, "crawl")
    assert marked["disguised"] is True and "disguised" not in unmarked and marked != unmarked
    # Another profile of the tool, not under the mark, keeps its hash.
    assert "disguised" not in binding.projection("stealth", entry, "plain")
    # A mark the gate cannot read as a list of names marks every call to the tool, as the gate reads it; null marks none.
    for mark in ("crawl", {"crawl": True}, [1]):
        assert binding.projection("stealth", {**entry, "disguised_profiles": mark}, "plain")["disguised"] is True
    assert "disguised" not in binding.projection("stealth", {**entry, "disguised_profiles": None}, "crawl")


def test_a_profile_held_back_has_another_hash_than_the_same_profile_let_go():
    """Failed before its fix: the projection was the same with the mark and without it, so an approval signed while the
    gate held the profile back would have counted on the day it was let go."""
    entry = {"lanes": ["web"], "class": "verify", "status": "current", "profiles": {"seed": "exploit", "swap": "verify"},
             "single_port": ["seed", "swap"], "proposed_profiles": ["seed"]}
    free = {k: v for k, v in entry.items() if k != "proposed_profiles"}
    assert binding.projection("signin", entry, "seed") == {**binding.projection("signin", free, "seed"), "proposed": True}
    # The tool's other profiles keep the hash they had, and a null mark is none.
    assert binding.projection("signin", entry, "swap") == binding.projection("signin", free, "swap")
    assert binding.projection("signin", {**entry, "proposed_profiles": None}, "seed") == binding.projection("signin", free, "seed")
    # A mark the gate cannot read holds every profile of the tool back, and is in the hash of each.
    for mark in ("seed", {"seed": True}, [1]):
        assert binding.projection("signin", {**entry, "proposed_profiles": mark}, "swap")["proposed"] is True
    import yaml

    from knight import tools

    real = yaml.safe_load(tools.catalog_path().read_text(encoding="utf-8"))["catalog"]["tools"]["signin"]
    assert {p for p in real["profiles"] if "proposed" in binding.projection("signin", real, p)} == set()


def test_a_call_with_no_network_is_bound_as_one():
    # The offline profile's approval says it runs with no network, so it never covers a call that has one.
    # Failed before: no offline profile, and every kind was guarded.
    members = binding.members("identity", "jwt_tool", "offline", inputs_for("identity", "jwt_tool", "offline"))
    assert members["network_mode"] == {"kind": "none", "port": None}
    live = binding.members("identity", "jwt_tool", "live", inputs_for("identity", "jwt_tool", "live"))
    assert live["network_mode"]["kind"] == "guarded" and live["network_mode"]["port"]
    # One image and two seccomp files: an approval of one mode is no approval of the other.
    assert members["image"] == live["image"] and members["seccomp_sha256"] != live["seccomp_sha256"]
