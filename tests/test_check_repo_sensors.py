"""scripts/check_repo.py holds the lab's Falco service to its row in catalog/sensors.yaml (decision 7).

The row declares what the sensor may hold: its base image, the hashes of its
config and its rule, its capabilities, its host mounts, its network and its
security options. check_sensors fails when the compose service, the
Dockerfile or either file moves away from the row, when the row itself reaches
past the load test's set, when another lab service holds a key past its
allow list (a capability, privileged, the host's namespaces, a device,
extends or volumes_from among them), a host mount, a network the file does
not declare or none, or a build from anything but a folder under lab/, when
the compose file includes another, declares any network but the one internal
lab network, or binds a host path through a top level volume, secret or
config, when the IPv6 override compose merges over the lab gives a service
anything but an address or the lab network anything but its IPv6 settings,
and when the lab's Falco config names a plugin.
/catalog/ is under CODEOWNERS, so a privilege change to the sensor needs a
change of the catalog.

Each test runs the check on a copy of the shipped files in a throwaway git
tree, with one thing planted.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import shutil
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
SENSORS = "catalog/sensors.yaml"
COMPOSE = "lab/compose.yaml"
IPV6 = "lab/compose.ipv6.yaml"
DOCKERFILE = "lab/falco/Dockerfile"
CONFIG = "lab/falco/falco.yaml"
RULES = "lab/falco/knight_lab_rules.yaml"
# The infra profile's README names the lab's fixed test credentials, which check_sensors reads.
INFRA_README = "lab/infra/README.md"
FILES = (SENSORS, COMPOSE, IPV6, DOCKERFILE, CONFIG, RULES, INFRA_README)


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Tree:
    """A copy of the shipped sensor files in a git tree of its own; `errors` stages what is there and runs the check."""

    def __init__(self, root: Path, mod: ModuleType) -> None:
        self.root, self.mod, self.check = root, mod, mod.check_sensors

    def edit(self, name: str, change: Callable[[object], None]) -> None:
        path = self.root / name
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        change(doc)
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")

    def service(self, name: str, change: Callable[[dict], None]) -> None:
        self.edit(COMPOSE, lambda doc: change(doc["services"][name]))

    def override(self, name: str, spec: dict) -> None:
        self.edit(IPV6, lambda doc: doc["services"].__setitem__(name, spec))

    def row(self, change: Callable[[dict], None]) -> None:
        self.edit(SENSORS, lambda doc: change(next(r for r in doc["sensors"] if r["name"] == "falco")))

    def rehash(self, key: str, name: str) -> None:
        digest = hashlib.sha256((self.root / name).read_bytes()).hexdigest()
        self.row(lambda row: row.__setitem__(key, digest))

    def stage(self) -> None:
        present = [name for name in FILES if (self.root / name).exists()]
        if present:
            gitrepo.stage(self.root, *present)

    def errors(self) -> list[str]:
        self.stage()
        found: list[str] = []
        self.check(found)
        return found


@pytest.fixture
def tree(tmp_path, monkeypatch):
    mod = load()
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    gitrepo.init(tmp_path)
    for name in FILES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / name, tmp_path / name)
    return Tree(tmp_path, mod)


def one(errors: list[str], *words: str) -> None:
    assert len(errors) == 1, errors
    for word in words:
        assert word in errors[0], (word, errors[0])


# Each test below failed before its change: check_repo.py had no check_sensors. Each planted tree test also failed
# against a stand in check_sensors that accepts everything, since the planted change then went unreported.


def test_the_shipped_sensor_row_matches_the_compose_service(tree):
    assert tree.errors() == []
    # The tree itself, so a drift fails the suite and not only check_repo in the hook.
    mod = load()
    found: list[str] = []
    mod.check_sensors(found)
    assert found == []


def test_a_capability_the_row_does_not_list_fails(tree):
    tree.service("falco", lambda s: s["cap_add"].append("SYS_ADMIN"))
    one(tree.errors(), f"{COMPOSE}:", "falco", "cap_add", "SYS_ADMIN", SENSORS)


def test_a_capability_beyond_the_load_tests_set_fails_even_when_the_row_lists_it(tree):
    tree.service("falco", lambda s: s["cap_add"].append("SYS_ADMIN"))
    tree.row(lambda r: r["cap_add"].append("SYS_ADMIN"))
    one(tree.errors(), f"{SENSORS}:", "cap_add", "SYS_ADMIN")


def test_a_docker_socket_mount_fails(tree):
    sock = "/var/run/docker.sock:/var/run/docker.sock:ro"
    tree.service("falco", lambda s: s["volumes"].append(sock))
    one(tree.errors(), f"{COMPOSE}:", "falco", "volumes", "docker.sock")
    # The row cannot carry it either, nor an /etc mount, nor docker_socket: true.
    tree.row(lambda r: r["volumes"].append(sock))
    one(tree.errors(), f"{SENSORS}:", "volumes", "docker.sock")
    tree.service("falco", lambda s: s["volumes"].remove(sock))
    tree.row(lambda r: (r["volumes"].remove(sock), r["volumes"].append("/etc:/host/etc:ro")))
    errors = tree.errors()
    assert len(errors) == 2 and all("/etc:/host/etc:ro" in e for e in errors), errors
    tree.row(lambda r: (r["volumes"].remove("/etc:/host/etc:ro"), r.__setitem__("docker_socket", True)))
    one(tree.errors(), f"{SENSORS}:", "docker_socket")


def test_privileged_fails(tree):
    tree.service("falco", lambda s: s.__setitem__("privileged", True))
    one(tree.errors(), f"{COMPOSE}:", "falco", "privileged")
    tree.row(lambda r: r.__setitem__("privileged", True))
    errors = tree.errors()
    assert errors and all("privileged" in e for e in errors) and any(e.startswith(f"{SENSORS}:") for e in errors), errors


def test_pid_host_a_device_or_apparmor_off_on_the_sensor_service_fails(tree):
    tree.service("falco", lambda s: s.__setitem__("pid", "host"))
    one(tree.errors(), f"{COMPOSE}:", "falco", "pid")
    tree.service("falco", lambda s: (s.pop("pid"), s.__setitem__("devices", ["/dev/mem:/dev/mem"])))
    one(tree.errors(), f"{COMPOSE}:", "falco", "devices")
    tree.service("falco", lambda s: (s.pop("devices"), s.__setitem__("security_opt", ["no-new-privileges:true", "apparmor=unconfined"])))
    one(tree.errors(), f"{COMPOSE}:", "falco", "security_opt", "apparmor=unconfined")
    tree.row(lambda r: r.__setitem__("security_opt", ["no-new-privileges:true", "apparmor=unconfined"]))
    one(tree.errors(), f"{SENSORS}:", "security_opt")


def test_a_network_or_an_environment_off_the_row_fails(tree):
    tree.service("falco", lambda s: s.__setitem__("network_mode", "host"))
    one(tree.errors(), f"{COMPOSE}:", "falco", "network_mode")
    tree.service("falco", lambda s: (s.__setitem__("network_mode", "none"), s["environment"].__setitem__("FALCO_EXTRA", "1")))
    one(tree.errors(), f"{COMPOSE}:", "falco", "environment")


def test_a_changed_rules_file_fails_until_its_hash_moves(tree):
    with (tree.root / RULES).open("a", encoding="utf-8") as f:
        f.write("# one more line\n")
    one(tree.errors(), f"{SENSORS}:", "rules_sha256", RULES)
    tree.rehash("rules_sha256", RULES)
    assert tree.errors() == []
    # The config is held the same way.
    with (tree.root / CONFIG).open("a", encoding="utf-8") as f:
        f.write("# one more line\n")
    one(tree.errors(), f"{SENSORS}:", "config_sha256", CONFIG)


def test_a_base_image_other_than_the_rows_fails(tree):
    path = tree.root / DOCKERFILE
    text = path.read_text(encoding="utf-8")
    other = "FROM falcosecurity/falco:0.45.1@sha256:" + "0" * 64
    path.write_text("\n".join(other if line.startswith("FROM ") else line for line in text.splitlines()) + "\n", encoding="utf-8")
    # The Dockerfile's hash moves with its row, so the base alone is wrong.
    tree.rehash("dockerfile_sha256", DOCKERFILE)
    one(tree.errors(), f"{DOCKERFILE}:", "falcosecurity/falco:0.45.1", SENSORS)


def test_another_lab_service_that_gains_a_capability_or_a_host_mount_fails(tree):
    tree.service("juice-shop", lambda s: s.__setitem__("cap_add", ["NET_RAW"]))
    tree.service("lure", lambda s: s.__setitem__("volumes", ["/etc:/host/etc:ro"]))
    tree.service("decoy", lambda s: s.__setitem__("privileged", True))
    tree.service("sink", lambda s: s.__setitem__("volumes", [{"type": "bind", "source": "/var/run/docker.sock", "target": "/s"}]))
    errors = tree.errors()
    assert len(errors) == 4, errors
    for name, word in (("juice-shop", "cap_add"), ("lure", "/etc:/host/etc:ro"), ("decoy", "privileged"), ("sink", "docker.sock")):
        assert any(f"service {name} " in e and word in e for e in errors), (name, errors)
    # A named volume is no host mount.
    tree.service("juice-shop", lambda s: s.pop("cap_add"))
    tree.service("lure", lambda s: s.__setitem__("volumes", ["data:/data"]))
    tree.service("decoy", lambda s: s.pop("privileged"))
    tree.service("sink", lambda s: s.pop("volumes"))
    assert tree.errors() == []


def test_a_missing_sensors_file_fails(tree):
    (tree.root / SENSORS).unlink()
    one(tree.errors(), SENSORS, "missing")


def test_a_plugin_named_in_the_lab_falco_config_fails(tree):
    for key, value in (("load_plugins", ["container"]), ("plugins", [{"name": "container", "library_path": "libcontainer.so"}]),
                       ("config_files", ["/etc/falco/config.d"])):
        before = (tree.root / CONFIG).read_bytes()
        tree.edit(CONFIG, lambda doc, key=key, value=value: doc.__setitem__(key, value))
        tree.rehash("config_sha256", CONFIG)
        one(tree.errors(), f"{CONFIG}:", key)
        (tree.root / CONFIG).write_bytes(before)
        tree.rehash("config_sha256", CONFIG)
        assert tree.errors() == []


def test_a_row_of_the_wrong_shape_fails(tree):
    tree.row(lambda r: r.__setitem__("extra", 1))
    one(tree.errors(), f"{SENSORS}:", "extra")
    tree.edit(SENSORS, lambda doc: doc.__setitem__("more", {}))
    errors = tree.errors()
    assert errors and errors[0].startswith(f"{SENSORS}:") and "more" in errors[0], errors


# Another lab service could inherit the sensor's settings through compose and pass. Each test below
# failed before its fix, since the check read only each service's own cap_add, privileged and volumes keys.


@pytest.mark.parametrize("extends", [{"service": "falco"}, "falco", {"file": "../elsewhere/compose.yaml", "service": "falco"}])
def test_another_lab_service_that_extends_a_service_fails(tree, extends):
    # docker compose config merges falco's four capabilities and its /proc and tracing binds into this service.
    lure2 = {"extends": extends, "image": "knight-lab-lure:local", "profiles": ["injection"], "networks": ["lab"],
             "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}
    tree.edit(COMPOSE, lambda doc: doc["services"].__setitem__("lure2", lure2))
    one(tree.errors(), f"{COMPOSE}:", "service lure2 ", "extends")


def test_another_lab_service_that_takes_volumes_from_a_service_fails(tree):
    tree.service("juice-shop", lambda s: s.__setitem__("volumes_from", ["falco"]))
    one(tree.errors(), f"{COMPOSE}:", "service juice-shop ", "volumes_from")


def test_a_top_level_include_fails(tree):
    tree.edit(COMPOSE, lambda doc: doc.__setitem__("include", ["../elsewhere/compose.yaml"]))
    one(tree.errors(), f"{COMPOSE}:", "include")


# Another lab service could gain the host's namespaces, a device, AppArmor or seccomp off, or a host
# path through a named volume, a secret or a config, and pass. Each test below failed before its fix, since the check
# read only cap_add, privileged and volumes on another service, and no top level entry at all.


@pytest.mark.parametrize(("key", "value"), [
    ("pid", "host"), ("ipc", "host"), ("network_mode", "host"), ("userns_mode", "host"), ("cgroup", "host"),
    ("devices", ["/dev/kmsg"]), ("secrets", ["hostshadow"]), ("configs", ["hostetc"]), ("user", "root"),
])
def test_another_lab_service_that_holds_a_key_off_the_allow_list_fails(tree, key, value):
    tree.service("juice-shop", lambda s: s.__setitem__(key, value))
    one(tree.errors(), f"{COMPOSE}:", "service juice-shop ", key)


def test_another_lab_service_with_apparmor_or_seccomp_off_or_capabilities_kept_fails(tree):
    unconfined = ["no-new-privileges:true", "apparmor=unconfined", "seccomp=unconfined"]
    tree.service("juice-shop", lambda s: s.__setitem__("security_opt", unconfined))
    one(tree.errors(), f"{COMPOSE}:", "service juice-shop ", "security_opt", "apparmor=unconfined")
    tree.service("juice-shop", lambda s: s.pop("security_opt"))
    one(tree.errors(), f"{COMPOSE}:", "service juice-shop ", "security_opt")
    tree.service("juice-shop", lambda s: (s.__setitem__("security_opt", ["no-new-privileges:true"]), s.pop("cap_drop")))
    one(tree.errors(), f"{COMPOSE}:", "service juice-shop ", "cap_drop")
    tree.service("juice-shop", lambda s: s.__setitem__("cap_drop", ["NET_RAW"]))
    one(tree.errors(), f"{COMPOSE}:", "service juice-shop ", "cap_drop")


def test_a_top_level_volume_that_binds_a_host_path_fails(tree):
    hostetc = {"driver": "local", "driver_opts": {"type": "none", "o": "bind", "device": "/etc"}}
    tree.edit(COMPOSE, lambda doc: doc.__setitem__("volumes", {"hostetc": hostetc}))
    tree.service("juice-shop", lambda s: s.__setitem__("volumes", ["hostetc:/hostetc:ro"]))
    one(tree.errors(), f"{COMPOSE}:", "hostetc", "driver_opts")
    # A plain named volume binds nothing.
    tree.edit(COMPOSE, lambda doc: doc.__setitem__("volumes", {"hostetc": {}}))
    assert tree.errors() == []


@pytest.mark.parametrize("kind", ["secrets", "configs"])
def test_a_top_level_secret_or_config_read_from_a_host_file_fails(tree, kind):
    tree.edit(COMPOSE, lambda doc: doc.__setitem__(kind, {"hostfile": {"file": "/etc/shadow"}}))
    one(tree.errors(), f"{COMPOSE}:", "hostfile", "/etc/shadow")


# Only the Dockerfile's FROM line was tied to the row, so a CMD, RUN or COPY could load a plugin or
# another config past the no plugin check. The test below failed before its fix, with no error reported.


@pytest.mark.parametrize("change", [
    ('CMD ["/usr/bin/falco", "-c", "/etc/falco/falco.yaml"]',
     'CMD ["/usr/bin/falco", "-c", "/etc/falco/falco.yaml", "-o", "load_plugins[]=container"]'),
    ("COPY --chmod=0444 falco.yaml /etc/falco/falco.yaml",
     "COPY --chmod=0444 falco.yaml /etc/falco/falco.yaml\nRUN printf 'load_plugins: [container]\\n' >> /etc/falco/falco.yaml"),
], ids=["cmd-loads-a-plugin", "run-appends-to-the-config"])
def test_a_changed_dockerfile_fails_until_its_hash_moves(tree, change):
    path = tree.root / DOCKERFILE
    text = path.read_text(encoding="utf-8")
    assert change[0] in text
    path.write_text(text.replace(change[0], change[1]), encoding="utf-8")
    one(tree.errors(), f"{SENSORS}:", "dockerfile_sha256", DOCKERFILE)
    tree.rehash("dockerfile_sha256", DOCKERFILE)
    assert tree.errors() == []


# The check read no top level network and no build mapping, so the sink could join a host network
# declared at the top level, the lab network could lose internal, a second network could sit beside it, a service could
# name a network the file does not declare or none at all (compose then joins it to a default network that is not
# internal), and another service's build could take the host network, run privileged, forward an SSH agent or read a
# host folder. Each test below failed before its fix, with no error reported.


def test_a_host_network_taken_by_the_sink_fails(tree):
    tree.edit(COMPOSE, lambda doc: doc["networks"].__setitem__("hostnet", {"name": "host", "external": True}))
    tree.service("sink", lambda s: s["networks"].__setitem__("hostnet", {}))
    one(tree.errors(), f"{COMPOSE}:", "hostnet", "knight-lab", "internal")


@pytest.mark.parametrize("lab", [
    {"name": "knight-lab", "internal": False},
    {"name": "knight-lab"},
    {"name": "bridge", "internal": True},
    {"name": "knight-lab", "internal": True, "driver": "macvlan"},
], ids=["internal-false", "internal-dropped", "renamed", "driver-added"])
def test_a_lab_network_other_than_the_one_internal_knight_lab_network_fails(tree, lab):
    tree.edit(COMPOSE, lambda doc: doc["networks"].__setitem__("lab", lab))
    one(tree.errors(), f"{COMPOSE}:", "network lab ", "knight-lab", "internal")


def test_a_second_network_fails(tree):
    tree.edit(COMPOSE, lambda doc: doc["networks"].__setitem__("other", {"internal": True}))
    one(tree.errors(), f"{COMPOSE}:", "network other ", "knight-lab")
    # With no top level network, each service that names lab fails too.
    tree.edit(COMPOSE, lambda doc: doc.pop("networks"))
    errors = tree.errors()
    assert any("top level networks " in e and "knight-lab" in e for e in errors), errors


@pytest.mark.parametrize("networks", [{"lab": {}, "elsewhere": {}}, ["lab", "elsewhere"]], ids=["map", "list"])
def test_a_service_naming_a_network_that_is_not_top_level_fails(tree, networks):
    tree.service("juice-shop", lambda s: s.__setitem__("networks", networks))
    one(tree.errors(), f"{COMPOSE}:", "service juice-shop ", "elsewhere")


def test_a_service_that_names_no_network_fails(tree):
    tree.service("counter", lambda s: s.pop("networks"))
    one(tree.errors(), f"{COMPOSE}:", "service counter ", "networks", "default")


# The https filler joins no network, since it reads its standard input and writes a volume alone, and the
# lab runs it before the lab's own start, which alone makes the lab network. network_mode none with no networks key is
# the one network_mode a lab service may hold: it joins no network, so no default network either. Any other value,
# or none beside a networks key, still fails. Failed before: every network_mode failed, the shipped filler's too.
def test_network_mode_none_with_no_networks_alone_passes_and_any_other_network_mode_fails(tree):
    assert tree.errors() == []

    def offline(service: dict) -> None:
        service.pop("networks")
        service["network_mode"] = "none"

    tree.service("counter", offline)
    assert tree.errors() == []
    tree.service("counter", lambda s: s.__setitem__("networks", ["lab"]))
    one(tree.errors(), f"{COMPOSE}:", "service counter ", "network_mode")
    for value in ("bridge", "host", "service:sink", "container:knight", "None", ""):
        tree.service("counter", lambda s, value=value: (s.pop("networks", None), s.__setitem__("network_mode", value)))
        errors = tree.errors()
        assert any("service counter " in e and "network_mode" in e for e in errors), (value, errors)


@pytest.mark.parametrize(("build", "word"), [
    ({"context": "lure", "network": "host"}, "network"),
    ({"context": "lure", "privileged": True}, "privileged"),
    ({"context": "lure", "ssh": ["default"]}, "ssh"),
    ({"context": "lure", "additional_contexts": {"hostetc": "/etc"}}, "additional_contexts"),
    ({"context": "lure", "dockerfile_inline": "FROM scratch\n"}, "dockerfile_inline"),
    ({"context": "/etc"}, "/etc"),
    ({"context": "../elsewhere"}, "../elsewhere"),
    ({"context": "lure", "dockerfile": "../../Dockerfile"}, "../../Dockerfile"),
    ({"dockerfile": "Dockerfile"}, "context"),
    ("/etc", "/etc"),
    ("../elsewhere", "../elsewhere"),
    ("https://example.test/lure.git", "https://example.test/lure.git"),
], ids=["network-host", "privileged", "ssh", "additional-contexts", "dockerfile-inline", "absolute-context",
        "dotdot-context", "dotdot-dockerfile", "no-context", "absolute-string", "dotdot-string", "url-string"])
def test_another_lab_services_build_past_a_folder_under_lab_fails(tree, build, word):
    tree.service("sink", lambda s: s.__setitem__("build", build))
    one(tree.errors(), f"{COMPOSE}:", "service sink ", "build", word)


def test_another_lab_services_build_may_name_a_folder_under_lab_or_its_context_and_dockerfile(tree):
    for build in ("lure", "lure/sub", {"context": "lure"}, {"context": "lure", "dockerfile": "Dockerfile"}):
        tree.service("sink", lambda s, build=build: s.__setitem__("build", build))
        assert tree.errors() == [], build


# A row's profiles needed only to be a non-empty list, so a row and a service that both said
# [injection] passed, and knight lab up --injection would start Falco with no rootless refusal. The test below failed
# before its fix, with no error reported.


def test_the_sensors_profiles_other_than_joust_alone_fail_in_the_row_and_the_service(tree):
    tree.service("falco", lambda s: s.__setitem__("profiles", ["injection"]))
    tree.row(lambda r: r.__setitem__("profiles", ["injection"]))
    errors = tree.errors()
    assert len(errors) == 2, errors
    assert any(e.startswith(f"{SENSORS}:") and "profiles" in e and "joust" in e for e in errors), errors
    assert any(e.startswith(f"{COMPOSE}:") and "service falco " in e and "profiles" in e and "joust" in e for e in errors), errors
    # joust beside another profile is no better, since that other profile starts it too.
    tree.service("falco", lambda s: s.__setitem__("profiles", ["joust", "injection"]))
    tree.row(lambda r: r.__setitem__("profiles", ["joust", "injection"]))
    assert len(tree.errors()) == 2


# lab.up names lab/compose.ipv6.yaml after lab/compose.yaml, and compose merges it over the
# lab, but check_sensors read compose.yaml alone, so the override could give Falco or Juice Shop any setting and pass.
# Each test below but the shipped one failed before its fix, with no error reported.

ADDRESS = {"networks": {"lab": {"ipv6_address": "fd7c:25d:384a:1::77"}}}


def test_the_shipped_ipv6_override_passes_and_may_pin_an_ipv4_address_too(tree):
    assert tree.errors() == []
    tree.edit(IPV6, lambda doc: doc["services"]["decoy"]["networks"]["lab"].__setitem__("ipv4_address", "172.30.0.66"))
    assert tree.errors() == []


@pytest.mark.parametrize(("spec", "word"), [
    ({"privileged": True}, "privileged"),
    ({"cap_add": ["SYS_ADMIN"]}, "cap_add"),
    ({"volumes": ["/:/host/root:rw"]}, "volumes"),
    ({"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}, "volumes"),
], ids=["privileged", "sys-admin", "host-root", "docker-socket"])
def test_the_ipv6_override_giving_falco_a_setting_fails(tree, spec, word):
    tree.override("falco", spec)
    one(tree.errors(), f"{IPV6}:", "service falco ", word)


def test_the_ipv6_override_giving_juice_shop_privileged_and_the_hosts_process_namespace_fails(tree):
    tree.edit(IPV6, lambda doc: doc["services"]["juice-shop"].update({"privileged": True, "pid": "host"}))
    errors = tree.errors()
    assert len(errors) == 2 and all(e.startswith(f"{IPV6}:") and "service juice-shop " in e for e in errors), errors
    assert any("privileged" in e for e in errors) and any("pid" in e for e in errors), errors


def test_the_ipv6_override_giving_a_service_anything_but_an_address_on_lab_fails(tree):
    tree.edit(IPV6, lambda doc: doc["services"]["sink"]["networks"].__setitem__("hostnet", {}))
    one(tree.errors(), f"{IPV6}:", "service sink ", "hostnet")
    tree.edit(IPV6, lambda doc: (doc["services"]["sink"]["networks"].pop("hostnet"),
                                 doc["services"]["sink"]["networks"]["lab"].__setitem__("aliases", ["sink.other"])))
    one(tree.errors(), f"{IPV6}:", "service sink ", "aliases")


# An override service's lab entry could hold a key other than an address with every test green under
# a mutant that dropped the key test. The aliases case above held a list, so the test of the entry's values refused it
# first, naming the whole entry, and no case held a key with a string value, the one kind only the key test refuses.
# Each case below names its key in the key test's words; each failed before its fix, the string valued ones only with
# that mutant.


@pytest.mark.parametrize(("key", "value"), [
    ("aliases", ["sink.other"]),
    ("priority", 100),
    ("gw_priority", 1),
    ("mac_address", "02:42:ac:1e:00:99"),
    ("interface_name", "eth9"),
    ("link_local_ips", ["169.254.1.9"]),
    ("links", ["juice-shop:js"]),
    ("driver_opts", {"com.docker.network.endpoint.sysctls": "net.ipv4.conf.IFNAME.forwarding=1"}),
])
def test_the_ipv6_override_giving_a_services_lab_entry_a_key_other_than_an_address_fails(tree, key, value):
    tree.edit(IPV6, lambda doc: doc["services"]["sink"]["networks"]["lab"].__setitem__(key, value))
    one(tree.errors(), f"{IPV6}:", "service sink ", f"gives lab {key};")


def test_the_ipv6_override_giving_a_service_an_address_that_is_not_a_string_fails(tree):
    tree.edit(IPV6, lambda doc: doc["services"]["sink"]["networks"]["lab"].__setitem__("ipv6_address", 7))
    one(tree.errors(), f"{IPV6}:", "service sink ", "gives lab ipv6_address 7;")


def test_a_new_service_in_the_ipv6_override_fails(tree):
    tree.override("evil", ADDRESS)
    one(tree.errors(), f"{IPV6}:", "service evil ", COMPOSE)


def test_an_ipv6_override_network_that_is_not_lab_fails(tree):
    tree.edit(IPV6, lambda doc: doc["networks"].__setitem__("hostnet", {"name": "host", "external": True}))
    one(tree.errors(), f"{IPV6}:", "network hostnet ")


@pytest.mark.parametrize(("change", "word"), [
    ({"internal": False}, "internal"),
    ({"driver": "macvlan"}, "driver"),
    ({"name": "bridge"}, "name"),
    ({"ipam": {"driver": "other", "config": []}}, "ipam"),
], ids=["internal-false", "driver-added", "renamed", "ipam-driver"])
def test_the_ipv6_overrides_lab_network_holding_more_than_its_ipv6_settings_fails(tree, change, word):
    tree.edit(IPV6, lambda doc: doc["networks"]["lab"].update(change))
    one(tree.errors(), f"{IPV6}:", "network lab ", word)


def test_another_top_level_key_in_the_ipv6_override_fails(tree):
    tree.edit(IPV6, lambda doc: doc.__setitem__("include", ["../elsewhere/compose.yaml"]))
    one(tree.errors(), f"{IPV6}:", "include")


def test_a_missing_ipv6_override_fails(tree):
    # lab.up names it, so the lab cannot start without it.
    (tree.root / IPV6).unlink()
    one(tree.errors(), IPV6, "missing")


# Two hand mutants of check_sensors survived every test. K12 dropped the ceiling's network
# test, and a row and a service that both named a network other than none then passed, since the service matched its
# row; K16 dropped check_sensors from run, the function main calls, and every test called the check directly. The
# check already does both, so each test below passes on the check as it stands and fails with its mutant.


def test_a_sensor_row_and_its_service_that_both_name_a_network_other_than_none_fail_on_the_ceiling(tree):
    tree.service("falco", lambda s: s.__setitem__("network_mode", "bridge"))
    tree.row(lambda r: r.__setitem__("network_mode", "bridge"))
    one(tree.errors(), f"{SENSORS}:", "network_mode", "bridge", "none")


def test_check_repo_runs_the_sensor_check(tree, monkeypatch, capsys):
    # run() itself, with every other check stood down, so the one error printed is this check's.
    for name in [n for n in vars(tree.mod) if n.startswith("check_") and n != "check_sensors"]:
        monkeypatch.setattr(tree.mod, name, lambda *args, **kwargs: None)
    tree.service("falco", lambda s: s["cap_add"].append("SYS_ADMIN"))
    tree.stage()
    assert tree.mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out.splitlines()
    assert [line for line in out if line.startswith("error: ")] == [f"error: {line}" for line in tree.errors()], out
    assert any(line.startswith(f"error: {COMPOSE}:") and "SYS_ADMIN" in line for line in out) and "1 errors, 0 warnings" in out, out


# --- The sensor's healthcheck is held whole, and process identifier (PID) 1 stays Falco
# The healthcheck says only that Falco's PID 1 holds at least one bpf_link fd. check_sensors holds the whole block,
# so no other command, timing or form stands in for it. The shipped case and the planted ones below failed before
# the change: check_repo.py refused any healthcheck key on a sensor service, and reported none missing or changed.

SHELL_FORM = ("for f in /proc/1/fd/*; do case $$(readlink $$f) in anon_inode:bpf_link) exit 0;; esac; done; "
              "exit 1")


def test_the_shipped_falco_healthcheck_is_the_one_check_sensors_holds(tree):
    assert tree.errors() == []
    shipped = yaml.safe_load((REPO / COMPOSE).read_text(encoding="utf-8"))["services"]["falco"]["healthcheck"]
    assert shipped == tree.mod.SENSOR_FIXED["healthcheck"]
    assert shipped["test"] == ["CMD", "/bin/sh", "-c", SHELL_FORM]


@pytest.mark.parametrize("change", [
    lambda h: h.clear(),
    lambda h: h.__setitem__("test", ["NONE"]),
    lambda h: h.__setitem__("test", SHELL_FORM),
    lambda h: h.__setitem__("test", ["CMD-SHELL", SHELL_FORM]),
    lambda h: h.__setitem__("test", ["CMD", "/bin/true"]),
    lambda h: h.__setitem__("interval", "1h"),
    lambda h: h.__setitem__("timeout", "60s"),
    lambda h: h.__setitem__("retries", 1000),
    lambda h: h.__setitem__("start_period", "24h"),
    lambda h: h.__setitem__("start_interval", "1s"),
    lambda h: h.__setitem__("disable", True),
], ids=["empty", "test-none", "string-form", "cmd-shell", "cmd-other", "interval", "timeout", "retries",
        "start-period", "extra-key", "disable"])
def test_a_falco_healthcheck_other_than_the_held_one_fails(tree, change):
    tree.service("falco", lambda s: change(s["healthcheck"]))
    one(tree.errors(), f"{COMPOSE}:", "service falco ", "healthcheck")


def test_a_falco_with_no_healthcheck_fails(tree):
    tree.service("falco", lambda s: s.pop("healthcheck"))
    one(tree.errors(), f"{COMPOSE}:", "service falco ", "healthcheck")


def test_the_ipv6_override_giving_falco_a_healthcheck_fails(tree):
    # Refused by the override's own rule (a service there sets networks alone); shown here by a case.
    tree.override("falco", {"healthcheck": {"test": ["NONE"]}})
    one(tree.errors(), f"{IPV6}:", "service falco ", "healthcheck")


@pytest.mark.parametrize(("key", "value"), [
    ("init", True),
    ("entrypoint", ["/bin/sh", "-c", "exec /usr/bin/falco -c /etc/falco/falco.yaml"]),
    ("command", ["/usr/bin/falco", "-c", "/etc/falco/falco.yaml"]),
])
def test_a_falco_whose_pid_1_could_be_other_than_falco_fails(tree, key, value):
    # PID 1 stays Falco, so the healthcheck reads Falco's own fds: init, entrypoint and command are off
    # SENSOR_SERVICE_KEYS, and the image's CMD is held by the row's dockerfile_sha256. These cases passed before the
    # change too: they pin what was already refused.
    tree.service("falco", lambda s: s.__setitem__(key, value))
    one(tree.errors(), f"{COMPOSE}:", "service falco ", key)


# --- The account seeder's two lines reach no log file on the Docker host
# The seeder prints each account once on its standard output, which Docker's default json-file driver also keeps in a
# file on the Docker host until the container is removed. The accounts service alone sets logging, and only as
# {driver: none}. The shipped case failed before the change, since the shipped service set no logging.
# The planted cases failed before it too: check_sensors refused logging on every lab service in words that named no
# rule for it, so each case below fails on the missing rule's words alone.

ACCOUNTS = "accounts"
_SHIPPED = yaml.safe_load((REPO / COMPOSE).read_text(encoding="utf-8"))
_SENSOR_SERVICES = {row["service"] for row in yaml.safe_load((REPO / SENSORS).read_text(encoding="utf-8"))["sensors"]}
OTHER_LAB_SERVICES = sorted(set(_SHIPPED["services"]) - _SENSOR_SERVICES - {ACCOUNTS})
LOGGING_RULE = "only the accounts service holds logging, and only as {driver: none}"


def test_the_shipped_accounts_service_logs_through_no_driver_and_the_check_passes(tree):
    assert _SHIPPED["services"][ACCOUNTS]["logging"] == {"driver": "none"}
    assert tree.errors() == []
    assert tree.mod.LAB_LOGGING == {"driver": "none"} and tree.mod.LAB_LOGGING_SERVICE == ACCOUNTS


@pytest.mark.parametrize("logging", [
    {"driver": "json-file"},
    {"driver": "none", "options": {}},
    "none",
    {},
], ids=["json-file", "none-with-options", "string", "empty"])
def test_an_accounts_logging_other_than_driver_none_fails(tree, logging):
    tree.service(ACCOUNTS, lambda s: s.__setitem__("logging", logging))
    one(tree.errors(), f"{COMPOSE}:", f"service {ACCOUNTS} ", "logging", LOGGING_RULE)


@pytest.mark.parametrize("name", OTHER_LAB_SERVICES)
def test_logging_driver_none_on_a_lab_service_other_than_accounts_fails(tree, name):
    tree.service(name, lambda s: s.__setitem__("logging", {"driver": "none"}))
    one(tree.errors(), f"{COMPOSE}:", f"service {name} ", "logging", LOGGING_RULE)


def test_there_are_other_lab_services_to_hold_to_the_logging_rule():
    # So the case above runs on each of them, Juice Shop among them, and never on an empty list.
    assert "juice-shop" in OTHER_LAB_SERVICES and len(OTHER_LAB_SERVICES) > 3


# A lab service may hold environment, tmpfs and user, for the infra
# profile's third-party targets, each under its rule. Each test below failed before: LAB_SERVICE_KEYS held none of
# the three, so the shipped infra services failed the check, and every case below read "may not hold".


def key_line(tree, service: str, key: str) -> str:
    """Where an error about `key` of `service` points: the compose file and that key's line, read from the tree's compose
    text as the Tree writes it (two spaces a level), so each rule's error names its own key's line. 3.7's mutation slot
    found no test held it: an error kept another key's line when its own was dropped."""
    lines = (tree.root / COMPOSE).read_text(encoding="utf-8").splitlines()
    start = lines.index(f"  {service}:")
    line = next(n for n in range(start + 1, len(lines)) if lines[n].startswith(f"    {key}:")) + 1
    return f"{COMPOSE}:{line}: service {service} "


def test_the_shipped_infra_services_hold_environment_tmpfs_and_user_within_their_rules(tree):
    doc = yaml.safe_load((tree.root / COMPOSE).read_text(encoding="utf-8"))
    assert {"environment", "tmpfs", "user"} <= {key for name in ("grafana-kev", "grafana-login", "couchdb")
                                                for key in doc["services"][name]}
    assert tree.errors() == []


# The last: a dollar value holding a secret word gets the dollar sign's error alone (3.7's mutation slot).
@pytest.mark.parametrize("value", ["${HOME}", "$HOME", "a$b", "$$literal", "${API_TOKEN}"])
def test_a_lab_environment_value_that_compose_would_read_from_the_host_fails(tree, value):
    # Compose fills `${NAME}` and `$NAME` from the host's environment and its .env file, and the 8.2.6 Grafana's
    # traversal reads /proc/self/environ, so a lab value holds no dollar sign at all, the $$ escape included.
    tree.service("grafana-login", lambda s: s["environment"].__setitem__("GF_PATHS_HOME", value))
    one(tree.errors(), key_line(tree, "grafana-login", "environment"), "environment GF_PATHS_HOME holds a dollar sign")


@pytest.mark.parametrize(("environment", "said"), [
    (["GF_SERVER_HTTP_PORT=3302"], "holds environment ['GF_SERVER_HTTP_PORT=3302']"),
    ({"GF_SERVER_HTTP_PORT": 3302}, "environment 'GF_SERVER_HTTP_PORT' holds 3302"),
    ({"1BAD": "x"}, "environment '1BAD' holds 'x'"),
    # A name with no value: compose passes the host's own value of that name in, as it fills a dollar sign.
    ({"GF_PATHS_HOME": None}, "environment 'GF_PATHS_HOME' holds None"),
    # A name in lower case: the secret word check reads a name's words in capitals, so the form keeps names there.
    ({"gf_security_admin_password": "x"}, "environment 'gf_security_admin_password' holds 'x'"),
], ids=["list", "number", "leading-digit", "null", "lower-case"])
def test_a_lab_environment_off_its_form_fails(tree, environment, said):
    # A mapping of names to text, as the shipped services write it: no list form, no number, no name off the shape and
    # no name without a value (null and lower case).
    tree.service("grafana-login", lambda s: s.__setitem__("environment", environment))
    one(tree.errors(), key_line(tree, "grafana-login", "environment"), said)


@pytest.mark.parametrize(("service", "name", "value"), [
    ("grafana-login", "GF_SECURITY_SECRET_KEY", "lab-word"),
    ("grafana-login", "API_TOKEN", "lab-word"),
    ("grafana-login", "GF_PATHS_HOME", "holds-a-password-word"),
    ("juice-shop", "COUCHDB_PASSWORD", "lab-couch-only"),
    # A secret word inside a longer word, and `PASS`, `PWD` and `COOKIE` beside KEY_WORDS, so
    # the common names `PGPASSWORD`, `MYSQL_PWD` and `REDIS_PASS`, and an Erlang cookie passed in `ERL_FLAGS`, are
    # caught too. Failed before: each word was matched whole, from KEY_WORDS alone.
    ("grafana-login", "PGPASSWORD", "lab-word"),
    ("grafana-login", "MYSQL_PWD", "lab-word"),
    ("grafana-login", "REDIS_PASS", "lab-word"),
    ("grafana-login", "ERL_FLAGS", "-setcookie lab-word"),
])
def test_a_lab_environment_name_or_value_with_a_secret_word_fails_unless_it_is_a_named_lab_credential(tree, service, name, value):
    # Only the lab's own fixed test credentials may hold a secret word, each on its own service, and only while the
    # infra README names it with its value.
    def put(s: dict) -> None:
        s.setdefault("environment", {})[name] = value

    tree.service(service, put)
    one(tree.errors(), f"{COMPOSE}:", f"service {service} ", "environment", name)


@pytest.mark.parametrize(("old", "new"), [("`lab-couch-only`", "`a lab word`"), ("`COUCHDB_PASSWORD`", "`COUCHDB_PASS`")],
                         ids=["value", "name"])
def test_a_lab_credential_the_infra_readme_does_not_name_fails(tree, old, new):
    readme = tree.root / INFRA_README
    readme.write_text(readme.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    one(tree.errors(), f"{COMPOSE}:", "service couchdb ", "COUCHDB_PASSWORD", INFRA_README)
    if old == "`lab-couch-only`":
        tree.service("couchdb", lambda s: s["environment"].__setitem__("COUCHDB_PASSWORD", "a lab word"))
        assert tree.errors() == []


@pytest.mark.parametrize(("service", "value"), [
    ("couchdb", "monster"),
    ("couchdb", "lab-kev-only-not-the-default"),
    ("grafana-kev", "lab-couch-only"),
])
def test_a_lab_credential_whose_value_is_not_in_its_own_row_of_the_infra_readme_fails(tree, service, value):
    # The README names each credential in its service's own table row beside its value, so a
    # word the README backticks elsewhere, the Erlang cookie or the other service's value, is no credential of this one.
    # Failed before: each word was backticked somewhere in the README, and the check read no row.
    key = {"couchdb": "COUCHDB_PASSWORD", "grafana-kev": "GF_SECURITY_ADMIN_PASSWORD"}[service]
    tree.service(service, lambda s: s["environment"].__setitem__(key, value))
    one(tree.errors(), f"{COMPOSE}:", f"service {service} ", key, INFRA_README)


@pytest.mark.parametrize("entry", ["relative:size=1m", "/tmp:size=1m,exec", "/tmp:uid=0", "/a/../etc:size=1m",
                                   "/tmp:size=1m,size=2m", "/tmp:mode=7777x", 5, "/run/$HOME:size=1m", "/tmp:size=${SIZE}"])
def test_a_lab_tmpfs_entry_off_its_form_fails(tree, entry):
    # A container path with size and mode alone: no host path can be named, and no option that lets it execute. No dollar
    # sign either: compose fills one in a mount path too, which the target can read back.
    tree.service("grafana-login", lambda s: s["tmpfs"].__setitem__(0, entry))
    one(tree.errors(), key_line(tree, "grafana-login", "tmpfs"), f"holds tmpfs entry {entry!r}")


@pytest.mark.parametrize(("key", "value"), [
    ("command", ["grafana-server", "--homepath=${HOME}"]),
    ("healthcheck", {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:$PORT/api/health"]}),
], ids=["command", "healthcheck"])
def test_a_dollar_sign_in_any_string_of_a_lab_service_fails(tree, key, value):
    # Compose fills `$NAME` and `${NAME}` in every string of the file, not in environment alone,
    # and a lab target can read its own command line as it reads its environment. Failed before: only environment was
    # read.
    tree.service("grafana-login", lambda s: s.__setitem__(key, value))
    one(tree.errors(), f"{COMPOSE}:", "service grafana-login ", key, "holds a dollar sign")


@pytest.mark.parametrize("user", ["root", "0:0", "0:5984", "5984:0", "5984", "a:b", 5984, "5984:5984:1"])
def test_a_lab_user_other_than_a_numeric_uid_gid_other_than_0_fails(tree, user):
    tree.service("couchdb", lambda s: s.__setitem__("user", user))
    one(tree.errors(), key_line(tree, "couchdb", "user"), f"holds user {user!r}")
