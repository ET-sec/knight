"""containers/subfinder/ builds subfinder from its release's source, and nothing it could leak or be steered by is in the image."""

import json
import re
from pathlib import Path

import yaml

from knight import supply

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers" / "subfinder"
MODULE = "github.com/projectdiscovery/subfinder/v2"
# What the 2.17.0 release's own go.mod requires of the modules go.mod raises, each with a fixable High or Critical advisory.
RELEASE_PINS = {"github.com/andybalholm/brotli": (1, 2, 0), "github.com/klauspost/compress": (1, 18, 2), "golang.org/x/net": (0, 59, 0)}


def steps() -> list[str]:
    text = (FOLDER / "Dockerfile").read_text(encoding="utf-8")
    return [" ".join(line.split()) for line in re.sub(r"\\\n", " ", text).splitlines() if line and not line.startswith("#")]


def test_the_image_builds_from_source_and_reaches_the_network_once():
    lines = steps()
    naabu = [line for line in (ROOT / "containers" / "naabu" / "Dockerfile").read_text(encoding="utf-8").splitlines() if line.startswith("FROM ")]
    # The Go builder and the base are naabu's, by the same digests.
    assert [line for line in lines if line.startswith("FROM ")] == [naabu[0], naabu[-1]]
    runs = [line for line in lines if line.startswith("RUN ")]
    assert [line for line in runs if "--network=none" not in line] == ["RUN go mod download"]
    [build] = [line for line in runs if "go build" in line]
    assert "GOPROXY=off" in build and build.endswith(f" {MODULE}/cmd/subfinder") and "ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org" in lines


def test_the_image_holds_the_program_alone():
    """No settings file and no key: subfinder reads both from its home folder, which is an empty /tmp of the call's own."""
    lines = steps()
    last = lines[max(i for i, line in enumerate(lines) if line.startswith("FROM ")):]
    assert [line for line in last if line.startswith(("COPY", "ADD"))] == ["COPY --from=build --chmod=0555 /out/subfinder /usr/local/bin/subfinder"]
    assert last[-3:] == ["ENV HOME=/tmp", "USER 65534:65534", 'ENTRYPOINT ["/usr/local/bin/subfinder"]']
    removed = json.loads(next(line for line in last if '"apk", "del"' in line).split("--network=none ", 1)[1])
    assert {"busybox", "apk-tools"} <= set(removed)
    assert sorted(p.name for p in FOLDER.iterdir()) == ["Dockerfile", "go.mod", "go.sum", "tool.lock"]


def test_the_lock_the_module_file_and_the_sums_name_one_release():
    entry = supply.read_lock("subfinder", ROOT)
    [module] = entry["artifacts"]
    assert (entry["version"], module["path"], module["version"]) == ("2.17.0", MODULE, "v2.17.0")
    assert f"{MODULE} v2.17.0 {module['h1']}\n" in (FOLDER / "go.sum").read_text(encoding="utf-8")
    mod = (FOLDER / "go.mod").read_text(encoding="utf-8")
    assert f"tool {MODULE}/cmd/subfinder\n" in mod and "replace" not in mod
    requires = dict(re.findall(r"^\t(\S+) v(\S+)", mod, re.M))
    text = (FOLDER / "Dockerfile").read_text(encoding="utf-8").replace("\\.", ".")
    for name, pin in RELEASE_PINS.items():
        assert tuple(int(n) for n in requires[name].split(".")) > pin, name
        # The build stops once the release raises the module itself, so no raise outlives its reason.
        assert f"{name} v{'.'.join(map(str, pin))}( |$)" in text, name


def test_the_program_asks_its_makers_for_no_newer_release_and_no_service_of_its_own_choice():
    argv = yaml.safe_load((ROOT / "profiles" / "osint" / "subfinder.yaml").read_text(encoding="utf-8"))["argv_by_profile"]["names"]
    # Without -stats it ends well and in silence when its service never answered.
    assert {"-duc", "-stats"} <= set(argv) and argv[argv.index("-s") + 1] == "{osint.service}" and argv[argv.index("-proxy") + 1] == "{proxy.url}"
    assert not {"-all", "-active", "-nW", "-recursive", "-config", "-pc", "-r", "-rL"} & set(argv)
