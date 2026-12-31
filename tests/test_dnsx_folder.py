"""containers/dnsx/ builds dnsx from its release's source, and Knight's wrapper is all the image starts."""

import copy
from pathlib import Path

import yaml

from knight import dnsnames, services, supply, tools

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers" / "dnsx"
MODULE = "github.com/projectdiscovery/dnsx"


def lines() -> list[str]:
    return [line for line in (FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]


def test_the_image_builds_from_source_and_reaches_the_network_once():
    wcvs = [line for line in (ROOT / "containers" / "wcvs" / "Dockerfile").read_text(encoding="utf-8").splitlines() if line.startswith("FROM ")]
    assert [line for line in lines() if line.startswith("FROM ")] == wcvs
    runs = [line for line in lines() if line.startswith("RUN ")]
    assert [line for line in runs if "--network=none" not in line] == ["RUN go mod download"]
    [build] = [line for line in runs if "go build" in line]
    assert "GOPROXY=off" in build and build.endswith(f" {MODULE}/cmd/dnsx")


def test_the_image_holds_the_program_and_knights_wrapper_alone():
    last = lines()[max(i for i, line in enumerate(lines()) if line.startswith("FROM ")):]
    assert [line for line in last if line.startswith(("COPY", "ADD"))] == ["COPY --from=build /out/dnsx.bin /opt/knight/bin/dnsx", "COPY --chmod=0555 resolve.py /opt/knight/resolve.py"]
    assert last[-2:] == ["USER 65534:65534", 'ENTRYPOINT ["/opt/knight/resolve.py"]']
    assert sorted(p.name for p in FOLDER.iterdir() if p.name != "__pycache__") == ["Dockerfile", "go.mod", "go.sum", "resolve.py", "tool.lock"]


def test_the_lock_the_module_file_and_the_sums_name_one_release():
    entry = supply.read_lock("dnsx", ROOT)
    [module] = entry["artifacts"]
    assert (entry["version"], module["path"], module["version"]) == ("1.3.1", MODULE, "v1.3.1")
    assert f"{MODULE} v1.3.1 {module['h1']}\n" in (FOLDER / "go.sum").read_text(encoding="utf-8")
    mod = (FOLDER / "go.mod").read_text(encoding="utf-8")
    assert f"tool {MODULE}/cmd/dnsx\n" in mod and f"\t{MODULE} v1.3.1 " in mod and "replace" not in mod


def test_the_program_is_handed_one_name_and_one_resolver():
    argv = yaml.safe_load((ROOT / "profiles" / "osint" / "dnsx.yaml").read_text(encoding="utf-8"))["argv_by_profile"]["name"]
    assert argv == ["dnsx", "--name", "{subject}", "--resolver", "{osint.service}", "--proxy", "{proxy.url}", "--trust", "{proxy.trust}"]


def test_the_catalog_lists_the_four_questions_and_no_other():
    known = tools.catalog()
    row = known["dnsx"]["osint"]
    assert row["subject_kinds"] == ["hostname"] and all(forms == dnsnames.FORMS for forms in row["forms"].values()) and set(row["forms"]) == set(row["services"])
    for service in row["services"]:
        assert services.questions("dnsx", service, "www.example.com") == dnsnames.questions("www.example.com")
    for forms in (dnsnames.FORMS[:2], [*dnsnames.FORMS, "/dns-query?name={domain}"], ["/q?d={domain}"]):
        odd = copy.deepcopy(known)
        odd["dnsx"]["osint"]["forms"]["google-dns"] = forms
        assert any("the four questions of a name lookup" in said for said in services.problems(odd)), forms
