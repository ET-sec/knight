"""containers/s3scanner/ builds S3Scanner from its release's source, and Knight's wrapper is all the image starts."""

import json
import re
from pathlib import Path

import yaml

from knight import supply

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers" / "s3scanner"
MODULE, COMMIT = "github.com/sa7mon/s3scanner", "0.0.0-20240917024104-9c61311a2f76"
# What the release's own go.mod requires of the modules go.mod raises, each with a fixable advisory.
RELEASE_PINS = {"github.com/jackc/pgx/v5": (5, 5, 5), "golang.org/x/text": (0, 18, 0), "github.com/aws/aws-sdk-go-v2/service/s3": (1, 61, 2),
                "github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream": (1, 6, 4)}


def lines() -> list[str]:
    return [line for line in (FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]


def test_the_image_builds_from_source_and_reaches_the_network_once():
    wcvs = [line for line in (ROOT / "containers" / "wcvs" / "Dockerfile").read_text(encoding="utf-8").splitlines() if line.startswith("FROM ")]
    assert [line for line in lines() if line.startswith("FROM ")] == wcvs
    runs = [line for line in lines() if line.startswith("RUN ")]
    assert [line for line in runs if "--network=none" not in line] == ["RUN go mod download"]
    [build] = [line for line in runs if "go build" in line]
    assert "GOPROXY=off" in build and build.endswith(f" {MODULE}")


def test_the_image_holds_the_program_and_knights_wrapper_alone():
    last = lines()[max(i for i, line in enumerate(lines()) if line.startswith("FROM ")):]
    assert [line for line in last if line.startswith(("COPY", "ADD"))] == ["COPY --from=build /out/s3scanner.bin /opt/knight/bin/s3scanner", "COPY --chmod=0555 bucket.py /opt/knight/bucket.py"]
    assert last[-2:] == ["USER 65534:65534", 'ENTRYPOINT ["/opt/knight/bucket.py"]']
    assert sorted(p.name for p in FOLDER.iterdir() if p.name != "__pycache__") == ["Dockerfile", "bucket.py", "go.mod", "go.sum", "tool.lock"]


def test_the_lock_the_module_file_and_the_sums_name_one_commit():
    entry = supply.read_lock("s3scanner", ROOT)
    [module] = entry["artifacts"]
    assert (entry["version"], module["path"], module["version"]) == (COMMIT, MODULE, f"v{COMMIT}")
    assert f"{MODULE} v{COMMIT} {module['h1']}\n" in (FOLDER / "go.sum").read_text(encoding="utf-8")
    mod = (FOLDER / "go.mod").read_text(encoding="utf-8")
    assert f"tool {MODULE}\n" in mod and "replace" not in mod
    requires = dict(re.findall(r"^\t(\S+) v(\S+)", mod, re.M))
    text = "\n".join(lines()).replace("\\.", ".")
    for name, pin in RELEASE_PINS.items():
        assert tuple(int(n) for n in requires[name].split(".")) > pin, name
        # The build stops once the release raises the module itself, so no raise outlives its reason.
        assert f"{name} v{'.'.join(map(str, pin))}( |$)" in text, name


def test_the_program_is_handed_one_bucket_of_one_store_and_no_flag_that_writes_or_lists():
    argv = yaml.safe_load((ROOT / "profiles" / "osint" / "s3scanner.yaml").read_text(encoding="utf-8"))["argv_by_profile"]["bucket"]
    assert argv == ["s3scanner", "--bucket", "{subject}", "--store", "{osint.service}", "--proxy", "{proxy.url}", "--trust", "{proxy.trust}"]
    wrapper = (FOLDER / "bucket.py").read_text(encoding="utf-8")
    assert '[BINARY, "-provider", "custom", "-bucket", call["name"], "-json", "-threads", "1"]' in wrapper and "-enumerate" not in wrapper


def test_every_question_of_the_catalog_is_a_look_and_none_lists_or_writes():
    row = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["s3scanner"]["osint"]
    assert {json.dumps(forms) for forms in row["forms"].values()} == {json.dumps(["HEAD /{bucket}", "/{bucket}?acl="])}
    for service, held in row["services"].items():
        word = row["asks"][service]
        assert held["hosts"] == (["storage.googleapis.com"] if service == "gcs" else [f"s3.{word}.amazonaws.com"]) and service in ("gcs", f"aws-s3-{word}") and held["stops"] == [429], service
