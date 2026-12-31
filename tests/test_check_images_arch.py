"""scripts/check_images_arch.py refuses any image the repository pins that is not published for both linux/amd64 and
linux/arm64. Every manifest here was recorded from a public registry (tests/fixtures/manifests/README.txt), and the
registry is a stand-in that serves those bytes, so no test reaches the network."""

import fnmatch
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "manifests"


def load(name):
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses look their module up by name
    spec.loader.exec_module(mod)
    return mod


arch = load("check_images_arch")
pins = load("pins")

ZAP = "sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
ALPINE = "sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
PLAYWRIGHT = "sha256:d1e54d0cbb2d6b125b0bbd32536b2ed53953ea78159c27a56f22b10058e733c4"
JUICE_12 = "sha256:288f6ad8040912ff67deb3a952b66647166efa9513bd82cc89e517074f174cf9"
JUICE_10 = "sha256:0c4e8f856e85684921c7e89d17eb7b927af695cf435b978692a4fba0af38f7a6"
JUICE_10_CONFIG = "sha256:819258288646b63724c39e2207e151e63781bcdf70599b039661e3c99c54738b"

# The challenges the two registries Knight pins from answered with on 2026-11-09.
HUB_CHALLENGE = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"'
GHCR_CHALLENGE = 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:zaproxy/zaproxy:pull"'


def raw(name):
    return (FIXTURE / name).read_bytes()


def doc(name):
    return json.loads(raw(name))


# The pure functions, fed the recorded manifests.

def test_an_oci_index_for_both_architectures_passes():
    found = arch.platforms(doc("zaproxy-2.17.0.oci-index.json"))
    assert found == ["linux/amd64", "linux/arm64"]
    assert arch.missing(found) == []
    assert arch.refusal("ghcr.io/zaproxy/zaproxy:2.17.0", found) is None


def test_attestation_manifests_are_not_platforms_and_an_arm64_variant_counts_as_arm64():
    found = arch.platforms(doc("alpine-3.24.3.oci-index.json"))
    assert "unknown/unknown" not in found
    assert "linux/arm64/v8" in found and "linux/arm64" not in found
    assert len(found) == 8
    assert arch.missing(found) == []


def test_a_docker_manifest_list_for_both_architectures_passes():
    manifest = doc("playwright-v1.48.0-noble.docker-list.json")
    assert arch.kind(manifest) == "index"
    found = arch.platforms(manifest)
    assert found == ["linux/amd64", "linux/arm64"]
    assert arch.refusal("mcr.microsoft.com/playwright:v1.48.0-noble", found) is None


def test_a_manifest_list_with_no_arm64_is_refused_naming_the_image_and_what_it_lacks():
    found = arch.platforms(doc("juice-shop-v12.0.0.docker-list.json"))
    assert found == ["linux/amd64", "linux/arm/v7"]
    assert arch.missing(found) == ["linux/arm64"]
    why = arch.refusal("bkimminich/juice-shop:v12.0.0", found)
    assert why is not None
    assert "bkimminich/juice-shop:v12.0.0" in why and "linux/arm64" in why and "linux/arm/v7" in why


def test_32_bit_arm_does_not_stand_for_arm64():
    assert arch.missing(["linux/amd64", "linux/arm/v7", "linux/arm/v6"]) == ["linux/arm64"]


def test_another_os_does_not_stand_for_linux():
    assert arch.missing(["windows/amd64", "windows/arm64"]) == ["linux/amd64", "linux/arm64"]


def test_a_single_image_manifest_is_one_platform_and_is_never_a_list():
    manifest = doc("juice-shop-v10.0.0.docker-manifest.json")
    assert arch.kind(manifest) == "image"
    assert manifest["config"]["digest"] == JUICE_10_CONFIG
    with pytest.raises(arch.ManifestError):
        arch.platforms(manifest)
    assert arch.config_platform(doc("juice-shop-v10.0.0.config.json")) == "linux/amd64"


def test_an_oci_index_with_no_media_type_field_is_read_from_the_content_type():
    manifest = doc("zaproxy-2.17.0.oci-index.json")
    del manifest["mediaType"]
    assert arch.kind(manifest, arch.OCI_INDEX) == "index"
    with pytest.raises(arch.ManifestError):
        arch.kind(manifest, "text/html")


def test_a_registry_error_body_or_an_old_schema_is_no_manifest():
    with pytest.raises(arch.ManifestError):
        arch.kind({"errors": [{"code": "MANIFEST_UNKNOWN"}]})
    with pytest.raises(arch.ManifestError):
        arch.kind({"schemaVersion": 1, "architecture": "amd64"})


@pytest.mark.parametrize("name,digest", [
    ("zaproxy-2.17.0.oci-index.json", ZAP),
    ("alpine-3.24.3.oci-index.json", ALPINE),
    ("playwright-v1.48.0-noble.docker-list.json", PLAYWRIGHT),
    ("juice-shop-v12.0.0.docker-list.json", JUICE_12),
    ("juice-shop-v10.0.0.docker-manifest.json", JUICE_10),
])
def test_recorded_bytes_hash_to_the_digest_they_were_fetched_by(name, digest):
    arch.check_digest(raw(name), digest)
    with pytest.raises(arch.ManifestError):
        arch.check_digest(raw(name) + b"\n", digest)


def test_the_bearer_challenges_of_docker_hub_and_ghcr_are_read():
    assert arch.parse_challenge(HUB_CHALLENGE) == {
        "realm": "https://auth.docker.io/token", "service": "registry.docker.io", "scope": "repository:library/alpine:pull"}
    assert arch.parse_challenge(GHCR_CHALLENGE)["realm"] == "https://ghcr.io/token"
    with pytest.raises(arch.ManifestError):
        arch.parse_challenge('Basic realm="registry"')


def test_docker_hub_is_reached_at_its_registry_host():
    assert arch.registry_host("docker.io") == "registry-1.docker.io"
    assert arch.registry_host("ghcr.io") == "ghcr.io"
    assert arch.registry_host("mcr.microsoft.com") == "mcr.microsoft.com"


# The registry client, against a stand-in registry that serves the recorded bytes.

class Registry:
    """Answers manifest and blob requests from `served` ({url: bytes}); with a challenge, only to a request that
    carries the token its realm hands out."""

    def __init__(self, served, challenge=None, token="t0ken"):
        self.served, self.challenge, self.token = served, challenge, token
        self.asked = []

    def __call__(self, url, headers):
        self.asked.append((url, dict(headers)))
        if self.challenge and url.startswith(arch.parse_challenge(self.challenge)["realm"] + "?"):
            return 200, {"content-type": "application/json"}, json.dumps({"token": self.token}).encode()
        if self.challenge and headers.get("Authorization") != f"Bearer {self.token}":
            return 401, {"www-authenticate": self.challenge}, b'{"errors":[{"code":"UNAUTHORIZED"}]}'
        if url in self.served:
            body = self.served[url]
            kind = json.loads(body).get("mediaType", "application/octet-stream")
            return 200, {"content-type": kind}, body
        return 404, {}, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'


def test_a_pinned_ghcr_index_for_both_architectures_passes_after_an_anonymous_token():
    url = f"https://ghcr.io/v2/zaproxy/zaproxy/manifests/{ZAP}"
    reg = Registry({url: raw("zaproxy-2.17.0.oci-index.json")}, GHCR_CHALLENGE)
    result = arch.inspect(f"ghcr.io/zaproxy/zaproxy:2.17.0@{ZAP}", arch.Client(reg))
    assert result.problem == ""
    assert result.platforms == ["linux/amd64", "linux/arm64"]
    assert result.kind == "index"
    # The token request names the challenge's service and scope, and carries no credential.
    token_url, token_headers = reg.asked[1]
    assert token_url == "https://ghcr.io/token?service=ghcr.io&scope=repository%3Azaproxy%2Fzaproxy%3Apull"
    assert "Authorization" not in token_headers
    assert reg.asked[-1][1]["Authorization"] == "Bearer t0ken"
    assert arch.DOCKER_LIST in reg.asked[-1][1]["Accept"] and arch.OCI_INDEX in reg.asked[-1][1]["Accept"]


def test_a_docker_hub_list_with_no_arm64_is_refused():
    url = f"https://registry-1.docker.io/v2/bkimminich/juice-shop/manifests/{JUICE_12}"
    reg = Registry({url: raw("juice-shop-v12.0.0.docker-list.json")},
                   HUB_CHALLENGE.replace("library/alpine", "bkimminich/juice-shop"))
    result = arch.inspect(f"bkimminich/juice-shop:v12.0.0@{JUICE_12}", arch.Client(reg))
    assert "linux/arm64" in result.problem and "bkimminich/juice-shop:v12.0.0" in result.problem


def test_a_single_platform_image_is_refused_naming_its_one_platform():
    base = "https://registry-1.docker.io/v2/bkimminich/juice-shop"
    reg = Registry({f"{base}/manifests/{JUICE_10}": raw("juice-shop-v10.0.0.docker-manifest.json"),
                    f"{base}/blobs/{JUICE_10_CONFIG}": raw("juice-shop-v10.0.0.config.json")},
                   HUB_CHALLENGE.replace("library/alpine", "bkimminich/juice-shop"))
    result = arch.inspect(f"bkimminich/juice-shop:v10.0.0@{JUICE_10}", arch.Client(reg))
    assert result.kind == "image"
    assert result.platforms == ["linux/amd64"]
    assert "single" in result.problem and "linux/amd64" in result.problem and "linux/arm64" in result.problem


def test_a_registry_that_needs_no_token_is_read_as_it_is():
    url = f"https://mcr.microsoft.com/v2/playwright/manifests/{PLAYWRIGHT}"
    reg = Registry({url: raw("playwright-v1.48.0-noble.docker-list.json")})
    result = arch.inspect(f"mcr.microsoft.com/playwright:v1.48.0-noble@{PLAYWRIGHT}", arch.Client(reg))
    assert result.problem == ""
    assert len(reg.asked) == 1 and "Authorization" not in reg.asked[0][1]


def test_bytes_that_do_not_hash_to_the_pinned_digest_are_refused():
    # The registry answers the pinned digest with another image's index, one that is published for both.
    url = f"https://ghcr.io/v2/zaproxy/zaproxy/manifests/{ALPINE}"
    reg = Registry({url: raw("zaproxy-2.17.0.oci-index.json")}, GHCR_CHALLENGE)
    result = arch.inspect(f"ghcr.io/zaproxy/zaproxy:2.17.0@{ALPINE}", arch.Client(reg))
    assert "does not hash to" in result.problem


def test_a_token_realm_that_is_not_https_is_refused_and_never_asked():
    url = f"https://ghcr.io/v2/zaproxy/zaproxy/manifests/{ZAP}"
    reg = Registry({url: raw("zaproxy-2.17.0.oci-index.json")}, GHCR_CHALLENGE.replace("https://ghcr.io", "http://ghcr.io"))
    result = arch.inspect(f"ghcr.io/zaproxy/zaproxy:2.17.0@{ZAP}", arch.Client(reg))
    assert "https" in result.problem
    assert [u for u, _ in reg.asked] == [url]


def test_a_manifest_the_registry_does_not_have_is_refused():
    reg = Registry({}, GHCR_CHALLENGE)
    result = arch.inspect(f"ghcr.io/zaproxy/zaproxy:2.17.0@{ZAP}", arch.Client(reg))
    assert "404" in result.problem


def test_a_registry_that_cannot_be_reached_is_refused():
    def down(url, headers):
        raise OSError("connection refused")
    result = arch.inspect(f"ghcr.io/zaproxy/zaproxy:2.17.0@{ZAP}", arch.Client(down))
    assert "connection refused" in result.problem


def test_an_image_with_no_digest_is_refused_without_asking_the_registry():
    def never(url, headers):
        raise AssertionError("no request is made for an image with no digest")
    result = arch.inspect("ghcr.io/zaproxy/zaproxy:2.17.0", arch.Client(never))
    assert "digest" in result.problem



class Limited:
    """A registry that answers 429 to its first `times` requests, as Docker Hub does past its pull rate limit, and
    then serves `then`."""

    def __init__(self, times, then):
        self.times, self.then, self.asked = times, then, 0

    def __call__(self, url, headers):
        self.asked += 1
        if self.asked <= self.times:
            return 429, {"retry-after": "60"}, b'{"errors":[{"code":"TOOMANYREQUESTS"}]}'
        return self.then(url, headers)


def test_a_rate_limited_registry_is_asked_once_more_after_60_seconds():
    url = f"https://ghcr.io/v2/zaproxy/zaproxy/manifests/{ZAP}"
    reg = Limited(1, Registry({url: raw("zaproxy-2.17.0.oci-index.json")}))
    slept = []
    result = arch.inspect(f"ghcr.io/zaproxy/zaproxy:2.17.0@{ZAP}", arch.Client(reg, sleep=slept.append))
    assert result.problem == ""
    assert slept == [60]
    assert reg.asked == 2


def test_a_registry_still_rate_limited_after_the_one_retry_is_refused_naming_the_limit():
    hub = HUB_CHALLENGE.replace("library/alpine", "bkimminich/juice-shop")
    url = f"https://registry-1.docker.io/v2/bkimminich/juice-shop/manifests/{JUICE_12}"
    reg = Limited(2, Registry({url: raw("juice-shop-v12.0.0.docker-list.json")}, hub))
    slept = []
    result = arch.inspect(f"bkimminich/juice-shop:v12.0.0@{JUICE_12}", arch.Client(reg, sleep=slept.append))
    assert "Docker Hub pull rate limit (HTTP 429)" in result.problem
    assert "retried once after 60 seconds, still limited" in result.problem
    assert slept == [60]
    assert reg.asked == 2


def test_the_retry_waits_60_seconds_by_default():
    assert arch.RETRY_SECONDS == 60


# The run over every pin, and where the list of images comes from.

def test_the_run_exits_1_naming_each_refused_image_and_0_when_every_image_has_both(capsys):
    hub = HUB_CHALLENGE.replace("library/alpine", "bkimminich/juice-shop")
    juice = "https://registry-1.docker.io/v2/bkimminich/juice-shop/manifests/"
    zap = f"https://ghcr.io/v2/zaproxy/zaproxy/manifests/{ZAP}"
    refs = [f"ghcr.io/zaproxy/zaproxy:2.17.0@{ZAP}", f"bkimminich/juice-shop:v12.0.0@{JUICE_12}"]

    def served(url, headers):
        if url.startswith("https://ghcr.io"):
            return Registry({zap: raw("zaproxy-2.17.0.oci-index.json")}, GHCR_CHALLENGE)(url, headers)
        return Registry({juice + JUICE_12: raw("juice-shop-v12.0.0.docker-list.json")}, hub)(url, headers)

    assert arch.run(refs, arch.Client(served)) == 1
    err = capsys.readouterr().err
    assert "bkimminich/juice-shop:v12.0.0" in err and "zaproxy" not in err
    assert arch.run(refs[:1], arch.Client(served)) == 0


def test_the_images_checked_are_every_image_scripts_pins_finds_in_the_repository():
    targets = arch.targets(REPO)
    zap_from = next(line.split()[1] for line in (REPO / "containers/zap" / "Dockerfile").read_text().splitlines()
                    if line.startswith("FROM "))
    assert zap_from in targets
    assert len(targets) == len(set(targets))
    assert all("@sha256:" in t for t in targets)


def test_the_recorded_fixtures_match_their_readme():
    readme = (FIXTURE / "README.txt").read_text()
    for name in sorted(p.name for p in FIXTURE.glob("*.json")):
        assert name in readme
    for name in ("zaproxy-2.17.0.oci-index.json", "alpine-3.24.3.oci-index.json"):
        assert "sha256:" + hashlib.sha256(raw(name)).hexdigest() in readme


def pin_sources():
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "image-arch.yml").read_text())
    step = next(s for s in workflow["jobs"]["check"]["steps"]
                if "scripts/check_images_arch.py" in str(s.get("run", "")))
    return step["env"]["PIN_SOURCES"].split()


def test_the_image_arch_workflow_names_every_file_scripts_pins_reads_a_pin_from():
    # A branch that changes a file matching one of these patterns gets a run of image-arch.yml by hand. They are read
    # as shell case patterns, where `*` crosses folders, as it does in fnmatch.
    globs = pin_sources()
    sources = {p.file for p in pins.discover(REPO)} | {"scripts/pins.py", "scripts/tracked.py", "scripts/check_images_arch.py"}
    for name in sorted(sources):
        assert any(fnmatch.fnmatchcase(name, g) for g in globs), name
    # The kinds of file scripts/pins.py reads, in names it would read them from that no pin uses today.
    for name in ("Dockerfile", "a/b/Dockerfile.dev", "x/tool.Containerfile", "Containerfile", "ops/docker-compose.dev.yml",
                 "compose.yaml", "lab/compose.override.yaml", "profiles/web/new.yaml", ".github/workflows/new.yaml", "sandbox/vm/new.sh", "sandbox/vm/new.yaml"):
        assert any(fnmatch.fnmatchcase(name, g) for g in globs), name
    for name in ("src/knight/cli.py", "docs/runtime.md", "catalog/tools.yaml", "README.md"):
        assert not any(fnmatch.fnmatchcase(name, g) for g in globs), name
