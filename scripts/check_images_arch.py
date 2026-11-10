"""Check that every image the repository pins is published for both linux/amd64 and linux/arm64.

Knight builds each tool image on the machine that runs it, from a folder whose Dockerfile pins its base by digest, and
the lab runs the images its compose file pins. An image pinned for one chip only cannot run on the other, so a Linux
host on a 64-bit Arm chip, or a container on an Apple Silicon or Windows on Arm host, would fail at the first call.

The images are the ones scripts/pins.py finds (pins.discover): every Dockerfile and Containerfile base, every compose
service image and every workflow container, one row for each distinct reference. For each one the manifest at its
pinned digest is read from its registry over the registry's HTTP interface (the Docker Registry HTTP API V2), and
the bytes must hash to that digest. A Docker manifest list or an Open Container Initiative (OCI) image index names
the platforms it is published for; attestation entries, whose platform is unknown/unknown, are not platforms. A
single image manifest is one platform, read from its configuration blob. An image is refused unless its platforms
cover linux/amd64 and linux/arm64, any variant of either, and so is one with no digest, one whose manifest cannot be
read, and one whose bytes do not hash to its digest.

A registry that answers 401 with a Bearer challenge is asked for an anonymous pull token at the realm it names, which
must be an https address; Docker Hub (docker.io, reached at registry-1.docker.io) and the GitHub Container Registry
(ghcr.io) both work that way, and one such as mcr.microsoft.com answers with no token. No credential is ever sent, so
Docker Hub's pull rate limit for anonymous reads applies: a request answered 429 is made once more after 60 seconds,
and the image is refused, naming the limit, when the second answer is 429 too.

python scripts/check_images_arch.py           prints each image's platforms, and exits 1 naming each image refused
python scripts/check_images_arch.py --json    the same as JavaScript Object Notation (JSON)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import pins  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
# The platforms every image must be published for, as os/architecture; a variant of either counts.
REQUIRED = ("linux/amd64", "linux/arm64")
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
INDEX_TYPES = (DOCKER_LIST, OCI_INDEX)
IMAGE_TYPES = (DOCKER_MANIFEST, OCI_MANIFEST)
ACCEPT = ", ".join(INDEX_TYPES + IMAGE_TYPES)
# Registries whose name in a reference is not the host that serves them.
REGISTRY_HOSTS = {"docker.io": "registry-1.docker.io"}
# The annotation BuildKit puts on an attestation entry of an index; its platform is unknown/unknown.
REFERENCE_TYPE = "vnd.docker.reference.type"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
CHALLENGE_PARAM = re.compile(r'(\w+)="([^"]*)"')
# A manifest, a configuration blob or a token is a few kilobytes; anything past this is refused unread.
MAX_BYTES = 4 * 1024 * 1024
TIMEOUT = 30
# A registry past its rate limit answers 429. The check waits this long and asks once more, then fails closed.
RETRY_SECONDS = 60
# The name each rate limit goes by, by the host that answers 429; any other host's is named after the host.
RATE_LIMITS = {"registry-1.docker.io": "Docker Hub pull rate limit", "auth.docker.io": "Docker Hub pull rate limit"}

# A fetch takes a URL and the request headers, and gives the status, the response headers with lower-case names, and
# the body. The default is `http_fetch`; the tests pass a stand-in registry.
Response = tuple[int, dict[str, str], bytes]
Fetch = Callable[[str, dict[str, str]], Response]


class ManifestError(Exception):
    """A manifest, a challenge or a registry's answer that the check cannot read as one."""


# What a manifest says, with no network.

def kind(doc: Any, content_type: str = "") -> str:
    """"index" for a Docker manifest list or an OCI image index, "image" for a single image manifest. The media type is
    the document's own field, or the response's content type when the document has none, as an OCI index may not."""
    if not isinstance(doc, dict):
        raise ManifestError("the manifest is not a JSON object")
    media = doc.get("mediaType") or content_type.split(";", 1)[0].strip()
    if doc.get("schemaVersion") != 2:
        raise ManifestError(f"the manifest has schemaVersion {doc.get('schemaVersion')!r}; only version 2 names its platforms")
    if media in INDEX_TYPES and isinstance(doc.get("manifests"), list):
        return "index"
    if media in IMAGE_TYPES and isinstance(doc.get("config"), dict):
        return "image"
    raise ManifestError(f"the manifest's media type {media or 'is missing, and'} is neither a manifest list, an image index nor an image manifest")


def _platform(p: Any) -> str:
    if not isinstance(p, dict) or not isinstance(p.get("os"), str) or not isinstance(p.get("architecture"), str):
        raise ManifestError("a platform names no os and architecture")
    name = f"{p['os']}/{p['architecture']}"
    variant = p.get("variant")
    return f"{name}/{variant}" if isinstance(variant, str) and variant else name


def platforms(doc: Any, content_type: str = "") -> list[str]:
    """The platforms a manifest list or image index is published for, sorted, as os/architecture[/variant].

    An attestation entry, marked by its reference type annotation or by the platform unknown/unknown, is left out."""
    if kind(doc, content_type) != "index":
        raise ManifestError("a single image manifest names no platforms; its configuration blob holds its one platform")
    found = set()
    for entry in doc["manifests"]:
        if not isinstance(entry, dict):
            raise ManifestError("an entry of the manifest list is not a JSON object")
        if (entry.get("annotations") or {}).get(REFERENCE_TYPE) == "attestation-manifest":
            continue
        if "platform" not in entry:
            continue  # an entry with no platform, such as a nested index, publishes nothing this check can name
        name = _platform(entry["platform"])
        if name != "unknown/unknown":
            found.add(name)
    return sorted(found)


def config_platform(config: Any) -> str:
    """The one platform an image's configuration blob names."""
    return _platform(config)


def missing(found: Iterable[str]) -> list[str]:
    """The REQUIRED platforms none of `found` covers. linux/arm64/v8 covers linux/arm64; linux/arm/v7 does not."""
    have = {"/".join(p.split("/")[:2]) for p in found}
    return [r for r in REQUIRED if r not in have]


def refusal(ref: str, found: list[str]) -> str | None:
    """Why the image `ref`, published for `found`, is refused, or None when it covers every REQUIRED platform."""
    lacks = missing(found)
    if not lacks:
        return None
    return (f"{ref} is published for {', '.join(found) or 'no platform'}, and not for {' or '.join(lacks)}; "
            "pin a digest whose manifest list names both, or report the image upstream")


def check_digest(body: bytes, digest: str) -> None:
    """Raise unless `body` hashes to `digest`, so the platforms read are those of the pinned image."""
    have = "sha256:" + hashlib.sha256(body).hexdigest()
    if have != digest:
        raise ManifestError(f"the registry served bytes whose digest is {have}, so the manifest does not hash to the pinned {digest}")


def parse_challenge(header: str) -> dict[str, str]:
    """The realm, service and scope of a Bearer challenge, the header a registry sends with a 401."""
    scheme, _, rest = header.strip().partition(" ")
    if scheme.lower() != "bearer":
        raise ManifestError(f"the registry asks for {scheme or 'an unnamed'} authentication; only an anonymous Bearer token is used")
    params = dict(CHALLENGE_PARAM.findall(rest))
    if "realm" not in params:
        raise ManifestError("the registry's Bearer challenge names no realm")
    return params


def registry_host(registry: str) -> str:
    return REGISTRY_HOSTS.get(registry, registry)


# Reading a manifest from its registry.

def http_fetch(url: str, headers: dict[str, str]) -> Response:
    """One GET over https. The Authorization header is never sent on to a redirect, which a blob read takes to a store
    elsewhere."""
    if not url.startswith("https://"):
        raise ManifestError(f"{url} is not an https address")
    req = urllib.request.Request(url, method="GET")
    for k, v in headers.items():
        if k.lower() == "authorization":
            req.add_unredirected_header(k, v)
        else:
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310, the scheme is checked above
            status, got, body = resp.status, resp.headers, resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status, got, body = exc.code, exc.headers, exc.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ManifestError(f"{url} answered with more than {MAX_BYTES} bytes")
    return status, {k.lower(): v for k, v in got.items()}, body


class Client:
    """Reads from registries through `fetch`, asking for an anonymous pull token when a registry's challenge says so.

    A request answered 429 is made once more after RETRY_SECONDS, through `sleep`, and refused naming the rate limit
    when it is answered 429 again. Once a retry has met the limit, a later 429 in the same run is refused at once, so a
    run waits RETRY_SECONDS at most once past a limit that holds."""

    def __init__(self, fetch: Fetch = http_fetch, sleep: Callable[[float], object] = time.sleep) -> None:
        self.fetch = fetch
        self.sleep = sleep
        self.tokens: dict[tuple[str, str], str] = {}
        self.limited = False

    def _fetch(self, url: str, headers: dict[str, str]) -> Response:
        answer = self.fetch(url, headers)
        if answer[0] != 429:
            return answer
        host = urllib.parse.urlsplit(url).hostname or url
        limit = f"{RATE_LIMITS.get(host, f'{host} rate limit')} (HTTP 429)"
        if self.limited:
            raise ManifestError(f"{url} answered 429: the {limit}; retried once after {RETRY_SECONDS} seconds earlier"
                                " in this run, still limited")
        self.sleep(RETRY_SECONDS)
        answer = self.fetch(url, headers)
        if answer[0] == 429:
            self.limited = True
            raise ManifestError(f"{url} answered 429: the {limit}; retried once after {RETRY_SECONDS} seconds, still limited")
        return answer

    def _token(self, challenge: str, repository: str) -> str:
        params = parse_challenge(challenge)
        realm = params["realm"]
        if not realm.startswith("https://"):
            raise ManifestError(f"the registry names the token realm {realm}, which is not an https address")
        query: dict[str, str] = {k: params[k] for k in ("service", "scope") if k in params}
        query.setdefault("scope", f"repository:{repository}:pull")
        status, _, body = self._fetch(f"{realm}?{urllib.parse.urlencode(query)}", {"Accept": "application/json"})
        if status != 200:
            raise ManifestError(f"the token realm {realm} answered {status}")
        try:
            answer = json.loads(body)
        except ValueError as exc:
            raise ManifestError(f"the token realm {realm} answered with no JSON") from exc
        token = (answer.get("token") or answer.get("access_token")) if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token:
            raise ManifestError(f"the token realm {realm} gave no token")
        return token

    def get(self, registry: str, repository: str, path: str, accept: str) -> tuple[dict[str, str], bytes]:
        host = registry_host(registry)
        url = f"https://{host}/v2/{repository}/{path}"
        key = (host, repository)
        headers = {"Accept": accept}
        if key in self.tokens:
            headers["Authorization"] = f"Bearer {self.tokens[key]}"
        status, got, body = self._fetch(url, headers)
        if status == 401 and "www-authenticate" in got and key not in self.tokens:
            self.tokens[key] = self._token(got["www-authenticate"], repository)
            status, got, body = self._fetch(url, {**headers, "Authorization": f"Bearer {self.tokens[key]}"})
        if status != 200:
            raise ManifestError(f"{url} answered {status}")
        return got, body


@dataclass
class Result:
    ref: str
    kind: str = ""  # "index" or "image", once the manifest is read
    platforms: list[str] = field(default_factory=list)
    problem: str = ""  # why the image is refused; empty when it is published for every REQUIRED platform
    used_in: list[str] = field(default_factory=list)


def inspect(ref: str, client: Client) -> Result:
    """The platforms the image `ref` is published for at its pinned digest, and why it is refused, if it is."""
    result = Result(ref)
    registry, repository, _, digest = pins.parse_image(ref)
    if "$" in ref or not DIGEST.match(digest):
        result.problem = f"{ref} is not pinned by a sha256 digest, so no manifest names what it runs (scripts/pins.py --check)"
        return result
    try:
        got, body = client.get(registry, repository, f"manifests/{digest}", ACCEPT)
        check_digest(body, digest)
        try:
            doc = json.loads(body)
        except ValueError as exc:
            raise ManifestError("the manifest is not JSON") from exc
        content_type = got.get("content-type", "")
        result.kind = kind(doc, content_type)
        if result.kind == "index":
            result.platforms = platforms(doc, content_type)
            result.problem = refusal(ref, result.platforms) or ""
            return result
        try:
            _, blob = client.get(registry, repository, f"blobs/{doc['config']['digest']}", "application/json")
            one = config_platform(json.loads(blob))
            result.platforms = [one]
        except (ManifestError, OSError, ValueError, KeyError, TypeError) as exc:
            one = f"a platform the configuration blob does not give ({exc})"
        lacks = " or ".join(missing(result.platforms))
        result.problem = (f"{ref} is a single image manifest, published for {one} alone, and not for {lacks}; "
                          "pin the digest of its manifest list, if it has one for both")
    except (ManifestError, OSError) as exc:
        result.problem = f"{ref}: cannot read its manifest: {exc}"
    return result


def targets(root: Path = ROOT) -> list[str]:
    """Every distinct image reference scripts/pins.py finds in the repository, in the order it finds them."""
    return [p.ref for p in pins.grouped(pins.discover(root)) if p.kind == "image"]


def run(refs: list[str], client: Client, *, as_json: bool = False, used_in: dict[str, list[str]] | None = None) -> int:
    """Check each image, print what each is published for, and return 1 when any is refused, naming each on stderr."""
    results = []
    for ref in refs:
        r = inspect(ref, client)
        r.used_in = list((used_in or {}).get(ref, []))
        results.append(r)
    if as_json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for r in results:
            state = "refused" if r.problem else "both"
            print(f"{state:8} {r.kind or '-':6} {r.ref}  {', '.join(r.platforms) or '-'}")
    for r in results:
        if r.problem:
            print(f"error: {r.problem}", file=sys.stderr)
    return 1 if any(r.problem for r in results) else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    found = [p for p in pins.grouped(pins.discover(args.root.resolve())) if p.kind == "image"]
    if not found:
        print("error: scripts/pins.py found no pinned image, so nothing was checked", file=sys.stderr)
        return 1
    return run([p.ref for p in found], Client(), as_json=args.json, used_in={p.ref: p.used_in for p in found})


if __name__ == "__main__":
    sys.exit(main())
