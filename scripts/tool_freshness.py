"""Tool freshness: how far each pin is behind upstream, and what known bugs it carries.

The daily workflow (.github/workflows/tool-freshness.yml) runs this in two
jobs, so the job that reads registries and runs the scanner holds no write
token, and in two steps inside the first job, so the step that builds images
and runs the scanner holds no token at all:

python scripts/tool_freshness.py lookups --out freshness
    Finds every pin (scripts/pins.py) and asks each registry or GitHub for
    newer stable releases, and each Alpine package index, for x86_64 and
    aarch64, whether it still serves every package revision an apk add pins.
    Ghidra and LIEF, which a tool.lock pins, are looked up in their makers'
    own release lists, with the day a new release is old enough to take.
    Writes freshness/lookups.json.

python scripts/tool_freshness.py scan --grype ./grype --out freshness
    Builds each folder with a Dockerfile and scans the image it builds, and
    each pinned image that runs as it is, with Grype for Critical and High
    vulnerabilities that have a fix. A base image is not scanned on its own:
    the image built from it is what runs. A folder that holds a tool.lock is
    staged first (src/knight/supply.py stage): a temporary copy with each
    artifact its lock names fetched from the official source and kept only
    once it verifies against the pinned trust root. Only ZAP, the Scrapling
    crawler, Playwright, garak, Snyk Agent Scan, PyRIT, invoke-atomic, smugglex, jwt_tool
    and the relay (supply.NO_IDENTITY_EXEMPT, the list knight tools install takes them
    under) build with no pinned signer identity, from the checkout folder,
    once their lock agrees with its pins. A folder whose
    artifacts do not verify, or whose tool pins no identity and is not on that
    list, is not built; its row and the errors say the fetch was refused, and
    the run fails. A proposed tool whose install Knight's maintainer has not agreed to is
    not built either; its row says not scanned and why, and the run does not
    fail for it. Writes freshness/report.json and
    freshness/issue.md, and nothing in the Knight home. A folder whose
    platform file names another platform than this runner's is left to
    that platform's run.

python scripts/tool_freshness.py scan --platform linux/arm64 --grype ./grype --out freshness-arm64
    On a runner of that platform: builds and scans only the folders whose
    platform file names it (lab/re/toolchain, whose six hashes were shown on
    arm64 alone). The issue step joins its rows to the report above; a row it
    gives no result for, the job failed or its report is missing reads
    `NOT SCANNED`, never clean, and fails the run.

python scripts/tool_freshness.py check --grype ./grype --out freshness
    Both of the above in one go, for a local run. Without --grype nothing is
    scanned, and the report says so as an error.

python scripts/tool_freshness.py issue --report freshness/report.json --arm64-report freshness-arm64/report.json
    Joins the linux/arm64 run's rows to the report (CHECK_ARM64_RESULT names
    how that job ended), then opens, updates or closes the one issue titled "Tool freshness" with the gh
    command line. Needs GH_TOKEN with issues: write, and GH_REPO. A missing or
    malformed report, or CHECK_RESULT other than success (a failed, timed out
    or cancelled check job), becomes a comment on that issue naming RUN_URL,
    reopening or opening it if needed, and the run fails. A pinned Alpine
    revision an index no longer serves fails the run too, with one line in
    the log, printed before the issue is touched, for each place and
    architecture:
    stale apk pin: <package> pinned <revision>, Alpine <branch> <arch> index
    holds <its version>, <file>:<line>.

The issue closes only when every pin is current, no scanned image but a
frozen one has a fixable Critical or High, nothing is unpinned, and every
check ran. A frozen image (FROZEN) is built and scanned like every other, and
what is found in it is printed each day under Frozen, in the log, in the
issue and in the comment that closes it, and keeps no issue open. Anything
that could not be checked is an error: it is listed, it is said in a comment
on the issue (reopened or opened if needed, so a closed issue never reads as
clean), and the run fails. The scan step has a time budget; a row it cannot
start in time is an error too.

Open Policy Agent (OPA) is the gate engine and is kept out of auto-update.
When the OPA release src/knight/opa.py pins is older than the latest release
the lookup found, the issue body opens with a heading that names both versions
and says the bump is a pull request opened by hand.

"Newer" means a tag of the same shape as the pin: same prefix, same suffix,
same number of version parts, so 3.12-slim-trixie is compared with
3.14-slim-trixie and never with a release candidate or another variant. A pin
with no version to compare is an error. Days behind count from the earliest
date among the newer releases that is on or after the pin's own date, so a
patch on a maintained older branch is not charged for newer minors that came
out before it; with no date for the pin, the count is unknown. When upstream
rebuilds a tag in place, only the newest build's date can be seen, so for
images the count is a lower bound.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Knight's own source, for the verified fetch a locked folder is staged through. Only the scan imports it.
SRC = Path(__file__).resolve().parent.parent / "src"
TITLE = "Tool freshness"
SEVERITIES = ("Critical", "High")
PLATFORM = ("linux", "amd64")
INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)
MANIFEST_TYPES = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
ACCEPT = ", ".join(INDEX_TYPES + MANIFEST_TYPES)
TAG = re.compile(r"^(?P<prefix>(?:[A-Za-z]+-)?[A-Za-z]*?)(?P<num>\d+(?:\.\d+)*)(?:-r(?P<rev>\d+))?(?P<suffix>(?:-[A-Za-z][\w.-]*)?)$")
SAFE_URL = re.compile(r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~%/?#=&:+-]*)?$")
# An advisory id safe to put in link text as it is: CVE-, GHSA-, ALAS2-, ALAS2023- and the like.
ADVISORY_ID = re.compile(r"^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]+$")
FINGERPRINT = re.compile(r"^[0-9a-f]{16}$")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
KINDS = ("image", "release", "build", "apk")
MAX_ADVISORIES = 12  # per row, so the issue stays readable and under the body limit
TIMEOUT = 30
SCAN_TIMEOUT = 420  # seconds per Grype run, so one stuck pull is one failed row and not the whole job
BUILD_TIMEOUT = 900  # seconds per image build
# Seconds the whole scan step may take. A row starts only when its own limit still fits, so the step writes its
# report before the step and job caps in tool-freshness.yml, and each row it could not reach is an error.
SCAN_BUDGET = 60 * 60
# Images whose known vulnerabilities are the point. Their freshness is still checked; a scan would only list
# the bugs they ship on purpose and keep the issue open forever.
NOT_SCANNED = {"docker.io/bkimminich/juice-shop": "deliberately vulnerable lab target"}
# The images that stay as they are, by the file that builds them, each with that file's SHA-256 and why (by the
# maintainer's word). One is built and scanned every day like every other. Its fixable flaws are printed under Frozen and count
# as no finding; whatever else is wrong with it, a scan that did not run above all, counts as before. A file with another
# sum is not the one that was frozen, so its flaws count until a person writes the new sum here.
FROZEN = {"lab/re/toolchain/Dockerfile": (
    "e873b0f02441ddfd0a417df6c101423d1110b32128ae4c1870d8267687f072b7",
    "it builds the lab's sample programs, whose recorded hashes move with any package in it; it runs with no network, on a "
    "person's own machine and in no job")}
# A build folder that builds on one platform alone names it in a file of its own, PLATFORM_FILE, one line that is one of
# PLATFORMS. The check job builds where it runs, HERE. A folder that names another
# platform is built and scanned by the run on a runner of that platform (scan --platform), and the issue joins that
# run's rows to the check job's report (join_platform). A row that run gives no result for stays unscanned, and
# completeness names it `NOT SCANNED`, never clean. A folder with no such file is built where the check job runs.
PLATFORM_FILE = "platform"
PLATFORMS = ("linux/amd64", "linux/arm64")
HERE = "/".join(PLATFORM)
BASE_NOT_SCANNED = "base image: the image built from it is scanned"
MAX_TAG_PAGES = 60
# Alpine keeps only the newest build of each package in a branch, so a pinned revision that a fix replaced is gone
# from its index, and the next build of that folder fails. Each branch's index is read for both architectures Knight
# builds on (the scans use x86_64, a Mac's knight-net aarch64), since each drops a revision on its own.
ALPINE_CDN = "https://dl-cdn.alpinelinux.org/alpine"
ALPINE_REPOSITORIES = ("main", "community")
ALPINE_ARCH = {"amd64": "x86_64", "arm64": "aarch64"}
ALPINE_ARCHES = ("x86_64", "aarch64")
RELEASE_PAGES = 3  # of 100 releases each
# Open Policy Agent (OPA) is the gate engine, so no update reaches it on its own. When the release Knight pins in
# src/knight/opa.py is older than the latest one the release lookup found, the issue opens with a heading that says
# so, and the bump is a pull request opened by hand. The version is read as text, so the issue job runs without Knight.
OPA_UPSTREAM = "open-policy-agent/opa"
OPA_SOURCE = ROOT / "src" / "knight" / "opa.py"
OPA_VERSION = re.compile(r'^VERSION = "([^"\n]*)"$', re.MULTILINE)


# --- versions ----------------------------------------------------------------


def version_key(tag: str, like: str) -> tuple[int, ...] | None:
    """The sort key of `tag` if it has the same shape as `like`, else None."""
    a, b = TAG.match(tag), TAG.match(like)
    if not a or not b:
        return None
    if (a["prefix"], a["suffix"]) != (b["prefix"], b["suffix"]) or (a["rev"] is None) != (b["rev"] is None):
        return None
    nums = a["num"].split(".")
    if len(nums) != len(b["num"].split(".")):
        return None
    return tuple(int(n) for n in nums) + ((int(a["rev"]),) if a["rev"] is not None else ())


def newer_tags(pinned: str, tags: list[str]) -> list[str]:
    """Tags of the same shape as `pinned` and higher, oldest first. A pin with no version is an error."""
    mine = version_key(pinned, pinned)
    if mine is None:
        raise ValueError(f"the pinned tag {pinned!r} has no version number, so it cannot be compared with upstream")
    keyed = [(k, t) for t in tags if (k := version_key(t, pinned)) is not None and k > mine]
    return [t for _, t in sorted(keyed)]


def behind_since(dates: Iterable[dt.date | None], pinned_on: dt.date | None) -> dt.date | None:
    """The earliest date among the newer releases that is on or after the pin's own date.

    A newer release dated before the pin was made does not count: the pin was current on its own branch
    then. Dates are compared, never version order, since a maintained branch can release after a newer one.
    When every newer release predates the pin, the pin has been behind since its own date. When the pin's
    date is unknown, so is the count."""
    if pinned_on is None:
        return None
    after = [when for when in dates if when is not None and when >= pinned_on]
    return min(after) if after else pinned_on


def days_since(when: dt.date | None, today: dt.date) -> int | None:
    return None if when is None else max((today - when).days, 0)


def parse_date(text: str | None) -> dt.date | None:
    if not text or len(text) < 10:
        return None
    try:
        day = dt.date.fromisoformat(text[:10])
    except ValueError:
        return None
    # Reproducible builds stamp the epoch, which says nothing about when the image was published.
    return day if day.year >= 2000 else None


# --- network -----------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http(url: str, headers: dict | None = None, method: str = "GET") -> tuple[int, dict, bytes]:
    """One request. Redirects are followed by hand without the Authorization header, which a blob store refuses."""
    for _ in range(5):
        req = urllib.request.Request(url, headers=headers or {}, method=method)
        try:
            with _OPENER.open(req, timeout=TIMEOUT) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            if err.code in (301, 302, 303, 307, 308) and err.headers.get("Location"):
                url = urllib.parse.urljoin(url, err.headers["Location"])
                headers = {k: v for k, v in (headers or {}).items() if k.lower() != "authorization"}
                continue
            return err.code, dict(err.headers), err.read()
    raise RuntimeError(f"too many redirects for {url}")


class Registry:
    """An anonymous client for one registry's distribution API, with its bearer token flow."""

    def __init__(self, host: str):
        self.host = "registry-1.docker.io" if host == "docker.io" else host
        self.tokens: dict[str, str] = {}

    def get(self, repo: str, path: str, accept: str = ACCEPT, method: str = "GET") -> tuple[int, dict, bytes]:
        url = path if path.startswith("https://") else f"https://{self.host}/v2/{repo}/{path}"
        headers = {"Accept": accept}
        if repo in self.tokens:
            headers["Authorization"] = f"Bearer {self.tokens[repo]}"
        status, resp_headers, body = http(url, headers, method)
        challenge = {k.lower(): v for k, v in resp_headers.items()}.get("www-authenticate", "")
        if status == 401 and challenge.lower().startswith("bearer"):
            params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
            query = {"scope": params.get("scope") or f"repository:{repo}:pull"}
            if "service" in params:
                query["service"] = params["service"]
            st, _, tok = http(f"{params['realm']}?{urllib.parse.urlencode(query)}")
            if st != 200:
                raise RuntimeError(f"{self.host}: token request answered {st}")
            data = json.loads(tok)
            self.tokens[repo] = data.get("token") or data.get("access_token") or ""
            headers["Authorization"] = f"Bearer {self.tokens[repo]}"
            status, resp_headers, body = http(url, headers, method)
        return status, resp_headers, body

    def tags(self, repo: str) -> list[str]:
        out: list[str] = []
        path = "tags/list?n=1000"
        for _ in range(MAX_TAG_PAGES):
            status, headers, body = self.get(repo, path, accept="application/json")
            if status != 200:
                raise RuntimeError(f"{self.host}/{repo}: tag list answered {status}")
            out += json.loads(body).get("tags") or []
            link = {k.lower(): v for k, v in headers.items()}.get("link", "")
            m = re.search(r"<([^>]+)>;\s*rel=\"?next\"?", link)
            if not m:
                return out
            nxt = m.group(1)
            path = nxt if nxt.startswith("https://") else f"https://{self.host}{nxt}"
        # A partial list could miss the newest tags and read as current.
        raise RuntimeError(f"{self.host}/{repo}: the tag list runs past {MAX_TAG_PAGES} pages")

    def manifest(self, repo: str, ref: str) -> tuple[str, dict]:
        status, headers, body = self.get(repo, f"manifests/{ref}")
        if status != 200:
            raise RuntimeError(f"{self.host}/{repo}: manifest {ref} answered {status}")
        digest = {k.lower(): v for k, v in headers.items()}.get("docker-content-digest") or "sha256:" + hashlib.sha256(body).hexdigest()
        return digest, json.loads(body)

    def created(self, repo: str, ref: str) -> dt.date | None:
        """When the linux/amd64 image behind `ref` was built, from its config."""
        _, doc = self.manifest(repo, ref)
        if doc.get("mediaType") in INDEX_TYPES or "manifests" in doc:
            child = next((m for m in doc.get("manifests", [])
                          if (m.get("platform") or {}).get("os") == PLATFORM[0]
                          and (m.get("platform") or {}).get("architecture") == PLATFORM[1]), None)
            if child is None:
                return None
            _, doc = self.manifest(repo, child["digest"])
        config = (doc.get("config") or {}).get("digest")
        if not config:
            return None
        status, _, body = self.get(repo, f"blobs/{config}", accept="application/json")
        if status != 200:
            return None
        return parse_date(json.loads(body).get("created"))

    def same_image(self, repo: str, tag: str, pinned: str) -> tuple[bool, str]:
        """Whether `tag` still points at the pinned digest (or at an index that holds it), and its digest now."""
        digest, doc = self.manifest(repo, tag)
        if digest == pinned:
            return True, digest
        return pinned in {m.get("digest") for m in doc.get("manifests", [])}, digest


def github(path: str) -> list | dict:
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    status, _, body = http(f"https://api.github.com/{path}", headers)
    if status != 200:
        raise RuntimeError(f"GitHub {path} answered {status}")
    return json.loads(body)


# --- checks ------------------------------------------------------------------


def check_image(pin, registries: dict[str, Registry], today: dt.date) -> dict:
    reg = registries[pin.registry] if pin.registry in registries else registries.setdefault(pin.registry, Registry(pin.registry))
    same, now = reg.same_image(pin.repository, pin.tag, pin.digest)
    newer = newer_tags(pin.tag, reg.tags(pin.repository))
    row = {"latest": newer[-1] if newer else pin.tag, "rebuilt": not same, "newer": len(newer), "days_behind": 0}
    pinned_on = reg.created(pin.repository, pin.digest) if newer or not same else None
    starts = []
    if newer and pinned_on is not None:
        starts.append(behind_since((reg.created(pin.repository, t) for t in newer), pinned_on))
    if not same:
        row["latest"] += f" ({pin.tag} rebuilt)" if newer else " (rebuilt)"
        if pinned_on is not None:
            starts.append(behind_since([reg.created(pin.repository, now)], pinned_on))
    if newer or not same:
        known = [d for d in starts if d is not None]
        row["days_behind"] = days_since(min(known), today) if known else None
    row["behind"] = bool(newer) or not same
    return row


def apk_index(branch: str, arch: str = ALPINE_ARCH[PLATFORM[1]]) -> dict[str, str]:
    """Each package the branch's main and community indexes serve for `arch`, with the one version they hold."""
    out: dict[str, str] = {}
    for repo in ALPINE_REPOSITORIES:
        url = f"{ALPINE_CDN}/{branch}/{repo}/{arch}/APKINDEX.tar.gz"
        status, _, body = http(url)
        if status != 200:
            raise RuntimeError(f"{url} answered {status}")
        # The file is a signature archive and the index archive, one gzip stream after the other. Only the index
        # member is read, into memory; nothing is written to disk.
        try:
            with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
                member = tar.extractfile("APKINDEX")
                text = member.read().decode("utf-8") if member else ""
        except (tarfile.TarError, KeyError, OSError, EOFError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"{url} is not an Alpine package index: {exc}") from exc
        for record in text.split("\n\n"):
            fields = dict(line.split(":", 1) for line in record.splitlines() if ":" in line)
            if fields.get("P") and fields.get("V"):
                out[fields["P"]] = fields["V"]
        if not text.strip():
            raise RuntimeError(f"{url} holds no APKINDEX")
    return out


def check_apk(pin, indexes: dict[tuple[str, str], dict[str, str] | Exception]) -> dict:
    """Whether the branch's index still serves the pinned revision for each architecture in ALPINE_ARCHES. One fetch
    per branch and architecture, a failure included; `stale` names each architecture whose index dropped it."""
    served: dict[str, str] = {}
    for arch in ALPINE_ARCHES:
        if (pin.branch, arch) not in indexes:
            try:
                indexes[(pin.branch, arch)] = apk_index(pin.branch, arch)
            except Exception as exc:  # noqa: BLE001 - kept so every pin on that branch says the same error
                indexes[(pin.branch, arch)] = exc
        index = indexes[(pin.branch, arch)]
        if isinstance(index, Exception):
            raise index
        served[arch] = index.get(pin.package, "")
    stale = [{"arch": arch, "branch": pin.branch, "index": now} for arch, now in served.items() if now != pin.revision]
    if not stale:
        return {"latest": pin.revision, "behind": False, "stale": []}
    seen = {s["index"] for s in stale}
    if len(stale) == len(ALPINE_ARCHES) and len(seen) == 1:
        latest = seen.pop() or "not in the index"
    else:
        latest = ", ".join(f"{s['arch']} {s['index'] or 'not in the index'}" for s in stale)
    return {"latest": f"{latest} ({pin.revision} dropped)", "behind": True, "stale": stale}


def stable_releases(upstream: str) -> dict[str, dict]:
    """The stable releases of one GitHub repository's public list by their tag, newest first, RELEASE_PAGES pages at most."""
    releases: list = []
    for page in range(1, RELEASE_PAGES + 1):
        batch = github(f"repos/{upstream}/releases?per_page=100&page={page}")
        if not isinstance(batch, list):
            raise RuntimeError(f"GitHub releases of {upstream} did not come back as a list")
        releases += batch
        if len(batch) < 100:
            break
    return {str(r["tag_name"]): r for r in releases
            if isinstance(r, dict) and r.get("tag_name") and not r.get("draft") and not r.get("prerelease")}


def _numbers(version: str) -> tuple[int, ...]:
    """A version's numbers with the zeros at its end left out, so 12.2 and 12.2.0 are one and 12.2.1 is newer than both."""
    found = [int(n) for n in version.split(".")]
    while found and found[-1] == 0:
        found.pop()
    return tuple(found)


def check_listed(pin, today: dt.date) -> dict:
    """What the maker's own release list says of a tool whose tool lock pins it (pins.RELEASE_LISTS): the newest release above
    ours, the day it was published, and the day it is old enough to take, `pin.wait` days later, as an install counts them.
    The row's words change on that day, so the issue does. Ghidra's versions have two numbers or three, so they are compared
    as numbers and not by shape. A list that lacks our own release, gives no day, or since ours names a release in another
    form is an error: a maker who renames the tags would otherwise read as one who published nothing."""
    form = re.compile(re.escape(pin.release_tag).replace(re.escape("{}"), r"(\d+(?:\.\d+)*)"))
    read: dict[str, dt.date | None] = {}
    unread: list[tuple[str, dt.date | None]] = []
    for tag, release in stable_releases(pin.upstream).items():
        found, day = form.fullmatch(tag), parse_date(release.get("published_at"))
        if found:
            read[found[1]] = day
        else:
            unread.append((tag, day))
    if pin.version not in read:
        raise RuntimeError(f"{pin.version} is not among the {len(read)} newest stable releases of {pin.upstream}, so it cannot be compared")
    newer = sorted((v for v in read if _numbers(v) > _numbers(pin.version)), key=_numbers)
    days: dict[str, dt.date] = {}
    for version in (pin.version, *newer):
        day = read[version]
        if day is None:
            raise RuntimeError(f"the release list of {pin.upstream} gives no day for {version}, so its age cannot be told")
        days[version] = day
    if any(day is None or day >= days[pin.version] for _, day in unread):
        raise RuntimeError(f"the release list of {pin.upstream} names a release this check cannot read, so a newer one could be missed")
    if not newer:
        return {"latest": pin.version, "rebuilt": False, "newer": 0, "days_behind": 0, "behind": False}
    ready = {version: days[version] + dt.timedelta(days=pin.wait) for version in newer}
    last, old = newer[-1], [version for version in newer if ready[version] <= today]
    said = f"old enough {'since' if ready[last] <= today else 'from'} {ready[last]}"
    if old and old[-1] != last:
        said += f"; {old[-1]} is old enough now"
    return {"latest": f"{last} (published {days[last]}, {said})", "rebuilt": False, "newer": len(newer),
            "days_behind": days_since(behind_since((days[v] for v in newer), days[pin.version]), today), "behind": True}


def check_release(pin, today: dt.date) -> dict:
    # Compared without a leading v, so v1.16.0 and 1.16.0 are the same scheme.
    stable = {tag.lstrip("v"): r for tag, r in stable_releases(pin.upstream).items()}
    mine = pin.version.lstrip("v")
    if mine not in stable:
        raise RuntimeError(f"{pin.version} is not among the {len(stable)} newest stable releases of {pin.upstream}, "
                           "so it cannot be compared")
    newer = newer_tags(mine, list(stable))
    row = {"latest": newer[-1] if newer else pin.version, "rebuilt": False, "newer": len(newer), "days_behind": 0}
    if newer:
        pinned_on = parse_date(stable[mine].get("published_at"))
        start = behind_since((parse_date(stable[t].get("published_at")) for t in newer), pinned_on)
        row["days_behind"] = days_since(start, today)
    row["behind"] = bool(newer)
    return row


def advisory_url(vuln: dict) -> str:
    vid = str(vuln.get("id") or "")
    src = str(vuln.get("dataSource") or "")
    if src.startswith("https://"):
        return src
    if vid.startswith("GHSA-"):
        return f"https://github.com/advisories/{vid}"
    if vid.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{vid}"
    return ""


def _no_token_env() -> dict:
    # The step that runs the scans holds no token; dropping any that is set is only a second guard.
    return {k: v for k, v in os.environ.items() if "TOKEN" not in k.upper()}


# Knight's own Grype config, written whole for every Grype run and named on its command line with -c, so no config file
# Grype would find by itself (in its working folder, its HOME or its XDG config folder) decides what a scan reports.
# An ignore list, if one is ever wanted, goes here and is reviewed like code. The database lives in the scanner home's
# db folder, and Grype's own age refusal is off: Knight judges the database's age from the record
# (src/knight/images.py stale_reason), so a machine kept offline still scans and its record says how old it is. The
# key names are from Grype's documentation; the acceptance run on the pinned binary checks them.
GRYPE_CONFIG = """check-for-app-update: false
only-fixed: true
ignore: []
db:
  cache-dir: {db}
  auto-update: true
  require-update-check: false
  validate-age: false
"""


# Grype's environment is built from nothing (grype_env): a fixed PATH, and HOME, the XDG folders and TMPDIR inside the
# run's own folder. These are the only names it takes from the caller, each when set. A proxy name lets the database
# download and its update check out on a network that only goes out through a proxy; through TLS it can make that
# download fail, and the scan then runs on the cached database, whose date the record names. A certificate name lets a
# network that inspects TLS reach the database listing, so a caller who sets one chooses which certificate authority
# vouches for the database download, and with it the database (docs/engineering/known-gaps.md).
GRYPE_PASSED = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE",
                "SSL_CERT_DIR")
# Passed only for a docker: target, which the daily scan builds and scans by tag: they name the daemon that holds it.
# knight tools scan hands Grype an archive Knight's own daemon saved (src/knight/imagescan.py), so it gets none of them.
GRYPE_DOCKER = ("DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")
# Grype is one static binary that reads docker-archive: and registry: sources itself; the fixed PATH only decides
# which Docker credential helper it could find, and with HOME moved no Docker config names one.
GRYPE_PATH = "/usr/bin:/bin"


def grype_env(run: Path, target: str) -> dict[str, str]:
    """Grype's whole environment for one run in the folder `run`, built from GRYPE_PATH, the folders under `run`, and
    the caller's value of each GRYPE_PASSED name (and GRYPE_DOCKER name, for a docker: target) that is set. Nothing
    else of the caller's reaches it: no GRYPE_ or SYFT_ setting, no GODEBUG, no loader variable, no token."""
    own = run / "home"
    env = {"PATH": GRYPE_PATH, "HOME": str(own), "XDG_CONFIG_HOME": str(own / ".config"),
           "XDG_CACHE_HOME": str(own / ".cache"), "XDG_DATA_HOME": str(own / ".local" / "share"),
           "XDG_STATE_HOME": str(own / ".local" / "state"), "TMPDIR": str(run / "tmp")}
    passed = GRYPE_PASSED + (GRYPE_DOCKER if target.startswith("docker:") else ())
    return env | {name: os.environ[name] for name in passed if name in os.environ}


def grype_config(db: Path) -> str:
    """GRYPE_CONFIG for the database folder `db`, quoted as a YAML string."""
    return GRYPE_CONFIG.format(db=json.dumps(str(db)))


@contextlib.contextmanager
def scanner_home(home: Path | None) -> Iterator[Path]:
    """`home`, made owner-only when it is missing, or with None a temporary one that lasts as long as the block.

    The home keeps one thing from run to run: Grype's database, in its db folder. Everything else a run sees is made
    fresh for that run (_grype_run)."""
    if home is not None:
        home = Path(home)
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        yield home
        return
    with tempfile.TemporaryDirectory(prefix="knight-grype-") as tmp:
        yield Path(tmp)


def _grype_run(grype: str, args: list[str], *, home: Path, timeout: int) -> subprocess.CompletedProcess:
    """Run Grype once in a folder made for this run alone, with the environment grype_env builds: an empty working
    folder, a HOME and XDG folders with nothing in them, its own TMPDIR, and Knight's config, written whole, owner-only and with no link followed, named with -c
    right after the target or subcommand. The run folder is new, so each folder in it is empty by proof: a mkdir or
    the config's exclusive create that finds something already there raises OSError, and Grype never starts."""
    db = home / "db"
    db.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="run-", dir=home) as made:
        run = Path(made)
        work, own, tmp = run / "work", run / "home", run / "tmp"
        for folder in (work, own, tmp):
            folder.mkdir(mode=0o700)
        config = run / "config.yaml"
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(grype_config(db))
        cmd = [grype, *args[:1], "-c", str(config), *args[1:]]
        return subprocess.run(cmd, capture_output=True, text=True, env=grype_env(run, args[0]), timeout=timeout, cwd=work,
                              check=False)


def grype_scan(target: str, grype: str, *, home: Path | None = None) -> list[dict]:
    """Critical and High matches with a fix in one image, one entry per vulnerability id."""
    args = [target, "--only-fixed", "-o", "json", "-q"]
    if target.startswith("registry:"):
        args[1:1] = ["--platform", "/".join(PLATFORM)]
    with scanner_home(home) as at:
        run = _grype_run(grype, args, home=at, timeout=SCAN_TIMEOUT)
    if run.returncode != 0:
        raise RuntimeError(f"grype exited {run.returncode}: {run.stderr.strip()[-300:]}")
    return fixable(json.loads(run.stdout))


def _grype_json(grype: str, *args: str, home: Path) -> dict:
    run = _grype_run(grype, [*args, "-o", "json"], home=home, timeout=TIMEOUT)
    if run.returncode != 0:
        raise RuntimeError(f"grype {' '.join(args)} exited {run.returncode}: {run.stderr.strip()[-300:]}")
    out = json.loads(run.stdout)
    if not isinstance(out, dict):
        raise ValueError(f"grype {' '.join(args)} did not answer with a JSON object")
    return out


def local_record(target: str, image_id: str, grype: str, now: dt.datetime | None = None, *,
                 home: Path | None = None) -> dict:
    """What `knight tools scan` keeps for one image: its id, when it was scanned, the Grype version and the date of
    the vulnerability database it used, and the same fixable Critical and High rows the daily scan reports.

    A database date Grype does not give, or a `db status` that fails, leaves `db_built` None: the findings are kept,
    never dropped, and Knight reads the record as "database age unknown", stale until a rescan (images.stale_reason).
    """
    when = now or dt.datetime.now(dt.UTC)
    with scanner_home(home) as at:
        findings = grype_scan(target, grype, home=at)
        version = _grype_json(grype, "version", home=at).get("version")
        if not isinstance(version, str) or not version:
            raise ValueError("grype version named no version")
        try:
            built = _grype_json(grype, "db", "status", home=at).get("built")
        except (RuntimeError, ValueError):
            built = None
    if not isinstance(built, str) or not built:
        built = None
    return {"image_id": image_id, "scanned": when.isoformat(), "grype_version": version, "db_built": built, "findings": findings}


def build_tag(folder: str, file: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", f"{folder}-{Path(file).name}".lower()).strip("-")
    return f"knight-freshness/{slug}:check"


# The tools the daily scan builds with no pinned signer identity are supply.NO_IDENTITY_EXEMPT, the list knight tools
# install takes them under: ZAP, the Scrapling crawler, Playwright, garak, Snyk Agent Scan, PyRIT, invoke-atomic, smugglex,
# jwt_tool and the relay. Each builds from its checkout folder, whose image digest (ZAP, Playwright), wheel hashes (Scrapling,
# Playwright, garak, Snyk Agent Scan, PyRIT, the relay) or file hashes on ADD --checksum lines (invoke-atomic, smugglex, jwt_tool) its
# lock pins, once the lock agrees with those pins. Any
# other tool with no identity is refused and fails the run, and a listed tool that has an identity is staged and
# verified like any other.


class FetchRefused(RuntimeError):
    """A locked folder the scan refused: its artifacts did not verify, its tool pins no identity and is not on
    supply.NO_IDENTITY_EXEMPT, or its lock disagrees with its folder's pins. It is reported and never built."""


class NotAgreed(RuntimeError):
    """A locked folder of a tool nobody may install yet: its status in the catalog and supply.PROPOSED_AGREED say so
    (supply.status_refusal). It is never built, its row says not scanned and why, and it is no error: nothing broke."""


def _supply():
    """Knight's supply module. It is imported only here, so the lookups and issue steps run without Knight."""
    if str(SRC) not in sys.path:
        sys.path.insert(0, str(SRC))
    from knight import supply  # noqa: PLC0415

    return supply


def _layout():
    """Knight's layout module, imported only here as `_supply` imports supply."""
    if str(SRC) not in sys.path:
        sys.path.insert(0, str(SRC))
    from knight import layout  # noqa: PLC0415

    return layout


def _images():
    """Knight's images module, imported only here as `_supply` imports supply."""
    if str(SRC) not in sys.path:
        sys.path.insert(0, str(SRC))
    from knight import images  # noqa: PLC0415

    return images


def build_image(folder: str, file: str, docker: str, platform: str = "") -> str:
    """Build `file` with `folder` as its context, the way CI and the lab build it. Returns the local tag.

    A folder that holds a tool.lock builds from the context supply.stage makes in a temporary folder: a copy of the
    folder with each artifact its committed lock names, fetched and verified. A tool supply.exempt names (no identity,
    on supply.NO_IDENTITY_EXEMPT) builds from the checkout folder once its lock agrees with the folder's pins, or from a
    staged copy when it takes files from elsewhere, as below. When the lock cannot be read, a tool off that list pins no
    identity, or the fetch refuses, nothing is built and FetchRefused says why. A tool the install refuses for its status
    is not built either, and NotAgreed says why.

    A folder with no tool.lock that takes files from elsewhere (images.stages: zap-active takes zap's harden.py) builds
    from a copy in a temporary folder that images.stage_wrapper fills, as Knight's own build does; any other builds
    from the checkout folder. `folder` is a path from the repository's root, as scripts/pins.py build_files gives it, and
    Knight's own modules take the folder by its short name (layout.short)."""
    tag, name = build_tag(folder, file), _layout().short(folder)
    if not ((ROOT / folder / "tool.lock").is_symlink() or (ROOT / folder / "tool.lock").exists()):
        return _build_folder(folder, file, tag, docker, platform)
    if name is None:
        raise FetchRefused(f"{folder}/tool.lock stands where no build folder does (src/knight/layout.py), so nothing is built from it")
    supply = _supply()
    try:
        entry = supply.read_lock(name, ROOT)
        row = {r.tool: r for r in supply.trust_rows(ROOT)}.get(entry["tool"])
        held = supply.status_refusal(row, ROOT) if row is not None else None
        # Quiet only for the tool the catalog builds from this folder: a lock that names another would hide the folder's own.
        owner = supply.locked_folders(ROOT).get(name) if held is not None else None
    except (supply.LockError, supply.TrustRootError) as exc:
        raise FetchRefused(str(exc)) from exc
    if held is not None and owner != row.tool:
        raise FetchRefused(f"{folder}/tool.lock names {row.tool}, and the catalog builds {owner or 'no tool'} from {folder}/")
    if held is not None:
        raise NotAgreed(held)
    if row is not None and not row.identity:
        if not supply.exempt(row):
            raise FetchRefused(f"{row.tool}: the trust row pins no identity, and {row.tool} is not one of the tools the "
                               f"daily scan builds without one ({', '.join(sorted(supply.NO_IDENTITY_EXEMPT))})")
        found = supply.pin_problems(ROOT / folder, entry, row)
        if found:
            raise FetchRefused("; ".join(found))
        return _build_folder(folder, file, tag, docker, platform)
    with tempfile.TemporaryDirectory(prefix="knight-freshness-") as work:
        try:
            context = supply.stage(name, supply.canonical_lock_bytes(entry), Path(work), root=ROOT)
        except (supply.LockError, supply.TrustRootError, supply.FetchError) as exc:
            raise FetchRefused(str(exc)) from exc
        _docker_build(docker, str(context / Path(file).relative_to(folder)), tag, str(context), platform)
    return tag


def _build_folder(folder: str, file: str, tag: str, docker: str, platform: str = "") -> str:
    """Build a folder no host fetch stages: as it is, or, when it takes files from elsewhere (images.stages), from a copy
    in a temporary folder that images.stage_wrapper fills, as Knight's own build does."""
    images, name = _images(), _layout().short(folder)
    if name is None or not images.stages(name):
        _docker_build(docker, file, tag, folder, platform)
        return tag
    with tempfile.TemporaryDirectory(prefix="knight-freshness-") as work:
        context = Path(work) / name
        try:
            shutil.copytree(ROOT / folder, context, symlinks=True)
            images.stage_wrapper(name, ROOT, context)
        except (OSError, images.ImageError) as exc:
            raise RuntimeError(f"cannot stage {folder} to build it: {exc}") from exc
        _docker_build(docker, str(context / Path(file).relative_to(folder)), tag, str(context), platform)
    return tag


def _docker_build(docker: str, file: str, tag: str, context: str, platform: str = "") -> None:
    """`docker build` of `file` in `context` under `tag`, for `platform` when a folder names one (PLATFORM_FILE)."""
    named = ["--platform", platform] if platform else []
    try:
        run = subprocess.run([docker, "build", "-q", *named, "-f", file, "-t", tag, context], capture_output=True, text=True,
                             env=_no_token_env() | {"DOCKER_BUILDKIT": "1"}, timeout=BUILD_TIMEOUT, cwd=ROOT, check=False)
    except OSError as exc:
        raise RuntimeError(f"cannot run {docker}: {exc}") from exc
    if run.returncode != 0:
        raise RuntimeError(f"{docker} build exited {run.returncode}: {run.stderr.strip()[-300:]}")


def fixable(report: dict) -> list[dict]:
    """Every Critical and High match with a fix, by id. Output that is not what Grype writes is an error, never clean."""
    if not isinstance(report, dict) or not isinstance(report.get("matches"), list):
        raise ValueError("the scanner's output has no list of matches")
    found: dict[str, dict] = {}
    order = {s: i for i, s in enumerate(SEVERITIES)}
    for m in report["matches"]:
        v = m.get("vulnerability") if isinstance(m, dict) else None
        if not isinstance(v, dict):
            raise ValueError("a scanner match has no vulnerability")
        severity = str(v.get("severity") or "").capitalize()
        if severity not in SEVERITIES:
            continue
        vid = str(v.get("id") or "") or "unnamed"
        fix = v.get("fix")
        if not isinstance(fix, dict):
            raise ValueError(f"the {severity} match {vid!r} has no fix object, so nothing can say whether it is fixable")
        if fix.get("state") != "fixed":
            continue
        a = m.get("artifact") if isinstance(m.get("artifact"), dict) else {}
        entry = found.setdefault(vid, {"id": vid, "severity": severity, "url": advisory_url(v), "packages": []})
        if order[severity] < order[entry["severity"]]:
            entry["severity"] = severity
        pkg = f"{a.get('name', '?')} {a.get('version', '')}".strip()
        if pkg not in entry["packages"]:
            entry["packages"].append(pkg)
    return sorted(found.values(), key=lambda e: (order[e["severity"]], e["id"]))


def find_pins() -> tuple[list, list, list[tuple[str, str]], list]:
    """Distinct pins, the places that are not pinned, the build files and the apk add packages, from scripts/pins.py."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import pins as pins_mod  # noqa: PLC0415  needs PyYAML, which only the check job installs

    found = pins_mod.discover() + pins_mod.lock_pins()
    return pins_mod.grouped(found), pins_mod.unpinned(found), pins_mod.build_files(), pins_mod.apk_pins()


def apk_rows(apk: list, errors: list[str]) -> list[dict]:
    """One row per Alpine branch, package and revision, with every place it is installed in used_in."""
    grouped: dict = {}  # (branch, package, revision) to the first pin and every place it is installed
    for p in apk:
        grouped.setdefault((p.branch, p.package, p.revision), (p, []))[1].append(f"{p.file}:{p.line}")
    rows, indexes = [], {}
    for pin, used_in in grouped.values():
        alpine = f"Alpine {pin.branch}" if pin.branch else "Alpine"
        row = {"name": f"{pin.package} ({alpine})", "kind": "apk", "ref": pin.ref, "pinned": pin.revision,
               "used_in": used_in, "problem": pin.problem, "latest": "", "days_behind": None, "behind": False,
               "advisories": [], "scanned": False, "not_scanned": "", "target": None, "stale": []}
        try:
            if not pin.problem:
                row.update(check_apk(pin, indexes))
        except Exception as exc:  # noqa: BLE001 - one unreadable index must not hide the other pins
            errors.append(f"{pin.ref}: upstream check failed: {exc}")
        rows.append(row)
    return rows


def build_platform(folder: str, root: Path | None = None) -> str:
    """The one platform `folder` names in its PLATFORM_FILE, or "" when it has none. ValueError, naming the file, for a
    link, a file that cannot be read, or anything but one line that is one of PLATFORMS."""
    path = (root or ROOT) / folder / PLATFORM_FILE
    if path.is_symlink():
        raise ValueError(f"{folder}/{PLATFORM_FILE} is a symbolic link; it is a file of one line, one of {', '.join(PLATFORMS)}")
    if not path.exists():
        return ""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"{folder}/{PLATFORM_FILE} cannot be read: {exc}") from exc
    if text.strip() not in PLATFORMS or text != text.strip() + "\n":
        raise ValueError(f"{folder}/{PLATFORM_FILE} names {text.strip()[:40]!r}; it is one line, one of {', '.join(PLATFORMS)}")
    return text.strip()


def build_row(folder: str, file: str, here: str) -> dict:
    """The row of one build folder for a run on platform `here`: built and scanned there unless the folder names
    another platform, whose own run builds it (a row with no target, joined later by join_platform). A platform file
    that cannot be read is the row's problem, so it is never built anywhere and never reads clean."""
    row = {"name": f"{folder} image, built here", "kind": "build", "ref": file, "pinned": "n/a", "used_in": [file],
           "problem": "", "latest": "n/a", "days_behind": None, "behind": False, "advisories": [], "scanned": False,
           "not_scanned": "", "platform": "", "target": {"build": [folder, file]}}
    try:
        named = build_platform(folder)
    except ValueError as exc:
        return row | {"problem": str(exc), "target": None}
    if named:
        row.update(platform=named, name=f"{folder} image, built on {named}")
        row["target"] = {"build": [folder, file], "platform": named} if named == here else None
    return row


def platform_rows(today: dt.date, here: str) -> dict:
    """The report of a run on a runner of platform `here`: the build folders that name it, and nothing else. Every
    other row is the check job's."""
    builds = find_pins()[2]
    rows = [r for r in (build_row(folder, file, here) for folder, file in builds) if r["platform"] == here]
    return {"checked": today.isoformat(), "rows": rows, "errors": [], "unpinned": []}


def lookups(today: dt.date) -> dict:
    """Every pin and build folder as a row, with what upstream says about each pin. No scans yet."""
    distinct, loose, builds, apk = find_pins()
    rows, errors = [], []
    registries: dict[str, Registry] = {}
    for pin in distinct:
        not_scanned = NOT_SCANNED.get(f"{pin.registry}/{pin.repository}", "")
        if pin.kind == "image" and pin.base and not not_scanned:
            not_scanned = BASE_NOT_SCANNED
        row = {"name": pin.name, "kind": pin.kind, "ref": pin.ref, "pinned": pin.version, "used_in": pin.used_in,
               "problem": pin.problem, "latest": "", "days_behind": None, "behind": False, "advisories": [],
               "scanned": False, "not_scanned": not_scanned, "target": None}
        if pin.kind == "image" and not pin.problem and not not_scanned:
            row["target"] = f"registry:{pin.registry}/{pin.repository}@{pin.digest}"
        try:
            if pin.problem:
                pass
            elif pin.kind == "image":
                row.update(check_image(pin, registries, today))
            elif pin.release_tag:
                row.update(check_listed(pin, today))
            else:
                row.update(check_release(pin, today))
        except Exception as exc:  # noqa: BLE001 - one unreachable upstream must not hide the others
            errors.append(f"{pin.ref}: upstream check failed: {exc}")
        rows.append(row)
    for folder, file in builds:
        rows.append(build_row(folder, file, HERE))
    rows += apk_rows(apk, errors)
    return {"checked": today.isoformat(), "rows": rows, "errors": errors,
            "unpinned": [f"{p.file}:{p.line}: {p.ref} is {p.problem}" for p in loose]
            + [f"{p.file}:{p.line}: apk add {p.ref} is {p.problem}" for p in apk if p.problem]}


def scan_rows(report: dict, grype: str | None, docker: str = "docker", budget: float = SCAN_BUDGET, *,
              home: Path | None = None) -> dict:
    """Build each folder and scan it, and scan each image that runs as it is. Fills `advisories` and `scanned`.

    A row starts only when its worst case still fits in `budget` seconds; each row past that is an error. Every scan
    of the run shares one scanner home (scanner_home), a temporary one when `home` is None, so the database is
    fetched once per run."""
    if not grype:
        return report  # every row that needed a scan is reported as not scanned by completeness()
    with scanner_home(home) as at:
        return _scan_rows(report, grype, docker, budget, at)


def _scan_rows(report: dict, grype: str, docker: str, budget: float, home: Path) -> dict:
    deadline = time.monotonic() + budget
    for row in report["rows"]:
        target = row.get("target")
        if not target:
            continue
        need = BUILD_TIMEOUT + SCAN_TIMEOUT if isinstance(target, dict) else SCAN_TIMEOUT
        if time.monotonic() + need > deadline:
            report["errors"].append(f"{row['ref']}: not built or scanned: the scan step's {budget / 60:g} minute "
                                    "budget would run out first")
            continue
        try:
            if isinstance(target, dict):
                try:
                    tag = build_image(*target["build"], docker, platform=target.get("platform", ""))
                except NotAgreed as exc:
                    row["not_scanned"] = f"not built: {exc}"
                    continue
                except FetchRefused as exc:
                    # Reported in the row and as an error, so the issue never closes over a folder left unbuilt.
                    row["not_scanned"] = f"fetch refused, not built: {exc}"
                    report["errors"].append(f"{row['ref']}: fetch refused, not built: {exc}")
                    continue
                except Exception as exc:  # noqa: BLE001 - a failed build is an error row, never a fallback to its base
                    report["errors"].append(f"{row['ref']}: build failed: {exc}")
                    continue
                target = f"docker:{tag}"
            row["advisories"] = grype_scan(target, grype, home=home)
            row["scanned"] = True
        except Exception as exc:  # noqa: BLE001
            report["errors"].append(f"{row['ref']}: scan failed: {exc}")
    return report


def completeness(rows: list[dict]) -> list[str]:
    """What the rows themselves say was not checked. Each one keeps the issue from closing."""
    out = [] if rows else ["no pins were found, so nothing was checked"]
    for r in rows:
        if r["problem"]:
            continue
        if r["kind"] == "build" and r.get("platform") and not r["scanned"]:
            # Whatever its not_scanned says: a folder that builds on one platform alone is scanned there or not at all.
            out.append(f"{r['ref']}: NOT SCANNED: it builds on {r['platform']} alone, and no run there scanned it")
            continue
        if r["kind"] in ("image", "release", "apk") and not r["latest"]:
            out.append(f"{r['ref']}: upstream was not checked")
        if r["kind"] in ("image", "build") and not r["scanned"] and not r["not_scanned"]:
            out.append(f"{r['ref']}: not scanned, and not on the list of images that are not scanned")
    return out


def is_frozen(row: dict) -> bool:
    """Whether `row` is an image of FROZEN, built on the one platform its folder names from the very file that was frozen."""
    if row["kind"] != "build" or row["ref"] not in FROZEN or not row.get("platform"):
        return False
    try:
        return hashlib.sha256((ROOT / row["ref"]).read_bytes()).hexdigest() == FROZEN[row["ref"]][0]
    except OSError:
        return False


def counts(row: dict) -> bool:
    """Whether `row` holds a finding, which keeps the issue open: a frozen image's flaws are none, its problem is one."""
    return bool(row["behind"] or row["problem"] or (row["advisories"] and not is_frozen(row)))


def frozen_lines(report: dict) -> list[str]:
    """One plain line per frozen image with every flaw found in it, for the log and the comment that closes the issue."""
    lines = []
    for r in filter(is_frozen, report["rows"]):
        found = ", ".join(f"{a['id']} ({a['severity']})" for a in r["advisories"]) or "none"
        lines.append(cell(f"Frozen, printed and counted as no finding: {r['ref']}: "
                          + (f"{len(r['advisories'])} fixable Critical or High: {found}" if r["scanned"] else "not scanned")))
    return lines


def finish(report: dict, out: Path) -> dict:
    report["errors"] += [e for e in completeness(report["rows"]) if e not in report["errors"]]
    report["findings"] = any(map(counts, report["rows"]))
    report["fingerprint"] = fingerprint(report)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "issue.md").write_text(render(report), encoding="utf-8")
    return report


def check(out: Path, grype: str | None, today: dt.date, docker: str = "docker", *, home: Path | None = None) -> dict:
    return finish(scan_rows(lookups(today), grype, docker, home=home), out)


def join_platform(report: dict, other: dict | None, here: str, why: str = "") -> dict:
    """The check job's vetted `report` with the rows of the run on platform `here` put in: for each build row that names
    `here`, the advisories, scanned and not_scanned of that run's row for the same file. `other` is that run's vetted
    report, or None when it gave none, with `why`, which becomes an error. A row it does not give stays unscanned, so
    completeness names it `NOT SCANNED` when the result is vetted again. The completeness lines either report already
    holds are dropped first, since they describe the rows before the join."""
    stale = set(completeness(report["rows"]))
    errors = [e for e in report["errors"] if e not in stale]
    given: dict[str, dict] = {}
    if other is None:
        errors.append(f"the {here} run gave no report: {why}")
    else:
        given = {r["ref"]: r for r in other["rows"] if r["kind"] == "build" and r.get("platform") == here}
        theirs = set(completeness(other["rows"]))
        errors += [e for e in other["errors"] if e not in theirs and e not in errors]
    rows = [r | {k: given[r["ref"]][k] for k in ("advisories", "scanned", "not_scanned")}
            if r["kind"] == "build" and r.get("platform") == here and r["ref"] in given else r for r in report["rows"]]
    return dict(report) | {"rows": rows, "errors": errors}


def arm64_report(path: Path) -> tuple[dict | None, str]:
    """The linux/arm64 run's vetted report and "", or None and why there is none: the job did not succeed
    (CHECK_ARM64_RESULT), or its report is missing or one vet refuses. Either way the check job's report still reaches
    the issue, its linux/arm64 rows `NOT SCANNED`."""
    result = os.environ.get("CHECK_ARM64_RESULT", "success")
    if result != "success":
        return None, f"the check-arm64 job ended with {result}"
    try:
        return vet(json.loads(path.read_text(encoding="utf-8"))), ""
    except (OSError, ValueError, BadReport) as exc:
        return None, str(exc)


def fingerprint(report: dict) -> str:
    """A hash of what the issue says, without the date, so an unchanged state is not rewritten every day."""
    keep = [{k: r[k] for k in ("name", "pinned", "latest", "behind", "problem")} | {"advisories": [a["id"] for a in r["advisories"]]}
            for r in report["rows"]]
    return hashlib.sha256(json.dumps([keep, report["errors"], report["unpinned"]], sort_keys=True).encode()).hexdigest()[:16]


class BadReport(Exception):
    """A report the issue job will not render."""


def _need(ok: bool, what: str) -> None:
    if not ok:
        raise BadReport(what)


def vet(report: object) -> dict:
    """Check every field of a report before any of it reaches the issue, and add what it leaves unchecked.

    The date, the fingerprint and the day counts go into the issue body as they are, so each must be exactly
    what the check job writes. Findings and the fingerprint are worked out again here, not trusted."""
    _need(isinstance(report, dict), "the report is not a JSON object")
    _need(isinstance(report.get("checked"), str) and bool(ISO_DATE.match(report["checked"])), "checked is not a YYYY-MM-DD date")
    try:
        dt.date.fromisoformat(report["checked"])
    except ValueError as exc:
        raise BadReport("checked is not a real date") from exc
    _need(isinstance(report.get("fingerprint"), str) and bool(FINGERPRINT.match(report["fingerprint"])),
          "fingerprint is not 16 hexadecimal characters")
    for key in ("rows", "errors", "unpinned"):
        _need(isinstance(report.get(key), list), f"{key} is not a list")
    _need(all(isinstance(e, str) for e in report["errors"] + report["unpinned"]), "errors and unpinned must hold text")
    for r in report["rows"]:
        _need(isinstance(r, dict), "a row is not an object")
        _need(r.get("kind") in KINDS, "a row has an unknown kind")
        _need(all(isinstance(r.get(k), str) for k in ("name", "ref", "pinned", "problem", "latest", "not_scanned")),
              f"a row of {str(r.get('ref'))[:40]!r} is missing a text field")
        _need(isinstance(r.get("used_in"), list) and all(isinstance(u, str) for u in r["used_in"]), "used_in must list text")
        _need(isinstance(r.get("behind"), bool) and isinstance(r.get("scanned"), bool), "behind and scanned must be true or false")
        _need(r.get("platform", "") in ("", *PLATFORMS) and (not r.get("platform") or r["kind"] == "build"),
              "a platform is one of " + ", ".join(PLATFORMS) + ", and only a build row names one")
        d = r.get("days_behind")
        _need(d is None or (type(d) is int and d >= 0), "days_behind must be a whole number or null")
        _need(isinstance(r.get("advisories"), list), "advisories must be a list")
        for a in r["advisories"]:
            _need(isinstance(a, dict) and isinstance(a.get("id"), str) and isinstance(a.get("url"), str)
                  and a.get("severity") in SEVERITIES, "an advisory is malformed")
        stale = r.get("stale", [])
        _need(isinstance(stale, list) and all(isinstance(x, dict) and set(x) == {"arch", "branch", "index"}
                                              and x["arch"] in ALPINE_ARCHES and isinstance(x["branch"], str)
                                              and isinstance(x["index"], str) for x in stale),
              "stale must list an architecture, a branch and the index's version for each architecture")
        _need(not stale or (r["kind"] == "apk" and r["behind"]), "only an apk row that is behind lists stale architectures")
    out = dict(report)
    out["errors"] = report["errors"] + [e for e in completeness(report["rows"]) if e not in report["errors"]]
    out["findings"] = any(map(counts, report["rows"]))
    out["fingerprint"] = fingerprint(out)
    return out


# --- the issue ---------------------------------------------------------------


def cell(text: str) -> str:
    # Control characters too (C0, the delete character and C1), so no terminal escape an index or a report wrote reaches the log or the issue.
    return re.sub(r"\s+", " ", re.sub(r"[|\r\n<>`\[\]\x00-\x1f\x7f-\x9f]", " ", str(text))).strip()


def opa_pinned() -> str:
    """The OPA release Knight pins, `VERSION` in src/knight/opa.py. Raises ValueError when it cannot be read."""
    try:
        found = OPA_VERSION.findall(OPA_SOURCE.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read the OPA version Knight pins from {OPA_SOURCE.name}: {exc}") from exc
    if len(found) != 1 or version_key(found[0], found[0]) is None:
        raise ValueError(f"cannot read the OPA version Knight pins: {OPA_SOURCE.name} needs one VERSION line with a "
                         "version number")
    return found[0]


def opa_behind(rows: list[dict], pinned: str) -> str | None:
    """The newest OPA release the lookup found when it is newer than `pinned`, else None.

    Only a latest of the same shape as `pinned` counts, as in newer_tags; a lookup that failed left it empty."""
    mine = version_key(pinned, pinned)
    newer = [(key, r["latest"]) for r in rows if r["ref"].startswith(f"{OPA_UPSTREAM}@")
             and (key := version_key(r["latest"], pinned)) is not None and key > mine]
    return max(newer)[1] if newer else None


def table(rows: Iterable[dict]) -> list[str]:
    """The issue's table, one line per row."""
    lines = [
        "| Tool | Pinned | Latest | Days behind | Fixable Critical/High | Advisories |",
        "|------|--------|--------|-------------|-----------------------|------------|",
    ]
    for r in rows:
        days = "unknown" if r["days_behind"] is None else str(r["days_behind"])
        if r["kind"] in ("build", "apk"):
            days = "n/a"
        if r["problem"]:
            latest, days = f"not checked: {r['problem']}", "unknown"
        else:
            latest = r["latest"] or "unknown"
        if r["scanned"]:
            count = str(len(r["advisories"]))
        elif r["kind"] in ("release", "apk"):
            count = "n/a"
        else:
            count = f"not scanned: {cell(r['not_scanned'])}" if r.get("not_scanned") else "not scanned"
        links = []
        for a in r["advisories"][:MAX_ADVISORIES]:
            label = cell(f"{a['id']} ({a['severity'][0]})")
            # Only an id of the usual shape is a link; anything else is plain text with no link.
            safe = ADVISORY_ID.match(a["id"]) and SAFE_URL.match(a["url"])
            links.append(f"[{label}]({a['url']})" if safe else label)
        if len(r["advisories"]) > MAX_ADVISORIES:
            links.append(f"and {len(r['advisories']) - MAX_ADVISORIES} more")
        where = ", ".join(r["used_in"])
        lines.append(f"| {cell(r['name'])} ({cell(where)}) | {cell(r['pinned'])} | {cell(latest)} | {days} | {count} | "
                     f"{', '.join(links) or 'none'} |")
    return lines


def render(report: dict) -> str:
    pinned = opa_pinned()
    latest = opa_behind(report["rows"], pinned)
    lines: list[str] = []
    if latest:
        # The loudest line the issue has: a heading above everything else.
        lines += [f"## OPA is behind: Knight pins OPA {cell(pinned)} and its latest release is {cell(latest)}", "",
                  "OPA is the gate engine, so it is kept out of auto-update. A bump pull request to OPA "
                  f"{cell(latest)} is opened by hand: `VERSION` and `SHA256` in `src/knight/opa.py` and the setup-opa "
                  "version in each workflow that installs OPA, through the lab tests in CI and a human review.", ""]
    lines += [
        f"Every pinned image and tool version in the repository, checked {report['checked']} by "
        "`.github/workflows/tool-freshness.yml`. Nothing here merges itself: each bump goes through a pull request, "
        "the lab tests in CI, and a human review ([docs/tool-freshness.md](../blob/main/docs/tool-freshness.md)).",
        "",
        *table(r for r in report["rows"] if not is_frozen(r)),
    ]
    if held := [r for r in report["rows"] if is_frozen(r)]:
        lines += ["", "### Frozen", "", "Built and scanned like the rest. What is found here is printed and keeps no issue open:", ""]
        lines += [f"- {cell(r['ref'])}: {FROZEN[r['ref']][1]}." for r in held] + ["", *table(held)]
    if report["unpinned"]:
        lines += ["", "Not pinned, so nothing can say what runs:", ""] + [f"- {cell(u)}" for u in report["unpinned"]]
    if report["errors"]:
        lines += ["", "Could not check (the next run tries again):", ""] + [f"- {cell(e)}" for e in report["errors"]]
    lines += ["", f"<!-- tool-freshness:fingerprint={report['fingerprint']} -->", ""]
    return "\n".join(lines)


def stale_apk_lines(report: dict) -> list[str]:
    """One plain line per apk pin an Alpine index no longer serves, for each place that installs it and each
    architecture whose index dropped it: the package, the pinned revision, the index's revision, the file and line."""
    lines = []
    for r in report["rows"]:
        for place in r["used_in"] if r["kind"] == "apk" else []:
            for s in r.get("stale", []):
                held = s["index"] or "no such package"
                lines.append(cell(f"stale apk pin: {r['ref'].split('=', 1)[0]} pinned {r['pinned']}, Alpine {s['branch']} "
                                  f"{s['arch']} index holds {held}, {place}"))
    return lines


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout


def _issues() -> tuple[list[dict], list[dict]]:
    # Only an issue the workflow opened: anyone can open one of this title, and its author can edit it at any time.
    found = json.loads(gh("issue", "list", "--state", "all", "--app", "github-actions", "--search", f'in:title "{TITLE}"',
                          "--json", "number,title,state,body", "--limit", "100"))
    mine = sorted((i for i in found if i["title"] == TITLE), key=lambda i: i["number"])
    return [i for i in mine if i["state"] == "OPEN"], [i for i in mine if i["state"] != "OPEN"]


def sync_issue(report: dict, body: str, run_url: str = "") -> str:
    """Open, update, reopen or close the one tracking issue. Returns what it did."""
    open_, closed = _issues()
    marker = f"tool-freshness:fingerprint={report['fingerprint']}"
    if report["findings"] or report["unpinned"]:
        if open_:
            issue = open_[0]
            if marker in (issue.get("body") or ""):
                return f"unchanged #{issue['number']}"
            gh("issue", "edit", str(issue["number"]), "--body", body)
            return f"updated #{issue['number']}"
        if closed:
            issue = closed[-1]
            gh("issue", "reopen", str(issue["number"]))
            gh("issue", "edit", str(issue["number"]), "--body", body)
            return f"reopened #{issue['number']}"
        url = gh("issue", "create", "--title", TITLE, "--body", body).strip()
        return f"opened {url}"
    if report["errors"] or not report["rows"]:
        # Not clean: say so on the issue, reopening or opening it, so a closed issue never stands for "all current".
        errors = report["errors"] or ["no pins were found"]
        more = f" and {len(errors) - 5} more" if len(errors) > 5 else ""
        return report_failure(f"{len(errors)} checks failed: " + "; ".join(errors[:5]) + more, run_url)
    for issue in open_:
        gh("issue", "comment", str(issue["number"]), "--body",
           f"Every pin the check follows is current, no scanned image but a frozen one has a fixable Critical or High "
           f"vulnerability, nothing is unpinned, and every check ran ({report['checked']}). Of what a tool lock pins, only the "
           "tool itself is looked up, and only for the tools scripts/pins.py RELEASE_LISTS names; the other artifacts a tool "
           "lock pins, such as an npm tool's packages, a build tool or a library a build puts in place, are not looked up. "
           "Closing."
           + "".join(f"\n\n{x}" for x in frozen_lines(report)))
        gh("issue", "close", str(issue["number"]))
    return f"closed {', '.join('#' + str(i['number']) for i in open_)}" if open_ else "nothing to do"


def report_failure(reason: str, run_url: str) -> str:
    """Say on the tracking issue that the check failed, so stale content never stands as the answer."""
    where = run_url if SAFE_URL.match(run_url or "") else "the tool-freshness workflow in the Actions tab"
    note = (f"The tool freshness check failed ({cell(reason)[:1500]}), so it cannot say that every pin is current. "
            f"The table here may be out of date until a run checks everything. Run: {where}")
    open_, closed = _issues()
    if open_:
        gh("issue", "comment", str(open_[0]["number"]), "--body", note)
        return f"commented on #{open_[0]['number']}"
    if closed:
        gh("issue", "reopen", str(closed[-1]["number"]))
        gh("issue", "comment", str(closed[-1]["number"]), "--body", note)
        return f"reopened #{closed[-1]['number']}"
    url = gh("issue", "create", "--title", TITLE, "--body", note).strip()
    return f"opened {url}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    lk = sub.add_parser("lookups", help="find every pin and ask upstream about it")
    lk.add_argument("--out", type=Path, default=Path("freshness"))
    for name in ("scan", "check"):
        c = sub.add_parser(name, help="build and scan" if name == "scan" else "lookups and scan in one go")
        c.add_argument("--out", type=Path, default=Path("freshness"))
        c.add_argument("--grype", help="path to the grype binary; without it nothing is scanned, which is an error")
        c.add_argument("--docker", default="docker", help="the command that builds each folder's image")
        if name == "scan":
            c.add_argument("--platform", choices=PLATFORMS,
                           help="on a runner of this platform: build and scan only the folders whose platform file names it")
    i = sub.add_parser("issue")
    i.add_argument("--report", type=Path, default=Path("freshness/report.json"))
    i.add_argument("--arm64-report", type=Path,
                   help="the report of the linux/arm64 run, whose rows the issue joins (join_platform); CHECK_ARM64_RESULT "
                        "names how that job ended")
    args = ap.parse_args()
    today = dt.datetime.now(dt.timezone.utc).date()
    if args.cmd == "lookups":
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "lookups.json").write_text(json.dumps(lookups(today), indent=2) + "\n", encoding="utf-8")
        return 0
    if args.cmd in ("scan", "check"):
        if args.cmd == "scan" and args.platform:
            partial = platform_rows(today, args.platform)
        elif args.cmd == "scan":
            partial = json.loads((args.out / "lookups.json").read_text(encoding="utf-8"))
        else:
            partial = lookups(today)
        report = finish(scan_rows(partial, args.grype, args.docker), args.out)
        print(render(report))
        return 0
    run_url = os.environ.get("RUN_URL", "")
    result = os.environ.get("CHECK_RESULT", "success")
    try:
        if result != "success":
            raise BadReport(f"the check job ended with {result}")
        report = vet(json.loads(args.report.read_text(encoding="utf-8")))
        if args.arm64_report is not None:
            other, why = arm64_report(args.arm64_report)
            report = vet(join_platform(report, other, "linux/arm64", why))
        # Rendered here, so an OPA version that cannot be read is said on the issue and fails the run.
        body = render(report)
    except (OSError, ValueError, BadReport) as exc:
        print(report_failure(str(exc), run_url))
        return 1
    # A pinned Alpine revision an index dropped fails the next build of its folder, so it fails this run too, with one
    # plain line each in the log, printed before the issue is touched so a gh failure cannot hide them.
    stale = stale_apk_lines(report)
    for line in stale:
        print(line)
    for line in frozen_lines(report):
        print(line)
    print(sync_issue(report, body, run_url))
    # A failed lookup shows as a failed run, so a silent outage never reads as "all current".
    return 1 if report["errors"] or stale else 0


if __name__ == "__main__":
    sys.exit(main())
