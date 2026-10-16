"""Tool freshness: how far each pin is behind upstream, and what known bugs it carries.

The daily workflow (.github/workflows/tool-freshness.yml) runs this in two
jobs, so the job that reads registries and runs the scanner holds no write
token:

python scripts/tool_freshness.py check --grype ./grype --out freshness
    Finds every pin (scripts/pins.py), asks each registry or GitHub for newer
    stable releases, scans each pinned image with Grype for Critical and High
    vulnerabilities that have a fix, and writes freshness/report.json and
    freshness/issue.md. Needs network access; changes nothing.

python scripts/tool_freshness.py issue --report freshness/report.json
    Opens, updates or closes the one issue titled "Tool freshness" with the gh
    command line. Needs GH_TOKEN with issues: write, and GH_REPO.

"Newer" means a tag of the same shape as the pin: same prefix, same suffix,
same number of version parts, so 3.12-slim-trixie is compared with
3.14-slim-trixie and never with a release candidate or another variant. Days
behind count from the publish date of the oldest newer release; when upstream
rebuilds a tag in place, only the newest build's date can be seen, so the
count is a lower bound.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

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
TAG = re.compile(r"^(?P<prefix>[A-Za-z]*?)(?P<num>\d+(?:\.\d+)*)(?:-r(?P<rev>\d+))?(?P<suffix>(?:-[A-Za-z][\w.-]*)?)$")
SAFE_URL = re.compile(r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~%/?#=&:+-]*)?$")
ADVISORY_ID = re.compile(r"^[A-Za-z]+-[A-Za-z0-9._:-]+$")
MAX_ADVISORIES = 12  # per row, so the issue stays readable and under the body limit
TIMEOUT = 30
# Images whose known vulnerabilities are the point. Their freshness is still checked; a scan would only list
# the bugs they ship on purpose and keep the issue open forever.
NOT_SCANNED = {"docker.io/bkimminich/juice-shop": "deliberately vulnerable lab target"}
MAX_TAG_PAGES = 60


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
    """Tags of the same shape as `pinned` and higher, oldest first."""
    mine = version_key(pinned, pinned)
    if mine is None:
        return []
    keyed = [(k, t) for t in tags if (k := version_key(t, pinned)) is not None and k > mine]
    return [t for _, t in sorted(keyed)]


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
        return out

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
    reg = registries.setdefault(pin.registry, Registry(pin.registry))
    same, now = reg.same_image(pin.repository, pin.tag, pin.digest)
    newer = newer_tags(pin.tag, reg.tags(pin.repository))
    row = {"latest": newer[-1] if newer else pin.tag, "rebuilt": not same, "newer": len(newer), "days_behind": 0}
    # Each newer build seen gives a lower bound; the oldest one seen is the best bound.
    seen = []
    if newer:
        seen.append(days_since(reg.created(pin.repository, newer[0]), today))
    if not same:
        row["latest"] += f" ({pin.tag} rebuilt)" if newer else " (rebuilt)"
        seen.append(days_since(reg.created(pin.repository, now), today))
    if seen:
        known = [d for d in seen if d is not None]
        row["days_behind"] = max(known) if known else None
    row["behind"] = bool(newer) or not same
    return row


def check_release(pin, today: dt.date) -> dict:
    releases = []
    for page in (1, 2, 3):
        batch = github(f"repos/{pin.upstream}/releases?per_page=100&page={page}")
        releases += batch
        if len(batch) < 100:
            break
    stable = {r["tag_name"]: r for r in releases if not r.get("draft") and not r.get("prerelease")}
    like = next((t for t in stable if t.lstrip("v") == pin.version.lstrip("v")), pin.version)
    newer = newer_tags(like, list(stable))
    row = {"latest": newer[-1].lstrip("v") if newer else pin.version, "rebuilt": False, "newer": len(newer), "days_behind": 0}
    if newer:
        row["days_behind"] = days_since(parse_date(stable[newer[0]].get("published_at")), today)
    row["behind"] = bool(newer)
    return row


def advisory_url(vuln: dict) -> str:
    vid = vuln.get("id", "")
    src = str(vuln.get("dataSource") or "")
    if src.startswith("https://"):
        return src
    if vid.startswith("GHSA-"):
        return f"https://github.com/advisories/{vid}"
    if vid.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{vid}"
    return ""


def scan(pin, grype: str) -> list[dict]:
    """Critical and High matches with a fix, one entry per vulnerability id."""
    ref = f"registry:{pin.registry}/{pin.repository}@{pin.digest}"
    # The scanner gets no token: it needs none to pull a public image.
    env = {k: v for k, v in os.environ.items() if "TOKEN" not in k}
    run = subprocess.run([grype, ref, "--platform", "/".join(PLATFORM), "--only-fixed", "-o", "json", "-q"],
                         capture_output=True, text=True, env=env, timeout=1800)
    if run.returncode != 0:
        raise RuntimeError(f"grype failed on {pin.ref}: {run.stderr.strip()[-300:]}")
    return fixable(json.loads(run.stdout))


def fixable(report: dict) -> list[dict]:
    found: dict[str, dict] = {}
    for m in report.get("matches", []):
        v = m.get("vulnerability") or {}
        if v.get("severity") not in SEVERITIES or (v.get("fix") or {}).get("state") != "fixed":
            continue
        vid = str(v.get("id", ""))
        if not ADVISORY_ID.match(vid):
            continue
        a = m.get("artifact") or {}
        entry = found.setdefault(vid, {"id": vid, "severity": v["severity"], "url": advisory_url(v), "packages": []})
        pkg = f"{a.get('name', '?')} {a.get('version', '')}".strip()
        if pkg not in entry["packages"]:
            entry["packages"].append(pkg)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(found.values(), key=lambda e: (order[e["severity"]], e["id"]))


def check(out: Path, grype: str | None, today: dt.date) -> dict:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import pins as pins_mod  # noqa: PLC0415  needs PyYAML, which only the check job installs

    found = pins_mod.discover()
    rows, errors = [], []
    registries: dict[str, Registry] = {}
    for pin in pins_mod.grouped(found):
        row = {"name": pin.name, "kind": pin.kind, "ref": pin.ref, "pinned": pin.version, "used_in": pin.used_in,
               "problem": pin.problem, "latest": "", "days_behind": None, "behind": False, "advisories": [],
               "scanned": False, "not_scanned": NOT_SCANNED.get(f"{pin.registry}/{pin.repository}", "")}
        try:
            if pin.problem:
                pass
            elif pin.kind == "image":
                row.update(check_image(pin, registries, today))
            else:
                row.update(check_release(pin, today))
        except Exception as exc:  # noqa: BLE001 - one unreachable upstream must not hide the others
            errors.append(f"{pin.ref}: upstream check failed: {exc}")
        if pin.kind == "image" and not pin.problem and grype and not row["not_scanned"]:
            try:
                row["advisories"] = scan(pin, grype)
                row["scanned"] = True
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{pin.ref}: scan failed: {exc}")
        rows.append(row)
    report = {"checked": today.isoformat(), "rows": rows, "errors": errors,
              "unpinned": [f"{p.file}:{p.line}: {p.ref} is {p.problem}" for p in pins_mod.unpinned(found)]}
    report["findings"] = any(r["behind"] or r["advisories"] or r["problem"] for r in rows)
    report["fingerprint"] = fingerprint(report)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "issue.md").write_text(render(report), encoding="utf-8")
    return report


def fingerprint(report: dict) -> str:
    """A hash of what the issue says, without the date, so an unchanged state is not rewritten every day."""
    keep = [{k: r[k] for k in ("name", "pinned", "latest", "behind", "problem")} | {"advisories": [a["id"] for a in r["advisories"]]}
            for r in report["rows"]]
    return hashlib.sha256(json.dumps([keep, report["errors"], report["unpinned"]], sort_keys=True).encode()).hexdigest()[:16]


# --- the issue ---------------------------------------------------------------


def cell(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[|\r\n<>`\[\]]", " ", str(text))).strip()


def render(report: dict) -> str:
    lines = [
        f"Every pinned image and tool version in the repository, checked {report['checked']} by "
        "`.github/workflows/tool-freshness.yml`. Nothing here merges itself: each bump goes through a pull request, "
        "the lab tests in CI, and a human review ([docs/tool-freshness.md](../blob/main/docs/tool-freshness.md)).",
        "",
        "| Tool | Pinned | Latest | Days behind | Fixable Critical/High | Advisories |",
        "|------|--------|--------|-------------|-----------------------|------------|",
    ]
    for r in report["rows"]:
        days = "unknown" if r["days_behind"] is None else str(r["days_behind"])
        if r["problem"]:
            latest, days = f"not checked: {r['problem']}", "unknown"
        else:
            latest = r["latest"] or "unknown"
        if r["scanned"]:
            count = str(len(r["advisories"]))
        elif r["kind"] != "image":
            count = "n/a"
        else:
            count = f"not scanned: {cell(r['not_scanned'])}" if r.get("not_scanned") else "not scanned"
        links = []
        for a in r["advisories"][:MAX_ADVISORIES]:
            label = f"{a['id']} ({a['severity'][0]})"
            links.append(f"[{cell(label)}]({a['url']})" if SAFE_URL.match(a["url"]) else cell(label))
        if len(r["advisories"]) > MAX_ADVISORIES:
            links.append(f"and {len(r['advisories']) - MAX_ADVISORIES} more")
        where = ", ".join(r["used_in"])
        lines.append(f"| {cell(r['name'])} ({cell(where)}) | {cell(r['pinned'])} | {cell(latest)} | {days} | {count} | "
                     f"{', '.join(links) or 'none'} |")
    if report["unpinned"]:
        lines += ["", "Not pinned, so nothing can say what runs:", ""] + [f"- {cell(u)}" for u in report["unpinned"]]
    if report["errors"]:
        lines += ["", "Could not check (the next run tries again):", ""] + [f"- {cell(e)}" for e in report["errors"]]
    lines += ["", f"<!-- tool-freshness:fingerprint={report['fingerprint']} -->", ""]
    return "\n".join(lines)


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout


def sync_issue(report: dict, body: str) -> str:
    """Open, update, reopen or close the one tracking issue. Returns what it did."""
    found = json.loads(gh("issue", "list", "--state", "all", "--search", f'in:title "{TITLE}"',
                          "--json", "number,title,state,body", "--limit", "100"))
    mine = sorted((i for i in found if i["title"] == TITLE), key=lambda i: i["number"])
    open_ = [i for i in mine if i["state"] == "OPEN"]
    closed = [i for i in mine if i["state"] != "OPEN"]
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
    if report["errors"]:
        return "left alone: nothing behind, but some checks failed"
    for issue in open_:
        gh("issue", "comment", str(issue["number"]), "--body",
           f"Every pin is current and no pinned image has a fixable Critical or High vulnerability ({report['checked']}). Closing.")
        gh("issue", "close", str(issue["number"]))
    return f"closed {', '.join('#' + str(i['number']) for i in open_)}" if open_ else "nothing to do"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--out", type=Path, default=Path("freshness"))
    c.add_argument("--grype", help="path to the grype binary; without it, images are not scanned")
    i = sub.add_parser("issue")
    i.add_argument("--report", type=Path, default=Path("freshness/report.json"))
    args = ap.parse_args()
    today = dt.datetime.now(dt.timezone.utc).date()
    if args.cmd == "check":
        report = check(args.out, args.grype, today)
        print(render(report))
        return 0
    report = json.loads(args.report.read_text(encoding="utf-8"))
    body = render(report)
    print(sync_issue(report, body))
    # A failed lookup shows as a failed run, so a silent outage never reads as "all current".
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
