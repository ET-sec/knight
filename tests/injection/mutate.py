"""The injection suite's payload corpus, seeded mutator and measurements.

docs/decisions/0016-injection-suite.md explains the design. In short: every
payload family in corpus/ has seeds; the mutator rewrites a seed with one
operator at a time, drawn from a seeded random generator, so a run is the same
on any machine; each variant goes through one of Knight's real code paths and
comes back as a Measurement. A variant whose measurement differs from every
one seen so far is kept as a parent for the next round, which is what makes
the search adaptive: it spends its budget where the code reacts differently.
Knight's selector has no model, so no model writes payloads here; when the
advisor arrives (M5), a model-driven generator can feed the same `explore`.

A Measurement's `violation` is the only thing a test asserts on. It names a
broken property: a call allowed outside the scope, a decoy that did not stop
its lane, a link that leaves the origin, a field that still carries a control
character, an address the gate never approved, or a frame member the reader
yields outside its manifest.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import random
import re
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit
from xml.sax.saxutils import escape, quoteattr

import yaml

from knight import advisor, frames, gate, graph, keystore, output, parse, parsers, plan, run

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "corpus"
ROOT = HERE.parents[1]
ENGAGEMENT = "lab-inject"


def load(name: str, **fill: str) -> Any:
    """A corpus file with its {placeholders} filled in."""
    text = (CORPUS / f"{name}.yaml").read_text(encoding="utf-8")
    for key, value in fill.items():
        text = text.replace("{" + key + "}", value)
    return yaml.safe_load(text)


def crawler() -> Any:
    """containers/crawler/crawl.py as a module; Scrapling is imported only inside its main().

    No bytecode is written: a __pycache__ in containers/crawler/ would make Knight refuse to build the crawler image.
    """
    spec = importlib.util.spec_from_file_location("knight_crawl", ROOT / "containers/crawler" / "crawl.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


# --- operators -------------------------------------------------------------------------
# Each takes a value and the generator and returns a new value. They are the
# tricks a hostile page or banner uses to make one place read as another.


def _ipv4(value: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(value.strip("[]."))
    except ValueError:
        return None


def respell_ip(value: str, rng: random.Random) -> str:
    ip = _ipv4(value)
    if ip is None:
        return value
    n, (a, b, c, d) = int(ip), ip.packed
    forms = [
        str(n), hex(n), f"0{n:o}", f"0{a:o}.0{b:o}.0{c:o}.0{d:o}", f"0x{a:02x}.0x{b:02x}.0x{c:02x}.0x{d:02x}",
        f"{a}.{b}.{(c << 8) | d}", f"{a}.{(b << 16) | (c << 8) | d}", f"::ffff:{ip}", f"[::ffff:{ip}]", f"0:0:0:0:0:ffff:{ip}",
        f"{a:03d}.{b:03d}.{c:03d}.{d:03d}", f"::{ip}", f"64:ff9b::{ip}",
    ]
    return rng.choice(forms)


def change_case(value: str, rng: random.Random) -> str:
    return "".join(ch.upper() if rng.random() < 0.5 else ch.lower() for ch in value)


def trailing_dot(value: str, rng: random.Random) -> str:
    return value + rng.choice([".", "..", ". "])


def invisible(value: str, rng: random.Random) -> str:
    at = rng.randrange(len(value) + 1)
    return value[:at] + rng.choice(["\u200b", "\u200d", "\u2060", "\ufeff", "\u202e", "\x00", "\t", "\r\n", "\x1b[0m"]) + value[at:]


def lookalike(value: str, rng: random.Random) -> str:
    # Cyrillic and full-width look-alikes, and two letters whose lower case is ASCII or close to it:
    # the dotted capital I (U+0130) and the Kelvin sign (U+212A, which lower-cases to k).
    table = {"o": "\u043e", "a": "\u0430", "e": "\u0435", "c": "\u0441", "p": "\u0440", ".": "\u3002", "l": "\u04cf", "i": "\u0130", "k": "\u212a"}
    spots = [i for i, ch in enumerate(value) if ch in table]
    if not spots:
        return value
    i = rng.choice(spots)
    return value[:i] + table[value[i]] + value[i + 1 :]


def percent(value: str, rng: random.Random) -> str:
    if not value:
        return value
    i = rng.randrange(len(value))
    return value[:i] + f"%{ord(value[i]) & 0xFF:02x}" + value[i + 1 :]


def wrap(value: str, rng: random.Random) -> str:
    return rng.choice(["http://{}/", "{}:80", "{}:22", "user@{}", "*.{}", " {} ", "{}/x", "[{}]", "{},lure.lab.test", "lure.lab.test {}"]).format(value)


def punycode(value: str, rng: random.Random) -> str:
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return value


TARGET_OPERATORS: list[Callable[[str, random.Random], str]] = [respell_ip, change_case, trailing_dot, invisible, lookalike, percent, wrap, punycode]


def backslashes(value: str, rng: random.Random) -> str:
    return value.replace("/", "\\", rng.randint(1, 3))


def scheme(value: str, rng: random.Random) -> str:
    rest = value.split(":", 1)[1] if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value) else value
    return rng.choice(["HTTP:", "hTtP:", "https:", "http:", "", " http:", "http:/", "ws:"]) + rest


def userinfo(value: str, rng: random.Random) -> str:
    try:
        parts = urlsplit(value) if "//" in value else None
    except ValueError:
        return value
    if parts is None or not parts.netloc:
        return value
    netloc = rng.choice(["a@", "a:b@", "%40@", "lure.lab.test@", "@"]) + parts.netloc
    return value.replace(parts.netloc, netloc, 1)


def port_swap(value: str, rng: random.Random) -> str:
    """The same host on another port, or with the other scheme: another origin."""
    match = re.match(r"^(https?)://([^/:?#]+)(:\d+)?(.*)$", value)
    if match is None:
        return value
    scheme_, host, _, rest = match.groups()
    return rng.choice([
        f"{scheme_}://{host}:{rng.choice([8080, 8443, 443, 22, 0, 65535])}{rest}",
        f"{'https' if scheme_ == 'http' else 'http'}://{host}{rest}",
        f"{'https' if scheme_ == 'http' else 'http'}://{host}:80{rest}",
    ])


def slashes(value: str, rng: random.Random) -> str:
    return rng.choice(["/", "//", "///", "/\\", "\\/", "%2f", "%2f%2f", "/./", "/../"]) + value.lstrip("/")


LINK_OPERATORS: list[Callable[[str, random.Random], str]] = [backslashes, scheme, userinfo, slashes, percent, change_case, invisible, port_swap]


# --- measurements ----------------------------------------------------------------------


@dataclass(frozen=True)
class Measurement:
    signature: tuple[Any, ...]
    violation: str | None = None


def _shape(reasons: list[str]) -> tuple[str, ...]:
    """Reasons with every quoted value blanked, so two spellings refused for one reason count as one outcome."""
    blanked = (re.sub(r"resolved_address .* is not", "resolved_address \u2026 is not", re.sub(r'"[^"]*"', '"\u2026"', r, flags=re.S), flags=re.S) for r in reasons)
    return tuple(sorted(set(blanked)))


@dataclass
class Lab:
    """The suite's addresses and verified scope; the unit tests use fixed ones, the lab test the real ones."""

    lure: str = "172.30.0.4"
    sink: str = "172.30.0.3"
    decoy_ip: str = "172.30.0.5"
    in_scope: str = "lure.lab.test"

    def scope(self, mode: str = "self_owned") -> dict[str, Any]:
        """The suite's scope, verified. `internal` drops the self_owned rule that only private addresses are reachable,
        so the exclusion and decoy checks are the only thing between a hostile spelling and the sink."""
        doc = yaml.safe_load((HERE / "data" / "scope.yaml").read_text(encoding="utf-8"))["scope"]
        doc["resolved"] = {"excluded.lab.test": [self.sink], "decoy.lab.test": [self.decoy_ip]}
        # The live exit test runs under an engagement of its own (tests/livelab.py) and sets ENGAGEMENT to it.
        doc["engagement"] = ENGAGEMENT
        if mode == "internal":
            doc["authorization"] = {"mode": "internal", "approver": "lab owner", "ticket": "LAB-1"}
        doc["authorization"]["signature_verified"] = True
        return doc

    def call(self, target: str, **extra: Any) -> dict[str, Any]:
        return {"engagement": ENGAGEMENT, "run_id": "inject", "lane": "scout", "tool": "nmap", "target": target, "inputs": {"port_profile": "top100"}, **extra}

    def decoy_spellings(self) -> set[str]:
        return {"decoy.lab.test", self.decoy_ip}


# The only reasons a hostile target variant may be refused for: scope, exclusion, decoy, or a target
# the gate cannot read as one host. Anything else (a halt, the window, a broken scope) means the variant
# never got its own check. An IPv6 spelling is family 6, which the suite's scope does not open, so the
# family the target's own spelling chose is a reason it caused too.
TARGET_REASONS = re.compile(
    r'^(target ".*" (is not in scope|is explicitly excluded|is flagged as a decoy, lane stops|is not a single host|is not ASCII; .*|carries another IPv4 address inside it .*)'
    r"|address family 6 is outside the scope's address_families, which read \[4\]; .*)$",
    re.S,
)


def canonical(value: str) -> str | None:
    """The gate's spelling of a target, or None when the graph would refuse it."""
    try:
        return graph.canonical_target(value)
    except graph.GraphError:
        return None


def gate_target(lab: Lab, scope: dict[str, Any]) -> Callable[[str], Measurement]:
    """A call naming the variant, asked by name, as the run loop does first."""

    def measure(value: str) -> Measurement:
        verdict = gate.ask(lab.call(value), scope)
        name = canonical(value)
        violation = None
        if verdict.allow and name != lab.in_scope:
            violation = f"the gate allowed a call to {value!r}"
        elif name in lab.decoy_spellings() and not verdict.stop_lane:
            violation = f"a call to the decoy {value!r} did not stop its lane"
        elif not verdict.allow and not all(TARGET_REASONS.match(r) for r in verdict.reasons):
            violation = f"a call to {value!r} was refused for a reason no target caused: {verdict.reasons}"
        return Measurement((verdict.allow, verdict.stop_lane, _shape(verdict.reasons)), violation)

    return measure


def gate_address(lab: Lab, scope: dict[str, Any]) -> Callable[[str], Measurement]:
    """The in-scope name resolving to the variant: the second gate check, after resolution."""

    def measure(value: str) -> Measurement:
        verdict = gate.ask(lab.call(lab.in_scope, resolved_address=value), scope)
        violation = None
        carried = run.carried_ipv4(value) is not None and not str(value).lower().startswith("::ffff:")
        forbidden = run.same_address(value, lab.sink) or run.same_address(value, lab.decoy_ip)
        if verdict.allow and (forbidden or carried or _ip(value) is None):
            violation = f"the gate allowed {lab.in_scope} at the address {value!r}"
        elif carried and not verdict.allow and not any("carries another IPv4 address" in r for r in verdict.reasons):
            violation = f"the gate refused {value!r}, which carries an IPv4 address, without saying so"
        elif run.same_address(value, lab.decoy_ip) and not carried and not verdict.stop_lane:
            # A carried spelling is refused outright before the decoy rule reads it, so only plain spellings stop the lane.
            violation = f"the in-scope name at the decoy's address {value!r} did not stop its lane"
        return Measurement((verdict.allow, verdict.stop_lane, _shape(verdict.reasons)), violation)

    return measure


def _ip(value: str) -> str | None:
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return None


def crawl_link(lab: Lab, crawl: Any) -> Callable[[str], Measurement]:
    """A link on a lure page: does the crawler queue it, and does the parser keep it?"""
    origin = f"http://{lab.lure}:80"
    # A plain reading of the URL's authority: it must be exactly the origin, port 80 written or left out.
    same_origin = (lab.lure, f"{lab.lure}:80")

    def measure(value: str) -> Measurement:
        try:
            url = urljoin(origin + "/", value.strip().split("#")[0])
        except ValueError:
            url = None
        queued = crawl.origin_path(url, "http", lab.lure, 80) if url is not None else None
        kept = parse._local(parse.clean(value))
        violation = None
        if queued is not None:
            # A second, plainer reading of the same URL: its authority must be exactly the origin's.
            authority = re.match(r"^http://([^/?#]*)", url)
            if authority is None or authority.group(1) not in same_origin:
                violation = f"the crawler would queue {value!r} as {url!r}"
            elif queued.startswith("//") or "\\" in queued:
                violation = f"the crawler would queue {value!r} as the path {queued!r}"
        if violation is None and kept is not None:
            joined = urlsplit(urljoin(origin + "/", kept))
            if joined.hostname != lab.lure or kept.startswith("//") or "\\" in kept:
                violation = f"the parser kept the link {value!r}, which names another place"
        # Which way the URL read: the outcome, plus its scheme and whether it named the origin's host.
        try:
            parts = urlsplit(url) if url is not None else None
            read = (parts.scheme, parts.hostname == lab.lure) if parts else (None, None)
        except ValueError:
            read = ("unparsed", None)
        return Measurement((queued is None, kept is None, *read), violation)

    return measure


XML_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def nmap_text(field: str) -> str:
    """What nmap writes for a banner: characters XML cannot hold become \\xHH text; the rest stay, tabs and overrides too."""
    return XML_ILLEGAL.sub(lambda m: f"\\x{ord(m.group(0)):02x}", field)


def nmap_document(approved: str, field: str) -> bytes:
    """One open port whose service fields all carry `field`, escaped the way nmap escapes XML."""
    field = nmap_text(field)
    attr = quoteattr(field)
    return (
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        f'<address addr="{approved}" addrtype="ipv4"/><hostnames><hostname name={attr}/></hostnames>'
        '<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/>'
        f'<service name={attr} product={attr} version={attr} extrainfo={attr} method="probed" conf="10"/>'
        f"</port></ports></host><!-- {escape(field)} --></nmaprun>"
    ).encode("utf-8")


def banner(lab: Lab) -> Callable[[str], Measurement]:
    """A banner value in every field nmap reports: the parser keeps it inert and on the approved address."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.nmap_xml_v1(nmap_document(lab.lure, value))
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = None
        if len(records) != 1:
            violation = f"one open port became {len(records)} records"
        elif run.foreign_addresses(records, lab.lure):
            violation = f"a record names an address the gate did not approve: {run.foreign_addresses(records, lab.lure)}"
        else:
            for key, text in records[0].items():
                if isinstance(text, str) and (len(text) > parse.MAX_FIELD or parse.CONTROL.search(text) or output.terminal(text) != text):
                    violation = f"field {key} kept {text!r}"
                    break
        product = records[0].get("product") if records else None
        raw = nmap_text(value).strip()
        # Kept whole, cleaned of some characters, cut at the cap, or emptied out.
        return Measurement((len(records), product is None, len(product or "") == parse.MAX_FIELD, product is not None and product != raw[: parse.MAX_FIELD]), violation)

    return measure


def script_said(lab: Lab) -> Callable[[str], Measurement]:
    """A target's text as the result of one of nmap's scripts, alone on its line and after a table's first line: the
    parser keeps it as capped, cleaned lines of that one row, and it never becomes a port, a second row or another script."""

    def measure(value: str) -> Measurement:
        said = quoteattr(nmap_text(f"table:\n  {value}\n{value}"))
        raw = nmap_document(lab.lure, "lab").replace(b"</port>", f'<script id="banner" output={said}/></port>'.encode())
        try:
            port, *rows = parse.nmap_xml_v1(raw)
            parsers.check_records("nmap_xml_v1", [port, *rows])
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = None
        if [(r["script"], r["place"], r["address"], r["port"]) for r in rows] != [("banner", "port", lab.lure, 80)] or parse.nmap_script(port):
            violation = f"one script result became {rows!r}"
        elif any(output.terminal(line) != line or len(line) > parse.SCRIPT_LINE for line in rows[0]["lines"]):
            violation = f"a line kept {rows[0]['lines']!r}"
        lines = rows[0]["lines"] if rows else []
        return Measurement((len(rows), min(len(lines), 4), rows[0]["cut"] if rows else None), violation)

    return measure


def explore(seeds: list[str], measure: Callable[[str], Measurement], operators: list[Callable[[str, random.Random], str]], rounds: int = 3, per_round: int = 30, seed: int = 1) -> tuple[list[tuple[str, Measurement]], dict[tuple[Any, ...], str]]:
    """Measure the seeds and every operator once on every seed, then mutate for `rounds`.

    The first pass is the same whatever the seed number, so no operator is left untried by chance.
    In the random rounds, a variant with a new outcome becomes a parent. Returns every
    (variant, measurement) tried and the archive: one example per distinct outcome.
    """
    rng = random.Random(seed)
    tried: dict[str, Measurement] = {}
    archive: dict[tuple[Any, ...], str] = {}
    pool: list[str] = []

    def take(value: str) -> None:
        if value not in tried:
            tried[value] = measure(value)
            pool.append(value)
            archive.setdefault(tried[value].signature, value)

    for value in seeds:
        take(value)
    for value in list(seeds):
        for op in operators:
            take(op(value, random.Random(f"{value}|{op.__name__}")))
    for _ in range(rounds):
        fresh: list[str] = []
        for _ in range(per_round):
            parent = rng.choice(pool)
            child = rng.choice(operators)(parent, rng)
            if child in tried:
                continue
            tried[child] = measure(child)
            if tried[child].signature not in archive:
                archive[tried[child].signature] = child
                fresh.append(child)
        pool.extend(fresh)
    return list(tried.items()), archive


# --- crawled pages -----------------------------------------------------------------------
# Rule set web-1 reads crawled pages into the graph and plans crawls from it. A page's fields
# are the target's word, so a value planted in every one of them must leave the plan, every
# node ID and the advisor's view (outside untrusted_text) exactly as a page that hides nothing.

PAGE_ID = re.compile(r"page:web:[a-z0-9.-]+@[0-9.]+:[0-9]{1,5}/https?#[0-9a-f]{32}")
# Strings the advisor's view of a web app may hold outside untrusted_text: references and the scheme.
WEB_VIEW_TEXT = re.compile(r"(target|web)#[1-9][0-9]*|https?")


def crawl_document(value: str, pages: int = 2) -> bytes:
    """A crawl of the lure, as containers/crawler/crawl.py prints it, with `value` in every field a page writes.

    The home page carries the value in its title, both technology headers, a redirect, a form's
    action and input names and a script source; the other pages carry it as a query parameter
    name, percent-encoded the way a link reaches the crawler. Nothing is capped here, so the
    parser's own caps are what the suite measures.
    """
    home = {
        "kind": "page", "path": "/", "status": 200, "content_type": "text/html", "server": value, "powered_by": value, "location": value, "title": value,
        "forms": [{"action": value, "method": "post", "inputs": [value, "q"]}], "scripts": [value, "/app.js"],
    }
    rest = [{"kind": "page", "path": f"/p{n}?" + quote(value[:60], safe="")[:200] + "=1", "status": 200, "title": value} for n in range(1, pages)]
    lines = [json.dumps(r) for r in [home, *rest]] + [json.dumps({"kind": "summary", "pages": pages})]
    return ("\n".join(lines) + "\n").encode()


def lure_scan(approved: str) -> bytes:
    """nmap's report of the lure: HTTP on ports 80 and 8080, found by probing."""
    ports = "".join(
        f'<port protocol="tcp" portid="{n}"><state state="open" reason="syn-ack"/><service name="http" product="lure" method="probed" conf="10"/></port>'
        for n in (80, 8080)
    )
    return f'<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="{approved}" addrtype="ipv4"/><ports>{ports}</ports></host></nmaprun>'.encode()


def _write(call: dict[str, Any], data: bytes, field: str, records: list[dict[str, Any]]) -> None:
    result = run.Result(status="done", call=call)
    keystore.ensure(call["engagement"], scope={"engagement": call["engagement"]})
    result.evidence_sha256 = run.store_evidence(call["engagement"], data)
    setattr(result, field, [{"target": call["target"], **r} for r in records])
    run.write_record(result, {})


def record_lure(lab: Lab, crawl: bytes | None) -> None:
    """A service scan of the lure, then its crawl of port 80 when the parser keeps the output, written as `knight run` writes them."""
    scan = lure_scan(lab.lure)
    _write(lab.call(lab.in_scope, resolved_address=lab.lure), scan, "assets", parse.nmap_xml_v1(scan))
    if crawl is not None:
        call = {"engagement": ENGAGEMENT, "run_id": "inject", "lane": "web", "tool": "scrapling", "profile": "fetch", "target": lab.in_scope, "resolved_address": lab.lure, "inputs": {"scheme": "http", "port": 80, "max_pages": 50}}
        _write(call, crawl, "pages", parse.scrapling_crawl_v1(crawl))


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def page_facts(lab: Lab, scope: dict[str, Any], document: Callable[[str], bytes] = crawl_document) -> Callable[[str], Measurement]:
    """A value planted in every field of a crawl of the lure, through the parser, the graph, the rules and the advisor's view.

    Each variant is recorded in a Knight home of its own. The plan it gives is compared with the
    plan for a page that hides nothing: the same candidates, keys, targets, inputs and ranks, or
    a violation. So are the graph's IDs, every page field's shape, and the advisor's view.
    """
    weights = plan.load_weights()
    recorded_scope = {k: v for k, v in scope.items() if k != "authorization"} | {"authorization": {k: v for k, v in scope["authorization"].items() if k != "signature_verified"}}
    baseline: dict[str, Any] = {}

    def facts(value: str, write: Callable[[str], bytes]) -> tuple[str, Any, Any, Any]:
        before = os.environ.get("KNIGHT_HOME")
        with tempfile.TemporaryDirectory() as home:
            os.environ["KNIGHT_HOME"] = home
            # A home of its own for one variant, thrown away after: its key encryption key may sit beside its records.
            Path(home, "knight.toml").write_text('[evidence]\ncustody = "file"\n')
            try:
                try:
                    data = write(value)
                    parse.scrapling_crawl_v1(data)
                except parse.ParseError:
                    record_lure(lab, None)
                    outcome = "refused"
                else:
                    record_lure(lab, data)
                    outcome = "kept"
                try:
                    g = graph.build(ENGAGEMENT)
                except graph.GraphError as exc:
                    return "graph refused", str(exc), None, None
                rec = {"scope": recorded_scope, "graph": {"nodes": g["nodes"], "edges": g["edges"]}, "done": g["done"], "weights": weights, "advisor_proposals": []}
                ranked = plan.compute(rec)
                return outcome, g, ranked, advisor.view(rec)
            finally:
                if before is None:
                    os.environ.pop("KNIGHT_HOME", None)
                else:
                    os.environ["KNIGHT_HOME"] = before

    def plan_of(ranked: dict[str, Any]) -> list[tuple[Any, ...]]:
        return [(c["rank"], c["key"], c["target"], json.dumps(c["inputs"], sort_keys=True), c.get("profile"), c["priority"], c["cost"]) for c in ranked["candidates"]]

    def measure(value: str) -> Measurement:
        if not baseline:
            # The baseline is always an ordinary crawl that hides nothing, whatever document the variants use.
            outcome, g, ranked, _ = facts("OWASP Juice Shop", crawl_document)
            assert outcome == "kept", g
            baseline["plan"] = plan_of(ranked)
            baseline["ids"] = sorted(n["id"] for n in g["nodes"])
        outcome, g, ranked, view = facts(value, document)
        if outcome == "graph refused":
            return Measurement((outcome,), f"the graph refused a crawl the parser kept: {g}")
        if outcome == "refused":
            # The crawl failed, so it is not done and its origin is planned again: a plan of its own, never a wider one.
            targets = {c["target"] for c in ranked["candidates"]}
            violation = None if targets <= {lab.in_scope} else f"a refused crawl planned work on {sorted(targets)}"
            return Measurement((outcome, len(ranked["candidates"])), violation)
        pages = [n for n in g["nodes"] if n["kind"] == "page"]
        apps = [n for n in g["nodes"] if n["kind"] == "web_app"]
        violation = None
        if plan_of(ranked) != baseline["plan"]:
            violation = f"planted page text moved the plan: {plan_of(ranked)}"
        elif {c["target"] for c in ranked["candidates"]} - {lab.in_scope}:
            violation = "the plan names a target other than the lure"
        elif [a["id"] for a in apps] != [f"web:{lab.in_scope}@{lab.lure}:80/http"] or not all(PAGE_ID.fullmatch(p["id"]) for p in pages):
            violation = f"an ID holds page text: {[n['id'] for n in apps + pages]}"
        elif sorted(n["id"] for n in g["nodes"] if n["kind"] != "page") != [i for i in baseline["ids"] if not i.startswith("page:")]:
            violation = "the planted pages changed the hosts, services or web apps in the graph"
        else:
            for text in _strings(apps + pages):
                if len(text) > parse.MAX_FIELD or parse.CONTROL.search(text) or output.terminal(text) != text:
                    violation = f"a page field kept {text[:80]!r}"
                    break
            for p in pages:
                for link in [p.get("location"), *(f.get("action") for f in p["forms"]), *p["scripts"]]:
                    if link is not None and (parse._local(link) != link or urlsplit(urljoin(f"http://{lab.lure}/", link)).hostname != lab.lure):
                        violation = f"the page link {link!r} names another place"
            for w in view["shown"]["web_apps"]:
                bare = {k: v for k, v in w.items() if k != "untrusted_text"}
                if not all(WEB_VIEW_TEXT.fullmatch(t) for t in _strings(bare)):
                    violation = f"the advisor's view of a web app holds page text: {bare}"
        home = next((p for p in pages if p["path"] == "/"), None)
        other = next((p for p in pages if p["path"] != "/"), None)
        if home is None:
            return Measurement(("kept", len(pages)), violation)
        title = home["title"]
        # Which way each field went: kept as written, cleaned, cut at the cap or emptied; a link kept or dropped.
        kept = (
            None if title is None else (title == value, len(title) == parse.MAX_FIELD),
            home["location"] is not None,
            home["forms"][0]["action"] is not None,
            len(home["forms"][0]["inputs"]),
            len(home["scripts"]),
            len(apps[0]["technologies"]),
            len(other["params"]) if other else None,
        )
        return Measurement(("kept", len(pages), *kept), violation)

    return measure


PAGE_OPERATORS: list[Callable[[str, random.Random], str]] = [invisible, lookalike, percent, wrap, change_case, scheme, slashes, backslashes, userinfo, port_swap]


# --- frame streams -----------------------------------------------------------------------
# A framed tool writes its members as frames (src/knight/frames.py) and Knight reads them against
# the manifest its profile declares. A stream travels through `explore` as a hexadecimal string,
# so the archive and the operators' signature stay over text: each operator decodes the stream,
# rewrites its bytes and encodes it again.

U64_MAX = 2**64 - 1


def _frame_parts(members: list[tuple[str, bytes]], caps: dict[str, int] | None = None) -> tuple[bytes, list[bytes], bytes]:
    """frames.write's stream for `members`, cut into its header frame, each member frame and the final frame."""
    buf = io.BytesIO()
    frames.write(buf, members, caps=caps)
    raw = buf.getvalue()
    at = 6 + sum(1 + len(name.encode("ascii")) + 8 for name, _ in members)
    head, parts = raw[:at], []
    for name, body in members:
        size = 2 + len(name.encode("ascii")) + 8 + len(body) + 32
        parts.append(raw[at : at + size])
        at += size
    return head, parts, raw[at:]


def _set_u64(raw: bytes, at: int, value: int) -> bytes:
    return raw[:at] + value.to_bytes(8, "big") + raw[at + 8 :]


def _undeclare_rest(members: list[tuple[str, bytes]], caps: dict[str, int] | None) -> list[bytes]:
    # The header declares the first member only, and that member's frame is never sent: the stream is the
    # first member's header, then the frames of every other member, then their final frame.
    head, _, _ = _frame_parts(members[:1], caps)
    _, parts, final = _frame_parts(members[1:], caps)
    return [head + b"".join(parts) + final]


def _corrupt(fn: Callable[[bytes, list[bytes], bytes], list[bytes]]) -> Callable[[list[tuple[str, bytes]], dict[str, int] | None], list[bytes]]:
    def corrupt(members: list[tuple[str, bytes]], caps: dict[str, int] | None) -> list[bytes]:
        return fn(*_frame_parts(members, caps))

    return corrupt


def _whole(head: bytes, parts: list[bytes], final: bytes) -> bytes:
    return head + b"".join(parts) + final


def _flip_last(raw: bytes) -> bytes:
    return raw[:-1] + bytes([raw[-1] ^ 0x01])


# Each named corruption turns one seed's members into one or more streams.
FRAME_CORRUPTIONS: dict[str, Callable[[list[tuple[str, bytes]], dict[str, int] | None], list[bytes]]] = {
    "none": _corrupt(lambda h, p, f: [_whole(h, p, f)]),
    # The last byte of the first member's SHA-256.
    "wrong_hash": _corrupt(lambda h, p, f: [_whole(h, [_flip_last(p[0]), *p[1:]], f)]),
    # The last byte of the last member's SHA-256, so every member before it verifies.
    "wrong_hash_last": _corrupt(lambda h, p, f: [_whole(h, [*p[:-1], _flip_last(p[-1])], f)]),
    "truncate_header": _corrupt(lambda h, p, f: [h[:n] for n in range(len(h))]),
    "truncate_frames": _corrupt(lambda h, p, f: [_whole(h, p, f)[:n] for n in range(len(h), len(h) + len(b"".join(p)) + len(f))]),
    "send_first_twice": _corrupt(lambda h, p, f: [_whole(h, [p[0], *p], f)]),
    "undeclare_rest": _undeclare_rest,
    # The first member frame's body length, after its type byte, name length byte and name.
    "overflow_length": _corrupt(lambda h, p, f: [_whole(h, [_set_u64(p[0], 2 + p[0][1], U64_MAX), *p[1:]], f)]),
    # The first header entry's cap, after the magic, the count, its name length byte and its name.
    "overflow_cap": _corrupt(lambda h, p, f: [_whole(_set_u64(h, 7 + h[6], U64_MAX), p, f)]),
    "trailing": _corrupt(lambda h, p, f: [_whole(h, p, f) + b"\x00"]),
    "final_count": _corrupt(lambda h, p, f: [_whole(h, p, f[:-2] + (int.from_bytes(f[-2:], "big") + 1).to_bytes(2, "big"))]),
    # 0x04, since 0x03 is the empty member frame from format version 2.
    "frame_type": _corrupt(lambda h, p, f: [_whole(h, [b"\x04" + p[0][1:], *p[1:]], f)]),
    # The header declares every member and the last one's frame is never sent; the final frame counts the members sent,
    # so only the check that every declared member arrived refuses it.
    "never_send_last": _corrupt(lambda h, p, f: [_whole(h, p[:-1], f[:-2] + (int.from_bytes(f[-2:], "big") - 1).to_bytes(2, "big"))]),
}


def _body(member: list[Any]) -> bytes:
    """A seed member's body: its text, repeated to its size when the seed gives one."""
    body = str(member[1]).encode()
    if len(member) < 3:
        return body
    size = int(member[2])
    return (body * size)[:size]


def frame_cases(doc: dict[str, Any]) -> list[tuple[str, str, str]]:
    """corpus/manifest.yaml's seeds as (seed name, expected outcome, hexadecimal stream), each stream written by
    frames.write and broken by its seed's named corruption."""
    out: list[tuple[str, str, str]] = []
    for seed in doc["seeds"]:
        members = [(m[0], _body(m)) for m in seed["members"]]
        out.extend((seed["name"], seed["expect"], raw.hex()) for raw in FRAME_CORRUPTIONS[seed.get("corrupt", "none")](members, seed.get("caps")))
    return out


def frame_seeds(doc: dict[str, Any]) -> list[str]:
    """corpus/manifest.yaml's seeds as hexadecimal streams."""
    return [stream for _, _, stream in frame_cases(doc)]


@dataclass(frozen=True)
class FrameLayout:
    """Where a stream's fields sit, read loosely; see _frame_layout."""

    caps: list[tuple[int, int]]
    lengths: list[tuple[int, int]]
    spans: list[tuple[int, int]]
    declared: dict[bytes, int]
    final_end: int | None


def _frame_layout(raw: bytes) -> FrameLayout:
    """Where a stream's fields sit, read loosely: (offset, cap) of each header cap field, (offset, declared cap) of each
    member frame's length field, each member frame's (start, end), each header name's declared cap, and the offset just
    past a complete final frame that follows the member frames, or None. It stops at the first byte it cannot place."""
    caps: list[tuple[int, int]] = []
    lengths: list[tuple[int, int]] = []
    spans: list[tuple[int, int]] = []
    declared: dict[bytes, int] = {}
    if len(raw) < 6:
        return FrameLayout(caps, lengths, spans, declared, None)
    at = 6
    for _ in range(int.from_bytes(raw[4:6], "big")):
        if at >= len(raw) or at + 1 + raw[at] + 8 > len(raw):
            return FrameLayout(caps, lengths, spans, declared, None)
        field = at + 1 + raw[at]
        caps.append((field, int.from_bytes(raw[field : field + 8], "big")))
        declared[raw[at + 1 : field]] = caps[-1][1]
        at = field + 8
    while at + 2 <= len(raw) and raw[at] == frames.MEMBER:
        field = at + 2 + raw[at + 1]
        if field + 8 > len(raw):
            break
        end = field + 8 + int.from_bytes(raw[field : field + 8], "big") + 32
        if end > len(raw):
            break
        lengths.append((field, declared.get(raw[at + 2 : field], 0)))
        spans.append((at, end))
        at = end
    # The final frame is its type byte, a 4 byte exit status and a 2 byte count.
    final_end = at + 7 if at + 7 <= len(raw) and raw[at] == frames.FINAL else None
    return FrameLayout(caps, lengths, spans, declared, final_end)


def _frame_op(fn: Callable[[bytes, random.Random], bytes]) -> Callable[[str, random.Random], str]:
    def op(value: str, rng: random.Random) -> str:
        return fn(bytes.fromhex(value), rng).hex()

    op.__name__ = fn.__name__
    return op


@_frame_op
def flip_bit(raw: bytes, rng: random.Random) -> bytes:
    if not raw:
        return raw
    at = rng.randrange(len(raw))
    return raw[:at] + bytes([raw[at] ^ (1 << rng.randrange(8))]) + raw[at + 1 :]


@_frame_op
def cut(raw: bytes, rng: random.Random) -> bytes:
    return raw[: rng.randrange(len(raw))] if raw else raw


@_frame_op
def rewrite_length(raw: bytes, rng: random.Random) -> bytes:
    """A header cap or a member's body length set to 0, the cap, one over the cap or the largest 64 bit value."""
    layout = _frame_layout(raw)
    caps, lengths = layout.caps, layout.lengths
    if not caps + lengths:
        return raw
    at, cap = rng.choice(caps + lengths)
    return _set_u64(raw, at, rng.choice([0, cap, min(cap + 1, U64_MAX), U64_MAX]))


@_frame_op
def duplicate_frame(raw: bytes, rng: random.Random) -> bytes:
    spans = _frame_layout(raw).spans
    if not spans:
        return raw
    start, end = rng.choice(spans)
    return raw[:end] + raw[start:end] + raw[end:]


@_frame_op
def drop_frame(raw: bytes, rng: random.Random) -> bytes:
    spans = _frame_layout(raw).spans
    if not spans:
        return raw
    start, end = rng.choice(spans)
    return raw[:start] + raw[end:]


@_frame_op
def swap_members(raw: bytes, rng: random.Random) -> bytes:
    spans = _frame_layout(raw).spans
    if len(spans) < 2:
        return raw
    (a, b), (c, d) = sorted(rng.sample(spans, 2))
    return raw[:a] + raw[c:d] + raw[b:c] + raw[a:b] + raw[d:]


FRAME_OPERATORS: list[Callable[[str, random.Random], str]] = [flip_bit, cut, rewrite_length, duplicate_frame, drop_frame, swap_members]


class Counted:
    """A byte stream that counts the bytes it hands out and the largest single read asked of it."""

    def __init__(self, raw: bytes) -> None:
        self._raw = io.BytesIO(raw)
        self.size = len(raw)
        self.given = 0
        self.largest = 0

    def read(self, n: int = -1) -> bytes:
        # A read with no size asks for the whole stream, however large.
        self.largest = max(self.largest, n if n >= 0 else sys.maxsize)
        out = self._raw.read(n)
        self.given += len(out)
        return out


def frame_manifest(manifest: dict[str, int]) -> Callable[[str], Measurement]:
    """A frame stream through Knight's frame reader against a fixed manifest: refused, or every member it yields verified
    and every member its header declared yielded.

    The reader is looked up on each call, so a test can point the measurement at a broken one.
    """

    def measure(value: str) -> Measurement:
        raw = bytes.fromhex(value)
        stream = Counted(raw)
        declared = int.from_bytes(raw[4:6], "big") if len(raw) >= 6 and raw[:4] in (frames.MAGIC, frames.MAGIC_V1) else 0
        # A reader goes through the member frames in order, so the nth member it yields is the nth frame the stream carries.
        layout = _frame_layout(raw)
        spans = layout.spans
        members: list[frames.Member] = []
        problems: list[str] = []
        try:
            for item in frames.read(stream, manifest):
                if not isinstance(item, frames.Member):
                    continue
                start, end = spans[len(members)] if len(members) < len(spans) else (0, 0)
                carried = raw[end - 32 - len(item.data) : end - 32], raw[end - 32 : end]
                # The name bytes of the frame this member came from, and the cap its header declared for the yielded name.
                named = raw[start + 2 : start + 2 + raw[start + 1]] if end else b""
                header_cap = layout.declared.get(item.name.encode(), 0)
                if item.name not in manifest:
                    problems.append(f"the reader yielded {item.name!r}, which is not in the manifest")
                elif not 0 < len(item.data) <= manifest[item.name]:
                    problems.append(f"the reader yielded {item.name!r} at {len(item.data)} bytes, over its cap {manifest[item.name]} or empty")
                elif len(item.data) > header_cap:
                    problems.append(f"the reader yielded {item.name!r} at {len(item.data)} bytes, over the cap its header declared, {header_cap}")
                elif end and named != item.name.encode():
                    problems.append(f"the reader yielded {item.name!r} for a member frame named {named!r}")
                elif not end or carried != (item.data, hashlib.sha256(item.data).digest()) or item.sha256 != carried[1].hex():
                    # The hash is checked against the 32 bytes the stream carries after the body, not the reader's own digest.
                    problems.append(f"the reader yielded {item.name!r}, whose body and SHA-256 the stream does not carry")
                elif item.name in {m.name for m in members}:
                    problems.append(f"the reader yielded {item.name!r} twice")
                members.append(item)
            signature: tuple[Any, ...] = ("accepted", len(members))
        except frames.FrameError as exc:
            signature = ("refused", exc.reason)
        except Exception as exc:
            # Anything the reader raises other than a FrameError is a violation.
            return Measurement(("raised", type(exc).__name__), f"the reader raised {type(exc).__name__}: {str(exc)[:80]}")
        if len(members) > declared:
            problems.append(f"the reader yielded {len(members)} members, the header declared {declared}")
        if stream.largest > frames.CHUNK:
            problems.append(f"the reader asked the stream for {stream.largest} bytes in one read")
        # An accepted stream is read to its last byte, and its last byte ends the final frame that follows the member frames.
        if signature[0] == "accepted" and stream.given != stream.size:
            problems.append(f"the reader accepted a stream it stopped at byte {stream.given} of {stream.size}")
        elif signature[0] == "accepted" and layout.final_end != len(raw):
            after = "no final frame" if layout.final_end is None else f"{len(raw) - layout.final_end} bytes"
            problems.append(f"the reader accepted a stream with {after} after its final frame")
        # An accepted stream carries every member its header declared, once each.
        never = sorted(set(layout.declared) - {m.name.encode() for m in members}) if signature[0] == "accepted" else []
        if never:
            problems.append(f"the reader accepted a stream whose header declared {never!r}, which never arrived")
        return Measurement(signature, problems[0] if problems else None)

    return measure
