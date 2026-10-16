#!/usr/local/bin/python
"""Knight's same-host web crawler, run inside the hardened crawler image.

It crawls one origin: the address the gate approved, on one port, with the
in-scope name sent as the Host header. The egress guard already drops
traffic to any other address; this script also refuses to queue a URL for
any other scheme, address or port, so the crawl never even tries.

Scrapling does the fetching (its HTTP fetcher), the link following and the
backoff: AutoThrottle slows the crawl down when the site answers slowly or
starts blocking, and the crawl never sends faster than the scope's rate.

Output is JSON Lines on stdout, one record per fetched page, then one summary
record. Every value is capped here and again by Knight's parser, which treats
the whole output as untrusted. Logs go to stderr only.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from urllib.parse import urljoin, urlsplit


MAX_FIELD = 256
MAX_LIST = 64
MAX_LINKS = 256  # links read from one page
MAX_OUTPUT = 8 * 1024 * 1024  # bytes this crawler writes in all; it stops at the cap
UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\u061c]")
# The discovery files first: with one request at a time, the links they list are queued before the
# home page's links can fill the request budget.
SEEDS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/")


def cap(value: object) -> str:
    """Control, format and separator characters out first, so JSON escaping cannot grow a field."""
    return UNSAFE.sub("", str(value or ""))[:MAX_FIELD]


def origin_path(url: str, scheme: str, address: str, port: int) -> str | None:
    """The path and query of a URL on this one origin, or None for any other place or a URL that does not parse."""
    try:
        parts = urlsplit(url)
        url_port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    if parts.scheme != scheme or parts.hostname is None or parts.username is not None or parts.password is not None:
        # Credentials in a link would let the page choose the crawler's Authorization header.
        return None
    if parts.hostname.strip("[]") != address or url_port != port:
        return None
    path = parts.path or "/"
    if path.startswith("//") or "\\" in path:
        return None
    return path + (f"?{parts.query}" if parts.query else "")


def args() -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="crawl")
    p.add_argument("--address", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scheme", choices=("http", "https"), required=True)
    p.add_argument("--max-pages", type=int, required=True)
    p.add_argument("--rate", type=float, required=True, help="requests per second, at most")
    return p.parse_args()


def main() -> int:
    # Imported here so the origin check can be tested without Scrapling installed.
    from scrapling.fetchers import FetcherSession
    from scrapling.spiders import Request, Response, Spider

    a = args()
    if not 1 <= a.port <= 65535 or not 1 <= a.max_pages <= 500 or not 0 < a.rate <= 10000:
        print("out of range: port must be 1 to 65535, max-pages 1 to 500, rate above 0 and at most 10000", file=sys.stderr)
        return 2
    # The scope's rate is a ceiling for every tool; one crawler never needs more than 10 requests a second.
    a.rate = min(a.rate, 10.0)
    netloc = f"[{a.address}]:{a.port}" if ":" in a.address else f"{a.address}:{a.port}"
    origin = f"{a.scheme}://{netloc}"
    seen: set[str] = set()
    queued: set[str] = set()
    pages = 0
    written = 0

    def same_origin(url: str) -> str | None:
        return origin_path(url, a.scheme, a.address, a.port)

    def emit(record: dict) -> bool:
        """Write one record unless the output budget is spent; False means stop."""
        nonlocal written
        line = json.dumps(record, sort_keys=True)
        if written + len(line) + 1 > MAX_OUTPUT:
            return False
        print(line, flush=True)
        written += len(line) + 1
        return True

    class Crawl(Spider):
        name = "knight"
        # The seeds count against max_pages like every other request.
        start_urls = [origin + s for s in SEEDS][: a.max_pages]
        concurrent_requests = 1
        download_delay = 1.0 / a.rate
        autothrottle_enabled = True
        autothrottle_start_delay = 1.0 / a.rate
        logging_level = logging.WARNING
        # Back off when the site pushes back, then move on: no retry, with the delay capped at 5 seconds.
        max_blocked_retries = 0  # a retry would be a request max_pages never counted
        autothrottle_max_delay = max(5.0, 2.0 / a.rate)

        async def is_blocked(self, response: Response) -> bool:
            # Only "slow down" answers count as blocking. A 401, 403 or 404 is an answer, and the page is recorded.
            return response.status in (429, 503)

        def configure_sessions(self, manager) -> None:
            # The in-scope name goes in the Host header; the connection goes to the approved address.
            # No browser impersonation and no disguised headers: the fetch profile says who it is,
            # so the client can match this traffic to their own logs. Disguise belongs to the stealth profile.
            host = a.host if a.port in (80, 443) else f"{a.host}:{a.port}"
            manager.add(
                "default",
                FetcherSession(
                    impersonate=None,
                    stealthy_headers=False,
                    # Compressed bodies stay allowed: asking for identity broke real servers (Juice Shop's /ftp
                    # listing). A body that inflates past the container's memory limit ends this crawl, never Knight.
                    headers={"Host": host, "User-Agent": "knight-crawler (authorized security test)"},
                    verify=False,
                    follow_redirects=False,
                    timeout=20,
                    retries=1,
                ),
            )

        async def parse(self, response: Response):
            nonlocal pages
            path = same_origin(str(response.url))
            if path is None or path in seen or pages >= a.max_pages:
                return
            seen.add(path)
            pages += 1
            headers = {k.lower(): v for k, v in (response.headers or {}).items()}
            record = {
                "kind": "page",
                "path": cap(path),
                "status": int(response.status),
                "content_type": cap(headers.get("content-type")),
                "server": cap(headers.get("server")),
                "powered_by": cap(headers.get("x-powered-by")),
                "location": cap(headers.get("location")),
                "title": cap(response.css("title::text").get() if "html" in headers.get("content-type", "") else ""),
                "forms": [],
                "scripts": [],
            }
            links: list[str] = []
            if "html" in headers.get("content-type", ""):
                for form in response.css("form")[:MAX_LIST]:
                    record["forms"].append({
                        "action": cap(form.attrib.get("action")),
                        "method": cap((form.attrib.get("method") or "get").lower()),
                        "inputs": [cap(i.attrib.get("name")) for i in form.css("input, select, textarea")[:MAX_LIST] if i.attrib.get("name")],
                    })
                record["scripts"] = [cap(s) for s in response.css("script::attr(src)").getall()[:MAX_LIST]]
                links = (response.css("a::attr(href), link::attr(href)").getall() + record["scripts"])[:MAX_LINKS]
            elif path == "/robots.txt" and response.status == 200:
                for line in response.body.decode("utf-8", "replace").splitlines()[:MAX_LINKS]:
                    key, _, value = line.partition(":")
                    if key.strip().lower() in ("allow", "disallow", "sitemap") and value.strip():
                        links.append(value.strip())
            elif path == "/sitemap.xml" and response.status == 200:
                links = response.css("loc::text").getall()[:MAX_LINKS]
            if headers.get("location"):
                links.append(headers["location"])
            if not emit(record):
                # The output budget is spent: record nothing more and queue nothing more.
                pages -= 1
                a.max_pages = 0
                return
            for link in links:
                try:
                    url = urljoin(origin + path, link.strip().split("#")[0])
                except ValueError:
                    continue
                target = same_origin(url)
                # max_pages bounds requests, not just records: every queued URL counts.
                if target is None or target in seen or target in queued or len(queued) + 1 > a.max_pages:
                    continue
                queued.add(target)
                yield Request(url, callback=self.parse)

    queued.update(s for s in SEEDS[: a.max_pages])
    Crawl().start()
    print(json.dumps({"kind": "summary", "pages": pages, "origin_port": a.port, "scheme": a.scheme}, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
