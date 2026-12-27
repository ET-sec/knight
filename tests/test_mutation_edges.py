"""Tests found by the second mutation round on the tool attach fixes."""


import asyncio
import json
import shutil
import subprocess

import pytest

import dockerargv
from knight import daemons, images, layout, parse
from test_crawler import ORIGIN, Response, World, crawl, crawler, out_records  # noqa: F401

BOUNDARY = ["\x00", "\x1f", "\x7f", "\x9f", "؜", "​", "‏", " ", "‮", "⁠", "⁯", "﻿"]


@pytest.mark.parametrize("c", BOUNDARY)
def test_cap_strips_every_range_boundary(crawler, c):
    assert crawler.cap("a" + c + "b") == "ab"


@pytest.mark.parametrize("c", BOUNDARY)
def test_parser_strips_every_range_boundary(c):
    assert parse.clean("a" + c + "b") == "ab"


def _site(n):
    return {ORIGIN + "/": {"links": [f"/p{i}" for i in range(n)]}, **{ORIGIN + f"/p{i}": {"title": "t" * 50} for i in range(n)}}


# The lines that end a crawl that reached its target and stand outside the budget: the summary and the count of requests.
CLOSING = 2


def _lines(crawl, capsys, monkeypatch, cap):
    monkeypatch.setattr(crawl.mod, "MAX_OUTPUT", cap)
    crawl(_site(5))
    return capsys.readouterr().out.splitlines()


def test_output_budget_is_exact_at_the_boundary(crawl, capsys, monkeypatch):
    full = _lines(crawl, capsys, monkeypatch, 10**9)[:-CLOSING]
    k = 6
    exact = sum(len(line) + 1 for line in full[:k])
    assert len(_lines(crawl, capsys, monkeypatch, exact)) - CLOSING == k
    assert len(_lines(crawl, capsys, monkeypatch, exact - 1)) - CLOSING == k - 1


def test_nothing_is_written_after_the_budget_stops(crawl, capsys, monkeypatch):
    big, small = ORIGIN + "/big", ORIGIN + "/small"
    site = {
        ORIGIN + "/robots.txt": {"headers": {"Content-Type": "text/plain"}, "body": b"Disallow: /big\nDisallow: /small\n"},
        big: {"title": "t" * 250}, small: {},
    }
    crawl(site)
    full = capsys.readouterr().out.splitlines()[:-CLOSING]
    paths = [json.loads(line)["path"] for line in full]
    before = sum(len(line) + 1 for line, p in zip(full, paths, strict=True) if p not in ("/big", "/small"))
    small_len = len(full[paths.index("/small")]) + 1
    monkeypatch.setattr(crawl.mod, "MAX_OUTPUT", before + small_len)
    crawl(site)
    got = [r.get("path") for r in out_records(capsys) if r["kind"] == "page"]
    assert "/big" not in got and "/small" not in got


def test_a_link_with_a_broken_ipv6_host_is_skipped(crawl, capsys):
    crawl({ORIGIN + "/": {"links": ["http://[bad/", "/after"]}})
    assert ORIGIN + "/after" in World.fetched


def _yielded(crawl, url, spec):
    # The crawler parses the body it kept; the fake Selector answers from the site spec for that URL.
    World.site[url] = spec

    async def collect():
        return [r.url async for r in World.spider.parse(Response(url, spec))]
    return asyncio.run(collect())


def test_links_per_page_cap_is_256_for_html_robots_and_sitemap(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "SEEDS", ("/",))
    crawl({}, max_pages=500)
    assert len(_yielded(crawl, ORIGIN + "/x", {"links": [f"/h{i}" for i in range(300)]})) == 256
    body = "".join(f"Disallow: /r{i}\n" for i in range(300)).encode()
    crawl({}, max_pages=500)
    assert len(_yielded(crawl, ORIGIN + "/robots.txt", {"headers": {"Content-Type": "text/plain"}, "body": body})) == 256
    crawl({}, max_pages=500)
    assert len(_yielded(crawl, ORIGIN + "/sitemap.xml", {"headers": {"Content-Type": "application/xml"}, "locs": [ORIGIN + f"/s{i}" for i in range(300)]})) == 256


def test_crawler_output_cap_leaves_room_under_the_parser_input_cap(crawler):
    assert crawler.MAX_OUTPUT + 4096 <= parse.MAX_INPUT


def _doc(path):
    return (json.dumps({"kind": "page", "path": path, "status": 200}) + "\n" + json.dumps({"kind": "summary", "pages": 1}) + "\n").encode()


def test_parser_accepts_brackets_in_a_path():
    assert parse.parse("scrapling_crawl_v1", _doc("/search?q=[x]"))[0]["path"] == "/search?q=[x]"


def test_local_drops_any_scheme_and_keeps_a_url_inside_an_on_origin_query():
    assert parse._local("x-y:payload") is None and parse._local("a.b:1") is None and parse._local("a+b:1") is None
    # A URL inside the query of an on-origin path stays: the path still points at this origin.
    assert parse._local("/r?next=http://evil.example") == "/r?next=http://evil.example"
    assert parse._local("/ok") == "/ok"


def _box(tmp_path):
    box = layout.folder("box", tmp_path)
    box.mkdir(parents=True)
    (box / "Dockerfile").write_text("FROM scratch\n")


def test_a_label_sharing_only_the_short_prefix_is_rebuilt(tmp_path, monkeypatch):
    _box(tmp_path)
    full = images.source_sha256("box", tmp_path)
    calls = []
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: calls.append(dockerargv.sub(cmd)) or subprocess.CompletedProcess(cmd, 0, full[:16] + "0" * 48 if dockerargv.sub(cmd) == "image" else "", ""))
    images.ensure("box", tmp_path, daemon=daemons.lanes())
    assert calls == ["image", "build"]


def test_ensure_returns_the_same_tag_as_tag(tmp_path, monkeypatch):
    _box(tmp_path)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    # The tag is missing: its inspect fails and its image ls lists nothing (images._labelled).
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1 if dockerargv.args(cmd)[:2] == ["image", "inspect"] else 0, "", ""))
    assert images.ensure("box", tmp_path, daemon=daemons.lanes()) == images.tag("box", tmp_path)
