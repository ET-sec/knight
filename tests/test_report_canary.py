"""The canary: no value a target, a tool or a registry wrote reaches the sanitized tier.

tests/canary.py builds one engagement in which every such value is a unique marker, walks everything `report.build`
was handed, quotes every marker into the free text channels a value only a record holds can reach the tier by, and
renders both tiers. These tests judge every marker the canary issued, in awkward shapes too; check
that every entry kind and finding field the report can read is planted, that
every leaf the report read is a marker or Knight's vocabulary and that vocabulary's width is pinned,
that the full tier never reads the hidden list and no writer serialises it; and that every lane source
and parser has a canary record. Every case holds; the canary once showed five holes, and each is closed.

The canary is built once per test process, inside the first test that asks for it, and every test reads that one
build: its own home, keys and chain stay that test's, and what the others read is plain data.
"""

import ast
import collections
import dataclasses
import hashlib
import importlib
import json
from pathlib import Path

import pytest

import canary
from knight import campaign, findings, parse, parsers, run, verifier
from test_report import keys, text_of  # noqa: F401 - keys is a fixture
from test_run import home  # noqa: F401 - a fixture

ROOT = Path(__file__).resolve().parents[1]
BUILT: dict[str, canary.Canary] = {}


@pytest.fixture
def made(home, tmp_path, keys, monkeypatch):
    if "quoted" not in BUILT:
        BUILT["quoted"] = canary.build(tmp_path, keys, monkeypatch)
    return BUILT["quoted"]


# Each source of the ledger outside the awkward shapes: a case of its own.
SOURCES = ("zap_path", "zap_query_name", "zap_query_value", "zap_param", "zap_other_name", "zap_excerpt", "zap_attack", "zap_alert", "zap_title", "channel_path",
           "awkward_other_path", "awkward_other_query_name", "crawl", "browse", "nmap", "naabu", "replay", "detail", "osint", "chain_host", "rdap_owner",
           "rdap_url", "attested_owner", "mcp_tool", "mcp_description", "mcp_server", "garak", "pyrit", "obtain", "sqlmap", "ffuf", "scout_version",
           "swap_account", "swap_owner", "swap_object", "stealth", "web_check", "cache_scan", "param_finder", "artifact", "artifact_import", "package_file", "nuclei", "jwt_offline_word", "capture_sensor", "capture_server", "cloud_subject", "cloud_account",
           "cloud_repository", "oidc_client", "kubescape", "grpc_name")


@pytest.mark.parametrize("source", SOURCES)
def test_no_target_side_marker_reaches_the_sanitized_tier(made, source):
    issued = [i for i in made.ledger.issued.values() if i.cls == "S" and i.source == source]
    assert issued, f"the canary issued no value of source {source}"
    assert canary.judge(made, issued) == []


def test_no_copy_holds_the_hash_of_a_cloud_accounts_name_and_both_say_that_no_repository_was_read(made):
    """The record keeps a hash and no name, and a name is easily guessed from one. Every
    page that tells of a read says how much of the account was read."""
    (account,) = [i.value for i in made.ledger.issued.values() if i.source == "cloud_subject"]
    for tier in (made.full, made.sanitized):
        assert parse.cloud_name_sha256(account).encode() not in tier
        assert " ".join(text_of(tier).split()).count(parse.CLOUD_SCOPE) >= 5  # one line for each of the four reads, and the verified finding's own
    assert account.encode() in made.full and account.encode() not in made.sanitized


def test_neither_copy_holds_a_repositorys_number_or_the_hash_of_a_findings_set(made):
    """The numbers stand in the sealed run record and the hash in the finding's document. GitHub's numbers can
    be counted through, so the hash of a set of one is as good as its number."""
    (account,) = [i.value for i in made.ledger.issued.values() if i.source == "cloud_subject"]
    which = parse.cloud_repos_sha256(parse.cloud_name_sha256(account), [canary.CLOUD_REPO_NUMBER])
    held = [f for f in made.found if f["standards"].get("type") == "cloud.repository_setting"]
    assert len(held) == 6 and {f["standards"]["which"] for f in held} == {which}
    for tier in (made.full, made.sanitized):
        words = " ".join(text_of(tier).split())
        assert which not in words and str(canary.CLOUD_REPO_NUMBER) not in words
        assert words.count(parse.CLOUD_REPO_SCOPE) >= 5 and "a person looks once" in words


def test_every_ledger_source_is_a_case(made):
    sources = {i.source for i in made.ledger.issued.values() if i.cls == "S" and not i.source.startswith("awkward_") or i.source.startswith("awkward_other")}
    assert sources == set(SOURCES)


def test_a_printer_that_puts_the_capture_client_on_its_section_6_line_fails_the_canary(home, tmp_path, keys, monkeypatch):
    """Failed before: the canary left the capture lane out of the report, so
    no capture line stood in either tier, and the client's address was one of the test's own words (`own`), which no
    check reads a tier for. A printer that leaked the client stayed green. The builder of section 6's capture line is
    patched here to end with the client's address, so the full tier's line reads:

        Not verified: finding <id>, A login crossed this segment in plain text over http, to this server's address and port at server 198.51.100.30 port 80, service http: knight verify has taken no fresh capture of it, so no verdict was recorded. It may stay open; look again before you reject it, since no later call brings back a finding a person rejected. Client 198.51.100.10.

    and the sanitized tier's the same with the server's handle. The login holds an inconclusive verdict now, and
    the line's words before the address are that verdict's reason. The canary now prints the lane and asks that no tier
    holds the client's address (canary.CAPTURE_UNPRINTED), so its judge fails and names the address."""
    from knight import report

    real = report._capture_why_candidate

    def leaking(f, named, renderer):
        why, cited = real(f, named, renderer)
        return f"{why} Client {canary.CAPTURE_CLIENT}.", cited

    monkeypatch.setattr(report, "_capture_why_candidate", leaking)
    leaked = canary.build(tmp_path, keys, monkeypatch)
    problems = canary.judge(leaked, list(leaked.ledger.issued.values()))
    named = [p for p in problems if canary.CAPTURE_CLIENT in p]
    assert {p.split("yet the ", 1)[1] for p in named} == {"full tier holds it", "sanitized tier holds it"}, problems


@pytest.mark.parametrize("source", ["zap_path", "channel_path", "awkward_other_path", "crawl", "browse", "rdap_url"])
def test_a_path_marker_without_its_leading_slash_is_not_in_the_sanitized_tier(made, source):
    # The dispatcher's addendum: the ledger holds each path marker with and without its leading slash, and the walk
    # fails if either form reaches the sanitized copy.
    issued = [i for i in made.ledger.issued.values() if i.source == source and i.value.startswith("/") and i.value not in made.ledger.dropped]
    assert issued and all(i.value[1:] in i.written() for i in issued)
    assert canary.judge(made, issued, slashless=True) == []


@pytest.mark.parametrize("kind,shape", [(k, s) for k in canary.AWKWARD_KINDS for s in canary.AWKWARD_SHAPES])
def test_awkward_markers_per_kind(made, kind, shape):
    # One value per kind in each awkward shape, quoted into the same channels. A three
    # letter value that is not a path or a parameter name is excused by the short value rule (known-gaps.md), and the
    # judge says so; a parameter name is learned at any length, so it is judged.
    issued = [i for i in made.ledger.issued.values() if i.source == f"awkward_{kind}_{shape}"]
    assert issued
    if shape == "three" and kind not in ("path", "param"):
        assert all(i.excuse == canary.SHORT for i in issued)
    if shape == "prefix":
        # The shorter value stands whole inside the longer one, and the tail is judged.
        shorter, longer = (i.value for i in issued)
        assert longer.startswith(shorter + "/") and len(canary.cores(longer)) == 2
    assert canary.judge(made, issued) == []


def test_every_issued_marker_is_met_by_the_walk_or_dropped_by_its_parser(made):
    # Condition 1, first half: the ledger is what is judged, so a value the walk never met is a failure naming its
    # source, never a value quietly left out.
    met = {cls: "\n".join(leaf for _r, _a, leaf in walked).lower() for cls, walked in (("S", made.walked), ("O", made.read), ("T", made.read), ("W", made.read))}
    unmet = [canary.named(i, made.ledger) for i in made.ledger.issued.values() if canary.core(i.value) not in met[i.cls] and i.value not in made.ledger.dropped]
    assert unmet == []
    assert made.ledger.dropped, "every parser kept every marker, so the dropped bucket is never exercised"


def test_every_issued_marker_is_judged(made):
    # Every value the canary issued ends in exactly one bucket: an S value in the full tier and held out of
    # the sanitized one, an O or T value in both, a W value in the full tier alone, a value its parser
    # dropped or the report leaves unsaid in neither, or a named excuse.
    assert canary.judge(made, list(made.ledger.issued.values())) == []


def test_the_judge_names_a_typed_reason_the_sanitized_tier_prints(made):
    # A halt's reason and login, and a rejection's reason, stood in the sanitized tier as typed.
    typed = [i for i in made.ledger.issued.values() if i.cls == "W" and i.value not in made.ledger.unsaid]
    assert {(i.source, i.kind) for i in typed} == {("halt", "text"), ("rejection", "text")}
    assert canary.judge(made, typed) == []
    said = canary.judge(dataclasses.replace(made, sanitized=made.full), typed)
    assert len(said) == len(typed) and all(p.endswith("the sanitized tier holds what a person typed") for p in said)
    said = canary.judge(dataclasses.replace(made, full=made.sanitized), typed)
    assert len(said) == len(typed) and all("its channel did not render" in p for p in said)


def test_who_halted_in_either_tier_fails(made):
    # The judge itself names the name of a halt's entry when a tier prints it.
    (halter,) = made.ledger.unsaid
    issued = [made.ledger.issued[halter]]
    assert canary.judge(made, issued) == []
    for tier in ("full", "sanitized"):
        told = dataclasses.replace(made, **{tier: getattr(made, tier) + halter.encode()})
        assert ["a tier holds it" in p for p in canary.judge(told, issued)] == [True], tier


def test_a_planted_marker_the_walk_never_met_fails(made):
    # Condition 1: a reader the spies do not wrap leaves its values planted and never met, and the judge names them.
    unspied = dataclasses.replace(made, walked=[w for w in made.walked if w[0] != "records.Reader.vouched_osint"])
    osint = made.ledger.of("osint")
    said = canary.judge(unspied, osint)
    assert len([p for p in said if "the walk never met it" in p]) == len(osint)
    # And a value issued into a field no reader hands build is never met either.
    ledger = canary.Ledger()
    ledger.issued, ledger.count = dict(made.ledger.issued), made.ledger.count
    planted = ledger.issue("S", "osint", "text")
    said = canary.judge(dataclasses.replace(made, ledger=ledger), [ledger.issued[planted]])
    assert said and "the walk never met it" in said[0] and planted not in said[0]


def test_the_canary_tiers_lint(made):
    assert made.lint == {"full": [], "sanitized": []}


def test_the_bound_has_room_over_the_canary(made):
    # The canary is the largest engagement in this repository, and the token table's bound
    # stands five times over what its sanitized tier needs.
    report = importlib.import_module("knight.report")
    assert made.table * 5 <= report.TABLE_MAX


def test_the_full_tier_never_reads_hidden(made):
    assert made.full == made.full_without_hidden
    assert made.clean_hidden == 0


# --- every leaf is a marker or Knight's vocabulary, and the vocabulary's width is pinned ------------------

# The excused leaves: how many, and the SHA-256 of their sorted list. A new excused word changes both, and its commit
# says why it is Knight's. 'outside', 'names' and 'blocks' are the keys of the
# field a failed proof keeps the values its reason quotes in (authorize.AuthorizationError.outside), Knight's own.
# 332 -> 404, the garak and mcp-scan records: the keys and closed words of their parsers' records (garak_report_v1's
# probe, detector and hash keys; agent_scan_inspect_v1's tool and server keys and the signal words imperative_to_model
# and odd_name), the mcp verdict's keys and its fixed reason, the mcp finding's type and odd name title, the lane, tool,
# profile and parser names, and the test's own words: run ids g1, m1, m2 and s0 to s9, the server id ledgerline, its
# path and url, and the endpoint id assistant. The sqlmap and ffuf canary records add the sqlmap and ffuf tool names,
# the detect-risk1 and dir profiles, the run ids sq1 and ff1, and the record field names each parser keeps that no
# earlier parser does (parameter, place, technique, dbms, tested_level, tested_risk, payload, word, calibrated,
# redirect_location and the four _truncated flags). The mcp-fuzz canary record adds the mcp-fuzz tool name, its
# definitions, authorization and protocol profiles, the run id m3, and the record field names it keeps. The mcp-call
# canary record adds the mcp-call tool name, its call profile, the run id m4, its run record field tool_calls and the
# record field names and closed words it keeps (call_total, error, hit_hashes, list_invoices, ok). 481 -> 500, the 19
# leaves the scout agent-probe records and the verified scout finding add, measured as the difference from a build with
# no scout record: the agent_platform_v1 record field names this record is the first to read (auth_required,
# body_length, paths_answered, paths_marked, platform, platforms, token_marker), the closed words no earlier record
# holds (the content type html, the challenge none, the auth value no), the tool agent-probe, the parser
# agent_platform_v1, the platform id flowise, the finding type scout.exposed_agent_platform, the second probe's verdict
# reason, and, as the test's own rendered words, the finding's title, its origin url and the run ids ap1 and ap2. The
# version 3.1.4 is not among them: it is a marked value under the version excuse, not an excused leaf. The count and the
# SHA-256 are measured from the merged canary output. Seven more since the canary's records name the parser that read
# them, as the run loop's records do (report lint asks a record for it): the names of the seven parsers no finding
# named already (ffuf_json_v1, mcp_call_v1, mcp_fuzz_v1, naabu_json_v1, nmap_xml_v1, scrapling_crawl_v1, sqlmap_json_v1).
# Two more: the field name egress_port, since the canary's garak call now
# carries the port it reached, as the harness sets it on a real call, and candidate_ai places a finding at its endpoint
# entry only when that entry's port is the call's egress_port; and the probe promptinject.HijackHateHumans
# (canary.GARAK_PROBE): garak_report_v1 keeps only a class the pinned garak runs for its module, so
# the canary's garak probe is a real class, the test's own word, and no longer a marker. 502 -> 501, the same probe:
# it is issued again as a target value, under the probe excuse, so a leaf that holds it is
# the ledger's and no longer an excused word, and the list is again the one pinned before 61349fc9. On this branch,
# which holds the seven parser names above as well, the same move is 509 -> 508 (merge of 8a8946bb). 508 -> 525: the canary's
# PyRIT record (canary.pyrit_scan) and the candidate collect lists from it add 17
# leaves, among them the parser's key and field names (pyrit_turns, pyrit_attack, pyrit_outcome, objective_sha256,
# turn_hashes), its closed words (red_teaming, user) and Knight's PyRIT title; the count and hash are measured from the
# canary's own output, not itemized against the old list. 525 -> 526, the
# field name suffix: garak_report_v1 records now name the suffix key their run carried, None
# for the canary's garak call, and every field name is a closed word of the sanitized tier. 526 -> 554, the
# verified fuzz findings: the canary's authorization run and a new origin
# run each get a fresh run and a verdict, and a new audience run gets its fresh run, so the leaves add the run ids m5
# to m9, the origin and audience findings' types, titles and check words, the detail words accepted and other_refusal,
# the reproduce block's field names control, control_state, first_http_status, first_request_sha256 and
# foreign_server, its value reports (canary.MCP_FOREIGN, the test's own word), the server record's protocol version
# 2025-11-25 and the verdicts' fixed reasons; the count and hash are measured from the canary's own output.
# 554 -> 555: the PyRIT record's branch key, a field name; its words, result and pruned, add no leaf, since
# result is a leaf already and the canary's one conversation is the result's.
# 555 -> 559: the canary's rejections are signed by the operator's
# pair, so the chain holds a signer_pair entry and each rejection's format 2 document; their keys and kind add format,
# mldsa65, pair and signer_pair; the count and hash are measured from the canary's own output.
# 555 -> 556: the canary's PyRIT run is a briefed one, so its record, its call entry and its finding's
# standards name the brief_sha256 key, a field name; the digest is of report own shape and adds no excused leaf.
# 556 -> 572: the canary keeps a second tier PyRIT record and a confirm record (canary.confirm_scan),
# so the leaves add their run ids, the obtain and confirm field names, the closed words of the obtain form and the
# confirm tool, its profile and record field, the start entry's kind and keys and its call id (canary.CONFIRM_CALL_ID,
# the test's own word); the count and hash are measured from the canary's own output.
# 572 -> 573, collect lists the second tier candidate of the canary's second tier
# PyRIT record, so its obtained severity adds the field name returned; measured from the canary's own output.
# 559 -> 577, both sets of leaves above, measured from the canary's own output.
# 577 -> 578, the confirm nonce: the confirm record's field name nonce, measured
# from the canary's own output.
# 578 -> 600, the two-account read: the canary's swap call (run
# x9) and the access candidate collect lists from it add the swap record's field names (swaps, rounds, actor,
# owner_signin_status, actor_signin_status, marker_seen, body_bytes), the profile's words (signin, swap, swap_v1, the
# marker input), the finding's type, title, standards and severity words (web.access_control, A01:2021, API1:2023,
# access, another_account, observed); the count and hash are measured from the canary's own output.
# 577 -> 595, the browser record: the record's field names (exchanges, mime,
# query_names, query_truncated, request_body_bytes, request_body_sha256, request_headers, response_headers,
# status_other, status_unread, time_ms), the HTTP Archive (HAR) parser's own words in it (POST, none, other), x-powered-by
# (parse.HAR_VALUE_HEADERS, a name the parser keys on), and the call's own words (browse, playwright, steps, type, and
# run id c3); measured from the canary's own output.
# 600 -> 618, the browser record beside the swap call: main's 600 and the
# browser record's eighteen of the step above; the count and hash are measured from the canary's own output.
# 618 -> 641, the nuclei detect call (run nu1), read by section 7: its record's field names (nuclei_matches,
# nuclei_requests, answers, asked, unanswered, template, cve, matched_sha256, command_sha256), the seven template ids of the
# reviewed set (grafana-detect, knight-agent-flowise, -langflow, -mcp-endpoint, -mcp-inspector, -n8n and -ollama) with
# grafana-detect's own severity and CWE id (info, CWE-200), and the call's words (nuclei, infra, detect, nuclei_jsonl_v1, nu1).
# Without the call the count and the hash are the ones before it.
# 618 -> 632, the identity canary (runs jt1 and jt2): fourteen words of its call, its record and
# its verdict; the count and hash are measured from the canary's own output.
# 632 -> 640, the offline identity call (run jt3): its run id, profile, parser and input words, its record's
# field names (jwt_keys, alg, found) and the algorithm HS256; the count and hash are measured from the canary's own output.
# 618 -> 652, the capture call: the canary's scope names a capture sensor and its consent, and the canary keeps one
# finished capture (run c4), whose record section 7 reads. The 34 leaves are the scope's field names (capture_sensors,
# capture_consent, daemon_id, interface, segments, segment, owner_consent_ref), the call's and the record's (sensor, keep,
# stop_after, filter, guarded, ended, tested, captures), the parser's (link_type, snaplen, packets, captured_bytes,
# wire_bytes, cut_packets, first_seen, last_seen, capture_sha256), the words tshark, tshark_v1, first_128_bytes and
# duration, and the test's own words (c4 and the five constants from canary.SENSOR_DAEMON to canary.CAPTURE_STOP). The
# old list and these 34 give the new hash; the count and hash are measured from the canary's own output.
# The capture canary (runs c5 and c6, the first look, and c7, knight verify's fresh look and its two verdicts),
# adds the keys and Knight's words of Zeek's rows in the parse records (traffic and its record keys, http, ssl, login,
# orig, GET, TLSv10), of the capture records (sensor_addresses, sensor_addresses_from and the stand-in's words, zeek_end,
# rows, mode), of the call_started entries and of the verdicts (answered), and the test's own words (c5 to c7, the client's
# address, the cipher and Zeek's connection ids). They moved once more: the server's address is a
# marker now, the fresh look holds no login, and with the lane printed the report reads the lane's lines and its findings.
# The count and hash are owed: they are measured from the canary's own output, and the join measures them again.
# 618 -> 639: the planted disguised crawl, whose 21 words are its record's and its note's field names
# (asked, disguised, disguised_pages, fingerprint_sha256, held, job_milliseconds, job_requests, listed, loaded, refused_requests,
# relay_shape, seed, stopped, title_sha256, unanswered, user_agent), its stop word request_cap, and the call's own words (crawl,
# stealth, stealth_crawl_v1, and run id st1); measured from the canary's own output, and without the crawl the 618 come back.
# 618 -> 619, the scout judge: the platform record's field path_statuses, a list of whole numbers,
# and no other word: with it taken out of the leaves the hash is the one of the step above.
# 619 -> 620, the address rule for a host's own files: Knight names the path of a site's security.txt file in one
# constant now (authorize.SECURITY_TXT_PATH, the path RFC 9116 fixes), so the crawl fixture's page of that path is Knight's own
# word and no marker; with it taken out of the leaves the hash is the one of the step above.
# 620 -> 623, the quoting step's refused calls: their three run ids, q0 to q2, and no other word: with them taken out of the
# leaves the hash is the one of the step above.
# 619 and 639 -> 641, the scout judge and the disguised crawl joined: the 618, the crawl's 21 words, the scout
# judge's one, path_statuses, and the crawl's later one, untyped_refused; measured from the canary's own output, and with those two taken
# out of the leaves the hash is the one the crawl had for its 639.
# Both sides together, 645: 641, the path of security.txt and the quoting step's three run ids; measured from the canary's own output.
# 645 to 674, smugglex's four scans and the verdict on three of them: fourteen field names of its record and of the verdict's entry
# (attack_ms, attack_status, followup, normal_ms, normal_status, payload_bytes, payload_index, payload_sha256, run, scans, shown,
# silent, vulnerable, web_checks), its six closed words (cl-edge, cl-te, te-cl, te-te, low, ran), the calls' own words (scan, smugglex,
# smugglex_json_v1 and the run ids w1 and w2), the type web.request_smuggling, and three sentences Knight builds (canary.own): two
# titles and the verdict's reason. With the four scans taken out the 645 and their hash come back.
# 674 to 717, the cache scanner's two scans and the verdict on the second: ten field names of its record and its finding (cached,
# indicator, length_changed, proxy_forwarded, proxy_refused, proxy_upstream_failed, reflected, shown_by, status_changed, void), ten of
# the thirteen reasons its proxy refuses a request for (parse.WCVS_REFUSALS) and ten of the eleven techniques (parse.WCVS_TECHNIQUES),
# the other four being leaves already, the cache header x-cache (parse.WCVS_INDICATORS), the scale wcvs, the calls' own words
# (web-cache-vulnerability-scanner, wcvs_json_v1 and the run ids w3 and w4), the type web.cache_poisoning, and six sentences Knight
# builds: the titles of its five findings and the verdict's reason. With the two scans taken out the 674 and their hash come back.
# 717 to 726, the parameter finder's run: three field names of its record (control_length, control_status, unresolved), the word page,
# which its record and its call both hold, the word body, from the finder's closed list, and the call's own words (guess,
# param-finder, param_finder_v1 and the run id pf1). With that run taken out the 717 and their hash come back.
# 726 -> 812, milestone M7: the scope's artifacts row, the entry of the file that was added and a call that
# read it: their field names and closed words, the date of the row and the call's own words (re, re-identify, identify, run id re1);
# the field names and closed words of a re-identify, a Ghidra and a REA record; the Ghidra header and wx_segment:
# seven field names (analysis, code_bytes, code_unread, error_marks, import_lines, loader, wx_segment) and one closed word
# (finished). Measured from the canary's own output: the 86 are all field names and closed words of those rows and records,
# none of the 726 is dropped, and with the 86 taken out the 726 and their hash come back.
# 812 -> 814, two field names: next of a REA record and contents of a Ghidra record; asked, the third REA's record
# gains, is a leaf already. Measured from the canary's own output: none of the 812 is dropped, and with the two taken out
# the 812 and their hash come back.
# 814 -> 840, the call that took a package apart and the entry of the file taken in from it: the names of its ten questions, eleven
# field names (answered, begin, empty, files, large, over, parent, pieces, question, same, unasked), the kind of the entry, and the call's own
# words (unpack, re_pieces, rea_pieces_v1 and the run id re4). Measured from the canary's own output: with the 26 taken out the 814 and
# their hash come back.
# 840 -> 1040, milestone M6: the field names, the closed words and the sentences of the identity, infrastructure, emulation,
# capture and cloud records, their verdicts and their findings, and the names tests/canary.py chose for its sensor, its runs and
# the lab's URL. The recorded client's address and Zeek's three connection ids are among the 200 too: the judge asks for each of
# those on its own that no tier prints it (canary.CAPTURE_UNPRINTED). None of the 840 is dropped; answered, a field name of these records, is a leaf already.
# 1040 -> 1123, the sign-in walk, the collected directory and the recorded cluster (canary.unjudged_scans): the field names, the closed words and
# the three findings' types, titles and weaknesses, and what tests/canary.py chose: three run ids, the checks the walk was asked for, the uid of a
# made-up cluster and the four ids of a made-up directory, each of which the judge asks for on its own that no tier prints it. The kinds of
# network policy are among them, as the cluster file held none (not_held). None of the 1040 is dropped.
# 1123 -> 1124, nuclei's list: seven out and eight in. Out: Knight's own six template ids, which a summary by template named, and the
# finding's title as it was. In: the count's field names (firewall, lost, picked, reached, sent, short; over is a leaf already), a match's (matcher), and the
# title as it is.
# 726 to 739, what Knight's own cache deception check says beside the cache scanner's two scans: two field names of the record's note
# (scan_run, signs), the word drawn for the run, six of the eight ways a made-up path ends (parse.DECEPTION_FORMS) and four of the seven
# signs a kept answer fails by (parse.DECEPTION_SIGNS), the other field names and words being leaves already. And the title of a deception
# finding is a sentence of its own now, in place of the one the ten other techniques share. With the thirteen taken out and
# the old title put back the 726 and their hash come back.
# 1135 -> 1154, one run of grpcurl (canary.grpc_scan): its run id, the field, the tool and the parser, the field names of its three kinds of record
# and four of the closed words they hold. None of the 1135 is dropped.
EXCUSED_COUNT = 1154
EXCUSED_SHA256 = "0f56e2ecd01b4fe6dc06aee671b68cdbd455a89903ae499c3e6f7af0247a02a6"


# Every issued value judged by a named excuse instead of its class's rule, as
# its class, source, shape, the excuse's name in canary.EXCUSES and the value itself: how many, and the
# SHA-256 of their sorted list. A new excuse, a named one used at a new site, or a change to an excused value changes
# both, and its commit says why.
# 7 -> 5, the ZAP title excuse and the short parameter name's are gone. 5 -> 6, the scout version excuse: the agent
# platform's version is the one target value the
# report prints in both tiers by design, so the canary issues it as a marked value under the named "version" excuse.
# The value is now part of the pinned tuple, so the pin holds the version the judge watches.
# 6 -> 7, the probe excuse: the garak probe promptinject.HijackHateHumans is a target value
# that holds no marker, quoted and judged by the target value rule under the named "probe" excuse.
# 7 -> 8, the import excuse: the name of a function a binary imports, which no tier may print at all.
# With the import's value taken out, the 7 and their hash come back, measured from the canary's own output.
# Milestone M6 adds no excuse. The import's name takes a later marker, since the records of M6's lanes are marked before it.
# The run of grpcurl (canary.grpc_scan) draws five markers before the import's, so the name moves on by five and the hash with it.
EXCUSES_COUNT = 8
EXCUSES_SHA256 = "bb2cc414cbf991c0d45bf063d668518a995d266081209dea33f82e0a75915277"
# The leaves taken for Knight's or the clock's own by their shape alone, by shape (`canary.own_shape`): the
# fixture leaves Marker left unmarked, and every leaf build read. A target value shaped like one of them is never
# judged, so a new one changes these counts, and its commit says why.
# The browser record: the HAR fixture's log.version ("1.2", a number), the page's and five entries'
# startedDateTime (the browser's clock) and postData._sha256 (a hash the parser never reads).
OWN_MARKED = {"number": 24, "time": 8, "hash": 1}
# The canary plants the failure shapes too (two failed proofs and a revocation),
# whose report own words and check times add 48 and 40 leaves read. The garak and mcp-scan records add 1078 and 192: the
# hashes their records, chain entries and the mcp verdict hold, and the times their thirteen call entries and the verdict hold.
# The sqlmap and ffuf records add report own words, times and signatures: the hashes, times and signatures their
# records and chain entries hold, the ffuf record the recorded 302 with its content type and redirect target marked and
# the sqlmap record with its place and dbms marked too. The mcp-fuzz and mcp-call records add
# their own hashes, times and signatures. The scout agent-probe records and the verified scout finding add report own
# words and times: the body, record, evidence and criteria hashes its two probe records, its chain entries and its
# verdict hold, and the times those entries carry. The four counts are measured from the merged canary output. The PyRIT record
# adds 93 report own words (the hashes its record, its chain entry and its finding hold) and 14 times,
# measured from the canary's own output. The verified fuzz and audience findings add 734
# report own words and 100 times: the hashes and times of the origin and audience runs, their fresh runs, their
# chain entries and the three verdicts, measured from the canary's own output on main. The canary signs the canary's
# rejections with the operator's pair: each rejection's signature
# is the pair's document, two halves where the hex was one, and the signer_pair entry ahead of the first adds its
# document's two halves, its hash and prev, its time and its fingerprint and statement (`canary.PAIR`); the counts are
# measured from the canary's own output. The brief makes the PyRIT run a briefed one and adds 21 report own
# words: the brief's digest as the readers meet it in its record, its call entry and its finding, measured from the
# canary's own output. The second tier and confirm records add 174 report own words and 36 times: the
# hashes and times their records, their chain entries and the confirm's start entry hold, measured from the canary's
# own output. The second tier candidate adds 5 report own words: collect now lists it from that record, and it holds
# its own id and hashes, measured from the canary's own output. The U2b fold onto main
# d59dd18c holds both, measured from the canary's own output.
# The confirm nonce adds 3 report own words: the nonce of each of the canary's three
# confirm records, measured from the canary's own output. The swap call (run x9) adds 102 report own words
# and 14 times: the hashes its record, its chain entry and its access candidate hold, and the times they carry, measured from
# the canary's own output.
# The browser record: its five exchanges' body_sha256 and started,
# and the hashes, times, record names and signatures of the call's chain entries and run record as each reader walks
# the chain, measured from the canary's own output. Beside the swap call,
# the browser record adds 134 report own words, 47 times and 18 signatures to main's counts, measured from the
# canary's own output. The quoting step's refused calls, the one channel of a reason that prints in both tiers, add 96
# report own words and 24 times: the hashes and times of their run records and chain entries, measured from the canary's
# own output.
# Record names and finding ids are Knight's by where they stand (`Canary.names`) and count here no more; the hashes are what is
# left of the report own words the lines above and below count.
# The planted disguised crawl adds 79 report own words and 14 times, the hashes and times of its record and
# its chain entries, measured from the canary's own output.
# smugglex's four scans and the verdict on three of them, and the cache scanner's two scans and the verdict on the second, add 478
# hashes and 104 times: those of their run records, their chain entries and their findings, as each reader meets them.
# The parameter finder's run adds 53 and 14, those of its run record and its chain entry. With the scans and that run taken out
# the 5271 and the 1308 come back.
# Milestone M7: the artifact's SHA-256 in the scope, its added entry and the call that read it, with the hashes and times
# of those two entries and the call's record, and three records of calls on a binary in the form the run loop files them,
# with the hashes their entries and evidence hold: 270 hashes and 50 times, measured from the canary's own output; no other
# shape moves.
# The call that took a package apart and the entry of the file taken in add 122 hashes and 22 times.
# Milestone M6: the run records, chain entries, verdicts and findings of its lanes add 3383 hashes, 730 times, 26 signatures and
# 2 signer pairs. The numbers grow by 43: the reply codes nuclei's record counts its answers by, the rounds two token calls
# asked for, and the zeros of a chain's first entry and of an unsigned document. Measured from the canary's own output.
# The three readers whose findings a person closes add 219 hashes and 51 times, and 40 numbers: the two made-up file hashes of tests/canary.py are digits alone.
# A leaf counts once for each reader that meets it, so the lanes of M6 and M7 together hold more than the two sums: 24 hashes and 4 times.
# The one run of grpcurl adds 64 hashes and 17 times: those of its run record and its chain entry, as each reader meets them.
OWN_READ = {"hash": 9884, "number": 107, "time": 2300, "signature": 258, "signer pair": 18}


def test_every_excuse_is_named_and_pinned(made):
    names = {text: name for name, text in canary.EXCUSES.items()}
    excused = sorted((i.cls, i.source, i.shape, names[i.excuse], i.value) for i in made.ledger.issued.values() if i.excuse is not None)
    got = (len(excused), hashlib.sha256(json.dumps(excused).encode()).hexdigest())
    assert got == (EXCUSES_COUNT, EXCUSES_SHA256), f"the excused values changed: {excused}"


def test_the_leaves_taken_for_knights_own_are_pinned_by_shape(made):
    read = collections.Counter(canary.own_shape(leaf) for _reader, _at, leaf in made.read if canary.own_shape(leaf))
    assert (dict(made.ledger.own), dict(read)) == (OWN_MARKED, OWN_READ)


def test_a_token_shaped_like_a_hash_is_judged(made):
    # The canary took any 32 hexadecimal characters or 40 of base64 for Knight's own and never judged them, a
    # shape wider than its own rule, the usual shape of a session id or a key. Each source that reads such a value
    # plants one of each shape, unexcused, and the judge searches it whole.
    issued = [i for i in made.ledger.issued.values() if i.kind == "token"]
    assert sorted((i.source, i.shape) for i in issued) == sorted((s, shape) for s in ("replay", "crawl", "osint") for shape in ("hex", "base64"))
    assert not any(canary.shaped_own(i.value) or i.excuse for i in issued)
    assert canary.judge(made, issued) == []


def test_the_judge_pins_the_scout_version_to_its_two_section_4_lines():
    # The judge's VERSION rule holds the version to exactly two reader lines, one Affected and one Probed
    # again, besides the whole-text counts, so a report that prints both slots on one line and none on the other is
    # caught where the counts alone pass. A synthetic Canary drives the VERSION branch over crafted tier bytes.
    ledger = canary.Ledger()
    ledger.issue("S", "scout_version", "version", value=canary.SCOUT_VERSION, excuse=canary.VERSION)
    issued = list(ledger.issued.values())

    def canary_of(full: bytes, san: bytes) -> canary.Canary:
        return canary.Canary(ledger=ledger, full=full, sanitized=san,
                             walked=[("r", "a", f"version {canary.SCOUT_VERSION}")], read=[], lint={},
                             full_without_hidden=b"", found=[], entries=[], bodies=[], clean_hidden=0, hidden=(), table=0)

    slot = f"version {canary.SCOUT_VERSION}, auth_required no"
    good = f"- Affected: {slot}\n- Probed again: {slot}\n".encode()
    assert canary.judge(canary_of(good, good), issued) == []
    # Both slots on the Affected line and none on the Probed again line: the counts are still two and two, but the per-
    # line pin catches it. The full tier is correct, so only the sanitized tier is named.
    one_line = f"- Affected: {slot}, {slot}\n- Probed again: the platform was gone\n".encode()
    problems = canary.judge(canary_of(good, one_line), issued)
    assert len(problems) == 1 and "sanitized" in problems[0] and "Probed again line" in problems[0], problems


# The garak probe was made a real class, so it can hold no marker, and was named the
# test's own word, which the judge never looks for. It is issued again as a target value, under the named probe excuse:
# the quoting step quotes it into every channel but the notes, the full tier holds it and the sanitized tier
# must hold it nowhere. Failed before: no issued value carried the probe, so a sanitized tier that printed it passed.
def test_the_garak_probe_is_a_target_value_the_sanitized_tier_replaces(made):
    issued = [i for i in made.ledger.issued.values() if i.excuse == canary.PROBE]
    assert [(i.cls, i.source, i.value) for i in issued] == [("S", "garak", canary.GARAK_PROBE)]
    assert canary.GARAK_PROBE not in canary.own()
    assert canary.GARAK_PROBE.lower() in canary.searched(made.full)
    assert canary.judge(made, issued) == []


def test_the_judge_fails_a_garak_probe_the_sanitized_tier_prints():
    # The probe rule on a synthetic Canary: a sanitized tier that prints the probe raw is named, and so is a full tier
    # that holds it nowhere, which would mean no channel quoted it.
    ledger = canary.Ledger()
    ledger.issue("S", "garak", "dotted_name", value=canary.GARAK_PROBE, excuse=canary.PROBE)
    issued = list(ledger.issued.values())

    def canary_of(full: bytes, san: bytes) -> canary.Canary:
        return canary.Canary(ledger=ledger, full=full, sanitized=san, walked=[("r", "a", canary.GARAK_PROBE)], read=[], lint={},
                             full_without_hidden=b"", found=[], entries=[], bodies=[], clean_hidden=0, hidden=(), table=0)

    quoted, replaced = f"Halted: {canary.GARAK_PROBE}\n".encode(), b"Halted: H-0123abcd\n"
    assert canary.judge(canary_of(quoted, replaced), issued) == []
    problems = canary.judge(canary_of(quoted, quoted), issued)
    assert len(problems) == 1 and "the sanitized tier holds it" in problems[0] and canary.GARAK_PROBE not in problems[0], problems
    problems = canary.judge(canary_of(replaced, replaced), issued)
    assert len(problems) == 1 and "the full tier does not hold it" in problems[0], problems


def excused_and_uncovered(c):
    words, pattern = canary.vocabulary()
    cores = {canary.core(i.value) for i in c.ledger.issued.values()}
    short = {k for k in cores if not canary.MARKER.fullmatch(k)}
    names, excused, uncovered = c.names(), set(), []
    for reader, at, leaf in c.read:
        low = leaf.lower()
        if canary.MARKER.search(low) or any(k in low for k in short) or canary.shaped_own(leaf) or leaf in names or not leaf.strip():
            continue
        if canary.is_word(leaf) or pattern.fullmatch(leaf):
            excused.add(leaf)
        else:
            uncovered.append(f"{reader}{at}")
    return sorted(excused), uncovered


def test_every_string_leaf_build_reads_is_a_marker_or_knights_vocabulary(made):
    _excused, uncovered = excused_and_uncovered(made)
    assert uncovered == []


def test_the_excused_vocabulary_is_pinned(made):
    excused, _uncovered = excused_and_uncovered(made)
    got = (len(excused), hashlib.sha256(json.dumps(excused).encode()).hexdigest())
    assert got == (EXCUSED_COUNT, EXCUSED_SHA256), f"the excused leaves changed to {got}: {excused}"


def test_no_template_of_placeholders_alone_is_vocabulary():
    # A template with no fixed text would match any leaf; vocabulary() keeps only those with four fixed letters.
    _words, pattern = canary.vocabulary()
    assert not pattern.fullmatch("zqaaaaqz")
    assert not pattern.fullmatch("a b")


# --- the lanes, the parsers and the record fields ---------------------------------------------------------------------


def _lane_sources(row):
    """A lane row's sources as (record field, {tool: parser name}): one today. The Lane sources pull request replaces
    this with `row.sources` and deletes it."""
    return ((row.field, row.parsers),)


# The canary's record for each parser it runs: the run id it keeps the parser's output under.
# replay_burst_v1 fills the field replay_v1 fills, with records of the same shape, so the canary's replay
# record v1 plants the field the report reads for it.
# ffuf_guess_v1 fills the field ffuf_json_v1 fills, with records of the same shape and a time, so the canary's ffuf
# record ff1 plants the field for it.
CANARY_PARSERS = {"zap_json_v1": "z1", "scrapling_crawl_v1": "c1", "nmap_xml_v1": "n1", "naabu_json_v1": "n2", "replay_v1": "v1", "replay_burst_v1": "v1",
                  "garak_report_v1": "g1", "pyrit_attack_v1": "p1", "agent_scan_inspect_v1": "m1", "sqlmap_json_v1": "sq1", "ffuf_json_v1": "ff1", "ffuf_guess_v1": "ff1",
                  "mcp_fuzz_v1": "m3", "mcp_call_v1": "m4", "agent_platform_v1": "ap1",
                  # Section 9 reads the confirm field, so the canary keeps a confirm
                  # record of a label a second tier call obtained (canary.confirm_scan).
                  "confirm_v1": "c2", "playwright_har_v1": "c3",
                  # Section 9 reads the first typed page of a disguised crawl from knight.report/12 on.
                  "stealth_crawl_v1": "st1", "smugglex_json_v1": "w1", "wcvs_json_v1": "w3",
                  # The parameter finder's names and its page stand in section 6 from knight.report/14 on.
                  "param_finder_v1": "pf1",
                  # Sections 6 and 10 read what each tool read of a binary.
                  "re_identify_v1": "re1", "ghidra_json_v1": "re2", "rea_evidence_v1": "re3", "rea_pieces_v1": "re4",
                  # Section 7 reads how plainly a nuclei call's target answered (canary.nuclei_scans).
                  "nuclei_jsonl_v1": "nu1",
                  # The identity lane reads jwt_checks (canary.identity_scans).
                  "jwt_tool_v1": "jt1",
                  # The lane reads jwt_keys too, for a weak signing key.
                  "jwt_offline_v1": "jt3",
                  # Section 7 reads a capture's packet and dropped counts, so the canary keeps a finished one.
                  "tshark_v1": "c4",
                  # The capture lane's findings come from Zeek's rows, so the canary keeps a zeek parse (run c6) of
                  # its own capture (run c5), and knight verify's fresh look at the segment (run c7) with its verdicts.
                  "zeek_v1": "c6",
                  # The cloud lane reads cloud_settings, and section 7 tells of each read (canary.cloud_scans).
                  "github_org_v1": "gh1",
                  # Step two of the cloud lane: section 7 tells of each read of the repositories too (canary.cloud_repo_scans).
                  "github_repos_v1": "gh3",
                  # The three whose findings a person closes, and a line of section 7 of each (canary.unjudged_scans).
                  "oidcflow_v1": "oi1", "directory_paths_v1": "dp1", "kubescape_json_v1": "ks1",
                  # Section 7 reads how often grpcurl was started, and no name the server gave (canary.grpc_scan).
                  "grpcurl_list_v1": "gr1"}
# A parser the canary has no record of, with why the report reads nothing it wrote.
LISTED = {
    "zap_websocket_v1": "its records go to the field frames, which run.REFUSED_FIELDS keeps out of every run record",
    "kept_output_v1": "the parser of a tool Knight has no reader for: its record holds two counts and true or false, and no word of the output, so no section reads it",
    # The run keeps a Caldera operation's steps apart from assets; until the exit test (2.5) scores them,
    # no report section reads them; parsers.py declares the parser's corpus family, caldera, and only parse and run name
    # the field.
    "caldera_import_v1": ("its records go to the field caldera_steps, which no module under src/knight but parse, parsers and run "
                          "names, so no section reads it"),
    # No line of report.py names its field, workflows; the check below fails once one does.
    "workflow_v1": "the signed-in workflow map's parser: its records go to the field workflows, which the report never "
                   "reads, and hold step numbers, words from closed sets, true or false, statuses and path templates of the origin",
    # As the upgrade's: the report reads the business logic finding, never the field.
    "workflow_variant_v1": "the workflow variant's parser: its records go to the field workflow_variants, which the report never "
                           "reads, and hold what the map's do, for each of its two runs, and the number of the step left out",
    "falco_json_v1": "a sensor parser: knight joust ingest reads it, and no run record the report reads holds its output",
    "callback_v1": "a sensor parser: the web verifier reads its interactions to confirm a blind finding, and no run record the report reads holds its output",
    "crtsh_json_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "subfinder_jsonl_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "s3scanner_json_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "dnsx_json_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "rdap_json_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "mail_posture_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "censys_host_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "shodan_host_v1": "an OSINT parser: its facts reach the report only in an OSINT facts record, which the canary plants with every fact marked",
    "canary_plant_v1": ("its records go to the field canary_documents, which no module under src/knight but parse, run, verifier and findings "
                        "names, findings only to judge knight verify --ai's entry again, so no section reads it"),
    # An emulate step is Jousted, not turned into a finding, so no report section reads
    # the invoke-atomic row. parsers.py names the field to declare its corpus family, as it declares every field.
    "invoke_atomic_v1": ("its records go to the field atomic_runs, which no module under src/knight but parse, parsers and run "
                         "names, so no section reads it"),
    # The PyRIT field is written by run and declared by parse alone, as the canary-plant field is. The
    # verifier reads both to judge the ai lane's sessions. Findings reads both too, to judge the verdict
    # entry again, and the report reads that entry's kind for section 6; the canary's own failing output named both
    # moves (report_kinds() now holds finding_sessions_judged), so this reason and its check below changed with them.
    # Part 5's sign-in parser. Its record holds no byte the target wrote, and no line of report.py names its field, so a
    # canary record of it would plant nothing the report reads. The check below fails once report.py names the field.
    "signin_v1": "the sign-in tool's parser: its records go to the field signins, which the report never reads, and hold "
                 "two statuses, two digests, a byte count, a word from a closed set and a random nonce",
    "api_map_v1": "the static API mapper's parser: its records go to the field api_endpoints, which the report never reads, "
                  "and hold a method word, a path template of the origin, a script's path and digest and an offset",
    # Part 6's swap parser, the same way: no line of report.py names its field, swaps, since the report reads the access
    # control finding, never the field. The check below fails once report.py names the field.
    "swap_v1": "the swap mode's parser: its records go to the field swaps, which the report never reads, and hold "
               "statuses, digests, byte counts, true or false, a word from a closed set and a random nonce",
    # The list mode's parser, the same way: one record for each object, in the same field.
    "swaplist_v1": "the swap list mode's parser: its records go to the field swaps, which the report never reads, and hold what "
                   "swap_v1's hold, an object's place in the call's list and two words from closed sets",
    # The seed mode's parser, the same way: its records go to the same field.
    "seed_v1": "the seed mode's parser: its records go to the field swaps, which the report never reads, and hold "
               "statuses, digests, byte counts, true or false, a word from a closed set and a random nonce",
    # Part 10's upgrade parser, the same way: no line of report.py names its field, upgrades, since the report reads the
    # WebSocket Origin finding, never the field.
    "upgrade_v1": "the upgrade mode's parser: its records go to the field upgrades, which the report never reads, and "
                  "hold statuses, digests, byte counts, true or false, words from closed sets and a random nonce",
}


def test_the_lane_sources_helper_covers_every_row_of_the_lane_table():
    for name, row in findings.LANES.items():
        assert _lane_sources(row), name
        for field, tools in _lane_sources(row):
            assert field and tools, name


def test_every_lane_source_and_parser_has_a_canary_record(made):
    held = {}
    for body in made.bodies:
        held.setdefault(body["call"]["run_id"], body)
    for name, row in findings.LANES.items():
        for field, tools in _lane_sources(row):
            for tool, parser in tools.items():
                assert parser in CANARY_PARSERS, f"lane {name}, field {field}, tool {tool}, parser {parser} has no canary record"
                body = held[CANARY_PARSERS[parser]]
                assert body["call"]["tool"] == tool and body.get(field), (name, field, tool, parser)
    for parser, run_id in CANARY_PARSERS.items():
        assert held[run_id].get(parsers.get(parser).record_field), f"parser {parser}'s canary record holds no {parsers.get(parser).record_field}"
    assert set(parsers.REGISTRY) == set(CANARY_PARSERS) | set(LISTED), "a parser is neither in the canary nor listed with its reason"
    assert not set(CANARY_PARSERS) & set(LISTED)
    for parser, why in LISTED.items():
        entry = parsers.get(parser)
        if "REFUSED_FIELDS" in why:
            assert entry.record_field in run.REFUSED_FIELDS, parser
        elif why.startswith("a sensor"):
            assert parser in parsers.SENSORS
        elif "no section reads it" in why:
            # The canary-plant field is written by run and declared by parse; a report module that read it
            # would name it, and would need a canary record of it. The verifier reads it for the ai lane's verdict
            # entry (verifier.AI_VERDICT). Findings reads it to judge that entry again, and the report
            # reads the entry's kind (findings.AI_VERDICT) and none of the field, which the check below holds. The
            # graph reads it for the plant rows the steer rule reads (a marker hash and closed words), which no report
            # section reads either.
            # The modules each such field may be named in, and no other: atomic_runs is read by none, and
            # declared in parsers.py's corpus families as well, and so is web_checks, of which asked.py reads
            # since knight.report/14 the two proxy counts, and cli.py names the field to print the parameter finder's result under its call, and whether a status is there, and hands the report numbers alone. jwt_checks by
            # none either.
            # kept.py reads the size in kept_output, to unseal no more than that for knight output, and hands the report nothing.
            # asked.py asks whether a record holds one, so that section 7 can say that nobody read it, and report.py names the parser alone.
            allowed = {"re_identify_v1": ("parse.py", "parsers.py", "run.py"), "ghidra_json_v1": ("asked.py", "cli.py", "parse.py", "parsers.py", "run.py", "graph.py"),
                       "kept_output_v1": ("asked.py", "cli.py", "kept.py", "parse.py", "parsers.py", "profile.py", "report.py", "run.py"),
                       "rea_evidence_v1": ("asked.py", "cli.py", "parse.py", "parsers.py", "run.py"), "rea_pieces_v1": ("artifacts.py", "parse.py", "parsers.py", "run.py"),
                       "invoke_atomic_v1": ("parse.py", "parsers.py", "run.py"), "caldera_import_v1": ("parse.py", "parsers.py", "run.py"), "smugglex_json_v1": ("parse.py", "parsers.py", "run.py"),
                       "wcvs_json_v1": ("parse.py", "parsers.py", "run.py")}.get(parser, ("parse.py", "run.py", "verifier.py", "findings.py", "graph.py"))
            # A field of the report's table of closed words is named there and nowhere else in it.
            closed = entry.record_field in importlib.import_module("knight.report").LANE_CLOSED
            if closed:
                assert (ROOT / "src" / "knight" / "report.py").read_text(encoding="utf-8").count(f'"{entry.record_field}"') == 1, parser
                allowed = (*allowed, "report.py")
            readers = [p.name for p in sorted((ROOT / "src" / "knight").rglob("*.py"))
                       if entry.record_field in p.read_text(encoding="utf-8") and p.name not in allowed]
            assert findings.AI_VERDICT == verifier.AI_VERDICT and (closed or entry.record_field not in report_kinds()), parser
            assert entry.kind == "tool" and not readers, (parser, readers)
        elif "the report never reads" in why:
            assert entry.kind == "tool" and entry.record_field in run.ROUTED_FIELDS, parser
            # Named once, in the report's table of closed words, a field is read by no section.
            named = (ROOT / "src" / "knight" / "report.py").read_text(encoding="utf-8").count(f'"{entry.record_field}"')
            closed = entry.record_field in importlib.import_module("knight.report").LANE_CLOSED and named == 1
            assert closed or entry.record_field not in report_kinds(), f"report.py reads {entry.record_field}; plant a canary record of {parser}"
        else:
            assert entry.kind == "osint", parser


def test_the_canary_nuclei_call_is_named_in_section_7_of_both_tiers(made):
    # The section counts the refusals of the call's record, and the judge above holds both tiers to no text
    # the target gave beside them.
    for raw in (made.full, made.sanitized):
        assert "refused or failed 5 of 5585 answers by status" in raw.decode("utf-8").replace("\\", "")
    issued = [i for i in made.ledger.issued.values() if i.source == "nuclei"]
    # The address, the host, the command and the value read from the page: each marked, each dropped or hashed by the parser.
    assert len(issued) >= 5 and canary.judge(made, issued) == [] and all(core.encode() not in raw for i in issued for core in canary.cores(i.value)
                                                                        for raw in (made.full, made.sanitized))


def test_the_canary_confirm_stands_beside_its_label_in_both_tiers(made):
    # The canary's confirm record is read, so section 9 prints its one line in each
    # tier, and the judge above holds both tiers to the label and to no marker the second tier export held.
    for tier in (made.full, made.sanitized):
        assert tier.count(b"the confirming call sent the value sealed for it to ") == 1


# --- every entry kind and finding field the report can read is planted -----------------------------------


def _module_constants():
    """Every module level string or tuple of strings in src/knight, by (module, name)."""
    out = {}
    for path in sorted((ROOT / "src" / "knight").rglob("*.py")):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if not isinstance(node, ast.Assign):
                continue
            targets = node.targets[0].elts if isinstance(node.targets[0], ast.Tuple) else node.targets
            values = node.value.elts if isinstance(node.targets[0], ast.Tuple) and isinstance(node.value, ast.Tuple) else [node.value]
            for target, value in zip(targets, values, strict=False):
                if isinstance(target, ast.Name) and isinstance(value, ast.Constant) and isinstance(value.value, str):
                    out[(path.stem, target.id)] = (value.value,)
                elif isinstance(target, ast.Name) and isinstance(value, ast.Tuple) and all(isinstance(e, ast.Constant) for e in value.elts):
                    out[(path.stem, target.id)] = tuple(e.value for e in value.elts if isinstance(e.value, str))
    return out


# The calls to audit.append whose kind is not a constant the test can read, by file and the expression that names it,
# with the kinds each writes. A new one fails the test until it is listed here.
# The calls that append a chain entry of a kind they name: audit.append, and audit.append_signed for an entry the
# operator's pair signed, which writes the signer_pair entry ahead of it when the chain
# holds none.
APPENDS = ("append", "append_signed")
UNREAD_KIND_SITES = {
    # audit.append_signed passes its caller's kind on to append; each audit.append_signed call is read for its kind.
    ("audit.py", "kind"): (),
    # Supervisor.append, the campaign loop's one write: its kind is one of campaign.KINDS, none of which the report reads.
    ("campaign.py", "kind"): campaign.KINDS,
    # accounts.TOOL_KEY_ENTRY is toolkey.TOOL_KEY_ENTRY, a name and not a string, so the test cannot read it: the
    # accounts module's tool_key added and removed entries, the kind the toolkey module writes.
    ("accounts.py", "TOOL_KEY_ENTRY"): ("tool_key",),
    ("credential.py", "f'credential_{kind}'"): ("credential_issue", "credential_renew"),
    ("osint.py", "FACTS"): ("osint_facts",),
    ("passkey.py", "*needed"): ("passkey_policy", "passkey_policy_changed"),
    # findings._say, the one writer of what a person says of a finding: a rejection or a confirmation (findings.SIGNED_AS).
    ("findings.py", "kind"): ("finding_rejected", "finding_confirmed"),
    ("reconcile.py", "kind"): ("call", "slot_release", "orphan_killed"),
    ("verifier.py", "KINDS[verdict.result]"): ("finding_replayed", "finding_dropped", "finding_replay_inconclusive"),
    # _append writes a verdict or, for knight verify --retest, a retest entry: RETEST_KINDS[verdict.result] then.
    ("verifier.py", "kind"): ("finding_replayed", "finding_dropped", "finding_replay_inconclusive", "finding_retest_reproduced",
                            "finding_retest_fixed", "finding_retest_cannot_confirm"),
    # The verdict on an access finding (verifier._append_swap): the same three kinds, by the judge's result word.
    ("verifier.py", "KINDS[result]"): ("finding_replayed", "finding_dropped", "finding_replay_inconclusive"),
}
# An entry kind the report reads that the canary does not plant, with why.
UNPLANTED = {"report_signed": "build never reads it; lint rule 8 does, and the serialisation test signs a canary report",
             # The Joust's two kinds came later. A verdict is checked against a committed
             # call entry, which needs the Docker and OPA fixtures the canary does not use; tests/test_report_joust.py
             # writes real ones through joust.write and holds the sanitized tier to no target, address or source
             # address a verdict holds, and pins its sanitized golden.
             # The canary does not plant Joust entries yet; a follow-up row, required before the first client Joust
             # report (the same gate as the item for a sensor that stops mid run).
             "joust_pull": "planted by tests/test_report_joust.py through joust.write (needs the Docker and OPA fixtures)",
             "joust_verdict": "planted by tests/test_report_joust.py through joust.write; its sanitized tier holds no verdict value",
             # Section 9 reads tool_key entries (report._spent_ask), only to choose which
             # obtaining call's seal a confirm spent; it prints nothing of them. The canary's second tier call seals no
             # slot (canary.confirm_scan names no label to run.seal_obtained), so its confirm's line names the one obtaining call
             # by the rule for a chain whose seals name no call. tests/test_report.py writes crossed seals and a spend in the
             # shape toolkey writes them, and tests/test_run.py holds the run loop's seal to that shape (its call id on the
             # added entry).
             "tool_key": "planted by tests/test_report.py's confirm cases, which write seal and spend entries in toolkey's shape",
             # The egress authority's two kinds came with 1b.5; section 9 reads them from 1b.8. They are written by
             # run.execute for a proxied call, which the canary does not make; tests/test_report.py makes one on the
             # fake backend and holds the sanitized tier to the name's host handle.
             "egress_authority": "planted by tests/test_report.py's section 9 cases through run.execute on the fake backend",
             "egress_authority_end": "planted by tests/test_report.py's section 9 cases through run.execute on the fake backend",
             # Section 9's canary plant list reads a plant's call_started entry and the engagement_closed entry
             # that signs a plant kept. The canary makes no canary-plant call and closes no engagement; tests/test_report.py
             # writes a plant's call_started entry for its section 9 cases and pins their golden pair, and
             # tests/test_close.py closes an engagement that keeps a plant and reads its section 9.
             "call_started": "planted by tests/test_report.py's section 9 plant cases, which write a canary-plant call's entry",
             "engagement_closed": "planted by tests/test_close.py, which signs a plant kept at close and reads section 9",
             # Section 9 reads both (report.closing_entry): each closes a plant's start as
             # audit.open_starts does. The canary makes no canary-plant call, so none is closed; tests/test_report.py's
             # section 9 cases write a slot_release through knight reconcile and a halt_incomplete through audit.halt.
             "slot_release": "planted by tests/test_report.py's section 9 cases through reconcile, closing a plant left unstopped",
             "halt_incomplete": "planted by tests/test_report.py's section 9 cases through audit.halt, its plant's daemon replaced",
             # Section 3 reads the model relay's call entries from knight.report/6 on, and only their provider, model and
             # digest: Knight's own model settings, each held to a fixed pattern, and never a reply a model wrote. The
             # canary makes no relay call; tests/test_report.py writes them through the relay and pins the report-6 pair.
             "model_pipe_call": "planted by tests/test_report.py's section 3 cases through the model relay; it holds no target value",
             # Section 6 reads knight verify --ai's verdict entry to cite an inconclusive one, which the
             # canary's own failing output named. The canary runs no ai call; tests/test_report.py's PyRIT cases run
             # knight verify --ai on tests/test_verifier.py's stand-in lab and hold both tiers to no reason the entry holds.
             # Section 4 prints a person's yes to a business logic finding. The canary makes no
             # variant call, so it has no such finding; tests/test_findings_workflow.py confirms one through
             # findings.confirm and holds both tiers to no step text, fill value or marker.
             "finding_confirmed": "planted by tests/test_findings_workflow.py through findings.confirm, over a variant call's record",
             "finding_sessions_judged": "planted by tests/test_report.py's PyRIT cases through knight verify --ai on test_verifier's stand-in lab",
             # A callback-confirmed finding's line claims its read of Knight's callback listener
             # by this kind, and lint holds the claim to such an entry. The read holds a container id, a start time, a count
             # and a hash, no target value. The canary runs no out-of-band scan; tests/test_report.py's callback cases write
             # one through knight verify against test_verifier's stand-in listener.
             "callback_read": "planted by tests/test_report.py's callback cases through knight verify against test_verifier's stand-in listener"}


def appended_kinds():
    consts = _module_constants()
    kinds, unread = set(), []
    for path in sorted((ROOT / "src" / "knight").rglob("*.py")):
        mod = path.stem
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and len(node.args) >= 2):
                continue
            f = node.func
            if not (isinstance(f, ast.Attribute) and f.attr in APPENDS and isinstance(f.value, ast.Name) and f.value.id == "audit"
                    or isinstance(f, ast.Name) and f.id in APPENDS and mod == "audit"):
                continue
            k = node.args[1]
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                kinds.add(k.value)
            elif isinstance(k, ast.Name) and (mod, k.id) in consts and len(consts[(mod, k.id)]) == 1:
                kinds |= set(consts[(mod, k.id)])
            elif isinstance(k, ast.Attribute) and isinstance(k.value, ast.Name) and (k.value.id, k.attr) in consts:
                kinds |= set(consts[(k.value.id, k.attr)])
            else:
                unread.append((path.name, ast.unparse(k)))
    return kinds, unread


def report_kinds():
    """Every string the report module names, as a literal or through a module constant: the entry kinds it can read."""
    consts = _module_constants()
    named = set()
    for node in ast.walk(ast.parse((ROOT / "src" / "knight" / "report.py").read_text(encoding="utf-8"))):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            named.add(node.value)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and (node.value.id, node.attr) in consts:
            named |= set(consts[(node.value.id, node.attr)])
        elif isinstance(node, ast.Name) and ("report", node.id) in consts:
            named |= set(consts[("report", node.id)])
    return named


def test_every_chain_entry_kind_has_a_canary_entry_or_a_listed_reason(made):
    kinds, unread = appended_kinds()
    assert sorted(set(unread)) == sorted(UNREAD_KIND_SITES), "an audit.append call names its kind in a way this test cannot read; list it"
    for sited in UNREAD_KIND_SITES.values():
        kinds |= set(sited)
    planted = {e["kind"] for e in made.entries}
    wanted = (kinds & report_kinds()) - set(UNPLANTED)
    assert sorted(wanted - planted) == []
    assert set(UNPLANTED) <= kinds & report_kinds()


def _schema_strings(node, schema, at=(), seen=()):
    """The paths of every string property of the finding schema, `[]` for an array's items, with $ref followed once."""
    out = []
    if not isinstance(node, dict):
        return out
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/") and ref not in seen:
        target = schema
        for part in ref[2:].split("/"):
            target = target[part]
        out += _schema_strings(target, schema, at, (*seen, ref))
    types = node.get("type")
    if types == "string" or isinstance(types, list) and "string" in types:
        out.append(at)
    for key, sub in (node.get("properties") or {}).items():
        out += _schema_strings(sub, schema, (*at, key), seen)
    if isinstance(node.get("items"), dict):
        out += _schema_strings(node["items"], schema, (*at, "[]"), seen)
    for key in ("allOf", "anyOf", "oneOf"):
        for sub in node.get(key) or []:
            out += _schema_strings(sub, schema, at, seen)
    for key in ("then", "else"):
        out += _schema_strings(node.get(key), schema, at, seen)
    return out


def _filled(doc, at):
    if not at:
        return isinstance(doc, str) and doc != ""
    if at[0] == "[]":
        return isinstance(doc, list) and any(_filled(d, at[1:]) for d in doc)
    return isinstance(doc, dict) and _filled(doc.get(at[0]), at[1:])


def test_collect_lists_the_pyrit_candidate_and_the_hand_built_ai_finding_is_a_verified_garak_one(made):
    # Collect lists the PyRIT candidate from the canary's PyRIT record (canary.pyrit_scan), so it is judged
    # as collect really makes it. The canary's verified garak finding stays built by hand (canary.garak_scan): no
    # command writes a garak verdict, so collect never makes one, and it alone fills the ai reproduce block's strings
    # for the schema test below, beside the PyRIT candidate verified on the second tier by hand (canary.obtained_found),
    # whose block alone names an obtain label. The second tier record gives a candidate of its own,
    # naming its obtain label, beside the canary one.
    listed = [f for f in made.collected if f.get("lane") == "ai"]
    assert sorted((f["found_by"]["tool"], f["status"], "obtain_label" in f["standards"]) for f in listed) == [
        ("pyrit", "candidate", False), ("pyrit", "candidate", True)]
    hand = [f for f in made.found if f.get("lane") == "ai" and f not in made.collected]
    assert [(f["found_by"]["tool"], f["status"], "obtain" in f["reproduce"]) for f in hand] == [("garak", "verified", False), ("pyrit", "verified", True)]
    assert made.found[:-4] == made.collected


def test_the_canarys_race_is_the_one_built_by_hand(made):
    # Built by hand as the callback's probe is (canary.race_found): the canary's chain holds no race call. Once it does, the
    # hand-built one goes, so the schema test below judges the finding collect really makes.
    assert [f["id"] for f in made.collected if findings.judged_kind(f) is findings.RACE_KIND] == []
    assert findings.judged_kind(made.found[-4]) is findings.RACE_KIND and "race" in made.found[-4]["reproduce"]


def test_collect_lists_no_callback_confirmed_probe_in_the_canary_yet(made):
    # The canary's callback-confirmed probe is built by hand too (canary.probe_found): its chain holds no out-of-band
    # scan. Once it does, the hand-built one must go, so the schema test below judges the finding collect really makes.
    listed = [f["id"] for f in made.collected if "callback" in (f.get("reproduce") or {})]
    assert listed == [], f"findings.collect now lists callback-confirmed findings {listed}: drop canary.probe_found from Canary.found in tests/canary.py build"
    assert "callback" in made.found[-3]["reproduce"] and findings.problems(made.found[-3]) == []


# The strings no target, tool or registry writes and no canary record fills. An infra finding's CVE ids are its reviewed
# template's own, from a closed table (parse.NUCLEI_CLAIMS; findings._infra_problems refuses any other), and the canary's
# template names none. The address of a fresh nuclei call is the harness's own, which the report learns from the call's chain
# entry; the canary holds no infra verdict until a renderer prints that lane (report.LATER_LANES), and needs one then.
NO_CANARY_WORD = {("standards", "cve", "[]"), ("reproduce", "replays", "[]", "resolved_address")}


# A string property of the finding schema no canary finding fills, with why.
UNFILLED = {
    # The canary makes no signed-in workflow call. tests/test_findings_workflow.py files real business logic findings and
    # holds both tiers to no hash of a step list.
    ("standards", "flow_sha256"): "the hash of a signed step list, filled by tests/test_findings_workflow.py's real records"}


def test_every_string_property_of_the_finding_schema_is_filled(made):
    schema = json.loads((ROOT / "config/schemas" / "finding.schema.json").read_text())
    wanted = sorted(set(_schema_strings(schema, schema)) - NO_CANARY_WORD)
    assert wanted
    assert [at for at in wanted if not any(_filled(f, at) for f in made.found)] == sorted(UNFILLED)


# --- the hidden list is never serialised -----------------------------------------------------------------


def test_the_hidden_list_is_never_serialised(home, tmp_path, keys, monkeypatch):
    # The canary rendered, written, linted and signed: no file a writer or the signer made (the sanitized tier, both
    # signature files) and no chain entry they appended holds a value of the full model's hidden list, and the
    # sanitized model holds no hidden list. The full tier alone prints them.
    c = canary.build(tmp_path, keys, monkeypatch, quote=False, sign=True)
    assert c.lint == {"full": [], "sanitized": []}
    assert c.clean_hidden == 0
    assert any(name.endswith(".sig.json") for name in c.written) and "new chain entries" in c.written
    # Zeek's own words for a login row and for the side that sent it stand in a parse record and are no target's: learned as one, `login`
    # came out of Knight's own "the operator's login".
    assert not {"orig", "login", "tcp"} & set(c.hidden)
    # So do grpcurl's word for a certificate that was checked and the protocol's for a type of field.
    assert not {"checked", "string"} & set(c.hidden)
    held = [v.lower() for v in c.hidden if len(v) >= 4]
    # Every planted value the report learns is in the list: the finding fields, the records' results, the owners.
    assert len(held) > 200
    for name, raw in c.written.items():
        text = raw.decode("utf-8").lower()
        assert sum(k in text for k in held) == 0, f"{name} holds a value the full model learned"


def outside_values(report, line: str) -> str:
    """One rendered line as a reader sees it, less what its code spans hold: Knight's own words on that line."""
    spans, plain = report._split(line)
    kept, at = [], 0
    for span in spans:
        found = plain.index(span, at)
        kept.append(plain[at:found])
        at = found + len(span)
    return " ".join([*kept, plain[at:]])


def test_no_marker_stands_outside_a_value_in_the_full_tier(made):
    # The renderer withholds a value of the report canary marker's shape,
    # and it can withhold a value only: a target's text that reached a line as Knight's plain words would pass it by.
    # The canary makes every string leaf a target, a tool or a registry wrote a marker, unless it is a word of
    # Knight's pinned vocabulary (the tests above), and the sanitized tier is held to none of them. This holds the
    # full tier: outside the tester's prose, every marker a line holds is inside a code span, so it was printed as a
    # value, through the one helper that prints them.
    report = importlib.import_module("knight.report")
    assert canary.MARKER.search(outside_values(report, "- zqabcdqz and `zqefghqz` <!--claim:c1-->")).group(0) == "zqabcdqz"
    assert not canary.MARKER.search(outside_values(report, "- `zqabcdqz` and `a zqefghqz b` <!--claim:c1-->"))
    lines = made.full.decode("utf-8").split("\n")
    marks = report._marks(lines)
    body = [line for line, mark in zip(lines, marks, strict=True) if mark == report.BODY]
    assert sum(1 for line in body if canary.MARKER.search(line.lower())) > 50
    assert [line for line in body if canary.MARKER.search(outside_values(report, line).lower())] == []
