"""The parser registry: one table naming every tool parser, its record field and its corpus family."""

import pytest

from knight import parse


# --- The registry ------------------------------------------------------------
# Each test below failed before its fix.


def test_the_registry_names_the_five_tool_parsers_and_their_record_fields():
    from knight import parsers

    fields = {name: entry.record_field for name, entry in parsers.REGISTRY.items()}
    assert fields == {"nmap_xml_v1": "assets", "scrapling_crawl_v1": "pages", "naabu_json_v1": "assets", "zap_json_v1": "alerts", "replay_v1": "responses"}
    assert all(entry.kind == "tool" and entry.name == name for name, entry in parsers.REGISTRY.items())
    assert parsers.REGISTRY["nmap_xml_v1"].family == "banners" and parsers.REGISTRY["scrapling_crawl_v1"].family == "pages"
    assert parsers.REGISTRY["nmap_xml_v1"].function is parse.nmap_xml_v1


def test_a_registry_lookup_of_an_unknown_name_says_no_parser_named_it():
    from knight import parsers

    with pytest.raises(parse.ParseError, match="no parser named 'nmap_xlm_v1'"):
        parsers.get("nmap_xlm_v1")
    with pytest.raises(parse.ParseError, match="no parser named"):
        parsers.parse("nmap_xlm_v1", b"")


# Each test below pins behavior this slice must keep.


def test_parse_record_field_still_reads_the_same_table():
    assert parse.RECORD_FIELD == {"nmap_xml_v1": "assets", "scrapling_crawl_v1": "pages", "naabu_json_v1": "assets", "zap_json_v1": "alerts", "replay_v1": "responses"}
