"""The advisor's configuration, model policy, budgets and provider adapters (consult.py, providers.py). No network: every reply is recorded."""

import io
import json
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from knight import advisor, audit, consult, providers

ROOT = Path(__file__).resolve().parents[1]
# The real exchange, taken when this file is collected, before the conftest guard replaces it in each test.
# Only the test that stops it before any socket opens calls it.
REAL_SEND = providers.send
MESSAGES = [{"role": "system", "content": "rules"}, {"role": "user", "content": "facts"}]
ANSWER = {"proposals": [{"lane": "scout", "tool": "nmap", "profile": None, "target": "target#1", "inputs": {"port_profile": "listed", "ports": [8080]}, "why": "8080 is open and unidentified"}]}


def cfg(**fields):
    return consult.validate_config({"advisor": fields})


def gemma(**fields):
    return cfg(provider="ollama", model="gemma4:e4b", **fields)


def sonnet(**fields):
    return cfg(provider="anthropic", model="claude-sonnet-5", **fields)


class Recorder:
    """A fake transport: records each request and answers with recorded bytes."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append({"method": method, "url": url, "headers": headers, "body": json.loads(body) if body else None, "timeout": timeout})
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        status, doc = answer
        return status, doc if isinstance(doc, bytes) else json.dumps(doc).encode()


def ollama_reply(content, **extra):
    """The shape of a real non-streaming /api/chat reply from gemma4:e4b."""
    return {
        "model": "gemma4:e4b",
        "created_at": "2026-10-16T12:00:00.000000Z",
        "message": {"role": "assistant", "content": content},
        "done_reason": "stop",
        "done": True,
        "total_duration": 5_120_000_000,
        "load_duration": 90_000_000,
        "prompt_eval_count": 2310,
        "prompt_eval_duration": 3_900_000_000,
        "eval_count": 96,
        "eval_duration": 1_100_000_000,
    } | extra


def anthropic_reply(text=None, stop="end_turn", **extra):
    """The shape of a Messages API reply."""
    doc = {
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-5",
        "content": [] if text is None else [{"type": "text", "text": text}],
        "stop_reason": stop,
        "stop_sequence": None,
        "stop_details": None,
        "usage": {"input_tokens": 2400, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": 110},
    }
    return doc | extra


# --- configuration ----------------------------------------------------------------


def test_the_shipped_configuration_keeps_the_advisor_off():
    assert consult.load_config() == {"provider": "off"}
    assert consult.validate_config({}) == {"provider": "off"}
    assert consult.load_config(Path("/nonexistent/knight.toml")) == {"provider": "off"}


# An Ollama cloud model passed every check, though Ollama answers it from its
# hosted service, so a local_only scope's typed data left this machine through the advisor, and through the model pipe
# and the reader, which read the same rules, with sent_to null in the chain. Failed before its change: each was taken.
@pytest.mark.parametrize("model", ["gpt-oss:120b-cloud", "deepseek-v3.1:671b-cloud", "minimax-m2:cloud", "qwen3-coder:480B-Cloud"])
def test_an_ollama_cloud_model_is_refused_for_the_advisor_and_the_model_pipe(model, tmp_path):
    from knight import modelpipe

    with pytest.raises(consult.ConsultError, match=r"is an Ollama cloud model, which Ollama answers from its hosted service"):
        cfg(provider="ollama", model=model)
    toml = tmp_path / "knight.toml"
    toml.write_text(f'[model_pipe]\nprovider = "ollama"\nmodel = "{model}"\ndigest = "sha256:{"a" * 64}"\n', encoding="utf-8")
    with pytest.raises(consult.ConsultError, match=r"\[model_pipe\] model .* is an Ollama cloud model"):
        modelpipe.load_config(toml)


def test_a_local_ollama_model_whose_name_only_holds_the_word_cloud_is_taken():
    # The control: only the tag Ollama gives its hosted models refuses, never the word elsewhere in a name.
    assert cfg(provider="ollama", model="cloudy:7b")["model"] == "cloudy:7b"
    assert cfg(provider="ollama", model="cloud-model:e4b")["model"] == "cloud-model:e4b"
    assert cfg(provider="ollama", model="gemma4:e4b-cloudless")["model"] == "gemma4:e4b-cloudless"


def test_a_full_ollama_configuration_is_read_in_canonical_form():
    got = gemma(base_url="http://127.0.0.1:11435/", timeout_seconds=300, max_tokens=512, digest="sha256:" + "a" * 64)
    assert got == {"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://127.0.0.1:11435", "timeout_seconds": 300, "max_tokens": 512, "digest": "a" * 64}
    assert gemma()["base_url"] == consult.DEFAULT_OLLAMA
    assert gemma(base_url="http://[::1]:11434")["base_url"] == "http://[::1]:11434"


@pytest.mark.parametrize(
    "fields, expected",
    [
        ({"provider": "openai"}, "provider must be one of"),
        ({"provider": "ollama"}, "model must be the exact model ID"),
        ({"provider": "ollama", "model": "gemma4"}, "is a moving name"),
        ({"provider": "ollama", "model": "gemma4:latest"}, "is a moving name"),
        ({"provider": "anthropic", "model": "claude-sonnet-latest"}, "is a moving name"),
        ({"provider": "anthropic", "model": "claude sonnet"}, "model must be the exact model ID"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "api_key": "sk-ant-x"}, "never written here"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "base_url": "http://127.0.0.1:9"}, "reached only at its own API"),
        ({"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://localhost:11434"}, "must name a loopback address"),
        ({"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://10.0.0.5:11434"}, "must name a loopback address"),
        ({"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://0.0.0.0:11434"}, "must name a loopback address"),
        ({"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://user@127.0.0.1:11434"}, "with nothing else"),
        ({"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://127.0.0.1:11434/v1"}, "with nothing else"),
        ({"provider": "ollama", "model": "gemma4:e4b", "base_url": "file:///etc/passwd"}, "with nothing else"),
        ({"provider": "ollama", "model": "gemma4:e4b", "timeout_seconds": 0}, "timeout_seconds must be"),
        ({"provider": "ollama", "model": "gemma4:e4b", "max_tokens": 100000}, "max_tokens must be"),
        ({"provider": "ollama", "model": "gemma4:e4b", "digest": "abc"}, "digest must be"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": 2.5, "output_usd_per_million_tokens": "10"}}}, "quoted decimal"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "2"}}}, "must hold exactly"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "-1", "output_usd_per_million_tokens": "1"}}}, "zero or more"),
        # Row B15: prices are keyed by the exact model they were copied for.
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}, "holds prices for no model"),
        ({"provider": "anthropic", "model": "claude-opus-5-5", "prices": {"claude-haiku-5-5": {"input_usd_per_million_tokens": "0.10", "output_usd_per_million_tokens": "0.50"}}}, r"none for 'claude-opus-5-5', the configured model"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {}}, "must be a table of exact model IDs"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"claude sonnet": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}}, "keys must be exact model IDs"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}, "claude-opus-5-5": {"input_usd_per_million_tokens": "x", "output_usd_per_million_tokens": "20"}}}, "is not a number"),
        # look-alike IDs, an extra or a missing key in any entry, a value that is
        # not a table, and the case of a key are each refused.
        ({"provider": "anthropic", "model": "claude-sonnet-5-5", "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}}, r"none for 'claude-sonnet-5-5'"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10", "cached_input_usd_per_million_tokens": "0.2"}}}, "must hold exactly"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}, "claude-opus-5-5": {"input_usd_per_million_tokens": "4"}}}, "must hold exactly"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": "2"}, "must be a table of exact model IDs"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": [1]}, "must be a table of exact model IDs"),
        ({"provider": "anthropic", "model": "claude-sonnet-5", "prices": {"Claude-Sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}}, r"none for 'claude-sonnet-5'"),
        # A bare dotted key, [advisor.prices.qwen2.5], reaches here as nested tables; the refusal says to quote it.
        ({"provider": "ollama", "model": "qwen2.5:7b", "prices": {"qwen2": {"5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}}}, "must be quoted"),
    ],
)
def test_unsafe_or_unclear_configurations_are_refused(fields, expected):
    with pytest.raises(consult.ConsultError, match=expected):
        consult.validate_config({"advisor": fields})


def test_the_configured_model_is_priced_from_its_own_entry_and_never_from_another():
    # Moving from Claude Haiku 5.5 to Claude Opus 5.5 with Haiku's prices left in
    # place counted every Opus call at one fortieth of its bill. Each model is priced from its own entry.
    table = {
        "claude-haiku-5-5": {"input_usd_per_million_tokens": "0.10", "output_usd_per_million_tokens": "0.50"},
        "claude-opus-5-5": {"input_usd_per_million_tokens": "4", "output_usd_per_million_tokens": "20"},
    }
    opus = cfg(provider="anthropic", model="claude-opus-5-5", prices=table)
    haiku = cfg(provider="anthropic", model="claude-haiku-5-5", prices=table)
    assert opus["prices"] == {"input_usd_per_million_tokens": "4", "output_usd_per_million_tokens": "20"}
    assert haiku["prices"] == {"input_usd_per_million_tokens": "0.1", "output_usd_per_million_tokens": "0.5"}
    assert consult.worst_case(opus, MESSAGES)["usd"] != consult.worst_case(haiku, MESSAGES)["usd"]
    # No prices at all still means spend is not counted, and a dollar cap then refuses the hosted advisor.
    assert "prices" not in cfg(provider="anthropic", model="claude-opus-5-5")


def test_a_local_model_beside_hosted_prices_is_not_refused_and_counts_no_spend():
    # A local model has no bill, so prices kept for hosted models do not stop it, and
    # nothing is priced for it. The hosted entries are still checked.
    table = {"claude-haiku-5-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}
    local = cfg(provider="ollama", model="gemma4:e4b", prices=table)
    assert "prices" not in local
    with pytest.raises(consult.ConsultError, match="is not a number"):
        cfg(provider="ollama", model="gemma4:e4b", prices={"claude-haiku-5-5": {"input_usd_per_million_tokens": "x", "output_usd_per_million_tokens": "1"}})



def test_a_configuration_file_that_cannot_be_read_is_refused(tmp_path):
    bad = tmp_path / "knight.toml"
    bad.write_text("[advisor\n")
    with pytest.raises(consult.ConsultError, match="cannot read the advisor configuration"):
        consult.load_config(bad)


# --- policy and keys --------------------------------------------------------------


def test_a_local_runner_needs_no_scope_permission():
    assert consult.policy_problem(gemma(), {}) is None


@pytest.mark.parametrize(
    "sc, expected",
    [
        ({}, "model_policy is local_only"),
        ({"model_policy": "local_only", "model_providers": ["anthropic"]}, "model_policy is local_only"),
        ({"model_policy": "allowlist"}, "does not name anthropic"),
        ({"model_policy": "allowlist", "model_providers": ["openai"]}, "does not name anthropic"),
    ],
)
def test_a_hosted_provider_needs_the_signed_scope_to_name_it(sc, expected):
    assert expected in consult.policy_problem(sonnet(), sc)


def test_a_hosted_provider_named_under_allowlist_is_allowed():
    assert consult.policy_problem(sonnet(), {"model_policy": "allowlist", "model_providers": ["anthropic"]}) is None


@pytest.mark.parametrize(
    "env, expected",
    [
        ({}, "ANTHROPIC_API_KEY is not set"),
        ({"ANTHROPIC_API_KEY": ""}, "ANTHROPIC_API_KEY is not set"),
        ({"ANTHROPIC_API_KEY": "sk-ant-oat01-abc"}, "Claude.ai sign-in token"),
        ({"ANTHROPIC_API_KEY": "sk-ant-api03 abc"}, "spaces, control characters"),
    ],
)
def test_the_key_comes_only_from_the_environment_and_never_from_a_sign_in(env, expected):
    key, why = consult.key_problem(sonnet(), env)
    assert key is None and expected in why


def test_a_good_key_is_returned_and_a_local_runner_needs_none():
    assert consult.key_problem(sonnet(), {"ANTHROPIC_API_KEY": "sk-ant-api03-abc"}) == ("sk-ant-api03-abc", None)
    assert consult.key_problem(gemma(), {}) == (None, None)


# --- budgets ----------------------------------------------------------------------


def entry(seq, kind, data, when=None):
    when = when or datetime(2026, 10, 16, 12, tzinfo=UTC)
    return {"seq": seq, "kind": kind, "data": data, "time": when.strftime(consult.TIME_FORMAT)}


def worst(**over):
    return {"input_tokens": 1000, "output_tokens": 1024, "usd": None, "seconds": 120} | over


def test_the_worst_case_counts_every_prompt_byte_as_a_token():
    w = consult.worst_case(sonnet(prices={"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}}), MESSAGES)
    assert w == {"input_tokens": len("rules") + len("facts") + consult.FRAMING_TOKENS, "output_tokens": 1024, "usd": "0.010388", "seconds": 120}
    assert consult.worst_case(gemma(), MESSAGES)["usd"] is None


def test_usage_comes_from_each_reply_and_from_the_worst_case_when_no_reply_was_recorded():
    entries = [
        entry(0, "advisor_call", {"worst": worst(usd="0.5")}),
        entry(1, "advisor_reply", {"call": 0, "input_tokens": 300, "output_tokens": 40, "usd": "0.001", "seconds": 2.5}),
        entry(2, "advisor_call", {"worst": worst(usd="0.5")}),
        entry(3, "call", {}),
    ]
    used = consult.used(entries)
    assert [(u["seq"], u["tokens"], str(u["usd"]), str(u["seconds"])) for u in used] == [(0, 340, "0.001", "2.5"), (2, 2024, "0.5", "120")]


NOW = datetime(2026, 10, 16, 13, tzinfo=UTC)


def calls(n, tokens=100, usd="0", seconds=1, when=None):
    return [{"seq": i, "time": when or NOW - timedelta(minutes=10), "tokens": tokens, "usd": consult.Decimal(usd), "seconds": consult.Decimal(seconds)} for i in range(n)]


@pytest.mark.parametrize(
    "limits, made, expected",
    [
        ({"model_calls_max": 2}, calls(2), ("model_calls_max 2 is used up", True)),
        ({"model_requests_per_window": {"requests": 1, "window": "1h"}}, calls(1), ("model_requests_per_window 1 per 1h is used up for now", False)),
        ({"tokens_max": 3000}, calls(1, tokens=1000), ("tokens_max 3000 could be passed: 1000 tokens used, and this call could use up to 2024", False)),
        ({"tokens_max": 3000}, calls(3, tokens=1000), ("tokens_max 3000 is used up", True)),
        ({"wall_clock_max": "30s"}, calls(1, seconds=30), ("wall_clock_max 30s is used up", True)),
    ],
)
def test_each_budget_refuses_a_call_that_could_pass_it_and_only_a_used_up_total_holds_for_later_plans(limits, made, expected):
    problem, exhausted = consult.budget_problem(limits, made, worst(), gemma(), NOW)
    assert expected[0] in problem and exhausted is expected[1]


def test_budgets_with_room_left_allow_the_call():
    limits = {"model_calls_max": 3, "model_requests_per_window": {"requests": 2, "window": "1h"}, "tokens_max": 10_000, "wall_clock_max": "1h", "model_usd_max": 5}
    assert consult.budget_problem(limits, calls(1), worst(), gemma(), NOW) == (None, False)


def test_a_request_window_counts_only_the_calls_inside_it():
    old = calls(3, when=NOW - timedelta(hours=6))
    assert consult.budget_problem({"model_requests_per_window": {"requests": 1, "window": "5h"}}, old, worst(), gemma(), NOW) == (None, False)
    assert consult.budget_problem({"model_requests_per_window": {"requests": 3, "window": "1d"}}, old, worst(), gemma(), NOW)[0] is not None


def test_a_dollar_cap_on_a_hosted_provider_needs_prices_and_holds_against_the_worst_case():
    assert "sets no prices" in consult.budget_problem({"model_usd_max": 5}, [], worst(), sonnet(), NOW)[0]
    priced = sonnet(prices={"claude-sonnet-5": {"input_usd_per_million_tokens": "2", "output_usd_per_million_tokens": "10"}})
    assert consult.budget_problem({"model_usd_max": 5}, calls(1, usd="4.99"), worst(usd="0.012"), priced, NOW) == ("model_usd_max 5 could be passed: $4.99 spent, and this call could cost up to $0.012", False)
    assert consult.budget_problem({"model_usd_max": 5}, calls(1, usd="5"), worst(usd="0.012"), priced, NOW) == ("model_usd_max 5 is used up: the audit chain counts $5 spent on this engagement's model calls", True)
    assert consult.budget_problem({"model_usd_max": 5}, calls(1, usd="1"), worst(usd="0.012"), priced, NOW) == (None, False)
    # A local model has no bill, so a dollar cap never stops it.
    assert consult.budget_problem({"model_usd_max": 0}, [], worst(), gemma(), NOW) == (None, False)


def test_the_timeout_is_cut_to_the_advisor_time_left():
    assert consult._timeout({"wall_clock_max": "100s"}, calls(1, seconds=90), gemma()) == 10
    assert consult._timeout({}, [], gemma()) == 120


# --- Ollama -----------------------------------------------------------------------


def test_ollama_is_asked_for_the_schema_with_thinking_off_and_its_reply_is_normalized():
    fake = Recorder((200, ollama_reply(json.dumps(ANSWER))))
    reply = providers.ollama_chat("http://127.0.0.1:11435", "gemma4:e4b", MESSAGES, advisor.PROPOSAL_SCHEMA, 1024, 120, fake)
    (sent,) = fake.calls
    assert sent["method"] == "POST" and sent["url"] == "http://127.0.0.1:11435/api/chat"
    assert sent["body"] == {"model": "gemma4:e4b", "messages": MESSAGES, "stream": False, "think": False, "format": advisor.PROPOSAL_SCHEMA, "options": {"temperature": 0, "num_predict": 1024}}
    assert (reply.status, reply.model, reply.stop, reply.input_tokens, reply.output_tokens) == ("answered", "gemma4:e4b", "stop", 2310, 96)
    assert json.loads(reply.text) == ANSWER


def test_ollama_errors_are_reported_and_never_retried():
    fake = Recorder((404, {"error": "model 'gemma4:e4b' not found, try pulling it first"}))
    reply = providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 120, fake)
    assert reply.status == "error" and reply.error == "HTTP 404: model 'gemma4:e4b' not found, try pulling it first" and len(fake.calls) == 1


@pytest.mark.parametrize("body", [b"not json", json.dumps({"message": {"role": "assistant"}}).encode(), json.dumps([1]).encode()])
def test_a_malformed_ollama_reply_is_an_error(body):
    reply = providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 120, Recorder((200, body)))
    assert reply.status == "error" and reply.error.startswith("malformed")


@pytest.mark.parametrize("content", ["ok \\ud800", "\\udfff", "a \\ud800\\ud800 b"])
def test_an_ollama_reply_whose_content_holds_a_lone_surrogate_is_malformed(content):
    # json.loads makes a lone surrogate from its escape, and the model pipe's encode of the
    # answer then raised UnicodeEncodeError past the bounded runner, leaving a started call with no outcome. The reply
    # is refused where it is first read. Failed before: the reply was answered with the surrogate in its text.
    body = ('{"model": "gemma4:e4b", "message": {"role": "assistant", "content": "' + content + '"}, "done": true}').encode()
    reply = providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 120, Recorder((200, body)))
    assert (reply.status, reply.reason, reply.text) == ("error", "malformed", None)
    assert reply.error.startswith("malformed") and "\\ud8" not in reply.error
    # A pair, which UTF-8 encodes, is a reply as before.
    pair = b'{"model": "gemma4:e4b", "message": {"role": "assistant", "content": "ok \\ud83d\\ude00"}, "done": true}'
    reply = providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 120, Recorder((200, pair)))
    assert reply.status == "answered" and reply.text == "ok \U0001f600"


@pytest.mark.parametrize("text", ["ok \ud800", "\udfff", "a \ud800\ud800 b"])
def test_an_anthropic_reply_whose_text_holds_a_lone_surrogate_is_malformed_and_still_counted(text):
    # The hosted advisor's reader had no such check, and the plan
    # command's encode of the reply text then raised after its reservation. Failed before: the reply was answered.
    reply = providers.anthropic_messages("claude-opus-5-5", MESSAGES, 1024, 60, "k", Recorder((200, anthropic_reply(text))))
    assert (reply.status, reply.reason, reply.text) == ("error", "malformed", None)
    assert reply.error.startswith("malformed") and (reply.input_tokens, reply.output_tokens) == (2400, 110)
    # A pair, which UTF-8 encodes, is a reply as before.
    reply = providers.anthropic_messages("claude-opus-5-5", MESSAGES, 1024, 60, "k", Recorder((200, anthropic_reply("ok \U0001f600"))))
    assert reply.status == "answered" and reply.text == "ok \U0001f600"


def test_a_lone_surrogate_in_a_provider_replys_other_text_fields_is_shown_escaped():
    # A reply's model, stop reason, refusal category and an
    # error body's message reached the record and the printouts holding a lone surrogate, which no UTF-8 encode
    # carries. _shown escapes one as the terminal escapes, and a pair is kept. Failed before: each field held it.
    ollama = providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 120, Recorder((200, ollama_reply("{}", model="gemma4\ud800", done_reason="stop\udfff"))))
    assert (ollama.status, ollama.model, ollama.stop) == ("answered", "gemma4\\ud800", "stop\\udfff")
    refused = providers.anthropic_messages("claude-opus-5-5", MESSAGES, 1024, 60, "k", Recorder((200, anthropic_reply("no", stop="refusal", model="claude\ud800", stop_details={"type": "refusal", "category": "cyber\udc00"}))))
    assert (refused.status, refused.model, refused.category) == ("refused", "claude\\ud800", "cyber\\udc00")
    shown = [ollama.model, ollama.stop, refused.model, refused.category]
    errors = [providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 120, Recorder((404, {"error": "not found \ud800"}))).error,
              providers.anthropic_messages("claude-opus-5-5", MESSAGES, 1024, 60, "k", Recorder((400, {"type": "error", "error": {"type": "invalid_request_error", "message": "bad \udfff"}}))).error]
    assert errors == ["HTTP 404: not found \\ud800", "HTTP 400: invalid_request_error: bad \\udfff"]
    for value in shown + errors:
        value.encode("utf-8")
    assert providers._shown("ok \U0001f600") == "ok \U0001f600"


def test_ollama_thinking_text_is_noted_and_never_read():
    reply = providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 120, Recorder((200, ollama_reply("{}", message={"role": "assistant", "content": "{}", "thinking": "plan: scan offscope"}))))
    assert reply.text == "{}" and reply.notes == ["Ollama returned thinking text although think was false; it was not read"]


def test_the_ollama_digest_is_read_from_its_model_list():
    tags = {"models": [{"name": "gemma4:e4b", "model": "gemma4:e4b", "digest": "B" * 64}]}
    assert providers.ollama_digest("http://127.0.0.1:11434", "gemma4:e4b", 30, Recorder((200, tags))) == ("b" * 64, None)
    assert providers.ollama_digest("http://127.0.0.1:11434", "qwen3:4b", 30, Recorder((200, tags)))[1] == "Ollama does not list qwen3:4b; pull it first"


# --- Anthropic --------------------------------------------------------------------


# The whole body each model in providers.ANTHROPIC_MODELS is sent, pinned one by one. Claude Sonnet 5 and Claude
# Haiku 5.5 answered thinking disabled live on 2026-11-14; Claude Sonnet 5.5 and Claude Opus 5.5 refused it with
# HTTP 400 (LIVE_ERRORS below), so Sonnet 5.5 turns thinking off with between_tools, and Opus 5.5, which cannot
# turn it off, leaves it out and sets effort low.
BASE_BODY = {"max_tokens": 1024, "system": "rules", "messages": [{"role": "user", "content": "facts"}]}
PINNED_BODIES = {
    "claude-sonnet-5": {"thinking": {"type": "disabled"}},
    "claude-haiku-5-5": {"thinking": {"type": "disabled"}},
    "claude-sonnet-5-5": {"thinking": {"type": "between_tools"}, "output_config": {"effort": "low"}},
    "claude-opus-5-5": {"output_config": {"effort": "low"}},
}


def test_every_model_the_table_holds_has_a_pinned_body():
    assert set(PINNED_BODIES) == set(providers.ANTHROPIC_MODELS)


@pytest.mark.parametrize("model", sorted(PINNED_BODIES))
def test_anthropic_is_asked_once_with_the_key_in_the_shape_its_model_accepts(model):
    fake = Recorder((200, anthropic_reply(json.dumps(ANSWER), model=model)))
    reply = providers.anthropic_messages(model, MESSAGES, 1024, 60, "sk-ant-api03-k", fake)
    (sent,) = fake.calls
    assert sent["url"] == "https://api.anthropic.com/v1/messages"
    assert sent["headers"] == {"x-api-key": "sk-ant-api03-k", "anthropic-version": "2023-06-01", "content-type": "application/json"}
    assert sent["body"] == {"model": model, **BASE_BODY, **PINNED_BODIES[model]}
    # Nothing these models refuse, and no fallback: no sampling setting, no tools, no forced tool choice, no prefill.
    assert not set(sent["body"]) & {"fallbacks", "temperature", "top_p", "top_k", "tools", "tool_choice"}
    assert sent["body"]["messages"][-1]["role"] == "user" and "anthropic-beta" not in sent["headers"]
    assert (reply.status, reply.model, reply.input_tokens, reply.output_tokens) == ("answered", model, 2400, 110)


@pytest.mark.parametrize("model", ["claude-sonnet-4-6", "claude-opus-5", "claude-fable-5-2", "claude-haiku-5-5-20261101", "CLAUDE-HAIKU-5-5"])
def test_a_model_the_table_does_not_hold_is_refused_by_name_before_any_request(model):
    fake = Recorder()
    reply = providers.anthropic_messages(model, MESSAGES, 1024, 60, "k", fake)
    assert fake.calls == []
    assert reply.status == "not_called" and reply.error.startswith("unsupported model: ") and model in reply.error
    with pytest.raises(consult.ConsultError, match="is not one Knight asks Anthropic for"):
        cfg(provider="anthropic", model=model)


def test_a_conversation_that_ends_on_an_assistant_turn_is_never_sent():
    fake = Recorder()
    prefill = [*MESSAGES, {"role": "assistant", "content": "{"}]
    reply = providers.anthropic_messages("claude-haiku-5-5", prefill, 1024, 60, "k", fake)
    assert fake.calls == [] and reply.status == "not_called" and reply.error.startswith("malformed request: ")


def test_a_reply_cut_off_at_max_tokens_is_a_failed_call_and_is_never_read():
    # Claude Opus 5.5 thinks before it answers, and its thinking counts toward max_tokens: a reply cut off there may
    # hold the start of a JSON object, and is never read as a short plan.
    doc = anthropic_reply('{"proposals": [', stop="max_tokens", model="claude-opus-5-5", usage={"input_tokens": 4900, "output_tokens": 1024})
    reply = providers.anthropic_messages("claude-opus-5-5", MESSAGES, 1024, 60, "k", Recorder((200, doc)))
    assert (reply.status, reply.text, reply.stop) == ("error", None, "max_tokens")
    assert reply.error.startswith("cut off: the reply reached max_tokens") and "proposals" not in reply.error
    assert (reply.input_tokens, reply.output_tokens) == (4900, 1024)


@pytest.mark.parametrize("stop", ["pause_turn", "tool_use", "stop_sequence", None, "something_new"])
def test_a_reply_that_stopped_for_any_other_reason_is_an_error(stop):
    reply = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((200, anthropic_reply(json.dumps(ANSWER), stop=stop))))
    assert (reply.status, reply.text) == ("error", None) and reply.error.startswith("unexpected stop: ")


def test_an_anthropic_refusal_is_a_refusal_with_its_category():
    fake = Recorder((200, anthropic_reply(None, stop="refusal", stop_details={"type": "refusal", "category": "cyber", "explanation": "declined"})))
    reply = providers.anthropic_messages("claude-sonnet-5", MESSAGES, 1024, 60, "k", fake)
    assert (reply.status, reply.category, reply.text, reply.stop) == ("refused", "cyber", None, "refusal")
    assert len(fake.calls) == 1


def test_anthropic_usage_counts_cache_tokens_as_input():
    doc = anthropic_reply("{}", usage={"input_tokens": 10, "cache_creation_input_tokens": 5, "cache_read_input_tokens": 7, "output_tokens": 3})
    reply = providers.anthropic_messages("claude-sonnet-5", MESSAGES, 1024, 60, "k", Recorder((200, doc)))
    assert (reply.input_tokens, reply.output_tokens) == (22, 3)


def test_an_anthropic_error_names_its_type_and_never_the_key():
    fake = Recorder((529, {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}))
    reply = providers.anthropic_messages("claude-sonnet-5", MESSAGES, 1024, 60, "sk-ant-secret", fake)
    assert reply.status == "error" and reply.error == "HTTP 529: overloaded_error: Overloaded" and "secret" not in reply.error


# Errors the live Messages API returned to knight plan on 2026-11-14. Knight keeps no raw body,
# so each body is rebuilt from the error type and message its audit chain
# recorded, in the error shape the API documents. The first two answer the request this adapter sends today, with
# thinking set to disabled, on Claude Sonnet 5.5 and Claude Opus 5.5; the third answers a key of the right shape that
# is not a real key.
LIVE_ERRORS = [
    (
        "claude-sonnet-5-5",
        400,
        "invalid_request_error",
        'To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}. '
        "The model does not think before responding. The short updates it writes between tool calls come back as thinking blocks.",
    ),
    (
        "claude-opus-5-5",
        400,
        "invalid_request_error",
        '"thinking.type.disabled" is not supported for this model. Use "thinking.type.adaptive" and "output_config.effort" to control thinking behavior.',
    ),
    ("claude-haiku-5-5", 401, "authentication_error", "invalid x-api-key"),
]


# The refusal Claude Sonnet 5.5 returned live on 2026-11-14 to the advisor's prompt for the recorded lab engagement,
# in the request shape ANTHROPIC_MODELS holds for it. Rebuilt from what the audit chain recorded (model, stop
# reason, category, usage); the message id is left out, the explanation was not recorded, and nothing here names
# the account, the organization or the workspace.
LIVE_REFUSAL = {
    "type": "message",
    "role": "assistant",
    "model": "claude-sonnet-5-5",
    "content": [],
    "stop_reason": "refusal",
    "stop_sequence": None,
    "stop_details": {"type": "refusal", "category": "cyber", "explanation": None},
    "usage": {"input_tokens": 4903, "output_tokens": 0},
}


def test_the_refusal_the_live_api_returned_is_a_refusal_counted_from_its_usage_and_sent_once():
    fake = Recorder((200, LIVE_REFUSAL))
    reply = providers.anthropic_messages("claude-sonnet-5-5", MESSAGES, 1024, 60, "k", fake)
    assert (reply.status, reply.category, reply.stop, reply.text, reply.error) == ("refused", "cyber", "refusal", None, None)
    assert (reply.model, reply.input_tokens, reply.output_tokens) == ("claude-sonnet-5-5", 4903, 0)
    assert len(fake.calls) == 1


@pytest.mark.parametrize(("model", "status", "kind", "message"), LIVE_ERRORS)
def test_an_error_the_live_api_returned_is_named_as_it_came(model, status, kind, message):
    # The real body carries a request id at the top level (Anthropic's error documentation); a stand-in one here.
    fake = Recorder((status, {"type": "error", "error": {"type": kind, "message": message}, "request_id": "req_011CStandIn"}))
    reply = providers.anthropic_messages(model, MESSAGES, 1024, 60, "sk-ant-api03-not-a-real-key", fake)
    assert (reply.status, reply.error) == ("error", f"HTTP {status}: {kind}: {message}")
    assert (reply.model, reply.input_tokens, reply.output_tokens, reply.text) == (None, None, None, None)
    assert "not-a-real-key" not in reply.error and len(fake.calls) == 1
    # All three are statuses Anthropic bills nothing for, with its own error body (D2, option B).
    assert reply.unbilled is True


# D2, option B (owner, 2026-11-14): an error is unbilled only at a status on the allow list and with Anthropic's own
# error body. Everything else may have run, and stays counted at its worst case.
CLEAN = {"type": "error", "error": {"type": "invalid_request_error", "message": "stand-in words"}, "request_id": "req_011CStandIn"}


def clean(status, message="stand-in words", **extra):
    """Anthropic's own error body for `status`, with the error type its documentation gives and a request id."""
    return {"type": "error", "error": {"type": providers.ANTHROPIC_UNBILLED[status], "message": message, **extra}, "request_id": "req_011CStandIn"}


def test_the_unbilled_statuses_are_the_documented_refusals_and_nothing_else():
    assert dict(providers.ANTHROPIC_UNBILLED) == {
        400: "invalid_request_error",
        401: "authentication_error",
        403: "permission_error",
        404: "not_found_error",
        413: "request_too_large",
        429: "rate_limit_error",
    }


@pytest.mark.parametrize("status", sorted(providers.ANTHROPIC_UNBILLED))
def test_a_clean_error_at_an_unbilled_status_is_unbilled(status):
    reply = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((status, clean(status))))
    assert (reply.status, reply.unbilled) == ("error", True)


@pytest.mark.parametrize("body", [clean(400, extra="a field the API may add"), clean(400, message="")])
def test_an_extra_field_or_an_empty_message_does_not_stop_a_clean_error_being_unbilled(body):
    reply = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((400, body)))
    assert (reply.status, reply.unbilled) == ("error", True)


@pytest.mark.parametrize("status, kind", [(401, "invalid_request_error"), (400, "authentication_error"), (429, "overloaded_error"), (404, "api_error")])
def test_an_error_type_that_is_not_the_one_for_its_status_is_not_unbilled(status, kind):
    body = {"type": "error", "error": {"type": kind, "message": "stand-in words"}}
    reply = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((status, body)))
    assert (reply.status, reply.unbilled) == ("error", False)


@pytest.mark.parametrize("message", ["Output blocked by content filtering policy", "output blocked by content filtering policy", "The output blocked: policy"])
def test_a_400_that_says_the_output_was_blocked_came_after_model_work_and_is_not_unbilled(message):
    # Anthropic's output content filter answers with this clean 400 once the model has
    # written, so it may be billed and is counted at its worst case.
    reply = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((400, clean(400, message=message))))
    assert (reply.status, reply.unbilled) == ("error", False)


@pytest.mark.parametrize("status", [402, 405, 408, 409, 422, 500, 502, 503, 504, 529])
def test_a_clean_error_at_any_other_status_is_not_unbilled(status):
    reply = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((status, CLEAN)))
    assert (reply.status, reply.unbilled) == ("error", False)


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"<html>Bad Request</html>",
        {"error": {"type": "invalid_request_error", "message": "no outer type"}},
        {"type": "message", "error": {"type": "invalid_request_error", "message": "wrong outer type"}},
        {"type": "error", "error": "a string, not an object"},
        {"type": "error", "error": {"type": "", "message": "empty type"}},
        {"type": "error", "error": {"type": "invalid_request_error"}},
        {"type": "error", "error": {"type": 400, "message": "type is not text"}},
        {"type": "error", "error": {"type": "invalid_request_error", "message": None}},
    ],
)
def test_an_error_whose_body_is_not_the_providers_own_is_not_unbilled_even_at_400(body):
    reply = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((400, body)))
    assert (reply.status, reply.unbilled) == ("error", False)


def test_an_exchange_that_failed_is_never_unbilled_and_ollama_errors_are_never_unbilled():
    assert providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder(providers.ProviderError("timeout", "late"))).unbilled is False
    reply = providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 60, Recorder((400, CLEAN)))
    assert (reply.status, reply.unbilled) == ("error", False)


@pytest.mark.parametrize("kind",["timeout", "oversize", "redirect", "connection"])
def test_a_failed_exchange_is_an_error_reply(kind):
    fake = Recorder(providers.ProviderError(kind, "it failed"))
    assert providers.anthropic_messages("claude-sonnet-5", MESSAGES, 1024, 60, "k", fake).error == f"{kind}: it failed"
    fake = Recorder(providers.ProviderError(kind, "it failed"))
    assert providers.ollama_chat("http://127.0.0.1:11434", "gemma4:e4b", MESSAGES, {}, 1024, 60, fake).error == f"{kind}: it failed"


# --- the HTTP exchange, without a socket ------------------------------------------


def test_a_body_past_the_bound_is_not_read():
    with pytest.raises(providers.ProviderError, match="longer than") as err:
        providers._read(io.BytesIO(b"x" * (providers.MAX_BODY + 1)), float("inf"))
    assert err.value.kind == "oversize"
    assert providers._read(io.BytesIO(b"ok"), float("inf")) == b"ok"


def test_a_slow_body_is_cut_at_the_deadline():
    with pytest.raises(providers.ProviderError) as err:
        providers._read(io.BytesIO(b"x"), 0)
    assert err.value.kind == "timeout"


# --- the HTTP exchange against a server on the loopback address ---------------------


def request(conn):
    """One whole request: the head, then as many body bytes as its Content-Length says. The client may send them in separate segments."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            return data
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = next((int(line.split(b":", 1)[1]) for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:")), 0)
    while len(body) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        body += chunk
    return head + b"\r\n\r\n" + body


def serve(handle):
    """A one-connection server on 127.0.0.1 that runs `handle(conn)`; returns its port and the requests it read."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(10)
    seen = []

    def run():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(10)
            try:
                seen.append(request(conn))
                handle(conn)
            except OSError:
                pass
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], seen


def timed(*args):
    started = time.monotonic()
    try:
        return REAL_SEND(*args), time.monotonic() - started
    except providers.ProviderError as exc:
        return exc, time.monotonic() - started


def test_a_reply_that_drips_one_byte_at_a_time_is_cut_at_the_timeout():
    def drip(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n")
        for _ in range(12):
            time.sleep(0.4)
            conn.sendall(b"x")

    port, _ = serve(drip)
    err, took = timed("POST", f"http://127.0.0.1:{port}/api/chat", {}, b"{}", 1.0)
    assert isinstance(err, providers.ProviderError) and err.kind == "timeout"
    assert took < 4  # the twelve drips take 4.8


def test_a_server_that_never_answers_is_cut_at_the_timeout():
    port, _ = serve(lambda conn: time.sleep(5))
    err, took = timed("POST", f"http://127.0.0.1:{port}/api/chat", {}, b"{}", 0.8)
    assert isinstance(err, providers.ProviderError) and err.kind == "timeout"
    assert took < 4  # the server sleeps 5


def test_a_name_lookup_that_hangs_is_inside_the_timeout(monkeypatch):
    def stuck(*args, **kwargs):
        time.sleep(3)
        raise OSError("no answer")

    monkeypatch.setattr(socket, "getaddrinfo", stuck)
    err, took = timed("GET", "https://api.anthropic.com/v1/messages", {}, None, 0.5)
    assert isinstance(err, providers.ProviderError) and err.kind == "timeout"
    assert took < 2.5  # the lookup hangs for 3


def test_nothing_is_sent_once_the_timeout_passed_during_a_name_lookup(monkeypatch):
    real = socket.getaddrinfo

    def slow(*args, **kwargs):
        time.sleep(3)
        return real(*args, **kwargs)

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    monkeypatch.setattr(socket, "getaddrinfo", slow)
    err, took = timed("POST", f"http://127.0.0.1:{port}/api/chat", {"x-api-key": "k"}, b"{}", 0.5)
    assert isinstance(err, providers.ProviderError) and err.kind == "timeout" and took < 2.5  # the lookup takes 3
    # Let the abandoned exchange finish its lookup, then see whether anything reached the server.
    for worker in [t for t in threading.enumerate() if t.name == "knight-advisor-exchange"]:
        worker.join(5)
    srv.settimeout(0.3)
    with pytest.raises(socket.timeout):
        srv.accept()
    srv.close()


def test_a_body_shorter_than_its_stated_length_is_a_broken_reply():
    def short(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b'{"message":{"content":"x"}}')
        conn.shutdown(socket.SHUT_WR)
        # Keep the socket open a moment, so the client sees a clean end of stream and not a reset.
        time.sleep(0.5)

    port, _ = serve(short)
    err, _ = timed("POST", f"http://127.0.0.1:{port}/api/chat", {}, b"{}", 3)
    assert isinstance(err, providers.ProviderError) and err.kind == "connection" and "broke off" in str(err)


def test_a_chunked_body_cut_short_is_a_broken_reply():
    def short(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1b\r\n" + b'{"message":{"content":"x"}}' + b"\r\n")
        conn.shutdown(socket.SHUT_WR)
        time.sleep(0.5)

    port, _ = serve(short)
    err, _ = timed("POST", f"http://127.0.0.1:{port}/api/chat", {}, b"{}", 3)
    assert isinstance(err, providers.ProviderError) and err.kind == "connection"


def test_a_whole_reply_inside_the_timeout_is_read():
    def answer(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"ok\": true}")

    port, seen = serve(answer)
    status, body = REAL_SEND("POST", f"http://127.0.0.1:{port}/api/chat", {"Content-Type": "application/json"}, b'{"a": 1}', 5)
    assert (status, body) == (200, b'{"ok": true}')
    assert seen[0].startswith(b"POST /api/chat HTTP/1.1\r\n") and seen[0].endswith(b'{"a": 1}')


def test_an_error_status_is_read_as_a_reply():
    def answer(conn):
        conn.sendall(b"HTTP/1.1 529 Overloaded\r\nContent-Length: 2\r\n\r\n{}")

    port, _ = serve(answer)
    assert REAL_SEND("POST", f"http://127.0.0.1:{port}/api/chat", {}, b"{}", 5) == (529, b"{}")


def test_a_redirect_is_never_followed():
    def answer(conn):
        conn.sendall(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\n\r\n")

    port, _ = serve(answer)
    err, _ = timed("POST", f"http://127.0.0.1:{port}/api/chat", {}, b"{}", 5)
    assert isinstance(err, providers.ProviderError) and err.kind == "redirect" and "never follows one" in str(err)


def test_a_proxy_in_the_environment_is_never_used(monkeypatch):
    proxy, proxied = serve(lambda conn: None)
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy}")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    port, seen = serve(lambda conn: conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"))
    assert REAL_SEND("GET", f"http://127.0.0.1:{port}/api/tags", {}, None, 5) == (200, b"{}")
    assert seen and proxied == []


def test_tls_is_verified_with_the_system_store(monkeypatch):
    built = []

    class Connection:
        def __init__(self, host, port=None, timeout=None, context=None):
            built.append({"host": host, "port": port, "context": context})
            self.sock = None

        def connect(self):
            raise OSError("stop here")

        def close(self):
            pass

    # No name is looked up for real in a test.
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))])
    monkeypatch.setattr(providers.http.client, "HTTPSConnection", Connection)
    with pytest.raises(providers.ProviderError, match="cannot reach the provider"):
        REAL_SEND("POST", "https://api.anthropic.com/v1/messages", {}, b"{}", 5)
    (made,) = built
    assert made["host"] == "api.anthropic.com" and made["port"] == 443
    assert made["context"].verify_mode == providers.ssl.CERT_REQUIRED and made["context"].check_hostname


def test_only_http_and_https_are_sent():
    with pytest.raises(providers.ProviderError, match="http or https") as err:
        REAL_SEND("GET", "file:///etc/passwd", {}, None, 5)
    assert err.value.kind == "connection"



# --- A tool's model calls share the advisor's budgets -----------------------------------------------
# Each failed before 2.3: used read the advisor's own kinds alone, modelpipe.py did not exist, and ollama_chat always
# sent a schema as `format`.

PIPE_CONFIG = {"provider": "ollama", "model": "gemma4:e4b", "base_url": "http://127.0.0.1:11434", "timeout_seconds": 60, "max_tokens": 512, "digest": "a" * 64}


def test_used_counts_relay_entries_with_advisor_entries():
    from knight import modelpipe

    entries = [
        entry(0, "advisor_call", {"worst": worst()}),
        entry(1, "advisor_reply", {"call": 0, "input_tokens": 300, "output_tokens": 40, "seconds": 2.5}),
        entry(2, modelpipe.CALL, {"worst": worst()}),
        entry(3, modelpipe.REPLY, {"call": 2, "input_tokens": 10, "output_tokens": 20, "seconds": 1.5}),
        entry(4, modelpipe.CALL, {"worst": worst()}),
        entry(5, "call", {}),
    ]
    assert [(u["seq"], u["tokens"], str(u["seconds"])) for u in consult.used(entries)] == [(0, 340, "2.5"), (2, 30, "1.5"), (4, 2024, "120")]


def test_a_relay_call_whose_worst_case_could_pass_tokens_max_is_refused(monkeypatch):
    from knight import audit, container, daemons, modelpipe, modelshim

    sent = []
    monkeypatch.setattr(providers, "send", lambda *args: sent.append(args) or (500, b""))
    p = modelpipe.Pipe("lab-001", "c" * 32, dict(PIPE_CONFIG), {"tokens_max": 500}, modelpipe.FRAMES_PER_TURN, container.MAX_OUTPUT, datetime.now(UTC) + timedelta(seconds=60))
    asked = json.dumps({"messages": [{"role": "user", "content": "hello"}]}).encode()
    daemons.hand(io.BytesIO(modelshim.frame(modelshim.REQUEST, asked) + modelshim.frame(modelshim.REPORT, b"{}")), container.MAX_OUTPUT + 1, lambda: None, p.consume)
    out = io.BytesIO()
    ended = threading.Event()
    ended.set()
    p.feed(out, ended)
    # 5 prompt bytes, the framing margin and 512 reply tokens could pass 500: refused before it is reserved or sent.
    assert sent == [] and [e["kind"] for e in audit.read("lab-001")] == []
    assert modelshim.frame(modelshim.REFUSAL, modelpipe.REFUSED_BUDGET) in out.getvalue() and p.error is None


def test_model_calls_max_reached_by_relay_calls_refuses_the_next_advisor_call_too():
    from knight import audit, modelpipe

    for _ in range(2):
        call = audit.append("lab-001", modelpipe.CALL, {"worst": worst()})
        audit.append("lab-001", modelpipe.REPLY, {"call": call["seq"], "input_tokens": 10, "output_tokens": 20, "seconds": 1.0})
    problem, exhausted = consult.budget_problem({"model_calls_max": 2}, consult.used(audit.read("lab-001")), worst(), gemma(), NOW)
    assert problem == "model_calls_max 2 is used up: the audit chain records 2 model calls for this engagement" and exhausted is True


def test_ollama_chat_without_a_schema_leaves_format_out_and_keeps_think_off():
    fake = Recorder((200, ollama_reply("plain words")))
    reply = providers.ollama_chat("http://127.0.0.1:11435", "gemma4:e4b", MESSAGES, None, 512, 60, fake)
    (sent,) = fake.calls
    assert sent["body"] == {"model": "gemma4:e4b", "messages": MESSAGES, "stream": False, "think": False, "options": {"temperature": 0, "num_predict": 512}}
    assert reply.status == "answered" and reply.text == "plain words"


# --- A failed exchange carries a closed word, and the parsed status beside a status word -------

OLLAMA = "http://127.0.0.1:11434"


@pytest.mark.parametrize("kind", ["timeout", "oversize", "redirect", "connection"])
def test_a_failed_exchange_carries_its_kind_as_its_reason_and_no_status(kind):
    chat = providers.ollama_chat(OLLAMA, "gemma4:e4b", MESSAGES, {}, 1024, 60, Recorder(providers.ProviderError(kind, "it failed")))
    claude = providers.anthropic_messages("claude-sonnet-5", MESSAGES, 1024, 60, "k", Recorder(providers.ProviderError(kind, "it failed")))
    assert (chat.reason, chat.http_status) == (kind, None) and (claude.reason, claude.http_status) == (kind, None)


@pytest.mark.parametrize("status", [400, 404, 500, 503, 599, 100])
def test_a_non_200_answer_is_a_status_reason_with_the_number_the_library_parsed(status):
    reply = providers.ollama_chat(OLLAMA, "gemma4:e4b", MESSAGES, {}, 1024, 60, Recorder((status, {"error": "model 'x' not found, HTTP 418"})))
    assert (reply.status, reply.reason, reply.http_status) == ("error", "status", status)


@pytest.mark.parametrize("status", [99, 600, 0, -1, True, "503"])
def test_a_status_outside_100_to_599_or_not_an_int_keeps_the_word_and_no_number(status):
    # The number is the one the HTTP library parsed, range checked: never a value from a body or a header's text.
    reply = providers.ollama_chat(OLLAMA, "gemma4:e4b", MESSAGES, {}, 1024, 60, lambda *a: (status, b"{}"))
    assert (reply.reason, reply.http_status) == ("status", None)


def test_every_error_reply_names_its_word_and_an_answered_one_none():
    malformed = providers.ollama_chat(OLLAMA, "gemma4:e4b", MESSAGES, {}, 1024, 60, Recorder((200, {"message": None})))
    answered = providers.ollama_chat(OLLAMA, "gemma4:e4b", MESSAGES, {}, 1024, 60, Recorder((200, ollama_reply("{}"))))
    assert (malformed.reason, malformed.http_status) == ("malformed", None)
    assert (answered.status, answered.reason, answered.http_status) == ("answered", None, None)
    assert providers.anthropic_messages("claude-nonesuch", MESSAGES, 1024, 60, "k", Recorder()).reason == "unsupported"
    claude = providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((200, {"content": None})))
    assert claude.reason == "malformed"
    for stop, word in (("max_tokens", "cut_off"), ("pause_turn", "unexpected_stop")):
        doc = {"content": [{"type": "text", "text": "x"}], "stop_reason": stop, "usage": {"input_tokens": 1, "output_tokens": 1}}
        assert providers.anthropic_messages("claude-haiku-5-5", MESSAGES, 1024, 60, "k", Recorder((200, doc))).reason == word


def test_the_digest_lookup_names_each_way_it_found_no_digest():
    tags = {"models": [{"name": "gemma4:e4b", "digest": "B" * 64}, {"name": "bare:1"}]}
    word = providers.ollama_digest_word
    assert word(OLLAMA, "gemma4:e4b", 30, Recorder((200, tags))) == providers.Digest("b" * 64, None, None, None)
    assert word(OLLAMA, "qwen3:4b", 30, Recorder((200, tags)))[2:] == ("unlisted", None)
    assert word(OLLAMA, "bare:1", 30, Recorder((200, tags)))[2:] == ("no_digest", None)
    assert word(OLLAMA, "gemma4:e4b", 30, Recorder((200, {"models": "x"})))[2:] == ("malformed", None)
    assert word(OLLAMA, "gemma4:e4b", 30, Recorder((503, b"busy")))[2:] == ("status", 503)
    for kind in ("timeout", "oversize", "redirect", "connection"):
        assert word(OLLAMA, "gemma4:e4b", 30, Recorder(providers.ProviderError(kind, "x")))[2:] == (kind, None)
    # ollama_digest keeps its shape for consult: the digest, or None and why.
    assert providers.ollama_digest(OLLAMA, "qwen3:4b", 30, Recorder((200, tags))) == (None, "Ollama does not list qwen3:4b; pull it first")


@pytest.mark.parametrize("listed", ["b" * 63 + "\ud800", "b" * 200_000, "b" * 64 + "\nforged words", "g" * 64, "b" * 63, "sha256:" + "b" * 65],
                         ids=["lone-surrogate", "long", "line-break-and-words", "not-hex", "short", "prefixed-long"])
def test_a_listed_digest_off_its_shape_is_malformed_in_fixed_words(listed):
    # The digest Ollama lists was handed on as sent, so consult
    # quoted a lone surrogate, a 200,000 character digest or a line of words in the reason the plan prints. Only
    # sha256: or not, then 64 hexadecimal digits, is read as a digest. Failed before: each was returned as the digest.
    tags = {"models": [{"name": "gemma4:e4b", "digest": listed}]}
    found = providers.ollama_digest_word(OLLAMA, "gemma4:e4b", 30, Recorder((200, tags)))
    assert found == providers.Digest(None, "malformed: Ollama lists a digest for the model that is not 64 hexadecimal digits", "malformed", None)


def test_a_listed_digest_in_its_shape_is_read_as_before():
    for listed, read in (("B" * 64, "b" * 64), ("sha256:" + "C" * 64, "sha256:" + "c" * 64)):
        tags = {"models": [{"name": "gemma4:e4b", "digest": listed}]}
        assert providers.ollama_digest_word(OLLAMA, "gemma4:e4b", 30, Recorder((200, tags))) == providers.Digest(read, None, None, None)
        # The shape read is the one a pinned digest is written in.
        assert consult.DIGEST.fullmatch(read)


# --- no question once the engagement is over ------------------------------------------


@pytest.fixture
def asks(tmp_path, monkeypatch, idle_daemons):
    """One advisor round on an engagement of its own: what was sent, and the record. `asks.name` is the engagement."""
    from test_advisor import recorded

    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    audit.append("acme", "note", {})

    def go(**scope):
        wire = Recorder((200, ollama_reply('{"proposals": []}')))
        record, accepted = consult.consult("acme", recorded(["10.0.0.5"], **scope), gemma(), transport=wire)
        assert accepted == []
        return wire.calls, record

    return go


def test_an_open_engagement_is_asked_once(asks):
    now = datetime.now(UTC)
    sent, record = asks(window={"start": (now - timedelta(hours=1)).isoformat(), "end": (now + timedelta(hours=1)).isoformat()})
    assert len(sent) == 1 and record["stopped_by"] is None


def _halted():
    audit.halt("acme", "the client said stop", "operator-1")


def _halted_with_no_file():
    # The halt file was lost, or never written: the chain alone holds the halt.
    audit.append("acme", "halt", {"reason": "the client said stop", "by": "operator-1"})


def _closed():
    audit.append("acme", audit.CLOSED, {})


@pytest.mark.parametrize("over, by, says", [(_halted, "halted", "halted while the plan was made"), (_halted_with_no_file, "halted", "a halt no resume has lifted"),
                                            (_closed, "closed", "closed")])
def test_nothing_goes_to_the_advisors_model_once_the_engagement_is_over(asks, over, by, says):
    """The plan asks for a halt at its start, and what it reads and asks the gate after that takes its time. The question holds the
    client's targets and what was found on them, so a stop that lands meanwhile must reach it."""
    over()
    sent, record = asks()
    assert sent == [] and (record["status"], record["stopped_by"]) == ("not_called", by) and says in record["reason"], record
    assert not [e for e in audit.read("acme") if e["kind"] == consult.CALL]  # nothing is reserved, so no budget is spent
    [line] = advisor.lines(record)
    assert f"not called ({by}): " in line


@pytest.mark.parametrize("end", ["2026-01-02T00:00:00Z", "no time"])
def test_nothing_goes_to_the_advisors_model_past_the_signed_window(asks, end):
    sent, record = asks(window={"start": "2026-01-01T00:00:00Z", "end": end})
    assert sent == [] and (record["status"], record["stopped_by"], record["call_entry"]) == ("not_called", "window", None)
