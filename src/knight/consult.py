"""Asking the advisor once per plan: its configuration, the scope's model policy, the budgets and the call.

The advisor is optional and off by default (decisions 0010 and 0017). When
`[advisor]` in `config/knight.toml` names a provider, `knight plan` calls
`make_plan`, which hands `plan.make` the one advisor round as a function;
`plan.make` calls it once, after the rule candidates passed the gate. Only
the `knight plan` command and a call whose profile declares a model pipe
(modelpipe.py, which counts its calls against the same budgets) import this
module and `providers`, inside the command or the call, so `knight run` and
the harness load no model client for any other call:

1. The configuration names a provider and an exact model ID. Ollama is
   reached only at a loopback address; Anthropic only at its own API, with
   the key in `ANTHROPIC_API_KEY`, never a Claude.ai sign-in (point 11).
2. The signed scope's `model_policy` decides where typed data may go
   (point 7). `local_only`, the default, refuses every hosted provider;
   `allowlist` allows one only when `model_providers` names it. A refusal
   comes before any call.
3. The model budgets in the scope's `limits` are counted from the audit
   chain (point 10) and checked again before each plan's call: each call is
   reserved in the chain under its lock with the most it could use, before
   it is sent, and its reply records what it used. A call whose worst case
   could pass a cap is refused for that plan, and a later plan whose call is
   smaller may still go. Once the usage the chain counts has reached an
   engagement total (model_calls_max, tokens_max, model_usd_max for a hosted
   provider, wall_clock_max), every later plan of the engagement is refused
   the advisor, and the record says which total, when and why.
   model_requests_per_window is a rolling window and never holds past it.
   Planning goes on with the rules either way.
4. One request: the view of the recorded inputs, the prompt, the provider,
   then `advisor.intake`. A pinned Ollama digest is checked inside the
   reserved call, so the check's time counts against the call's timeout and
   wall_clock_max. A provider refusal means no proposals, recorded
   with its category; nothing is retried, reworded or sent to another model.

Everything the call gave is returned as a record for the plan's recorded
inputs, so `knight plan --check` replays it with no model call. Nothing the
model wrote reaches the gate, the formula or the graph except as a typed
proposal that `intake` accepted.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import time
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from knight import advisor, audit, credential, plan, providers, scope
from knight.advisor import lines, review  # noqa: F401 - the printouts live in advisor.py, which loads no model client
from knight.gate import repo_root

PROVIDERS = ("off", "ollama", "anthropic")
# Providers that send typed data off this machine, and to whom (decision 0017, point 7).
HOSTED = {"anthropic": "Anthropic (api.anthropic.com)"}
KEYS = {"provider", "model", "base_url", "timeout_seconds", "max_tokens", "digest", "prices"}
PRICE_KEYS = {"input_usd_per_million_tokens", "output_usd_per_million_tokens"}
DEFAULT_OLLAMA = "http://127.0.0.1:11434"
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 600
# The most a digest check against Ollama's model list may take, inside the call's own time.
DIGEST_TIMEOUT = 30
# Five short proposals fit in a few hundred tokens; the cap keeps a runaway reply cheap.
DEFAULT_MAX_TOKENS = 1024
MIN_MAX_TOKENS, MAX_MAX_TOKENS = 256, 4096
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}")
DIGEST = re.compile(r"(sha256:)?([0-9a-f]{64})")
# The tag Ollama gives a model it answers from its hosted service, not from this machine: `cloud`, or one ending in
# `-cloud`, any case.
OLLAMA_CLOUD_TAG = re.compile(r"(?:.*-)?cloud", re.IGNORECASE)
KEY_ENV = "ANTHROPIC_API_KEY"
# Claude.ai sign-in tokens start this way; Knight never uses one (decision 0017, point 11).
OAUTH_PREFIX = "sk-ant-oat"
CALL, REPLY = "advisor_call", "advisor_reply"
# Every chain entry kind that counts against the model budgets: the advisor's, a tool's model pipe's (modelpipe.CALL
# and modelpipe.REPLY) and the quarantined reader's (reader.CALL and reader.REPLY), written out here so this module
# loads no part of the pipe or the reader.
CALLS = (CALL, "model_pipe_call", "reader_call")
REPLIES = (REPLY, "model_pipe_reply", "reader_reply")
# A token never stands for less than one byte of prompt, so bytes plus a margin for message framing
# bound the input tokens of a call before it is sent.
FRAMING_TOKENS = 64
DURATION = re.compile(r"([0-9]+)([smhd])")
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
USD = Decimal("0.000001")
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


class ConsultError(Exception):
    """The advisor configuration cannot be read or is unsafe."""


# --- configuration ----------------------------------------------------------------


def _price(value: Any, name: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ConsultError(f"[advisor.prices] {name} must be a quoted decimal or a whole number, not {type(value).__name__}")
    try:
        d = Decimal(value)
    except InvalidOperation as exc:
        raise ConsultError(f"[advisor.prices] {name} is not a number: {value!r}") from exc
    if not d.is_finite() or d < 0:
        raise ConsultError(f"[advisor.prices] {name} must be zero or more, not {value!r}")
    return format(d.normalize(), "f")


def _loopback(url: Any, section: str = "advisor") -> str:
    """The Ollama base URL, refused unless it is http or https on a literal loopback address (decision 0017, point 3)."""
    if not isinstance(url, str) or not url.isascii():
        raise ConsultError(f"[{section}] base_url must be text")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ConsultError(f"[{section}] base_url {url!r} cannot be read: {exc}") from exc
    if parts.scheme not in ("http", "https") or parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ConsultError(f"[{section}] base_url {url!r} must be http://<loopback address>:<port> with nothing else")
    try:
        loop = ipaddress.ip_address(parts.hostname or "").is_loopback
    except ValueError:
        loop = False
    if not loop:
        raise ConsultError(f"[{section}] base_url {url!r} must name a loopback address such as 127.0.0.1 or [::1]; a local runner is reached only on the loopback address, and a name is never looked up for it")
    host = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else parts.hostname
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def validate_config(doc: Any, section: str = "advisor") -> dict[str, Any]:
    """The `[advisor]` table, or another table of its form such as `[model_pipe]`, in canonical form, or ConsultError.

    A missing table means that use of a model is off.
    """
    table = doc.get(section) if isinstance(doc, dict) else None
    if table is None:
        return {"provider": "off"}
    if not isinstance(table, dict):
        raise ConsultError(f"[{section}] must be a table")
    unknown = sorted(set(table) - KEYS)
    if unknown:
        raise ConsultError(f"[{section}] holds unknown keys {unknown}; it takes {sorted(KEYS)}. An API key is never written here: Knight reads it from {KEY_ENV}")
    provider = table.get("provider", "off")
    if provider not in PROVIDERS:
        raise ConsultError(f"[{section}] provider must be one of {list(PROVIDERS)}, not {provider!r}")
    if provider == "off":
        return {"provider": "off"}
    model = table.get("model")
    if not isinstance(model, str) or not MODEL_ID.fullmatch(model):
        raise ConsultError(f"[{section}] model must be the exact model ID, such as gemma4:e4b or claude-sonnet-5")
    if model.endswith(("latest", ":")) or (provider == "ollama" and ":" not in model):
        raise ConsultError(f"[{section}] model {model!r} is a moving name; pin an exact tag or model ID (decision 0017, point 4)")
    if provider == "ollama" and OLLAMA_CLOUD_TAG.fullmatch(model.rpartition(":")[2]):
        raise ConsultError(f"[{section}] model {model!r} is an Ollama cloud model, which Ollama answers from its hosted service, so typed data would leave this machine whatever the scope's model_policy says; name a model whose weights this machine holds")
    if provider == "anthropic" and model not in providers.ANTHROPIC_MODELS:
        raise ConsultError(f"[{section}] model {model!r} is not one Knight asks Anthropic for; it asks only {sorted(providers.ANTHROPIC_MODELS)}, each in the request shape that model accepts (src/knight/providers.py ANTHROPIC_MODELS)")
    timeout = table.get("timeout_seconds", DEFAULT_TIMEOUT)
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT:
        raise ConsultError(f"[{section}] timeout_seconds must be a whole number from 1 to {MAX_TIMEOUT}")
    max_tokens = table.get("max_tokens", DEFAULT_MAX_TOKENS)
    if type(max_tokens) is not int or not MIN_MAX_TOKENS <= max_tokens <= MAX_MAX_TOKENS:
        raise ConsultError(f"[{section}] max_tokens must be a whole number from {MIN_MAX_TOKENS} to {MAX_MAX_TOKENS}")
    out: dict[str, Any] = {"provider": provider, "model": model, "timeout_seconds": timeout, "max_tokens": max_tokens}
    if provider == "ollama":
        out["base_url"] = _loopback(table.get("base_url", DEFAULT_OLLAMA), section)
        if "digest" in table:
            m = DIGEST.fullmatch(table["digest"]) if isinstance(table["digest"], str) else None
            if m is None:
                raise ConsultError(f"[{section}] digest must be the model's sha256 digest as Ollama lists it, 64 lower-case hex digits")
            out["digest"] = m.group(2)
    else:
        if "base_url" in table or "digest" in table:
            raise ConsultError(f"[{section}] base_url and digest are for ollama; {provider} is reached only at its own API")
    prices = table.get("prices")
    if prices is not None:
        priced = _prices_for(prices, model, provider in HOSTED)
        if priced is not None:
            out["prices"] = priced
    return out


def _prices_for(prices: Any, model: str, hosted: bool = True) -> dict[str, str] | None:
    """The prices of `model` from `[advisor.prices]`, a table keyed by exact model ID, in canonical form.

    Prices are tied to the model they were copied for, so changing the model without its prices is refused by name,
    never priced at another model's rates: a Claude Opus 5.5 call priced at Claude Haiku 5.5's rates is counted at
    one fortieth of its bill, and model_usd_max then bounds nothing. The single pair
    the table held before names no model and is refused with the form that replaces it. Every entry is checked, the
    configured model's or not. A local model has no bill, so for a provider that is not hosted the table may hold no
    entry for it, and None is returned: the hosted prices kept beside it are checked and left unused.
    """
    if not isinstance(prices, dict) or not prices:
        raise ConsultError(f'[advisor.prices] must be a table of exact model IDs, each holding {sorted(PRICE_KEYS)}, such as [advisor.prices."{model}"]')
    if set(prices) & PRICE_KEYS:
        raise ConsultError(f"[advisor.prices] holds prices for no model; prices differ by model, so write them under the model they were copied for: "
                           f'[advisor.prices."{model}"] with {sorted(PRICE_KEYS)}')
    checked: dict[str, dict[str, str]] = {}
    for named, pair in prices.items():
        if not isinstance(named, str) or not MODEL_ID.fullmatch(named):
            raise ConsultError(f"[advisor.prices] keys must be exact model IDs, not {named!r}")
        if not isinstance(pair, dict) or set(pair) != PRICE_KEYS:
            raise ConsultError(f'[advisor.prices."{named}"] must hold exactly {sorted(PRICE_KEYS)}; a model ID with dots or colons must be '
                               'quoted, as [advisor.prices."<model ID>"], or TOML reads its dots as tables nested inside one another')
        checked[named] = {k: _price(pair[k], k) for k in sorted(PRICE_KEYS)}
    if model not in checked and not hosted:
        return None
    if model not in checked:
        raise ConsultError(f"[advisor.prices] holds prices for {sorted(checked)} and none for {model!r}, the configured model; copy its prices from the "
                           f'provider\'s price page into [advisor.prices."{model}"], or remove [advisor.prices] to count no spend')
    return checked[model]


def load_config(path: Path | None = None) -> dict[str, Any]:
    """The advisor configuration from knight.toml (the `--config` file, or config/knight.toml)."""
    path = path or repo_root() / "config" / "knight.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"provider": "off"}
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConsultError(f"cannot read the advisor configuration in {path}: {exc}") from exc
    return validate_config(doc)


def name(config: dict[str, Any]) -> str:
    """The advisor as a plan names it: off, or provider:model."""
    return "off" if config.get("provider", "off") == "off" else f"{config['provider']}:{config['model']}"


def endpoint(config: dict[str, Any]) -> str | None:
    if config["provider"] == "ollama":
        return config["base_url"] + "/api/chat"
    if config["provider"] == "anthropic":
        return providers.ANTHROPIC_URL
    return None


# --- policy -----------------------------------------------------------------------


def policy_problem(config: dict[str, Any], sc: dict[str, Any]) -> str | None:
    """Why the signed scope's model policy refuses this provider, or None. Read before any call (decision 0017, point 7)."""
    provider = config["provider"]
    if provider not in HOSTED:
        return None
    policy = sc.get("model_policy", "local_only")
    if policy != "allowlist":
        return f"the signed scope's model_policy is {policy}, so typed data may not leave this machine, and {provider} is a hosted provider; set model_policy: allowlist and list {provider} under model_providers, then sign the scope again"
    named = sc.get("model_providers") or []
    if provider not in named:
        return f"the signed scope's model_providers does not name {provider}, so no typed data may go to it; add {provider} and sign the scope again"
    return None


def key_problem(config: dict[str, Any], environ: dict[str, str] | None = None) -> tuple[str | None, str | None]:
    """The API key for a hosted provider from the environment, or None and why. Never written anywhere."""
    if config["provider"] != "anthropic":
        return None, None
    key = (environ if environ is not None else os.environ).get(KEY_ENV)
    if not key:
        return None, f"{KEY_ENV} is not set; Knight reaches Anthropic only with an API key from the environment (decision 0017, point 11)"
    if key.startswith(OAUTH_PREFIX):
        return None, f"{KEY_ENV} holds what looks like a Claude.ai sign-in token; Knight never uses a consumer plan's credentials, only an API key (decision 0017, point 11)"
    if not key.isascii() or not key.isprintable() or any(c.isspace() for c in key) or len(key) > 512:
        return None, f"{KEY_ENV} is not a key Knight can send: it holds spaces, control characters or more than 512 characters"
    return key, None


# --- budgets ----------------------------------------------------------------------


def _usd(tokens_in: int, tokens_out: int, prices: dict[str, str] | None) -> Decimal | None:
    if prices is None:
        return None
    total = Decimal(tokens_in) * Decimal(prices["input_usd_per_million_tokens"]) + Decimal(tokens_out) * Decimal(prices["output_usd_per_million_tokens"])
    return (total / Decimal(1_000_000)).quantize(USD, rounding=ROUND_HALF_EVEN)


def worst_case(config: dict[str, Any], prompt: list[dict[str, str]]) -> dict[str, Any]:
    """The most one call could use: every prompt byte a token plus framing, max_tokens out, the whole timeout."""
    tokens_in = sum(len(m["content"].encode("utf-8")) for m in prompt) + FRAMING_TOKENS
    usd = _usd(tokens_in, config["max_tokens"], config.get("prices")) if config["provider"] in HOSTED else None
    return {"input_tokens": tokens_in, "output_tokens": config["max_tokens"], "usd": None if usd is None else format(usd, "f"), "seconds": config["timeout_seconds"]}


def _when(entry: dict[str, Any]) -> datetime | None:
    try:
        return datetime.strptime(str(entry.get("time")), TIME_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return None


def used(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every model call in the chain with what it used: its reply's counts, or its reserved worst case when no reply was recorded.

    The advisor's calls, a tool's model pipe calls (modelpipe.py) and the quarantined reader's (reader.py) are counted
    together, so the scope's model budgets bound all three.
    """
    replies = {e["data"].get("call"): e["data"] for e in entries if e.get("kind") in REPLIES and isinstance(e.get("data"), dict)}
    calls = []
    for e in entries:
        if e.get("kind") not in CALLS or not isinstance(e.get("data"), dict):
            continue
        worst = e["data"].get("worst") if isinstance(e["data"].get("worst"), dict) else {}
        r = replies.get(e["seq"]) or {}
        tokens = [r.get("input_tokens"), r.get("output_tokens")] if r else [worst.get("input_tokens"), worst.get("output_tokens")]
        usd = r.get("usd") if r else worst.get("usd")
        seconds = r.get("seconds") if r else worst.get("seconds")
        calls.append(
            {
                "seq": e["seq"],
                "time": _when(e),
                "tokens": sum(t for t in tokens if type(t) is int),
                "usd": Decimal(usd) if isinstance(usd, str) else Decimal(0),
                "seconds": Decimal(str(seconds)) if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) else Decimal(0),
            }
        )
    return calls


def _duration(text: Any) -> int | None:
    m = DURATION.fullmatch(text) if isinstance(text, str) else None
    return int(m.group(1)) * SECONDS[m.group(2)] if m else None


def _spent_usd(calls: list[dict[str, Any]]) -> Decimal:
    return sum((c["usd"] for c in calls), Decimal(0))


def budget_problem(limits: dict[str, Any], calls: list[dict[str, Any]], worst: dict[str, Any], config: dict[str, Any], now: datetime) -> tuple[str | None, bool]:
    """Why the next call may not be made, given the calls already counted, and whether that holds for every later plan (decision 0017, point 10).

    The second value is True only when the usage the chain counts has already
    reached an engagement total: nothing a later plan does can bring it back.
    A worst case that could pass a cap, or a rolling window that is full, is a
    refusal for this plan only; the budgets are checked again before the next
    plan's call.
    """
    # Totals the counted usage has reached: no later plan can call.
    if "model_calls_max" in limits and len(calls) >= limits["model_calls_max"]:
        return f"model_calls_max {limits['model_calls_max']} is used up: the audit chain records {len(calls)} model calls for this engagement", True
    spent_tokens = sum(c["tokens"] for c in calls)
    if "tokens_max" in limits and spent_tokens >= limits["tokens_max"]:
        return f"tokens_max {limits['tokens_max']} is used up: the audit chain counts {spent_tokens} tokens for this engagement's model calls", True
    hosted = config["provider"] in HOSTED
    spent_usd = _spent_usd(calls)
    if "model_usd_max" in limits and hosted and spent_usd >= Decimal(str(limits["model_usd_max"])):
        return f"model_usd_max {limits['model_usd_max']} is used up: the audit chain counts ${format(spent_usd, 'f')} spent on this engagement's model calls", True
    cap = _duration(limits.get("wall_clock_max")) if "wall_clock_max" in limits else None
    if "wall_clock_max" in limits and cap is None:
        return f"wall_clock_max {limits['wall_clock_max']!r} cannot be read, so the model calls' time cannot be counted", False
    spent_seconds = sum((c["seconds"] for c in calls), Decimal(0))
    if cap is not None and spent_seconds + 1 > cap:
        # A call is given at least one second, so less than one second left is as good as none.
        return f"wall_clock_max {limits['wall_clock_max']} is used up: the audit chain counts {format(spent_seconds, 'f')} seconds of model calls for this engagement, and a call needs at least one", True
    # Refusals for this plan only.
    window = limits.get("model_requests_per_window")
    if isinstance(window, dict):
        span = _duration(window.get("window"))
        if span is None:
            return f"model_requests_per_window window {window.get('window')!r} cannot be read, so the cap cannot be counted", False
        since = now - timedelta(seconds=span)
        recent = sum(1 for c in calls if c["time"] is None or c["time"] > since)
        if recent >= window.get("requests", 0):
            return f"model_requests_per_window {window.get('requests')} per {window.get('window')} is used up for now: {recent} model calls in the last {window.get('window')}", False
    if "tokens_max" in limits:
        need = worst["input_tokens"] + worst["output_tokens"]
        if spent_tokens + need > limits["tokens_max"]:
            return f"tokens_max {limits['tokens_max']} could be passed: {spent_tokens} tokens used, and this call could use up to {need}", False
    if "model_usd_max" in limits and hosted:
        if worst["usd"] is None:
            return f"the scope caps model spend at model_usd_max {limits['model_usd_max']}, and [advisor.prices] in knight.toml sets no prices, so spend cannot be counted; Knight ships no prices", False
        if spent_usd + Decimal(worst["usd"]) > Decimal(str(limits["model_usd_max"])):
            return f"model_usd_max {limits['model_usd_max']} could be passed: ${format(spent_usd, 'f')} spent, and this call could cost up to ${worst['usd']}", False
    return None, False


def _timeout(limits: dict[str, Any], calls: list[dict[str, Any]], config: dict[str, Any]) -> int:
    """The call's timeout, cut so the model calls' time stays within wall_clock_max."""
    cap = _duration(limits.get("wall_clock_max"))
    if cap is None:
        return config["timeout_seconds"]
    left = int(Decimal(cap) - sum(c["seconds"] for c in calls))
    return max(1, min(config["timeout_seconds"], left))


# --- the call ---------------------------------------------------------------------


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ended(engagement: str, sc: dict[str, Any], entries: list[dict[str, Any]], public_key: Path | None = None) -> tuple[str, str] | None:
    """Why no model outside the harness may be asked about this engagement any more, as the word and the reason a plan's advisor record
    keeps, or None: it is closed, halted, by the halt file or by a halt in `entries` that no resume
    signed with the key in `public_key` lifted (audit.standing), or outside the window of its scope."""
    shut = audit.not_closed(engagement)(entries)
    if shut is not None:
        return "closed", shut
    if audit.halted(engagement):
        return "halted", "the engagement was halted while the plan was made, so nothing was sent to the model"
    standing = audit.standing(entries, public_key, sc)
    if standing is not None:
        return "halted", standing
    if "window" in sc and not credential.in_window(sc):
        return "window", "now is outside the signed engagement window, so nothing was sent to the model"
    return None


# What `asked_again` gives: why no question may go out under the scope file as it is now, and whether that file still stands as it was read.
Again = tuple[tuple[str, str] | None, Callable[[], bool]]


def asked_again(scope_path: Path, pub: Path, expected: str | None, sc: dict[str, Any]) -> Again:
    """The scope file verified once more, read only, just before a question goes out: the plan read it at its start, and the client may
    have had it signed again since, as halted, with a shorter window or with a target taken out. Any other content than `sc`, the
    plan's own, ends the round. The second value is asked under the chain's lock, where a verify, which can read the chain,
    must not be: whether the file and its signatures are still the bytes that were read."""
    def held() -> list[bytes | None]:
        return [p.read_bytes() if p.is_file() else None for p in (scope_path, scope.signature_path(scope_path), scope.passkey_path(scope_path))]

    try:
        before = held()
        now = scope.verify(scope_path, pub, read_only=True, expected=expected)
    except Exception as exc:  # noqa: BLE001 - a scope that cannot be read or does not verify lets no question out, whatever it raised
        return ("scope", f"the scope file was read again before the question and does not hold, so nothing was sent to the model: {exc}"), lambda: False
    if now.get("halted") is not False:
        return ("halted", "the scope was signed again as halted while the plan was made, so nothing was sent to the model"), lambda: False
    if scope.canonical_bytes(now) != scope.canonical_bytes(sc):
        return ("scope", SCOPE_AGAIN), lambda: False

    def same() -> bool:
        try:
            return held() == before
        except OSError:
            return False

    return None, same


SCOPE_AGAIN = "the scope was signed again while the plan was made, so nothing was sent to the model; plan again"


def base_record(config: dict[str, Any]) -> dict[str, Any]:
    return {
        "provider": config["provider"],
        "model": config["model"],
        "endpoint": endpoint(config),
        "sent_to": HOSTED.get(config["provider"]),
        "max_tokens": config["max_tokens"],
        "digest": config.get("digest"),
        "status": "not_called",
        "stopped_by": None,
        "reason": None,
        "budget_exhausted": None,
        "call_entry": None,
        "reply_entry": None,
        "model_returned": None,
        "stop": None,
        "category": None,
        "usage": None,
        "usd": None,
        "seconds": None,
        "reply": None,
        "reply_chars": None,
        "reply_sha256": None,
        "notes": [],
        "reply_problems": [],
        "accepted": [],
        "dropped": [],
        "gate_dropped": [],
        "warnings": [],
    }


def _chain(engagement: str) -> list[dict[str, Any]]:
    text = audit.read_text(engagement)
    return audit.verified_entries(text, engagement) if text else []


def _reservation(engagement: str, sc: dict[str, Any], config: dict[str, Any], limits: dict[str, Any], worst: dict[str, Any], now: datetime,
                 held: dict[str, Any], public_key: Path | None, same: Callable[[], bool] | None) -> Callable[[list[dict[str, Any]]], str | None]:
    """The check audit.append asks under the chain's lock as the question is reserved. It says why the question must not go out, or None, and
    leaves in `held` what ended the round or what the reservation holds."""
    def reserve(entries: list[dict[str, Any]]) -> str | None:
        # Under the lock, so a stop written before the reservation refuses it: the question holds the client's targets and what was
        # found on them. The plan asked at its start, and reading the chain and asking the gate took their time since.
        over = ended(engagement, sc, entries, public_key) or (None if same is None or same() else ("scope", SCOPE_AGAIN))
        if over is not None:
            held["ended"] = over
            return over[1]
        calls = used(entries)
        problem, exhausted = budget_problem(limits, calls, worst, config, now)
        if problem:
            held["budget"], held["exhausted"] = problem, exhausted
            return problem
        held["timeout"] = _timeout(limits, calls, config)
        held["calls"] = calls
        return None

    return reserve


def consult(engagement: str, recorded: dict[str, Any], config: dict[str, Any], root: Path | None = None, transport: providers.Send | None = None, environ: dict[str, str] | None = None,
            public_key: Path | None = None, again: Callable[[dict[str, Any]], Again] | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """One advisor round for a plan: the record for its recorded inputs, and the proposals accepted as candidates.

    `public_key` is the operator's, which a resume of a halt is held to, and `again` reads the plan's scope file once more before
    anything is reserved (`asked_again`); make_plan gives both."""
    record = base_record(config)
    sc = recorded["scope"]
    limits = sc.get("limits") if isinstance(sc.get("limits"), dict) else {}

    def stop(by: str, reason: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        record.update(stopped_by=by, reason=reason)
        return record, []

    refused = policy_problem(config, sc)
    if refused:
        return stop("policy", refused)
    key, why = key_problem(config, environ)
    if why:
        return stop("key", why)
    # A model the adapter has no request shape for is refused here, before anything is reserved, so the chain never
    # counts a call that could not be sent. validate_config refuses it first; the adapter refuses it again last.
    if config["provider"] == "anthropic" and config["model"] not in providers.ANTHROPIC_MODELS:
        return stop("request", providers.unsupported(config["model"]))
    try:
        v = plan.advisor_view(recorded, root)
        prompt = advisor.messages(v)
    except (advisor.AdvisorError, KeyError) as exc:
        return stop("view", f"the recorded inputs give no view for the advisor: {exc}")
    worst = worst_case(config, prompt)
    now = datetime.now(UTC)
    held: dict[str, Any] = {}

    same: Callable[[], bool] | None = None
    if again is not None:
        moved, same = again(sc)
        if moved is not None:
            return stop(*moved)
    data = {"provider": config["provider"], "model": config["model"], "endpoint": endpoint(config), "sent_to": HOSTED.get(config["provider"]), **advisor.prompt_hashes(v), "worst": worst}
    reserve = _reservation(engagement, sc, config, limits, worst, now, held, public_key, same)
    try:
        call = audit.append(engagement, CALL, data, check=reserve)
    except audit.AuditError as exc:
        if "ended" in held:
            return stop(*held["ended"])
        if "budget" in held:
            if held["exhausted"]:
                record["budget_exhausted"] = now.strftime(TIME_FORMAT)
            return stop("budget", held["budget"])
        return stop("chain", f"the advisor call could not be reserved in the audit chain: {exc}")
    record["call_entry"] = call["seq"]

    # The reserved timeout covers everything this call does, the digest check included.
    started = time.monotonic()
    deadline = started + held["timeout"]
    pinned: str | None = None
    if config["provider"] == "ollama" and config.get("digest"):
        seen, why = providers.ollama_digest(config["base_url"], config["model"], min(held["timeout"], DIGEST_TIMEOUT), transport)
        if seen != config["digest"]:
            pinned = why or f"Ollama serves {config['model']} with digest {seen}, not the pinned {config['digest']}; pull the pinned weights or pin the new digest on purpose"
    left = deadline - time.monotonic()
    if pinned is not None:
        reply = providers.Reply(status="not_called")
    elif left <= 0:
        reply = providers.Reply(status="error", error="timeout: the digest check used the call's whole time, so the model was not asked")
    elif config["provider"] == "ollama":
        reply = providers.ollama_chat(config["base_url"], config["model"], prompt, advisor.PROPOSAL_SCHEMA, config["max_tokens"], left, transport)
    else:
        reply = providers.anthropic_messages(config["model"], prompt, config["max_tokens"], left, key or "", transport)
    seconds = round(time.monotonic() - started, 3)

    if reply.status == "not_called" or (reply.status == "error" and left <= 0):
        counted, tokens_in, tokens_out = "none", 0, 0
    elif reply.status == "error" and reply.unbilled:
        # The provider refused the request before any model work and billed nothing (providers.ANTHROPIC_UNBILLED).
        # It still counts as one call toward model_calls_max: the reservation stays in the chain.
        counted, tokens_in, tokens_out = "unbilled", 0, 0
    elif reply.input_tokens is not None and reply.output_tokens is not None:
        counted, tokens_in, tokens_out = "provider", reply.input_tokens, reply.output_tokens
    else:
        counted, tokens_in, tokens_out = "bound", worst["input_tokens"], worst["output_tokens"]
    usd = _usd(tokens_in, tokens_out, config.get("prices")) if config["provider"] in HOSTED else None
    record.update(
        status={"answered": "answered", "refused": "refused_by_provider", "not_called": "not_called"}.get(reply.status, "error"),
        model_returned=reply.model,
        stop=reply.stop,
        category=reply.category,
        usage={"input_tokens": tokens_in, "output_tokens": tokens_out, "counted": counted},
        usd=None if usd is None else format(usd, "f"),
        seconds=seconds,
        notes=list(reply.notes),
    )
    if pinned is not None:
        record.update(stopped_by="pin", reason=pinned)
    elif reply.status == "not_called":
        # The adapter refused to send: a model its table does not hold, or a request it will not send.
        record.update(stopped_by="request", reason=reply.error)
    elif reply.status == "error":
        record["reason"] = reply.error
    elif reply.status == "refused":
        record["reason"] = f"the provider refused (category {reply.category or 'not given'}); a refusal is final for this plan, and Knight never retries, rewords or sends it to another model"
    if reply.text is not None:
        record["reply_chars"] = len(reply.text)
        record["reply_sha256"] = _sha256(reply.text)
        record["reply"] = reply.text if len(reply.text) <= advisor.MAX_REPLY else None
    if reply.model is not None and reply.model != config["model"]:
        record["warnings"].append(f"the provider answered as {reply.model}, not the pinned {config['model']}")
    if counted == "bound":
        record["warnings"].append("the provider reported no token usage, so the call is counted at its bound")
    spent = _spent_usd(held["calls"]) + (usd or Decimal(0))
    if "model_usd_max" in limits and "model_usd_warn" in limits and config["provider"] in HOSTED and usd is not None:
        cap = Decimal(str(limits["model_usd_max"]))
        if cap > 0 and spent >= cap * Decimal(str(limits["model_usd_warn"])):
            record["warnings"].append(f"model spend ${format(spent, 'f')} has reached {limits['model_usd_warn']} of model_usd_max {limits['model_usd_max']}")
    done = {
        "call": call["seq"],
        "status": record["status"],
        "model_returned": reply.model,
        "stop": reply.stop,
        "category": reply.category,
        "error": reply.error,
        "input_tokens": tokens_in,
        "output_tokens": tokens_out,
        "counted": counted,
        "usd": record["usd"],
        "seconds": seconds,
        "reply_sha256": record["reply_sha256"],
    }
    try:
        record["reply_entry"] = audit.append(engagement, REPLY, done)["seq"]
    except audit.AuditError as exc:
        # The reservation stays in the chain, so the call counts at its worst case.
        record["warnings"].append(f"the advisor's reply could not be recorded in the audit chain, so the call counts at its reserved worst case: {exc}")
    if reply.status != "answered":
        return record, []
    taken = advisor.intake(reply.text, v, recorded["weights"])
    record["notes"] += taken["notes"]
    record["reply_problems"] = taken["reply_problems"]
    record["accepted"] = [p["n"] for p in taken["accepted"]]
    record["dropped"] = taken["dropped"]
    return record, taken["accepted"]


# --- a plan with the advisor ------------------------------------------------------


def make_plan(engagement: str, scope_path: Path, pub: Path, weights_path: Path | None = None, config: dict[str, Any] | None = None, transport: providers.Send | None = None, environ: dict[str, str] | None = None, expect_scope: str | None = None) -> dict[str, Any]:
    """`plan.make` with the advisor configured in knight.toml (or `config`): one advisor round when it is on, none when it is off.

    `transport` and `environ` stand in for the network and the environment in tests. `expect_scope` goes to `plan.make`,
    which refuses a scope of another hash where it reads the scope file, so before the advisor is asked.
    """
    try:
        config = load_config(weights_path) if config is None else config
    except ConsultError as exc:
        raise plan.PlanError(str(exc)) from exc
    chosen = config

    def advise(recorded: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        return consult(engagement, recorded, chosen, transport=transport, environ=environ, public_key=pub,
                       again=lambda sc: asked_again(scope_path, pub, expect_scope, sc))

    return plan.make(engagement, scope_path, pub, weights_path, advise=None if config["provider"] == "off" else advise, expect_scope=expect_scope)
