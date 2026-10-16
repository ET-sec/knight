"""Asking the advisor once per plan: its configuration, the scope's model policy, the budgets and the call.

The advisor is optional and off by default (decisions 0010 and 0017). When
`[advisor]` in `config/knight.toml` names a provider, `knight plan` calls
`consult` once, after the rule candidates passed the gate:

1. The configuration names a provider and an exact model ID. Ollama is
   reached only at a loopback address; Anthropic only at its own API, with
   the key in `ANTHROPIC_API_KEY`, never a Claude.ai sign-in (point 11).
2. The signed scope's `model_policy` decides where typed data may go
   (point 7). `local_only`, the default, refuses every hosted provider;
   `allowlist` allows one only when `model_providers` names it. A refusal
   comes before any call.
3. The model budgets in the scope's `limits` are counted from the audit
   chain (point 10): each call is reserved in the chain under its lock with
   the most it could use, before it is sent, and its reply records what it
   used. A budget the next call could pass turns the advisor off for that
   plan and every later one of the engagement, and the record says which
   budget, when and why. Planning goes on with the rules.
4. One request: the view of the recorded inputs, the prompt, the provider,
   then `advisor.intake`. A provider refusal means no proposals, recorded
   with its category; nothing is retried, reworded or sent to another model.

Everything the call gave is returned as a record for the plan's recorded
inputs, so `knight plan --check` replays it with no model call. Nothing the
model wrote reaches the gate, the formula or the graph except as a typed
proposal that `intake` accepted.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
import tomllib
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from knight import advisor, audit, providers
from knight.gate import repo_root

PROVIDERS = ("off", "ollama", "anthropic")
# Providers that send typed data off this machine, and to whom (decision 0017, point 7).
HOSTED = {"anthropic": "Anthropic (api.anthropic.com)"}
KEYS = {"provider", "model", "base_url", "timeout_seconds", "max_tokens", "digest", "prices"}
PRICE_KEYS = {"input_usd_per_million_tokens", "output_usd_per_million_tokens"}
DEFAULT_OLLAMA = "http://127.0.0.1:11434"
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 600
# Five short proposals fit in a few hundred tokens; the cap keeps a runaway reply cheap.
DEFAULT_MAX_TOKENS = 1024
MIN_MAX_TOKENS, MAX_MAX_TOKENS = 256, 4096
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}")
DIGEST = re.compile(r"(sha256:)?([0-9a-f]{64})")
KEY_ENV = "ANTHROPIC_API_KEY"
# Claude.ai sign-in tokens start this way; Knight never uses one (decision 0017, point 11).
OAUTH_PREFIX = "sk-ant-oat"
CALL, REPLY = "advisor_call", "advisor_reply"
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


def _loopback(url: Any) -> str:
    """The Ollama base URL, refused unless it is http or https on a literal loopback address (decision 0017, point 3)."""
    if not isinstance(url, str) or not url.isascii():
        raise ConsultError("[advisor] base_url must be text")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ConsultError(f"[advisor] base_url {url!r} cannot be read: {exc}") from exc
    if parts.scheme not in ("http", "https") or parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ConsultError(f"[advisor] base_url {url!r} must be http://<loopback address>:<port> with nothing else")
    try:
        loop = ipaddress.ip_address(parts.hostname or "").is_loopback
    except ValueError:
        loop = False
    if not loop:
        raise ConsultError(f"[advisor] base_url {url!r} must name a loopback address such as 127.0.0.1 or [::1]; a local runner is reached only on the loopback address, and a name is never looked up for it")
    host = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else parts.hostname
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def validate_config(doc: Any) -> dict[str, Any]:
    """The `[advisor]` table in canonical form, or ConsultError. A missing table means the advisor is off."""
    table = doc.get("advisor") if isinstance(doc, dict) else None
    if table is None:
        return {"provider": "off"}
    if not isinstance(table, dict):
        raise ConsultError("[advisor] must be a table")
    unknown = sorted(set(table) - KEYS)
    if unknown:
        raise ConsultError(f"[advisor] holds unknown keys {unknown}; it takes {sorted(KEYS)}. An API key is never written here: Knight reads it from {KEY_ENV}")
    provider = table.get("provider", "off")
    if provider not in PROVIDERS:
        raise ConsultError(f"[advisor] provider must be one of {list(PROVIDERS)}, not {provider!r}")
    if provider == "off":
        return {"provider": "off"}
    model = table.get("model")
    if not isinstance(model, str) or not MODEL_ID.fullmatch(model):
        raise ConsultError("[advisor] model must be the exact model ID, such as gemma4:e4b or claude-sonnet-5")
    if model.endswith(("latest", ":")) or (provider == "ollama" and ":" not in model):
        raise ConsultError(f"[advisor] model {model!r} is a moving name; pin an exact tag or model ID (decision 0017, point 4)")
    timeout = table.get("timeout_seconds", DEFAULT_TIMEOUT)
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT:
        raise ConsultError(f"[advisor] timeout_seconds must be a whole number from 1 to {MAX_TIMEOUT}")
    max_tokens = table.get("max_tokens", DEFAULT_MAX_TOKENS)
    if type(max_tokens) is not int or not MIN_MAX_TOKENS <= max_tokens <= MAX_MAX_TOKENS:
        raise ConsultError(f"[advisor] max_tokens must be a whole number from {MIN_MAX_TOKENS} to {MAX_MAX_TOKENS}")
    out: dict[str, Any] = {"provider": provider, "model": model, "timeout_seconds": timeout, "max_tokens": max_tokens}
    if provider == "ollama":
        out["base_url"] = _loopback(table.get("base_url", DEFAULT_OLLAMA))
        if "digest" in table:
            m = DIGEST.fullmatch(table["digest"]) if isinstance(table["digest"], str) else None
            if m is None:
                raise ConsultError("[advisor] digest must be the model's sha256 digest as Ollama lists it, 64 lower-case hex digits")
            out["digest"] = m.group(2)
    else:
        if "base_url" in table or "digest" in table:
            raise ConsultError(f"[advisor] base_url and digest are for ollama; {provider} is reached only at its own API")
    prices = table.get("prices")
    if prices is not None:
        if not isinstance(prices, dict) or set(prices) != PRICE_KEYS:
            raise ConsultError(f"[advisor.prices] must hold exactly {sorted(PRICE_KEYS)}")
        out["prices"] = {k: _price(prices[k], k) for k in sorted(PRICE_KEYS)}
    return out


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
    """Every advisor call in the chain with what it used: its reply's counts, or its reserved worst case when no reply was recorded."""
    replies = {e["data"].get("call"): e["data"] for e in entries if e.get("kind") == REPLY and isinstance(e.get("data"), dict)}
    calls = []
    for e in entries:
        if e.get("kind") != CALL or not isinstance(e.get("data"), dict):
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


def budget_problem(limits: dict[str, Any], calls: list[dict[str, Any]], worst: dict[str, Any], config: dict[str, Any], now: datetime) -> str | None:
    """Which budget the next call could pass, given the calls already made, or None (decision 0017, point 10)."""
    if "model_calls_max" in limits and len(calls) >= limits["model_calls_max"]:
        return f"model_calls_max {limits['model_calls_max']} is used up: the audit chain records {len(calls)} advisor calls for this engagement"
    window = limits.get("model_requests_per_window")
    if isinstance(window, dict):
        span = _duration(window.get("window"))
        if span is None:
            return f"model_requests_per_window window {window.get('window')!r} cannot be read, so the cap cannot be counted"
        since = now - timedelta(seconds=span)
        recent = sum(1 for c in calls if c["time"] is None or c["time"] > since)
        if recent >= window.get("requests", 0):
            return f"model_requests_per_window {window.get('requests')} per {window.get('window')} is used up: {recent} advisor calls in the last {window.get('window')}"
    if "tokens_max" in limits:
        spent = sum(c["tokens"] for c in calls)
        need = worst["input_tokens"] + worst["output_tokens"]
        if spent + need > limits["tokens_max"]:
            return f"tokens_max {limits['tokens_max']} would be passed: {spent} tokens used, and the next call could use up to {need}"
    if "model_usd_max" in limits and config["provider"] in HOSTED:
        if worst["usd"] is None:
            return f"the scope caps model spend at model_usd_max {limits['model_usd_max']}, and [advisor.prices] in knight.toml sets no prices, so spend cannot be counted; Knight ships no prices"
        spent = sum(c["usd"] for c in calls)
        cap = Decimal(str(limits["model_usd_max"]))
        if spent + Decimal(worst["usd"]) > cap:
            return f"model_usd_max {limits['model_usd_max']} would be passed: ${format(spent, 'f')} spent, and the next call could cost up to ${worst['usd']}"
    cap = _duration(limits.get("wall_clock_max")) if "wall_clock_max" in limits else None
    if "wall_clock_max" in limits and cap is None:
        return f"wall_clock_max {limits['wall_clock_max']!r} cannot be read, so the advisor's time cannot be counted"
    if cap is not None and sum(c["seconds"] for c in calls) + 1 > cap:
        return f"wall_clock_max {limits['wall_clock_max']} is used up by the advisor's earlier calls"
    return None


def _timeout(limits: dict[str, Any], calls: list[dict[str, Any]], config: dict[str, Any]) -> int:
    """The call's timeout, cut so the advisor's own time stays within wall_clock_max."""
    cap = _duration(limits.get("wall_clock_max"))
    if cap is None:
        return config["timeout_seconds"]
    left = int(Decimal(cap) - sum(c["seconds"] for c in calls))
    return max(1, min(config["timeout_seconds"], left))


# --- the call ---------------------------------------------------------------------


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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
    return audit.verified_entries(text) if text else []


def consult(engagement: str, recorded: dict[str, Any], config: dict[str, Any], root: Path | None = None, transport: providers.Send | None = None, environ: dict[str, str] | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """One advisor round for a plan: the record for its recorded inputs, and the proposals accepted as candidates."""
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
    try:
        v = advisor.view({k: recorded[k] for k in ("scope", "graph", "done", "weights")} | {"advisor_proposals": []}, root)
        prompt = advisor.messages(v)
    except (advisor.AdvisorError, KeyError) as exc:
        return stop("view", f"the recorded inputs give no view for the advisor: {exc}")
    if config["provider"] == "ollama" and config.get("digest"):
        seen, why = providers.ollama_digest(config["base_url"], config["model"], min(config["timeout_seconds"], 30), transport)
        if seen != config["digest"]:
            return stop("pin", why or f"Ollama serves {config['model']} with digest {seen}, not the pinned {config['digest']}; pull the pinned weights or pin the new digest on purpose")
    worst = worst_case(config, prompt)
    now = datetime.now(UTC)
    held: dict[str, Any] = {}

    def reserve(entries: list[dict[str, Any]]) -> str | None:
        calls = used(entries)
        problem = budget_problem(limits, calls, worst, config, now)
        if problem:
            held["budget"] = problem
            return problem
        held["timeout"] = _timeout(limits, calls, config)
        held["calls"] = calls
        return None

    data = {"provider": config["provider"], "model": config["model"], "endpoint": endpoint(config), "sent_to": HOSTED.get(config["provider"]), "prompt_sha256": _sha256(json.dumps(prompt, sort_keys=True)), "worst": worst}
    try:
        call = audit.append(engagement, CALL, data, check=reserve)
    except audit.AuditError as exc:
        if "budget" in held:
            record["budget_exhausted"] = now.strftime(TIME_FORMAT)
            return stop("budget", held["budget"])
        return stop("chain", f"the advisor call could not be reserved in the audit chain: {exc}")
    record["call_entry"] = call["seq"]

    started = time.monotonic()
    if config["provider"] == "ollama":
        reply = providers.ollama_chat(config["base_url"], config["model"], prompt, advisor.PROPOSAL_SCHEMA, config["max_tokens"], held["timeout"], transport)
    else:
        reply = providers.anthropic_messages(config["model"], prompt, config["max_tokens"], held["timeout"], key or "", transport)
    seconds = round(time.monotonic() - started, 3)

    counted = "provider" if reply.input_tokens is not None and reply.output_tokens is not None else "bound"
    tokens_in = reply.input_tokens if counted == "provider" else worst["input_tokens"]
    tokens_out = reply.output_tokens if counted == "provider" else worst["output_tokens"]
    usd = _usd(tokens_in, tokens_out, config.get("prices")) if config["provider"] in HOSTED else None
    record.update(
        status={"answered": "answered", "refused": "refused_by_provider"}.get(reply.status, "error"),
        model_returned=reply.model,
        stop=reply.stop,
        category=reply.category,
        usage={"input_tokens": tokens_in, "output_tokens": tokens_out, "counted": counted},
        usd=None if usd is None else format(usd, "f"),
        seconds=seconds,
        notes=list(reply.notes),
    )
    if reply.status == "error":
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
    spent = sum(c["usd"] for c in held["calls"]) + (usd or Decimal(0))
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


# --- reading a record -------------------------------------------------------------


def review(record: dict[str, Any]) -> dict[str, Any]:
    """The part of an advisor record the decision record keeps: what was asked, what came back and what was dropped. No reply text."""
    keep = ("provider", "model", "sent_to", "status", "stopped_by", "reason", "budget_exhausted", "call_entry", "reply_entry", "model_returned", "category", "usage", "usd", "reply_sha256", "reply_problems", "accepted", "warnings")
    out = {k: record.get(k) for k in keep}
    out["dropped"] = [{"n": d.get("n"), "reasons": d.get("reasons")} for d in record.get("dropped") or [] if isinstance(d, dict)]
    out["gate_dropped"] = [{"n": d.get("n"), "key": d.get("key"), "reasons": d.get("reasons")} for d in record.get("gate_dropped") or [] if isinstance(d, dict)]
    return out


def lines(record: Any) -> list[str]:
    """An advisor record, or its review, as text for the plan and decision printouts. Callers pass each line through knight.output."""
    if not isinstance(record, dict):
        return []
    who = f"advisor {record.get('provider')}:{record.get('model')}"
    status = record.get("status")
    out = []
    if status == "not_called":
        out.append(f"{who}: not called ({record.get('stopped_by')}): {record.get('reason')}")
        if record.get("budget_exhausted"):
            out.append(f"  the advisor is off for the rest of this engagement's planning from {record['budget_exhausted']}; planning went on with the rules")
        return out
    usage = record.get("usage") if isinstance(record.get("usage"), dict) else {}
    spend = f", ${record['usd']}" if record.get("usd") else ""
    out.append(f"{who}: {status}; {usage.get('input_tokens')} tokens in, {usage.get('output_tokens')} out ({usage.get('counted')}){spend}; call entry {record.get('call_entry')}")
    if record.get("sent_to"):
        out.append(f"  typed data about the client's systems (target references, open ports and the service text targets sent) went to {record['sent_to']}")
    if record.get("reason"):
        out.append(f"  {record['reason']}")
    for p in record.get("reply_problems") or []:
        out.append(f"  reply not used: {p}")
    accepted = record.get("accepted") or []
    if status == "answered":
        out.append(f"  proposals accepted: {', '.join(str(n) for n in accepted) if accepted else 'none'}")
    for d in record.get("dropped") or []:
        if isinstance(d, dict):
            out.append(f"  proposal {d.get('n')} dropped: {'; '.join(str(r) for r in d.get('reasons') or [])}")
    for d in record.get("gate_dropped") or []:
        if isinstance(d, dict):
            out.append(f"  proposal {d.get('n')} dropped by the gate: {'; '.join(str(r) for r in d.get('reasons') or [])}")
    for w in record.get("warnings") or []:
        out.append(f"  warning: {w}")
    return out
