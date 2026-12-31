"""What a recorded plan would cost, worked out before anything runs (decision 0017, point 9).

`knight plan --estimate <plan>` reads a plan that reproduces from its own
recorded inputs and is current, the tool profile of each candidate and the
tool catalog. It runs nothing: no network, no clock and no model call. The
same files give the same estimate, byte for byte, and the estimate lists the
hash of every input it read so two people can show they had the same files.

For each candidate and for the plan it reports:

- requests per target, from what the profile declares under `estimate`: a
  floor per mode (nmap `top100` sends at least 100 connection attempts) or
  the input that caps the requests (a crawl sends at most `max_pages`)
- wall time: the requests at the scope's `requests_per_second_per_target`,
  in whole seconds and capped by the profile's timeout, then for the batch a
  floor no start order can beat and the likely figure when calls start the
  way the dispatcher hands them out (rank order, one worker per call,
  `per_target` calls at once against one target)
- bytes out, only when the profile bounds both the requests and the bytes of
  each request
- model use: none while the advisor is off. When `[advisor]` in knight.toml
  names a provider, the call this plan made as recorded, and what each later
  plan's one call would take: an input token estimate from the prompt's size
  at a fixed four bytes per token, the output cap, and spend only from
  prices set in knight.toml
- model pipe calls, for a candidate whose profile declares `model_pipe`
  (modelpipe.py): at most its max_turns input times the request frames a
  turn may write, and at most the tokens the run reserves for each, under
  the max_tokens `[model_pipe]` in knight.toml sets. A local model has no
  bill. A job the run loop would refuse before it starts is reported with
  modelpipe's own words and counts for nothing in the batch.
- approvals: each candidate's class and never-auto effects from the catalog,
  and how the scope's autonomy level would approve it
- the budgets it can read from the scope's `limits` (the model budgets,
  `wall_clock_max` and `bytes_out_per_target_max`), against the figures above

The approval basis is the planner's reading of the gate's rules
(policy/gate.rego), like the ranking in plan.py: it tells the operator what
to expect, and the gate still decides every call when it runs.
"""

from __future__ import annotations

import calendar
import hashlib
import heapq
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from knight import __version__, dispatch, graph, nuclei_list, plan, profile
from knight import scope as scope_file
from knight.gate import repo_root

FORMAT = "knight-estimate/1"
FREE_CLASSES = ("recon", "scan", "analyze", "verify")
GATED_CLASSES = ("exploit", "capture")
RUNNABLE = ("current", "deprecated")
DURATION = re.compile(r"([0-9]+)([smhd])")
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
SIZE = re.compile(r"([0-9]+)(B|KB|MB|GB|KiB|MiB|GiB)")
BYTES = {"B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}
MODEL_BUDGETS = ("model_usd_max", "tokens_max", "model_requests_per_window", "model_calls_max")
# A Request for Comments (RFC) 3339 time as the gate's time.parse_rfc3339_ns reads it: date, an upper case T, time, an optional fraction and a zone.
STAMP = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})")
# The fixed ratio the input token estimate uses (decision 0017, point 9); printed beside the figure.
BYTES_PER_TOKEN = 4


class EstimateError(Exception):
    """The plan cannot be estimated: it does not reproduce, it is stale, or a file it needs is unusable."""


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _hash(value: Any) -> str:
    return _sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def estimate(doc: Any, pub: Path, workers: int = dispatch.DEFAULT_WORKERS, per_target: int = dispatch.DEFAULT_PER_TARGET, ranks: list[int] | None = None, root: Path | None = None, advisor_config: dict[str, Any] | None = None) -> dict[str, Any]:
    """The estimate for a recorded plan, after checking that it reproduces and is current."""
    problems = plan.check(doc, pub)
    if problems:
        raise EstimateError(f"the plan does not reproduce, so there is nothing to estimate: {problems[0]}")
    chained = plan.against_chain(doc)
    if chained is not None:
        if chained["problems"]:
            raise EstimateError(f"the plan does not match the audit chain: {chained['problems'][0]}")
        if chained["behind"]:
            raise EstimateError(f"the plan is stale: the audit chain has {chained['behind']} entries newer than it; run knight plan again")
    return summarize(doc, workers, per_target, ranks, root, advisor_config)


def summarize(doc: dict[str, Any], workers: int = dispatch.DEFAULT_WORKERS, per_target: int = dispatch.DEFAULT_PER_TARGET, ranks: list[int] | None = None, root: Path | None = None, advisor_config: dict[str, Any] | None = None) -> dict[str, Any]:
    """The estimate for a plan already checked. A pure function of the plan, the profiles, the catalog and the advisor configuration."""
    if not 1 <= workers <= dispatch.MAX_WORKERS:
        raise EstimateError(f"workers must be 1 to {dispatch.MAX_WORKERS}")
    if not 1 <= per_target <= workers:
        raise EstimateError("per_target must be at least 1 and no more than workers")
    root = root or repo_root()
    sc = doc["recorded"]["scope"]
    limits = sc.get("limits") or {}
    rate = _rate(limits)
    try:
        catalog_raw = (root / "catalog" / "tools.yaml").read_bytes()
        catalog = yaml.safe_load(catalog_raw.decode("utf-8"))["catalog"]["tools"]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError) as exc:
        raise EstimateError(f"cannot read the tool catalog: {exc}") from exc
    if not isinstance(catalog, dict):
        raise EstimateError("the tool catalog holds no mapping of tools")
    chosen = [c for c in doc["candidates"] if ranks is None or c["rank"] in ranks]
    # As the plan and the run mark it: a plan made from an adversary profile records it under inputs.
    actor = plan.EMULATION in (doc.get("inputs") or {})
    files = {"catalog/tools.yaml": _sha256(catalog_raw)}
    for c in chosen:
        if "artifact" in c:
            # Every figure here is what a target receives, and such a job has none.
            raise EstimateError(f"rank {c['rank']} {c['key']} reads an artifact and sends nothing to a target, so there is nothing to estimate")
    jobs = []
    piped: list[tuple[dict[str, Any], profile.Profile, dict[str, Any]]] = []
    for c in chosen:
        try:
            prof, path, raw = profile.read(c["lane"], c["tool"], root, c.get("profile"))
            prof, values = prof.as_called(c["inputs"])
        except profile.ProfileError as exc:
            raise EstimateError(f"rank {c['rank']} {c['key']}: {exc}") from exc
        files[path] = _sha256(raw)
        jobs.append(_job(c, prof, values, rate) | {"approval": _approval(c, sc, catalog, actor)})
        if prof.model_pipe is not None:
            piped.append((jobs[-1], prof, values))
    # [model_pipe] is read only for a plan with a model pipe job, so every other estimate keeps its keys and its hash.
    pipe_config, pipe_refused = _pipe_config(root, sc) if piped else (None, None)
    for job, prof, values in piped:
        job["model_pipe"] = _pipe_job(prof, values, pipe_config, pipe_refused)
    batch = _batch(jobs, workers, per_target)
    if advisor_config is None:
        # Only knight plan --estimate gets here; the estimate reads the configuration and never calls a model.
        from knight import consult

        try:
            advisor_config = consult.load_config(root / "config" / "knight.toml")
        except consult.ConsultError as exc:
            raise EstimateError(str(exc)) from exc
    model = _model(doc, advisor_config, root)
    pipe = _pipe(jobs, batch, pipe_config, pipe_refused) if piped else None
    body = {
        "format": FORMAT,
        "engagement": doc["engagement"],
        "plan_sha256": doc["sha256"],
        "ranks": [c["rank"] for c in chosen],
        "rate": rate,
        "workers": workers,
        "per_target": per_target,
        "jobs": jobs,
        "batch": batch,
        "model": model,
        "budgets": _budgets(limits, jobs, batch, model, pipe),
        "inputs": {
            "plan_sha256": doc["sha256"],
            "scope_sha256": doc["inputs"]["scope_sha256"],
            # A scope with no sensor or consent hashes as it did before those two blocks were read.
            "scope_limits_sha256": _hash({k: sc.get(k) for k in ("limits", "autonomy", "standing_approvals", "capture")}
                                         | {k: sc[k] for k in ("capture_sensors", "capture_consent") if k in sc}),
            "weights_sha256": doc["inputs"]["weights_sha256"],
            "files": dict(sorted(files.items())),
            # Values in code that shape the figures, so two estimates show they used the same ones.
            "knight_version": __version__,
            "defaults": {"rate": profile.DEFAULT_RATE, "timeout_seconds": profile.DEFAULT_TIMEOUT_SECONDS},
        },
    }
    if "configured" in model:
        body["inputs"]["advisor_config_sha256"] = _hash(advisor_config)
    if pipe is not None:
        body["model_pipe"] = pipe
        if pipe_config is not None:
            body["inputs"]["model_pipe_config_sha256"] = _hash(pipe_config)
    return {**body, "sha256": _hash(body)}


def _rate(limits: dict[str, Any]) -> int:
    rate = limits.get("requests_per_second_per_target", profile.DEFAULT_RATE)
    if type(rate) is not int or not 1 <= rate <= 10000:
        raise EstimateError(f"scope limits.requests_per_second_per_target {rate!r} is not a whole number from 1 to 10000")
    return rate


def call_lines(call: dict[str, Any], limits: dict[str, Any] | None, root: Path | None = None) -> list[str]:
    """What one call will ask of its target under the scope's `limits`, for whoever is about to sign it alone (knight
    approve --call): the requests and the wall time, in the words a plan's estimate has for them (`lines`). A cloud read
    is in no plan, so its signer sees its count here or nowhere. Callers pass each line through the output layer."""
    rate = _rate(limits or {})
    inputs = call.get("inputs") or {}
    prof, values = profile.read(call["lane"], call["tool"], root or repo_root(), call.get("profile"))[0].as_called(inputs)
    return _asked(_job({"rank": None, "key": None, "target": call["target"], "inputs": inputs}, prof, values, rate), rate)


def _model(doc: dict[str, Any], config: dict[str, Any], root: Path) -> dict[str, Any]:
    """Model use: the call this plan made, as recorded, and what each later plan's one advisor call would take under this configuration."""
    from knight import consult

    rec = doc["recorded"].get("advisor")
    if config["provider"] == "off" and doc["advisor"] == "off" and not isinstance(rec, dict):
        return {"advisor": doc["advisor"], "calls": 0, "input_tokens": 0, "spend": "none: the advisor is off"}
    out: dict[str, Any] = {"advisor": doc["advisor"], "configured": consult.name(config)}
    if isinstance(rec, dict):
        out["this_plan"] = {k: rec.get(k) for k in ("status", "stopped_by", "usage", "usd")}
    if config["provider"] == "off":
        return out | {"calls": 0, "input_tokens": 0, "spend": "none: the advisor is off in this configuration"}
    if doc.get("rules", plan.ADVISOR_RULES) != plan.ADVISOR_RULES:
        # A later plan under this set asks no advisor (plan.make refuses the round), and the advisor's view reads
        # web-1's rules, so no prompt is built from this plan.
        return out | {"calls": 0, "input_tokens": 0, "spend": f"none: the advisor is refused under rule set {doc['rules']}"}
    refused = consult.policy_problem(config, doc["recorded"]["scope"])
    if refused:
        return out | {"calls": 0, "input_tokens": 0, "spend": "none: the scope refuses this provider", "refused": refused}
    from knight import advisor

    try:
        recorded = doc["recorded"]
        prompt = advisor.messages(plan.advisor_view(recorded, root))
        size = sum(len(m["content"].encode("utf-8")) for m in prompt)
    except (advisor.AdvisorError, KeyError, TypeError):
        prompt, size = None, None
    worst = consult.worst_case(config, prompt) if prompt is not None else None
    if config["provider"] not in consult.HOSTED:
        spend = "none: a local model has no bill"
    elif "prices" not in config:
        spend = "not estimated: [advisor.prices] in knight.toml sets no prices, and Knight ships none"
    else:
        spend = f"at most ${worst['usd']} a call" if worst else "not estimated: the prompt cannot be built from this plan"
    return out | {
        "calls": 1,
        "prompt_bytes": size,
        "bytes_per_token": BYTES_PER_TOKEN,
        "input_tokens": None if size is None else -(-size // BYTES_PER_TOKEN),
        "output_tokens_at_most": config["max_tokens"],
        "worst": worst,
        "spend": spend,
    }


def _pipe_config(root: Path, sc: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """`[model_pipe]` as the run reads it (modelpipe.prepare), and why the run loop would refuse a model pipe call before it starts, or None.

    A table that cannot be read or is refused is reported in modelpipe's fixed words alone, since the error names a
    path on this machine, and never stops the estimate.
    """
    # Only an estimate of a plan with a model pipe job gets here; it reads the file and makes no model call.
    from knight import consult, modelpipe

    try:
        config = modelpipe.load_config(root / "config" / "knight.toml")
    except consult.ConsultError:
        return None, modelpipe.CONFIG_REFUSED
    return config, modelpipe.config_refusal(config, sc)


def _pipe_job(prof: profile.Profile, values: dict[str, Any], config: dict[str, Any] | None, refused: str | None) -> dict[str, Any]:
    """A model pipe job's model calls and tokens at most, from its own max_turns input, or for a pipe of the second form
    its max_requests input, and the configured max_tokens.

    The run allows at most the request frames the profile states for the call's inputs (profile.Profile.pipe_requests;
    for the red teaming profile, the turns times modelpipe.FRAMES_PER_TURN, and for the second form the value of its
    max_requests input, one frame a request), and reserves each in the
    audit chain at consult.worst_case: a frame body of at most modelshim.MAX_REQUEST bytes holds no more prompt bytes
    than that, each byte one token at the most, plus consult.FRAMING_TOKENS, and max_tokens out. With no model named
    there is no max_tokens, so the tokens are not estimated.
    """
    from knight import consult, modelpipe, modelshim

    pipe = prof.model_pipe or {}
    calls = prof.pipe_requests(values)
    max_tokens = config.get("max_tokens") if config is not None else None
    bound = ({"max_requests_input": pipe["max_requests"], "max_requests": values[pipe["max_requests"]]} if "max_requests" in pipe else
             {"max_turns_input": pipe["max_turns"], "max_turns": values[pipe["max_turns"]], "frames_per_turn": modelpipe.FRAMES_PER_TURN})
    return {
        **bound,
        "model_calls_at_most": calls,
        "request_bytes_at_most": modelshim.MAX_REQUEST,
        "framing_tokens": consult.FRAMING_TOKENS,
        "max_tokens": max_tokens,
        "tokens_at_most": None if max_tokens is None else calls * (modelshim.MAX_REQUEST + consult.FRAMING_TOKENS + max_tokens),
        "refused_before_start": refused,
    }


def _pipe(jobs: list[dict[str, Any]], batch: dict[str, Any], config: dict[str, Any] | None, refused: str | None) -> dict[str, Any]:
    """The plan's model pipe figures: the calls and tokens of the model pipe jobs that would run, which the model budgets
    count with the advisor's (consult.used counts both). A job the gate or the run loop would refuse makes no call."""
    from knight import consult

    out = set(batch["refused"]) | set(batch["refused_before_start"])
    runs = [j["model_pipe"] for j in jobs if "model_pipe" in j and j["rank"] not in out]
    return {
        "configured": None if config is None else consult.name(config),
        "max_tokens": None if config is None else config.get("max_tokens"),
        "jobs": [j["rank"] for j in jobs if "model_pipe" in j],
        "model_calls_at_most": sum(p["model_calls_at_most"] for p in runs),
        # A job that runs has a model named, so its tokens are estimated.
        "tokens_at_most": sum(p["tokens_at_most"] or 0 for p in runs),
        # The pipe goes only to a local model (modelpipe.config_refusal), and a local model has no bill. A pipe the run
        # loop refuses, a hosted provider's among them, makes no call at all.
        "spend": "none: a local model has no bill" if refused is None else "none: refused before it starts",
        "refused_before_start": refused,
    }


def _job(c: dict[str, Any], prof: profile.Profile, values: dict[str, Any], rate: int) -> dict[str, Any]:
    est = prof.data["estimate"]
    floor = None
    if "requests_at_least" in est:
        floor = est["requests_at_least"][prof.mode(c["inputs"])]
        # One connection attempt per listed port at the least.
        requests, bound = (len(values[floor]) if isinstance(floor, str) else floor), "at_least"
        # A call that names how many times it sends its request (the replay profile's `sends`) counts that many, so one
        # replayed request is three requests whether it is one call of three sends or three calls of one.
        if prof.data["inputs"].get("sends", {}).get("type") == "int" and type(values.get("sends")) is int:
            requests = values["sends"]
            # A control send (the replay profile's `controls`, on the first call of a request whose row reads the body)
            # is one more request to the target, so that request's three calls count four.
            if prof.data["inputs"].get("controls", {}).get("type") == "int" and type(values.get("controls")) is int:
                requests += values["controls"]
    else:
        requests, bound = values[est["requests_at_most"]], "at_most"
    if profile.NUCLEI_LIST in prof.template(c["inputs"]):
        # A nuclei call runs a list Knight holds, whose lines say how many requests each template sends at most.
        requests, bound = nuclei_list.requests(nuclei_list.picked(prof.data["catalog_profile"], values["checks"], values.get("port"))), "at_most"
    timeout = prof.time_limit(c["inputs"], rate)
    # N requests at R a second span (N - 1) / R seconds from the first to the last, so a floor rounds that down.
    # A cap only sets the pace of a crawl that runs to its limit, so it rounds up.
    # A profile with no network sends none and is paced by nothing.
    paced = max(requests - 1, 0) // rate if bound == "at_least" else -(-requests // rate)
    if profile.records_traffic(prof.data):
        # A capture sends nothing and takes as long as its call asks it to record; its size stop may end it sooner.
        paced = int(str(values["stop_after"]).partition(":")[2])
    per_request = est.get("bytes_out_per_request_max")
    return {
        "rank": c["rank"],
        "key": c["key"],
        "target": c["target"],
        "requests": requests,
        "requests_bound": bound,
        "more_when": est.get("more_when"),
        "seconds": min(paced, timeout),
        "timeout_seconds": timeout,
        "capped_by_timeout": paced > timeout,
        # Only a cap on requests times a cap on each request bounds the total.
        "bytes_out_max": requests * per_request if per_request is not None and bound == "at_most" else None,
    } | ({"ports": values[floor]} if isinstance(floor, str) else {})


def _layout(jobs: list[tuple[str, int]], workers: int, per_target: int) -> int:
    """Seconds until the last job ends if the jobs start in the order dispatch.execute_many hands them out.

    The jobs come in rank order. The worker free soonest takes the next job
    and holds it, waiting if needed, until one of its target's `per_target`
    slots is free, and here the waiting jobs get the slot in the order they
    were taken. The dispatcher's semaphore promises no such order, so this is
    the likely figure; `_floor` is the one that holds for any order. Targets
    are keyed as the dispatcher keys them, and equal times go to the lower
    worker number, so the answer depends on nothing but the inputs.
    """
    free = [(0, w) for w in range(min(workers, len(jobs)))]
    slots: dict[str, list[int]] = {}
    end = 0
    for target, seconds in jobs:
        ready, w = heapq.heappop(free)
        heap = slots.setdefault(dispatch._key({"target": target}), [0] * per_target)
        finish = max(ready, heapq.heappop(heap)) + seconds
        heapq.heappush(heap, finish)
        heapq.heappush(free, (finish, w))
        end = max(end, finish)
    return end


def _floor(jobs: list[tuple[str, int]], workers: int, per_target: int) -> int:
    """Whole seconds no start order can beat: the longest job, the work shared by the workers, and each target's work shared by its slots."""
    if not jobs:
        return 0
    per: dict[str, int] = {}
    for target, seconds in jobs:
        key = dispatch._key({"target": target})
        per[key] = per.get(key, 0) + seconds
    return max(max(s for _, s in jobs), sum(s for _, s in jobs) // min(workers, len(jobs)), max(per.values()) // per_target)


def _batch(jobs: list[dict[str, Any]], workers: int, per_target: int) -> dict[str, Any]:
    """The batch figures for the jobs the gate would let through; a refused job sends nothing and takes no time.

    A model pipe job the run loop would refuse before it starts (modelpipe.prepare, which run.execute asks before the
    gate) is left out the same way, under its own key, so `refused` still names only the gate's refusals. That key is
    there only when the plan holds a model pipe job.
    """
    refused_before_start = [j["rank"] for j in jobs if (j.get("model_pipe") or {}).get("refused_before_start") is not None]
    runs = [j for j in jobs if j["approval"]["basis"] != "refused" and j["rank"] not in refused_before_start]
    per: dict[str, dict[str, Any]] = {}
    for j in runs:
        # Keyed as the dispatcher keys a host, so two spellings of one target are one row.
        row = per.setdefault(dispatch._key({"target": j["target"]}), {"requests": 0, "bounds": set(), "bytes_out_max": 0})
        row["requests"] += j["requests"]
        row["bounds"].add(j["requests_bound"])
        # A target's bytes are bounded only when every job against it is.
        row["bytes_out_max"] = None if row["bytes_out_max"] is None or j["bytes_out_max"] is None else row["bytes_out_max"] + j["bytes_out_max"]
    targets = {
        # Floors and caps added together give a total that is neither.
        t: {"requests": r["requests"], "bound": r["bounds"].pop() if len(r["bounds"]) == 1 else "mixed", "bytes_out_max": r["bytes_out_max"]}
        for t, r in sorted(per.items())
    }
    out = {
        "targets": targets,
        # Only floors give a floor: a capped crawl can stop after one request. It assumes every call runs;
        # a refusal, a halt or a paused run at run time ends a call sooner.
        "seconds_at_least": _floor([(j["target"], j["seconds"]) for j in runs if j["requests_bound"] == "at_least"], workers, per_target),
        "seconds_likely": _layout([(j["target"], j["seconds"]) for j in runs], workers, per_target),
        # A worker only waits on a slot a running job holds, so some job always runs: the sum is a ceiling in any order.
        # Tool time only: resolving a name, building or pulling an image and starting the guard come on top.
        "seconds_at_most_if_every_tool_times_out": sum(j["timeout_seconds"] for j in runs),
        "approvals_needed": [j["rank"] for j in runs if j["approval"]["basis"] == "signature"],
        "refused": [j["rank"] for j in jobs if j["approval"]["basis"] == "refused"],
    }
    if any("model_pipe" in j for j in jobs):
        out["refused_before_start"] = refused_before_start
    return out


def _names(value: Any) -> list[str]:
    """A catalog list of names, or EstimateError: the gate would not read a list of anything else."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise EstimateError(f"the tool catalog holds {value!r} where a list of names belongs")
    return value


def _browser(tool: dict[str, Any], name: str | None) -> bool:
    """As the gate reads browser_profiles: a null key marks nothing, and one that is not a list of names marks every
    profile of the tool, so a mark the gate cannot read refuses more, never less."""
    marks = tool.get("browser_profiles")
    if marks is None:
        return False
    if not isinstance(marks, list) or not all(isinstance(m, str) for m in marks):
        return True
    return name in marks


def _mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise EstimateError(f"the tool catalog holds {value!r} where a mapping belongs")
    return value


def _approval(c: dict[str, Any], sc: dict[str, Any], catalog: dict[str, Any], actor: bool = False) -> dict[str, Any]:
    """The candidate's class, its never-auto effects and how the gate would approve it under this scope."""
    tool = _mapping(catalog.get(c["tool"]))
    name = c.get("profile")
    # As the gate reads it: a `profiles` key holding anything but false means the tool has profiles,
    # and its class comes from the profile named; an empty or null map gives no class at all.
    has_profiles = "profiles" in tool and tool["profiles"] is not False
    profiles = tool.get("profiles") if isinstance(tool.get("profiles"), dict) else {}
    cls = profiles.get(name) if has_profiles else (tool.get("class") if not name else None)
    # As the gate reads it: a replay of exploit class work, which the harness names in replay_of, is exploit class.
    replay_of_exploit = c["tool"] == "replay" and cls is not None and _replay_source(c, catalog) == "exploit"
    cls = "exploit" if replay_of_exploit else cls
    effects = sorted({*_names(tool.get("never_auto")), *_names(_mapping(tool.get("profile_never_auto")).get(name or ""))})
    autonomy = sc.get("autonomy") if isinstance(sc.get("autonomy"), dict) else {}
    level = autonomy.get("level", "ask")
    window = sc.get("window") if isinstance(sc.get("window"), dict) else {}
    uncovered = [e for e in effects if e not in (autonomy.get("allow_never_auto") or [])]
    out = {"class": cls, "never_auto": effects, "uncovered": uncovered, "level": level}
    # The gate's tool_runnable and lane_may_use_tool come first: a proposed or retired tool, or a lane it does not serve, is refused.
    if tool.get("status") not in RUNNABLE or c["lane"] not in _names(tool.get("lanes")):
        return out | {"basis": "refused", "why": f"the catalog does not let lane {c['lane']} run {c['tool']} (status {tool.get('status')})"}
    if cls not in FREE_CLASSES + GATED_CLASSES:
        return out | {"basis": "refused", "why": "the catalog gives this candidate no class, so the gate refuses it"}
    # The gate's daemon rule: exploit class web work runs only on knight-net, which a call reaches only when the
    # signed scope names it as its web_daemon (decision 0020, as amended), so no signature lets it run under any other.
    # Identity exploit work too, planned there under the same web_daemon. D9 below stays web's.
    if cls == "exploit" and c["lane"] in ("web", "identity") and sc.get("web_daemon") != "knight-net":
        return out | {"basis": "refused", "why": f"exploit class {c['lane']} work runs only on knight-net, and the scope does not name knight-net as its web_daemon"}
    # The gate's browser rule: a profile the catalog lists under browser_profiles runs only on knight-net, and on
    # knight-net only in the web lane, whatever its class. The planner sends a web call there only when the scope names
    # knight-net as its web_daemon, so the estimate refuses the rest. Identity exploit work is planned on knight-net
    # too, never by a browser.
    if _browser(tool, name) and (c["lane"] != "web" or sc.get("web_daemon") != "knight-net"):
        return out | {"basis": "refused", "why": "a browser profile runs only on knight-net and only in the web lane, of a scope that names knight-net as its web_daemon"}
    if cls == "capture" and (unheld := _capture_unheld(c, sc)) is not None:
        return out | {"basis": "refused", "why": unheld}
    if uncovered:
        return out | {"basis": "signature", "why": f"never-auto effects the scope does not lift: {', '.join(uncovered)}"}
    if cls in FREE_CLASSES:
        return out | {"basis": "none", "why": f"{cls} class runs without asking"}
    # The gate's signed_only: no standing entry and no autonomy level approves a replay of exploit class work, or
    # exploit class web work that changes data or uses credentials (decision D9), or a call that runs attack code on an
    # emulation host (emulate_host_call, read by the lane or by the tool's lanes; an analyze call returned above), or
    # exploit class work of a plan made from an adversary profile (actor_exploit_step), any exploit class work of nuclei or
    # oidcflow, or a capture. A disguised call is signed-only too, and no plan proposes one.
    emulates = c["lane"] == "emulate" or "emulate" in _names(tool.get("lanes"))
    if cls == "capture" or replay_of_exploit or emulates or (actor and cls == "exploit") or (cls == "exploit" and c["tool"] in ("nuclei", "oidcflow")) or (cls == "exploit" and c["lane"] == "web" and {"data_change", "credential_use"} & set(effects)):
        return out | {"basis": "signature", "why": "this call is signed-only and needs its own signed approval at every autonomy level"}
    # The gate names a standing approval first, at either level that reads them.
    if level in ("standing", "autonomous") and any(_standing(s, c, _instant(window.get("end"))) for s in sc.get("standing_approvals") or []):
        return out | {"basis": "standing", "why": "a standing approval in the signed scope names this lane, tool, profile and target"}
    if level == "autonomous":
        return out | {"basis": "autonomous", "why": f"{cls} class, planned, and the scope's autonomy level is autonomous"}
    return out | {"basis": "signature", "why": f"{cls} class under autonomy level {level}"}


def _capture_unheld(c: dict[str, Any], sc: dict[str, Any]) -> str | None:
    """Why no approval would let this capture candidate run, or None, as the gate's capture_ok reads the scope: one
    listed segment holds the target and lies whole inside one targets entry, the sensor the candidate names records that
    segment, and its owner's
    consent covers the keep word asked for, where a candidate that names none is read as asking for whole packets. The gate also asks that the entry has
    its own owner proof, which this reads for no call: a scope's proofs are looked up when a call runs."""
    def rows(name: str) -> list[dict[str, Any]]:
        value = sc.get(name)
        return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []

    segments = [s for s in sc.get("capture") or [] if _matches(c["target"], s)]
    if not segments:
        return "capture needs a segment listed under capture in the scope, and none holds this target"
    segments = [s for s in segments if scope_file.segment_held(s, sc.get("targets"))]
    if not segments:
        return "capture needs a segment that one targets entry holds whole, since it records all of it"
    inputs = c["inputs"] if isinstance(c.get("inputs"), dict) else {}
    sensor, keep = inputs.get("sensor"), inputs.get("keep", "full")
    recorded = [seg for seg in segments if any(isinstance(sensor, str) and r.get("name") == sensor and seg in (r.get("segments") or [])
                                               for r in rows("capture_sensors"))]
    if not recorded:
        return "capture needs a sensor the scope names for the target's segment, and this candidate names none"
    if not any(r.get("segment") in recorded and (keep == "first_128_bytes" or keep == r.get("keep", "first_128_bytes") == "full")
               for r in rows("capture_consent")):
        return "capture needs the segment owner's consent in the scope for as much of each packet as this candidate keeps"
    return None


def _replay_source(c: dict[str, Any], catalog: dict[str, Any]) -> Any:
    """The catalog class of the work a replay candidate names in replay_of, as the gate's replay_source_class reads it; None when it names none."""
    named = c.get("replay_of")
    if not isinstance(named, dict) or not isinstance(named.get("tool"), str) or not isinstance(named.get("profile"), str):
        return None
    profiles = _mapping(catalog.get(named["tool"])).get("profiles")
    return profiles.get(named["profile"]) if isinstance(profiles, dict) else None


def _matches(target: str, entry: Any) -> bool:
    """The gate's `matches`: by spelling or by a range holding the address, with no lookup in `resolved`; an entry it cannot read is no match."""
    if not isinstance(entry, str) or not entry.isascii():
        return False
    try:
        return plan._matches(target, [entry])
    except graph.GraphError:
        return False


def _instant(value: Any) -> int | None:
    """An RFC 3339 time in nanoseconds since the epoch, as the gate reads it (time_form, then time.parse_rfc3339_ns); None for anything it refuses."""
    m = STAMP.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        return None
    zone = m[8]
    hours, minutes = (0, 0) if zone == "Z" else (int(zone[1:3]), int(zone[4:6]))
    # The gate's time_form takes an offset up to 23 hours and 59 minutes, though OPA's own reader takes a little more.
    if hours > 23 or minutes > 59:
        return None
    try:
        when = datetime(*(int(g) for g in m.groups()[:6]), tzinfo=UTC)
    except ValueError:
        return None
    offset = (hours * 3600 + minutes * 60) * (-1 if zone.startswith("-") else 1)
    ns = (calendar.timegm(when.timetuple()) - offset) * 1_000_000_000 + int((m[7] or ".")[1:10].ljust(9, "0"))
    # The gate's nanoseconds are a signed 64-bit number; a time outside it is an error there, so it is unreadable here.
    return ns if -(2**63) <= ns < 2**63 else None


def _standing(s: Any, c: dict[str, Any], end: int | None) -> bool:
    """The gate's `standing_ok` match: an entry covers a candidate only for the exec_sha256 it names and its subject kind, host when missing.

    As in the gate, an entry also needs an expires it can read that is no later
    than the window's `end`; with no end it can read, no entry counts. The
    estimate runs no clock, so it does not judge an entry past its own
    expires: the gate refuses that call when it runs, and asks for a signature.
    """
    expires = _instant(s.get("expires")) if isinstance(s, dict) else None
    return (
        isinstance(s, dict)
        and expires is not None
        and end is not None
        and expires <= end
        and s.get("lane") == c["lane"]
        and s.get("tool") == c["tool"]
        and s.get("profile", "") == (c.get("profile") or "")
        and _matches(c["target"], s.get("target"))
        and isinstance(s.get("exec_sha256"), str)
        and s["exec_sha256"] == c.get("exec_sha256")
        and s.get("subject_kind", "host") == c.get("subject_kind", "host")
    )


def _model_budget(k: str, limit: Any, model: dict[str, Any]) -> dict[str, Any]:
    """One model budget against one advisor call. knight plan enforces these; the estimate only reads them."""
    worst = model.get("worst")
    if model["calls"] == 0:
        return {"budget": k, "limit": limit, "estimate": 0, "verdict": "the advisor is off, so this plan uses none of it" if "refused" not in model else "the scope refuses this provider, so later plans use none of it"}
    if k == "model_calls_max":
        return {"budget": k, "limit": limit, "estimate": 1, "verdict": f"one advisor call per plan; knight plan stops calling once the audit chain records {limit}"}
    if k == "model_requests_per_window":
        shown = f"{limit.get('requests')} per {limit.get('window')}" if isinstance(limit, dict) else limit
        return {"budget": k, "limit": limit, "estimate": 1, "verdict": f"one advisor call per plan; at most {shown} plans get the advisor"}
    if worst is None:
        return {"budget": k, "limit": limit, "estimate": None, "verdict": "not estimated: the prompt cannot be built from this plan"}
    if k == "tokens_max":
        most = worst["input_tokens"] + worst["output_tokens"]
        fits = type(limit) is int and most <= limit
        return {"budget": k, "limit": limit, "estimate": most, "verdict": "one call fits even at its bound" if fits else "one call could pass it, so knight plan would not call the advisor"}
    from knight import consult

    if model["configured"].split(":")[0] not in consult.HOSTED:
        return {"budget": k, "limit": limit, "estimate": 0, "verdict": "a local model has no bill"}
    if worst["usd"] is None:
        return {"budget": k, "limit": limit, "estimate": None, "verdict": "no prices in knight.toml, so knight plan would not call the advisor under this cap"}
    fits = isinstance(limit, (int, float)) and not isinstance(limit, bool) and float(worst["usd"]) <= limit
    return {"budget": k, "limit": limit, "estimate": worst["usd"], "verdict": "one call fits even at its bound" if fits else "one call could pass it, so knight plan would not call the advisor"}


def _together(k: str, limit: Any, model: dict[str, Any], pipe: dict[str, Any]) -> dict[str, Any]:
    """model_calls_max, model_requests_per_window or tokens_max against the advisor's call and the model pipe jobs'
    calls, which the run counts together (consult.used). Each model pipe call past a budget is refused at run time, and
    the tool carries on. The window row counts every call of the plan in one window, its worst case."""
    advisor = model["calls"]
    if k == "model_requests_per_window":
        most = advisor + pipe["model_calls_at_most"]
        counted = f"{advisor} advisor call{'' if advisor == 1 else 's'} and at most {pipe['model_calls_at_most']} model pipe calls, counted together,"
        requests = limit.get("requests") if isinstance(limit, dict) else None
        shown = f"{requests} per {limit.get('window')}" if isinstance(limit, dict) else limit
        fits = type(requests) is int and most <= requests
        return {"budget": k, "limit": limit, "estimate": most,
                "verdict": f"{counted} fit in one window of {shown}" if fits else f"{counted} could pass {shown} in one window, and each model call past it is refused for now"}
    if k == "model_calls_max":
        most = advisor + pipe["model_calls_at_most"]
        counted = f"{advisor} advisor call{'' if advisor == 1 else 's'} and at most {pipe['model_calls_at_most']} model pipe calls, counted together,"
        fits = type(limit) is int and most <= limit
        return {"budget": k, "limit": limit, "estimate": most, "verdict": f"{counted} fit" if fits else f"{counted} could pass it, and each model call past it is refused"}
    worst = model.get("worst")
    if advisor and worst is None:
        return {"budget": k, "limit": limit, "estimate": None, "verdict": "not estimated: the prompt cannot be built from this plan"}
    most = (worst["input_tokens"] + worst["output_tokens"] if advisor else 0) + pipe["tokens_at_most"]
    fits = type(limit) is int and most <= limit
    counted = "the advisor's call and the model pipe calls, counted together,"
    return {"budget": k, "limit": limit, "estimate": most,
            "verdict": f"{counted} fit even at their bound" if fits else f"{counted} could pass it, and a model call whose worst case would pass it is refused"}


def _budgets(limits: dict[str, Any], jobs: list[dict[str, Any]], batch: dict[str, Any], model: dict[str, Any] | None = None, pipe: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The budgets the estimate can read, against its figures: the model budgets, wall_clock_max and bytes_out_per_target_max.

    knight plan enforces the model budgets before each advisor call (consult.py); the estimate only reports
    them. A value the estimate cannot read is reported as such and never stops the estimate, so a scope that
    signs today still signs. With a model pipe job in the plan, model_calls_max, model_requests_per_window and
    tokens_max count its calls with the advisor's, as the run does; the pipe's local model adds nothing to model_usd_max.
    """
    model = model or {"calls": 0}
    together = ("model_calls_max", "model_requests_per_window", "tokens_max")
    out = [_together(k, limits[k], model, pipe) if pipe is not None and k in together else _model_budget(k, limits[k], model)
           for k in MODEL_BUDGETS if k in limits]
    if "wall_clock_max" in limits:
        cap = _parse(DURATION, SECONDS, limits["wall_clock_max"])
        floor, longest = batch["seconds_at_least"], batch["seconds_at_most_if_every_tool_times_out"]
        if cap is None:
            verdict = "cannot read this value: a whole number and s, m, h or d"
        elif floor > cap:
            verdict = "the floor alone is over it"
        elif longest <= cap:
            verdict = "fits even if every tool runs to its timeout, before setup time"
        else:
            verdict = "the floor fits; tools that run to their timeout could pass it"
        out.append({"budget": "wall_clock_max", "limit": limits["wall_clock_max"], "estimate": floor, "verdict": verdict})
    if "bytes_out_per_target_max" in limits:
        cap = _parse(SIZE, BYTES, limits["bytes_out_per_target_max"])
        rows = batch["targets"]
        most = None
        if cap is None:
            verdict = "cannot read this value: a whole number and B, KB, MB, GB, KiB, MiB or GiB"
        elif not jobs:
            verdict, most = "no jobs, so nothing is sent", 0
        elif any(r["bytes_out_max"] is None for r in rows.values()):
            verdict = "not estimated: a profile in this plan declares no per-request bound"
        else:
            most = max(r["bytes_out_max"] for r in rows.values())
            verdict = "fits for every target" if most <= cap else "a target's bound is over it"
        out.append({"budget": "bytes_out_per_target_max", "limit": limits["bytes_out_per_target_max"], "estimate": most, "verdict": verdict})
    return out


def _parse(pattern: re.Pattern[str], units: dict[str, int], text: Any) -> int | None:
    m = pattern.fullmatch(text) if isinstance(text, str) else None
    return int(m.group(1)) * units[m.group(2)] if m else None


def lines(est: dict[str, Any]) -> list[str]:
    """The estimate as text. Callers pass each line through the output layer."""
    out = [f"estimate {est['sha256'][:12]} for plan {est['plan_sha256'][:12]} ({est['engagement']}): runs nothing, sends nothing"]
    for j in est["jobs"]:
        a = j["approval"]
        out.append(f"  rank {j['rank']}  {j['key']}")
        if j.get("ports"):
            out.append(f"    ports      {','.join(str(p) for p in j['ports'])}")
        out += [f"    {line}" for line in _asked(j, est["rate"])]
        out.append(f"    bytes out  {_bytes(j['bytes_out_max'])}")
        out.append(f"    approval   {a['basis']}: {a['why']}")
        p = j.get("model_pipe")
        if p:
            from knight import modelpipe

            # With no max_tokens read, either the table is off and names no model, or it cannot be used at all, though
            # it may name one.
            unread = modelpipe.CONFIG_REFUSED if p["refused_before_start"] == modelpipe.CONFIG_REFUSED else "[model_pipe] names no model"
            tokens = f"tokens not estimated: {unread}" if p["tokens_at_most"] is None else (
                f"at most {p['tokens_at_most']} tokens ({p['request_bytes_at_most']} request bytes, {p['framing_tokens']} framing and {p['max_tokens']} output tokens a call)")
            # A job the gate or the run loop would refuse keeps its own figures, which the plan's leave out.
            left_out = j["rank"] in set(est["batch"]["refused"]) | set(est["batch"].get("refused_before_start", []))
            named = "model pipe left out of the plan's figures, as this job is refused:" if left_out else "model pipe"
            bound = (f"{p['max_requests']} requests of {p['max_requests_input']}, one frame each" if "max_requests" in p else
                     f"{p['max_turns']} turns of {p['max_turns_input']} at {p['frames_per_turn']} requests a turn")
            out.append(f"    {named} at most {p['model_calls_at_most']} calls ({bound}), {tokens}")
            if p["refused_before_start"]:
                out.append(f"    model pipe refused before it starts: {p['refused_before_start']}")
    b = est["batch"]
    before = b.get("refused_before_start", [])
    out.append(f"batch of {len(est['jobs']) - len(set(b['refused']) | set(before))} on {est['workers']} workers, {est['per_target']} per target")
    out.append(f"  wall time  at least {b['seconds_at_least']} s in any order, likely {b['seconds_likely']} s; at most {b['seconds_at_most_if_every_tool_times_out']} s if every tool runs to its timeout, plus resolving, image and guard setup")
    for target, row in b["targets"].items():
        out.append(f"  {target}  {_bound(row['bound'])} {row['requests']} requests; bytes out {_bytes(row['bytes_out_max'])}")
    if b["refused"]:
        out.append(f"  refused    ranks {', '.join(str(r) for r in b['refused'])}: the gate would refuse them, so they count for nothing above")
    if before:
        out.append(f"  refused    ranks {', '.join(str(r) for r in before)} before they start: the run loop would refuse their model pipe, so they count for nothing above")
    needed = ", ".join(str(r) for r in b["approvals_needed"])
    out.append(f"  approvals  {'ranks ' + needed + ' need a signature (knight approve --plan signs them in one batch)' if needed else 'none needed'}")
    m = est["model"]
    if "configured" not in m:
        out.append(f"model use  advisor {m['advisor']}: {m['calls']} calls, {m['input_tokens']} input tokens, spend {m['spend']}")
    else:
        this = m.get("this_plan")
        if this:
            usage = this.get("usage") or {}
            made = f"{this.get('status')}" + (f" ({this.get('stopped_by')})" if this.get("stopped_by") else "") + (f", {usage.get('input_tokens')} tokens in, {usage.get('output_tokens')} out" if usage else "") + (f", ${this['usd']}" if this.get("usd") else "")
            out.append(f"model use  this plan's advisor call ({m['advisor']}): {made}")
        if m["calls"]:
            tokens = "not estimated" if m["input_tokens"] is None else f"about {m['input_tokens']} input tokens ({m['prompt_bytes']} bytes at {m['bytes_per_token']} bytes per token)"
            out.append(f"model use  each later plan, advisor {m['configured']}: 1 call, {tokens}, at most {m['output_tokens_at_most']} output tokens, spend {m['spend']}")
        else:
            out.append(f"model use  each later plan, advisor {m['configured']}: 0 calls, spend {m['spend']}" + (f": {m['refused']}" if m.get("refused") else ""))
    pipe = est.get("model_pipe")
    if pipe:
        figures = f"at most {pipe['model_calls_at_most']} calls, at most {pipe['tokens_at_most']} tokens" if pipe["model_calls_at_most"] else "0 calls"
        refused = f"; refused before it starts: {pipe['refused_before_start']}" if pipe["refused_before_start"] else ""
        out.append(f"model use  model pipe {pipe['configured'] or 'not read'}: {figures}, spend {pipe['spend']}{refused}")
    for row in est["budgets"]:
        out.append(f"budget     {row['budget']} {row['limit']}: {row['verdict']}")
    i = est["inputs"]
    out.append("inputs")
    for name in ("plan_sha256", "scope_sha256", "scope_limits_sha256", "weights_sha256"):
        out.append(f"  {name[:-7]:<13} {i[name]}")
    for path, digest in i["files"].items():
        out.append(f"  {path}  {digest}")
    return out


def _asked(j: dict[str, Any], rate: int) -> list[str]:
    """One job's requests and wall time as text, for a plan's rank (`lines`) and for a call signed alone (`call_lines`)."""
    more = f"; {j['more_when']}" if j["more_when"] else ""
    cap = f", the {j['timeout_seconds']} s timeout" if j["capped_by_timeout"] else f" (timeout {j['timeout_seconds']} s)"
    return [
        f"requests   {_bound(j['requests_bound'])} {j['requests']}{more}",
        # A capped crawl can finish sooner than its pace, or take longer on a slow site, up to its timeout.
        f"wall time  {'at least' if j['requests_bound'] == 'at_least' else 'about'} {j['seconds']} s at {rate} requests per second{cap}",
    ]


def _bound(bound: str) -> str:
    return {"at_least": "at least", "at_most": "at most", "mixed": "about"}[bound]


def _bytes(value: int | None) -> str:
    return "not estimated: the profile declares no per-request bound" if value is None else f"at most {value} bytes"
