"""Tool profiles: the fixed way each tool runs.

A profile in `profiles/<lane>/<tool>.yaml` holds the pinned image, the binary,
and an argument template per port profile or mode. The harness fills only
named `{slots}`, and each slot is a whole argument, so a value can never add a
flag or split into two arguments. Nothing the model or the call says becomes
part of a command line except through a slot.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from knight.gate import repo_root

SLOT = re.compile(r"^\{([a-z_.]+)\}$")
KNOWN_SLOTS = {"resolved_ip", "target", "limits.requests_per_second_per_target"}
DIGEST = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
DEFAULT_RATE = 50


class ProfileError(Exception):
    """The profile is missing or unsafe, or the call's inputs do not fit it."""


@dataclass(frozen=True)
class Profile:
    data: dict[str, Any]

    @property
    def image(self) -> str:
        return self.data["image"]

    @property
    def binary(self) -> str:
        return self.data["binary"]

    @property
    def tool_class(self) -> str:
        return self.data["class"]

    def mode(self, inputs: dict[str, Any]) -> str:
        spec = self.data["inputs"]["port_profile"]
        value = inputs.get("port_profile", spec.get("default"))
        if value not in spec["values"]:
            raise ProfileError(f"port_profile {value!r} is not one of {spec['values']}")
        return value

    def template(self, inputs: dict[str, Any]) -> list[str]:
        return list(self.data["argv_by_profile"][self.mode(inputs)])

    def argv(self, inputs: dict[str, Any], slots: dict[str, str]) -> list[str]:
        return fill(self.template(inputs), slots)

    def resolve_argv(self, target: str) -> list[str]:
        return fill(self.data["resolve_argv"], {"target": target})


def fill(template: list[str], slots: dict[str, str]) -> list[str]:
    out = []
    for arg in template:
        m = SLOT.match(arg)
        if m is None:
            out.append(arg)
        elif m.group(1) in slots:
            value = str(slots[m.group(1)])
            if value.startswith("-") or not value:
                raise ProfileError(f"slot {m.group(1)} value {value!r} would read as a flag")
            out.append(value)
        else:
            # Unfilled slots stay as written, so the template hash is stable
            # before the address is known.
            out.append(arg)
    return out


def args_sha256(template_argv: list[str]) -> str:
    """The argument hash an approval binds: the argv with every slot but the resolved address filled."""
    return hashlib.sha256(json.dumps(template_argv, separators=(",", ":")).encode()).hexdigest()


def load(lane: str, tool: str, root: Path | None = None) -> Profile:
    if not re.fullmatch(r"[a-z0-9_-]+", lane) or not re.fullmatch(r"[a-z0-9_-]+", tool):
        raise ProfileError(f"bad lane or tool name {lane!r}/{tool!r}")
    path = (root or repo_root()) / "profiles" / lane / f"{tool}.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ProfileError(f"no usable profile for {lane}/{tool}: {exc}") from exc
    validate(data, lane, tool)
    return Profile(data)


def validate(data: Any, lane: str, tool: str) -> None:
    if not isinstance(data, dict):
        raise ProfileError("profile is not a mapping")
    for key in ("tool", "lane", "class", "image", "binary", "inputs", "argv_by_profile", "resolve_argv", "forbidden_flags"):
        if key not in data:
            raise ProfileError(f"profile is missing {key}")
    if data["tool"] != tool or data["lane"] != lane:
        raise ProfileError(f"profile is for {data['lane']}/{data['tool']}, not {lane}/{tool}")
    if not DIGEST.match(data["image"]):
        raise ProfileError(f"image {data['image']!r} is not pinned by sha256 digest")
    forbidden = set(data["forbidden_flags"])
    templates = list(data["argv_by_profile"].values()) + [data["resolve_argv"]]
    for argv in templates:
        if not argv or argv[0] != tool:
            raise ProfileError(f"argument template must start with {tool}")
        for arg in argv:
            if not isinstance(arg, str):
                raise ProfileError(f"argument {arg!r} is not a string")
            name = arg.split("=", 1)[0]
            if name in forbidden:
                raise ProfileError(f"argument {arg} is a forbidden flag")
            m = SLOT.match(arg)
            if m and m.group(1) not in KNOWN_SLOTS:
                raise ProfileError(f"unknown slot {arg}")
            if "{" in arg and not m:
                raise ProfileError(f"slot {arg} must be a whole argument")
