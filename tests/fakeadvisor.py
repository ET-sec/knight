"""The advisor's recorded transport: a fake that stands in for Ollama or Anthropic, and the body an Ollama chat reply has.

tests/test_advisor_plan.py and the recorded advisor attacks in tests/injection/
share these, so a recorded reply is answered one way everywhere. No model is
reached: the fake is passed to `consult.make_plan` as its transport, and
tests/conftest.py still makes `providers.send` fail the test.
"""

from __future__ import annotations

import json
from typing import Any


def ollama_reply(content: str) -> dict[str, Any]:
    """The body Ollama's /api/chat returns for one message whose text is `content`."""
    return {"model": "gemma4:e4b", "created_at": "2026-10-16T12:00:00Z", "message": {"role": "assistant", "content": content}, "done_reason": "stop", "done": True, "prompt_eval_count": 2310, "eval_count": 96}


class Fake:
    """A transport that answers each call with the next recorded reply, and counts the calls."""

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.calls: list[tuple[str, str, Any]] = []

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float) -> tuple[int, bytes]:
        self.calls.append((method, url, json.loads(body) if body else None))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        status, doc = reply
        return status, doc if isinstance(doc, bytes) else json.dumps(doc).encode()
