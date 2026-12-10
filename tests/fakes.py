"""Fake transports and planners for tests (no network)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from gira_live.llm import Reply, ToolCall, TransportError


def chat_response(
    model: str,
    name: str | None = None,
    args: Any = None,
    *,
    content: str = "",
    finish: str = "tool_calls",
    raw_args: str | None = None,
) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if name is not None:
        arguments = raw_args if raw_args is not None else json.dumps(args or {})
        message["tool_calls"] = [
            {"id": "call_1", "type": "function", "function": {"name": name, "arguments": arguments}}
        ]
    return {
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 10},
    }


class FakeTransport:
    """Returns scripted responses (or raises scripted errors) in order."""

    def __init__(self, script: Sequence[dict[str, Any] | Exception]) -> None:
        self.script = list(script)
        self.calls: list[Mapping[str, Any]] = []
        self.warmups = 0

    def post_json(self, path: str, body: Mapping[str, Any], timeout_s: float) -> dict[str, Any]:
        if body.get("max_tokens") == 1 and body.get("messages") == [{"role": "user", "content": "ok"}]:
            self.warmups += 1  # the runner's model warm-up; not part of the script
            return chat_response(str(body["model"]), None, content="ok", finish="length")
        self.calls.append(body)
        item = self.script.pop(0) if self.script else TransportError("script exhausted", retryable=False)
        if isinstance(item, Exception):
            raise item
        return item


class ScriptedPlanner:
    """Planner that replays a fixed list of replies (or raises scripted errors)."""

    def __init__(self, replies: Sequence[Reply | Exception]) -> None:
        self.replies = list(replies)
        self.calls = 0

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        seed: int,
        max_tokens: int,
        episode: str = "",
        step: int = 0,
    ) -> Reply:
        self.calls += 1
        item = self.replies.pop(0) if self.replies else call("finish", {"summary": "done"})
        if isinstance(item, Exception):
            raise item
        return item


def call(name: str, args: Any, *, finish: str = "tool_calls", raw: str | None = None) -> Reply:
    arguments = raw if raw is not None else json.dumps(args)
    return Reply("", (ToolCall("c", name, arguments),), finish, "fake", 50, 5, 0.1, 1, False)


def text_reply(content: str, finish: str = "stop") -> Reply:
    return Reply(content, (), finish, "fake", 50, 5, 0.1, 1, False)
