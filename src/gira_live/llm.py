"""Client for a local OpenAI-compatible chat endpoint (Ollama), with metering and replay.

Rules this module enforces, each with a test in tests/test_llm.py:
- local only: the base URL must be localhost or 127.0.0.1, and model names ending in ":cloud" are
  refused (those Ollama tags hold no local weights, so a call would leave the machine);
- the answering model must be the requested model, or the call fails (no silent fallback);
- `finish_reason == "length"` is flagged, and the planner treats a truncated reply as invalid;
- an explicit retry policy: transport errors and HTTP 5xx are retried with the same model up to
  `max_attempts` times; HTTP 4xx and model mismatches are never retried; there is no fallback model;
- every call is metered: tokens, wall time, attempts, cache hits.

Recorded outputs: with a `ResponseStore`, each reply is stored under the SHA-256 of its request.
An identical request (same model, messages, tools, seed, options) reuses the stored reply. A replay
store raises on a miss instead of calling the server, which is how CI re-runs recorded episodes
with the network blocked.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class LLMError(RuntimeError):
    """Base class for model-call failures. The episode ends; nothing falls back."""


class TransportError(LLMError):
    """The server could not be reached, timed out, or returned an HTTP error."""

    def __init__(self, message: str, status: int | None = None, retryable: bool = True) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable


class ServerUnavailableError(TransportError):
    """No HTTP response at all after the retry policy gave up. The run stops; resume it later.

    Unlike an HTTP error, this says nothing about the request, so it is never recorded as the answer.
    """


class ModelMismatchError(LLMError):
    """The reply came from a different model than the one requested."""


class RemoteModelError(LLMError):
    """The request would leave the machine (remote host or ':cloud' model)."""


class ReplayMissError(LLMError):
    """Replay mode and no recorded reply exists for this request."""


class Transport(Protocol):
    def post_json(self, path: str, body: Mapping[str, Any], timeout_s: float) -> dict[str, Any]: ...


class HttpTransport:
    """urllib transport for a server on this machine."""

    def __init__(self, base_url: str = "http://127.0.0.1:11434") -> None:
        host = urlparse(base_url).hostname or ""
        if host not in LOCAL_HOSTS:
            raise RemoteModelError(f"refusing non-local model server {base_url!r}")
        self.base_url = base_url.rstrip("/")

    def post_json(self, path: str, body: Mapping[str, Any], timeout_s: float) -> dict[str, Any]:
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 (local URL checked above)
                parsed: dict[str, Any] = json.loads(resp.read().decode())
                return parsed
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300] if e.fp is not None else ""
            raise TransportError(f"HTTP {e.code}: {detail}", status=e.code, retryable=e.code >= 500) from e
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            raise TransportError(f"transport: {e}") from e


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 2
    backoff_s: float = 2.0
    timeout_s: float = 300.0


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    name: str
    arguments_json: str


@dataclass(frozen=True)
class Reply:
    content: str
    tool_calls: tuple[ToolCall, ...]
    finish_reason: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    wall_s: float
    attempts: int
    from_store: bool

    @property
    def truncated(self) -> bool:
        return self.finish_reason == "length"


@dataclass
class MeterRecord:
    episode: str
    step: int
    model_requested: str
    model_answered: str
    prompt_tokens: int
    completion_tokens: int
    wall_s: float
    attempts: int
    finish_reason: str
    from_store: bool


@dataclass
class Meter:
    records: list[MeterRecord] = field(default_factory=list)

    def add(self, record: MeterRecord) -> None:
        self.records.append(record)

    def totals(self, episode: str | None = None) -> dict[str, float]:
        rs = [r for r in self.records if episode is None or r.episode == episode]
        return {
            "calls": len(rs),
            "prompt_tokens": sum(r.prompt_tokens for r in rs),
            "completion_tokens": sum(r.completion_tokens for r in rs),
            "model_wall_s": round(sum(r.wall_s for r in rs), 3),
            "model_wall_s_spent_this_run": round(sum(r.wall_s for r in rs if not r.from_store), 3),
            "calls_from_store": sum(1 for r in rs if r.from_store),
            "truncated": sum(1 for r in rs if r.finish_reason == "length"),
        }


def request_key(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ResponseStore:
    """Recorded replies keyed by request hash, kept in a gzipped JSON-lines file."""

    def __init__(self, path: Path | None = None, replay_only: bool = False) -> None:
        self.path = path
        self.replay_only = replay_only
        self._data: dict[str, dict[str, Any]] = {}
        if path is not None and path.exists():
            with gzip.open(path, "rt") as fh:
                for line in fh:
                    row = json.loads(line)
                    self._data[row.pop("key")] = row

    def get(self, key: str) -> tuple[dict[str, Any], float] | None:
        """(response, wall seconds). A recorded HTTP failure comes back as {"error": {...}}."""
        row = self._data.get(key)
        if row is None:
            return None
        body = {"error": row["error"]} if "error" in row else row["response"]
        return body, float(row["wall_s"])

    def put(self, key: str, response: dict[str, Any], wall_s: float) -> None:
        self._data[key] = {"response": response, "wall_s": round(wall_s, 3)}

    def put_error(self, key: str, message: str, status: int | None, wall_s: float) -> None:
        """Record an HTTP error as this request's answer, so a replay ends the episode the same way."""
        self._data[key] = {"error": {"message": message, "status": status}, "wall_s": round(wall_s, 3)}

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = "".join(json.dumps({"key": k, **self._data[k]}, sort_keys=True) + "\n" for k in sorted(self._data))
        with (
            self.path.open("wb") as raw,
            gzip.GzipFile(filename="responses.jsonl", mode="wb", fileobj=raw, mtime=0) as fh,
        ):
            fh.write(lines.encode())

    def __len__(self) -> int:
        return len(self._data)


def check_model_name(model: str) -> None:
    if model.endswith(":cloud") or "-cloud" in model.split(":")[-1]:
        raise RemoteModelError(f"refusing {model!r}: cloud-hosted model tags are not local")


def _parse_reply(raw: Mapping[str, Any]) -> tuple[str, tuple[ToolCall, ...], str, str, int, int]:
    choice = (raw.get("choices") or [{}])[0]
    message = choice.get("message") or {}
    calls = []
    for i, tc in enumerate(message.get("tool_calls") or []):
        fn = tc.get("function") or {}
        args = fn.get("arguments", "")
        calls.append(
            ToolCall(
                str(tc.get("id") or f"call_{i}"),
                str(fn.get("name", "")),
                args if isinstance(args, str) else json.dumps(args),
            )
        )
    usage = raw.get("usage") or {}
    return (
        str(message.get("content") or ""),
        tuple(calls),
        str(choice.get("finish_reason") or ""),
        str(raw.get("model") or ""),
        int(usage.get("prompt_tokens") or 0),
        int(usage.get("completion_tokens") or 0),
    )


class ChatClient:
    """One model, one server, explicit retries, no fallback."""

    def __init__(
        self,
        model: str,
        transport: Transport | None,
        store: ResponseStore | None = None,
        retry: RetryPolicy = RetryPolicy(),
        meter: Meter | None = None,
        sleep: Any = time.sleep,
        clock: Any = time.perf_counter,
    ) -> None:
        check_model_name(model)
        self.model = model
        self.transport = transport
        self.store = store
        self.retry = retry
        self.meter = meter if meter is not None else Meter()
        self._sleep = sleep
        self._clock = clock

    def chat(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Mapping[str, Any]],
        *,
        seed: int,
        max_tokens: int,
        episode: str = "",
        step: int = 0,
    ) -> Reply:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": list(messages),
            "tools": list(tools),
            "temperature": 0,
            "seed": seed,
            "max_tokens": max_tokens,
            "stream": False,
        }
        key = request_key(body)
        stored = self.store.get(key) if self.store is not None else None
        from_store = stored is not None
        attempts = 0
        if stored is not None:
            raw, wall = stored
            if "error" in raw:
                err = raw["error"]
                raise TransportError(str(err["message"]), status=err.get("status"), retryable=False)
        else:
            if self.store is not None and self.store.replay_only:
                raise ReplayMissError(f"no recorded reply for request {key[:12]}")
            if self.transport is None:
                raise TransportError("no transport configured", retryable=False)
            started = self._clock()
            try:
                raw, attempts, wall = self._call_with_retries(body)
            except ServerUnavailableError:
                raise
            except TransportError as e:
                if self.store is not None:
                    self.store.put_error(key, str(e), e.status, self._clock() - started)
                raise
        content, calls, finish, answered, p_tok, c_tok = _parse_reply(raw)
        if answered != self.model:
            raise ModelMismatchError(f"requested {self.model!r}, answered by {answered!r}")
        if not from_store and self.store is not None:
            self.store.put(key, raw, wall)
        reply = Reply(content, calls, finish, answered, p_tok, c_tok, wall, attempts, from_store)
        self.meter.add(
            MeterRecord(episode, step, self.model, answered, p_tok, c_tok, wall, attempts, finish, from_store)
        )
        return reply

    def _call_with_retries(self, body: Mapping[str, Any]) -> tuple[dict[str, Any], int, float]:
        assert self.transport is not None
        last: TransportError | None = None
        for attempt in range(1, self.retry.max_attempts + 1):
            start = self._clock()
            try:
                raw = self.transport.post_json("/v1/chat/completions", body, self.retry.timeout_s)
                return raw, attempt, self._clock() - start
            except TransportError as e:
                last = e
                if not e.retryable or attempt == self.retry.max_attempts:
                    break
                self._sleep(self.retry.backoff_s * attempt)
        assert last is not None
        if last.status is None:
            raise ServerUnavailableError(f"no response after {self.retry.max_attempts} attempts: {last}") from last
        raise last
