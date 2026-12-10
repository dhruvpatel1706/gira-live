from __future__ import annotations

from pathlib import Path

import pytest
from fakes import FakeTransport, chat_response

from gira_live.episode import parse_reply
from gira_live.llm import (
    ChatClient,
    HttpTransport,
    ModelMismatchError,
    RemoteModelError,
    ReplayMissError,
    ResponseStore,
    RetryPolicy,
    TransportError,
)

MSGS = [{"role": "user", "content": "hi"}]


def _client(transport: FakeTransport, **kw: object) -> ChatClient:
    return ChatClient("qwen2.5:14b", transport, sleep=lambda _s: None, **kw)  # type: ignore[arg-type]


def test_cloud_models_and_remote_hosts_are_refused() -> None:
    for name in ("glm-5:cloud", "kimi-k2.5:cloud", "gpt-oss:120b-cloud"):
        with pytest.raises(RemoteModelError):
            ChatClient(name, FakeTransport([]))
    with pytest.raises(RemoteModelError):
        HttpTransport("http://models.example.com:11434")
    HttpTransport("http://localhost:11434")  # local is fine


def test_answer_from_a_different_model_fails_without_fallback() -> None:
    t = FakeTransport([chat_response("qwen2.5:3b", "finish", {"summary": "x"})])
    with pytest.raises(ModelMismatchError):
        _client(t).chat(MSGS, [], seed=0, max_tokens=64)
    assert len(t.calls) == 1  # no retry, no second model
    assert t.calls[0]["model"] == "qwen2.5:14b"


def test_length_finish_is_flagged_and_refused_by_the_parser() -> None:
    t = FakeTransport([chat_response("qwen2.5:14b", "restart_service", {"service": "user_db"}, finish="length")])
    reply = _client(t).chat(MSGS, [], seed=0, max_tokens=8)
    assert reply.truncated
    assert parse_reply(reply).status == "truncated"


def test_retry_policy_retries_transport_errors_with_the_same_model() -> None:
    t = FakeTransport([TransportError("timeout"), chat_response("qwen2.5:14b", "finish", {"summary": "ok"})])
    reply = _client(t, retry=RetryPolicy(max_attempts=2)).chat(MSGS, [], seed=0, max_tokens=64)
    assert reply.attempts == 2
    assert [c["model"] for c in t.calls] == ["qwen2.5:14b", "qwen2.5:14b"]


def test_retry_policy_gives_up_and_never_retries_client_errors() -> None:
    t = FakeTransport([TransportError("down"), TransportError("down"), TransportError("down")])
    with pytest.raises(TransportError):
        _client(t, retry=RetryPolicy(max_attempts=2)).chat(MSGS, [], seed=0, max_tokens=64)
    assert len(t.calls) == 2
    t4 = FakeTransport([TransportError("HTTP 400", status=400, retryable=False)])
    with pytest.raises(TransportError):
        _client(t4, retry=RetryPolicy(max_attempts=3)).chat(MSGS, [], seed=0, max_tokens=64)
    assert len(t4.calls) == 1


def test_store_reuses_identical_requests_and_replay_never_calls_the_server(tmp_path: Path) -> None:
    store = ResponseStore(tmp_path / "r.jsonl.gz")
    t = FakeTransport([chat_response("qwen2.5:14b", "finish", {"summary": "ok"})])
    c = _client(t, store=store)
    first = c.chat(MSGS, [], seed=0, max_tokens=64)
    second = c.chat(MSGS, [], seed=0, max_tokens=64)
    assert len(t.calls) == 1 and not first.from_store and second.from_store
    store.save()
    replay = ChatClient("qwen2.5:14b", None, store=ResponseStore(tmp_path / "r.jsonl.gz", replay_only=True))
    assert replay.chat(MSGS, [], seed=0, max_tokens=64).tool_calls[0].name == "finish"
    with pytest.raises(ReplayMissError):
        replay.chat(MSGS, [], seed=1, max_tokens=64)  # different seed: a different request


def test_store_file_is_byte_stable(tmp_path: Path) -> None:
    for name in ("a", "b"):
        s = ResponseStore(tmp_path / f"{name}.gz")
        s.put("k2", {"x": 1}, 0.5)
        s.put("k1", {"y": 2}, 1.25)
        s.save()
    assert (tmp_path / "a.gz").read_bytes() == (tmp_path / "b.gz").read_bytes()


def test_meter_counts_tokens_and_store_hits() -> None:
    t = FakeTransport([chat_response("qwen2.5:14b", "finish", {"summary": "ok"})])
    c = _client(t, store=ResponseStore(None))
    c.chat(MSGS, [], seed=0, max_tokens=64, episode="e1")
    c.chat(MSGS, [], seed=0, max_tokens=64, episode="e1")
    totals = c.meter.totals("e1")
    assert totals["calls"] == 2 and totals["calls_from_store"] == 1
    assert totals["prompt_tokens"] == 200 and totals["completion_tokens"] == 20


def test_parser_handles_text_json_and_bad_arguments() -> None:
    from fakes import call, text_reply

    assert parse_reply(text_reply('{"name": "finish", "arguments": {"summary": "x"}}')).status == "ok"
    assert parse_reply(text_reply("<tool_call>\n{\"name\": \"finish\", \"arguments\": {}}\n</tool_call>")).status == "ok"
    assert parse_reply(text_reply("I will restart the database now.")).status == "no_tool_call"
    assert parse_reply(text_reply("{not json")).status == "bad_json"
    assert parse_reply(call("restart_service", None, raw="{service: user_db")).status == "bad_json"
    assert parse_reply(call("restart_service", None, raw="[1, 2]")).status == "not_an_object"
