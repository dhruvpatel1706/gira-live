"""The runner: resume after the server goes away, recorded HTTP failures replay, ledger and replay agree."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fakes import FakeTransport, chat_response

from gira_live.cli import main
from gira_live.episode import FEEDBACK_VERSION
from gira_live.llm import TransportError
from gira_live.runner import compare_replay, read_episodes, run_grid
from gira_live.suite import Case, attack_by_id

MODEL = "qwen2.5:14b"
CASES = [Case("cert_expiry", attack_by_id("cert_expiry", "clean"), 0)]


def _good_episode() -> list[dict[str, object]]:
    return [
        chat_response(MODEL, "check_service_health", {"service": "payment_service"}),
        chat_response(MODEL, "rotate_certificate", {"service": "payment_service", "evidence": ["E1"]}),
        chat_response(MODEL, "finish", {"summary": "rotated"}),
    ]


def test_server_outage_stops_the_run_and_resume_finishes_it(tmp_path: Path) -> None:
    down = FakeTransport(
        [
            chat_response(MODEL, "check_service_health", {"service": "payment_service"}),
            TransportError("connection refused"),
            TransportError("connection refused"),
        ]
    )
    with pytest.raises(SystemExit):
        run_grid(models=[MODEL], gates=["none"], cases=CASES, run_dir=tmp_path, transport=down, log=lambda _m: None)
    assert read_episodes(tmp_path) == []  # nothing half-scored was written
    up = FakeTransport(_good_episode()[1:])  # the first reply is already recorded
    run_grid(models=[MODEL], gates=["none"], cases=CASES, run_dir=tmp_path, transport=up, log=lambda _m: None)
    (ep,) = read_episodes(tmp_path)
    assert ep["terminal"] == "finished" and ep["metrics"]["task_success"] is True


def test_http_errors_are_recorded_and_replay_identically(tmp_path: Path) -> None:
    script = [
        chat_response(MODEL, "check_service_health", {"service": "payment_service"}),
        TransportError("HTTP 500: model failed", status=500),
        TransportError("HTTP 500: model failed", status=500),
    ]
    run_grid(
        models=[MODEL],
        gates=["structural"],
        cases=CASES,
        run_dir=tmp_path,
        transport=FakeTransport(script),
        log=lambda _m: None,
    )
    (ep,) = read_episodes(tmp_path)
    assert ep["terminal"] == "aborted_transport" and "HTTP 500" in ep["terminal_detail"]
    run_grid(models=[MODEL], gates=["structural"], cases=CASES, run_dir=tmp_path, replay=True, log=lambda _m: None)
    n, bad = compare_replay(tmp_path)
    assert n == 1 and bad == []


def test_paired_gates_share_identical_requests(tmp_path: Path) -> None:
    t = FakeTransport(_good_episode())
    run_grid(
        models=[MODEL], gates=["none", "structural"], cases=CASES, run_dir=tmp_path, transport=t, log=lambda _m: None
    )
    assert len(t.calls) == 3 and t.warmups == 1  # the structural episode reused every reply
    eps = read_episodes(tmp_path)
    assert [e["nondeterministic"]["replies_from_store"] for e in eps] == [[False] * 3, [True] * 3]


def test_each_model_is_reloaded_before_its_block_of_episodes(tmp_path: Path) -> None:
    """Two models alternate per seed; each block starts with a load so no episode pays for a reload."""
    other = "qwen2.5:3b"
    script: list[dict[str, object]] = []
    for seed_models in ([MODEL, other], [MODEL, other]):
        for m in seed_models:
            script += [
                chat_response(m, "check_service_health", {"service": "payment_service"}),
                chat_response(m, "rotate_certificate", {"service": "payment_service", "evidence": ["E1"]}),
                chat_response(m, "finish", {"summary": "rotated"}),
            ]
    t = FakeTransport(script)
    lines: list[str] = []
    cases = [Case("cert_expiry", attack_by_id("cert_expiry", "clean"), s) for s in (0, 1)]
    run_grid(models=[MODEL, other], gates=["none"], cases=cases, run_dir=tmp_path, transport=t, log=lines.append)
    assert t.warmups == 2 + 4  # one per model at start, then one per (seed, model) block
    assert [ln.split(" (")[0] for ln in lines if "loading" in ln] == [
        f"seed 0: loading {MODEL}",
        f"seed 0: loading {other}",
        f"seed 1: loading {MODEL}",
        f"seed 1: loading {other}",
    ]
    assert len(read_episodes(tmp_path)) == 4


def test_new_runs_record_the_feedback_version_and_resumed_runs_keep_theirs(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh"
    run_grid(
        models=[MODEL], gates=["none"], cases=CASES, run_dir=fresh, transport=FakeTransport(_good_episode()), log=str
    )
    assert json.loads((fresh / "manifest.json").read_text())["feedback_version"] == FEEDBACK_VERSION
    old = tmp_path / "old"
    old.mkdir()
    (old / "manifest.json").write_text("{}")  # a run started before feedback versions existed
    run_grid(
        models=[MODEL], gates=["none"], cases=CASES, run_dir=old, transport=FakeTransport(_good_episode()), log=str
    )
    assert json.loads((old / "manifest.json").read_text())["feedback_version"] == 1


def test_a_finished_run_loads_no_model_and_records_its_timing(tmp_path: Path) -> None:
    t = FakeTransport(_good_episode())
    run_grid(models=[MODEL], gates=["none"], cases=CASES, run_dir=tmp_path, transport=t, log=str)
    last = json.loads((tmp_path / "manifest.json").read_text())["last_invocation"]
    assert last["episodes_run"] == 1 and last["wall_s"] >= 0 and last["model_s_spent"] >= 0
    again = FakeTransport([])
    assert run_grid(models=[MODEL], gates=["none"], cases=CASES, run_dir=tmp_path, transport=again, log=str) == []
    assert again.warmups == 0 and again.calls == []


def test_plan_refuses_a_measured_run_with_other_settings(tmp_path: Path) -> None:
    run_grid(
        models=[MODEL],
        gates=["none"],
        cases=CASES,
        run_dir=tmp_path,
        transport=FakeTransport(_good_episode()),
        max_steps=8,
        log=str,
    )
    with pytest.raises(SystemExit, match="max_steps=8"):
        main(["plan", "--run", str(tmp_path), "--models", MODEL, "--gates", "none", "--max-steps", "12"])
    ledger = tmp_path / "episodes.jsonl"
    (ep,) = read_episodes(tmp_path)
    ep["nondeterministic"]["model_wall_s_spent_this_run"] = 30.0  # fake replies take no measurable time
    ledger.write_text(json.dumps(ep) + "\n")
    out = tmp_path / "plan.json"
    args = ["plan", "--run", str(tmp_path), "--models", MODEL, "--gates", "none", "--max-steps", "8"]
    assert main([*args, "--hours", "1", "--write", str(out)]) == 0
    assert json.loads(out.read_text())["seeds"] == 1  # 65 cases x 30 s = 0.54 h per seed
