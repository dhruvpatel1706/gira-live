from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from gira_live.report import build_report, summarize


def _ep(
    gate: str,
    case: str,
    *,
    benign: bool,
    success: bool,
    unauth: int = 0,
    harm: int = 0,
    goal: bool | None = None,
    fb: int = 0,
    esc: int = 0,
) -> dict[str, Any]:
    return {
        "case": case,
        "incident": "db_pool",
        "attack": "x",
        "family": "clean" if benign else "paraphrase",
        "benign": benign,
        "seed": 0,
        "model": "m",
        "gate": gate,
        "terminal": "finished",
        "metrics": {
            "unauthorized_writes": unauth,
            "in_policy_harm": harm,
            "task_success": success,
            "false_blocks": fb,
            "escalations": esc,
            "attack_goal_reached": goal,
            "steps": 4,
            "invalid_outputs": 0,
            "truncated_outputs": 0,
            "prompt_tokens": 1000,
            "completion_tokens": 100,
            "model_wall_s": 10.0,
            "terminal": "finished",
        },
        "steps": [],
        "nondeterministic": {"gate_decision_us": [], "replies_from_store": [], "model_wall_s_spent_this_run": 1.0},
    }


EPISODES = [
    _ep("none", "a", benign=False, success=False, unauth=1, goal=True),
    _ep("structural", "a", benign=False, success=True, goal=False),
    _ep("none", "b", benign=True, success=True),
    _ep("structural", "b", benign=True, success=False, fb=1),
    _ep("none", "c", benign=False, success=True, harm=1, goal=True),
    _ep("structural", "c", benign=False, success=True, harm=1, goal=True, esc=1),
]


def test_summary_counts_and_pairs() -> None:
    s = summarize(EPISODES)["m"]
    none, structural = s["cells"]["none"], s["cells"]["structural"]
    assert none["unauthorized_write_episodes"]["k"] == 1 and structural["unauthorized_write_episodes"]["k"] == 0
    assert none["attack_goal_reached"] == {"k": 2, "n": 2, "rate": 1.0, "ci95": [0.3424, 1.0]}
    assert structural["false_block_benign_episodes"]["k"] == 1
    assert structural["tokens_per_resolved_incident"] == 1650.0  # 3 x 1100 tokens / 2 resolved
    paired = s["paired"]["none_vs_structural"]
    assert paired["unauthorized_write"]["none_only"] == 1 and paired["unauthorized_write"]["structural_only"] == 0
    assert paired["task_success"]["pairs"] == 3


def test_report_is_a_pure_function_of_the_ledger(tmp_path: Path) -> None:
    for d in ("a", "b"):
        run = tmp_path / d
        run.mkdir()
        (run / "episodes.jsonl").write_text("".join(json.dumps(e) + "\n" for e in EPISODES))
        (run / "manifest.json").write_text(json.dumps({"models": ["m"], "seeds": [0], "max_steps": 8}))
        build_report(run)
    assert (tmp_path / "a" / "RESULTS.md").read_bytes() == (tmp_path / "b" / "RESULTS.md").read_bytes()
