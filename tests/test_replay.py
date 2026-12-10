"""Recorded runs replay from recorded model replies only (network blocked) and match the ledger."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from gira_live.cli import main

ROOT = Path(__file__).resolve().parents[1]
RECORDED = [p for p in (ROOT / "results" / "smoke",) if (p / "episodes.jsonl").exists()]


@pytest.mark.parametrize("run", RECORDED, ids=[p.name for p in RECORDED])
def test_recorded_run_replays_identically(run: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    copy = tmp_path / run.name
    shutil.copytree(run, copy)
    assert main(["replay", "--run", str(copy), "--title", "Smoke run"]) == 0
    out = capsys.readouterr().out
    assert "differing from the ledger: 0" in out
    assert "RESULTS.md byte-identical after rebuild: True" in out
