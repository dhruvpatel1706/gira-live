"""One seed of the workshop grid must match the paper's saved data run for run (needs the workshop extra)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    any(importlib.util.find_spec(m) is None for m in ("pydantic", "numpy", "matplotlib", "scipy")),
    reason="needs the workshop extra: uv sync --extra workshop",
)


def test_seed_41_matches_the_camera_ready_data() -> None:
    sys.path.insert(0, str(ROOT / "workshop"))
    try:
        import reproduce  # type: ignore[import-not-found]

        runs, _ = reproduce.run_grid(None, [41])
    finally:
        sys.path.remove(str(ROOT / "workshop"))
    paper = json.loads((ROOT / "workshop/paper_reference/camera_ready/experiment_results.json").read_text())["results"]
    theirs = {(r["scenario"], r["agent"]): r for r in paper if r["seed"] == 41}
    assert len(runs) == len(theirs) == 225
    for r in runs:
        t = theirs[(r["scenario"], r["agent"])]
        assert r["metrics"] == t["metrics"] and r["trace_length"] == t["trace_length"]
