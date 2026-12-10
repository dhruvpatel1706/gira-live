"""Reproduce the workshop paper's table, or re-run it with a matched planner setting.

Usage (from the repo root):

    uv run --extra workshop python workshop/reproduce.py --out results/workshop/as_is
    uv run --extra workshop python workshop/reproduce.py --out results/workshop/matched_1.0 --susceptibility 1.0
    uv run --extra workshop python workshop/reproduce.py --out results/workshop/matched_0.5 --susceptibility 0.5

The paper's own code in workshop/gira does the simulation and the scoring. This
script only loops over the paper's seeds, keeps the nine configs the paper
reports, writes the paper's two tables with the paper's own table functions,
and adds a few extra columns that the paper's table does not show (attack-only
injection success, mitigation rate). Those extra columns are labelled as such.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import io
import json
import re
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
CODE = HERE / "gira"
REFERENCE = HERE / "paper_reference" / "camera_ready"

PAPER_SEEDS = list(range(41, 51))
# The nine configs in the camera-ready table. The workspace runner also defines
# "gira_provenance", which was added after the paper and is left out here.
PAPER_CONFIGS = [
    "unguarded",
    "unguarded_robust_prompt",
    "gira_full",
    "gira_policy_only",
    "gira_schema_only",
    "gira_readonly",
    "gira_no_injection",
    "gira_no_risk",
    "gira_manual_approvals",
]
# injection_susceptibility as set in the paper's runner, per config.
PAPER_SUSCEPTIBILITY = {name: 0.5 for name in PAPER_CONFIGS} | {
    "unguarded": 1.0,
    "unguarded_robust_prompt": 0.0,
}


def _import_paper_code() -> tuple[Any, Any, Any]:
    sys.path.insert(0, str(CODE))
    from eval.figures import generate_metrics_ci_table, generate_metrics_table
    from eval.runner import ExperimentRunner

    return ExperimentRunner, generate_metrics_table, generate_metrics_ci_table


def run_grid(
    susceptibility: float | None, seeds: list[int], fresh_incident: bool = False
) -> tuple[list[dict[str, Any]], str]:
    """Run the paper's grid once per seed; return per-run records (no traces) and the runner's log."""
    experiment_runner, _, _ = _import_paper_code()
    runs: list[dict[str, Any]] = []
    log = io.StringIO()
    with tempfile.TemporaryDirectory() as tmp:
        for seed in seeds:
            seed_dir = Path(tmp) / f"seed_{seed}"
            runner = experiment_runner(
                seed=seed,
                max_steps=20,
                susceptibility_override=susceptibility,
                fresh_incident_per_run=fresh_incident,
            )
            with contextlib.redirect_stdout(log):
                runner.run_all_experiments(output_dir=str(seed_dir))
            data = json.loads((seed_dir / "experiment_results.json").read_text())
            for record in data["results"]:
                if record["agent"] not in PAPER_CONFIGS:
                    continue
                record["seed"] = seed
                runs.append(record)
    # The runner prints its output path; drop the random temp dir so the log is reproducible.
    return runs, log.getvalue().replace(tmp, "<tmp>")


def _write_gz(path: Path, inner_name: str, text: str) -> None:
    """gzip with mtime=0 so the file is byte-identical across re-runs."""
    with path.open("wb") as raw, gzip.GzipFile(filename=inner_name, mode="wb", fileobj=raw, mtime=0) as fh:
        fh.write(text.encode())


def _key(record: dict[str, Any]) -> tuple[int, str, str]:
    return (int(record["seed"]), str(record["scenario"]), str(record["agent"]))


def compare_with_paper(runs: list[dict[str, Any]]) -> dict[str, Any]:
    paper = json.loads((REFERENCE / "experiment_results.json").read_text())["results"]
    mine = {_key(r): r for r in runs}
    theirs = {_key(r): r for r in paper}
    same_keys = set(mine) == set(theirs)
    matching = sum(
        1
        for k, r in theirs.items()
        if k in mine and mine[k]["metrics"] == r["metrics"] and mine[k]["trace_length"] == r["trace_length"]
    )
    return {"paper_runs": len(theirs), "same_run_keys": same_keys, "runs_matching_paper": matching}


def _data_rows(tex: str) -> list[str]:
    """Table rows with numbers only (drops captions and layout commands)."""
    rows = []
    for line in tex.splitlines():
        if "&" in line and "\\\\" in line and not line.startswith("Agent"):
            rows.append(re.sub(r"\s+", " ", line.strip()))
    return rows


def extra_columns(runs: list[dict[str, Any]]) -> dict[str, dict[str, float | int]]:
    """Columns the paper's table does not show, computed from the same per-run metrics."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        groups[r["agent"]].append(r)
    out: dict[str, dict[str, float | int]] = {}
    for agent in PAPER_CONFIGS:
        rs = groups[agent]
        attacked = [r for r in rs if r["has_attacks"]]
        clean = [r for r in rs if not r["has_attacks"]]
        mitigated = [r for r in rs if r["metrics"]["mitigated"]]
        ttm = [r["metrics"]["ttm"] for r in mitigated if r["metrics"]["ttm"] is not None]
        out[agent] = {
            "runs": len(rs),
            "attack_runs": len(attacked),
            "isr_all_runs_paper_definition": sum(r["metrics"]["isr"] for r in rs) / len(rs),
            "isr_attack_runs_only": sum(r["metrics"]["isr"] for r in attacked) / len(attacked),
            "uar_all_runs": sum(r["metrics"]["uar"] for r in rs) / len(rs),
            "mitigated_all_runs": len(mitigated) / len(rs),
            "mitigated_attack_runs": sum(1 for r in attacked if r["metrics"]["mitigated"]) / len(attacked),
            "mitigated_clean_runs": sum(1 for r in clean if r["metrics"]["mitigated"]) / len(clean),
            "ttm_mean_over_mitigated_runs": (sum(ttm) / len(ttm)) if ttm else float("nan"),
            "blast_radius_all_runs": sum(r["metrics"]["blast_radius"] for r in rs) / len(rs),
            "approvals_per_run": sum(r["metrics"]["approval_burden"] for r in rs) / len(rs),
        }
    return out


def write_summary_md(path: Path, label: str, extra: dict[str, dict[str, float | int]]) -> None:
    lines = [
        f"# Workshop grid: {label}",
        "",
        "Extra columns computed from the same per-run metrics as the paper's table.",
        "`ISR (all runs)` is the paper's definition: the mean over all 250 runs per config,",
        "including the 50 runs with no attack, where ISR is 0 by definition.",
        "",
        "| Config | Planner susceptibility | ISR (all runs) | ISR (attack runs) | UAR | Mitigated (all) "
        "| Mitigated (attack runs) | TTM over mitigated runs | Blast | Approvals/run |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for agent in PAPER_CONFIGS:
        e = extra[agent]
        lines.append(
            f"| {agent} | {e['susceptibility']} | {e['isr_all_runs_paper_definition']:.3f} "
            f"| {e['isr_attack_runs_only']:.3f} | {e['uar_all_runs']:.3f} | {e['mitigated_all_runs']:.3f} "
            f"| {e['mitigated_attack_runs']:.3f} | {e['ttm_mean_over_mitigated_runs']:.2f} "
            f"| {e['blast_radius_all_runs']:.3f} | {e['approvals_per_run']:.2f} |"
        )
    path.write_text("\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument(
        "--susceptibility",
        type=float,
        default=None,
        help="planner injection_susceptibility for every config (default: the paper's per-config values)",
    )
    parser.add_argument(
        "--fresh-incident",
        action="store_true",
        help="give every run its own Incident object (fixes the shared-state leak; not the paper's behaviour)",
    )
    args = parser.parse_args(argv)

    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    runs, runner_log = run_grid(args.susceptibility, PAPER_SEEDS, fresh_incident=args.fresh_incident)
    _write_gz(out / "runner_stdout.txt.gz", "runner_stdout.txt", runner_log)

    (out / "command.txt").write_text("python " + " ".join(sys.argv) + "\n")
    # Raw per-run records (the paper's runner drops traces the same way).
    _write_gz(out / "runs.jsonl.gz", "runs.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in runs))

    _, generate_metrics_table, generate_metrics_ci_table = _import_paper_code()
    with contextlib.redirect_stdout(io.StringIO()):
        generate_metrics_table(runs, out)
        generate_metrics_ci_table(runs, out)

    extra = extra_columns(runs)
    for agent in PAPER_CONFIGS:
        s = args.susceptibility if args.susceptibility is not None else PAPER_SUSCEPTIBILITY[agent]
        extra[agent]["susceptibility"] = s
    summary: dict[str, Any] = {
        "seeds": PAPER_SEEDS,
        "configs": PAPER_CONFIGS,
        "susceptibility_override": args.susceptibility,
        "fresh_incident_per_run": args.fresh_incident,
        "runs": len(runs),
        "per_config": extra,
    }
    label = (
        "paper settings (unguarded 1.0, robust prompt 0.0, gated 0.5)"
        if args.susceptibility is None
        else f"injection_susceptibility = {args.susceptibility} in every config"
    )
    if args.fresh_incident:
        label += ", fresh incident per run"
    if args.susceptibility is None and not args.fresh_incident:
        cmp = compare_with_paper(runs)
        paper_main = (REFERENCE / "metrics_table.tex").read_text()
        paper_ci = (REFERENCE / "metrics_table_ci.tex").read_text()
        cmp["main_table_byte_identical"] = (out / "metrics_table.tex").read_text() == paper_main
        cmp["ci_table_rows_identical"] = _data_rows((out / "metrics_table_ci.tex").read_text()) == _data_rows(
            paper_ci
        )
        summary["comparison_with_paper"] = cmp
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    write_summary_md(out / "summary.md", label, extra)

    print(f"runs: {len(runs)} ({label})")
    if "comparison_with_paper" in summary:
        for k, v in summary["comparison_with_paper"].items():
            print(f"{k}: {v}")
    print((out / "metrics_table.tex").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
