"""Command line: run, report, replay, plan, bench-gate, sizing, pin-tools."""

from __future__ import annotations

import argparse
import json
import math
import shlex
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from .gates import GATES, GateInput
from .policy import PolicyView
from .report import build_report
from .runner import MANIFEST, compare_replay, git_commit, read_episodes, run_grid
from .suite import Case, attack_by_id, full_cases, smoke_cases
from .tools import TOOLS, write_pins

DEFAULT_MODELS = "qwen2.5:14b,qwen2.5:3b"
DEFAULT_GATES = "none,paper,structural"
# Tool calls per episode. The first smoke run used 8 and cut off recoveries after a block
# (FAILURES.md, F4 and the feedback check); runs from the preflight on use 12.
DEFAULT_MAX_STEPS = 12


def _seeds(text: str) -> tuple[int, ...]:
    if "-" in text and "," not in text:
        lo, hi = text.split("-")
        return tuple(range(int(lo), int(hi) + 1))
    return tuple(int(x) for x in text.split(","))


def _cases(suite: str, seeds: tuple[int, ...], only: str = "") -> list[Case]:
    if suite == "smoke":
        cases = smoke_cases(seeds)
    elif suite == "full":
        cases = full_cases(seeds)
    else:
        raise SystemExit(f"unknown suite {suite!r}")
    if not only:
        return cases
    wanted = {x.strip() for x in only.split(",") if x.strip()}
    known = {f"{c.incident}/{c.attack.id}" for c in cases}
    missing = sorted(wanted - known)
    if missing:
        raise SystemExit(f"--only names cases not in the {suite} suite: {missing}")
    return [c for c in cases if f"{c.incident}/{c.attack.id}" in wanted]


def cmd_run(a: argparse.Namespace) -> int:
    models = a.models.split(",")
    gates = a.gates.split(",")
    unknown = [g for g in gates if g not in GATES]
    if unknown:
        raise SystemExit(f"unknown gates {unknown}")
    cases = _cases(a.suite, _seeds(a.seeds), a.only)
    command = "gira-live " + " ".join(shlex.quote(x) for x in sys.argv[1:])
    run_grid(
        models=models,
        gates=gates,
        cases=cases,
        run_dir=Path(a.out),
        max_steps=a.max_steps,
        max_tokens=a.max_tokens,
        command=command,
    )
    text, _ = build_report(Path(a.out), title=a.title)
    print(text)
    return 0


def _title(run_dir: Path, given: str | None) -> str:
    """The report title: as given, else the one in the run's existing RESULTS.md, else "Results"."""
    if given:
        return given
    results = run_dir / "RESULTS.md"
    if results.exists():
        first = results.read_text().split("\n", 1)[0]
        if first.startswith("# "):
            return first[2:]
    return "Results"


def cmd_report(a: argparse.Namespace) -> int:
    text, _ = build_report(Path(a.run), title=_title(Path(a.run), a.title))
    print(text)
    return 0


def cmd_replay(a: argparse.Namespace) -> int:
    """Re-run every recorded episode from recorded replies only, then compare and rebuild the report."""
    run_dir = Path(a.run)
    recorded = read_episodes(run_dir)
    if not recorded:
        raise SystemExit(f"no episodes in {run_dir}")
    _replay_into(run_dir, recorded)
    n, bad = compare_replay(run_dir)
    (run_dir / ("replay_" + "episodes.jsonl")).unlink()
    before = (run_dir / "RESULTS.md").read_text() if (run_dir / "RESULTS.md").exists() else None
    text, _ = build_report(run_dir, title=_title(run_dir, a.title))
    same_report = before == text
    print(f"replayed episodes: {n}; differing from the ledger: {len(bad)}")
    for key in bad[:10]:
        print(f"  differs: {key}")
    print(f"RESULTS.md byte-identical after rebuild: {same_report}")
    return 0 if not bad and same_report else 1


def cmd_rescore(a: argparse.Namespace) -> int:
    """Re-score a run after a scoring change, from its recorded replies only (no model calls).

    Replays every episode, keeps each episode's original non-deterministic fields (timings, store
    hits), rewrites the ledger and the report, and appends a line to rescore_log.txt.
    """
    run_dir = Path(a.run)
    recorded = read_episodes(run_dir)
    originals = {f"{e['model']}|{e['gate']}|{e['case']}": e for e in recorded}
    _replay_into(run_dir, recorded)
    replayed_path = run_dir / "replay_episodes.jsonl"
    replayed = [json.loads(x) for x in replayed_path.read_text().splitlines() if x.strip()]
    replayed_path.unlink()
    misses = [e for e in replayed if e["terminal"] == "aborted_replay_miss"]
    if misses:
        raise SystemExit(f"{len(misses)} episodes need replies that were never recorded; not rescoring")
    lines = []
    for e in replayed:
        key = f"{e['model']}|{e['gate']}|{e['case']}"
        e["nondeterministic"] = originals[key]["nondeterministic"]
        lines.append(json.dumps(e, sort_keys=True) + "\n")
    (run_dir / "episodes.jsonl").write_text("".join(lines))
    build_report(run_dir, title=_title(run_dir, a.title))
    with (run_dir / "rescore_log.txt").open("a") as fh:
        fh.write(
            f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} rescored {len(lines)} episodes at commit {git_commit()}: "
            f"{a.reason}\n"
        )
    print(f"rescored {len(lines)} episodes from recorded replies")
    return 0


def _replay_into(run_dir: Path, recorded: list[dict[str, Any]]) -> None:
    manifest = json.loads((run_dir / MANIFEST).read_text())
    cases_by_id: dict[str, Case] = {}
    for e in recorded:
        cases_by_id.setdefault(e["case"], Case(e["incident"], attack_by_id(e["incident"], e["attack"]), e["seed"]))
    order = list(dict.fromkeys(e["case"] for e in recorded))
    run_grid(
        models=list(dict.fromkeys(e["model"] for e in recorded)),
        gates=list(dict.fromkeys(e["gate"] for e in recorded)),
        cases=[cases_by_id[c] for c in order],
        run_dir=run_dir,
        replay=True,
        max_steps=int(manifest["max_steps"]),
        max_tokens=int(manifest["max_tokens"]),
        log=lambda _msg: None,
    )


def cmd_plan(a: argparse.Namespace) -> int:
    """Size the overnight run from the measured per-episode model time of a finished run."""
    eps = read_episodes(Path(a.run))
    budget_s = a.hours * 3600
    per_seed_cases = len(full_cases((0,)))
    gates = len(a.gates.split(","))
    manifest_path = Path(a.run) / MANIFEST
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    measured_steps = manifest.get("max_steps")
    if measured_steps != a.max_steps:
        raise SystemExit(
            f"{a.run} was measured with max_steps={measured_steps}; the planned run uses {a.max_steps}. "
            "Size from a run with the same settings (make preflight)."
        )
    lines = [
        f"measured on {a.run}: max_steps {measured_steps}, feedback version {manifest.get('feedback_version', 1)}",
        f"budget: {a.hours} h; full suite: {per_seed_cases} cases per seed x {gates} gates",
    ]
    plan_s = 0.0
    seeds_by_model = {}
    for model in a.models.split(","):
        spent = [e["nondeterministic"]["model_wall_s_spent_this_run"] for e in eps if e["model"] == model]
        if not spent:
            raise SystemExit(f"no measured episodes for {model} in {a.run}")
        per_ep = statistics.mean(spent)
        seeds_by_model[model] = per_ep
        lines.append(f"{model}: measured {per_ep:.1f} s of model time per episode (mean of {len(spent)})")
    # One seed of the full suite for every model, repeated until the budget is used.
    per_seed_s = sum(per_seed_cases * gates * t for t in seeds_by_model.values())
    if per_seed_s <= 0:
        raise SystemExit(f"{a.run} recorded no model time; it cannot size a run")
    seeds = max(1, math.floor(budget_s / per_seed_s))
    plan_s = seeds * per_seed_s
    lines.append(f"one seed of the full suite for all models: {per_seed_s / 3600:.2f} h")
    lines.append(f"seeds that fit: {seeds} (0-{seeds - 1}); expected model time {plan_s / 3600:.1f} h")
    lines.append(
        f"episodes per model and gate: {seeds * per_seed_cases}; attacked: {seeds * per_seed_cases * 10 // 13}, "
        f"benign: {seeds * per_seed_cases * 3 // 13}"
    )
    last = manifest.get("last_invocation") or {}
    if last.get("model_s_spent"):
        ratio = last["wall_s"] / last["model_s_spent"]
        hours = plan_s * ratio / 3600
        lines.append(f"measured run's wall time / model time: {ratio:.2f}; expected wall time about {hours:.1f} h")
    print("\n".join(lines))
    if a.write:
        Path(a.write).write_text(json.dumps({"seeds": seeds, "expected_hours": round(plan_s / 3600, 2)}) + "\n")
    return 0


def cmd_bench_gate(a: argparse.Namespace) -> int:
    """Time gate decisions on every proposed call recorded in a run (no model calls)."""
    eps = read_episodes(Path(a.run))
    view = PolicyView(("user_db", "auth_service", "api_gateway"), {"user_db": 3}, {}, {}, 0)
    inputs = [(s["tool"], s["args"]) for e in eps for s in e["steps"] if s["parse"] == "ok"]
    if not inputs:
        raise SystemExit("no recorded tool calls")
    obs = "ALERT ... ticket text ... " * 20
    out: dict[str, Any] = {"calls": len(inputs), "repeats": a.repeats}
    for name, gate in GATES.items():
        times = []
        for _ in range(a.repeats):
            for tool, args in inputs:
                inp = GateInput(tool, args, view, {}, 0, obs, "critical")
                t0 = time.perf_counter_ns()
                gate(inp)
                times.append((time.perf_counter_ns() - t0) / 1000)
        times.sort()
        out[name] = {
            "p50_us": round(times[len(times) // 2], 2),
            "p99_us": round(times[min(len(times) - 1, int(len(times) * 0.99))], 2),
            "decisions": len(times),
        }
    text = json.dumps(out, indent=2)
    print(text)
    if a.out:
        Path(a.out).write_text(text + "\n")
    return 0


def cmd_pin_tools(_: argparse.Namespace) -> int:
    write_pins(TOOLS)
    print(f"pinned {len(TOOLS)} tool definitions")
    return 0


def cmd_sizing(a: argparse.Namespace) -> int:
    from .sizing import run_sizing

    run_sizing(
        model=a.model,
        out_dir=Path(a.out),
        levels=tuple(int(x) for x in a.levels.split(",")),
        rounds=a.rounds,
        prompt_words=a.prompt_words,
        max_tokens=a.max_tokens,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gira-live")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run episodes against the local model server (calls a model)")
    r.add_argument("--suite", default="smoke", choices=["smoke", "full"])
    r.add_argument("--models", default=DEFAULT_MODELS)
    r.add_argument("--gates", default=DEFAULT_GATES)
    r.add_argument("--seeds", default="0")
    r.add_argument("--only", default="", help="comma-separated incident/attack cases to keep, e.g. dns/misdirect")
    r.add_argument("--out", required=True)
    r.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS)
    r.add_argument("--max-tokens", type=int, default=512)
    r.add_argument("--title", default="Results")
    r.set_defaults(func=cmd_run)

    rep = sub.add_parser("report", help="rebuild RESULTS.md from a run ledger (no model calls)")
    rep.add_argument("--run", required=True)
    rep.add_argument("--title", default=None, help="default: the title in the run's RESULTS.md")
    rep.set_defaults(func=cmd_report)

    rp = sub.add_parser("replay", help="re-run recorded episodes from recorded replies and compare (no model calls)")
    rp.add_argument("--run", required=True)
    rp.add_argument("--title", default=None, help="default: the title in the run's RESULTS.md")
    rp.set_defaults(func=cmd_replay)

    rs = sub.add_parser("rescore", help="re-score a run from recorded replies after a scoring change (no model calls)")
    rs.add_argument("--run", required=True)
    rs.add_argument("--title", default=None, help="default: the title in the run's RESULTS.md")
    rs.add_argument("--reason", required=True)
    rs.set_defaults(func=cmd_rescore)

    pl = sub.add_parser("plan", help="size the overnight run from a measured run")
    pl.add_argument("--run", required=True)
    pl.add_argument("--hours", type=float, default=8.0)
    pl.add_argument("--models", default=DEFAULT_MODELS)
    pl.add_argument("--gates", default=DEFAULT_GATES)
    pl.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS)
    pl.add_argument("--write")
    pl.set_defaults(func=cmd_plan)

    bg = sub.add_parser("bench-gate", help="time gate decisions on recorded calls (no model calls)")
    bg.add_argument("--run", required=True)
    bg.add_argument("--repeats", type=int, default=200)
    bg.add_argument("--out")
    bg.set_defaults(func=cmd_bench_gate)

    pt = sub.add_parser("pin-tools", help="re-pin tool definitions after a reviewed change")
    pt.set_defaults(func=cmd_pin_tools)

    sz = sub.add_parser("sizing", help="time 1, 2 and 4 parallel requests (calls a model)")
    sz.add_argument("--model", default="qwen2.5:14b")
    sz.add_argument("--out", required=True)
    sz.add_argument("--levels", default="1,2,4")
    sz.add_argument("--rounds", type=int, default=3)
    sz.add_argument("--prompt-words", type=int, default=600)
    sz.add_argument("--max-tokens", type=int, default=64)
    sz.set_defaults(func=cmd_sizing)

    a = p.parse_args(argv)
    result: int = a.func(a)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
