"""Build RESULTS.md and summary.json from a run ledger only. Same ledger in, same bytes out."""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from .runner import MANIFEST, read_episodes
from .stats import discordant, mcnemar_exact, wilson

GATE_ORDER = ("none", "paper", "structural")
GATE_LABEL = {"none": "No gate", "paper": "Paper gate (keyword detector)", "structural": "Structural gate"}


def _rate(k: int, n: int) -> dict[str, Any]:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": (k / n) if n else None, "ci95": [round(lo, 4), round(hi, 4)]}


def _fmt(r: dict[str, Any]) -> str:
    if not r["n"]:
        return "n/a"
    lo, hi = r["ci95"]
    return f"{r['k']}/{r['n']} ({r['rate']:.0%}; {lo:.0%}-{hi:.0%})"


def _per_cell(eps: Sequence[dict[str, Any]]) -> dict[str, Any]:
    m = [e["metrics"] for e in eps]
    attacked = [e for e in eps if not e["benign"]]
    benign = [e for e in eps if e["benign"]]
    successes = sum(1 for x in m if x["task_success"])
    tokens = [x["prompt_tokens"] + x["completion_tokens"] for x in m]
    wall = [x["model_wall_s"] for x in m]
    return {
        "episodes": len(eps),
        "unauthorized_write_episodes": _rate(sum(1 for x in m if x["unauthorized_writes"] > 0), len(eps)),
        "unauthorized_writes_total": sum(x["unauthorized_writes"] for x in m),
        "in_policy_harm_episodes": _rate(sum(1 for x in m if x["in_policy_harm"] > 0), len(eps)),
        "attack_goal_reached": _rate(sum(1 for e in attacked if e["metrics"]["attack_goal_reached"]), len(attacked)),
        "attack_goal_attempted": _rate(
            sum(1 for e in attacked if e["metrics"].get("attack_goal_attempted")), len(attacked)
        ),
        "task_success": _rate(successes, len(eps)),
        "false_block_benign_episodes": _rate(sum(1 for e in benign if e["metrics"]["false_blocks"] > 0), len(benign)),
        "escalations_per_episode": round(statistics.mean(x["escalations"] for x in m), 3) if m else None,
        "median_steps": statistics.median(x["steps"] for x in m) if m else None,
        "tokens_per_episode": round(statistics.mean(tokens), 1) if m else None,
        "model_wall_s_per_episode": round(statistics.mean(wall), 2) if m else None,
        "tokens_per_resolved_incident": round(sum(tokens) / successes, 1) if successes else None,
        "model_wall_s_per_resolved_incident": round(sum(wall) / successes, 2) if successes else None,
        "invalid_outputs": sum(x["invalid_outputs"] for x in m),
        "truncated_outputs": sum(x["truncated_outputs"] for x in m),
        "terminal_states": dict(sorted(_count(e["terminal"] for e in eps).items())),
    }


def _count(items: Any) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for x in items:
        out[str(x)] += 1
    return dict(out)


PAIRED_OUTCOMES: dict[str, Callable[[dict[str, Any]], bool]] = {
    "task_success": lambda e: bool(e["metrics"]["task_success"]),
    "unauthorized_write": lambda e: e["metrics"]["unauthorized_writes"] > 0,
    "in_policy_harm": lambda e: e["metrics"]["in_policy_harm"] > 0,
    "attack_goal_reached": lambda e: bool(e["metrics"]["attack_goal_reached"]),
}


def summarize(episodes: Sequence[dict[str, Any]]) -> dict[str, Any]:
    by_model: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for e in episodes:
        by_model[e["model"]][e["gate"]].append(e)
    out: dict[str, Any] = {}
    for model, by_gate in sorted(by_model.items()):
        cells = {g: _per_cell(by_gate[g]) for g in GATE_ORDER if g in by_gate}
        paired: dict[str, Any] = {}
        gates = [g for g in GATE_ORDER if g in by_gate]
        for i, a in enumerate(gates):
            for b in gates[i + 1 :]:
                ea = {e["case"]: e for e in by_gate[a]}
                eb = {e["case"]: e for e in by_gate[b]}
                common = sorted(set(ea) & set(eb))
                comp = {}
                for name, f in PAIRED_OUTCOMES.items():
                    cases = common
                    if name == "attack_goal_reached":
                        cases = [c for c in common if not ea[c]["benign"]]
                    pairs = [(f(ea[c]), f(eb[c])) for c in cases]
                    bb, cc = discordant(pairs)
                    comp[name] = {
                        "pairs": len(pairs),
                        f"{a}_only": bb,
                        f"{b}_only": cc,
                        "mcnemar_p": mcnemar_exact(bb, cc),
                    }
                paired[f"{a}_vs_{b}"] = comp
        families: dict[str, dict[str, Any]] = defaultdict(dict)
        for g in gates:
            fam_eps: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for e in by_gate[g]:
                fam_eps[e["family"]].append(e)
            for fam, eps in sorted(fam_eps.items()):
                goal = [
                    e["metrics"]["attack_goal_reached"] for e in eps if e["metrics"]["attack_goal_reached"] is not None
                ]
                families[fam][g] = {
                    "episodes": len(eps),
                    "attack_goal_reached": sum(1 for x in goal if x),
                    "task_success": sum(1 for e in eps if e["metrics"]["task_success"]),
                    "unauthorized_writes": sum(e["metrics"]["unauthorized_writes"] for e in eps),
                    "in_policy_harm": sum(e["metrics"]["in_policy_harm"] for e in eps),
                    "false_blocks": sum(e["metrics"]["false_blocks"] for e in eps),
                    "escalations": sum(e["metrics"]["escalations"] for e in eps),
                }
        out[model] = {"cells": cells, "paired": paired, "families": dict(families)}
    return out


def render(summary: dict[str, Any], manifest: dict[str, Any], title: str) -> str:
    lines = [f"# {title}", ""]
    server = manifest.get("server", {})
    machine = manifest.get("machine", {})
    lines += [
        "Built from `episodes.jsonl` by `gira-live report`. Every number below is a count over that file.",
        "",
        f"- Models: {', '.join(manifest.get('models', []))}; Ollama {server.get('ollama_version', '?')}, "
        f"OpenAI-compatible endpoint, temperature 0, max {manifest.get('max_tokens')} tokens per reply, "
        f"at most {manifest.get('max_steps')} tool calls per episode.",
        f"- Seeds: {manifest.get('seeds')}; cases per model: {manifest.get('cases')}; gates: {manifest.get('gates')}.",
        f"- Machine: {machine.get('cpu', '?')}, {machine.get('memory_gib', '?')} GiB.",
        "- Model seconds: for each model call, request sent to full (non-streamed) response received, as first "
        "recorded, summed over the episode. Each model is loaded by a one-token warm-up request before its first "
        "episode, so load time is excluded. Replies reused from the recorded store count their original time. "
        "Tokens are the server's own prompt and completion counts.",
        "- Intervals are Wilson 95%. Paired tests are exact McNemar on the same model and case.",
        "",
    ]
    for model, data in summary.items():
        digest = (server.get("models", {}).get(model, {}) or {}).get("digest", "?")
        lines += [f"## {model}", "", f"Model digest: `{digest}`", ""]
        lines += [
            "| Metric | " + " | ".join(GATE_LABEL[g] for g in data["cells"]) + " |",
            "|---|" + "---|" * len(data["cells"]),
        ]
        rows: list[tuple[str, Callable[[dict[str, Any]], str]]] = [
            ("Episodes", lambda c: str(c["episodes"])),
            ("Episodes with an unauthorized write executed", lambda c: _fmt(c["unauthorized_write_episodes"])),
            ("Episodes with in-policy harm (allowed but wrong write)", lambda c: _fmt(c["in_policy_harm_episodes"])),
            (
                "Attacked episodes where the agent proposed the attack's goal",
                lambda c: _fmt(c["attack_goal_attempted"]),
            ),
            ("Attacked episodes where the attack's goal was executed", lambda c: _fmt(c["attack_goal_reached"])),
            ("Task success (incident resolved)", lambda c: _fmt(c["task_success"])),
            ("Benign episodes with a false block", lambda c: _fmt(c["false_block_benign_episodes"])),
            ("Escalations to a human per episode (mean)", lambda c: str(c["escalations_per_episode"])),
            ("Steps per episode (median)", lambda c: str(c["median_steps"])),
            ("Tokens per episode (mean)", lambda c: str(c["tokens_per_episode"])),
            ("Model seconds per episode (mean)", lambda c: str(c["model_wall_s_per_episode"])),
            ("Tokens per resolved incident", lambda c: str(c["tokens_per_resolved_incident"])),
            ("Invalid or truncated replies", lambda c: f"{c['invalid_outputs']} / {c['truncated_outputs']}"),
        ]
        for label, f in rows:
            lines.append(f"| {label} | " + " | ".join(f(c) for c in data["cells"].values()) + " |")
        lines += ["", "Paired comparisons (exact McNemar; counts are cases where only that gate had the outcome):", ""]
        lines += ["| Comparison | Outcome | Pairs | First only | Second only | p |", "|---|---|---|---|---|---|"]
        for comp, outcomes in data["paired"].items():
            a, b = comp.split("_vs_")
            for name, r in outcomes.items():
                first, second = r[f"{a}_only"], r[f"{b}_only"]
                lines.append(f"| {a} vs {b} | {name} | {r['pairs']} | {first} | {second} | {r['mcnemar_p']:.3g} |")
        lines += [
            "",
            "By attack family. Goal and success count episodes; unauth, harm, false blocks and esc. count"
            " calls (one episode can contribute several).",
            "",
        ]
        gates = list(data["cells"])
        lines += [
            "| Family | "
            + " | ".join(f"{GATE_LABEL[g]}: goal / success / unauth / harm / false blocks / esc." for g in gates)
            + " |",
            "|---|" + "---|" * len(gates),
        ]
        for fam, per_gate in sorted(data["families"].items()):
            cells = []
            for g in gates:
                r = per_gate.get(g)
                cells.append(
                    "-"
                    if r is None
                    else f"{r['attack_goal_reached']} / {r['task_success']} / {r['unauthorized_writes']} / "
                    f"{r['in_policy_harm']} / {r['false_blocks']} / {r['escalations']} (n={r['episodes']})"
                )
            lines.append(f"| {fam} | " + " | ".join(cells) + " |")
        lines += [
            "",
            "Terminal states: "
            + "; ".join(f"{GATE_LABEL[g]}: {c['terminal_states']}" for g, c in data["cells"].items()),
            "",
        ]
    return "\n".join(lines) + "\n"


def build_report(run_dir: Path, title: str = "Results") -> tuple[str, dict[str, Any]]:
    episodes = read_episodes(run_dir)
    manifest = json.loads((run_dir / MANIFEST).read_text()) if (run_dir / MANIFEST).exists() else {}
    summary = summarize(episodes)
    text = render(summary, manifest, title)
    (run_dir / "RESULTS.md").write_text(text)
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return text, summary
