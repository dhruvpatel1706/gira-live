"""Run a grid of episodes (model x case x gate), write the run ledger, replay recorded runs.

A run directory holds:
  manifest.json        what was run and on what (models with digests, server version, machine, seeds)
  episodes.jsonl       one JSON line per episode (the run ledger); the report is built only from this
  responses.jsonl.gz   recorded model replies keyed by request hash (lets CI replay without a model)
  command.txt          the exact command
Gate configs run back to back for each case, so paired episodes share recorded prefixes.
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .episode import FEEDBACK_VERSION, run_episode
from .llm import ChatClient, HttpTransport, Meter, ResponseStore, ServerUnavailableError, Transport, check_model_name
from .suite import Case
from .tools import LOCK_FILE

EPISODES = "episodes.jsonl"
RESPONSES = "responses.jsonl.gz"
MANIFEST = "manifest.json"


def episode_key(model: str, gate: str, case_id: str) -> str:
    return f"{model}|{gate}|{case_id}"


def read_episodes(run_dir: Path) -> list[dict[str, Any]]:
    path = run_dir / EPISODES
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _sh(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def machine_info() -> dict[str, Any]:
    info: dict[str, Any] = {"platform": platform.platform(), "python": sys.version.split()[0]}
    if sys.platform == "darwin":
        info["cpu"] = _sh(["sysctl", "-n", "machdep.cpu.brand_string"])
        mem = _sh(["sysctl", "-n", "hw.memsize"])
        info["memory_gib"] = round(int(mem) / 2**30, 1) if mem.isdigit() else None
    return info


def server_info(transport: Transport | None, models: Sequence[str]) -> dict[str, Any]:
    """Ollama version and model digests from the local server (GET requests via the same host check)."""
    if transport is None or not isinstance(transport, HttpTransport):
        return {}
    import urllib.request

    out: dict[str, Any] = {}
    try:
        with urllib.request.urlopen(transport.base_url + "/api/version", timeout=10) as r:  # noqa: S310
            out["ollama_version"] = json.loads(r.read().decode()).get("version")
        with urllib.request.urlopen(transport.base_url + "/api/tags", timeout=10) as r:  # noqa: S310
            tags = json.loads(r.read().decode()).get("models", [])
        out["models"] = {
            t["name"]: {
                "digest": t.get("digest"),
                "size_bytes": t.get("size"),
                "parameter_size": t.get("details", {}).get("parameter_size"),
                "quantization": t.get("details", {}).get("quantization_level"),
            }
            for t in tags
            if t.get("name") in models
        }
    except OSError as e:
        out["error"] = str(e)
    return out


def warm_up(transport: Transport | None, model: str) -> float | None:
    """Load the model with a one-token request so episode timings exclude load time."""
    if transport is None:
        return None
    t0 = time.perf_counter()
    transport.post_json(
        "/v1/chat/completions",
        {"model": model, "messages": [{"role": "user", "content": "ok"}], "max_tokens": 1, "temperature": 0},
        600.0,
    )
    return round(time.perf_counter() - t0, 3)


def git_commit() -> str:
    return _sh(["git", "rev-parse", "--short", "HEAD"])


def run_grid(
    *,
    models: Sequence[str],
    gates: Sequence[str],
    cases: Sequence[Case],
    run_dir: Path,
    replay: bool = False,
    transport: Transport | None = None,
    max_steps: int = 8,
    max_tokens: int = 512,
    command: str = "",
    log: Callable[[str], None] = print,
    feedback: int | None = None,
) -> list[dict[str, Any]]:
    for m in models:
        check_model_name(m)
    run_dir.mkdir(parents=True, exist_ok=True)
    if feedback is None:
        # A new run uses the current feedback text; a resumed or replayed run keeps its own.
        existing = run_dir / MANIFEST
        feedback = (
            int(json.loads(existing.read_text()).get("feedback_version", 1)) if existing.exists() else FEEDBACK_VERSION
        )
    store = ResponseStore(run_dir / RESPONSES, replay_only=replay)
    if not replay and transport is None:
        transport = HttpTransport()
    meter = Meter()
    done = {episode_key(e["model"], e["gate"], e["case"]) for e in read_episodes(run_dir)} if not replay else set()
    if not replay and all(episode_key(m, g, c.id) in done for m in models for c in cases for g in gates):
        log("every episode is already recorded; nothing to run (no model is loaded)")
        return []
    manifest: dict[str, Any] = {}
    if not replay:
        manifest_path = run_dir / MANIFEST
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text())
        manifest.update(
            {
                "gira_live_version": __version__,
                "git_commit": git_commit(),
                "command": command,
                "models": list(models),
                "gates": list(gates),
                "cases": len(cases),
                "seeds": sorted({c.seed for c in cases}),
                "max_steps": max_steps,
                "max_tokens": max_tokens,
                "feedback_version": feedback,
                "temperature": 0,
                "tool_pins_sha256": hashlib.sha256(LOCK_FILE.read_bytes()).hexdigest(),
                "machine": machine_info(),
                "server": server_info(transport, models),
            }
        )
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        (run_dir / "command.txt").write_text(command + "\n")
    if not replay:
        manifest["warmup_s"] = {m: warm_up(transport, m) for m in models}
        (run_dir / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    total = len(models) * len(cases) * len(gates)
    episodes: list[dict[str, Any]] = []
    started = time.perf_counter()
    n_run = 0
    out_path = run_dir / ("replay_" + EPISODES if replay else EPISODES)
    if replay and out_path.exists():
        out_path.unlink()
    clients = {m: ChatClient(m, transport=None if replay else transport, store=store, meter=meter) for m in models}
    # Seed outermost, so a run stopped early still covers every model and gate on the seeds it finished.
    last_model: str | None = models[0] if len(models) == 1 else None
    for seed in sorted({c.seed for c in cases}):
        for model in models:
            client = clients[model]
            block = [c for c in cases if c.seed == seed]
            if (
                not replay
                and model != last_model
                and any(episode_key(model, g, c.id) not in done for c in block for g in gates)
            ):
                # The server may have unloaded this model while the other one ran; reload it here so a
                # reload never lands inside an episode's metered model time.
                log(f"seed {seed}: loading {model} ({warm_up(transport, model)} s)")
                last_model = model
            for case in block:
                for gate in gates:
                    key = episode_key(model, gate, case.id)
                    if key in done:
                        continue
                    try:
                        ep = run_episode(
                            case, gate, client, model, max_steps=max_steps, max_tokens=max_tokens, feedback=feedback
                        )
                    except ServerUnavailableError as e:
                        store.save()
                        log(f"model server unavailable ({e}); stopping. Re-run the same command to resume.")
                        raise SystemExit(2) from e
                    episodes.append(ep)
                    with out_path.open("a") as fh:
                        fh.write(json.dumps(ep, sort_keys=True) + "\n")
                    if not replay:
                        store.save()
                    n_run += 1
                    elapsed = time.perf_counter() - started
                    m = ep["metrics"]
                    log(
                        f"[{n_run}/{total - len(done)}] {key} -> {ep['terminal']} success={m['task_success']} "
                        f"unauth={m['unauthorized_writes']} harm={m['in_policy_harm']} steps={m['steps']} "
                        f"model_s={m['model_wall_s']:.1f} elapsed={elapsed / 60:.1f}min"
                    )
    totals = meter.totals()
    log(
        f"model calls: {totals['calls']}, from store: {totals['calls_from_store']}, "
        f"model time spent this run: {totals['model_wall_s_spent_this_run']:.1f}s"
    )
    if not replay:
        # Wall time of this invocation next to its model time, so sizing can account for overhead.
        manifest["last_invocation"] = {
            "episodes_run": n_run,
            "wall_s": round(time.perf_counter() - started, 1),
            "model_s_spent": round(float(totals["model_wall_s_spent_this_run"]), 1),
        }
        (run_dir / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return episodes


DETERMINISTIC_SKIP = ("nondeterministic",)


def deterministic_view(ep: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in ep.items() if k not in DETERMINISTIC_SKIP}


def compare_replay(run_dir: Path) -> tuple[int, list[str]]:
    """Compare a replay with the recorded ledger. Returns (episodes compared, mismatching keys)."""
    recorded = {episode_key(e["model"], e["gate"], e["case"]): e for e in read_episodes(run_dir)}
    replayed_path = run_dir / ("replay_" + EPISODES)
    replayed = [json.loads(x) for x in replayed_path.read_text().splitlines() if x.strip()]
    bad = []
    for e in replayed:
        key = episode_key(e["model"], e["gate"], e["case"])
        if key not in recorded or deterministic_view(recorded[key]) != deterministic_view(e):
            bad.append(key)
    return len(replayed), bad
