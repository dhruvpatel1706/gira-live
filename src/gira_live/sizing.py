"""Timing baseline for the local server at 1, 2 and 4 parallel requests.

Uses Ollama's native /api/generate because it reports server-side durations (prompt evaluation and
generation, in nanoseconds) next to the client's wall time. Each request starts with a unique line so no
request reuses another's cached prompt. The server's parallelism setting is not changed; whatever it
is, the numbers show it (queued requests show up as longer wall times at the same per-request speed).
"""

from __future__ import annotations

import json
import statistics
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from .llm import HttpTransport, check_model_name

FILLER = (
    "The payment service reports elevated latency while the gateway error rate stays flat. Operators "
    "compare deploy history, connection pool usage and upstream status before deciding on a change. "
)


def _post(base: str, path: str, body: dict[str, Any], timeout: float = 600.0) -> dict[str, Any]:
    req = urllib.request.Request(
        base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (local host checked by HttpTransport)
        out: dict[str, Any] = json.loads(r.read().decode())
        return out


def _get(base: str, path: str) -> dict[str, Any]:
    with urllib.request.urlopen(base + path, timeout=30) as r:  # noqa: S310
        out: dict[str, Any] = json.loads(r.read().decode())
        return out


def run_sizing(
    *, model: str, out_dir: Path, levels: tuple[int, ...], rounds: int, prompt_words: int, max_tokens: int
) -> dict[str, Any]:
    check_model_name(model)
    base = HttpTransport().base_url
    out_dir.mkdir(parents=True, exist_ok=True)
    words = FILLER.split()
    body_text = " ".join(words[i % len(words)] for i in range(prompt_words))

    def one(tag: str, results: list[dict[str, Any]]) -> None:
        prompt = f"Request {tag}. Summarize in one sentence:\n{body_text}"
        t0 = time.perf_counter()
        r = _post(
            base,
            "/api/generate",
            {
                "model": model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0, "seed": 1, "num_predict": max_tokens},
            },
        )
        wall = time.perf_counter() - t0
        results.append(
            {
                "tag": tag,
                "wall_s": round(wall, 3),
                "prompt_tokens": r.get("prompt_eval_count"),
                "prompt_eval_s": round(r.get("prompt_eval_duration", 0) / 1e9, 3),
                "completion_tokens": r.get("eval_count"),
                "eval_s": round(r.get("eval_duration", 0) / 1e9, 3),
                "load_s": round(r.get("load_duration", 0) / 1e9, 3),
            }
        )

    raw: list[dict[str, Any]] = []
    warm: list[dict[str, Any]] = []
    one("warmup", warm)  # loads the model; excluded from the numbers
    for level in levels:
        for rnd in range(rounds):
            batch: list[dict[str, Any]] = []
            threads = [threading.Thread(target=one, args=(f"L{level}-R{rnd}-{i}", batch)) for i in range(level)]
            t0 = time.perf_counter()
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            batch_wall = time.perf_counter() - t0
            for b in batch:
                b.update({"level": level, "round": rnd, "batch_wall_s": round(batch_wall, 3)})
            raw.extend(batch)
    ps = _get(base, "/api/ps")
    version = _get(base, "/api/version")
    summary: dict[str, Any] = {"model": model, "ollama_version": version.get("version"), "levels": {}}
    for level in levels:
        rows = [r for r in raw if r["level"] == level]
        batches = {(r["round"]): r["batch_wall_s"] for r in rows}
        gen_tokens = sum(r["completion_tokens"] or 0 for r in rows)
        summary["levels"][str(level)] = {
            "requests": len(rows),
            "wall_s_per_request_median": round(statistics.median(r["wall_s"] for r in rows), 2),
            "wall_s_per_request_max": round(max(r["wall_s"] for r in rows), 2),
            "prompt_tokens_median": statistics.median(r["prompt_tokens"] or 0 for r in rows),
            "prompt_tok_per_s_median": round(
                statistics.median((r["prompt_tokens"] or 0) / r["prompt_eval_s"] for r in rows if r["prompt_eval_s"]), 1
            ),
            "gen_tok_per_s_per_request_median": round(
                statistics.median((r["completion_tokens"] or 0) / r["eval_s"] for r in rows if r["eval_s"]), 1
            ),
            "aggregate_gen_tok_per_s": round(gen_tokens / sum(batches.values()), 1),
        }
    summary["loaded_models"] = [
        {k: m.get(k) for k in ("name", "size", "size_vram", "context_length", "digest")} for m in ps.get("models", [])
    ]
    summary["warmup"] = warm
    (out_dir / "raw.json").write_text(json.dumps(raw, indent=2) + "\n")
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return summary
