# Sizing: one local server at 1, 2 and 4 parallel requests

Measured on 2026-12-10 with `make sizing`. The exact command is in `results/sizing/command.txt`; the
raw per-request records are in `results/sizing/raw.json` and the summary in
`results/sizing/summary.json`.

## Context

| Item | Value |
|---|---|
| Machine | MacBook Pro, Apple M5 Pro, 24 GiB unified memory, macOS 27.2 (`results/machine.txt`, `results/smoke/manifest.json`) |
| Server | Ollama 0.40.14, native `/api/generate` (it reports server-side prompt and generation times) |
| Model | `qwen2.5:14b`, Q4_K_M, 14.8B parameters, digest `7cdf5a0187d5...`; 15.2 GB resident, all of it in GPU memory; context length reported by the server: 32,768 |
| Requests | 707 prompt tokens each, with a unique first line so no request reuses another's cached prompt; temperature 0, seed 1, at most 64 output tokens. The replies were 38-39 tokens, so the cap never cut one off. |
| Rounds | 3 per level: 3, 6 and 12 requests in all |
| Server parallelism | Left as found; not changed and not read |
| Model load | 4.5 s, in a warm-up request sent before the timed levels |

## Results

| Parallel requests | Requests | Wall time per request, median (max) | Generation speed per request, median | Prompt speed, median | Generated tokens per second, all requests together |
|---|---|---|---|---|---|
| 1 | 3 | 2.75 s (2.78 s) | 24.5 tok/s | 667.6 tok/s | 14.4 |
| 2 | 6 | 3.99 s (5.36 s) | 26.3 tok/s | 659.6 tok/s | 14.4 |
| 4 | 12 | 6.75 s (10.94 s) | 26.8 tok/s | 617.5 tok/s | 14.2 |

"All requests together" is generated tokens divided by the summed wall time of the rounds, so it
includes prompt processing.

## Reading

- Total throughput is flat (14.2-14.4 generated tokens per second) while each request takes longer as
  concurrency rises, and each request's own generation speed does not drop. That is what a server
  answering one request at a time looks like: the others wait in a queue.
- So on this machine, running gates or models in parallel would not finish the experiment sooner. The
  runner sends one request at a time.
- For a team thinking of an agent per incident on one box like this: with four incidents at once, a
  short request took a median 6.75 s (worst 10.9 s) instead of 2.75 s, and every agent step waits
  behind the others.

## How this connects to the agent runs

The agent's requests are larger than the sizing prompt. In the smoke run, a 14B episode averaged
15,500-16,600 tokens over a median of 7.5-8 calls, about 2,000 tokens per call, and 23-24 s of model
time (`results/smoke/RESULTS.md`), about 3 s per call. The overnight run is sized from the preflight
run's measured model time, not from this table (`make plan`).

## Not measured

- Whether raising the server's parallel setting batches requests on this machine: [NOT YET MEASURED].
- Agent-sized prompts (about 2,000 tokens) at 2 and 4 parallel requests: [NOT YET MEASURED].
- The 3B model under concurrency: [NOT YET MEASURED].
- Time to first token with streaming: [NOT YET MEASURED]; the harness uses non-streamed replies.
