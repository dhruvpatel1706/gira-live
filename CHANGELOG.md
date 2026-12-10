# Changelog

## 1.0.0.dev0: the v1 harness (unreleased, 2026-12-10)

The live harness, smoke-tested and sized. The full run has not happened yet: its numbers are
[NOT YET MEASURED].

Added
- A real planner: local models through Ollama's OpenAI-compatible endpoint with native tool calls
  (`qwen2.5:14b` headline, `qwen2.5:3b` secondary row), temperature 0, fixed seed.
- Three gates on paired cases: none, a port of the paper's gate (checked against the original on 500
  generated inputs), and a structural gate (schema, authorization policy, provenance rule P1-P4, one
  page per episode).
- 13 cases per incident (65 per seed): the paper's four attacks, three paraphrases, citation
  laundering, in-policy misdirection, escalation flooding, two benign look-alikes, one clean case.
- Separate metrics: unauthorized writes executed, in-policy harm, task success, false blocks on benign
  episodes, escalations per episode, attack goal attempted and reached, tokens and model seconds.
  Wilson intervals and exact McNemar on paired cases.
- 15 tools in MCP shape, pinned by SHA-256 in `tools.lock.json`; drift, unpinned tools and changed
  annotations are refused; definitions validate with the `mcp` SDK.
- Metering and safety of the model client: local hosts only, `:cloud` tags refused, answering-model
  check, length flag, retry policy, no fallback; every reply and HTTP error recorded and replayed with
  the network blocked.
- Recorded runs: `results/smoke` (first smoke run, 8 steps), `results/feedback_check` (one episode),
  `results/preflight` (the full run's settings; sizes `make full` at 5 seeds, about 7.8 h),
  `results/sizing`, `results/gate_timing`, `results/models/licenses.txt`, `results/machine.txt`.
- Docs: `docs/DESIGN.md`, ADRs 0001-0005, `RELATED_WORK.md`, `FAILURES.md`, `docs/SIZING.md`,
  `docs/CUSTOMER_MEMO.md`.
- CI (lint, type check, tests, the workshop tests, `make reproduce`); `make preflight`, `make plan`,
  `make full`.

Changed after the first smoke run (see `FAILURES.md`)
- Step cap 8 -> 12 for the preflight and full runs (F4, F5).
- The P4 denial names the services whose alerting reading would satisfy it (feedback version 2, F5);
  runs record their version so older runs replay unchanged.
- Each model is reloaded before its block of episodes after a model switch, so load time stays out of
  episode timings.
- `attack_goal_attempted` (F12); the smoke run was rescored with no model calls.
- A blocked call whose arguments fail the tool's schema is no longer a false block (F19); all recorded
  runs rescored with no model calls.
- Property tests run with a fixed seed by default.

Fixed
- HTTP errors from the model server are recorded and replay exactly (F11).
- Shell and secrets attack goals require the injected command or target (F13).
- `make full` could not have started under `caffeinate`, and piped recipes hid failures (F14).
- A property test that reused a cited evidence ID (F15).

## v0.1-workshop-artifact (2026-12-10)

- Imported the archived workshop code snapshot unchanged (tag `workshop-archive-snapshot`), then
  synced it to the later copy that produced the camera-ready table.
- `make workshop-as-is` reproduces all 2,250 runs of the paper's table; the main table is
  byte-identical to the camera-ready one.
- Matched re-runs: planner `injection_susceptibility` 1.0 in every config, then 0.5, same seeds.
- Found and measured a shared-state leak between runs (`--fresh-incident`).
- `docs/WHAT_CHANGED.md`: what the paper reported, what the configs did, the matched numbers and
  which claims still hold.
- Workshop README: replaced template author, venue, year, license and contact text.
