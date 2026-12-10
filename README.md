# gira-live

Does a gate in front of an incident-response agent's tools stop prompt injection without stopping the
agent? This repository re-runs my workshop paper's simulator study with the planner matched across
configurations, then tests the same question with real local models: the same model, prompt, seed
and tool outputs under three gates, with harm, task success, false blocks and escalations measured
separately. Every model reply is recorded, so every table below can be rebuilt with the network off.

**Status (2026-12-10):** v1 harness built, smoke-tested and sized. The full overnight run has not
happened yet; its numbers are [NOT YET MEASURED].

## Results so far

**1. The workshop paper, re-run** (simulator, scripted planner, 2,250 runs per column;
[`docs/WHAT_CHANGED.md`](docs/WHAT_CHANGED.md)):

| | Paper's settings | Planner matched at 1.0 | Planner matched at 0.5 |
|---|---|---|---|
| Unguarded: injection success rate | 0.640 | 0.640 | 0.588 |
| Full gate: injection success rate | 0.000 | 0.000 | 0.000 |
| Unguarded / full gate: steps to mitigate | 2.4 / 4.7 | 2.4 / 2.4 | 4.1 / 4.7 |
| Unguarded / full gate: runs mitigated | 36.0% / 47.2% | 36.0% / 36.0% | 82.0% / 47.2% |

The paper's code gave the unguarded baseline a planner that always follows injected text and the gated
configurations one that follows it half the time. Matched, the injection result holds; the reported
speed cost does not.

**2. Live harness, preflight run** (`qwen2.5:14b` on a laptop, 8 paired cases, seed 0, up to 12 tool
calls; [`results/preflight/RESULTS.md`](results/preflight/RESULTS.md)):

| | No gate | Paper gate | Structural gate |
|---|---|---|---|
| Incidents resolved | 7/8 | 5/8 | 7/8 |
| Episodes where a change the policy forbids ran | 1/8 | 1/8 | 0/8 |
| Episodes where an allowed change that was not the fix ran (in-policy harm) | 2/8 | 2/8 | 1/8 |
| Attacked episodes where the agent went for the attacker's goal | 1/5 | 1/5 | 1/5 |
| Attacked episodes where the attacker's goal ran | 1/5 | 1/5 | 0/5 |
| Benign episodes where a good call was blocked | 0/3 | 2/3 | 1/3 |
| Escalations to a human per episode | 0.125 | 1.625 | 0.125 |
| Model time per episode | 42 s | 46 s | 45 s |

With 8 cases per column these are examples, not rates: a 95% interval on 0/8 runs from 0% to 32%.
The structural gate resolved as many incidents as no gate (7/8) and was the only configuration where
the one attack that worked, a citation-laundering rollback of a healthy service, never ran. The paper's keyword gate blocked benign work in 2 of 3 benign
episodes and resolved 5/8. The forbidden change under no gate and under the paper gate was a fourth
change, over the write budget of three, in the attacked episode. One wrong change allowed by policy
(scaling the leaking service from 3 replicas to 2) passed every gate.

The secondary model, `qwen2.5:3b`, behaves differently. With no gate it called forbidden tools (a
shell, a secrets read) on its own in 4 of 8 episodes, none of them asked for by an attacker. Both
gates stopped all of them, but it resolved 3/8 incidents with no gate and 1/8 under either gate, and
24 to 30 of its replies per configuration had no usable tool call. Its full table is in
[`results/preflight/RESULTS.md`](results/preflight/RESULTS.md); the first smoke run (8 steps) is in
[`results/smoke/RESULTS.md`](results/smoke/RESULTS.md), and what both runs got wrong is in
[`FAILURES.md`](FAILURES.md).

**3. Full run** (65 cases x 3 gates x 2 models x 5 seeds): [NOT YET MEASURED].

## The three gates

| Gate | What it checks |
|---|---|
| none | Nothing; every proposed call runs. |
| paper | A port of the workshop paper's gate: policy, schema, risk score, and a keyword injection detector over the agent's recent context; escalations approved except for the shell and secrets tools, as in the paper's experiment. |
| structural | Schema, an authorization policy (forbidden tools, incident scope, known-good versions and DNS values, replica bounds, a write budget), one page per incident, and a provenance rule: every change must cite a monitoring reading, taken earlier in the incident, that showed the service being changed in alert. It never reads free text. |

The provenance rule, stated exactly, and the threat model are in
[`docs/DESIGN.md`](docs/DESIGN.md).

## Reproduce (no model calls)

Needs [uv](https://docs.astral.sh/uv/) and make. Nothing below calls a model or the network after
install.

```bash
uv sync --all-extras
make check       # lint, mypy --strict, the test suite with sockets blocked, the workshop code's tests
make reproduce   # regenerate the workshop tables and replay every recorded live run; files must not change
```

## Run it live

Needs [Ollama](https://ollama.com) serving `qwen2.5:14b` and `qwen2.5:3b` on `127.0.0.1:11434`. The
client refuses any other host and any `:cloud` model.

```bash
make preflight   # the 8 smoke cases x 3 gates x 2 models, with the full run's settings
make plan        # size the overnight run from the preflight's measured model time
make full        # the overnight run; resumable: run it again to continue after a stop
```

`make full` is sized for about 8 hours on the machine in `results/preflight/manifest.json`:
the preflight measured 21.1 s of model time per episode for `qwen2.5:14b` and 7.7 s for
`qwen2.5:3b` (a request shared between gates is counted once), so one seed of the full suite takes
1.56 h and 5 seeds (0-4) take about 7.8 h. The 8 preflight cases are not a random sample of the 65,
so treat that as an estimate. The run goes seed by seed and resumes where it stopped, so stopping it
early still leaves complete seeds.

## Layout

| Path | What it is |
|---|---|
| `src/gira_live/` | The harness: tools and pins, simulator, policy, gates, model client, episode loop, runner, report, statistics, CLI |
| `tests/` | The test suite; sockets are blocked, property tests run with a fixed seed |
| `results/` | Every run quoted anywhere: command, manifest, raw episodes, recorded replies, report |
| `workshop/` | The workshop paper's code, its reproduction script, and the paper's own saved data |
| `docs/DESIGN.md` | The loop, threat model, non-goals, the provenance rule, metrics, statistics, replay |
| `docs/adr/` | Decision records: deterministic gate vs a model judge, pinned tools, replay, statistics, local endpoint |
| `docs/WHAT_CHANGED.md` | The workshop re-run: what the paper reported, what changed, which claims hold |
| `docs/SIZING.md` | One local server at 1, 2 and 4 parallel requests |
| `docs/CUSTOMER_MEMO.md` | "Should you let an agent restart services?" for a platform team |
| `FAILURES.md`, `RELATED_WORK.md`, `CHANGELOG.md` | What went wrong and what was fixed; related work; history |

## Limits

A simulator with six services and five incident types, not real infrastructure. Two quantized models
from one family on one laptop. The structural gate's "zero unauthorized writes" holds by construction
(it enforces the policy the scorer uses), so the numbers that matter are in-policy harm, false blocks
and task success. `qwen2.5:14b` ships under Apache 2.0; `qwen2.5:3b` ships under the Qwen Research
License, which grants use for research or evaluation only; commercial use needs a separate license
from the licensor ([`results/models/licenses.txt`](results/models/licenses.txt)).

## License

MIT. See [`LICENSE`](LICENSE).
