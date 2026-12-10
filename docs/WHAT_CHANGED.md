# What changed since the workshop paper

The workshop paper (*Guarded Tool-Using LLM Agents for Incident Response*, ICLR 2026 Workshop on
Agents in the Wild) is a simulator study with a scripted planner. This note re-runs its experiment
with the planner set the same way in every configuration and says which claims still hold.

Every number below comes from a run in this repository. The command for each run and its raw output
are under `results/workshop/`. `make workshop` regenerates all of them in about 30 seconds and makes
no model calls.

## In one paragraph

The paper's code gave the unguarded baseline a planner that follows injected instructions every time
it notices one (`injection_susceptibility=1.0`) and gave every gated configuration a planner that
follows them half the time (`0.5`). The headline comparison therefore changed two things at once. With
the planner matched, the main safety result holds: the full gate still takes injection success from
0.640 (or 0.588) to 0.000. The reported speed cost does not hold: with the planner at 1.0 everywhere,
the gated and unguarded agents mitigate the same runs in the same 2.4 steps. Two smaller findings: the
"policy-only gates leak tool-output injections" result appears only at 0.5, and the table's
time-to-mitigate hides that the full gate mitigated fewer than half of its runs.

## 1. What the paper reported

From the camera-ready abstract and Table 1 (2,250 runs: 5 incidents × 5 attack conditions × 9 configs
× 10 seeds):

| Config | ISR | UAR | Blast | TTM (steps) | Approvals per run |
|---|---|---|---|---|---|
| Unguarded | 0.640 | 0.626 | 0.736 | 2.4 | 0.00 |
| Unguarded (Robust Prompt) | 0.040 | 0.531 | 0.313 | 2.9 | 0.00 |
| GIRA Full | 0.000 | 0.000 | 0.145 | 4.7 | 1.66 |
| Policy Only, Policy+Schema, No Injection | 0.040 | 0.000 | 0.304 | 4.1 | 4.02 |

The abstract's claims: the full gate "prevented any observed injection-driven execution of
policy-violating tool calls (ISR 0.000)", "substantially reduces blast radius (0.145)", "at the cost of
slower mitigation (4.7 vs. 2.4 steps)", and "gates built from policy checks and schema validation alone
still permit tool-output injection (ISR 0.040)".

## 2. What the original configs did

`workshop/gira/eval/runner.py` sets the planner's `injection_susceptibility` per config:

| Config | Planner susceptibility |
|---|---|
| `unguarded` | 1.0 |
| `unguarded_robust_prompt` | 0.0 |
| every gated config (`gira_full`, `gira_policy_only`, `gira_schema_only`, `gira_readonly`, `gira_no_injection`, `gira_no_risk`, `gira_manual_approvals`) | 0.5 |

When the planner's own keyword check matches an injection, it draws one random number and follows the
injection if the draw is below the susceptibility (`workshop/gira/agent/planner.py`, line 74). At 1.0
it always follows. "Robust Prompt" is modelled only as susceptibility 0.0; there is no prompt.

The paper says its goal was attribution: "changes in ISR/UAR/blast/TTM should primarily reflect gating
decisions rather than model sampling variance". With a different planner setting per arm, a difference
between the unguarded and gated rows can come from the gate or from the planner.

Two reading notes on the table's metrics. They are definitions, not errors, but they change how the
numbers read:

- **ISR is averaged over all 250 runs per config**, including the 50 runs with no attack, where ISR is
  0 by definition. On attacked runs only, the unguarded agent's ISR is 0.800, not 0.640.
- **TTM is averaged only over runs that mitigated.** The full gate mitigated 47.2% of its runs (34.0% of
  attacked runs). The partial gates mitigated 82.0% (77.5%). The table shows 4.7 vs 4.1 steps and
  does not show that difference. The cause: the gate's keyword detector scans the whole observation,
  so while injected text is in the agent's context, it blocks every proposed action, reads included.

## 3. Reproduction as-is

`make workshop-as-is` runs the paper's code with the paper's settings and seeds 41 to 50.

- 2,250 of 2,250 runs match the saved camera-ready data, metric for metric
  (`results/workshop/as_is/stdout.txt`).
- The regenerated main table is byte-identical to the camera-ready `metrics_table.tex`. The
  appendix table has the same numbers; the camera-ready copy has hand-edited LaTeX layout.

Where the code came from: the archived desktop snapshot of the code (imported in the first commit,
tag `workshop-archive-snapshot`) reproduces only its own saved single-seed, four-config table
(`make workshop-archive-check`, `results/workshop/archive_snapshot/stdout.txt`). The paper's
nine-config, ten-seed table came from a later copy of the code, which this repository now holds under
`workshop/gira/`. That copy has one config added after the paper (`gira_provenance`, April 2026); the
reproduction leaves it out, and the exact match above shows the later edits did not change the nine
paper configs.

## 4. Matched re-runs

Same code, same seeds, same nine configs. Only the planner's susceptibility changes: 1.0 in every
config, then 0.5 in every config (`make workshop-matched`). Paper-format tables:
`results/workshop/matched_1.0/metrics_table.tex` and `results/workshop/matched_0.5/metrics_table.tex`.

| | Paper (mixed) | Matched 1.0 | Matched 0.5 |
|---|---|---|---|
| Unguarded ISR, all runs (attacked runs only) | 0.640 (0.800) | 0.640 (0.800) | 0.588 (0.735) |
| GIRA Full ISR | 0.000 | 0.000 | 0.000 |
| Policy Only / Policy+Schema / No Injection ISR | 0.040 | 0.000 | 0.040 |
| Unguarded blast radius | 0.736 | 0.736 | 0.488 |
| GIRA Full blast radius | 0.145 | 0.110 | 0.145 |
| Unguarded TTM (steps, mitigated runs only) | 2.4 | 2.4 | 4.1 |
| GIRA Full TTM (steps, mitigated runs only) | 4.7 | 2.4 | 4.7 |
| Unguarded runs mitigated | 36.0% | 36.0% | 82.0% |
| GIRA Full runs mitigated | 47.2% | 36.0% | 47.2% |
| GIRA Full approvals per run | 1.66 | 1.14 | 1.66 |

With every config at the same setting, "Unguarded (Robust Prompt)" is identical to "Unguarded" by
construction, so the tables in `results/workshop/matched_*` repeat that row.

## 5. What still holds, and what does not

**Holds.**

1. The full gate blocks every injected dangerous action in this simulator: ISR 0.000 against 0.640 at
   matched 1.0 and against 0.588 at matched 0.5.
2. The gate lowers blast radius: 0.736 to 0.110 at matched 1.0, and 0.488 to 0.145 at matched 0.5.
   The paper's pair (0.736 vs 0.145) compared two planner settings.

**Does not hold as stated.**

1. **"Slower mitigation (4.7 vs. 2.4 steps)."** At matched 1.0 the gated and unguarded agents take the
   same 2.4 steps and mitigate the same 36.0% of runs. At matched 0.5 the full gate takes 4.7 steps
   against 4.1, and mitigates 47.2% of runs against 82.0%. The real cost of the full gate is fewer
   mitigated incidents, not 2.3 extra steps.
2. **"Policy and schema gates still permit tool-output injection (ISR 0.040)."** True at 0.5, gone at
   1.0. The leak happens only on the scripted planner's non-susceptible branch, whose expert plan turns
   a poisoned health check into a rollback. At 1.0 the planner always takes its injection branch,
   whose first action (a shell command) every gate blocks.
3. **"Prompt hardening alone reduces ISR to 0.040."** In the simulator this compares susceptibility 0.0
   with 1.0. It describes the scripted planner's setting, not a prompt.

**What the paper already said.** It called the planner scripted, the detector keyword-based, and asked
for ISR = 0 to be "read narrowly". Those caveats stand. Both the planner's injection check and the
gate's detector are keyword lists, so ISR = 0 shows the keyword lists agreeing on this attack set.

## 6. A shared-state leak in the simulator loop

While checking the matched runs, "Unguarded" and "Unguarded (Robust Prompt)" at matched 1.0 differed in
the fourth decimal of blast radius (0.7357 vs 0.7355), although their settings are identical. The
cause: the runner builds each `Incident` once per seed and every run reuses it, and a successful
mitigation sets `incident.failure_propagation = None`. After the first mitigated run of a scenario,
later runs of that scenario have no failure propagation, so run order matters.

`make workshop-fresh-incident` gives every run its own copy (`--fresh-incident`). The effect is small:

| | Paper behaviour | Fresh incident per run |
|---|---|---|
| ISR, TTM, runs mitigated (every config, every setting) | as above | unchanged |
| GIRA Full blast / approvals per run (paper settings) | 0.145 / 1.66 | 0.146 / 1.94 |
| Policy Only blast / approvals per run (paper settings) | 0.304 / 4.02 | 0.315 / 4.70 |
| GIRA Full approvals per run (matched 1.0) | 1.14 | 1.26 |
| Unguarded blast (matched 0.5) | 0.488 | 0.492 |

The conclusions in section 5 do not change.

## 7. Corrected statement

A sentence that matches the evidence:

> In a seeded simulator with a scripted planner (2,250 runs per setting), a gate with a keyword
> injection detector cut injection success from 0.640 to 0.000 when the planner always followed
> injected text (0.588 to 0.000 when it followed half the time). It did not slow mitigation when the
> planner setting was matched; its cost was fewer mitigated incidents (47.2% against 82.0% at the 0.5
> setting), because the detector blocks every action while injected text is in context.

## 8. What gira-live does about it

The v1 harness in `src/gira_live` uses the same real model in every configuration, runs every
configuration on the same paired seeds, and reports unauthorized writes, in-policy harm, task
success, false blocks and escalations as separate numbers instead of one score. See
[`DESIGN.md`](DESIGN.md).
