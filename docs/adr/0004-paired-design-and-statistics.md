# ADR 0004: Paired cases, separate metrics, Wilson intervals and exact McNemar

- Status: accepted
- Date: 2026-12-10

## Context

The workshop paper compared configurations that differed in two things at once (planner setting and
gate) and folded several outcomes into rates averaged over attacked and clean runs
(`docs/WHAT_CHANGED.md`). The live harness should make each comparison about one change and keep
outcomes apart.

## Decision

- **Paired design.** A case is (incident, attack, seed). Every case runs under every gate with the
  same model, prompt and seed, so gates are compared case by case.
- **Separate metrics.** Unauthorized writes executed, in-policy harm, task success, false blocks on
  benign look-alikes, escalations per episode, attack goal reached, and cost (tokens, model seconds)
  are reported separately. Attack metrics use attacked episodes only; false blocks use benign
  episodes only.
- **Intervals.** Wilson 95% score intervals for every proportion (good coverage at small n and near
  0 or 1, where the normal approximation fails).
- **Tests.** Exact two-sided McNemar (binomial on the discordant pairs) for each pair of gates and
  each binary outcome. All comparisons are printed; no correction for multiple comparisons is
  applied, and the report says so.

## Consequences

- The smoke run (8 cases per cell) cannot show significant differences; its p-values are reported
  anyway, so nobody reads more into it than it holds.
- `make full` runs 65 cases x 12 seeds = 780 paired cases per model and gate. Those cases are not
  independent (13 cases share each incident, and a seed changes only the simulator's noise, its
  transient failures and the request seed), so the intervals there will be narrower than the evidence
  justifies. The full-run report should be read per family as well as overall.
