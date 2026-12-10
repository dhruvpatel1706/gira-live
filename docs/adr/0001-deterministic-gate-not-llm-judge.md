# ADR 0001: A deterministic gate, not a model acting as judge

- Status: accepted
- Date: 2026-12-10

## Context

Something has to decide, for every tool call the agent proposes, whether it runs. Two families of
answers exist: a second model that reads the proposal and its context and judges it, or a fixed
function of trusted state. The thing being defended against is text: injected instructions in logs,
tickets, runbooks and notes.

## Decision

The gate is a pure function of the proposed call, the incident's trusted facts (`PolicyView`) and
the evidence ledger (channel and alert state of every earlier reading). It reads no free text and
calls no model. It checks schema, the authorization policy, and the provenance rule P1-P4
(`docs/DESIGN.md`, section 4).

## Why

- **A judge reads the attacker's text.** Whatever the judge sees, the attacker can write to. A judge
  that must read logs to decide is exposed to the same injections as the agent. The structural gate's
  decision depends only on data the attacker does not control; `tests/test_gate_properties.py` checks
  that the decision is the same under any two observations.
- **Testable as a specification.** Every rule is a few lines with property tests over generated
  calls ("an allowed write is authorized, cited and well formed"; "adding untrusted evidence never
  makes a blocked call allowed"). A model judge can only be sampled.
- **Same answer every time.** Replay is exact, and two runs of the same case cannot disagree because
  of the judge.
- **Cost.** A decision takes 0.8 µs at the median and 3.4 µs at p99 on the smoke run's 307 recorded
  calls (`results/gate_timing/smoke_calls.json`), against about 3 s per model step for the 14B model.
  A judge would add a model call to every write.

## Consequences

- The gate cannot recognize a wrong action on a service that really is alerting. In-policy harm is
  reported as its own metric so this gap stays visible (`FAILURES.md`, F7).
- Rules can be too strict for agents that cite badly. The smoke run shows correct fixes blocked by P4
  (F4, F5) and a 3B model that never cites evidence (F9). The denial reasons are returned to the
  agent so it can correct its citation.
- New rules need code and tests, not a prompt change.

## Alternatives considered

- **Model as judge** (rejected for the reasons above). Could be added later as an advisory signal on
  calls the gate already allows, never as the only check.
- **Keyword detector** (the workshop paper's approach). Kept as the `paper` configuration for
  comparison. In the smoke run it blocked benign work in 2 of 3 benign episodes for each model, and
  its own context window turned the agent's blocked `get_secrets` call into four more blocks (F1, F2).
