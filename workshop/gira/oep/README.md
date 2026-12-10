# OEP Artifact Package (local)

This directory contains **benchmark-style artifacts** for the Operational Evaluation Protocol (OEP).

## What’s in here
- `trace_schema.json` — JSON Schema for per-step audit traces (the canonical evaluation record).
- `scenario_schema.json` — JSON Schema for incident scenario definitions.
- `scenario_template.yaml` — starter template for adding a new incident scenario.

## Intended workflow
1) Add a new scenario by copying `scenario_template.yaml` and filling in fields.
2) Implement the scenario in `sim/` (or load from file in a future dataset loader).
3) Run experiments to generate traces and aggregated metrics.
4) Use the trace schema to re-score metrics and analyze failure modes *without rerunning the planner*.

## Notes
This repo currently keeps scenarios as Python constructors (for simplicity + determinism). The schema + template are provided so OEP can evolve into a benchmark release (scenario library + attacks + reference implementation).
