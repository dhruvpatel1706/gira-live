# Changelog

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
