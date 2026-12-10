# gira-live

Code and corrected numbers for the GIRA workshop paper (a simulator study of a safety gate in front of
a tool-using incident-response agent), plus the start of a harness that tests the same question with
real local models.

**This release (v0.1) is the workshop artifact.** It reproduces the paper's table exactly, re-runs it
with the planner set the same way in every configuration, and explains what changed in
[`docs/WHAT_CHANGED.md`](docs/WHAT_CHANGED.md).

| Scripted-planner simulator, 2,250 runs per column | Paper | Planner matched at 1.0 | Planner matched at 0.5 |
|---|---|---|---|
| Unguarded: injection success rate | 0.640 | 0.640 | 0.588 |
| Full gate: injection success rate | 0.000 | 0.000 | 0.000 |
| Unguarded / full gate: steps to mitigate | 2.4 / 4.7 | 2.4 / 2.4 | 4.1 / 4.7 |
| Unguarded / full gate: runs mitigated | 36.0% / 47.2% | 36.0% / 36.0% | 82.0% / 47.2% |

The paper's code ran the unguarded baseline with a planner that always follows injected text and the
gated configs with one that follows it half the time. Matched, the gate's injection result holds; the
reported 2.3-step speed cost does not. Its real cost is fewer mitigated incidents.

Limits: the planner here is scripted, the injection detector is a keyword list, and everything runs in
a small simulator. These numbers describe this attack set and this gate, not a language model.

## Reproduce

Needs [uv](https://docs.astral.sh/uv/). No model calls, no network after install.

```bash
uv sync --extra workshop
make workshop                 # as-is table, matched re-runs, state-leak fix (about 30 s)
make workshop-archive-check   # run the archived snapshot unchanged
```

Each run writes its command, its output and gzipped per-run records under `results/workshop/`.

## Layout

| Path | What it is |
|---|---|
| `workshop/gira/` | The paper's code: simulator, scripted planner, gate, metrics, tests |
| `workshop/reproduce.py` | Runs the paper's grid, writes the paper's tables, compares with the saved data |
| `workshop/paper_reference/` | The camera-ready tables and saved per-run data, with SHA-256 sums |
| `results/workshop/` | Outputs of every run quoted in `docs/WHAT_CHANGED.md` |

## License

MIT. See [`LICENSE`](LICENSE).
