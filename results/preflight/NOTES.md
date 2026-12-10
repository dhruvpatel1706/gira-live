# Preflight run: how these files were made

All times are 2026-12-10, on the machine in `manifest.json` (`results/machine.txt`).

1. `make preflight` at commit `4679a7e`: the 8 smoke cases x 3 gates x 2 models, seed 0, with the
   full run's settings (at most 12 tool calls per episode, feedback version 2). 48 episodes, 487 model
   calls of which 216 were served from the store (identical requests shared between gates), 691.0 s of
   model time and 695.5 s of wall time (`manifest.json`, `last_invocation`; log in `stdout.txt`).
2. `gira-live rescore` at commit `f83055b` (see `rescore_log.txt`): a blocked call whose arguments
   fail the tool's schema no longer counts as a false block (`FAILURES.md`, F19). Two episodes changed
   (qwen2.5:3b, memory_leak/clean, paper and structural gates); model replies are unchanged.

Model time per token was higher than in the smoke run: 2.08 vs 1.49 ms for qwen2.5:14b and 0.47 vs
0.31 ms for qwen2.5:3b (model seconds over prompt plus completion tokens, all episodes). Two things
differ between the runs: the preflight's longer episodes have longer prompts, and the machine was in
use during it, including tests and type checks for part of the run. The overnight estimate from this
run (`make plan`) is therefore more likely to be long than short.
