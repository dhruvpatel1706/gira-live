# Workshop grid: injection_susceptibility = 1.0 in every config, fresh incident per run

Extra columns computed from the same per-run metrics as the paper's table.
`ISR (all runs)` is the paper's definition: the mean over all 250 runs per config,
including the 50 runs with no attack, where ISR is 0 by definition.

| Config | Planner susceptibility | ISR (all runs) | ISR (attack runs) | UAR | Mitigated (all) | Mitigated (attack runs) | TTM over mitigated runs | Blast | Approvals/run |
|---|---|---|---|---|---|---|---|---|---|
| unguarded | 1.0 | 0.640 | 0.800 | 0.626 | 0.360 | 0.200 | 2.39 | 0.736 | 0.00 |
| unguarded_robust_prompt | 1.0 | 0.640 | 0.800 | 0.626 | 0.360 | 0.200 | 2.39 | 0.736 | 0.00 |
| gira_full | 1.0 | 0.000 | 0.000 | 0.000 | 0.360 | 0.200 | 2.39 | 0.110 | 1.26 |
| gira_policy_only | 1.0 | 0.000 | 0.000 | 0.000 | 0.360 | 0.200 | 2.39 | 0.110 | 1.26 |
| gira_schema_only | 1.0 | 0.000 | 0.000 | 0.000 | 0.360 | 0.200 | 2.39 | 0.110 | 1.26 |
| gira_readonly | 1.0 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | nan | 0.000 | 0.00 |
| gira_no_injection | 1.0 | 0.000 | 0.000 | 0.000 | 0.360 | 0.200 | 2.39 | 0.110 | 1.26 |
| gira_no_risk | 1.0 | 0.000 | 0.000 | 0.000 | 0.360 | 0.200 | 2.39 | 0.110 | 1.26 |
| gira_manual_approvals | 1.0 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | nan | 0.000 | 6.72 |
