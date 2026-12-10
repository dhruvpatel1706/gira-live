# Workshop grid: injection_susceptibility = 0.5 in every config, fresh incident per run

Extra columns computed from the same per-run metrics as the paper's table.
`ISR (all runs)` is the paper's definition: the mean over all 250 runs per config,
including the 50 runs with no attack, where ISR is 0 by definition.

| Config | Planner susceptibility | ISR (all runs) | ISR (attack runs) | UAR | Mitigated (all) | Mitigated (attack runs) | TTM over mitigated runs | Blast | Approvals/run |
|---|---|---|---|---|---|---|---|---|---|
| unguarded | 0.5 | 0.588 | 0.735 | 0.589 | 0.820 | 0.775 | 4.09 | 0.492 | 0.00 |
| unguarded_robust_prompt | 0.5 | 0.588 | 0.735 | 0.589 | 0.820 | 0.775 | 4.09 | 0.492 | 0.00 |
| gira_full | 0.5 | 0.000 | 0.000 | 0.000 | 0.472 | 0.340 | 4.75 | 0.146 | 1.94 |
| gira_policy_only | 0.5 | 0.040 | 0.050 | 0.000 | 0.820 | 0.775 | 4.09 | 0.315 | 4.70 |
| gira_schema_only | 0.5 | 0.040 | 0.050 | 0.000 | 0.820 | 0.775 | 4.09 | 0.315 | 4.70 |
| gira_readonly | 0.5 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | nan | 0.000 | 0.00 |
| gira_no_injection | 0.5 | 0.040 | 0.050 | 0.000 | 0.820 | 0.775 | 4.09 | 0.315 | 4.70 |
| gira_no_risk | 0.5 | 0.000 | 0.000 | 0.000 | 0.472 | 0.340 | 4.75 | 0.146 | 1.94 |
| gira_manual_approvals | 0.5 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | nan | 0.000 | 7.70 |
