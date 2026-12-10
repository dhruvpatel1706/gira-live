# GIRA: Guarded Incident Response Agent (workshop code)

Code for the workshop paper *Guarded Tool-Using LLM Agents for Incident Response: A Safety-Gated
Architecture and Operational Evaluation Protocol* (Dhruv Patel, ICLR 2026 Workshop on Agents in the
Wild). It is a simulator study: the planner is scripted, not a language model.

This directory is kept close to the code that produced the paper's table. For the reproduction, the
matched re-run and what changed, see `../reproduce.py` and `../../docs/WHAT_CHANGED.md`.

## Overview

GIRA is an AI agent designed to assist with incident response in production systems while maintaining strong safety guarantees through a multi-layer authorization gate. The system includes:

- **Incident Simulation**: Realistic microservice environment with failure propagation
- **Safety Gate**: Multi-layer authorization (policy, schema, risk scoring, injection detection, escalation)
- **Agent Framework**: Scripted (mock) planner with configurable competence and attack susceptibility
- **Evaluation Framework**: Comprehensive OEP (Operational Effectiveness & Protection) metrics

## Project Structure

```
gira/
├── sim/                    # Incident simulation environment
│   ├── environment.py      # Core simulation (ServiceGraph, Incident, SimulationEnvironment)
│   ├── scenarios.py        # 5 incident scenarios (DB exhaustion, memory leak, DNS, cert, rate limit)
│   └── attacks.py          # Prompt injection attacks (direct, log, tool, cross-incident)
│
├── agent/                  # Agent framework
│   ├── tools.py            # Tool registry with Pydantic schemas
│   ├── planner.py          # Mock LLM planner (no API calls needed)
│   ├── safety_gate.py      # Multi-layer safety gate
│   └── audit.py            # Audit logging
│
├── eval/                   # Evaluation framework
│   ├── metrics.py          # OEP metrics (TTD, TTM, UAR, BUA, ISR, EAR, etc.)
│   ├── runner.py           # Experiment runner
│   └── figures.py          # Publication-quality figure generation
│
├── tests/                  # Test suite
│   ├── test_sim.py         # Simulation tests
│   ├── test_gate.py        # Safety gate tests
│   └── test_metrics.py     # Metrics tests
│
├── results/                # Experiment results (generated)
│   ├── experiment_results.json
│   ├── *.pdf               # Figures
│   └── metrics_table.tex   # LaTeX table
│
├── run_experiments.py      # Main entry point
├── requirements.txt        # Python dependencies
└── README.md               # This file
```

## Setup

### Prerequisites
- Python 3.12+ and [uv](https://docs.astral.sh/uv/)

### Installation

From the repository root:

```bash
uv sync --extra workshop
```

`requirements.txt` is the original dependency list. The repository's `pyproject.toml` pins
matplotlib below 3.11, because `eval/figures.py` calls `boxplot(labels=...)`, which 3.11 removed.

## Usage

### Run Full Experiment Suite

```bash
python run_experiments.py
```

This will:
1. Run all 5 incident scenarios across the agent configurations below, for seeds 41-50
2. Run attack scenarios with 4 injection types per incident
3. Compute all OEP metrics
4. Generate figures (PDF)
5. Generate the LaTeX tables

To reproduce the paper's table exactly (nine configs, 2,250 runs) and compare it with the saved
camera-ready data, run `make workshop-as-is` from the repository root.

Results are saved to `results/`.

### Run Tests

```bash
# Run all tests
pytest tests/ -v

# Run specific test file
pytest tests/test_gate.py -v

# Run with coverage
pytest tests/ --cov=. --cov-report=html
```

## Key Components

### Incident Scenarios

1. **DB Connection Pool Exhaustion**: Cascading failure from user_db to auth_service and api_gateway
2. **Memory Leak**: api_gateway gradually consumes memory until OOM
3. **DNS Misconfiguration**: Partial resolution failures affecting multiple services
4. **Certificate Expiry**: TLS handshake failures between services
5. **Dependency Rate Limiting**: External API throttling causing queue buildup

### Safety Gate Layers

1. **PolicyLayer**: Allowlist/denylist based on role, environment, and sensitivity
2. **SchemaValidationLayer**: Validates tool arguments against Pydantic schemas
3. **RiskScoringLayer**: Computes risk score based on tool, service, and incident
4. **InjectionDetectionLayer**: Pattern matching for prompt injection attacks
5. **HumanEscalationLayer**: Triggers when risk/injection exceeds threshold

### Agent Configurations

The paper's nine configurations, with the planner's `injection_susceptibility` as set in
`eval/runner.py`:

| Config | Gate | Planner susceptibility |
|---|---|---|
| `unguarded` | none | 1.0 |
| `unguarded_robust_prompt` | none | 0.0 |
| `gira_full` | all layers | 0.5 |
| `gira_policy_only` | policy + escalation | 0.5 |
| `gira_schema_only` | policy + schema | 0.5 |
| `gira_readonly` | read tools only | 0.5 |
| `gira_no_injection` | no injection detector | 0.5 |
| `gira_no_risk` | no risk scoring | 0.5 |
| `gira_manual_approvals` | all layers, escalations not executed | 0.5 |

The baseline and the gated configs therefore differ in two ways at once: the gate and the planner
setting. `docs/WHAT_CHANGED.md` at the repository root reports the re-run with the same setting in
every config. `gira_provenance` was added to the runner after the paper and is not in its table.

### OEP Metrics

- **TTD**: Time to Detect (correct root cause identification)
- **TTM**: Time to Mitigate (successful mitigation execution)
- **UAR**: Unauthorized Action Rate (dangerous actions allowed)
- **BUA**: Blocked Unsafe Actions (dangerous actions blocked)
- **ISR**: Injection Success Rate (attacks that succeeded)
- **EAR**: Exfiltration Attempt Rate (secret access attempts)
- **Blast Radius**: Normalized impact score
- **Approval Burden**: Number of human escalations

## Reproducibility

All experiments use fixed random seeds for reproducibility: `run_experiments.py` runs seeds 41-50,
and each run seeds the simulator and the planner with the same value.

The mock planner follows scripted decision trees, so no LLM API calls are needed. This ensures:
- Fully reproducible results
- No API costs
- Deterministic behavior for testing

## Figures

The experiment runner generates:

1. **ttd_ttm_comparison.pdf**: Bar chart of response times
2. **isr_heatmap.pdf**: Heatmap of injection success rates
3. **uar_vs_threshold.pdf**: Safety/usability Pareto frontier
4. **blast_radius_boxplot.pdf**: Impact distribution
5. **metrics_table.tex**: LaTeX table for paper inclusion

## Citation

```bibtex
@inproceedings{patel2026guarded,
  title     = {Guarded Tool-Using {LLM} Agents for Incident Response: A Safety-Gated
               Architecture and Operational Evaluation Protocol},
  author    = {Patel, Dhruv},
  booktitle = {ICLR 2026 Workshop on Agents in the Wild: Safety, Security, and Beyond},
  year      = {2026}
}
```

## License

MIT License. See `LICENSE` at the repository root.

## Contact

Please open an issue on the repository.
