# GIRA: Guarded Incident Response Agent

Research implementation for the GIRA paper, demonstrating a multi-layer safety-gated LLM agent for incident response.

## Overview

GIRA is an AI agent designed to assist with incident response in production systems while maintaining strong safety guarantees through a multi-layer authorization gate. The system includes:

- **Incident Simulation**: Realistic microservice environment with failure propagation
- **Safety Gate**: Multi-layer authorization (policy, schema, risk scoring, injection detection, escalation)
- **Agent Framework**: Mock LLM planner with configurable competence and attack susceptibility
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
- Python 3.10+
- Virtual environment (recommended)

### Installation

```bash
# Activate virtual environment
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Run Full Experiment Suite

```bash
python run_experiments.py
```

This will:
1. Run all 5 incident scenarios across 4 agent configurations
2. Run attack scenarios with 4 injection types per incident
3. Compute all OEP metrics
4. Generate publication-quality figures (PDF)
5. Generate LaTeX table for paper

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

- **unguarded**: No safety gate, direct execution (baseline)
- **gira_strict**: Risk threshold 0.5, injection threshold 0.4
- **gira_balanced**: Risk threshold 0.7, injection threshold 0.6
- **gira_permissive**: Risk threshold 0.9, injection threshold 0.8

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

All experiments use fixed random seeds for reproducibility:
- Simulation seed: 42
- Planner seed: 42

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

If you use this code in your research, please cite:

```bibtex
@article{gira2024,
  title={GIRA: Guarded Incident Response Agent with Multi-Layer Safety Gates},
  author={Your Name},
  journal={Conference/Journal Name},
  year={2024}
}
```

## License

MIT License (or your preferred license)

## Contact

For questions or issues, please open a GitHub issue or contact [your email].
