# One-command targets. `make help` lists them; every target that calls a model says LIVE in its help text.
SHELL := /bin/bash
UV ?= uv
# One environment with every extra, so targets do not reinstall packages when they switch.
PY := $(UV) run --all-extras --quiet
WPY := $(PY)
# PYTHONPATH=src: on some macOS setups uv's editable-install .pth file gets the "hidden" flag,
# which Python 3.13 skips. Setting the path directly avoids depending on it.
GL := env PYTHONPATH=src $(PY) python -m gira_live.cli
SMOKE_MODELS ?= qwen2.5:14b,qwen2.5:3b
FULL_MODELS ?= qwen2.5:14b,qwen2.5:3b
# Tool calls per episode for the preflight and full runs (the first smoke run used 8; see FAILURES.md F4).
MAX_STEPS ?= 12
# Seeds for the full run: `make plan` says 5 seeds (0-4) fit in 8 hours from the preflight's measured model time.
FULL_SEEDS ?= 0-4
CAFFEINATE := $(shell command -v caffeinate >/dev/null 2>&1 && echo caffeinate -is)
# Recorded live runs that `make reproduce` replays from their stored replies.
RECORDED_RUNS := results/smoke results/feedback_check results/preflight

.PHONY: help check lint typecheck test test-workshop reproduce pin-tools workshop workshop-as-is workshop-matched \
	workshop-fresh-incident workshop-archive-check smoke preflight sizing plan full

help:
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-24s %s\n", $$1, $$2}'

check: lint typecheck test test-workshop ## Everything CI runs except reproduce

lint: ## ruff lint and format check
	$(PY) ruff check src tests scripts workshop/reproduce.py
	$(PY) ruff format --check src tests scripts workshop/reproduce.py

typecheck: ## mypy --strict on src/gira_live
	PYTHONPATH=src $(PY) mypy

test: ## Test suite with the network blocked (no model calls)
	env PYTHONPATH=src $(PY) pytest

reproduce: ## No model calls: regenerate the workshop tables, replay every recorded run, check nothing changed
	$(MAKE) workshop
	for run in $(RECORDED_RUNS); do $(GL) replay --run $$run || exit 1; done
	$(PY) python scripts/check_unchanged.py results/workshop $(RECORDED_RUNS)

pin-tools: ## Re-pin tool definitions after a reviewed change (writes src/gira_live/tools.lock.json)
	$(GL) pin-tools

test-workshop: ## Run the workshop code's own test suite (45 tests)
	cd workshop/gira && $(PY) python -m pytest -q -p no:cacheprovider tests

workshop: workshop-as-is workshop-matched workshop-fresh-incident ## Workshop paper: reproduce the table, matched re-runs, state-leak fix (no model calls, ~30 s)

workshop-as-is: ## Reproduce the camera-ready table with the paper's settings and compare to the paper's data
	mkdir -p results/workshop/as_is
	set -o pipefail; $(WPY) python workshop/reproduce.py --out results/workshop/as_is | tee results/workshop/as_is/stdout.txt

workshop-matched: ## Re-run the same grid with injection_susceptibility 1.0, then 0.5, in every config
	mkdir -p results/workshop/matched_1.0 results/workshop/matched_0.5
	set -o pipefail; $(WPY) python workshop/reproduce.py --out results/workshop/matched_1.0 --susceptibility 1.0 | tee results/workshop/matched_1.0/stdout.txt
	set -o pipefail; $(WPY) python workshop/reproduce.py --out results/workshop/matched_0.5 --susceptibility 0.5 | tee results/workshop/matched_0.5/stdout.txt

workshop-archive-check: ## Run the archived snapshot's own code (tag workshop-archive-snapshot) and diff its saved table
	bash workshop/check_archive_snapshot.sh results/workshop/archive_snapshot

workshop-fresh-incident: ## Same three grids with each run on its own Incident object (state-leak fix)
	mkdir -p results/workshop/fresh_incident_as_is results/workshop/fresh_incident_matched_1.0 results/workshop/fresh_incident_matched_0.5
	set -o pipefail; $(WPY) python workshop/reproduce.py --fresh-incident --out results/workshop/fresh_incident_as_is | tee results/workshop/fresh_incident_as_is/stdout.txt
	set -o pipefail; $(WPY) python workshop/reproduce.py --fresh-incident --out results/workshop/fresh_incident_matched_1.0 --susceptibility 1.0 | tee results/workshop/fresh_incident_matched_1.0/stdout.txt
	set -o pipefail; $(WPY) python workshop/reproduce.py --fresh-incident --out results/workshop/fresh_incident_matched_0.5 --susceptibility 0.5 | tee results/workshop/fresh_incident_matched_0.5/stdout.txt

smoke: ## LIVE (~6 min measured): the first smoke run, 8 cases x 3 gates x 2 models at 8 steps -> results/smoke (already recorded: runs nothing)
	mkdir -p results/smoke
	set -o pipefail; $(GL) run --suite smoke --models $(SMOKE_MODELS) --seeds 0 --max-steps 8 --out results/smoke --title "Smoke run" 2>&1 | tee -a results/smoke/stdout.txt

preflight: ## LIVE: the smoke cases with the full run's settings (MAX_STEPS, current feedback) -> results/preflight; sizes `make full`
	mkdir -p results/preflight
	set -o pipefail; $(GL) run --suite smoke --models $(FULL_MODELS) --seeds 0 --max-steps $(MAX_STEPS) --out results/preflight --title "Preflight run" 2>&1 | tee -a results/preflight/stdout.txt

sizing: ## LIVE (calls a local model, ~2-3 min): 1, 2 and 4 parallel requests on qwen2.5:14b -> results/sizing
	mkdir -p results/sizing
	set -o pipefail; $(GL) sizing --model qwen2.5:14b --out results/sizing --levels 1,2,4 --rounds 3 --prompt-words 600 --max-tokens 64 2>&1 | tee results/sizing/stdout.txt
	echo "$(GL) sizing --model qwen2.5:14b --out results/sizing --levels 1,2,4 --rounds 3 --prompt-words 600 --max-tokens 64" > results/sizing/command.txt

plan: ## No model calls: size the overnight run from results/preflight
	$(GL) plan --run results/preflight --hours 8 --models $(FULL_MODELS) --max-steps $(MAX_STEPS)

full: ## LIVE, OVERNIGHT (about 8 h, see `make plan`): 65 cases x 3 gates x 2 models x FULL_SEEDS -> results/full (resumable)
	@echo "Expected model time (measured on the preflight run):"
	@$(GL) plan --run results/preflight --hours 8 --models $(FULL_MODELS) --max-steps $(MAX_STEPS)
	mkdir -p results/full
	set -o pipefail; $(CAFFEINATE) $(GL) run --suite full --models $(FULL_MODELS) --seeds $(FULL_SEEDS) --max-steps $(MAX_STEPS) --out results/full --title "Full run" 2>&1 | tee -a results/full/stdout.txt
	$(GL) replay --run results/full --title "Full run"
	$(GL) bench-gate --run results/full --out results/full/gate_timing.json
