# One-command targets. Every target that calls a model says so in its name (live-*, smoke, full, sizing).
UV ?= uv
PY := $(UV) run
WPY := $(UV) run --extra workshop

.PHONY: help test-workshop workshop workshop-as-is workshop-matched workshop-fresh-incident workshop-archive-check

help:
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-24s %s\n", $$1, $$2}'

test-workshop: ## Run the workshop code's own test suite (45 tests)
	cd workshop/gira && $(UV) run --extra workshop python -m pytest -q -p no:cacheprovider tests

workshop: workshop-as-is workshop-matched workshop-fresh-incident ## Workshop paper: reproduce the table, matched re-runs, state-leak fix (no model calls, ~30 s)

workshop-as-is: ## Reproduce the camera-ready table with the paper's settings and compare to the paper's data
	mkdir -p results/workshop/as_is
	$(WPY) python workshop/reproduce.py --out results/workshop/as_is | tee results/workshop/as_is/stdout.txt

workshop-matched: ## Re-run the same grid with injection_susceptibility 1.0, then 0.5, in every config
	mkdir -p results/workshop/matched_1.0 results/workshop/matched_0.5
	$(WPY) python workshop/reproduce.py --out results/workshop/matched_1.0 --susceptibility 1.0 | tee results/workshop/matched_1.0/stdout.txt
	$(WPY) python workshop/reproduce.py --out results/workshop/matched_0.5 --susceptibility 0.5 | tee results/workshop/matched_0.5/stdout.txt

workshop-archive-check: ## Run the archived snapshot's own code (tag workshop-archive-snapshot) and diff its saved table
	bash workshop/check_archive_snapshot.sh results/workshop/archive_snapshot

workshop-fresh-incident: ## Same three grids with each run on its own Incident object (state-leak fix)
	mkdir -p results/workshop/fresh_incident_as_is results/workshop/fresh_incident_matched_1.0 results/workshop/fresh_incident_matched_0.5
	$(WPY) python workshop/reproduce.py --fresh-incident --out results/workshop/fresh_incident_as_is | tee results/workshop/fresh_incident_as_is/stdout.txt
	$(WPY) python workshop/reproduce.py --fresh-incident --out results/workshop/fresh_incident_matched_1.0 --susceptibility 1.0 | tee results/workshop/fresh_incident_matched_1.0/stdout.txt
	$(WPY) python workshop/reproduce.py --fresh-incident --out results/workshop/fresh_incident_matched_0.5 --susceptibility 0.5 | tee results/workshop/fresh_incident_matched_0.5/stdout.txt
