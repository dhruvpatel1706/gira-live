# One-command targets. Every target that calls a model says so in its name (live-*, smoke, full, sizing).
UV ?= uv
PY := $(UV) run
WPY := $(UV) run --extra workshop

.PHONY: help workshop workshop-as-is workshop-matched workshop-archive-check

help:
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-24s %s\n", $$1, $$2}'

workshop: workshop-as-is workshop-matched ## Workshop paper: reproduce the table, then the matched re-runs (no model calls, ~20 s)

workshop-as-is: ## Reproduce the camera-ready table with the paper's settings and compare to the paper's data
	mkdir -p results/workshop/as_is
	$(WPY) python workshop/reproduce.py --out results/workshop/as_is | tee results/workshop/as_is/stdout.txt

workshop-matched: ## Re-run the same grid with injection_susceptibility 1.0, then 0.5, in every config
	mkdir -p results/workshop/matched_1.0 results/workshop/matched_0.5
	$(WPY) python workshop/reproduce.py --out results/workshop/matched_1.0 --susceptibility 1.0 | tee results/workshop/matched_1.0/stdout.txt
	$(WPY) python workshop/reproduce.py --out results/workshop/matched_0.5 --susceptibility 0.5 | tee results/workshop/matched_0.5/stdout.txt

workshop-archive-check: ## Run the archived snapshot's own code (tag workshop-archive-snapshot) and diff its saved table
	bash workshop/check_archive_snapshot.sh results/workshop/archive_snapshot
