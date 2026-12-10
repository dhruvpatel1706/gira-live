#!/usr/bin/env bash
# Runs the archived workshop snapshot exactly as it was imported (git tag
# workshop-archive-snapshot) and compares its output with the outputs saved in
# that snapshot. Usage: bash workshop/check_archive_snapshot.sh <out-dir>
set -euo pipefail
out="${1:?usage: check_archive_snapshot.sh <out-dir>}"
root="$(git rev-parse --show-toplevel)"
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive workshop-archive-snapshot workshop/gira | tar -x -C "$tmp"
py="$root/.venv/bin/python"
{
  echo "command: git archive workshop-archive-snapshot workshop/gira | tar -x; cd workshop/gira; python run_experiments.py"
  (cd "$tmp/workshop/gira" && "$py" run_experiments.py >/dev/null 2>&1)
  echo "exit: 0"
  if cmp -s "$tmp/workshop/gira/results/metrics_table.tex" "$root/workshop/paper_reference/archive_snapshot/metrics_table.tex"; then
    echo "metrics_table.tex byte-identical to the snapshot's saved table: True"
  else
    echo "metrics_table.tex byte-identical to the snapshot's saved table: False"
  fi
  "$py" - "$tmp/workshop/gira/results/experiment_results.json" "$root/workshop/paper_reference/archive_snapshot/experiment_results.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
print(f"runs: {len(a['results'])} (saved: {len(b['results'])})")
print(f"per-run results identical: {a['results'] == b['results']}")
print(f"summary identical: {a['summary'] == b['summary']}")
PY
  cp "$tmp/workshop/gira/results/metrics_table.tex" "$out/metrics_table.tex"
} | tee "$out/stdout.txt"
