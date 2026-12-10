#!/usr/bin/env python3
"""
Main entry point for GIRA experiments.

Runs full experiment suite, generates figures, and outputs results.
"""

import sys
import json
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from eval import ExperimentRunner, generate_all_figures


def main():
    """Run complete GIRA experiment suite."""
    print("="*60)
    print("GIRA: Guarded Incident Response Agent")
    print("Research Implementation & Experiments")
    print("="*60)
    
    # Create results directory
    results_dir = project_root / "results"
    results_dir.mkdir(exist_ok=True)
    
    # Run experiments (multi-seed for confidence estimates)
    print("\n🔬 Phase 1: Running experiments (multi-seed)...")

    # Keep this modest so it finishes quickly on a laptop; increase for final camera-ready.
    seeds = list(range(41, 51))  # 10 seeds

    combined_results = []
    for seed in seeds:
        seed_dir = results_dir / f"seed_{seed}"
        seed_dir.mkdir(exist_ok=True)

        print(f"\n=== Seed {seed} ===")
        runner = ExperimentRunner(seed=seed, max_steps=20)
        runner.run_all_experiments(output_dir=str(seed_dir))

        data = json.loads((seed_dir / "experiment_results.json").read_text())
        for r in data.get("results", []):
            r["seed"] = seed
            combined_results.append(r)

    combined = {
        "experiment_metadata": {
            "seeds": seeds,
            "max_steps": 20,
        },
        "results": combined_results,
    }

    combined_file = results_dir / "experiment_results.json"
    combined_file.write_text(json.dumps(combined, indent=2))

    print(f"\n📊 Completed {len(combined_results)} runs across {len(seeds)} seeds")

    # Generate figures
    print("\n🎨 Phase 2: Generating publication figures...")
    generate_all_figures(results_file=str(combined_file), output_dir=str(results_dir))
    
    # Print summary
    print("\n" + "="*60)
    print("✅ EXPERIMENT COMPLETE!")
    print("="*60)
    print(f"\nResults saved to: {results_dir}")
    print("\nGenerated files:")
    print("  - experiment_results.json  (raw data)")
    print("  - ttd_ttm_comparison.pdf   (response time comparison)")
    print("  - isr_heatmap.pdf          (injection success rates)")
    print("  - uar_vs_threshold.pdf     (safety/usability tradeoff)")
    print("  - blast_radius_boxplot.pdf (impact distribution)")
    print("  - metrics_table.tex        (LaTeX table for paper)")
    print("\nNext steps:")
    print("  1. Review figures in results/")
    print("  2. Include metrics_table.tex in your LaTeX paper")
    print("  3. Run tests: pytest tests/")
    print("="*60)


if __name__ == "__main__":
    main()
