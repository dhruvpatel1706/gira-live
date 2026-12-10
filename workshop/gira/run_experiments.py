#!/usr/bin/env python3
"""
Main entry point for GIRA experiments.

Runs full experiment suite, generates figures, and outputs results.
"""

import sys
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
    
    # Run experiments
    print("\n🔬 Phase 1: Running experiments...")
    runner = ExperimentRunner(seed=42, max_steps=20)
    results = runner.run_all_experiments(output_dir=str(results_dir))
    
    print(f"\n📊 Completed {len(results)} experiment runs")
    
    # Generate figures
    print("\n🎨 Phase 2: Generating publication figures...")
    generate_all_figures(
        results_file=str(results_dir / "experiment_results.json"),
        output_dir=str(results_dir)
    )
    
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
