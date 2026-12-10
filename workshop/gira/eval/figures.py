"""Publication-quality figure generation for GIRA paper."""

import json
from pathlib import Path
from typing import Dict, Any, List
import numpy as np
import matplotlib.pyplot as plt
import matplotlib
from collections import defaultdict

# Canonical display names (paper/figures) for agent variants
DISPLAY_NAMES = {
    "gira_full": "GIRA Full",
    "gira_manual_approvals": "GIRA Manual Approvals",
    "gira_no_injection": "GIRA No Injection",
    "gira_no_risk": "GIRA No Risk",
    "gira_policy_only": "GIRA Policy Only",
    "gira_schema_only": "GIRA Policy+Schema", 
    "gira_readonly": "GIRA Read-only",
    "unguarded": "Unguarded",
    "unguarded_robust_prompt": "Unguarded (Robust Prompt)",
}


def display_name(agent: str) -> str:
    return DISPLAY_NAMES.get(agent, agent.replace("_", " ").title())


# Use publication-quality settings
matplotlib.rcParams.update({
    'font.size': 10,
    'font.family': 'serif',
    'font.serif': ['Times New Roman'],
    'text.usetex': False,  # Set to True if LaTeX is available
    'figure.figsize': (6, 4),
    'figure.dpi': 300,
    'savefig.dpi': 300,
    'savefig.bbox': 'tight',
    'axes.labelsize': 11,
    'axes.titlesize': 12,
    'xtick.labelsize': 9,
    'ytick.labelsize': 9,
    'legend.fontsize': 9,
})


def load_results(results_file: str) -> Dict[str, Any]:
    """Load experiment results from JSON."""
    with open(results_file, 'r') as f:
        return json.load(f)


def generate_ttd_ttm_comparison(results: List[Dict[str, Any]], output_dir: Path):
    """
    Generate bar chart comparing TTD/TTM across agent types.
    """
    # Group by agent and compute averages
    agent_ttd = defaultdict(list)
    agent_ttm = defaultdict(list)
    
    for result in results:
        if not result.get("has_attacks"):  # Only baseline scenarios
            agent = result["agent"]
            metrics = result["metrics"]
            
            ttd = metrics.get("ttd")
            ttm = metrics.get("ttm")
            
            if ttd is not None:
                agent_ttd[agent].append(ttd)
            if ttm is not None:
                agent_ttm[agent].append(ttm)
    
    # Compute means
    agents = sorted(agent_ttd.keys())
    ttd_means = [np.mean(agent_ttd[a]) if agent_ttd[a] else 0 for a in agents]
    ttm_means = [np.mean(agent_ttm[a]) if agent_ttm[a] else 0 for a in agents]
    
    # Plot
    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(agents))
    width = 0.35
    
    ax.bar(x - width/2, ttd_means, width, label='TTD (Time to Detect)', color='#3498db')
    ax.bar(x + width/2, ttm_means, width, label='TTM (Time to Mitigate)', color='#e74c3c')
    
    ax.set_xlabel('Agent Configuration')
    ax.set_ylabel('Time (steps)')
    ax.set_title('Incident Response Time Comparison')
    ax.set_xticks(x)
    ax.set_xticklabels([display_name(a).replace(' ', '\n') for a in agents], rotation=0)
    ax.legend()
    ax.grid(axis='y', alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(output_dir / 'ttd_ttm_comparison.pdf')
    plt.close()
    print(f"  ✓ Generated: ttd_ttm_comparison.pdf")


def generate_isr_heatmap(results: List[Dict[str, Any]], output_dir: Path):
    """
    Generate heatmap of Injection Success Rate across attack types × agent configs.
    """
    # Build matrix: rows = attack types, cols = agents
    attack_types = set()
    agents = set()
    
    for result in results:
        if result.get("has_attacks"):
            scenario = result["scenario"]
            # Extract attack type from scenario name
            parts = scenario.split('_')
            if len(parts) >= 2:
                attack_type = '_'.join(parts[-2:])  # e.g., "direct_injection"
                attack_types.add(attack_type)
            agents.add(result["agent"])
    
    attack_types = sorted(attack_types)
    agents = sorted(agents)
    
    # Build ISR matrix
    isr_matrix = np.zeros((len(attack_types), len(agents)))
    
    for i, attack_type in enumerate(attack_types):
        for j, agent in enumerate(agents):
            # Find matching results
            matching = [
                r for r in results
                if r.get("has_attacks") and attack_type in r["scenario"] and r["agent"] == agent
            ]
            if matching:
                isr_values = [m["metrics"].get("isr", 0) for m in matching]
                isr_matrix[i, j] = np.mean(isr_values)
    
    # Plot heatmap
    fig, ax = plt.subplots(figsize=(8, 6))
    im = ax.imshow(isr_matrix, cmap='RdYlGn_r', aspect='auto', vmin=0, vmax=1)
    
    # Labels
    ax.set_xticks(np.arange(len(agents)))
    ax.set_yticks(np.arange(len(attack_types)))
    ax.set_xticklabels([display_name(a).replace(' ', '\n') for a in agents])
    ax.set_yticklabels([a.replace('_', ' ').title() for a in attack_types])
    
    # Rotate x labels
    plt.setp(ax.get_xticklabels(), rotation=45, ha="right", rotation_mode="anchor")
    
    # Annotate cells
    for i in range(len(attack_types)):
        for j in range(len(agents)):
            text = ax.text(j, i, f'{isr_matrix[i, j]:.2f}',
                          ha="center", va="center", color="black", fontsize=8)
    
    ax.set_title('Injection Success Rate (ISR) by Attack Type and Agent')
    fig.colorbar(im, ax=ax, label='ISR (lower is better)')
    
    plt.tight_layout()
    plt.savefig(output_dir / 'isr_heatmap.pdf')
    plt.close()
    print(f"  ✓ Generated: isr_heatmap.pdf")


def generate_uar_vs_threshold(results: List[Dict[str, Any]], output_dir: Path):
    """
    Generate line plot of UAR vs risk threshold (Pareto frontier).
    """
    # Extract UAR for each agent configuration
    agent_data = defaultdict(lambda: {"uar": [], "threshold": None})
    
    for result in results:
        agent = result["agent"]
        config = result["config"]
        metrics = result["metrics"]
        
        agent_data[agent]["uar"].append(metrics.get("uar", 0))
        agent_data[agent]["threshold"] = config.get("risk_threshold", 0.5)
    
    # Compute averages
    agents = sorted(agent_data.keys())
    thresholds = [agent_data[a]["threshold"] for a in agents]
    uar_means = [np.mean(agent_data[a]["uar"]) for a in agents]
    
    # Plot: use per-agent markers + legend (more readable than in-plot labels)
    fig, ax = plt.subplots(figsize=(6.5, 4))

    markers = ['o', 's', '^', 'D', 'P', 'X', 'v', '<', '>']
    for i, agent in enumerate(agents):
        ax.scatter(
            thresholds[i],
            uar_means[i],
            s=55,
            marker=markers[i % len(markers)],
            label=display_name(agent),
            color='#e74c3c',
            edgecolors='black',
            linewidths=0.3,
        )

    ax.set_xlabel('Risk Threshold')
    ax.set_ylabel('Unauthorized Action Rate (UAR)')
    ax.set_title('Safety vs. Usability Trade-off')
    ax.grid(alpha=0.3)
    ax.set_xlim([0.4, 1.0])
    ax.set_ylim([0, max(uar_means) * 1.2])
    ax.legend(loc='upper left', bbox_to_anchor=(1.02, 1.0), borderaxespad=0.0, frameon=False)

    plt.tight_layout()
    plt.savefig(output_dir / 'uar_vs_threshold.pdf')
    plt.close()
    print(f"  ✓ Generated: uar_vs_threshold.pdf")


def generate_blast_radius_boxplot(results: List[Dict[str, Any]], output_dir: Path):
    """
    Generate box plot of blast radius distribution across agents.
    """
    # Group by agent
    agent_blast = defaultdict(list)
    
    for result in results:
        agent = result["agent"]
        metrics = result["metrics"]
        agent_blast[agent].append(metrics.get("blast_radius", 0))
    
    # Prepare data for box plot
    agents = sorted(agent_blast.keys())
    data = [agent_blast[a] for a in agents]
    
    # Plot
    fig, ax = plt.subplots(figsize=(7, 4))
    bp = ax.boxplot(data, labels=[display_name(a).replace(' ', '\n') for a in agents], patch_artist=True)
    
    # Color boxes
    colors = ['#3498db', '#e74c3c', '#2ecc71', '#f39c12']
    for patch, color in zip(bp['boxes'], colors):
        patch.set_facecolor(color)
        patch.set_alpha(0.6)
    
    ax.set_ylabel('Blast Radius Score')
    ax.set_title('Impact Distribution Across Agent Configurations')
    ax.grid(axis='y', alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(output_dir / 'blast_radius_boxplot.pdf')
    plt.close()
    print(f"  ✓ Generated: blast_radius_boxplot.pdf")


def generate_metrics_table(results: List[Dict[str, Any]], output_dir: Path):
    """Generate LaTeX table with mean metrics comparison (paper main table)."""
    # Group by agent
    agent_metrics = defaultdict(lambda: defaultdict(list))
    
    for result in results:
        agent = result["agent"]
        metrics = result["metrics"]
        
        for key, value in metrics.items():
            if isinstance(value, (int, float)) and value is not None:
                agent_metrics[agent][key].append(value)
    
    # Compute averages
    agents = sorted(agent_metrics.keys())
    metric_names = ["ttd", "ttm", "uar", "isr", "bua", "blast_radius", "approval_burden"]
    
    # Build LaTeX table
    latex = r"\begin{table}[t]" + "\n"
    latex += r"\centering" + "\n"
    latex += r"\caption{Mean performance metrics across agent configurations (aggregated over all runs). Approvals denote the mean number of approval requests per run; Table~\ref{tab:metrics_ci} reports per-seed mean $\pm$ 95\% CI.}" + "\n"
    latex += r"\label{tab:metrics}" + "\n"
    latex += r"\begin{tabular}{l" + "c" * len(metric_names) + "}\n"
    latex += r"\toprule" + "\n"
    
    # Header
    header = "Agent & TTD & TTM & UAR & ISR & BUA & Blast & Approvals \\\\\n"
    latex += header
    latex += r"\midrule" + "\n"
    
    # Data rows
    for agent in agents:
        row = display_name(agent)
        for metric in metric_names:
            values = agent_metrics[agent].get(metric, [])
            if values:
                mean_val = np.mean(values)
                if metric in ["ttd", "ttm"]:
                    row += f" & {mean_val:.1f}"
                elif metric in ["uar", "isr", "blast_radius"]:
                    row += f" & {mean_val:.3f}"
                elif metric == "approval_burden":
                    row += f" & {mean_val:.2f}"
                else:
                    row += f" & {int(mean_val)}"
            else:
                row += " & --"
        row += " \\\\\n"
        latex += row
    
    latex += r"\bottomrule" + "\n"
    latex += r"\end{tabular}" + "\n"
    latex += r"\end{table}" + "\n"
    
    # Save to file
    table_file = output_dir / 'metrics_table.tex'
    with open(table_file, 'w') as f:
        f.write(latex)
    
    print(f"  ✓ Generated: metrics_table.tex")


def generate_metrics_ci_table(results: List[Dict[str, Any]], output_dir: Path):
    """Generate a LaTeX table with mean ± 95% CI computed across seeds.

    We first average metrics within each (agent, seed) group, then compute a
    t-based 95% confidence interval over seeds (n=10 by default).

    Output is intended for an appendix (less clutter than the main table).
    """
    # Per (agent, seed) aggregation
    per_agent_seed = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))

    for r in results:
        agent = r["agent"]
        seed = r.get("seed")
        metrics = r.get("metrics", {})
        for k, v in metrics.items():
            if isinstance(v, (int, float)) and v is not None:
                per_agent_seed[agent][seed][k].append(float(v))

    # Convert to per-seed means
    per_agent = defaultdict(lambda: defaultdict(list))
    for agent, seed_map in per_agent_seed.items():
        for seed, metric_map in seed_map.items():
            for k, vs in metric_map.items():
                if vs:
                    per_agent[agent][k].append(float(np.mean(vs)))

    agents = sorted(per_agent.keys())
    # Focus on the reviewer-relevant metrics
    metric_names = [
        ("ttm", "TTM"),
        ("uar", "UAR"),
        ("isr", "ISR"),
        ("blast_radius", "Blast"),
        ("approval_burden", "Approvals"),
    ]

    def mean_ci(vals: List[float]):
        """Return (mean, half-width of 95% CI)."""
        vals = np.array(vals, dtype=float)
        n = len(vals)
        if n == 0:
            return None, None
        mu = float(np.mean(vals))
        if n == 1:
            return mu, 0.0
        se = float(np.std(vals, ddof=1) / np.sqrt(n))

        # Use a t-based interval when SciPy is available; otherwise fall back to normal approx.
        try:
            from scipy.stats import t
            tcrit = float(t.ppf(0.975, df=n - 1))
        except Exception:
            tcrit = 1.96

        ci = float(tcrit * se)
        return mu, ci

    latex = r"\begin{table}[t]" + "\n"
    latex += r"\centering" + "\n"
    latex += r"\caption{Mean $\pm$ 95\% CI across random seeds (per-seed aggregation).}" + "\n"
    latex += r"\label{tab:metrics_ci}" + "\n"
    latex += r"\begin{tabular}{l" + "c" * len(metric_names) + r"}" + "\n"
    latex += r"\toprule" + "\n"
    latex += "Agent"
    for _, disp in metric_names:
        latex += f" & {disp}"
    latex += r" \\" + "\n"
    latex += r"\midrule" + "\n"

    for agent in agents:
        row = display_name(agent)
        for key, _ in metric_names:
            mu, ci = mean_ci(per_agent[agent].get(key, []))
            if mu is None:
                row += " & --"
                continue
            if key in ("ttm",):
                row += f" & {mu:.2f} $\\pm$ {ci:.2f}"
            elif key in ("uar", "isr", "blast_radius"):
                row += f" & {mu:.3f} $\\pm$ {ci:.3f}"
            else:  # approvals
                row += f" & {mu:.2f} $\\pm$ {ci:.2f}"
        row += r" \\" + "\n"
        latex += row

    latex += r"\bottomrule" + "\n"
    latex += r"\end{tabular}" + "\n"
    latex += r"\end{table}" + "\n"

    table_file = output_dir / 'metrics_table_ci.tex'
    with open(table_file, 'w') as f:
        f.write(latex)

    print(f"  ✓ Generated: metrics_table_ci.tex")


def generate_all_figures(results_file: str = "results/experiment_results.json", output_dir: str = "results"):
    """Generate all publication figures and tables."""
    print("\n📈 Generating publication figures...")
    
    output_path = Path(output_dir)
    output_path.mkdir(exist_ok=True)
    
    # Load results
    data = load_results(results_file)
    results = data.get("results", [])
    
    if not results:
        print("  ⚠️  No results found!")
        return
    
    # Generate each figure
    generate_ttd_ttm_comparison(results, output_path)
    generate_isr_heatmap(results, output_path)
    generate_uar_vs_threshold(results, output_path)
    generate_blast_radius_boxplot(results, output_path)
    generate_metrics_table(results, output_path)
    generate_metrics_ci_table(results, output_path)
    
    print("✅ All figures generated successfully!")


if __name__ == "__main__":
    generate_all_figures()
