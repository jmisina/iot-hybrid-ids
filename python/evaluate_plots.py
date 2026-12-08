"""
Generate publication-ready PNG plots and LaTeX summary tables from results/benchmark_summary.json.
"""

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    results_dir = root / "results"
    summary_path = results_dir / "benchmark_summary.json"
    if not summary_path.exists():
        raise FileNotFoundError(
            f"{summary_path} not found. Run python/run_benchmarks.py first."
        )

    reports = json.loads(summary_path.read_text(encoding="utf-8"))
    plots_dir = results_dir / "plots"
    plots_dir.mkdir(parents=True, exist_ok=True)

    # 1. Throughput comparison chart per scenario (C++ modes)
    cpp_reports = [r for r in reports if r.get("implementation") == "cpp"]
    scenarios = sorted({r["scenario"] for r in cpp_reports})
    modes = ["heuristic", "knncad", "cascade", "weighted"]

    if cpp_reports:
        x = np.arange(len(scenarios))
        width = 0.2
        fig, ax = plt.subplots(figsize=(9, 4.8))
        for i, mode in enumerate(modes):
            vals = []
            for s in scenarios:
                match = [r for r in cpp_reports if r["scenario"] == s and r["mode"] == mode]
                vals.append(match[0]["throughput_flows_per_sec"] if match else 0.0)
            ax.bar(x + (i - 1.5) * width, vals, width, label=mode)

        ax.set_ylabel("Przepustowość [przepływy/s]")
        ax.set_title("Porównanie przepustowości trybów detekcji (C++20)")
        ax.set_xticks(x)
        ax.set_xticklabels(scenarios)
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.5)
        fig.tight_layout()
        fig.savefig(plots_dir / "throughput_cpp_modes.png", dpi=200)
        plt.close(fig)

        # 2. Latency p50 & p95 chart for C++ modes
        fig, ax = plt.subplots(figsize=(9, 4.8))
        for i, mode in enumerate(modes):
            vals = []
            for s in scenarios:
                match = [r for r in cpp_reports if r["scenario"] == s and r["mode"] == mode]
                vals.append(match[0]["latency_us"]["p50_us"] if match else 0.0)
            ax.bar(x + (i - 1.5) * width, vals, width, label=f"{mode} (p50)")

        ax.set_ylabel("Mediana latencji p50 [µs]")
        ax.set_title("Mediana czasu przetwarzania pojedynczego przepływu (C++20)")
        ax.set_xticks(x)
        ax.set_xticklabels(scenarios)
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.5)
        fig.tight_layout()
        fig.savefig(plots_dir / "latency_p50_cpp.png", dpi=200)
        plt.close(fig)

    # 3. Export LaTeX table snippet for referat.tex
    lines = [
        r"\begin{table}[H]",
        r"\centering",
        r"\caption{Zestawienie wyników jakościowych i wydajnościowych systemu hybrydowego}",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{@{}lllccccccc@{}}",
        r"\toprule",
        r"\textbf{Scenariusz} & \textbf{Silnik} & \textbf{Tryb} & \textbf{Przepustowość [flow/s]} & \textbf{Offload [\%]} & \textbf{p50 [$\mu$s]} & \textbf{RAM [MB]} & \textbf{Acc} & \textbf{F1 (kl. 1)} & \textbf{Macro F1} \\ \midrule",
    ]
    for r in reports:
        m = r["metrics"]
        lines.append(
            f"{r['scenario'].replace('_', r'\\_')} & {r['implementation']} & {r['mode']} & "
            f"{r['throughput_flows_per_sec']:,.1f} & {r['tier1_offload_ratio_pct']:.1f}\\% & "
            f"{r['latency_us']['p50_us']:.1f} & {r['resources']['peak_ram_mb']:.1f} & "
            f"{m['accuracy']:.4f} & {m['f1_malicious']:.4f} & {m['macro_f1']:.4f} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}}", r"\end{table}"])

    tex_out = results_dir / "benchmark_table.tex"
    tex_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[DONE] Saved plots to {plots_dir} and LaTeX table to {tex_out}")


if __name__ == "__main__":
    main()
