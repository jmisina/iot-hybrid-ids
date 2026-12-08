"""
Benchmark orchestrator running the ablation matrix across scenarios and modes
for both the C++20 engine and the Python reference implementation.
Saves structured JSON reports into results/.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys


SCENARIOS = {
    "capture_34_1": "data/processed/capture_34_1_stream.csv",
    "capture_1_1": "data/processed/capture_1_1_stream.csv",
    "capture_48_1": "data/processed/capture_48_1_stream.csv",
}
MODES = ["heuristic", "knncad", "cascade", "weighted"]


def find_cpp_binary(root: Path) -> Path | None:
    candidates = [
        root / "cpp" / "build" / "iot_hybrid_guard.exe",
        root / "cpp" / "build" / "iot_hybrid_guard",
        root / "cpp" / "build" / "Release" / "iot_hybrid_guard.exe",
        Path("/app/bin/iot_hybrid_guard"),
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    p = argparse.ArgumentParser(description="Run IoT-HybridGuard ablation benchmarks")
    p.add_argument(
        "--scenarios",
        nargs="+",
        choices=list(SCENARIOS.keys()),
        default=["capture_34_1", "capture_1_1", "capture_48_1"],
    )
    p.add_argument(
        "--modes",
        nargs="+",
        choices=MODES,
        default=MODES,
    )
    p.add_argument(
        "--engines",
        nargs="+",
        choices=["cpp", "python"],
        default=["cpp", "python"],
    )
    p.add_argument(
        "--python-max-flows",
        type=int,
        default=100000,
        help="Optional flow cap for slow Python streaming runs on multi-million captures (0 = unlimited)",
    )
    args = p.parse_args()

    results_dir = root / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    cpp_bin = find_cpp_binary(root)

    all_reports = []

    for scen in args.scenarios:
        csv_path = root / SCENARIOS[scen]
        if not csv_path.exists():
            print(f"[SKIP] Missing {csv_path}")
            continue

        for engine in args.engines:
            if engine == "cpp" and cpp_bin is None:
                print("[WARN] C++ binary not found, skipping cpp engine.")
                continue

            for mode in args.modes:
                out_json = results_dir / f"{scen}_{engine}_{mode}.json"
                if engine == "cpp":
                    cmd = [
                        str(cpp_bin),
                        "--mode",
                        mode,
                        "--input",
                        str(csv_path),
                        "--config",
                        str(root / "configs" / "heuristics.json"),
                        "--scaler",
                        str(root / "models" / "scaler.json"),
                        "--model",
                        str(root / "models" / "knncad_ref.json"),
                        "--output",
                        str(out_json),
                    ]
                else:
                    cmd = [
                        sys.executable,
                        str(root / "python" / "hybrid_runner.py"),
                        "--mode",
                        mode,
                        "--input",
                        str(csv_path),
                        "--output",
                        str(out_json),
                    ]
                    if args.python_max_flows > 0 and scen != "capture_34_1":
                        cmd.extend(["--max-flows", str(args.python_max_flows)])

                print(f"[RUN]  {scen} | {engine} | {mode}")
                subprocess.run(cmd, cwd=root, check=True)
                data = json.loads(out_json.read_text(encoding="utf-8"))
                data["scenario"] = scen
                all_reports.append(data)

    summary_path = results_dir / "benchmark_summary.json"
    summary_path.write_text(json.dumps(all_reports, indent=2), encoding="utf-8")
    print(f"[DONE] Saved {len(all_reports)} reports to {summary_path}")


if __name__ == "__main__":
    main()
