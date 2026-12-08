"""CLI runner for the modular Python reference implementation of IoT-HybridGuard."""

import argparse
import json
from pathlib import Path
import sys

# Ensure python/ is on sys.path when invoked from repository root
sys.path.insert(0, str(Path(__file__).resolve().parent))

from core import (
    FeatureExtractor,
    HeuristicFilter,
    HybridPipeline,
    KnnCadDetector,
    iter_stream_csv,
)


def parse_args() -> argparse.Namespace:
    root = Path(__file__).resolve().parent.parent
    p = argparse.ArgumentParser(description="IoT-HybridGuard Python Reference Runner")
    p.add_argument(
        "--mode",
        choices=["heuristic", "knncad", "cascade", "weighted"],
        default="cascade",
        help="Detection pipeline mode",
    )
    p.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Path to processed *_stream.csv file",
    )
    p.add_argument(
        "--config",
        type=Path,
        default=root / "configs" / "heuristics.json",
    )
    p.add_argument(
        "--scaler",
        type=Path,
        default=root / "models" / "scaler.json",
    )
    p.add_argument(
        "--model",
        type=Path,
        default=root / "models" / "knncad_ref.json",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to save JSON report",
    )
    p.add_argument(
        "--max-flows",
        type=int,
        default=None,
        help="Optional limit on number of flows to process",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf-8"))

    extractor = FeatureExtractor(
        window_sec=float(cfg.get("window_sec", 15.0)),
        scaler_path=args.scaler,
    )
    heuristics = HeuristicFilter(cfg)
    knncad = KnnCadDetector.from_file(args.model)

    pipeline = HybridPipeline(
        extractor=extractor,
        heuristics=heuristics,
        knncad=knncad,
        mode=args.mode,
        weighted_heuristic_weight=float(cfg["fusion"]["weighted_heuristic_weight"]),
        weighted_threshold=float(cfg["fusion"]["weighted_threshold"]),
    )

    flows = iter_stream_csv(args.input, max_flows=args.max_flows)
    report = pipeline.run_stream(flows, sample_latency_stride=1)
    report["input_file"] = str(args.input)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")

    m = report["metrics"]
    cm = report["confusion_matrix"]
    lat = report["latency_us"]
    res = report["resources"]
    print(
        f"[PYTHON | {args.mode:9s}] flows={report['total_flows']:,} | "
        f"time={report['elapsed_sec']:.2f}s | "
        f"thr={report['throughput_flows_per_sec']:,.1f} flow/s | "
        f"offload={report['tier1_offload_ratio_pct']:.1f}% | "
        f"Acc={m['accuracy']:.4f} F1={m['f1_malicious']:.4f} MacroF1={m['macro_f1']:.4f} | "
        f"TN={cm['tn']} FP={cm['fp']} FN={cm['fn']} TP={cm['tp']} | "
        f"p50={lat['p50_us']:.1f}us p95={lat['p95_us']:.1f}us | "
        f"RAM={res['peak_ram_mb']:.1f}MB"
    )


if __name__ == "__main__":
    main()
