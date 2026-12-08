"""Hybrid Decision Pipeline supporting heuristic, knncad, cascade, and weighted modes."""

from collections import Counter, defaultdict
from dataclasses import dataclass
import time
from typing import Dict, Iterable, List

from .feature_extractor import FeatureExtractor
from .flow_record import FlowRecord
from .heuristic_filter import HeuristicDecision, HeuristicFilter
from .knncad_detector import KnnCadDetector
from .resource_monitor import ResourceMonitor, summarize_latencies_us


VALID_MODES = ("heuristic", "knncad", "cascade", "weighted")


@dataclass(slots=True)
class FlowDecision:
    is_anomaly_pred: int
    score: float
    handled_by: str
    rule_id: str


class HybridPipeline:
    """
    Orchestrates Tier 1 (Heuristics) and Tier 2 (KNN-CAD) in one of 4 modes:
    - heuristic: Tier 1 only
    - knncad:    Tier 2 only (baseline from part2)
    - cascade:   Early-Exit hybrid (Tier 1 MALICIOUS_CERTAIN skips Tier 2;
                 SUSPICIOUS lowers p-value significance to epsilon_suspicious)
    - weighted:  Parallel weighted fusion (both tiers run on every flow)
    """

    def __init__(
        self,
        extractor: FeatureExtractor,
        heuristics: HeuristicFilter,
        knncad: KnnCadDetector,
        mode: str = "cascade",
        weighted_heuristic_weight: float = 0.4,
        weighted_threshold: float = 0.5,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode '{mode}'. Choose from {VALID_MODES}")
        self.extractor = extractor
        self.heuristics = heuristics
        self.knncad = knncad
        self.mode = mode
        self.w_h = float(weighted_heuristic_weight)
        self.w_thresh = float(weighted_threshold)

    def process_flow(self, flow: FlowRecord) -> FlowDecision:
        feat = self.extractor.extract(flow)

        if self.mode == "heuristic":
            h = self.heuristics.evaluate(flow, feat)
            pred = 1 if h.decision != HeuristicDecision.PASS else 0
            return FlowDecision(pred, h.score, "tier1", h.rule_id)

        if self.mode == "knncad":
            x_s = self.extractor.scale_vector(feat.raw_vector)
            k = self.knncad.score(x_s)
            pred = 1 if k.p_value < self.knncad.epsilon_pass else 0
            return FlowDecision(pred, k.anomaly_score, "tier2", "KNNCAD")

        if self.mode == "cascade":
            h = self.heuristics.evaluate(flow, feat)
            if h.decision == HeuristicDecision.MALICIOUS_CERTAIN:
                return FlowDecision(1, h.score, "tier1", h.rule_id)

            x_s = self.extractor.scale_vector(feat.raw_vector)
            k = self.knncad.score(x_s)
            eps = (
                self.knncad.epsilon_suspicious
                if h.decision == HeuristicDecision.SUSPICIOUS
                else self.knncad.epsilon_pass
            )
            pred = 1 if k.p_value < eps else 0
            rule_tag = f"{h.rule_id}+KNNCAD" if h.decision == HeuristicDecision.SUSPICIOUS else "KNNCAD"
            return FlowDecision(pred, k.anomaly_score, "tier2", rule_tag)

        # weighted mode
        h = self.heuristics.evaluate(flow, feat)
        x_s = self.extractor.scale_vector(feat.raw_vector)
        k = self.knncad.score(x_s)
        fused = self.w_h * h.score + (1.0 - self.w_h) * k.anomaly_score
        pred = 1 if fused >= self.w_thresh else 0
        return FlowDecision(pred, fused, "both", f"{h.rule_id}+KNNCAD")

    def run_stream(
        self, flows: Iterable[FlowRecord], sample_latency_stride: int = 1
    ) -> Dict:
        self.extractor.reset()
        monitor = ResourceMonitor(interval_sec=0.1)

        tp = tn = fp = fn = 0
        tier1_handled = 0
        tier2_handled = 0
        rule_counts: Counter = Counter()
        per_label: Dict[str, List[int]] = defaultdict(lambda: [0, 0])  # [detected, total]
        latencies_us: List[float] = []

        monitor.start()
        t_start = time.perf_counter()

        total = 0
        for flow in flows:
            t0 = time.perf_counter()
            dec = self.process_flow(flow)
            dt_us = (time.perf_counter() - t0) * 1e6

            if sample_latency_stride <= 1 or (total % sample_latency_stride == 0):
                latencies_us.append(dt_us)

            total += 1
            if dec.handled_by == "tier1":
                tier1_handled += 1
            else:
                tier2_handled += 1
            rule_counts[dec.rule_id] += 1

            y_true = flow.is_anomaly
            y_pred = dec.is_anomaly_pred
            if y_true == 1 and y_pred == 1:
                tp += 1
            elif y_true == 0 and y_pred == 0:
                tn += 1
            elif y_true == 0 and y_pred == 1:
                fp += 1
            else:
                fn += 1

            lbl_key = f"{'Malicious' if y_true else 'Benign'}:{flow.detailed_label}"
            per_label[lbl_key][1] += 1
            if y_pred == y_true:
                per_label[lbl_key][0] += 1

        elapsed_sec = time.perf_counter() - t_start
        res_stats = monitor.stop()

        acc = (tp + tn) / total if total else 0.0
        prec1 = tp / (tp + fp) if (tp + fp) else 0.0
        rec1 = tp / (tp + fn) if (tp + fn) else 0.0
        f1_1 = 2 * prec1 * rec1 / (prec1 + rec1) if (prec1 + rec1) else 0.0

        prec0 = tn / (tn + fn) if (tn + fn) else 0.0
        rec0 = tn / (tn + fp) if (tn + fp) else 0.0
        f1_0 = 2 * prec0 * rec0 / (prec0 + rec0) if (prec0 + rec0) else 0.0

        macro_f1 = 0.5 * (f1_0 + f1_1)
        pos_n = tp + fn
        neg_n = tn + fp
        weighted_f1 = ((neg_n * f1_0) + (pos_n * f1_1)) / total if total else 0.0

        throughput = total / elapsed_sec if elapsed_sec > 0 else 0.0
        offload_ratio = (tier1_handled / total * 100.0) if total else 0.0

        per_label_summary = {
            k: {
                "correct": v[0],
                "total": v[1],
                "accuracy": round(v[0] / v[1], 4) if v[1] else 0.0,
            }
            for k, v in sorted(per_label.items())
        }

        return {
            "implementation": "python",
            "mode": self.mode,
            "total_flows": total,
            "elapsed_sec": round(elapsed_sec, 4),
            "throughput_flows_per_sec": round(throughput, 2),
            "tier1_handled": tier1_handled,
            "tier2_handled": tier2_handled,
            "tier1_offload_ratio_pct": round(offload_ratio, 2),
            "metrics": {
                "accuracy": round(acc, 6),
                "precision_malicious": round(prec1, 6),
                "recall_malicious": round(rec1, 6),
                "f1_malicious": round(f1_1, 6),
                "f1_benign": round(f1_0, 6),
                "macro_f1": round(macro_f1, 6),
                "weighted_f1": round(weighted_f1, 6),
            },
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
            "latency_us": summarize_latencies_us(latencies_us),
            "resources": res_stats,
            "rule_triggers": dict(rule_counts),
            "per_label_accuracy": per_label_summary,
        }
