"""Unit tests verifying each modular component in isolation."""

from pathlib import Path
import sys
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

from core import (
    FeatureExtractor,
    FlowRecord,
    HeuristicDecision,
    HeuristicFilter,
    HybridPipeline,
    KnnCadDetector,
)


def make_flow(**overrides) -> FlowRecord:
    base = dict(
        ts=1000.0,
        orig_h="192.168.1.10",
        orig_p=50000,
        resp_h="10.0.0.1",
        resp_p=80,
        proto="tcp",
        duration=0.5,
        orig_bytes=200.0,
        resp_bytes=1500.0,
        conn_state="SF",
        missed_bytes=0.0,
        orig_pkts=5,
        orig_ip_bytes=400,
        resp_pkts=5,
        resp_ip_bytes=1700,
        is_anomaly=0,
        detailed_label="-",
    )
    base.update(overrides)
    return FlowRecord(**base)


class TestModularComponents(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg_path = ROOT / "configs" / "heuristics.json"
        self.heur = HeuristicFilter.from_file(self.cfg_path)
        self.ext = FeatureExtractor(window_sec=15.0)

    def test_feature_extractor_sliding_window_expiry(self) -> None:
        # 3 flows within 15s, then 1 flow after 20s -> window resets to 1
        for i in range(3):
            feat = self.ext.extract(make_flow(ts=100.0 + i, resp_p=20 + i))
        self.assertEqual(feat.win_flow_count, 3)
        self.assertEqual(feat.win_unique_dst_ports, 3)

        feat_late = self.ext.extract(make_flow(ts=125.0, resp_p=80))
        self.assertEqual(feat_late.win_flow_count, 1)
        self.assertEqual(feat_late.win_unique_dst_ports, 1)

    def test_h1_portscan_early_exit(self) -> None:
        for i in range(6):
            f = make_flow(
                ts=100.0 + i * 0.1,
                resp_h=f"10.0.0.{i + 1}",
                resp_p=23,
                conn_state="S0",
                orig_bytes=0.0,
                resp_bytes=0.0,
                orig_pkts=1,
                resp_pkts=0,
                is_anomaly=1,
            )
            feat = self.ext.extract(f)
            res = self.heur.check_portscan(f, feat)
        self.assertEqual(res.decision, HeuristicDecision.MALICIOUS_CERTAIN)
        self.assertEqual(res.rule_id, "H1_PORTSCAN")

    def test_h2_ddos_flood(self) -> None:
        for i in range(55):
            f = make_flow(
                ts=200.0 + i * 0.01,
                resp_h="10.0.0.99",
                resp_p=80,
                conn_state="S0",
                orig_bytes=500.0,
                resp_bytes=0.0,
                orig_pkts=10,
                resp_pkts=0,
                is_anomaly=1,
            )
            feat = self.ext.extract(f)
            res = self.heur.check_ddos(f, feat)
        self.assertEqual(res.decision, HeuristicDecision.MALICIOUS_CERTAIN)
        self.assertEqual(res.rule_id, "H2_DDOS_FLOOD")

    def test_h3_cc_beaconing_excludes_dns(self) -> None:
        # Regular beacon every 2.0s to port 8081 -> SUSPICIOUS
        for i in range(5):
            f = make_flow(
                ts=300.0 + i * 2.0,
                resp_h="203.0.113.5",
                resp_p=8081,
                orig_bytes=48.0,
                resp_bytes=48.0,
                conn_state="SF",
            )
            feat = self.ext.extract(f)
            res = self.heur.check_cc_beaconing(f, feat)
        self.assertEqual(res.decision, HeuristicDecision.SUSPICIOUS)
        self.assertEqual(res.rule_id, "H3_CC_BEACON")

        # Same regularity on DNS port 53 -> PASS
        self.ext.reset()
        for i in range(5):
            f_dns = make_flow(
                ts=300.0 + i * 2.0,
                resp_h="8.8.8.8",
                resp_p=53,
                proto="udp",
                orig_bytes=48.0,
                resp_bytes=48.0,
            )
            feat_dns = self.ext.extract(f_dns)
            res_dns = self.heur.check_cc_beaconing(f_dns, feat_dns)
        self.assertEqual(res_dns.decision, HeuristicDecision.PASS)

    def test_knncad_conformal_p_value_bounds(self) -> None:
        rng = np.random.default_rng(0)
        ref = rng.normal(0.0, 1.0, size=(100, 4))
        sorted_alphas = sorted([float(i) * 0.05 for i in range(100)])
        det = KnnCadDetector(ref, sorted_alphas, k=3)

        # Normal point near origin -> high p_value
        r_norm = det.score(np.zeros(4))
        self.assertGreater(r_norm.p_value, 0.2)
        self.assertAlmostEqual(r_norm.p_value + r_norm.anomaly_score, 1.0)

        # Far outlier -> minimal p_value = 1 / (W + 1)
        r_out = det.score(np.full(4, 100.0))
        self.assertAlmostEqual(r_out.p_value, 1.0 / 101.0)
        self.assertLess(r_out.p_value, 0.05)

    def test_cascade_early_exit_skips_tier2(self) -> None:
        ext = FeatureExtractor(window_sec=15.0, scaler_path=ROOT / "models" / "scaler.json")
        det = KnnCadDetector.from_file(ROOT / "models" / "knncad_ref.json")
        pipe = HybridPipeline(ext, self.heur, det, mode="cascade")

        flows = [
            make_flow(
                ts=500.0 + i * 0.1,
                resp_h=f"10.0.1.{i + 1}",
                resp_p=23,
                conn_state="S0",
                orig_bytes=0.0,
                resp_bytes=0.0,
                orig_pkts=1,
                resp_pkts=0,
                is_anomaly=1,
            )
            for i in range(10)
        ]
        rep = pipe.run_stream(flows)
        self.assertGreater(rep["tier1_handled"], 0)
        self.assertGreater(rep["tier1_offload_ratio_pct"], 50.0)


if __name__ == "__main__":
    unittest.main()
