"""Tier 1 Heuristic Filter (Fast Path, O(1)) derived from part1."""

from dataclasses import dataclass
from enum import Enum
import json
from pathlib import Path
from typing import Dict, Set

from .feature_extractor import ExtractedFeatures
from .flow_record import FlowRecord


class HeuristicDecision(str, Enum):
    PASS = "PASS"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS_CERTAIN = "MALICIOUS_CERTAIN"


@dataclass(slots=True)
class HeuristicResult:
    decision: HeuristicDecision
    rule_id: str
    score: float


class HeuristicFilter:
    """
    Modular rule-based detector implementing:
    - H1: Vertical & Horizontal PortScan (from part1, extended with window features)
    - H2: DDoS / Volumetric & Asymmetric Flooding (improved over part1)
    - H3: C&C Beaconing periodicity check (reduces FP vs part1)
    """

    def __init__(self, config: Dict) -> None:
        ps = config["portscan"]
        self.scan_states: Set[str] = set(ps["scan_states"])
        self.ps_max_orig_bytes = float(ps["max_orig_bytes"])
        self.ps_max_resp_bytes = float(ps["max_resp_bytes"])
        self.ps_min_unique_ports = int(ps["min_unique_dst_ports"])
        self.ps_min_unique_ips = int(ps["min_unique_dst_ips"])
        self.ps_min_s0_ratio = float(ps["min_s0_rej_ratio"])
        self.ps_min_win_flows = int(ps["min_win_flows"])

        dd = config["ddos"]
        self.dd_high_flows = int(dd["high_win_flow_count"])
        self.dd_low_flows = int(dd["low_win_flow_count"])
        self.dd_min_pkts_ratio = float(dd["min_pkts_ratio"])
        self.dd_high_orig_bytes = float(dd["high_orig_bytes_no_resp"])
        self.dd_max_iat = float(dd["max_iat_sec"])

        cc = config["cc_beaconing"]
        self.cc_min_flows = int(cc["min_win_flow_count"])
        self.cc_max_orig_bytes = float(cc["max_orig_bytes"])
        self.cc_max_iat_std = float(cc["max_iat_std"])
        self.cc_exclude_dns = bool(cc["exclude_dns"])
        self.cc_exclude_dhcp = bool(cc["exclude_dhcp"])

    @classmethod
    def from_file(cls, config_path: Path) -> "HeuristicFilter":
        return cls(json.loads(config_path.read_text(encoding="utf-8")))

    def check_portscan(self, flow: FlowRecord, feat: ExtractedFeatures) -> HeuristicResult:
        if (
            flow.conn_state in self.scan_states
            and flow.orig_bytes < self.ps_max_orig_bytes
            and flow.resp_bytes <= self.ps_max_resp_bytes
        ):
            scale_hit = (
                feat.win_unique_dst_ports >= self.ps_min_unique_ports
                or feat.win_unique_dst_ips >= self.ps_min_unique_ips
                or (
                    feat.win_flow_count >= self.ps_min_win_flows
                    and feat.win_s0_rej_ratio >= self.ps_min_s0_ratio
                )
            )
            if scale_hit:
                return HeuristicResult(HeuristicDecision.MALICIOUS_CERTAIN, "H1_PORTSCAN", 1.0)
        return HeuristicResult(HeuristicDecision.PASS, "NONE", 0.0)

    def check_ddos(self, flow: FlowRecord, feat: ExtractedFeatures) -> HeuristicResult:
        if feat.win_flow_count >= self.dd_high_flows and (
            feat.pkts_ratio >= self.dd_min_pkts_ratio or flow.resp_pkts == 0
        ):
            return HeuristicResult(HeuristicDecision.MALICIOUS_CERTAIN, "H2_DDOS_FLOOD", 1.0)
        if (flow.orig_bytes > self.dd_high_orig_bytes and flow.resp_bytes == 0.0) or (
            feat.win_flow_count >= self.dd_low_flows and feat.ip_evol_iat < self.dd_max_iat
        ):
            return HeuristicResult(HeuristicDecision.SUSPICIOUS, "H2_DDOS_SUSP", 0.65)
        return HeuristicResult(HeuristicDecision.PASS, "NONE", 0.0)

    def check_cc_beaconing(self, flow: FlowRecord, feat: ExtractedFeatures) -> HeuristicResult:
        if (self.cc_exclude_dns and feat.is_dns) or (self.cc_exclude_dhcp and feat.is_dhcp):
            return HeuristicResult(HeuristicDecision.PASS, "NONE", 0.0)
        if (
            feat.win_flow_count >= self.cc_min_flows
            and flow.orig_bytes < self.cc_max_orig_bytes
            and 0.0 <= feat.ip_iat_std < self.cc_max_iat_std
        ):
            return HeuristicResult(HeuristicDecision.SUSPICIOUS, "H3_CC_BEACON", 0.60)
        return HeuristicResult(HeuristicDecision.PASS, "NONE", 0.0)

    def evaluate(self, flow: FlowRecord, feat: ExtractedFeatures) -> HeuristicResult:
        """Evaluate H1 -> H2 -> H3 in priority order (Early-Exit on MALICIOUS_CERTAIN)."""
        r1 = self.check_portscan(flow, feat)
        if r1.decision == HeuristicDecision.MALICIOUS_CERTAIN:
            return r1

        r2 = self.check_ddos(flow, feat)
        if r2.decision == HeuristicDecision.MALICIOUS_CERTAIN:
            return r2

        r3 = self.check_cc_beaconing(flow, feat)

        if r2.decision == HeuristicDecision.SUSPICIOUS:
            return r2
        if r3.decision == HeuristicDecision.SUSPICIOUS:
            return r3
        return HeuristicResult(HeuristicDecision.PASS, "NONE", 0.0)
