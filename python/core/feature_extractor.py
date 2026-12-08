"""Stateful streaming feature extractor (15s sliding window per source IP + StandardScaler)."""

from collections import defaultdict, deque
from dataclasses import dataclass
import json
import math
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

from .flow_record import FlowRecord


SCAN_STATES = frozenset({"S0", "REJ", "RSTR", "RSTOS0"})


@dataclass(slots=True)
class ExtractedFeatures:
    """Raw behavioral features for Tier 1 heuristics + scaled vector for Tier 2 KNN-CAD."""

    bytes_ratio: float
    pkts_ratio: float
    win_flow_count: int
    win_unique_dst_ports: int
    win_unique_dst_ips: int
    win_s0_rej_ratio: float
    ip_evol_iat: float
    ip_iat_std: float
    is_dns: bool
    is_dhcp: bool
    raw_vector: List[float]


class FeatureExtractor:
    """Computes the canonical 34-feature vector and applies offline StandardScaler."""

    def __init__(self, window_sec: float = 15.0, scaler_path: Optional[Path] = None) -> None:
        self.window_sec = window_sec
        self._win: Dict[str, deque] = defaultdict(deque)
        self._last_ts: Dict[str, float] = {}
        self._pair_last_ts: Dict[Tuple[str, str, int], float] = {}
        self._pair_iats: Dict[Tuple[str, str, int], deque] = defaultdict(
            lambda: deque(maxlen=16)
        )

        self.log1p_indices: List[int] = list(range(16))
        self.mean: Optional[np.ndarray] = None
        self.scale: Optional[np.ndarray] = None
        if scaler_path is not None:
            self.load_scaler(scaler_path)

    def load_scaler(self, scaler_path: Path) -> None:
        payload = json.loads(scaler_path.read_text(encoding="utf-8"))
        self.log1p_indices = [int(i) for i in payload["log1p_indices"]]
        self.mean = np.asarray(payload["mean"], dtype=np.float64)
        self.scale = np.asarray(payload["scale"], dtype=np.float64)

    def reset(self) -> None:
        self._win.clear()
        self._last_ts.clear()
        self._pair_last_ts.clear()
        self._pair_iats.clear()

    def extract(self, flow: FlowRecord) -> ExtractedFeatures:
        # 1. Update 15s sliding window per source IP
        q = self._win[flow.orig_h]
        cutoff = flow.ts - self.window_sec
        while q and q[0][0] < cutoff:
            q.popleft()
        is_scan = 1 if flow.conn_state in SCAN_STATES else 0
        q.append((flow.ts, flow.resp_h, flow.resp_p, is_scan))

        win_flow_count = len(q)
        unique_ports = len({item[2] for item in q})
        unique_ips = len({item[1] for item in q})
        scan_count = sum(item[3] for item in q)
        win_s0_rej_ratio = scan_count / win_flow_count if win_flow_count > 0 else 0.0

        # 2. Inter-arrival time per source IP
        prev_ts = self._last_ts.get(flow.orig_h)
        ip_evol_iat = max(0.0, flow.ts - prev_ts) if prev_ts is not None else 0.0
        self._last_ts[flow.orig_h] = flow.ts

        # 3. Inter-arrival std per (orig_h, resp_h, resp_p) for C&C beaconing
        pair_key = (flow.orig_h, flow.resp_h, flow.resp_p)
        pair_prev = self._pair_last_ts.get(pair_key)
        if pair_prev is not None:
            self._pair_iats[pair_key].append(max(0.0, flow.ts - pair_prev))
        self._pair_last_ts[pair_key] = flow.ts

        iats = self._pair_iats[pair_key]
        if len(iats) >= 2:
            mean_iat = sum(iats) / len(iats)
            var_iat = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
            ip_iat_std = math.sqrt(var_iat)
        else:
            ip_iat_std = -1.0

        bytes_ratio = (flow.orig_bytes + 1.0) / (flow.resp_bytes + 1.0)
        pkts_ratio = (flow.orig_pkts + 1.0) / (flow.resp_pkts + 1.0)
        is_dns = flow.resp_p == 53
        is_dhcp = flow.resp_p in (67, 68)

        raw = [
            flow.duration,
            flow.orig_bytes,
            flow.resp_bytes,
            flow.missed_bytes,
            float(flow.orig_pkts),
            float(flow.orig_ip_bytes),
            float(flow.resp_pkts),
            float(flow.resp_ip_bytes),
            bytes_ratio,
            pkts_ratio,
            float(win_flow_count),
            float(unique_ports),
            float(unique_ips),
            win_s0_rej_ratio,
            ip_evol_iat,
            ip_iat_std,
            1.0 if flow.resp_p in (1883, 8883) else 0.0,
            1.0 if flow.resp_p in (80, 8080) else 0.0,
            1.0 if flow.resp_p == 443 else 0.0,
            1.0 if is_dns else 0.0,
            1.0 if flow.resp_p == 22 else 0.0,
            1.0 if flow.resp_p == 23 else 0.0,
            1.0 if is_dhcp else 0.0,
            1.0 if flow.proto == "tcp" else 0.0,
            1.0 if flow.proto == "udp" else 0.0,
            1.0 if flow.proto == "icmp" else 0.0,
            1.0 if flow.conn_state == "SF" else 0.0,
            1.0 if flow.conn_state == "S0" else 0.0,
            1.0 if flow.conn_state == "REJ" else 0.0,
            1.0 if flow.conn_state == "RSTO" else 0.0,
            1.0 if flow.conn_state == "RSTR" else 0.0,
            1.0 if flow.conn_state == "RSTOS0" else 0.0,
            1.0 if flow.conn_state == "S1" else 0.0,
            1.0
            if flow.conn_state not in ("SF", "S0", "REJ", "RSTO", "RSTR", "RSTOS0", "S1")
            else 0.0,
        ]

        return ExtractedFeatures(
            bytes_ratio=bytes_ratio,
            pkts_ratio=pkts_ratio,
            win_flow_count=win_flow_count,
            win_unique_dst_ports=unique_ports,
            win_unique_dst_ips=unique_ips,
            win_s0_rej_ratio=win_s0_rej_ratio,
            ip_evol_iat=ip_evol_iat,
            ip_iat_std=ip_iat_std,
            is_dns=is_dns,
            is_dhcp=is_dhcp,
            raw_vector=raw,
        )

    def scale_vector(self, raw_vector: List[float]) -> np.ndarray:
        """Apply log1p(max(0, x)) on indices 0..15 and StandardScaler."""
        vec = np.asarray(raw_vector, dtype=np.float64)
        for idx in self.log1p_indices:
            v = vec[idx]
            vec[idx] = math.log1p(v) if v > 0.0 else 0.0
        if self.mean is not None and self.scale is not None:
            vec = (vec - self.mean) / self.scale
        return vec
