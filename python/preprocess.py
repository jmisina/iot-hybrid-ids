"""
Streaming preprocessor for IoT-23 Zeek conn.log.labeled files.

Outputs:
1. Clean, chronologically sorted stream CSVs in data/processed/:
   - capture_34_1_stream.csv
   - capture_1_1_stream.csv
   - capture_48_1_stream.csv
2. Offline training & validation feature CSVs (for StandardScaler + GMM):
   - train_benign_features.csv  (pure Benign traffic from first 70% of Capture-1-1 & Capture-34-1)
   - val_mixed_features.csv     (remaining 30% of Capture-1-1 & Capture-34-1 for threshold tuning)
3. Summary statistics JSON:
   - dataset_summary.json
"""

from collections import Counter, defaultdict, deque
import csv
import json
import math
from pathlib import Path
import time
from typing import Dict, List, Tuple

import numpy as np


SCENARIO_MAP = {
    "CTU-IoT-Malware-Capture-34-1": "capture_34_1",
    "CTU-IoT-Malware-Capture-1-1": "capture_1_1",
    "CTU-IoT-Malware-Capture-48-1": "capture_48_1",
}

STREAM_COLUMNS = [
    "ts",
    "orig_h",
    "orig_p",
    "resp_h",
    "resp_p",
    "proto",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "missed_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "is_anomaly",
    "detailed_label",
]

FEATURE_COLUMNS = [
    # Continuous / count per-flow metrics
    "duration",
    "orig_bytes",
    "resp_bytes",
    "missed_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    # Asymmetry ratios
    "bytes_ratio",
    "pkts_ratio",
    # Sliding-window (15s) behavioral IP features
    "win_flow_count",
    "win_unique_dst_ports",
    "win_unique_dst_ips",
    "win_s0_rej_ratio",
    # Temporal / sequential IP features
    "ip_evol_iat",
    "ip_iat_std",
    # IoT service port flags
    "is_mqtt",
    "is_http",
    "is_https",
    "is_dns",
    "is_ssh",
    "is_telnet",
    "is_dhcp",
    # One-hot transport protocol
    "proto_tcp",
    "proto_udp",
    "proto_icmp",
    # One-hot TCP connection state
    "state_SF",
    "state_S0",
    "state_REJ",
    "state_RSTO",
    "state_RSTR",
    "state_RSTOS0",
    "state_S1",
    "state_OTH",
]

SCAN_STATES = {"S0", "REJ", "RSTR", "RSTOS0"}


def _parse_float(val: str) -> float:
    if val == "-" or val == "(empty)" or not val:
        return 0.0
    try:
        return float(val)
    except ValueError:
        return 0.0


def _parse_int(val: str) -> int:
    if val == "-" or val == "(empty)" or not val:
        return 0
    try:
        return int(float(val))
    except ValueError:
        return 0


def parse_zeek_file(path: Path) -> Tuple[List[tuple], Dict]:
    """Parse a Zeek conn.log.labeled file, returning chronologically sorted records and stats."""
    records: List[tuple] = []
    label_counts: Counter = Counter()
    detailed_counts: Counter = Counter()
    malformed = 0

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line or line[0] == "#":
                continue
            parts = line.split()
            if len(parts) < 22:
                malformed += 1
                continue

            # Standard Zeek conn.log.labeled has 23 tokens when split on whitespace:
            # 0:ts 1:uid 2:orig_h 3:orig_p 4:resp_h 5:resp_p 6:proto 7:service
            # 8:duration 9:orig_bytes 10:resp_bytes 11:conn_state 12:local_orig
            # 13:local_resp 14:missed_bytes 15:history 16:orig_pkts 17:orig_ip_bytes
            # 18:resp_pkts 19:resp_ip_bytes 20:tunnel_parents 21:label 22:detailed-label
            ts = _parse_float(parts[0])
            orig_h = parts[2]
            orig_p = _parse_int(parts[3])
            resp_h = parts[4]
            resp_p = _parse_int(parts[5])
            proto = parts[6].lower()
            duration = _parse_float(parts[8])
            orig_bytes = _parse_float(parts[9])
            resp_bytes = _parse_float(parts[10])
            conn_state = parts[11]
            missed_bytes = _parse_float(parts[14])
            orig_pkts = _parse_int(parts[16])
            orig_ip_bytes = _parse_int(parts[17])
            resp_pkts = _parse_int(parts[18])
            resp_ip_bytes = _parse_int(parts[19])

            raw_label = parts[21]
            detailed = parts[22] if len(parts) > 22 else "-"
            is_anomaly = 0 if raw_label.lower() == "benign" else 1

            label_counts[raw_label] += 1
            detailed_counts[f"{raw_label}:{detailed}"] += 1

            records.append(
                (
                    ts,
                    orig_h,
                    orig_p,
                    resp_h,
                    resp_p,
                    proto,
                    duration,
                    orig_bytes,
                    resp_bytes,
                    conn_state,
                    missed_bytes,
                    orig_pkts,
                    orig_ip_bytes,
                    resp_pkts,
                    resp_ip_bytes,
                    is_anomaly,
                    detailed,
                )
            )

    # Sort chronologically by timestamp (Zeek logs flows on termination)
    records.sort(key=lambda r: r[0])

    stats = {
        "total_flows": len(records),
        "malformed_lines": malformed,
        "benign_flows": sum(1 for r in records if r[15] == 0),
        "malicious_flows": sum(1 for r in records if r[15] == 1),
        "ts_min": records[0][0] if records else None,
        "ts_max": records[-1][0] if records else None,
        "duration_hours": round((records[-1][0] - records[0][0]) / 3600.0, 2)
        if len(records) >= 2
        else 0.0,
        "label_counts": dict(label_counts),
        "detailed_label_counts": dict(detailed_counts),
    }
    return records, stats


def write_stream_csv(records: List[tuple], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(STREAM_COLUMNS)
        writer.writerows(records)


class SlidingWindowFeatureExtractor:
    """
    Canonical stateful feature extractor (15s sliding window per source IP).
    Designed to mirror the C++20 online engine 1:1.
    """

    def __init__(self, window_sec: float = 15.0) -> None:
        self.window_sec = window_sec
        # orig_h -> deque of (ts, resp_h, resp_p, is_scan_state)
        self._win: Dict[str, deque] = defaultdict(deque)
        # orig_h -> last_ts
        self._last_ts: Dict[str, float] = {}
        # (orig_h, resp_h, resp_p) -> deque of recent IATs (max 16)
        self._pair_last_ts: Dict[Tuple[str, str, int], float] = {}
        self._pair_iats: Dict[Tuple[str, str, int], deque] = defaultdict(
            lambda: deque(maxlen=16)
        )

    def reset(self) -> None:
        self._win.clear()
        self._last_ts.clear()
        self._pair_last_ts.clear()
        self._pair_iats.clear()

    def extract(self, rec: tuple) -> List[float]:
        (
            ts,
            orig_h,
            _orig_p,
            resp_h,
            resp_p,
            proto,
            duration,
            orig_bytes,
            resp_bytes,
            conn_state,
            missed_bytes,
            orig_pkts,
            orig_ip_bytes,
            resp_pkts,
            resp_ip_bytes,
            _is_anomaly,
            _detailed,
        ) = rec

        # Update 15s sliding window for orig_h
        q = self._win[orig_h]
        cutoff = ts - self.window_sec
        while q and q[0][0] < cutoff:
            q.popleft()
        is_scan = 1 if conn_state in SCAN_STATES else 0
        q.append((ts, resp_h, resp_p, is_scan))

        win_flow_count = float(len(q))
        unique_ports = len({item[2] for item in q})
        unique_ips = len({item[1] for item in q})
        scan_count = sum(item[3] for item in q)
        win_s0_rej_ratio = scan_count / win_flow_count if win_flow_count > 0 else 0.0

        # Inter-arrival time per source IP
        prev_ts = self._last_ts.get(orig_h)
        ip_evol_iat = max(0.0, ts - prev_ts) if prev_ts is not None else 0.0
        self._last_ts[orig_h] = ts

        # Inter-arrival std per (orig_h, resp_h, resp_p) for C&C beaconing
        pair_key = (orig_h, resp_h, resp_p)
        pair_prev = self._pair_last_ts.get(pair_key)
        if pair_prev is not None:
            self._pair_iats[pair_key].append(max(0.0, ts - pair_prev))
        self._pair_last_ts[pair_key] = ts

        iats = self._pair_iats[pair_key]
        if len(iats) >= 2:
            mean_iat = sum(iats) / len(iats)
            var_iat = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
            ip_iat_std = math.sqrt(var_iat)
        else:
            ip_iat_std = -1.0

        bytes_ratio = (orig_bytes + 1.0) / (resp_bytes + 1.0)
        pkts_ratio = (orig_pkts + 1.0) / (resp_pkts + 1.0)

        return [
            duration,
            orig_bytes,
            resp_bytes,
            missed_bytes,
            float(orig_pkts),
            float(orig_ip_bytes),
            float(resp_pkts),
            float(resp_ip_bytes),
            bytes_ratio,
            pkts_ratio,
            win_flow_count,
            float(unique_ports),
            float(unique_ips),
            win_s0_rej_ratio,
            ip_evol_iat,
            ip_iat_std,
            1.0 if resp_p in (1883, 8883) else 0.0,
            1.0 if resp_p in (80, 8080) else 0.0,
            1.0 if resp_p == 443 else 0.0,
            1.0 if resp_p == 53 else 0.0,
            1.0 if resp_p == 22 else 0.0,
            1.0 if resp_p == 23 else 0.0,
            1.0 if resp_p in (67, 68) else 0.0,
            1.0 if proto == "tcp" else 0.0,
            1.0 if proto == "udp" else 0.0,
            1.0 if proto == "icmp" else 0.0,
            1.0 if conn_state == "SF" else 0.0,
            1.0 if conn_state == "S0" else 0.0,
            1.0 if conn_state == "REJ" else 0.0,
            1.0 if conn_state == "RSTO" else 0.0,
            1.0 if conn_state == "RSTR" else 0.0,
            1.0 if conn_state == "RSTOS0" else 0.0,
            1.0 if conn_state == "S1" else 0.0,
            1.0
            if conn_state not in ("SF", "S0", "REJ", "RSTO", "RSTR", "RSTOS0", "S1")
            else 0.0,
        ]


def build_offline_splits(
    scenario_records: Dict[str, List[tuple]], processed_dir: Path
) -> Dict:
    """
    Build leakage-free offline training (pure Benign) and validation (mixed)
    feature datasets from Capture-1-1 and Capture-34-1 (leaving Capture-48-1
    100% untouched for pure streaming benchmark evaluation).
    """
    train_path = processed_dir / "train_benign_features.csv"
    val_path = processed_dir / "val_mixed_features.csv"

    train_count = 0
    val_benign = 0
    val_malicious = 0

    header = FEATURE_COLUMNS + ["is_anomaly", "detailed_label", "scenario"]

    with (
        train_path.open("w", newline="", encoding="utf-8") as f_train,
        val_path.open("w", newline="", encoding="utf-8") as f_val,
    ):
        w_train = csv.writer(f_train)
        w_val = csv.writer(f_val)
        w_train.writerow(header)
        w_val.writerow(header)

        for name in ("capture_1_1", "capture_34_1"):
            recs = scenario_records.get(name, [])
            if not recs:
                continue
            extractor = SlidingWindowFeatureExtractor(window_sec=15.0)
            split_idx = int(len(recs) * 0.70)

            for idx, rec in enumerate(recs):
                feats = extractor.extract(rec)
                is_anom = rec[15]
                detailed = rec[16]
                if idx < split_idx:
                    # Strictly pure Benign traffic for unsupervised GMM training
                    if is_anom == 0:
                        w_train.writerow(feats + [0, detailed, name])
                        train_count += 1
                else:
                    w_val.writerow(feats + [is_anom, detailed, name])
                    if is_anom == 0:
                        val_benign += 1
                    else:
                        val_malicious += 1

    return {
        "train_benign_rows": train_count,
        "val_mixed_rows": val_benign + val_malicious,
        "val_benign_rows": val_benign,
        "val_malicious_rows": val_malicious,
        "feature_count": len(FEATURE_COLUMNS),
        "feature_names": FEATURE_COLUMNS,
    }


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    raw_dir = root / "data" / "raw"
    processed_dir = root / "data" / "processed"
    processed_dir.mkdir(parents=True, exist_ok=True)

    summary = {"scenarios": {}}
    loaded_for_splits: Dict[str, List[tuple]] = {}

    for folder_name, short_name in SCENARIO_MAP.items():
        src = raw_dir / folder_name / "conn.log.labeled"
        if not src.exists():
            print(f"[WARN] Missing {src}, skipping.")
            continue

        t0 = time.time()
        print(f"[PARSE] {folder_name} ...")
        records, stats = parse_zeek_file(src)
        out_csv = processed_dir / f"{short_name}_stream.csv"
        write_stream_csv(records, out_csv)
        dt = time.time() - t0

        stats["stream_csv"] = str(out_csv.relative_to(root))
        stats["parse_time_sec"] = round(dt, 2)
        summary["scenarios"][short_name] = stats

        print(
            f"[OK]    {short_name}: {stats['total_flows']:,} flows "
            f"(Benign={stats['benign_flows']:,}, Malicious={stats['malicious_flows']:,}) "
            f"in {dt:.1f}s"
        )

        # Keep only 1-1 and 34-1 in memory for train/val feature splits
        if short_name in ("capture_1_1", "capture_34_1"):
            loaded_for_splits[short_name] = records
        del records

    print("[SPLIT] Building offline train_benign_features.csv and val_mixed_features.csv ...")
    t1 = time.time()
    summary["offline_splits"] = build_offline_splits(loaded_for_splits, processed_dir)
    print(
        f"[OK]    Train Benign={summary['offline_splits']['train_benign_rows']:,}, "
        f"Val Mixed={summary['offline_splits']['val_mixed_rows']:,} "
        f"in {time.time() - t1:.1f}s"
    )

    summary_path = processed_dir / "dataset_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[DONE]  Summary saved to {summary_path}")


if __name__ == "__main__":
    main()
