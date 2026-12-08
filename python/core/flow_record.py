"""FlowRecord data model and memory-efficient streaming CSV reader."""

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional


@dataclass(slots=True)
class FlowRecord:
    ts: float
    orig_h: str
    orig_p: int
    resp_h: str
    resp_p: int
    proto: str
    duration: float
    orig_bytes: float
    resp_bytes: float
    conn_state: str
    missed_bytes: float
    orig_pkts: int
    orig_ip_bytes: int
    resp_pkts: int
    resp_ip_bytes: int
    is_anomaly: int = 0
    detailed_label: str = "-"


def iter_stream_csv(path: Path, max_flows: Optional[int] = None) -> Iterator[FlowRecord]:
    """Yield FlowRecord objects line-by-line without loading the file into RAM."""
    count = 0
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if header is None:
            return
        for row in reader:
            if not row:
                continue
            yield FlowRecord(
                ts=float(row[0]),
                orig_h=row[1],
                orig_p=int(row[2]),
                resp_h=row[3],
                resp_p=int(row[4]),
                proto=row[5],
                duration=float(row[6]),
                orig_bytes=float(row[7]),
                resp_bytes=float(row[8]),
                conn_state=row[9],
                missed_bytes=float(row[10]),
                orig_pkts=int(row[11]),
                orig_ip_bytes=int(row[12]),
                resp_pkts=int(row[13]),
                resp_ip_bytes=int(row[14]),
                is_anomaly=int(row[15]),
                detailed_label=row[16],
            )
            count += 1
            if max_flows is not None and count >= max_flows:
                break
