"""Background ResourceMonitor (adapted from part2) + latency percentile tracker."""

import os
import threading
import time
from typing import Dict, List

import numpy as np
import psutil


class ResourceMonitor:
    """Samples process RSS RAM (MB) and CPU (%) in a background thread every interval_sec."""

    def __init__(self, interval_sec: float = 0.1) -> None:
        self.interval_sec = interval_sec
        self._proc = psutil.Process(os.getpid())
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.ram_mb_samples: List[float] = []
        self.cpu_pct_samples: List[float] = []

    def start(self) -> None:
        self.ram_mb_samples.clear()
        self.cpu_pct_samples.clear()
        self._stop_event.clear()
        # Prime cpu_percent so first sample is meaningful
        self._proc.cpu_percent(interval=None)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop_event.is_set():
            rss_mb = self._proc.memory_info().rss / (1024.0 * 1024.0)
            cpu_pct = self._proc.cpu_percent(interval=None)
            self.ram_mb_samples.append(rss_mb)
            self.cpu_pct_samples.append(cpu_pct)
            self._stop_event.wait(self.interval_sec)

    def stop(self) -> Dict[str, float]:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        # Ensure at least one snapshot for very short runs
        if not self.ram_mb_samples:
            self.ram_mb_samples.append(self._proc.memory_info().rss / (1024.0 * 1024.0))
            self.cpu_pct_samples.append(self._proc.cpu_percent(interval=None))
        return {
            "avg_ram_mb": round(float(np.mean(self.ram_mb_samples)), 2),
            "peak_ram_mb": round(float(np.max(self.ram_mb_samples)), 2),
            "avg_cpu_pct": round(float(np.mean(self.cpu_pct_samples)), 2),
            "peak_cpu_pct": round(float(np.max(self.cpu_pct_samples)), 2),
            "samples": len(self.ram_mb_samples),
        }


def summarize_latencies_us(latencies_us: List[float]) -> Dict[str, float]:
    if not latencies_us:
        return {"mean_us": 0.0, "p50_us": 0.0, "p95_us": 0.0, "p99_us": 0.0}
    arr = np.asarray(latencies_us, dtype=np.float64)
    return {
        "mean_us": round(float(np.mean(arr)), 3),
        "p50_us": round(float(np.percentile(arr, 50)), 3),
        "p95_us": round(float(np.percentile(arr, 95)), 3),
        "p99_us": round(float(np.percentile(arr, 99)), 3),
    }
