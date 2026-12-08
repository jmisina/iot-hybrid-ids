"""Tier 2 Probabilistic Detector: KNN-CAD (Conformal Anomaly Detection) from part2."""

from bisect import bisect_left
from dataclasses import dataclass
import json
from pathlib import Path
from typing import List

import numpy as np


@dataclass(slots=True)
class KnnCadResult:
    alpha: float
    p_value: float
    anomaly_score: float


class KnnCadDetector:
    """
    K-Nearest Neighbors Conformal Anomaly Detection (KNN-CAD).
    Computes Euclidean NCM (sum of k nearest distances in clean Benign window R)
    and maps it to a conformal p-value via O(log W) binary search.
    """

    def __init__(
        self,
        reference_points: np.ndarray,
        sorted_alphas: List[float],
        k: int = 3,
        epsilon_pass: float = 0.05,
        epsilon_suspicious: float = 0.10,
    ) -> None:
        self.reference_points = np.asarray(reference_points, dtype=np.float64)
        self.sorted_alphas = list(sorted_alphas)
        self.k = int(k)
        self.window_size = int(self.reference_points.shape[0])
        self.epsilon_pass = float(epsilon_pass)
        self.epsilon_suspicious = float(epsilon_suspicious)

    @classmethod
    def from_file(cls, model_path: Path) -> "KnnCadDetector":
        payload = json.loads(model_path.read_text(encoding="utf-8"))
        return cls(
            reference_points=np.asarray(payload["reference_points"], dtype=np.float64),
            sorted_alphas=payload["sorted_alphas"],
            k=int(payload["k"]),
            epsilon_pass=float(payload["epsilon_pass"]),
            epsilon_suspicious=float(payload["epsilon_suspicious"]),
        )

    def score(self, x_scaled: np.ndarray) -> KnnCadResult:
        """Compute NCM alpha, conformal p-value, and anomaly_score = 1 - p_value."""
        diff = self.reference_points - x_scaled
        sq_dists = np.einsum("ij,ij->i", diff, diff)
        k_idx = np.argpartition(sq_dists, self.k - 1)[: self.k]
        alpha = float(np.sum(np.sqrt(np.maximum(0.0, sq_dists[k_idx]))))

        idx_ge = bisect_left(self.sorted_alphas, alpha)
        count_ge = self.window_size - idx_ge
        p_value = (count_ge + 1.0) / (self.window_size + 1.0)
        return KnnCadResult(alpha=alpha, p_value=p_value, anomaly_score=1.0 - p_value)
