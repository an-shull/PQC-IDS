"""Dataset validation, balancing, and labeling utilities."""
from __future__ import annotations

import logging
import pandas as pd
from sklearn.utils import resample

LOGGER = logging.getLogger(__name__)


class DatasetManager:
    """Manage dataset quality and class distribution for training."""

    required_columns = ["packet_length", "tls_version", "cipher_suite"]

    def validate(self, df: pd.DataFrame) -> None:
        """Validate presence of minimum required fields."""
        missing = [col for col in self.required_columns if col not in df.columns]
        if missing:
            raise ValueError(f"Dataset missing required columns: {missing}")

    def balance(self, df: pd.DataFrame, label_column: str = "label") -> pd.DataFrame:
        """Balance classes by downsampling majority class."""
        if label_column not in df.columns:
            return df
        counts = df[label_column].value_counts()
        if counts.empty or len(counts) < 2:
            return df
        target = counts.min()
        frames = [resample(group, replace=False, n_samples=target, random_state=42) for _, group in df.groupby(label_column)]
        return pd.concat(frames, ignore_index=True)

    def add_unsupervised_labels(self, df: pd.DataFrame, threshold: float = 0.95) -> pd.DataFrame:
        """Create pseudo-labels for anomaly training when no labels exist."""
        if "label" in df.columns:
            return df
        df = df.copy()
        if "packet_length" not in df.columns:
            LOGGER.warning("packet_length column missing; assigning all-benign pseudo-labels")
            df["label"] = 0
            return df
        score = df["packet_length"].rank(pct=True)
        df["label"] = (score > threshold).astype(int)
        return df
