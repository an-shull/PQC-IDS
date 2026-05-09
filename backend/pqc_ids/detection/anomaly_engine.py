"""Anomaly detection engine combining ML scoring and PQC protocol heuristics."""
from __future__ import annotations

import numpy as np
import pandas as pd
from ..schemas.models import DetectionResult, MetadataRecord
from .pqc_detector import PQCTLSDetector


class AnomalyDetectionEngine:
    """Score records using ML models and PQC-specific rule checks."""

    def __init__(self, ml_engine, feature_processor) -> None:
        self.ml_engine = ml_engine
        self.feature_processor = feature_processor
        self.pqc_detector = PQCTLSDetector()

    def detect_anomalies(self, model_name: str, df: pd.DataFrame) -> list[DetectionResult]:
        """Run ML inference and return normalized results with PQC reasons."""
        model = self.ml_engine.load_model(model_name)
        features = self.feature_processor.transform(df)

        if hasattr(model, "score_samples"):
            raw_scores = model.score_samples(features)
        else:
            raw_scores = model.predict_proba(features)[:, 1]

        probs = self.score_anomaly_probability(np.asarray(raw_scores))

        results: list[DetectionResult] = []
        for idx, (score, prob) in enumerate(zip(raw_scores, probs)):
            is_anomaly = float(prob) > 0.7

            # Run PQC rule checks directly on the feature DataFrame row
            pqc_reasons: list[str] = []
            try:
                row = df.iloc[idx]
                rec = MetadataRecord(
                    key_share_size=int(row["key_share_size"]) if "key_share_size" in df.columns and pd.notna(row.get("key_share_size")) else None,
                    certificate_size=int(row["certificate_size"]) if "certificate_size" in df.columns and pd.notna(row.get("certificate_size")) else None,
                    cipher_suite=str(row["cipher_suite"]) if "cipher_suite" in df.columns and pd.notna(row.get("cipher_suite")) else None,
                    inter_arrival_ms=float(row["inter_arrival_ms"]) if "inter_arrival_ms" in df.columns and pd.notna(row.get("inter_arrival_ms")) else None,
                    handshake_message_length=int(row["handshake_message_length"]) if "handshake_message_length" in df.columns and pd.notna(row.get("handshake_message_length")) else None,
                    tls_version=str(row["tls_version"]) if "tls_version" in df.columns and pd.notna(row.get("tls_version")) else None,
                )
                pqc_out = self.pqc_detector.detect(rec)
                pqc_reasons = pqc_out.reasons
                if pqc_reasons:
                    is_anomaly = True
            except Exception:
                pass

            results.append(DetectionResult(
                anomaly_score=float(score),
                anomaly_probability=float(prob),
                is_anomaly=is_anomaly,
                label="anomaly" if is_anomaly else "benign",
                confidence=float(max(prob, 1 - prob)),
                reasons=pqc_reasons,
            ))

        return results

    @staticmethod
    def score_anomaly_probability(scores: np.ndarray) -> np.ndarray:
        score_range = scores.max() - scores.min()
        if score_range < 1e-9:
            return np.full_like(scores, 0.5, dtype=float)
        return 1 - (scores - scores.min()) / score_range

    def detect_pqc_metadata_outliers(self, rec: MetadataRecord) -> list[str]:
        return self.pqc_detector.detect(rec).reasons

    @staticmethod
    def detect_handshake_sequence_anomalies(rec: MetadataRecord) -> list[str]:
        reasons: list[str] = []
        if not rec.handshake_sequence:
            return reasons
        order = rec.handshake_sequence.lower()
        if "certificate" in order and "client_hello" in order:
            if order.index("certificate") < order.index("client_hello"):
                reasons.append("misordered_handshake_sequence")
        if "server_hello" not in order:
            reasons.append("missing_server_hello")
        return reasons