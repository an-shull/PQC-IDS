"""
Live network capture — streams packets in real time, scores each one,
and stores anomalies to PostgreSQL so the dashboard updates live.

Usage:
    python live_capture.py --interface "WiFi" --interval 10
"""
import argparse
import os
import sys
import logging

os.environ["PATH"] += r";C:\Program Files\Wireshark"
sys.path.insert(0, ".")

import pyshark
import joblib
import pandas as pd
import numpy as np

from backend.pqc_ids.extraction.metadata_extractor import MetadataExtractor
from backend.pqc_ids.db.database import DatabaseClient
from backend.pqc_ids.core.config import get_settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOGGER = logging.getLogger("live_capture")

PIPELINE_PATH = "models/feature_pipeline.joblib"
MODEL_PATH    = "models/isolation_forest.joblib"
TSHARK        = r"C:\Program Files\Wireshark\tshark.exe"

# Columns the pipeline was trained WITHOUT — drop these before scoring
DROP_COLS = {"id", "created_at", "timestamp", "src_ip", "dst_ip",
             "ja3", "ja3s", "sni", "extra", "label"}


def score_records(records, pipeline, model, threshold):
    """Convert records to DataFrame, score, return (probs, anomaly_count)."""
    rows = []
    for r in records:
        if hasattr(r, "__dict__"):
            rows.append(r.__dict__)
        elif hasattr(r, "_asdict"):
            rows.append(r._asdict())
        else:
            rows.append(dict(r))

    df = pd.DataFrame(rows)
    drop = [c for c in df.columns if c in DROP_COLS]
    X = df.drop(columns=drop, errors="ignore")

    X_t = pipeline.transform(X)
    scores = model.score_samples(X_t)

    score_range = scores.max() - scores.min()
    if score_range < 1e-9:
        probs = np.full(len(scores), 0.5)
    else:
        probs = 1 - (scores - scores.min()) / score_range

    anomaly_count = int((probs > threshold).sum())
    return probs, anomaly_count


def run(interface: str, interval: int, threshold: float) -> None:
    settings = get_settings()
    db       = DatabaseClient(settings.database_url)
    extractor = MetadataExtractor()

    if not os.path.exists(PIPELINE_PATH) or not os.path.exists(MODEL_PATH):
        LOGGER.error("Models not found — run training first.")
        sys.exit(1)

    pipeline = joblib.load(PIPELINE_PATH)
    model    = joblib.load(MODEL_PATH)
    LOGGER.info("Models loaded. Interface=%s  interval=%ds  threshold=%.2f",
                interface, interval, threshold)

    total_stored = 0

    while True:
        LOGGER.info("Capturing %d seconds of traffic...", interval)
        capture = pyshark.LiveCapture(
            interface=interface,
            tshark_path=TSHARK,
            bpf_filter="tcp port 443",
        )

        records = []
        try:
            capture.sniff(timeout=interval)
            for pkt in capture._packets:
                rec = extractor.extract(pkt)
                if rec is not None:
                    records.append(rec)
        except Exception as e:
            LOGGER.warning("Capture error: %s", e)
        finally:
            try:
                capture.close()
            except Exception:
                pass

        if not records:
            LOGGER.info("No TLS packets this interval — keep browsing!")
            continue

        LOGGER.info("Captured %d TLS records — scoring...", len(records))

        try:
            probs, anomaly_count = score_records(records, pipeline, model, threshold)

            # Store to DB
            stored = db.store_metadata(records)
            total_stored += stored

            LOGGER.info(
                "✓ Scored %d  |  Anomalies: %d  |  Stored: %d  |  Total in DB: %d",
                len(records), anomaly_count, stored, total_stored + 44954
            )

            for i, (rec, prob) in enumerate(zip(records, probs)):
                if prob > threshold:
                    LOGGER.warning(
                        "  ANOMALY #%d  prob=%.3f  port=%s→%s  cipher=%s",
                        i + 1, prob,
                        getattr(rec, "src_port", "?"),
                        getattr(rec, "dst_port", "?"),
                        getattr(rec, "cipher_suite", "?"),
                    )

        except Exception as e:
            LOGGER.error("Scoring/storage failed: %s", e)
            import traceback; traceback.print_exc()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PQC-IDS Live Capture")
    parser.add_argument("--interface", default="WiFi")
    parser.add_argument("--interval",  type=int,   default=10)
    parser.add_argument("--threshold", type=float, default=0.70)
    args = parser.parse_args()
    run(args.interface, args.interval, args.threshold)