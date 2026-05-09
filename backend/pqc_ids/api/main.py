"""FastAPI application for PQC-aware IDS backend."""
from __future__ import annotations

import logging
from pathlib import Path
import tempfile
import pandas as pd
from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from ..core.config import get_settings
from ..core.exceptions import PQCIDSException
from ..core.logging_config import configure_logging
from ..dataset.manager import DatasetManager
from ..db.database import DatabaseClient
from ..detection.anomaly_engine import AnomalyDetectionEngine
from ..extraction.metadata_extractor import MetadataExtractor
from ..features.processor import FeatureProcessor
from ..ingestion.sources import TrafficIngestion
from ..ml.engine import MLEngine
from ..schemas.models import ReportResponse, TrainRequest
from ..utils.security import validate_upload_file
from .dependencies import require_api_key

configure_logging(get_settings().log_level)
LOGGER = logging.getLogger(__name__)

app = FastAPI(title="PQC IDS API", version="1.0.0")
settings = get_settings()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Lazy singletons — initialised on first request to avoid crashing startup
# when the database is not yet available.
_db_client: DatabaseClient | None = None
_ingestion: TrafficIngestion | None = None
_feature_processor: FeatureProcessor | None = None
_ml_engine: MLEngine | None = None
_anomaly_engine: AnomalyDetectionEngine | None = None


def get_db() -> DatabaseClient:
    global _db_client
    if _db_client is None:
        _db_client = DatabaseClient(settings.database_url)
    return _db_client


def get_ingestion() -> TrafficIngestion:
    global _ingestion
    if _ingestion is None:
        _ingestion = TrafficIngestion(get_db().engine)
    return _ingestion


def get_feature_processor() -> FeatureProcessor:
    global _feature_processor
    if _feature_processor is None:
        _feature_processor = FeatureProcessor()
    return _feature_processor


def get_ml_engine() -> MLEngine:
    global _ml_engine
    if _ml_engine is None:
        _ml_engine = MLEngine(settings.model_dir)
    return _ml_engine


def get_anomaly_engine() -> AnomalyDetectionEngine:
    global _anomaly_engine
    if _anomaly_engine is None:
        _anomaly_engine = AnomalyDetectionEngine(get_ml_engine(), get_feature_processor())
    return _anomaly_engine


_extractor = MetadataExtractor()
_dataset_manager = DatasetManager()


@app.get("/health")
def health() -> dict[str, str]:
    """Health probe endpoint."""
    return {"status": "ok"}


@app.post("/ingest/pcap", dependencies=[Depends(require_api_key)])
async def upload_pcap(file: UploadFile = File(...)) -> dict[str, int]:
    """Upload PCAP and store extracted TLS metadata records."""
    try:
        validate_upload_file(file, settings.max_pcap_size_mb)
        suffix = Path(file.filename or "capture.pcap").suffix
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(await file.read())
            tmp_path = tmp.name
        records = [rec for packet in get_ingestion().from_pcap(tmp_path) if (rec := _extractor.extract(packet)) is not None]
        stored = get_db().store_metadata(records)
        return {"records_ingested": stored}
    except PQCIDSException as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        LOGGER.error("pcap ingestion failed", extra={"error": str(exc)})
        raise HTTPException(status_code=500, detail="PCAP ingestion failed") from exc


@app.post("/models/train", dependencies=[Depends(require_api_key)])
def train_models(payload: TrainRequest) -> dict:
    """Trigger model training from CSV or PostgreSQL metadata source."""
    try:
        ing = get_ingestion()
        fp = get_feature_processor()
        ml = get_ml_engine()
        df = ing.from_csv(payload.location) if payload.source == "csv" else ing.from_postgres(payload.location)
        _dataset_manager.validate(df)
        df = _dataset_manager.add_unsupervised_labels(df)
        df = _dataset_manager.balance(df, label_column=payload.label_column or "label")
        y = df[payload.label_column] if payload.label_column and payload.label_column in df.columns else None
        x = df.drop(columns=[payload.label_column], errors="ignore")
        x_transformed, _ = fp.fit_transform(x)
        metrics = {
            "isolation_forest": ml.train("isolation_forest", x_transformed),
            "random_forest": ml.train("random_forest", x_transformed, y),
            "knn": ml.train("knn", x_transformed, y),
            "logistic_regression": ml.train("logistic_regression", x_transformed, y),
            "rbf_svm_approx": ml.train("rbf_svm_approx", x_transformed, y),
            "autoencoder": ml.train("autoencoder", x_transformed),
        }
        try:
            metrics["xgboost"] = ml.train("xgboost", x_transformed, y)
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("xgboost unavailable", extra={"error": str(exc)})
        return {"status": "trained", "metrics": metrics}
    except PQCIDSException as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Training failed: {exc}") from exc


@app.post("/detect", dependencies=[Depends(require_api_key)])
def run_detection(model_name: str = "isolation_forest", source: str = "postgres", location: str = "SELECT * FROM traffic_metadata ORDER BY id DESC LIMIT 500") -> dict:
    """Run anomaly detection against dataset and store results."""
    try:
        ing = get_ingestion()
        ae = get_anomaly_engine()

        if source == "csv":
            df = ing.from_csv(location)
        else:
            df = ing.from_postgres(location)
            if df.empty:
                import os
                sample = "backend/pqc_ids/data/sample.csv"
                if os.path.exists(sample):
                    df = ing.from_csv(sample)
                else:
                    return {"records_analyzed": 0, "results": []}

        if df.empty:
            return {"records_analyzed": 0, "results": []}

        # Drop non-feature columns but keep PQC-relevant ones for rule checks
        drop_cols = [c for c in ["id", "created_at", "timestamp", "src_ip", "dst_ip",
                                  "ja3", "ja3s", "sni", "extra", "label"] if c in df.columns]
        feature_df = df.drop(columns=drop_cols)

        results = ae.detect_anomalies(model_name, feature_df)
        return {"records_analyzed": len(results), "results": [r.model_dump() for r in results]}
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Detection failed: {exc}") from exc


@app.get("/reports/{report_id}", response_model=ReportResponse, dependencies=[Depends(require_api_key)])
def get_report(report_id: int) -> ReportResponse:
    """Return synthetic report response using aggregated statistics."""
    from datetime import datetime, timezone
    stats = get_db().query_traffic_statistics()
    return ReportResponse(report_id=report_id, created_at=datetime.now(timezone.utc), summary=stats)


@app.get("/analytics/traffic", dependencies=[Depends(require_api_key)])
def get_traffic_analytics() -> dict:
    """Retrieve aggregate traffic analytics from database."""
    return get_db().query_traffic_statistics()