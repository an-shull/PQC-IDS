"""CLI script for training PQC-IDS models."""
from __future__ import annotations

import argparse
from pqc_ids.core.config import get_settings
from pqc_ids.dataset.manager import DatasetManager
from pqc_ids.features.processor import FeatureProcessor
from pqc_ids.ingestion.sources import TrafficIngestion
from pqc_ids.ml.engine import MLEngine


def main() -> None:
    """Entrypoint for command-line model training."""
    parser = argparse.ArgumentParser(description="Train PQC IDS models")
    parser.add_argument("--source", choices=["csv", "postgres"], required=True)
    parser.add_argument("--location", required=True)
    parser.add_argument("--label-column", default="label")
    args = parser.parse_args()

    settings = get_settings()
    ingestion = TrafficIngestion()
    manager = DatasetManager()
    processor = FeatureProcessor()
    ml_engine = MLEngine(settings.model_dir)

    df = ingestion.from_csv(args.location) if args.source == "csv" else ingestion.from_postgres(args.location)
    manager.validate(df)
    df = manager.add_unsupervised_labels(df)
    y = df[args.label_column] if args.label_column in df.columns else None
    x = df.drop(columns=[args.label_column], errors="ignore")
    x_transformed, _ = processor.fit_transform(x)

    for model in ["isolation_forest", "random_forest", "knn", "logistic_regression", "rbf_svm_approx", "autoencoder"]:
        ml_engine.train(model, x_transformed, y)


if __name__ == "__main__":
    main()

