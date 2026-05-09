"""Machine-learning engine supporting supervised and anomaly models."""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import Pipeline
from sklearn.kernel_approximation import RBFSampler
from sklearn.linear_model import SGDClassifier

from ..core.exceptions import ModelTrainingError

try:
    from xgboost import XGBClassifier
except Exception:  # noqa: BLE001
    XGBClassifier = None

LOGGER = logging.getLogger(__name__)


class AutoencoderAdapter:
    """Lightweight autoencoder-like adapter using PCA reconstruction error."""

    def __init__(self) -> None:
        from sklearn.decomposition import PCA

        self.model = PCA(n_components=0.95, random_state=42)

    def fit(self, x: pd.DataFrame) -> None:
        self.model.fit(x)

    def score_samples(self, x: pd.DataFrame) -> np.ndarray:
        projected = self.model.inverse_transform(self.model.transform(x))
        return -np.mean(np.square(np.asarray(x) - projected), axis=1)


class MLEngine:
    """Handles model lifecycle: train, evaluate, persist, and infer."""

    def __init__(self, model_dir: str) -> None:
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)

    def get_model(self, model_name: str) -> Any:
        """Return instantiated model by configured name."""
        registry = {
            "isolation_forest": IsolationForest(contamination=0.03, random_state=42),
            "random_forest": RandomForestClassifier(n_estimators=200, random_state=42),
            "knn": KNeighborsClassifier(n_neighbors=7),
            "logistic_regression": LogisticRegression(max_iter=500),
            "rbf_svm_approx": Pipeline([("rbf", RBFSampler(gamma=1.0, random_state=42)), ("sgd", SGDClassifier(max_iter=1000))]),
            "autoencoder": AutoencoderAdapter(),
        }
        if XGBClassifier is not None:
            registry["xgboost"] = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.05, subsample=0.8)
        if model_name not in registry:
            raise ModelTrainingError(f"Unsupported model: {model_name}")
        return registry[model_name]

    def train(self, model_name: str, x: pd.DataFrame, y: pd.Series | None = None) -> dict[str, Any]:
        """Train selected model and return evaluation metrics."""
        try:
            model = self.get_model(model_name)
            metrics: dict[str, Any] = {}
            if model_name in {"isolation_forest", "autoencoder"}:
                model.fit(x)
                scores = model.score_samples(x)
                metrics["mean_score"] = float(np.mean(scores))
            else:
                if y is None:
                    raise ModelTrainingError("Supervised model requires labels")
                x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.2, random_state=42, stratify=y)
                model.fit(x_train, y_train)
                preds = model.predict(x_test)
                metrics["classification_report"] = classification_report(y_test, preds, output_dict=True)
                cv = cross_val_score(model, x, y, cv=3, scoring="f1_macro")
                metrics["cv_f1_macro"] = cv.tolist()
            self.save_model(model_name, model)
            self._save_metrics(model_name, metrics)
            return metrics
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("model training failed", extra={"model": model_name, "error": str(exc)})
            raise ModelTrainingError(str(exc)) from exc

    def save_model(self, model_name: str, model: Any) -> None:
        """Persist trained model to disk."""
        joblib.dump(model, self.model_dir / f"{model_name}.joblib")

    def load_model(self, model_name: str) -> Any:
        """Load persisted model from disk."""
        path = self.model_dir / f"{model_name}.joblib"
        if not path.exists():
            raise ModelTrainingError(f"Model not found: {path}")
        return joblib.load(path)

    def _save_metrics(self, model_name: str, metrics: dict[str, Any]) -> None:
        with (self.model_dir / f"{model_name}_metrics.json").open("w", encoding="utf-8") as handle:
            json.dump(metrics, handle, indent=2)

