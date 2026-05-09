"""Feature processing module for metadata normalization and encoding."""
from __future__ import annotations

import logging
import os
import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

from ..core.exceptions import FeatureProcessingError

LOGGER = logging.getLogger(__name__)

PIPELINE_PATH = "models/feature_pipeline.joblib"


class FeatureProcessor:
    """Prepare metadata records for model training and inference."""

    def __init__(self) -> None:
        self.pipeline: ColumnTransformer | None = None
        if os.path.exists(PIPELINE_PATH):
            try:
                self.pipeline = joblib.load(PIPELINE_PATH)
                LOGGER.info("Loaded feature pipeline from %s", PIPELINE_PATH)
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning("Could not load pipeline: %s", exc)

    def fit_transform(self, df: pd.DataFrame) -> tuple[pd.DataFrame, ColumnTransformer]:
        """Fit preprocessing pipeline and transform training features."""
        try:
            numeric_cols = df.select_dtypes(include=["number", "bool"]).columns.tolist()
            categorical_cols = [c for c in df.columns if c not in numeric_cols]
            preprocessor = ColumnTransformer(
                transformers=[
                    ("num", Pipeline([
                        ("imputer", SimpleImputer(strategy="median")),
                        ("scaler", StandardScaler()),
                    ]), numeric_cols),
                    ("cat", Pipeline([
                        ("imputer", SimpleImputer(strategy="most_frequent")),
                        ("ordinal", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)),
                    ]), categorical_cols),
                ]
            )
            transformed = preprocessor.fit_transform(df)
            self.pipeline = preprocessor
            os.makedirs("models", exist_ok=True)
            joblib.dump(preprocessor, PIPELINE_PATH)
            LOGGER.info("Feature pipeline saved to %s", PIPELINE_PATH)
            return pd.DataFrame(transformed), preprocessor
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("feature processing failed: %s", exc)
            raise FeatureProcessingError(str(exc)) from exc

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """Apply existing fitted preprocessing pipeline."""
        if self.pipeline is None:
            raise FeatureProcessingError("Feature pipeline has not been fitted — call fit_transform first")
        if df.empty:
            raise FeatureProcessingError("Cannot transform an empty DataFrame")
        transformed = self.pipeline.transform(df)
        return pd.DataFrame(transformed)