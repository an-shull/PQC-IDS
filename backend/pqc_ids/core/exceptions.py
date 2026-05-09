"""Custom exceptions used across the PQC-IDS backend."""


class PQCIDSException(Exception):
    """Base exception type for all backend errors."""


class IngestionError(PQCIDSException):
    """Raised when ingesting packet or dataset sources fails."""


class MetadataExtractionError(PQCIDSException):
    """Raised for malformed packet metadata extraction issues."""


class FeatureProcessingError(PQCIDSException):
    """Raised when feature engineering or preprocessing fails."""


class ModelTrainingError(PQCIDSException):
    """Raised for ML training and persistence errors."""


class DatabaseError(PQCIDSException):
    """Raised for database operation failures."""


class ValidationError(PQCIDSException):
    """Raised for invalid input payloads or unsupported file formats."""