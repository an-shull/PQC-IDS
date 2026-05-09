"""Application settings for PQC-IDS backend."""
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration sourced from environment variables."""

    app_name: str = "PQC IDS"
    app_env: str = "development"
    log_level: str = "INFO"
    api_key: str = Field(default="change-me", description="Static API key for service-to-service access")
    database_url: str = Field(
        default="postgresql+psycopg2://postgres:postgres@localhost:5432/pqc_ids",
        description="SQLAlchemy database URL",
    )
    model_dir: str = "models"
    max_pcap_size_mb: int = 500
    batch_size: int = 512

    model_config = SettingsConfigDict(env_prefix="PQC_IDS_", env_file=".env", extra="ignore")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return singleton settings object."""
    return Settings()