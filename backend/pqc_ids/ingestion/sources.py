"""Traffic ingestion layer for PCAP, live capture, CSV, and PostgreSQL."""
from __future__ import annotations

import logging
from collections.abc import Generator
from pathlib import Path
import pandas as pd
from sqlalchemy import text
from sqlalchemy.engine import Engine

from ..core.exceptions import IngestionError

try:
    import pyshark
except Exception:  # noqa: BLE001
    pyshark = None

LOGGER = logging.getLogger(__name__)


class TrafficIngestion:
    """Ingestion facade exposing supported backend data sources."""

    def __init__(self, engine: Engine | None = None) -> None:
        self.engine = engine

    def from_pcap(self, pcap_path: str) -> Generator[object, None, None]:
        """Yield packet objects from PCAP file with corruption protection."""
        path = Path(pcap_path)
        if not path.exists() or not path.is_file():
            raise IngestionError(f"PCAP file not found: {pcap_path}")
        if pyshark is None:
            raise IngestionError("pyshark is not installed; PCAP parsing unavailable")
        capture = pyshark.FileCapture(
            str(path),
            keep_packets=False,
            use_json=True,
        )
        try:
            for packet in capture:
                try:
                    yield packet
                except Exception as exc:  # noqa: BLE001
                    LOGGER.warning("skipping malformed packet", extra={"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("failed to parse pcap", extra={"path": pcap_path, "error": str(exc)})
            raise IngestionError(f"Unable to parse PCAP: {exc}") from exc
        finally:
            capture.close()

    def from_live_capture(self, interface: str) -> Generator[object, None, None]:
        """Yield packet objects from live interface capture."""
        if pyshark is None:
            raise IngestionError("pyshark is not installed; live capture unavailable")
        try:
            capture = pyshark.LiveCapture(interface=interface, use_json=True)
            for packet in capture.sniff_continuously():
                yield packet
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("live capture failed", extra={"interface": interface, "error": str(exc)})
            raise IngestionError(f"Live capture failed: {exc}") from exc

    def from_csv(self, csv_path: str) -> pd.DataFrame:
        """Load pre-processed metadata dataset from CSV file."""
        try:
            return pd.read_csv(csv_path)
        except Exception as exc:  # noqa: BLE001
            raise IngestionError(f"CSV ingestion failed: {exc}") from exc

    def from_postgres(self, query: str) -> pd.DataFrame:
        """Load metadata from PostgreSQL using parameterized SQL text."""
        if self.engine is None:
            raise IngestionError("Database engine is not initialized")
        try:
            with self.engine.connect() as conn:
                return pd.read_sql(text(query), conn)
        except Exception as exc:  # noqa: BLE001
            raise IngestionError(f"PostgreSQL ingestion failed: {exc}") from exc

