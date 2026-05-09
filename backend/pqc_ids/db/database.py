"""PostgreSQL database layer for metadata and detection results."""
from __future__ import annotations

import logging
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from ..core.exceptions import DatabaseError
from ..schemas.models import DetectionResult, MetadataRecord

LOGGER = logging.getLogger(__name__)


class DatabaseClient:
    """Repository abstraction for metadata and report persistence."""

    def __init__(self, database_url: str) -> None:
        self.engine: Engine = create_engine(database_url, pool_pre_ping=True)

    def store_metadata(self, records: list[MetadataRecord]) -> int:
        """Store extracted metadata in PostgreSQL using bound parameters."""
        if not records:
            return 0
        query = text(
            """
            INSERT INTO traffic_metadata (
                timestamp, src_ip, dst_ip, src_port, dst_port, protocol, tls_version, cipher_suite,
                sni, ja3, ja3s, packet_length, tls_record_size, handshake_message_length,
                key_share_size, certificate_size, extension_order, inter_arrival_ms,
                handshake_sequence, flow_packets, flow_bytes
            ) VALUES (
                :timestamp, :src_ip, :dst_ip, :src_port, :dst_port, :protocol, :tls_version, :cipher_suite,
                :sni, :ja3, :ja3s, :packet_length, :tls_record_size, :handshake_message_length,
                :key_share_size, :certificate_size, :extension_order, :inter_arrival_ms,
                :handshake_sequence, :flow_packets, :flow_bytes
            )
            """
        )
        payload = [record.model_dump() | {"extra": None} for record in records]
        try:
            with self.engine.begin() as conn:
                conn.execute(query, payload)
            return len(payload)
        except SQLAlchemyError as exc:
            LOGGER.error("store metadata failed", extra={"error": str(exc)})
            raise DatabaseError(str(exc)) from exc

    def store_detection_results(self, results: list[DetectionResult]) -> int:
        """Persist anomaly detection outcomes to PostgreSQL."""
        query = text(
            """
            INSERT INTO detection_results (anomaly_score, anomaly_probability, is_anomaly, label, confidence, reasons)
            VALUES (:anomaly_score, :anomaly_probability, :is_anomaly, :label, :confidence, :reasons)
            """
        )
        payload = [result.model_dump() | {"reasons": ",".join(result.reasons)} for result in results]
        try:
            with self.engine.begin() as conn:
                conn.execute(query, payload)
            return len(payload)
        except SQLAlchemyError as exc:
            raise DatabaseError(str(exc)) from exc

    def query_traffic_statistics(self) -> dict[str, int]:
        """Return aggregate traffic and anomaly counts."""
        try:
            with self.engine.connect() as conn:
                rows = conn.execute(
                    text(
                        """
                        SELECT
                          (SELECT COUNT(*) FROM traffic_metadata) AS metadata_count,
                          (SELECT COUNT(*) FROM detection_results WHERE is_anomaly = TRUE) AS anomaly_count
                        """
                    )
                ).mappings().one()
                return dict(rows)
        except SQLAlchemyError as exc:
            LOGGER.warning("query_traffic_statistics failed — tables may not exist yet", extra={"error": str(exc)})
            return {"metadata_count": 0, "anomaly_count": 0}