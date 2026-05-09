"""Pydantic models for API contracts and internal transport."""
from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class MetadataRecord(BaseModel):
    """Single extracted network/TLS metadata record."""

    timestamp: datetime | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    sni: str | None = None
    ja3: str | None = None
    ja3s: str | None = None
    packet_length: int | None = None
    tls_record_size: int | None = None
    handshake_message_length: int | None = None
    key_share_size: int | None = None
    certificate_size: int | None = None
    extension_order: str | None = None
    inter_arrival_ms: float | None = None
    handshake_sequence: str | None = None
    flow_packets: int | None = None
    flow_bytes: int | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class TrainRequest(BaseModel):
    """Model training input from API."""

    source: str = Field(description="csv or postgres")
    location: str = Field(description="Dataset path or SQL query/table identifier")
    label_column: str | None = "label"


class DetectionResult(BaseModel):
    """Detection output payload."""

    anomaly_score: float
    anomaly_probability: float
    is_anomaly: bool
    label: str
    confidence: float
    reasons: list[str]


class ReportResponse(BaseModel):
    """Stored report API response."""

    report_id: int
    created_at: datetime
    summary: dict[str, Any]
