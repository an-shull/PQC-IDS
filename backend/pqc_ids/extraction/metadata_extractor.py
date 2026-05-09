"""Metadata extraction engine for TLS and network flow fields."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any

from ..core.exceptions import MetadataExtractionError
from ..schemas.models import MetadataRecord

LOGGER = logging.getLogger(__name__)


class MetadataExtractor:
    """Extract metadata from pyshark packet objects without decryption."""

    def __init__(self) -> None:
        self._last_ts: float | None = None

    def extract(self, packet: object) -> MetadataRecord | None:
        """Safely extract metadata from a packet, returning None if malformed."""
        try:
            return self._extract_packet(packet)
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("malformed packet skipped", extra={"error": str(exc)})
            return None

    def _extract_packet(self, packet: Any) -> MetadataRecord:
        ip = getattr(packet, "ip", None)
        tcp = getattr(packet, "tcp", None)
        tls = getattr(packet, "tls", None)
        sniff_time = getattr(packet, "sniff_time", datetime.now(timezone.utc))
        ts = sniff_time.timestamp() if hasattr(sniff_time, "timestamp") else None
        inter_arrival = (ts - self._last_ts) * 1000 if ts and self._last_ts else None
        if ts:
            self._last_ts = ts

        rec = MetadataRecord(
            timestamp=sniff_time,
            src_ip=getattr(ip, "src", None),
            dst_ip=getattr(ip, "dst", None),
            src_port=self._safe_int(getattr(tcp, "srcport", None)),
            dst_port=self._safe_int(getattr(tcp, "dstport", None)),
            protocol=getattr(packet, "transport_layer", None),
            tls_version=getattr(tls, "record_version", None),
            cipher_suite=getattr(tls, "handshake_ciphersuite", None),
            sni=getattr(tls, "handshake_extensions_server_name", None),
            packet_length=self._safe_int(getattr(getattr(packet, "length", None), "show", getattr(packet, "length", None))),
            tls_record_size=self._safe_int(getattr(tls, "record_length", None)),
            handshake_message_length=self._safe_int(getattr(tls, "handshake_length", None)),
            key_share_size=self._safe_int(getattr(tls, "handshake_extensions_key_share_key_exchange_length", None)),
            certificate_size=self._safe_int(getattr(tls, "handshake_certificate_length", None)),
            extension_order=self._extract_extension_order(tls),
            inter_arrival_ms=inter_arrival,
            handshake_sequence=self._extract_handshake_sequence(tls),
            flow_packets=1,
            flow_bytes=self._safe_int(getattr(packet, "length", 0)),
        )
        rec.ja3 = self._generate_ja3(rec)
        rec.ja3s = self._generate_ja3s(rec)
        return rec

    @staticmethod
    def _safe_int(value: Any) -> int | None:
        if value is None:
            return None
        try:
            # float() handles "1500.0" and hex strings alike; int() then truncates
            return int(float(str(value)))
        except Exception:  # noqa: BLE001
            return None

    @staticmethod
    def _extract_extension_order(tls: Any) -> str | None:
        if tls is None:
            return None
        fields = [field for field in dir(tls) if field.startswith("handshake_extension")]
        return ",".join(sorted(fields)) if fields else None

    @staticmethod
    def _extract_handshake_sequence(tls: Any) -> str | None:
        if tls is None:
            return None
        sequence_fields = [field for field in dir(tls) if "handshake_type" in field]
        return "->".join(sorted(sequence_fields)) if sequence_fields else None

    @staticmethod
    def _generate_ja3(rec: MetadataRecord) -> str:
        seed = "|".join([
            rec.tls_version or "",
            rec.cipher_suite or "",
            rec.extension_order or "",
            str(rec.key_share_size or ""),
        ])
        return hashlib.md5(seed.encode("utf-8")).hexdigest()

    @staticmethod
    def _generate_ja3s(rec: MetadataRecord) -> str:
        seed = "|".join([rec.tls_version or "", rec.cipher_suite or "", str(rec.certificate_size or "")])
        return hashlib.md5(seed.encode("utf-8")).hexdigest()

