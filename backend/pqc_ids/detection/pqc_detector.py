"""PQC TLS-specific metadata anomaly checks."""
from __future__ import annotations

from dataclasses import dataclass
from ..schemas.models import MetadataRecord

PQC_CIPHERS = {
    "0x1301_kyber",
    "TLS_KYBER_RSA_WITH_AES_256_GCM_SHA384",
    "HYBRID_X25519_KYBER768",
    "TLS_AES_256_GCM_SHA384_KYBER768",
    "X25519Kyber768Draft00",
}

# Thresholds — documented so they can be cited in a report
KEY_SHARE_THRESHOLD    = 4000   # bytes — Kyber-768 is ~1088; >4000 is suspicious
CERT_SIZE_THRESHOLD    = 12000  # bytes — Dilithium2 cert ~2700; >12000 is anomalous
TIMING_THRESHOLD_MS    = 1500   # ms    — PQC handshakes are slower; >1500 is flagged
SHORT_HANDSHAKE_BYTES  = 50     # bytes — a PQC hello < 50 bytes is malformed


@dataclass
class PQCDetectionOutput:
    """Structured findings for PQC heuristics."""
    suspicious: bool
    reasons: list[str]
    confidence: float


class PQCTLSDetector:
    """Detect suspicious PQC handshake patterns from metadata only."""

    def detect(self, rec: MetadataRecord) -> PQCDetectionOutput:
        """Inspect metadata and produce human-readable PQC-specific findings."""
        reasons: list[str] = []
        score = 0.0

        # --- Key share size check ---
        if rec.key_share_size and rec.key_share_size > KEY_SHARE_THRESHOLD:
            reasons.append(
                f"key_share_size {rec.key_share_size} bytes "
                f"exceeds threshold {KEY_SHARE_THRESHOLD} "
                f"(Kyber-768 expected ~1088 bytes)"
            )
            score += 0.35

        # --- Certificate size check ---
        if rec.certificate_size and rec.certificate_size > CERT_SIZE_THRESHOLD:
            reasons.append(
                f"certificate_size {rec.certificate_size} bytes "
                f"exceeds threshold {CERT_SIZE_THRESHOLD} "
                f"(Dilithium2 expected ~2700 bytes)"
            )
            score += 0.2

        # --- PQC cipher suite detected ---
        if rec.cipher_suite and rec.cipher_suite in PQC_CIPHERS:
            reasons.append(f"PQC cipher suite detected: {rec.cipher_suite}")
            # Short handshake with PQC cipher is suspicious
            if rec.handshake_message_length and rec.handshake_message_length < SHORT_HANDSHAKE_BYTES:
                reasons.append(
                    f"suspiciously short PQC handshake: "
                    f"{rec.handshake_message_length} bytes "
                    f"(expected >500 bytes for Kyber)"
                )
                score += 0.25

        # --- Timing anomaly ---
        if rec.inter_arrival_ms and rec.inter_arrival_ms > TIMING_THRESHOLD_MS:
            reasons.append(
                f"inter_arrival_ms {rec.inter_arrival_ms:.0f}ms "
                f"exceeds PQC timing threshold {TIMING_THRESHOLD_MS}ms"
            )
            score += 0.2

        # --- Handshake sequence anomalies ---
        if rec.handshake_sequence:
            order = rec.handshake_sequence.lower()
            if "certificate" in order and "client_hello" in order:
                if order.index("certificate") < order.index("client_hello"):
                    reasons.append("misordered handshake: certificate arrived before client_hello")
                    score += 0.3
            if "server_hello" not in order:
                reasons.append("missing server_hello in handshake sequence")
                score += 0.15

        # --- TLS version downgrade with PQC cipher (hybrid downgrade attack) ---
        if rec.tls_version == "TLSv1.2" and rec.cipher_suite in PQC_CIPHERS:
            reasons.append(
                f"PQC cipher {rec.cipher_suite} used with TLS 1.2 "
                f"— possible hybrid downgrade attack"
            )
            score += 0.4

        return PQCDetectionOutput(bool(reasons), reasons, min(score, 0.99))