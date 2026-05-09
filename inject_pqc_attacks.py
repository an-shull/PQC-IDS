"""
inject_pqc_attacks.py — Simulates PQC attack patterns for demo purposes.

Usage:
    python inject_pqc_attacks.py           # injects 50 records (default)
    python inject_pqc_attacks.py --count 100
    python inject_pqc_attacks.py --count 20 --severity critical

What this does:
    Creates synthetic TLS metadata records that match known malicious
    Post-Quantum Cryptography handshake patterns, based on NIST PQC specs:

    - HYBRID_X25519_KYBER768 cipher suite (real PQC hybrid identifier)
    - key_share_size 6000-14000 bytes  (Kyber-768 legitimate = ~1088 bytes)
    - certificate_size 14000-22000 bytes (Dilithium2 legitimate = ~2700 bytes)
    - inter_arrival_ms 1800-3500ms     (PQC timing threshold = 1500ms)

    These values represent what a malformed or malicious PQC implementation
    would look like on the wire — detectable without decrypting any payload.
"""

import argparse
import sys
import os
import random

sys.path.insert(0, ".")
os.environ.setdefault("PQC_IDS_API_KEY", "change-me")

from backend.pqc_ids.db.database import DatabaseClient
from backend.pqc_ids.core.config import get_settings
from backend.pqc_ids.schemas.models import MetadataRecord

# Attack profiles — each represents a different PQC attack scenario
PROFILES = {
    "critical": {
        "description": "Malformed Kyber key share + oversized Dilithium cert + timing anomaly",
        "cipher_suite": "HYBRID_X25519_KYBER768",
        "key_share_size": (8000, 14000),
        "certificate_size": (18000, 25000),
        "inter_arrival_ms": (2500, 4000),
        "handshake_message_length": (12000, 16000),
    },
    "high": {
        "description": "Suspicious PQC key size with timing deviation",
        "cipher_suite": "HYBRID_X25519_KYBER768",
        "key_share_size": (5000, 8000),
        "certificate_size": (13000, 18000),
        "inter_arrival_ms": (1600, 2500),
        "handshake_message_length": (8000, 12000),
    },
    "medium": {
        "description": "Borderline PQC certificate size anomaly",
        "cipher_suite": "TLS_KYBER_RSA_WITH_AES_256_GCM_SHA384",
        "key_share_size": (4100, 5000),
        "certificate_size": (12100, 13000),
        "inter_arrival_ms": (1500, 1700),
        "handshake_message_length": (5000, 8000),
    },
}


def inject(count: int, severity: str) -> None:
    settings = get_settings()
    db = DatabaseClient(settings.database_url)
    profile = PROFILES.get(severity, PROFILES["critical"])

    print(f"\nPQC-IDS Attack Simulator")
    print(f"{'='*50}")
    print(f"Profile  : {severity.upper()}")
    print(f"Scenario : {profile['description']}")
    print(f"Count    : {count} records")
    print(f"Cipher   : {profile['cipher_suite']}")
    print(f"{'='*50}\n")

    records = []
    for i in range(count):
        ks_min, ks_max = profile["key_share_size"]
        cs_min, cs_max = profile["certificate_size"]
        ia_min, ia_max = profile["inter_arrival_ms"]
        hm_min, hm_max = profile["handshake_message_length"]

        records.append(MetadataRecord(
            src_port=random.randint(1024, 65535),
            dst_port=443,
            tls_version="TLSv1.3",
            cipher_suite=profile["cipher_suite"],
            key_share_size=random.randint(ks_min, ks_max),
            certificate_size=random.randint(cs_min, cs_max),
            handshake_message_length=random.randint(hm_min, hm_max),
            inter_arrival_ms=random.randint(ia_min, ia_max),
            packet_length=random.randint(8000, 16000),
            tls_record_size=random.randint(8000, 16000),
            flow_packets=random.randint(1, 5),
            flow_bytes=random.randint(10000, 50000),
        ))

    stored = db.store_metadata(records)
    print(f"✓ Injected {stored} simulated PQC attack records into database")
    print(f"✓ Refresh localhost:3000/anomalies to see them flagged")
    print(f"\nWhat the detector will find:")
    print(f"  - key_share_size {ks_min}–{ks_max} bytes (Kyber-768 expected ~1088)")
    print(f"  - certificate_size {cs_min}–{cs_max} bytes (Dilithium2 expected ~2700)")
    print(f"  - inter_arrival_ms {ia_min}–{ia_max}ms (threshold: 1500ms)")
    print(f"  - cipher: {profile['cipher_suite']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PQC-IDS Attack Simulator")
    parser.add_argument("--count", type=int, default=50, help="Number of attack records to inject")
    parser.add_argument("--severity", choices=["critical", "high", "medium"], default="critical")
    args = parser.parse_args()
    inject(args.count, args.severity)