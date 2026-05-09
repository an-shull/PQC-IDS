"""Compatibility layer preserving legacy signature detection behavior."""
from __future__ import annotations

from typing import Any


def check_signature(packet: Any, signature_map: dict[tuple, str]) -> str:
    """Preserve existing exact-match signature lookup used in nids1/nids2."""
    if not signature_map:
        return "Signature detection disabled (no database available)."
    source_ip = getattr(getattr(packet, "ip", None), "src", None)
    dest_ip = getattr(getattr(packet, "ip", None), "dst", None)
    protocol = getattr(packet, "transport_layer", None)
    port = int(getattr(getattr(packet, "tcp", None), "dstport", 0) or 0)
    packet_length = int(getattr(packet, "length", 0) or 0)
    payload = str(getattr(getattr(packet, "data", None), "data", ""))
    key = (source_ip, dest_ip, protocol, port, packet_length, payload)
    return f"Alert: {signature_map[key]} detected!" if key in signature_map else "No known attacks detected."

