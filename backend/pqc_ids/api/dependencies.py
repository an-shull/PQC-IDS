"""Dependency providers for FastAPI endpoints."""
from __future__ import annotations

from fastapi import Header, HTTPException
from ..core.config import get_settings


def require_api_key(x_api_key: str = Header(default="")) -> None:
    """Validate static API key header for endpoint access."""
    if x_api_key != get_settings().api_key:
        raise HTTPException(status_code=401, detail="Unauthorized")