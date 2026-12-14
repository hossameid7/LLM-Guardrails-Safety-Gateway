"""
Security utilities – constant-time client API-key authentication and server key checks.

Provides FastAPI dependencies for:
- Validating that the upstream Groq API key is properly configured.
- Authenticating client requests via ``X-API-Key`` or ``Authorization: Bearer <key>``
  using constant-time comparison (``hmac.compare_digest``).
- Protecting the ``/api/v1/metrics`` observability endpoint.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, Header, HTTPException, status

from app.core.config import Settings, get_settings

_PLACEHOLDER_PREFIXES = ("gsk_your", "your_groq", "changeme", "<")


@dataclass(frozen=True)
class AuthenticatedClient:
    """Verified caller identity derived from a validated client API key."""

    client_id: str
    is_authenticated: bool = True


def _extract_token(
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> Optional[str]:
    """Extract a client API key from ``X-API-Key`` or ``Authorization: Bearer``."""
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        if token:
            return token
    return None


def _constant_time_in(provided: str, valid_keys: tuple[str, ...]) -> bool:
    """Compare *provided* against all *valid_keys* without short-circuiting."""
    provided_bytes = provided.encode("utf-8")
    matched = False
    for key in valid_keys:
        if hmac.compare_digest(provided_bytes, key.encode("utf-8")):
            matched = True
    return matched


def _fingerprint(key: str) -> str:
    """Derive a non-reversible client identifier from an API key."""
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    return f"client-{digest}"


async def verify_api_key_configured(
    settings: Settings = Depends(get_settings),
) -> Settings:
    """FastAPI dependency that ensures the upstream Groq API key is configured.

    Raises:
        HTTPException: 500 if the key is missing or still a placeholder.
    """
    key = (settings.GROQ_API_KEY or "").strip()
    lowered = key.lower()
    if not key or any(lowered.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="GROQ_API_KEY is not configured. Set a valid key in your .env file.",
        )
    return settings


async def verify_client_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedClient:
    """Authenticate an incoming API request using constant-time key verification."""
    if not settings.REQUIRE_AUTH:
        return AuthenticatedClient(client_id="anonymous", is_authenticated=False)

    valid_keys = settings.get_gateway_api_keys()
    if not valid_keys:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gateway authentication is enabled, but GATEWAY_API_KEYS is not configured.",
        )

    provided = _extract_token(x_api_key, authorization)
    if not provided or not _constant_time_in(provided, valid_keys):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedClient(client_id=_fingerprint(provided), is_authenticated=True)


async def verify_metrics_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedClient:
    """Authenticate access to the ``/api/v1/metrics`` endpoint."""
    if not settings.REQUIRE_AUTH:
        return AuthenticatedClient(client_id="anonymous", is_authenticated=False)

    valid_keys = settings.get_metrics_api_keys()
    if not valid_keys:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Metrics authentication is enabled, but no API keys are configured.",
        )

    provided = _extract_token(x_api_key, authorization)
    if not provided or not _constant_time_in(provided, valid_keys):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing metrics API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedClient(client_id=_fingerprint(provided), is_authenticated=True)
