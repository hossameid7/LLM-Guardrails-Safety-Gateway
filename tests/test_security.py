"""Unit tests for client API-key authentication and server key validation."""

from __future__ import annotations

import asyncio

import pytest
from fastapi import HTTPException

from app.core.config import Settings
from app.core.security import (
    verify_api_key_configured,
    verify_client_api_key,
    verify_metrics_api_key,
)


def _make_settings(**overrides) -> Settings:
    defaults = {
        "GROQ_API_KEY": "gsk_valid_test_key_12345",
        "REQUIRE_AUTH": True,
        "GATEWAY_API_KEYS": "key-alpha,key-beta",
        "METRICS_API_KEY": "metrics-secret",
    }
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.mark.parametrize(
    "bad_key",
    ["", "   ", "your_groq_api_key_here", "gsk_your_key_here", "<placeholder>"],
)
def test_verify_api_key_configured_rejects_placeholders(bad_key: str) -> None:
    settings = _make_settings(GROQ_API_KEY=bad_key)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(verify_api_key_configured(settings=settings))
    assert exc.value.status_code == 500


def test_verify_client_api_key_accepts_x_api_key_and_bearer() -> None:
    settings = _make_settings()
    client_1 = asyncio.run(
        verify_client_api_key(x_api_key="key-alpha", authorization=None, settings=settings)
    )
    client_2 = asyncio.run(
        verify_client_api_key(
            x_api_key=None, authorization="Bearer key-beta", settings=settings
        )
    )
    assert client_1.is_authenticated is True
    assert client_2.is_authenticated is True
    assert client_1.client_id.startswith("client-")
    assert client_1.client_id != client_2.client_id


def test_verify_client_api_key_rejects_missing_or_invalid_key() -> None:
    settings = _make_settings()
    for x_key, auth in [(None, None), ("wrong-key", None), (None, "Bearer wrong")]:
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                verify_client_api_key(
                    x_api_key=x_key, authorization=auth, settings=settings
                )
            )
        assert exc.value.status_code == 401


def test_verify_client_api_key_fails_closed_when_unconfigured() -> None:
    settings = _make_settings(REQUIRE_AUTH=True, GATEWAY_API_KEYS="")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            verify_client_api_key(
                x_api_key="any", authorization=None, settings=settings
            )
        )
    assert exc.value.status_code == 503


def test_verify_client_api_key_allows_anonymous_when_disabled() -> None:
    settings = _make_settings(REQUIRE_AUTH=False, GATEWAY_API_KEYS="")
    client = asyncio.run(
        verify_client_api_key(x_api_key=None, authorization=None, settings=settings)
    )
    assert client.is_authenticated is False
    assert client.client_id == "anonymous"


def test_verify_metrics_api_key_uses_dedicated_key() -> None:
    settings = _make_settings()
    # Gateway key should be rejected when dedicated METRICS_API_KEY is set
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            verify_metrics_api_key(
                x_api_key="key-alpha", authorization=None, settings=settings
            )
        )
    assert exc.value.status_code == 401

    client = asyncio.run(
        verify_metrics_api_key(
            x_api_key="metrics-secret", authorization=None, settings=settings
        )
    )
    assert client.is_authenticated is True
