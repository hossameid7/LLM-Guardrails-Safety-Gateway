"""Unit tests for rate limiting and request body size limit middlewares."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.middleware import (
    RateLimitMiddleware,
    RequestBodySizeLimitMiddleware,
    SecurityHeadersMiddleware,
)


def _build_test_app(max_requests: int = 2, max_bytes: int = 128) -> FastAPI:
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RateLimitMiddleware,
        max_requests=max_requests,
        window_seconds=60,
    )
    app.add_middleware(
        RequestBodySizeLimitMiddleware,
        max_bytes=max_bytes,
    )

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/api/v1/echo")
    async def echo(payload: dict):
        return payload

    return app


def test_rate_limiter_enforces_limit_and_sets_headers() -> None:
    client = TestClient(_build_test_app(max_requests=2))
    headers = {"X-API-Key": "client-a"}

    r1 = client.post("/api/v1/echo", json={"a": 1}, headers=headers)
    assert r1.status_code == 200
    assert r1.headers["X-RateLimit-Limit"] == "2"
    assert r1.headers["X-RateLimit-Remaining"] == "1"

    r2 = client.post("/api/v1/echo", json={"a": 2}, headers=headers)
    assert r2.status_code == 200
    assert r2.headers["X-RateLimit-Remaining"] == "0"

    r3 = client.post("/api/v1/echo", json={"a": 3}, headers=headers)
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers
    assert r3.json()["error"]["code"] == "rate_limit_exceeded"

    # Different client key should have an independent bucket
    r_other = client.post("/api/v1/echo", json={"a": 1}, headers={"X-API-Key": "client-b"})
    assert r_other.status_code == 200

    # /health is exempt from rate limiting
    for _ in range(5):
        assert client.get("/health").status_code == 200


def test_body_size_limit_rejects_oversized_payload() -> None:
    client = TestClient(_build_test_app(max_requests=10, max_bytes=64))
    resp = client.post("/api/v1/echo", json={"data": "x" * 200})
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "payload_too_large"


def test_security_headers_attached() -> None:
    client = TestClient(_build_test_app(max_requests=10))
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
