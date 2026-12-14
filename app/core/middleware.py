"""
HTTP security middleware – per-client rate limiting and request body size limits.
"""

from __future__ import annotations

import hashlib
import math
import time
from collections import deque
from typing import Deque, Dict

from fastapi import Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp

_EXEMPT_PREFIXES = ("/health", "/static", "/docs", "/redoc", "/openapi.json")


def _client_bucket_key(request: Request) -> str:
    """Derive a stable rate-limit bucket key from the API key or client IP."""
    token = request.headers.get("x-api-key") or request.headers.get("authorization")
    if token and token.strip():
        digest = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()[:16]
        return f"key:{digest}"
    client_host = request.client.host if request.client else "unknown"
    return f"ip:{client_host}"


class RequestBodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject HTTP requests whose payload exceeds ``max_bytes`` with HTTP 413."""

    def __init__(self, app: ASGIApp, max_bytes: int = 65_536) -> None:
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        content={
                            "error": {
                                "code": "payload_too_large",
                                "message": f"Request body exceeds maximum allowed size of {self.max_bytes} bytes.",
                            }
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error": {
                            "code": "invalid_content_length",
                            "message": "Invalid Content-Length header.",
                        }
                    },
                )

        # Also guard chunked / headerless bodies
        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()
            if len(body) > self.max_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    content={
                        "error": {
                            "code": "payload_too_large",
                            "message": f"Request body exceeds maximum allowed size of {self.max_bytes} bytes.",
                        }
                    },
                )

        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """In-memory sliding-window per-client rate limiter with X-RateLimit-* headers."""

    def __init__(
        self,
        app: ASGIApp,
        max_requests: int = 60,
        window_seconds: int = 60,
        max_tracked_clients: int = 10_000,
    ) -> None:
        super().__init__(app)
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.max_tracked_clients = max_tracked_clients
        self._buckets: Dict[str, Deque[float]] = {}

    def _prune_stale_clients(self, cutoff: float) -> None:
        if len(self._buckets) < self.max_tracked_clients:
            return
        stale_keys = [
            key
            for key, timestamps in self._buckets.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.url.path
        if path == "/" or any(path.startswith(p) for p in _EXEMPT_PREFIXES):
            return await call_next(request)

        now = time.monotonic()
        cutoff = now - self.window_seconds
        self._prune_stale_clients(cutoff)

        bucket_key = _client_bucket_key(request)
        timestamps = self._buckets.setdefault(bucket_key, deque())
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

        reset_ts = int(time.time() + self.window_seconds)

        if len(timestamps) >= self.max_requests:
            retry_after = max(1, math.ceil(self.window_seconds - (now - timestamps[0])))
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "error": {
                        "code": "rate_limit_exceeded",
                        "message": "Too many requests. Please retry later.",
                    }
                },
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(self.max_requests),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(reset_ts),
                },
            )

        timestamps.append(now)
        remaining = max(0, self.max_requests - len(timestamps))

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(self.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(reset_ts)
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach baseline HTTP security headers and Content-Security-Policy."""

    _CSP_POLICY = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        # Apply strict CSP everywhere except interactive OpenAPI docs
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = self._CSP_POLICY
        return response
