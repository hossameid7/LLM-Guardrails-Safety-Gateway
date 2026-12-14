"""
LLM Guardrails Gateway – FastAPI Application Entry Point.

Creates the FastAPI application, registers routers, configures CORS,
and exposes health-check endpoints.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.v1.chat import router as chat_router
from app.core.config import get_settings
from app.core.middleware import (
    RateLimitMiddleware,
    RequestBodySizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from app.guardrails.prompt_injection import PromptInjectionDetector, PromptInjectionError
from app.services.cache_service import SemanticCacheService
from app.services.metrics_service import MetricsService

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s │ %(levelname)-8s │ %(name)s │ %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown hooks)
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Application lifespan context manager.

    Initializes shared services on ``app.state`` and logs configuration on startup.
    """
    settings = get_settings()
    app.state.injection_detector = PromptInjectionDetector()
    app.state.cache_service = SemanticCacheService(
        similarity_threshold=settings.CACHE_SIMILARITY_THRESHOLD,
        ttl_seconds=settings.CACHE_TTL_SECONDS,
        max_entries=settings.CACHE_MAX_ENTRIES,
    )
    app.state.metrics_service = MetricsService()
    app.state.llm_service = None

    logger.info("=" * 60)
    logger.info("  🛡️  %s  starting up", settings.PROJECT_NAME)
    logger.info("  Model          : %s", settings.GROQ_MODEL)
    logger.info("  Client Auth    : %s", "ON" if settings.REQUIRE_AUTH else "OFF")
    logger.info("  PII Masking    : %s", "ON" if settings.ENABLE_PII_MASKING else "OFF")
    logger.info(
        "  Injection Scan : %s",
        "ON" if settings.ENABLE_PROMPT_INJECTION_DETECTION else "OFF",
    )
    logger.info(
        "  Semantic Cache : %s",
        "ON" if settings.ENABLE_SEMANTIC_CACHE else "OFF",
    )
    logger.info("=" * 60)
    yield
    logger.info("🛡️  %s  shutting down", settings.PROJECT_NAME)


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------
settings = get_settings()

app = FastAPI(
    title=settings.PROJECT_NAME,
    description=(
        "Enterprise gateway sitting between client applications and LLMs. "
        "Enforces PII anonymization, prompt-injection detection, semantic "
        "caching, and observability metrics."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.ENABLE_DOCS else None,
    redoc_url="/redoc" if settings.ENABLE_DOCS else None,
)

# ---------------------------------------------------------------------------
# Security & CORS Middleware
# ---------------------------------------------------------------------------
_cors_origins = settings.get_cors_origins()
# Never allow credentials with wildcard origin
_cors_credentials = settings.CORS_ALLOW_CREDENTIALS and "*" not in _cors_origins

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=_cors_credentials,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Request-ID"],
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    RateLimitMiddleware,
    max_requests=settings.RATE_LIMIT_REQUESTS,
    window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    max_bytes=settings.MAX_REQUEST_BODY_BYTES,
)

# ---------------------------------------------------------------------------
# Unified Exception Handlers
# ---------------------------------------------------------------------------
@app.exception_handler(PromptInjectionError)
async def prompt_injection_exception_handler(
    request: Request, exc: PromptInjectionError
) -> JSONResponse:
    metrics_svc: MetricsService | None = getattr(
        request.app.state, "metrics_service", None
    )
    if metrics_svc is not None:
        metrics_svc.record_violation()
    logger.warning("Prompt injection blocked (internal reason=%s)", exc.reason)
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={
            "error": {
                "code": "prompt_injection_detected",
                "message": "Your request was blocked because it violated security guardrails.",
            }
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    request: Request, exc: Exception
) -> JSONResponse:
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": {
                "code": "internal_server_error",
                "message": "An unexpected error occurred while processing your request.",
            }
        },
    )


# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------
app.include_router(chat_router)


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------
@app.get(
    "/health",
    tags=["health"],
    summary="Health check",
    response_model=dict,
)
async def health_check() -> dict:
    """Return a simple health-check payload.

    Returns:
        ``{"status": "healthy", "service": "<project_name>"}``
    """
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": "1.0.0",
    }


# ---------------------------------------------------------------------------
# Serve the frontend playground at root
# ---------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
async def serve_frontend():
    """Serve the HTML playground UI."""
    return FileResponse("static/index.html")


# Mount static files (CSS, JS, etc.) if the directory exists
try:
    app.mount("/static", StaticFiles(directory="static"), name="static")
except RuntimeError:
    logger.warning("No 'static' directory found – frontend will not be served.")
