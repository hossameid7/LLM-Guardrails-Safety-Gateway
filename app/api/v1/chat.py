"""
Chat endpoint – the core guardrails pipeline.

Request flow::

    Input → Injection Check → PII Masking → Tenant Semantic Cache Check
          → LLM Call (if cache miss) → Output Guardrail Redaction
          → Output Unmasking → Metrics Logging → Response

Services are injected from ``app.state`` (initialized in ``lifespan``) via
FastAPI ``Depends`` for clean lifecycle management and testability.
"""

from __future__ import annotations

import logging
import time

from fastapi import APIRouter, Depends, Request

from app.core.config import Settings
from app.core.security import (
    AuthenticatedClient,
    verify_api_key_configured,
    verify_client_api_key,
    verify_metrics_api_key,
)
from app.guardrails.pii_masker import PIIMasker
from app.guardrails.prompt_injection import PromptInjectionDetector
from app.models.schemas import ChatRequest, ChatResponse
from app.services.cache_service import SemanticCacheService
from app.services.llm_service import LLMService
from app.services.metrics_service import MetricsService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["chat"])


# ---------------------------------------------------------------------------
# FastAPI DI providers (backed by app.state initialized in lifespan)
# ---------------------------------------------------------------------------


def get_injection_detector(request: Request) -> PromptInjectionDetector:
    detector = getattr(request.app.state, "injection_detector", None)
    if detector is None:
        detector = PromptInjectionDetector()
        request.app.state.injection_detector = detector
    return detector


def get_cache_service(request: Request) -> SemanticCacheService:
    cache = getattr(request.app.state, "cache_service", None)
    if cache is None:
        cache = SemanticCacheService()
        request.app.state.cache_service = cache
    return cache


def get_metrics_service(request: Request) -> MetricsService:
    metrics = getattr(request.app.state, "metrics_service", None)
    if metrics is None:
        metrics = MetricsService()
        request.app.state.metrics_service = metrics
    return metrics


def get_llm_service(
    request: Request,
    settings: Settings = Depends(verify_api_key_configured),
) -> LLMService:
    llm = getattr(request.app.state, "llm_service", None)
    if llm is None:
        llm = LLMService.from_settings(settings)
        request.app.state.llm_service = llm
    return llm


# ---------------------------------------------------------------------------
# POST /api/v1/chat
# ---------------------------------------------------------------------------


@router.post(
    "/chat",
    response_model=ChatResponse,
    summary="Send a prompt through the guardrails pipeline",
    description=(
        "Pipes the user prompt through injection detection, PII masking, "
        "tenant-isolated semantic caching, and the Groq LLM – then returns "
        "the response with full observability metadata."
    ),
)
async def chat(
    body: ChatRequest,
    settings: Settings = Depends(verify_api_key_configured),
    client: AuthenticatedClient = Depends(verify_client_api_key),
    detector: PromptInjectionDetector = Depends(get_injection_detector),
    cache_service: SemanticCacheService = Depends(get_cache_service),
    metrics_service: MetricsService = Depends(get_metrics_service),
    llm: LLMService = Depends(get_llm_service),
) -> ChatResponse:
    """Execute the full guardrails pipeline for a single chat request."""
    t_start = time.perf_counter()
    prompt = body.prompt
    pii_masked = False
    cached = False
    tokens_used = 0

    # ── Step 1: Prompt Injection Detection ────────────────────────
    if settings.ENABLE_PROMPT_INJECTION_DETECTION:
        logger.info("Running prompt-injection scan …")
        detector.assert_safe(prompt)  # handled globally → records violation & returns 400
    security_status = "clean"

    # ── Step 2: PII Masking ───────────────────────────────────────
    masker = PIIMasker()
    sanitized_prompt = prompt
    if settings.ENABLE_PII_MASKING:
        sanitized_prompt, pii_masked = masker.mask(prompt)
        if pii_masked:
            logger.info(
                "PII masked: %d item(s) replaced", len(masker.masked_items),
            )

    # ── Step 3: Semantic Cache Lookup (tenant-isolated, non-blocking) ──
    temperature = body.temperature if body.temperature is not None else 0.1
    response_text: str = ""
    cached_embedding: list[float] | None = None
    # Skip semantic cache when PII was masked to prevent placeholder cross-contamination
    can_use_cache = settings.ENABLE_SEMANTIC_CACHE and not pii_masked

    if can_use_cache:
        cache_result = await cache_service.alookup(
            sanitized_prompt,
            tenant_id=client.client_id,
            model=settings.GROQ_MODEL,
            temperature=temperature,
        )
        cached_embedding = cache_result.embedding
        if cache_result.hit:
            response_text = cache_result.response
            tokens_used = cache_result.tokens_used
            cached = True
            logger.info("Serving response from semantic cache")

    # ── Step 4: LLM Call (on cache miss) ──────────────────────────
    if not cached:
        response_text, tokens_used = await llm.chat(
            prompt=sanitized_prompt,
            temperature=temperature,
        )

        # Store in cache for future hits (reusing computed embedding)
        if can_use_cache:
            await cache_service.astore(
                sanitized_prompt,
                response_text,
                tokens_used,
                tenant_id=client.client_id,
                model=settings.GROQ_MODEL,
                temperature=temperature,
                embedding=cached_embedding,
            )

    # ── Step 5: Output Guardrail & Unmasking ──────────────────────
    if settings.ENABLE_PII_MASKING:
        response_text, outbound_redacted = PIIMasker.redact_outbound(response_text)
        if outbound_redacted:
            logger.warning(
                "Outbound guardrail redacted unexpected PII/secret from LLM response"
            )
    if pii_masked:
        response_text = masker.unmask(response_text)

    # ── Step 6: Metrics Logging ───────────────────────────────────
    latency_ms = round((time.perf_counter() - t_start) * 1000, 2)
    effective_user_id = (
        f"{client.client_id}:{body.user_id}" if body.user_id else client.client_id
    )
    metrics_service.record_request(
        latency_ms=latency_ms,
        tokens_used=tokens_used,
        cached=cached,
        pii_masked=pii_masked,
        security_status=security_status,
        user_id=effective_user_id,
    )

    logger.info(
        "Request completed: latency=%.2fms cached=%s tokens=%d",
        latency_ms,
        cached,
        tokens_used,
    )

    return ChatResponse(
        response=response_text,
        sanitized_prompt=sanitized_prompt,
        cached=cached,
        latency_ms=latency_ms,
        tokens_used=tokens_used,
        pii_masked=pii_masked,
        security_status=security_status,
    )


# ---------------------------------------------------------------------------
# GET /api/v1/metrics  (observability endpoint)
# ---------------------------------------------------------------------------


@router.get(
    "/metrics",
    summary="Retrieve aggregated pipeline metrics",
    tags=["observability"],
)
async def metrics(
    _client: AuthenticatedClient = Depends(verify_metrics_api_key),
    metrics_service: MetricsService = Depends(get_metrics_service),
    cache_service: SemanticCacheService = Depends(get_cache_service),
):
    """Return aggregated metrics for the guardrails pipeline."""
    return {
        "pipeline_metrics": metrics_service.summary(),
        "cache_stats": cache_service.stats,
    }
