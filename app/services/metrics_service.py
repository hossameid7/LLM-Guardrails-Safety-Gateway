"""
Observability / Metrics Service.

Tracks per-request and aggregate metrics in-memory with bounded memory:
- Lifetime request count, token totals, cache hit/miss and PII rates
- Bounded sliding window (``deque(maxlen=...)``) for latency percentiles
- Security violation counts

Designed to be extended with Prometheus or OpenTelemetry exporters.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class _RequestRecord:
    """Single request telemetry record."""

    timestamp: float
    latency_ms: float
    tokens_used: int
    cached: bool
    pii_masked: bool
    security_status: str
    user_id: str | None = None


@dataclass
class MetricsService:
    """Bounded in-memory metrics aggregator with lifetime counters."""

    max_records: int = field(default=10_000)
    _records: Deque[_RequestRecord] = field(init=False, repr=False)
    _total_requests: int = field(default=0, init=False)
    _total_tokens: int = field(default=0, init=False)
    _total_cache_hits: int = field(default=0, init=False)
    _total_pii_events: int = field(default=0, init=False)
    _violations: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        self._records = deque(maxlen=max(1, self.max_records))

    # ------------------------------------------------------------------
    # Recording
    # ------------------------------------------------------------------

    def record_request(
        self,
        *,
        latency_ms: float,
        tokens_used: int,
        cached: bool,
        pii_masked: bool,
        security_status: str = "clean",
        user_id: str | None = None,
    ) -> None:
        """Log metrics for a single completed request."""
        record = _RequestRecord(
            timestamp=time.time(),
            latency_ms=latency_ms,
            tokens_used=tokens_used,
            cached=cached,
            pii_masked=pii_masked,
            security_status=security_status,
            user_id=user_id,
        )
        self._records.append(record)
        self._total_requests += 1
        self._total_tokens += tokens_used
        if cached:
            self._total_cache_hits += 1
        if pii_masked:
            self._total_pii_events += 1

        logger.debug(
            "Recorded metrics: latency=%.2fms tokens=%d cached=%s pii=%s",
            latency_ms,
            tokens_used,
            cached,
            pii_masked,
        )

    def record_violation(self) -> None:
        """Increment the security violation counter."""
        self._violations += 1

    # ------------------------------------------------------------------
    # Aggregation
    # ------------------------------------------------------------------

    def summary(self) -> Dict[str, Any]:
        """Return an aggregate summary of lifetime counters and windowed latencies."""
        total = self._total_requests
        if total == 0:
            return {
                "total_requests": 0,
                "total_tokens": 0,
                "avg_latency_ms": 0.0,
                "cache_hit_rate": 0.0,
                "pii_masking_rate": 0.0,
                "security_violations": self._violations,
            }

        window_len = len(self._records)
        latencies = sorted(r.latency_ms for r in self._records)
        avg_latency = sum(latencies) / window_len if window_len else 0.0
        p50 = latencies[int(window_len * 0.50)] if window_len else 0.0
        p95 = latencies[min(int(window_len * 0.95), window_len - 1)] if window_len else 0.0
        p99 = latencies[min(int(window_len * 0.99), window_len - 1)] if window_len else 0.0

        return {
            "total_requests": total,
            "total_tokens": self._total_tokens,
            "avg_latency_ms": round(avg_latency, 2),
            "p50_latency_ms": round(p50, 2),
            "p95_latency_ms": round(p95, 2),
            "p99_latency_ms": round(p99, 2),
            "cache_hit_rate": round(self._total_cache_hits / total, 4),
            "pii_masking_rate": round(self._total_pii_events / total, 4),
            "security_violations": self._violations,
            "latency_window_size": window_len,
        }
