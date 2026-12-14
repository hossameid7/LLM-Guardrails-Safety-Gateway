"""Unit tests for bounded MetricsService memory and lifetime counters."""

from __future__ import annotations

from app.services.metrics_service import MetricsService


def test_metrics_service_bounds_window_and_tracks_lifetime_totals() -> None:
    metrics = MetricsService(max_records=5)
    for i in range(12):
        metrics.record_request(
            latency_ms=float(i + 1),
            tokens_used=10,
            cached=(i % 2 == 0),
            pii_masked=(i % 3 == 0),
        )
    metrics.record_violation()
    metrics.record_violation()

    summary = metrics.summary()
    assert summary["total_requests"] == 12
    assert summary["total_tokens"] == 120
    assert summary["latency_window_size"] == 5
    assert summary["security_violations"] == 2
    assert summary["cache_hit_rate"] == 0.5
    assert summary["p50_latency_ms"] == 10.0
