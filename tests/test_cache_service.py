"""Unit tests for SemanticCacheService: tenant isolation, TTL, eviction, and embedding reuse."""

from __future__ import annotations

import asyncio
import math
import time
from typing import Any

from app.services.cache_service import SemanticCacheService


class _FakeCollection:
    """In-memory stand-in for ChromaDB collection supporting cosine similarity & where filters."""

    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}

    def count(self) -> int:
        return len(self._items)

    def upsert(
        self,
        ids: list[str],
        embeddings: list[list[float]],
        documents: list[str],
        metadatas: list[dict[str, Any]],
    ) -> None:
        for doc_id, emb, doc, meta in zip(ids, embeddings, documents, metadatas):
            self._items[doc_id] = {
                "embedding": emb,
                "document": doc,
                "metadata": meta,
            }

    def delete(self, ids: list[str]) -> None:
        for doc_id in ids:
            self._items.pop(doc_id, None)

    def query(
        self,
        query_embeddings: list[list[float]],
        n_results: int = 1,
        where: dict[str, Any] | None = None,
        include: list[str] | None = None,
    ) -> dict[str, Any]:
        q = query_embeddings[0]
        conditions = where.get("$and", []) if where else []
        candidates: list[tuple[float, str, dict[str, Any]]] = []

        for doc_id, item in self._items.items():
            meta = item["metadata"]
            if not all(
                all(meta.get(k) == v for k, v in cond.items()) for cond in conditions
            ):
                continue
            emb = item["embedding"]
            dot = sum(a * b for a, b in zip(q, emb))
            norm_q = math.sqrt(sum(a * a for a in q)) or 1.0
            norm_e = math.sqrt(sum(b * b for b in emb)) or 1.0
            dist = 1.0 - (dot / (norm_q * norm_e))
            candidates.append((dist, doc_id, item))

        candidates.sort(key=lambda x: x[0])
        top = candidates[:n_results]
        return {
            "ids": [[c[1] for c in top]],
            "documents": [[c[2]["document"] for c in top]],
            "metadatas": [[c[2]["metadata"] for c in top]],
            "distances": [[c[0] for c in top]],
        }


def _make_cache(ttl: int = 3600, max_entries: int = 10) -> tuple[SemanticCacheService, list[str]]:
    collection = _FakeCollection()
    embed_calls: list[str] = []

    def fake_embed(text: str) -> list[float]:
        embed_calls.append(text)
        # Deterministic 3D vector based on text length / first char
        return [1.0, float(len(text) % 7) / 10.0, 0.5]

    cache = SemanticCacheService(
        similarity_threshold=0.92,
        ttl_seconds=ttl,
        max_entries=max_entries,
        _collection_provider=lambda: collection,
        _embed_fn=fake_embed,
    )
    return cache, embed_calls


def test_tenant_and_temperature_isolation() -> None:
    cache, _ = _make_cache()
    cache.store(
        "What is Python?",
        "Tenant A answer",
        tokens_used=20,
        tenant_id="tenant-a",
        model="llama",
        temperature=0.1,
    )

    # Same tenant + model + temperature -> HIT
    hit = cache.lookup("What is Python?", tenant_id="tenant-a", model="llama", temperature=0.1)
    assert hit is not None
    assert hit[0] == "Tenant A answer"

    # Different tenant -> MISS
    assert (
        cache.lookup("What is Python?", tenant_id="tenant-b", model="llama", temperature=0.1)
        is None
    )

    # Different temperature -> MISS
    assert (
        cache.lookup("What is Python?", tenant_id="tenant-a", model="llama", temperature=1.2)
        is None
    )


def test_embedding_reused_across_miss_and_store() -> None:
    cache, embed_calls = _make_cache()
    res = asyncio.run(cache.alookup("Hello world", tenant_id="t1"))
    assert res.hit is False
    assert res.embedding is not None
    assert len(embed_calls) == 1

    asyncio.run(
        cache.astore(
            "Hello world",
            "Hi!",
            tokens_used=5,
            tenant_id="t1",
            embedding=res.embedding,
        )
    )
    # Embedding must NOT be recomputed
    assert len(embed_calls) == 1


def test_ttl_expiration_and_max_entries_eviction() -> None:
    cache, _ = _make_cache(ttl=1, max_entries=2)
    cache.store("p1", "r1", tenant_id="t1")
    cache.store("p2", "r2", tenant_id="t1")
    cache.store("p3", "r3", tenant_id="t1")
    assert cache.stats["entries"] == 2

    # Force expiration
    time.sleep(1.1)
    assert cache.lookup("p3", tenant_id="t1") is None
