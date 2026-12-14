"""
Semantic Cache Service.

Provides near-instant (<10 ms) responses for prompts that are semantically
similar to previously answered ones. Uses **ChromaDB** as the vector store
and ``sentence-transformers`` (``all-MiniLM-L6-v2``) for embedding.

Security & performance guarantees:
- **Tenant isolation:** lookups and writes are partitioned by ``tenant_id``,
  ``model``, and ``temperature`` so users never receive another tenant's answer.
- **Non-blocking async API:** ``alookup`` and ``astore`` offload synchronous
  embedding and vector search to a worker thread via ``asyncio.to_thread``.
- **Embedding reuse:** ``lookup_with_embedding`` returns the computed vector on
  miss so ``store`` does not re-encode the same prompt twice.
- **Bounded memory & TTL:** entries expire after ``ttl_seconds`` and oldest
  entries are evicted beyond ``max_entries``.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Lazy globals – heavy imports are deferred to first use
# ---------------------------------------------------------------------------
_chroma_client = None
_collection = None
_embedding_model = None

_COLLECTION_NAME = "prompt_cache"
_SIMILARITY_THRESHOLD = 0.92


def _get_embedding_model():
    """Lazily load the sentence-transformer model."""
    global _embedding_model
    if _embedding_model is None:
        from sentence_transformers import SentenceTransformer

        _embedding_model = SentenceTransformer("all-MiniLM-L6-v2")
        logger.info("Loaded sentence-transformer model: all-MiniLM-L6-v2")
    return _embedding_model


def _get_collection():
    """Lazily initialise the ChromaDB in-memory client and collection."""
    global _chroma_client, _collection
    if _collection is None:
        import chromadb

        _chroma_client = chromadb.Client()  # ephemeral in-memory store
        _collection = _chroma_client.get_or_create_collection(
            name=_COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"},
        )
        logger.info("Initialised ChromaDB in-memory collection: %s", _COLLECTION_NAME)
    return _collection


def _embed(text: str) -> list[float]:
    """Generate a dense embedding for *text*."""
    model = _get_embedding_model()
    return model.encode(text, normalize_embeddings=True).tolist()


def _deterministic_id(tenant_id: str, model: str, temp_bucket: str, text: str) -> str:
    """Create a stable, tenant-scoped document ID."""
    raw = f"{tenant_id}|{model}|{temp_bucket}|{text}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _temp_bucket(temperature: float) -> str:
    """Bucket temperature to 1 decimal place for cache partitioning."""
    return f"{round(temperature, 1):.1f}"


@dataclass(frozen=True)
class CacheLookupResult:
    """Result of a semantic cache lookup, preserving the computed embedding."""

    hit: bool
    response: str = ""
    latency_ms: float = 0.0
    tokens_used: int = 0
    embedding: Optional[list[float]] = None


@dataclass
class SemanticCacheService:
    """Tenant-isolated semantic cache backed by ChromaDB + sentence-transformers."""

    similarity_threshold: float = field(default=_SIMILARITY_THRESHOLD)
    ttl_seconds: int = field(default=3600)
    max_entries: int = field(default=1000)
    # Optional dependency injection hooks for testing
    _collection_provider: Callable[[], Any] = field(default=_get_collection, repr=False)
    _embed_fn: Callable[[str], list[float]] = field(default=_embed, repr=False)
    # In-memory stats & bounded eviction queue
    _hits: int = field(default=0, init=False, repr=False)
    _misses: int = field(default=0, init=False, repr=False)
    _entry_order: Deque[str] = field(default_factory=deque, init=False, repr=False)

    # ------------------------------------------------------------------
    # Warmup
    # ------------------------------------------------------------------

    def warmup(self) -> None:
        """Pre-load embedding model and vector collection outside request path."""
        self._collection_provider()
        self._embed_fn("warmup")

    # ------------------------------------------------------------------
    # Synchronous API
    # ------------------------------------------------------------------

    def lookup_with_embedding(
        self,
        prompt: str,
        *,
        tenant_id: str = "default",
        model: str = "default",
        temperature: float = 0.1,
    ) -> CacheLookupResult:
        """Search the tenant-scoped cache and return hit info + computed embedding."""
        t0 = time.perf_counter()
        query_embedding: Optional[list[float]] = None

        try:
            collection = self._collection_provider()
            query_embedding = self._embed_fn(prompt)

            if collection.count() == 0:
                self._misses += 1
                return CacheLookupResult(hit=False, embedding=query_embedding)

            where_filter = {
                "$and": [
                    {"tenant_id": tenant_id},
                    {"model": model},
                    {"temperature_bucket": _temp_bucket(temperature)},
                ]
            }
            results = collection.query(
                query_embeddings=[query_embedding],
                n_results=1,
                where=where_filter,
                include=["documents", "metadatas", "distances"],
            )

            if not results["documents"] or not results["documents"][0]:
                self._misses += 1
                return CacheLookupResult(hit=False, embedding=query_embedding)

            distance = results["distances"][0][0]
            similarity = 1.0 - distance
            metadata = results["metadatas"][0][0] if results["metadatas"] else {}
            created_at = float(metadata.get("created_at", 0.0))

            # Check TTL expiration
            if self.ttl_seconds > 0 and (time.time() - created_at) > self.ttl_seconds:
                expired_ids = results.get("ids", [[]])[0]
                if expired_ids:
                    try:
                        collection.delete(ids=expired_ids)
                    except Exception:
                        pass
                self._misses += 1
                return CacheLookupResult(hit=False, embedding=query_embedding)

            if similarity >= self.similarity_threshold:
                cached_response = results["documents"][0][0]
                tokens = int(metadata.get("tokens_used", 0))
                latency = round((time.perf_counter() - t0) * 1000, 2)
                self._hits += 1
                logger.info(
                    "Cache HIT (tenant=%s, similarity=%.4f, latency=%.2fms)",
                    tenant_id,
                    similarity,
                    latency,
                )
                return CacheLookupResult(
                    hit=True,
                    response=cached_response,
                    latency_ms=latency,
                    tokens_used=tokens,
                    embedding=query_embedding,
                )

        except Exception:
            logger.exception("Semantic cache lookup failed – treating as miss")

        self._misses += 1
        return CacheLookupResult(hit=False, embedding=query_embedding)

    def lookup(
        self,
        prompt: str,
        *,
        tenant_id: str = "default",
        model: str = "default",
        temperature: float = 0.1,
    ) -> Optional[Tuple[str, float, int]]:
        """Backwards-compatible synchronous lookup returning ``(response, latency_ms, tokens)``."""
        res = self.lookup_with_embedding(
            prompt, tenant_id=tenant_id, model=model, temperature=temperature
        )
        if res.hit:
            return res.response, res.latency_ms, res.tokens_used
        return None

    def store(
        self,
        prompt: str,
        response: str,
        tokens_used: int = 0,
        *,
        tenant_id: str = "default",
        model: str = "default",
        temperature: float = 0.1,
        embedding: Optional[list[float]] = None,
    ) -> None:
        """Store a tenant-scoped prompt→response pair in the cache with TTL & eviction."""
        try:
            collection = self._collection_provider()
            tb = _temp_bucket(temperature)
            doc_id = _deterministic_id(tenant_id, model, tb, prompt)
            vec = embedding if embedding is not None else self._embed_fn(prompt)

            # Enforce max_entries bound by evicting oldest IDs
            while len(self._entry_order) >= self.max_entries:
                oldest_id = self._entry_order.popleft()
                if oldest_id != doc_id:
                    try:
                        collection.delete(ids=[oldest_id])
                    except Exception:
                        pass

            collection.upsert(
                ids=[doc_id],
                embeddings=[vec],
                documents=[response],
                metadatas=[
                    {
                        "tenant_id": tenant_id,
                        "model": model,
                        "temperature_bucket": tb,
                        "tokens_used": tokens_used,
                        "created_at": time.time(),
                    }
                ],
            )
            if doc_id not in self._entry_order:
                self._entry_order.append(doc_id)
            logger.info("Cached response for tenant=%s (id=%s)", tenant_id, doc_id)
        except Exception:
            logger.exception("Failed to store response in semantic cache")

    # ------------------------------------------------------------------
    # Async non-blocking API (offloaded to thread pool)
    # ------------------------------------------------------------------

    async def alookup(
        self,
        prompt: str,
        *,
        tenant_id: str = "default",
        model: str = "default",
        temperature: float = 0.1,
    ) -> CacheLookupResult:
        """Non-blocking async wrapper around ``lookup_with_embedding``."""
        return await asyncio.to_thread(
            self.lookup_with_embedding,
            prompt,
            tenant_id=tenant_id,
            model=model,
            temperature=temperature,
        )

    async def astore(
        self,
        prompt: str,
        response: str,
        tokens_used: int = 0,
        *,
        tenant_id: str = "default",
        model: str = "default",
        temperature: float = 0.1,
        embedding: Optional[list[float]] = None,
    ) -> None:
        """Non-blocking async wrapper around ``store``."""
        await asyncio.to_thread(
            self.store,
            prompt,
            response,
            tokens_used,
            tenant_id=tenant_id,
            model=model,
            temperature=temperature,
            embedding=embedding,
        )

    @property
    def stats(self) -> Dict[str, int]:
        """Return basic cache hit/miss statistics."""
        return {
            "hits": self._hits,
            "misses": self._misses,
            "entries": len(self._entry_order),
        }
