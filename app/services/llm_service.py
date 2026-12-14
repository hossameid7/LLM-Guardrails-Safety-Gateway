"""
LLM Service – asynchronous chat completions via Groq (OpenAI-compatible).

Uses ``langchain-openai``'s ``ChatOpenAI`` configured with Groq's base URL
and API key. All calls are made asynchronously via ``ainvoke``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Tuple

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI

from app.core.config import Settings

logger = logging.getLogger(__name__)


@dataclass
class LLMService:
    """Asynchronous wrapper around Groq's LLM endpoint.

    Usage::

        service = LLMService.from_settings(settings)
        response_text, tokens = await service.chat(prompt, temperature=0.1)
    """

    _llm: ChatOpenAI = field(repr=False)
    _system_prompt: str = field(default="", repr=False)

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def from_settings(cls, settings: Settings) -> "LLMService":
        """Construct an ``LLMService`` from application settings.

        Args:
            settings: Pydantic ``Settings`` instance with Groq credentials.

        Returns:
            A configured ``LLMService`` ready for async chat calls.
        """
        llm = ChatOpenAI(
            model=settings.GROQ_MODEL,
            api_key=settings.GROQ_API_KEY,
            base_url=settings.GROQ_BASE_URL,
            temperature=0.1,
            max_tokens=settings.LLM_MAX_TOKENS,
            timeout=settings.LLM_TIMEOUT_SECONDS,
            max_retries=settings.LLM_MAX_RETRIES,
        )
        logger.info(
            "LLMService initialised (model=%s, base_url=%s, timeout=%.1fs, max_retries=%d)",
            settings.GROQ_MODEL,
            settings.GROQ_BASE_URL,
            settings.LLM_TIMEOUT_SECONDS,
            settings.LLM_MAX_RETRIES,
        )
        return cls(_llm=llm, _system_prompt=settings.LLM_SYSTEM_PROMPT)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def chat(
        self,
        prompt: str,
        temperature: float = 0.1,
    ) -> Tuple[str, int]:
        """Send a user prompt to the LLM and return the response.

        Uses ``bind(temperature=...)`` per call instead of mutating the shared
        ``ChatOpenAI`` instance, preventing race conditions under concurrency.

        Args:
            prompt: The (possibly PII-masked) user prompt.
            temperature: Sampling temperature override.

        Returns:
            A tuple of ``(response_text, total_tokens_used)``.

        Raises:
            Exception: Propagated from the underlying HTTP call.
        """
        messages = []
        if self._system_prompt:
            messages.append(SystemMessage(content=self._system_prompt))
        messages.append(HumanMessage(content=prompt))

        bound_llm = self._llm.bind(temperature=temperature)
        result = await bound_llm.ainvoke(messages)

        response_text: str = str(result.content)
        tokens_used: int = 0

        # Extract token usage (LangChain 0.3 usage_metadata or OpenAI response_metadata)
        usage_meta = getattr(result, "usage_metadata", None)
        if isinstance(usage_meta, dict) and "total_tokens" in usage_meta:
            tokens_used = int(usage_meta.get("total_tokens", 0))
        elif hasattr(result, "response_metadata"):
            usage = result.response_metadata.get("token_usage", {})
            tokens_used = int(usage.get("total_tokens", 0))

        logger.info("LLM response received (tokens=%d)", tokens_used)
        return response_text, tokens_used
