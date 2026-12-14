"""Unit tests for LLMService concurrency safety, timeouts, and message separation."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest
from langchain_core.messages import HumanMessage, SystemMessage

from app.core.config import Settings
from app.services.llm_service import LLMService


class _FakeBoundLLM:
    def __init__(self, temperature: float, recorded: list[tuple[float, list[Any]]]) -> None:
        self._temperature = temperature
        self._recorded = recorded

    async def ainvoke(self, messages: list[Any]) -> Any:
        # Yield control to expose any shared-state race condition
        await asyncio.sleep(0.01)
        self._recorded.append((self._temperature, messages))
        return SimpleNamespace(
            content=f"ok:{self._temperature}",
            usage_metadata={"total_tokens": 42},
            response_metadata={},
        )


class _FakeChatOpenAI:
    def __init__(self) -> None:
        self.temperature = 0.1
        self.recorded: list[tuple[float, list[Any]]] = []

    def bind(self, **kwargs: Any) -> _FakeBoundLLM:
        return _FakeBoundLLM(kwargs["temperature"], self.recorded)


def test_concurrent_chat_does_not_mutate_temperature() -> None:
    fake_llm = _FakeChatOpenAI()
    service = LLMService(_llm=fake_llm, _system_prompt="System rules.")  # type: ignore[arg-type]

    async def _run() -> list[tuple[str, int]]:
        return list(
            await asyncio.gather(
                service.chat("prompt A", temperature=0.0),
                service.chat("prompt B", temperature=1.4),
                service.chat("prompt C", temperature=0.7),
            )
        )

    results = asyncio.run(_run())

    assert fake_llm.temperature == 0.1
    assert [r[0] for r in results] == ["ok:0.0", "ok:1.4", "ok:0.7"]
    assert all(r[1] == 42 for r in results)

    # Verify SystemMessage + HumanMessage separation
    for _, messages in fake_llm.recorded:
        assert isinstance(messages[0], SystemMessage)
        assert messages[0].content == "System rules."
        assert isinstance(messages[1], HumanMessage)


def test_from_settings_wires_timeout_and_retries() -> None:
    settings = Settings(
        GROQ_API_KEY="gsk_real_test_key_123",
        LLM_TIMEOUT_SECONDS=12.5,
        LLM_MAX_RETRIES=1,
        LLM_MAX_TOKENS=512,
    )
    service = LLMService.from_settings(settings)
    assert service._llm.request_timeout == 12.5
    assert service._llm.max_retries == 1
    assert service._llm.max_tokens == 512
