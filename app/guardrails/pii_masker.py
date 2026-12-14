"""
PII (Personally Identifiable Information) & Secret Masking Module.

Detects and replaces sensitive data patterns in text with safe placeholders
before the text is sent to an LLM, then restores original values in the
LLM response so the end-user sees their real data.

Also provides ``redact_outbound()`` as an output guardrail (OWASP LLM02/LLM05)
to strip any secrets or unexpected PII emitted by the LLM itself.

Supported types:
- API keys / JWT tokens    → ``<API_KEY_1>``, …
- Email addresses          → ``<EMAIL_1>``, ``<EMAIL_2>``, …
- Credit / debit card nums → ``<CREDIT_CARD_1>``, … (Luhn-validated)
- SSN (US)                 → ``<SSN_1>``, …
- Phone numbers (intl.)    → ``<PHONE_1>``, …
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple


def _is_luhn_valid(digits: str) -> bool:
    """Validate a numeric string with the Luhn checksum algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# ---------------------------------------------------------------------------
# Compiled regex patterns – order matters (more specific first)
# ---------------------------------------------------------------------------
_PII_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    # API keys & JWTs (Groq, OpenAI, Bearer JWT)
    (
        "API_KEY",
        re.compile(
            r"\b(?:gsk_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_\-]{20,}|"
            r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"
        ),
    ),
    # Email – standard RFC-5322 simplified
    (
        "EMAIL",
        re.compile(
            r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
        ),
    ),
    # Credit-card numbers (13-19 digits, optional space/dot/hyphen/slash separators)
    (
        "CREDIT_CARD",
        re.compile(
            r"\b(?:\d[ \.\-\/]?){12,18}\d\b"
        ),
    ),
    # US Social Security Number
    (
        "SSN",
        re.compile(
            r"\b\d{3}[\- ]?\d{2}[\- ]?\d{4}\b"
        ),
    ),
    # Phone numbers – international & domestic formats
    (
        "PHONE",
        re.compile(
            r"(?<!\d)"                          # no leading digit
            r"(?:\+?\d{1,3}[\s\-]?)?"           # optional country code
            r"(?:\(?\d{2,4}\)?[\s\-]?)?"        # optional area code
            r"\d{3,4}[\s\-]?\d{3,4}"            # subscriber number
            r"(?!\d)"                            # no trailing digit
        ),
    ),
]


@dataclass
class PIIMasker:
    """Detects and masks PII/secrets in text, and can restore originals afterward.

    Uses positional ``pattern.sub`` callbacks instead of ``str.replace`` to
    prevent substring collision bugs, and avoids colliding with literal
    placeholder tokens already present in the input.
    """

    strict_luhn: bool = field(default=True)
    # Internal mapping: placeholder → original value
    _mapping: Dict[str, str] = field(default_factory=dict, init=False, repr=False)
    # Counter per PII type so placeholders are unique
    _counters: Dict[str, int] = field(default_factory=dict, init=False, repr=False)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def mask(self, text: str) -> Tuple[str, bool]:
        """Replace all detected PII/secrets in *text* with numbered placeholders.

        Args:
            text: Raw user input.

        Returns:
            A tuple of ``(masked_text, pii_was_found)``.
        """
        masked = text
        found_any = False

        for pii_type, pattern in _PII_PATTERNS:

            def _replacer(match: re.Match[str], _type: str = pii_type) -> str:
                nonlocal found_any
                value = match.group(0)
                digits_only = re.sub(r"\D", "", value)

                if _type == "CREDIT_CARD" and self.strict_luhn:
                    if not _is_luhn_valid(digits_only):
                        return value

                if _type == "SSN" and len(digits_only) != 9:
                    return value

                if _type == "PHONE" and not (7 <= len(digits_only) <= 15):
                    return value

                existing = self._find_existing_placeholder(value)
                if existing is not None:
                    found_any = True
                    return existing

                placeholder = self._next_safe_placeholder(_type, masked)
                self._mapping[placeholder] = value
                found_any = True
                return placeholder

            masked = pattern.sub(_replacer, masked)

        return masked, found_any

    def unmask(self, text: str) -> str:
        """Restore all placeholders in *text* back to their original values."""
        restored = text
        for placeholder, original in self._mapping.items():
            restored = restored.replace(placeholder, original)
        return restored

    @staticmethod
    def redact_outbound(text: str) -> Tuple[str, bool]:
        """Output guardrail: redact any unexpected PII or secrets emitted by the LLM.

        Run this *before* calling ``masker.unmask()`` so legitimate user
        placeholders (e.g. ``<EMAIL_1>``) are preserved while newly emitted
        secrets or third-party PII are permanently redacted.
        """
        redacted = text
        found = False
        for pii_type, pattern in _PII_PATTERNS:

            def _redact(match: re.Match[str], _type: str = pii_type) -> str:
                nonlocal found
                value = match.group(0)
                digits_only = re.sub(r"\D", "", value)
                if _type == "CREDIT_CARD" and not _is_luhn_valid(digits_only):
                    return value
                if _type == "SSN" and len(digits_only) != 9:
                    return value
                if _type == "PHONE" and not (7 <= len(digits_only) <= 15):
                    return value
                found = True
                return f"[REDACTED_{_type}]"

            redacted = pattern.sub(_redact, redacted)
        return redacted, found

    def reset(self) -> None:
        """Clear the internal mapping (useful between requests)."""
        self._mapping.clear()
        self._counters.clear()

    @property
    def masked_items(self) -> Dict[str, str]:
        """Return a *copy* of the current placeholder→original mapping."""
        return dict(self._mapping)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _find_existing_placeholder(self, value: str) -> str | None:
        """Return the placeholder already assigned to *value*, if any."""
        for placeholder, original in self._mapping.items():
            if original == value:
                return placeholder
        return None

    def _next_safe_placeholder(self, pii_type: str, current_text: str) -> str:
        """Generate a unique placeholder that does not collide with existing text."""
        counter = self._counters.get(pii_type, 0) + 1
        placeholder = f"<{pii_type}_{counter}>"
        while placeholder in current_text or placeholder in self._mapping:
            counter += 1
            placeholder = f"<{pii_type}_{counter}>"
        self._counters[pii_type] = counter
        return placeholder
