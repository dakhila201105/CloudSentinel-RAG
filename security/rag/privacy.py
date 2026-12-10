"""Privacy filtering for security-event context sent to an LLM."""
import re
from typing import Any

_SECRET_KEYS = re.compile(
    r"(password|passwd|secret|token|authorization|cookie|otp|api[_-]?key|private[_-]?key)",
    re.IGNORECASE,
)
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_LONG_SECRET = re.compile(r"\b(?=[A-Za-z0-9_\-]{24,}\b)(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_\-]+\b")
_CARD = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

def redact_text(value: str) -> str:
    value = _EMAIL.sub("[REDACTED_EMAIL]", value)
    value = _JWT.sub("[REDACTED_JWT]", value)
    value = _BEARER.sub("Bearer [REDACTED]", value)
    value = _CARD.sub("[REDACTED_NUMBER]", value)
    return _LONG_SECRET.sub("[REDACTED_SECRET]", value)

def sanitize_event(value: Any, *, max_string: int = 1200, max_items: int = 30) -> Any:
    """Allow-list scalar/list/dict values; redact secret-like keys and strings."""
    if isinstance(value, dict):
        clean = {}
        for key, item in list(value.items())[:max_items]:
            key_text = str(key)[:80]
            if _SECRET_KEYS.search(key_text):
                clean[key_text] = "[REDACTED_FIELD]"
            else:
                clean[key_text] = sanitize_event(item, max_string=max_string, max_items=max_items)
        return clean
    if isinstance(value, (list, tuple)):
        return [sanitize_event(x, max_string=max_string, max_items=max_items) for x in value[:max_items]]
    if isinstance(value, str):
        return redact_text(value[:max_string])
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return "[UNSUPPORTED_VALUE]"
