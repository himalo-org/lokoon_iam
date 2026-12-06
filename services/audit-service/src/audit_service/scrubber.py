"""Strict recursive secret scrubber for audit logs and metadata."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel

REDACTED = "[REDACTED]"

FORBIDDEN_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "password_hash",
        "passwd",
        "client_secret",
        "raw_secret",
        "secret",
        "secret_key",
        "hmac_secret",
        "recovery_code",
        "recovery_codes",
        "totp_secret",
        "mfa_secret",
        "private_key",
        "salt",
        "authorization",
        "api_key",
        "apikey",
        "bearer_token",
        "session_secret",
    }
)

FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "access_token",
    "refresh_token",
    "id_token",
    "password",
    "client_secret",
    "recovery_code",
    "totp_secret",
    "private_key",
    "raw_secret",
    "secret_key",
    "hmac_secret",
    "api_key",
    "bearer_token",
    "session_secret",
)

_CAMEL_RE = re.compile(r"(?<!^)(?=[A-Z])")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(access_token|refresh_token|id_token|password|client_secret|recovery_code|totp_secret|private_key|api_key)\s*([=:])\s*([^\s,&;\"']+)"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)("?(?:access_token|refresh_token|id_token|password|client_secret|recovery_code|recovery_codes|totp_secret|private_key|api_key)"?\s*:\s*)"([^"]*)"'
)


def _normalize_key(key: Any) -> str:
    text = str(key).strip()
    snake = _CAMEL_RE.sub("_", text).lower()
    return snake.replace("-", "_").replace(" ", "_")


def is_sensitive_key(key: Any) -> bool:
    """Return True if the key name represents a secret or credential field."""
    norm = _normalize_key(key)
    if norm in FORBIDDEN_EXACT_KEYS:
        return True
    if norm.endswith("_secret") or norm.endswith("_token"):
        return True
    return any(sub in norm for sub in FORBIDDEN_SUBSTRINGS)


def scrub_string(value: str) -> str:
    """Scrub inline secrets (PEM private keys, Bearer tokens, key=value pairs) from a string."""
    cleaned = _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", value)
    cleaned = _BEARER_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _JSON_SECRET_RE.sub(rf'\1"{REDACTED}"', cleaned)
    cleaned = _KV_SECRET_RE.sub(rf"\1\2{REDACTED}", cleaned)
    return cleaned


def scrub_value(value: Any) -> Any:
    """Recursively redact sensitive keys and secret patterns before storage or hashing."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return scrub_string(value)
    if isinstance(value, BaseModel):
        return scrub_value(value.model_dump(mode="json"))
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if is_sensitive_key(key_str):
                sanitized[key_str] = REDACTED
            else:
                sanitized[key_str] = scrub_value(v)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [scrub_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [scrub_value(item) for item in sorted(value, key=str)]
    return scrub_string(str(value))


def scrub_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Scrub an audit metadata dictionary, returning a fresh JSON-safe dict."""
    if not metadata:
        return {}
    result = scrub_value(metadata)
    if isinstance(result, dict):
        return result
    return {"value": result}
