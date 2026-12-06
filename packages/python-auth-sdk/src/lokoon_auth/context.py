"""Correlation ID context propagation utilities across HTTP, FastAPI, and gRPC."""

from __future__ import annotations

import contextvars
import re
from uuid import uuid4

_CORRELATION_ID_CTX: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "lokoon_correlation_id",
    default=None,
)
_SAFE_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def sanitize_correlation_id(value: str | None) -> str:
    """Validate an incoming correlation ID or generate a fresh UUIDv4."""
    if value is not None:
        trimmed = value.strip()
        if _SAFE_CORRELATION_ID_RE.match(trimmed):
            return trimmed
    return str(uuid4())


def get_correlation_id() -> str | None:
    """Return the active correlation ID for the current async/thread context."""
    return _CORRELATION_ID_CTX.get()


def get_or_create_correlation_id() -> str:
    """Return the active correlation ID or create and bind a new one."""
    cid = _CORRELATION_ID_CTX.get()
    if cid is None:
        cid = str(uuid4())
        _CORRELATION_ID_CTX.set(cid)
    return cid


def set_correlation_id(value: str | None) -> contextvars.Token[str | None]:
    """Bind a sanitized correlation ID into the current context."""
    return _CORRELATION_ID_CTX.set(sanitize_correlation_id(value))


def reset_correlation_id(token: contextvars.Token[str | None]) -> None:
    """Restore the previous correlation ID context."""
    _CORRELATION_ID_CTX.reset(token)
