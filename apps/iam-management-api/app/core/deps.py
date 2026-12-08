"""FastAPI shared dependencies (auth-service Admin client, optimistic lock helper)."""

from __future__ import annotations

from typing import Any

from app.clients.idp_admin import IdpAdminProtocol
from app.core.exceptions import OptimisticLockError
from fastapi import Request


def get_idp_admin(request: Request) -> IdpAdminProtocol:
    client = getattr(request.app.state, "idp_admin", None)
    if client is None:
        raise RuntimeError("app.state.idp_admin is not configured")
    return client


def assert_expected_version(obj: Any, expected_version: int | None) -> None:
    if expected_version is not None and obj.version != expected_version:
        raise OptimisticLockError(
            f"Version mismatch: expected {expected_version}, current {obj.version}",
            details={"expected_version": expected_version, "current_version": obj.version},
        )
