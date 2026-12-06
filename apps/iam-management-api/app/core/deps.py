"""FastAPI shared dependencies (Keycloak Admin client, optimistic lock helper)."""

from __future__ import annotations

from typing import Any

from app.clients.keycloak_admin import KeycloakAdminProtocol
from app.core.exceptions import OptimisticLockError
from fastapi import Request


def get_keycloak_admin(request: Request) -> KeycloakAdminProtocol:
    client = getattr(request.app.state, "keycloak_admin", None)
    if client is None:
        raise RuntimeError("app.state.keycloak_admin is not configured")
    return client


def assert_expected_version(obj: Any, expected_version: int | None) -> None:
    if expected_version is not None and obj.version != expected_version:
        raise OptimisticLockError(
            f"Version mismatch: expected {expected_version}, current {obj.version}",
            details={"expected_version": expected_version, "current_version": obj.version},
        )
