"""FastAPI dependencies, ASGI correlation-ID middleware, and structured 401/403 handlers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from lokoon_auth.context import (
    get_correlation_id,
    reset_correlation_id,
    sanitize_correlation_id,
    set_correlation_id,
)
from lokoon_auth.exceptions import (
    AuthError,
    InsufficientPermissionsError,
    TokenMissingError,
)
from lokoon_auth.models import AuthenticatedPrincipal
from lokoon_auth.validator import JWTValidator


class CorrelationIdMiddleware:
    """Pure ASGI middleware for X-Correlation-ID propagation and response echoing."""

    def __init__(self, app: ASGIApp, header_name: str = "x-correlation-id") -> None:
        self.app = app
        self.header_name = header_name.lower().encode("latin-1")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        incoming_cid: str | None = None
        for key, value in scope.get("headers", ()):
            key_lower = key.lower()
            if key_lower in {self.header_name, b"x-request-id"}:
                incoming_cid = value.decode("latin-1")
                if key_lower == self.header_name:
                    break

        correlation_id = sanitize_correlation_id(incoming_cid)
        token = set_correlation_id(correlation_id)

        async def send_with_correlation(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", ()))
                headers = [(k, v) for (k, v) in headers if k.lower() != self.header_name]
                headers.append((b"x-correlation-id", correlation_id.encode("latin-1")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_with_correlation)
        finally:
            reset_correlation_id(token)


def _sanitize_header_param(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")


def auth_error_response(exc: AuthError) -> JSONResponse:
    """Build a structured 401/403/503 JSONResponse with correlation ID and WWW-Authenticate."""
    cid = get_correlation_id()
    headers: dict[str, str] = {}
    if exc.status_code == 401:
        err_code = _sanitize_header_param(exc.error_code)
        err_desc = _sanitize_header_param(exc.message)
        headers["WWW-Authenticate"] = f'Bearer error="{err_code}", error_description="{err_desc}"'
    if cid:
        headers["X-Correlation-ID"] = cid
    return JSONResponse(status_code=exc.status_code, content=exc.to_payload(cid), headers=headers)


def install_auth_exception_handlers(app: FastAPI) -> None:
    """Register FastAPI exception handler for AuthError."""

    @app.exception_handler(AuthError)
    async def _handle_auth_error(_request: Request, exc: AuthError) -> JSONResponse:
        return auth_error_response(exc)


def _extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("authorization")
    if not auth_header:
        raise TokenMissingError("Missing Authorization header")
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise TokenMissingError("Authorization header must use Bearer scheme")
    return parts[1].strip()


def _resolve_validator(request: Request, validator: JWTValidator | None) -> JWTValidator:
    if validator is not None:
        return validator
    state_validator = getattr(request.app.state, "jwt_validator", None)
    if isinstance(state_validator, JWTValidator):
        return state_validator
    raise RuntimeError(
        "JWTValidator is not configured; pass validator=... or set app.state.jwt_validator"
    )


def require_auth(validator: JWTValidator | None = None) -> Callable[..., Any]:
    """Return a FastAPI dependency that validates the Bearer token and returns AuthenticatedPrincipal."""

    async def _dependency(request: Request) -> AuthenticatedPrincipal:
        resolved = _resolve_validator(request, validator)
        token = _extract_bearer_token(request)
        principal = await resolved.validate_token(token)
        request.state.principal = principal
        return principal

    return _dependency


def require_roles(
    *roles: str,
    require_all: bool = False,
    client_id: str | None = None,
    validator: JWTValidator | None = None,
) -> Callable[..., Any]:
    """Return a FastAPI dependency enforcing role membership."""
    auth_dep = require_auth(validator=validator)

    async def _dependency(
        principal: AuthenticatedPrincipal = Depends(auth_dep),
    ) -> AuthenticatedPrincipal:
        if not roles:
            return principal
        ok = (
            principal.has_all_roles(*roles, client_id=client_id)
            if require_all
            else principal.has_any_role(*roles, client_id=client_id)
        )
        if not ok:
            raise InsufficientPermissionsError(
                "Caller lacks required role(s)",
                details={"required_roles": list(roles), "require_all": require_all},
            )
        return principal

    return _dependency


def require_permissions(
    *permissions: str,
    require_all: bool = True,
    validator: JWTValidator | None = None,
) -> Callable[..., Any]:
    """Return a FastAPI dependency enforcing fine-grained permissions."""
    auth_dep = require_auth(validator=validator)

    async def _dependency(
        principal: AuthenticatedPrincipal = Depends(auth_dep),
    ) -> AuthenticatedPrincipal:
        if not permissions:
            return principal
        ok = (
            principal.has_all_permissions(*permissions)
            if require_all
            else principal.has_any_permission(*permissions)
        )
        if not ok:
            raise InsufficientPermissionsError(
                "Caller lacks required permission(s)",
                details={"required_permissions": list(permissions), "require_all": require_all},
            )
        return principal

    return _dependency


def require_scopes(
    *scopes: str,
    require_all: bool = True,
    validator: JWTValidator | None = None,
) -> Callable[..., Any]:
    """Return a FastAPI dependency enforcing OAuth2 scopes."""
    auth_dep = require_auth(validator=validator)

    async def _dependency(
        principal: AuthenticatedPrincipal = Depends(auth_dep),
    ) -> AuthenticatedPrincipal:
        if not scopes:
            return principal
        ok = (
            principal.has_all_scopes(*scopes)
            if require_all
            else any(principal.has_scope(s) for s in scopes)
        )
        if not ok:
            raise InsufficientPermissionsError(
                "Caller lacks required scope(s)",
                details={"required_scopes": list(scopes), "require_all": require_all},
            )
        return principal

    return _dependency


class LokoonFastAPIAuth:
    """Convenience wrapper binding a JWTValidator instance to FastAPI dependencies."""

    def __init__(self, validator: JWTValidator) -> None:
        self.validator = validator

    def configure_app(self, app: FastAPI) -> None:
        app.state.jwt_validator = self.validator
        app.add_middleware(CorrelationIdMiddleware)
        install_auth_exception_handlers(app)

    def require_auth(self) -> Callable[..., Any]:
        return require_auth(validator=self.validator)

    def require_roles(
        self, *roles: str, require_all: bool = False, client_id: str | None = None
    ) -> Callable[..., Any]:
        return require_roles(
            *roles, require_all=require_all, client_id=client_id, validator=self.validator
        )

    def require_permissions(
        self, *permissions: str, require_all: bool = True
    ) -> Callable[..., Any]:
        return require_permissions(
            *permissions, require_all=require_all, validator=self.validator
        )

    def require_scopes(self, *scopes: str, require_all: bool = True) -> Callable[..., Any]:
        return require_scopes(*scopes, require_all=require_all, validator=self.validator)
