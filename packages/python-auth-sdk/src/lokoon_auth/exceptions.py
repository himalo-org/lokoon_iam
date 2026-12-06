"""Typed authentication and authorization exceptions with structured error payloads."""

from __future__ import annotations

from typing import Any

from lokoon_auth.context import get_correlation_id


class AuthError(Exception):
    """Base error for authentication and authorization failures."""

    status_code: int = 401
    error_code: str = "auth_error"

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code
        self.details = details or {}

    def to_payload(self, correlation_id: str | None = None) -> dict[str, Any]:
        cid = correlation_id or get_correlation_id()
        payload: dict[str, Any] = {
            "error": self.error_code,
            "message": self.message,
            "status": self.status_code,
        }
        if cid:
            payload["correlation_id"] = cid
        if self.details:
            payload["details"] = self.details
        return payload


class TokenMissingError(AuthError):
    status_code = 401
    error_code = "token_missing"


class TokenInvalidError(AuthError):
    status_code = 401
    error_code = "token_invalid"


class TokenExpiredError(TokenInvalidError):
    error_code = "token_expired"


class TokenNotYetValidError(TokenInvalidError):
    error_code = "token_not_yet_valid"


class InvalidSignatureError(TokenInvalidError):
    error_code = "invalid_signature"


class InvalidAlgorithmError(TokenInvalidError):
    error_code = "invalid_algorithm"


class InvalidIssuerError(TokenInvalidError):
    error_code = "invalid_issuer"


class InvalidAudienceError(TokenInvalidError):
    error_code = "invalid_audience"


class InvalidTokenTypeError(TokenInvalidError):
    error_code = "invalid_token_type"


class KeyNotFoundError(TokenInvalidError):
    error_code = "signing_key_not_found"


class JWKSFetchError(AuthError):
    status_code = 503
    error_code = "jwks_unavailable"


class InsufficientPermissionsError(AuthError):
    status_code = 403
    error_code = "insufficient_permissions"
