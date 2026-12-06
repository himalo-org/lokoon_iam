"""Domain and HTTP exceptions for IAM Management API."""

from __future__ import annotations

from typing import Any


class IAMError(Exception):
    status_code: int = 400
    error_code: str = "iam_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class NotFoundError(IAMError):
    status_code = 404
    error_code = "not_found"


class ConflictError(IAMError):
    status_code = 409
    error_code = "conflict"


class OptimisticLockError(ConflictError):
    error_code = "optimistic_lock_conflict"


class ValidationError(IAMError):
    status_code = 422
    error_code = "validation_error"


class CircularDependencyError(ValidationError):
    error_code = "circular_dependency"


class PermissionConflictError(ConflictError):
    error_code = "permission_conflict"


class PermissionDependencyError(ValidationError):
    error_code = "permission_dependency_missing"


class ForbiddenError(IAMError):
    status_code = 403
    error_code = "forbidden"


class TenantIsolationError(ForbiddenError):
    error_code = "tenant_isolation_violation"


class PrivilegeEscalationError(ForbiddenError):
    error_code = "privilege_escalation_denied"


class SeparationOfDutiesError(ForbiddenError):
    error_code = "separation_of_duties_violation"


class StepUpRequiredError(ForbiddenError):
    error_code = "step_up_mfa_required"


class ImpersonationDisabledError(ForbiddenError):
    error_code = "impersonation_disabled"


class KeycloakSyncError(IAMError):
    status_code = 502
    error_code = "keycloak_sync_error"
