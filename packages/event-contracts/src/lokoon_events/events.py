"""Versioned Pydantic v2 event envelope and IAM domain event contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Generic, TypeVar
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, SerializeAsAny, model_validator

FORBIDDEN_PAYLOAD_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "secret",
        "client_secret",
        "raw_secret",
        "recovery_code",
        "recovery_codes",
        "totp_secret",
        "private_key",
        "access_token",
        "refresh_token",
        "id_token",
        "salt",
    }
)


class IamEventType(StrEnum):
    """Canonical routing keys / event types published on the iam.events exchange."""

    USER_CREATED = "iam.user.created"
    USER_UPDATED = "iam.user.updated"
    USER_VERIFIED = "iam.user.verified"
    USER_SUSPENDED = "iam.user.suspended"
    USER_REACTIVATED = "iam.user.reactivated"
    USER_DELETED = "iam.user.deleted"
    USER_MERGED = "iam.user.merged"

    ROLE_CREATED = "iam.role.created"
    ROLE_UPDATED = "iam.role.updated"
    ROLE_DELETED = "iam.role.deleted"
    ROLE_ASSIGNED = "iam.role.assigned"
    ROLE_REVOKED = "iam.role.revoked"

    PERMISSION_UPDATED = "iam.permission.updated"

    GROUP_MEMBER_ADDED = "iam.group.member.added"
    GROUP_MEMBER_REMOVED = "iam.group.member.removed"

    SESSION_REVOKED = "iam.session.revoked"
    CREDENTIALS_CHANGED = "iam.credentials.changed"

    ORGANIZATION_CREATED = "iam.organization.created"
    ORGANIZATION_UPDATED = "iam.organization.updated"
    ORGANIZATION_SUSPENDED = "iam.organization.suspended"
    ORGANIZATION_MEMBER_ADDED = "iam.organization.member.added"
    ORGANIZATION_MEMBER_REMOVED = "iam.organization.member.removed"

    APPLICATION_CREATED = "iam.application.created"
    APPLICATION_REVOKED = "iam.application.revoked"

    SERVICE_ACCOUNT_REVOKED = "iam.service_account.revoked"
    SECURITY_ALERT = "iam.security.alert"


class BaseEventPayload(BaseModel):
    """Base model for minimal event payloads; rejects secret/credential fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _reject_sensitive_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            _assert_no_forbidden_keys(data)
        return data


def _assert_no_forbidden_keys(mapping: dict[str, Any], path: str = "") -> None:
    for key, value in mapping.items():
        key_lower = str(key).lower()
        current_path = f"{path}.{key}" if path else str(key)
        if key_lower in FORBIDDEN_PAYLOAD_KEYS:
            raise ValueError(f"Sensitive field '{current_path}' is forbidden in IAM event payloads")
        if isinstance(value, dict):
            _assert_no_forbidden_keys(value, current_path)


class UserCreatedPayload(BaseEventPayload):
    user_id: str
    keycloak_id: str | None = None
    username: str | None = None
    email_verified: bool = False
    status: str = "pending_verification"
    roles: list[str] = Field(default_factory=list)


class UserUpdatedPayload(BaseEventPayload):
    user_id: str
    changed_fields: list[str] = Field(default_factory=list)
    status: str | None = None


class UserVerifiedPayload(BaseEventPayload):
    user_id: str
    verification_channel: str  # e.g. "email", "phone", "mfa", "identity"
    verification_level: str


class UserSuspendedPayload(BaseEventPayload):
    user_id: str
    reason_code: str
    suspended_by: str | None = None
    expires_at: datetime | None = None


class UserReactivatedPayload(BaseEventPayload):
    user_id: str
    reactivated_by: str | None = None


class UserDeletedPayload(BaseEventPayload):
    user_id: str
    deletion_mode: str = "soft_delete"
    requested_by: str | None = None


class UserMergedPayload(BaseEventPayload):
    surviving_user_id: str
    merged_source_user_id: str
    merged_by: str | None = None


class RoleLifecyclePayload(BaseEventPayload):
    role_id: str
    role_name: str
    scope: str = "realm"  # "realm", "client", "organization"
    client_id: str | None = None
    permissions: list[str] = Field(default_factory=list)


class RoleMembershipPayload(BaseEventPayload):
    role_id: str
    role_name: str
    subject_id: str
    scope: str = "realm"
    client_id: str | None = None
    organization_id: str | None = None
    actor_id: str | None = None


class PermissionUpdatedPayload(BaseEventPayload):
    permission_key: str
    resource: str
    action: str
    affected_roles: list[str] = Field(default_factory=list)
    updated_by: str | None = None


class GroupMemberPayload(BaseEventPayload):
    group_id: str
    group_name: str
    user_id: str
    actor_id: str | None = None


class SessionRevokedPayload(BaseEventPayload):
    user_id: str
    session_id: str | None = None
    revoke_all: bool = False
    reason: str = "explicit_logout"
    revoked_by: str | None = None


class CredentialsChangedPayload(BaseEventPayload):
    user_id: str
    credential_type: str  # e.g. "password", "totp", "webauthn", "recovery_codes"
    action: str  # e.g. "added", "rotated", "removed"
    actor_id: str | None = None


class OrganizationLifecyclePayload(BaseEventPayload):
    organization_id: str
    slug: str
    name: str | None = None
    status: str = "active"
    actor_id: str | None = None


class OrganizationMemberPayload(BaseEventPayload):
    organization_id: str
    user_id: str
    roles: list[str] = Field(default_factory=list)
    actor_id: str | None = None


class ApplicationLifecyclePayload(BaseEventPayload):
    application_id: str
    client_id: str
    client_type: str = "confidential"
    actor_id: str | None = None


class ServiceAccountRevokedPayload(BaseEventPayload):
    service_account_id: str
    client_id: str
    reason: str = "revoked"
    revoked_by: str | None = None


class SecurityAlertPayload(BaseEventPayload):
    alert_id: str
    severity: str  # "low", "medium", "high", "critical"
    category: str  # e.g. "brute_force", "impossible_travel", "token_reuse"
    subject_id: str | None = None
    source_ip_hash: str | None = None
    details: dict[str, str] = Field(default_factory=dict)


EVENT_PAYLOAD_REGISTRY: dict[IamEventType, type[BaseEventPayload]] = {
    IamEventType.USER_CREATED: UserCreatedPayload,
    IamEventType.USER_UPDATED: UserUpdatedPayload,
    IamEventType.USER_VERIFIED: UserVerifiedPayload,
    IamEventType.USER_SUSPENDED: UserSuspendedPayload,
    IamEventType.USER_REACTIVATED: UserReactivatedPayload,
    IamEventType.USER_DELETED: UserDeletedPayload,
    IamEventType.USER_MERGED: UserMergedPayload,
    IamEventType.ROLE_CREATED: RoleLifecyclePayload,
    IamEventType.ROLE_UPDATED: RoleLifecyclePayload,
    IamEventType.ROLE_DELETED: RoleLifecyclePayload,
    IamEventType.ROLE_ASSIGNED: RoleMembershipPayload,
    IamEventType.ROLE_REVOKED: RoleMembershipPayload,
    IamEventType.PERMISSION_UPDATED: PermissionUpdatedPayload,
    IamEventType.GROUP_MEMBER_ADDED: GroupMemberPayload,
    IamEventType.GROUP_MEMBER_REMOVED: GroupMemberPayload,
    IamEventType.SESSION_REVOKED: SessionRevokedPayload,
    IamEventType.CREDENTIALS_CHANGED: CredentialsChangedPayload,
    IamEventType.ORGANIZATION_CREATED: OrganizationLifecyclePayload,
    IamEventType.ORGANIZATION_UPDATED: OrganizationLifecyclePayload,
    IamEventType.ORGANIZATION_SUSPENDED: OrganizationLifecyclePayload,
    IamEventType.ORGANIZATION_MEMBER_ADDED: OrganizationMemberPayload,
    IamEventType.ORGANIZATION_MEMBER_REMOVED: OrganizationMemberPayload,
    IamEventType.APPLICATION_CREATED: ApplicationLifecyclePayload,
    IamEventType.APPLICATION_REVOKED: ApplicationLifecyclePayload,
    IamEventType.SERVICE_ACCOUNT_REVOKED: ServiceAccountRevokedPayload,
    IamEventType.SECURITY_ALERT: SecurityAlertPayload,
}

PayloadT = TypeVar("PayloadT", bound=BaseEventPayload)


class EventEnvelope(BaseModel, Generic[PayloadT]):
    """Versioned IAM event envelope published to the iam.events topic exchange."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID = Field(default_factory=uuid4)
    event_type: IamEventType
    schema_version: str = Field(default="1.0", pattern=r"^\d+\.\d+$")
    aggregate_id: str = Field(min_length=1)
    aggregate_version: int = Field(ge=1)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    correlation_id: str = Field(min_length=1)
    causation_id: str | None = None
    producer: str = Field(min_length=1)
    payload: dict[str, Any] | SerializeAsAny[PayloadT]

    @model_validator(mode="after")
    def _validate_typed_payload(self) -> EventEnvelope[PayloadT]:
        expected_cls = EVENT_PAYLOAD_REGISTRY.get(self.event_type)
        if expected_cls is None:
            return self
        if isinstance(self.payload, expected_cls):
            return self
        if isinstance(self.payload, BaseModel):
            raw = self.payload.model_dump()
        else:
            raw = self.payload
        validated = expected_cls.model_validate(raw)
        object.__setattr__(self, "payload", validated)
        return self

    def routing_key(self) -> str:
        return self.event_type.value

    def to_json_bytes(self) -> bytes:
        return self.model_dump_json().encode("utf-8")


def build_event(
    *,
    event_type: IamEventType | str,
    aggregate_id: str,
    aggregate_version: int,
    correlation_id: str,
    producer: str,
    payload: BaseEventPayload | dict[str, Any],
    causation_id: str | None = None,
    schema_version: str = "1.0",
    event_id: UUID | None = None,
    timestamp: datetime | None = None,
) -> EventEnvelope[BaseEventPayload]:
    """Construct and validate a versioned EventEnvelope for the given event type."""
    resolved_type = IamEventType(event_type)
    return EventEnvelope[BaseEventPayload](
        event_id=event_id or uuid4(),
        event_type=resolved_type,
        schema_version=schema_version,
        aggregate_id=aggregate_id,
        aggregate_version=aggregate_version,
        timestamp=timestamp or datetime.now(UTC),
        correlation_id=correlation_id,
        causation_id=causation_id,
        producer=producer,
        payload=payload,
    )


def parse_event(raw: bytes | str | dict[str, Any]) -> EventEnvelope[BaseEventPayload]:
    """Deserialize and validate an EventEnvelope and its typed payload."""
    if isinstance(raw, bytes):
        return EventEnvelope[BaseEventPayload].model_validate_json(raw.decode("utf-8"))
    if isinstance(raw, str):
        return EventEnvelope[BaseEventPayload].model_validate_json(raw)
    return EventEnvelope[BaseEventPayload].model_validate(raw)
