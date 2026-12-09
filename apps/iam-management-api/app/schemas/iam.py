"""Pydantic v2 request and response schemas for IAM Management API."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ORMBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- Applications & Credentials ---

def _no_redirects(data: Any) -> Any:
    """Redirect sign-in is gone: refuse redirect URLs instead of silently dropping them."""
    if isinstance(data, dict) and any(data.get(k) for k in _REDIRECT_FIELDS):
        raise ValueError("Redirect URLs are not supported: apps sign in with their own forms")
    if isinstance(data, dict):
        data = {k: v for k, v in data.items() if k not in _REDIRECT_FIELDS}
    return data


_REDIRECT_FIELDS = ("allowed_redirect_uris", "logout_redirect_uris")


class ApplicationCreate(BaseModel):
    client_id: str = Field(min_length=2, max_length=128)
    name: str = Field(min_length=2, max_length=255)
    description: str | None = None
    client_type: Literal["public", "confidential"]
    auth_mode: Literal["shared_sso", "isolated_realm", "external_independent"] = "shared_sso"
    idp_realm: str | None = Field(
        default=None, min_length=2, max_length=64, pattern=r"^[a-z0-9][a-z0-9-_]*$"
    )
    provision_in_idp: bool = True
    # Browser origins of the app's own sign-in form (CORS on the token endpoint). No redirect URLs:
    # apps sign in with their own forms.
    allowed_origins: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    optional_scopes: list[str] = Field(default_factory=list)
    audiences: list[str] = Field(default_factory=list)
    branding: dict[str, Any] = Field(default_factory=dict)
    session_policy: dict[str, Any] = Field(default_factory=dict)
    auth_policy: dict[str, Any] = Field(default_factory=dict)
    credential_expires_at: datetime | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_redirects(cls, data: Any) -> Any:
        return _no_redirects(data)

    @model_validator(mode="after")
    def _validate_auth_isolation(self) -> ApplicationCreate:
        if self.auth_mode == "shared_sso":
            if self.idp_realm is None:
                self.idp_realm = "lokoon"
            elif self.idp_realm != "lokoon":
                raise ValueError("shared_sso applications must use the central 'lokoon' realm")
        elif self.auth_mode == "isolated_realm":
            if not self.idp_realm:
                slug = re.sub(r"[^a-z0-9-_]+", "-", self.client_id.lower()).strip("-_")
                self.idp_realm = f"app-{slug}"[:64].rstrip("-_")
            if self.idp_realm in {"lokoon", "master"}:
                raise ValueError(
                    "isolated_realm applications require a dedicated realm name other than 'lokoon' or 'master'"
                )
        else:  # external_independent
            if self.idp_realm is not None:
                raise ValueError("external_independent applications must not specify a idp_realm")
            self.provision_in_idp = False
        return self


class ApplicationUpdate(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def _reject_redirects(cls, data: Any) -> Any:
        return _no_redirects(data)

    version: int | None = None
    name: str | None = Field(default=None, min_length=2, max_length=255)
    description: str | None = None
    status: Literal["active", "suspended", "deleted"] | None = None
    auth_mode: Literal["shared_sso", "isolated_realm", "external_independent"] | None = None
    idp_realm: str | None = Field(
        default=None, min_length=2, max_length=64, pattern=r"^[a-z0-9][a-z0-9-_]*$"
    )
    allowed_origins: list[str] | None = None
    scopes: list[str] | None = None
    optional_scopes: list[str] | None = None
    audiences: list[str] | None = None
    branding: dict[str, Any] | None = None
    session_policy: dict[str, Any] | None = None
    auth_policy: dict[str, Any] | None = None
    credential_expires_at: datetime | None = None


class ApplicationResponse(ORMBase):
    id: uuid.UUID
    client_id: str
    name: str
    description: str | None
    client_type: str
    auth_mode: str
    idp_realm: str | None
    status: str
    allowed_origins: list[str]
    scopes: list[str]
    optional_scopes: list[str]
    audiences: list[str]
    branding: dict[str, Any]
    session_policy: dict[str, Any]
    auth_policy: dict[str, Any]
    credential_expires_at: datetime | None
    idp_client_uuid: str | None
    version: int
    created_at: datetime
    updated_at: datetime


class ApplicationOidcConfigResponse(BaseModel):
    application_id: uuid.UUID
    client_id: str
    client_type: str
    auth_mode: str
    sso_enabled: bool
    idp_realm: str | None
    issuer_url: str | None
    discovery_url: str | None
    jwks_url: str | None
    token_endpoint: str | None
    audiences: list[str]
    notes: str


class CredentialMetadataResponse(ORMBase):
    id: uuid.UUID
    subject_type: str
    application_id: uuid.UUID | None
    service_account_id: uuid.UUID | None
    key_id: str
    secret_prefix: str
    secret_fingerprint: str
    status: str
    rotation_number: int
    rotated_from_id: uuid.UUID | None
    issued_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class SecretRotationRequest(BaseModel):
    expires_in_days: int = Field(default=90, ge=1, le=365)


class SecretRotationResponse(BaseModel):
    credential_id: uuid.UUID
    client_id: str
    secret_prefix: str
    secret_fingerprint: str
    rotation_number: int
    expires_at: datetime | None
    client_secret: str
    notice: str = "Store this secret immediately; it will not be displayed or stored in plaintext."


# --- Roles & Permissions ---

class RoleCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    description: str | None = None
    scope_type: Literal["platform", "application", "organization"] = "platform"
    app_id: uuid.UUID | None = None
    organization_id: uuid.UUID | None = None
    parent_id: uuid.UUID | None = None
    is_composite: bool = False
    hierarchy_level: int = Field(default=10, ge=1, le=100)


class RoleUpdate(BaseModel):
    version: int | None = None
    description: str | None = None
    parent_id: uuid.UUID | None = None
    is_composite: bool | None = None
    hierarchy_level: int | None = Field(default=None, ge=1, le=100)


class RoleResponse(ORMBase):
    id: uuid.UUID
    name: str
    description: str | None
    scope_type: str
    app_id: uuid.UUID | None
    organization_id: uuid.UUID | None
    parent_id: uuid.UUID | None
    is_composite: bool
    hierarchy_level: int
    is_system: bool
    version: int
    created_at: datetime
    updated_at: datetime


class PermissionCreate(BaseModel):
    key: str = Field(min_length=3, max_length=192)
    category: str = Field(min_length=2, max_length=64)
    app_id: uuid.UUID | None = None
    resource: str = Field(min_length=1, max_length=96)
    action: str = Field(min_length=1, max_length=64)
    description: str | None = None
    dependencies: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)


class PermissionResponse(ORMBase):
    id: uuid.UUID
    key: str
    category: str
    app_id: uuid.UUID | None
    resource: str
    action: str
    description: str | None
    dependencies: list[str]
    conflicts: list[str]
    version: int
    created_at: datetime


class RolePermissionEntry(BaseModel):
    permission_key: str
    effect: Literal["allow", "deny"] = "allow"


class RolePermissionsSetRequest(BaseModel):
    permissions: list[RolePermissionEntry]


class ScopedAssignmentCreate(BaseModel):
    user_id: uuid.UUID
    role_id: uuid.UUID
    scope_type: Literal["platform", "application", "organization", "resource"] = "platform"
    scope_id: str | None = None
    expires_at: datetime | None = None
    reason: str | None = None


class ScopedAssignmentResponse(ORMBase):
    id: uuid.UUID
    user_id: uuid.UUID
    role_id: uuid.UUID
    scope_type: str
    scope_id: str | None
    expires_at: datetime | None
    granted_by: uuid.UUID
    reason: str | None
    revoked_at: datetime | None
    version: int
    created_at: datetime


class EffectivePermissionsResponse(BaseModel):
    user_id: uuid.UUID
    organization_id: uuid.UUID | None = None
    app_id: uuid.UUID | None = None
    roles: list[str]
    allowed_permissions: list[str]
    denied_permissions: list[str]
    effective_permissions: list[str]
    missing_dependencies: dict[str, list[str]]


# --- Access Policies & Simulation ---

class AccessPolicyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    description: str | None = None
    effect: Literal["allow", "deny"] = "allow"
    priority: int = Field(default=100, ge=1, le=10000)
    resource_pattern: str = Field(min_length=1, max_length=128)
    action_pattern: str = Field(min_length=1, max_length=64)
    user_attrs: dict[str, Any] = Field(default_factory=dict)
    org_attrs: dict[str, Any] = Field(default_factory=dict)
    resource_attrs: dict[str, Any] = Field(default_factory=dict)
    require_verified: bool = False
    min_auth_strength: str | None = None
    allowed_amr: list[str] = Field(default_factory=list)
    time_window: dict[str, Any] = Field(default_factory=dict)
    allowed_resource_states: list[str] = Field(default_factory=list)
    ownership_rule: Literal["owner_only", "delegated_or_owner", "org_member"] | None = None
    enabled: bool = True


class AccessPolicyUpdate(BaseModel):
    version: int | None = None
    description: str | None = None
    effect: Literal["allow", "deny"] | None = None
    priority: int | None = Field(default=None, ge=1, le=10000)
    resource_pattern: str | None = None
    action_pattern: str | None = None
    user_attrs: dict[str, Any] | None = None
    org_attrs: dict[str, Any] | None = None
    resource_attrs: dict[str, Any] | None = None
    require_verified: bool | None = None
    min_auth_strength: str | None = None
    allowed_amr: list[str] | None = None
    time_window: dict[str, Any] | None = None
    allowed_resource_states: list[str] | None = None
    ownership_rule: Literal["owner_only", "delegated_or_owner", "org_member"] | None = None
    enabled: bool | None = None


class AccessPolicyResponse(ORMBase):
    id: uuid.UUID
    name: str
    description: str | None
    effect: str
    priority: int
    resource_pattern: str
    action_pattern: str
    user_attrs: dict[str, Any]
    org_attrs: dict[str, Any]
    resource_attrs: dict[str, Any]
    require_verified: bool
    min_auth_strength: str | None
    allowed_amr: list[str]
    time_window: dict[str, Any]
    allowed_resource_states: list[str]
    ownership_rule: str | None
    enabled: bool
    version: int
    created_at: datetime
    updated_at: datetime


class PolicySimulationRequest(BaseModel):
    user_id: uuid.UUID | None = None
    user_roles: list[str] = Field(default_factory=list)
    user_attrs: dict[str, Any] = Field(default_factory=dict)
    org_id: uuid.UUID | None = None
    org_attrs: dict[str, Any] = Field(default_factory=dict)
    app_id: uuid.UUID | None = None
    resource: str = Field(min_length=1)
    resource_id: str | None = None
    resource_state: str | None = None
    resource_attrs: dict[str, Any] = Field(default_factory=dict)
    owner_id: str | None = None
    delegated_to: list[str] = Field(default_factory=list)
    action: str = Field(min_length=1)
    verified: bool = False
    amr: list[str] = Field(default_factory=list)
    acr: str | None = None
    auth_time: int | float | None = None
    evaluation_time: datetime | None = None
    include_db_rbac: bool = True


class PolicySimulationResponse(BaseModel):
    allowed: bool
    decision: str
    matched_allow_policies: list[str]
    matched_deny_policies: list[str]
    reasons: list[str]
    effective_permissions: list[str]


# --- Access Requests (JIT / Approval) ---

class AccessRequestCreate(BaseModel):
    target_user_id: uuid.UUID
    role_id: uuid.UUID
    scope_type: Literal["platform", "application", "organization", "resource"] = "platform"
    scope_id: str | None = None
    justification: str = Field(min_length=5, max_length=2000)
    duration_minutes: int = Field(default=60, ge=1, le=43200)


class AccessRequestDecision(BaseModel):
    decision: Literal["approved", "rejected"]
    reason: str | None = None


class AccessRequestResponse(ORMBase):
    id: uuid.UUID
    requester_id: uuid.UUID
    target_user_id: uuid.UUID
    role_id: uuid.UUID
    scope_type: str
    scope_id: str | None
    justification: str
    duration_minutes: int
    status: str
    approver_id: uuid.UUID | None
    decision_reason: str | None
    decided_at: datetime | None
    expires_at: datetime | None
    version: int
    created_at: datetime


# --- Organizations ---

class OrganizationCreate(BaseModel):
    slug: str = Field(min_length=2, max_length=128, pattern=r"^[a-z0-9-]+$")
    name: str = Field(min_length=2, max_length=255)
    display_name: str | None = None
    domain: str | None = None
    settings: dict[str, Any] = Field(default_factory=dict)


class OrganizationUpdate(BaseModel):
    version: int | None = None
    name: str | None = Field(default=None, min_length=2, max_length=255)
    display_name: str | None = None
    status: Literal["active", "suspended", "deleted"] | None = None
    domain: str | None = None
    domain_verified: bool | None = None
    settings: dict[str, Any] | None = None


class OrganizationResponse(ORMBase):
    id: uuid.UUID
    slug: str
    name: str
    display_name: str | None
    status: str
    domain: str | None
    domain_verified: bool
    settings: dict[str, Any]
    version: int
    created_at: datetime
    updated_at: datetime


class OrganizationMemberUpsert(BaseModel):
    user_id: uuid.UUID
    roles: list[str] = Field(default_factory=lambda: ["organization.member"])
    status: Literal["active", "suspended", "removed"] = "active"


class OrganizationMemberResponse(ORMBase):
    id: uuid.UUID
    organization_id: uuid.UUID
    user_id: uuid.UUID
    status: str
    roles: list[str]
    joined_at: datetime
    version: int


class OrganizationInvitationCreate(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    roles: list[str] = Field(default_factory=lambda: ["organization.member"])
    expires_in_hours: int = Field(default=72, ge=1, le=720)


class OrganizationInvitationResponse(ORMBase):
    id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    roles: list[str]
    status: str
    expires_at: datetime
    revoked_at: datetime | None
    accepted_at: datetime | None
    created_at: datetime


class OrganizationInvitationCreatedResponse(OrganizationInvitationResponse):
    invitation_token: str


class OrganizationSecurityPolicyUpsert(BaseModel):
    mfa_required: bool = False
    allowed_auth_methods: list[str] = Field(default_factory=lambda: ["password", "totp", "webauthn"])
    session_idle_timeout_seconds: int = Field(default=1800, ge=60, le=86400)
    session_max_lifespan_seconds: int = Field(default=28800, ge=300, le=604800)
    ip_allowlist: list[str] = Field(default_factory=list)
    require_verified_email: bool = True
    step_up_max_age_seconds: int = Field(default=300, ge=30, le=3600)


class OrganizationSecurityPolicyResponse(ORMBase):
    id: uuid.UUID
    organization_id: uuid.UUID
    mfa_required: bool
    allowed_auth_methods: list[str]
    session_idle_timeout_seconds: int
    session_max_lifespan_seconds: int
    ip_allowlist: list[str]
    require_verified_email: bool
    step_up_max_age_seconds: int
    version: int
    updated_at: datetime


class OrganizationIdPUpsert(BaseModel):
    alias: str = Field(min_length=2, max_length=128)
    provider_type: Literal["oidc", "saml", "google", "microsoft", "apple", "github"]
    display_name: str = Field(min_length=2, max_length=255)
    enabled: bool = False
    config: dict[str, Any] = Field(default_factory=dict)
    enforce_sso: bool = False


class OrganizationIdPResponse(ORMBase):
    id: uuid.UUID
    organization_id: uuid.UUID
    alias: str
    provider_type: str
    display_name: str
    enabled: bool
    config: dict[str, Any]
    enforce_sso: bool
    version: int
    updated_at: datetime


# --- Groups ---

class GroupCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    description: str | None = None
    organization_id: uuid.UUID | None = None
    parent_group_id: uuid.UUID | None = None


class GroupUpdate(BaseModel):
    version: int | None = None
    name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = None
    parent_group_id: uuid.UUID | None = None


class GroupResponse(ORMBase):
    id: uuid.UUID
    name: str
    description: str | None
    organization_id: uuid.UUID | None
    parent_group_id: uuid.UUID | None
    idp_group_id: str | None
    version: int
    created_at: datetime
    updated_at: datetime


class GroupMemberAdd(BaseModel):
    user_id: uuid.UUID


class GroupRoleAssign(BaseModel):
    role_id: uuid.UUID
    scope_type: Literal["platform", "application", "organization"] = "platform"
    scope_id: str | None = None


# --- Service Accounts ---

class ServiceAccountCreate(BaseModel):
    application_id: uuid.UUID
    client_id: str = Field(min_length=2, max_length=128)
    name: str = Field(min_length=2, max_length=255)
    description: str | None = None
    organization_id: uuid.UUID | None = None
    allowed_scopes: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)


class ServiceAccountRevokeRequest(BaseModel):
    reason: str = Field(default="revoked_by_admin", min_length=3, max_length=500)


class ServiceAccountResponse(ORMBase):
    id: uuid.UUID
    application_id: uuid.UUID
    client_id: str
    name: str
    description: str | None
    organization_id: uuid.UUID | None
    status: str
    idp_service_account_user_id: str | None
    allowed_scopes: list[str]
    roles: list[str]
    revoked_at: datetime | None
    revocation_reason: str | None
    version: int
    created_at: datetime


# --- Users & auth-service Admin ---

class IdpUserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=128)
    email: str = Field(min_length=3, max_length=320)
    first_name: str | None = None
    last_name: str | None = None
    enabled: bool = True
    email_verified: bool = False
    global_user_id: uuid.UUID | None = None


class IdpUserUpdate(BaseModel):
    email: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    email_verified: bool | None = None


class UserSuspendRequest(BaseModel):
    reason_code: str = Field(default="admin_suspended", min_length=2, max_length=128)


class BulkUserActionRequest(BaseModel):
    user_ids: list[str] = Field(min_length=1, max_length=100)
    action: Literal["activate", "suspend", "revoke_sessions"]
    reason_code: str = "bulk_admin_action"


class MfaActionRequest(BaseModel):
    actions: list[Literal["CONFIGURE_TOTP", "webauthn-register", "UPDATE_PASSWORD", "VERIFY_EMAIL"]]


# --- Migrations & Privacy Requests ---

class MigrationMappingCreate(BaseModel):
    source_system: Literal["places_staff", "places_visitor", "events"]
    source_user_id: str = Field(min_length=1, max_length=128)
    global_user_id: uuid.UUID
    idp_user_id: uuid.UUID | None = None
    email: str | None = None
    verification_status: Literal["unverified", "email_verified", "identity_verified"] = "unverified"
    migration_state: Literal["pending", "mapped", "synced", "conflict", "failed", "completed"] = "mapped"
    subject_hash: str | None = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class MigrationMappingResponse(ORMBase):
    id: uuid.UUID
    source_system: str
    source_user_id: str
    global_user_id: uuid.UUID
    idp_user_id: uuid.UUID | None
    email: str | None
    verification_status: str
    migration_state: str
    subject_hash: str | None
    metadata_json: dict[str, Any]
    migrated_at: datetime | None
    version: int
    created_at: datetime


class PrivacyRequestCreate(BaseModel):
    user_id: uuid.UUID
    request_type: Literal["export", "delete", "anonymize"]
    reason: str | None = None


class PrivacyRequestDecision(BaseModel):
    status: Literal["in_progress", "completed", "rejected", "failed"]
    export_location: str | None = None


class PrivacyRequestResponse(ORMBase):
    id: uuid.UUID
    user_id: uuid.UUID
    request_type: str
    status: str
    requested_by: uuid.UUID
    approved_by: uuid.UUID | None
    reason: str | None
    export_location: str | None
    completed_at: datetime | None
    version: int
    created_at: datetime


class ReconcileRequest(BaseModel):
    dry_run: bool = False
