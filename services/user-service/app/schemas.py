"""Pydantic v2 request and response schemas for Lokoon User Service REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security import assert_no_secret_keys

AllowedStatus = Literal[
    "active",
    "suspended",
    "disabled",
    "deleted",
    "pending_verification",
    "locked",
    "deactivated",
    "merged",
]


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    global_user_id: UUID | None = None
    keycloak_user_id: UUID | None = None
    username: str | None = Field(default=None, min_length=2, max_length=150)
    full_name: str | None = Field(default=None, max_length=255)
    first_name: str | None = Field(default=None, max_length=120)
    last_name: str | None = Field(default=None, max_length=120)
    display_name: str | None = Field(default=None, max_length=150)
    bio: str | None = Field(default=None, max_length=2000)
    email: str | None = Field(default=None, max_length=320)
    email_verified: bool = False
    phone_number: str | None = Field(default=None, max_length=32)
    phone_verified: bool = False
    avatar_url: str | None = Field(default=None, max_length=1024)
    cover_url: str | None = Field(default=None, max_length=1024)
    preferred_language: str = Field(default="en", max_length=32)
    timezone: str = Field(default="UTC", max_length=64)
    country_code: str | None = Field(default=None, max_length=8)
    city: str | None = Field(default=None, max_length=120)
    website_url: str | None = Field(default=None, max_length=1024)
    status: AllowedStatus = "active"
    tags: list[str] = Field(default_factory=list, max_length=50)
    preferences: dict[str, Any] = Field(default_factory=dict)
    notification_preferences: dict[str, Any] = Field(default_factory=dict)
    privacy_preferences: dict[str, Any] = Field(default_factory=dict)
    custom_attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator(
        "preferences",
        "notification_preferences",
        "privacy_preferences",
        "custom_attributes",
    )
    @classmethod
    def _reject_secret_keys(cls, v: dict[str, Any]) -> dict[str, Any]:
        assert_no_secret_keys(v)
        return v


class UserProfileUpdateRequest(BaseModel):
    """Profile update request requiring optimistic concurrency version."""

    model_config = ConfigDict(extra="forbid")

    profile_version: int = Field(ge=1)
    username: str | None = Field(default=None, min_length=2, max_length=150)
    full_name: str | None = Field(default=None, max_length=255)
    first_name: str | None = Field(default=None, max_length=120)
    last_name: str | None = Field(default=None, max_length=120)
    display_name: str | None = Field(default=None, max_length=150)
    bio: str | None = Field(default=None, max_length=2000)
    phone_number: str | None = Field(default=None, max_length=32)
    avatar_url: str | None = Field(default=None, max_length=1024)
    cover_url: str | None = Field(default=None, max_length=1024)
    preferred_language: str | None = Field(default=None, max_length=32)
    timezone: str | None = Field(default=None, max_length=64)
    country_code: str | None = Field(default=None, max_length=8)
    city: str | None = Field(default=None, max_length=120)
    website_url: str | None = Field(default=None, max_length=1024)
    tags: list[str] | None = Field(default=None, max_length=50)
    custom_attributes: dict[str, Any] | None = None

    @field_validator("custom_attributes")
    @classmethod
    def _reject_secret_keys(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is not None:
            assert_no_secret_keys(v)
        return v


class UserPreferencesResponse(BaseModel):
    global_user_id: UUID
    profile_version: int
    preferred_language: str
    timezone: str
    preferences: dict[str, Any]
    notification_preferences: dict[str, Any]
    privacy_preferences: dict[str, Any]
    updated_at: datetime


class UserPreferencesUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_version: int = Field(ge=1)
    preferred_language: str | None = Field(default=None, max_length=32)
    timezone: str | None = Field(default=None, max_length=64)
    preferences: dict[str, Any] | None = None
    notification_preferences: dict[str, Any] | None = None
    privacy_preferences: dict[str, Any] | None = None

    @field_validator("preferences", "notification_preferences", "privacy_preferences")
    @classmethod
    def _reject_secret_keys(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is not None:
            assert_no_secret_keys(v)
        return v


class UserProfileResponse(BaseModel):
    """PII-minimizable user profile representation."""

    global_user_id: UUID
    keycloak_user_id: UUID | None = None
    username: str | None = None
    display_name: str | None = None
    avatar_url: str | None = None
    status: str
    primary_organization_id: UUID | None = None
    realm_roles: list[str] = Field(default_factory=list)
    profile_version: int

    # Profile tier fields
    full_name: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    bio: str | None = None
    cover_url: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    preferred_language: str | None = None
    timezone: str | None = None
    country_code: str | None = None
    city: str | None = None
    website_url: str | None = None
    mfa_enabled: bool | None = None
    tags: list[str] | None = None
    preferences: dict[str, Any] | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    last_login_at: datetime | None = None

    # Full tier fields
    phone_number: str | None = None
    phone_verified: bool | None = None
    account_status_reason: str | None = None
    verified_factors: list[str] | None = None
    verified_at: datetime | None = None
    notification_preferences: dict[str, Any] | None = None
    privacy_preferences: dict[str, Any] | None = None
    custom_attributes: dict[str, Any] | None = None
    deleted_at: datetime | None = None


class UserSearchResponse(BaseModel):
    items: list[UserProfileResponse]
    total: int
    page: int
    page_size: int


class ConsentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consent_type: str = Field(min_length=2, max_length=100)
    consent_version: str = Field(min_length=1, max_length=50)
    granted: bool
    source: str = Field(default="api", max_length=64)


class ConsentRecordResponse(BaseModel):
    id: UUID
    user_id: UUID
    consent_type: str
    consent_version: str
    granted: bool
    granted_at: datetime
    revoked_at: datetime | None = None
    source: str
    created_at: datetime


class DeleteRequestPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_version: int | None = Field(default=None, ge=1)
    reason: str | None = Field(default=None, max_length=500)
    deletion_mode: Literal["anonymized", "soft_delete"] = "anonymized"


class DeleteRequestResponse(BaseModel):
    global_user_id: UUID
    status: str
    deletion_mode: str
    deletion_requested_at: datetime
    deleted_at: datetime
    anonymized_at: datetime | None = None
    profile_version: int


class ExternalIdentityExport(BaseModel):
    provider: str
    provider_subject: str
    linked_at: datetime
    verified: bool


class OrganizationMembershipExport(BaseModel):
    organization_id: UUID
    organization_slug: str
    organization_name: str
    primary_role: str
    roles: list[str]
    permissions: list[str]
    status: str
    joined_at: datetime | None = None


class PermissionsExport(BaseModel):
    organization_id: UUID | None = None
    service_scope: str
    realm_roles: list[str]
    client_roles: list[str]
    organization_roles: list[str]
    effective_permissions: list[str]


class PersonalDataExportResponse(BaseModel):
    exported_at: datetime
    export_version: str = "1.0"
    profile: UserProfileResponse
    external_identities: list[ExternalIdentityExport]
    consents: list[ConsentRecordResponse]
    organization_memberships: list[OrganizationMembershipExport]
    permissions: list[PermissionsExport]
