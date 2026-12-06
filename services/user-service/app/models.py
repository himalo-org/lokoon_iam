"""SQLAlchemy 2.0 ORM models for Lokoon User Service."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base

JSON_VARIANT = JSON().with_variant(JSONB(), "postgresql")

VALID_USER_STATUSES = (
    "active",
    "suspended",
    "disabled",
    "deleted",
    "pending_verification",
    "locked",
    "deactivated",
    "merged",
)


def utc_now() -> datetime:
    return datetime.now(UTC)


class UserProfileModel(Base):
    """Authoritative global user profile record (never stores passwords or auth secrets)."""

    __tablename__ = "user_profiles"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'suspended', 'disabled', 'deleted', "
            "'pending_verification', 'locked', 'deactivated', 'merged')",
            name="ck_user_profiles_status",
        ),
        Index("ix_user_profiles_status", "status"),
        Index("ix_user_profiles_primary_org", "primary_organization_id"),
    )

    global_user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    keycloak_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), unique=True, nullable=True, index=True
    )
    username: Mapped[str | None] = mapped_column(String(150), unique=True, nullable=True)
    full_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    display_name: Mapped[str | None] = mapped_column(String(150), nullable=True)
    bio: Mapped[str | None] = mapped_column(Text, nullable=True)
    email: Mapped[str | None] = mapped_column(String(320), unique=True, nullable=True, index=True)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    phone_number: Mapped[str | None] = mapped_column(String(32), nullable=True)
    phone_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    avatar_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    cover_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    preferred_language: Mapped[str] = mapped_column(String(32), default="en", nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    country_code: Mapped[str | None] = mapped_column(String(8), nullable=True)
    city: Mapped[str | None] = mapped_column(String(120), nullable=True)
    website_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    account_status_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verified_factors: Mapped[list[str]] = mapped_column(JSON_VARIANT, default=list, nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    realm_roles: Mapped[list[str]] = mapped_column(JSON_VARIANT, default=list, nullable=False)
    primary_organization_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSON_VARIANT, default=list, nullable=False)
    preferences: Mapped[dict[str, Any]] = mapped_column(JSON_VARIANT, default=dict, nullable=False)
    notification_preferences: Mapped[dict[str, Any]] = mapped_column(
        JSON_VARIANT, default=dict, nullable=False
    )
    privacy_preferences: Mapped[dict[str, Any]] = mapped_column(
        JSON_VARIANT, default=dict, nullable=False
    )
    custom_attributes: Mapped[dict[str, Any]] = mapped_column(
        JSON_VARIANT, default=dict, nullable=False
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    profile_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    last_iam_event_version: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    deletion_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    anonymized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    external_identities: Mapped[list[ExternalIdentityMappingModel]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )
    consents: Mapped[list[UserConsentModel]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class ExternalIdentityMappingModel(Base):
    """Links global_user_id to social IdPs or legacy product user IDs."""

    __tablename__ = "external_identity_mappings"
    __table_args__ = (
        UniqueConstraint("provider", "provider_subject", name="uq_ext_identity_provider_subject"),
        Index("ix_ext_identity_user_id", "user_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_profiles.global_user_id", ondelete="CASCADE"),
        nullable=False,
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    user: Mapped[UserProfileModel] = relationship(back_populates="external_identities")


class UserOrganizationMembershipProjectionModel(Base):
    """Local async projection of organization memberships replicated from iam.events."""

    __tablename__ = "user_organization_memberships_projection"
    __table_args__ = (
        UniqueConstraint("user_id", "organization_id", name="uq_user_org_membership_proj"),
        Index("ix_user_org_proj_user_id", "user_id"),
        Index("ix_user_org_proj_org_id", "organization_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    organization_slug: Mapped[str] = mapped_column(String(150), default="", nullable=False)
    organization_name: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    primary_role: Mapped[str] = mapped_column(String(100), default="member", nullable=False)
    roles: Mapped[list[str]] = mapped_column(JSON_VARIANT, default=list, nullable=False)
    permissions: Mapped[list[str]] = mapped_column(JSON_VARIANT, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    joined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_event_version: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )


class UserPermissionsProjectionModel(Base):
    """Local async projection of effective roles and permissions replicated from iam.events."""

    __tablename__ = "user_permissions_projection"
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "organization_key",
            "service_scope",
            name="uq_user_perm_proj_scope",
        ),
        Index("ix_user_perm_proj_user_id", "user_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    organization_key: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    service_scope: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    realm_roles: Mapped[list[str]] = mapped_column(JSON_VARIANT, default=list, nullable=False)
    client_roles: Mapped[list[str]] = mapped_column(JSON_VARIANT, default=list, nullable=False)
    organization_roles: Mapped[list[str]] = mapped_column(
        JSON_VARIANT, default=list, nullable=False
    )
    effective_permissions: Mapped[list[str]] = mapped_column(
        JSON_VARIANT, default=list, nullable=False
    )
    last_event_version: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )


class UserConsentModel(Base):
    """Immutable-history privacy and consent records with version and timestamp."""

    __tablename__ = "user_consents"
    __table_args__ = (
        Index("ix_user_consents_user_type", "user_id", "consent_type"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_profiles.global_user_id", ondelete="CASCADE"),
        nullable=False,
    )
    consent_type: Mapped[str] = mapped_column(String(100), nullable=False)
    consent_version: Mapped[str] = mapped_column(String(50), nullable=False)
    granted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ip_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="api", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    user: Mapped[UserProfileModel] = relationship(back_populates="consents")


class OutboxEventModel(Base):
    """Transactional outbox table for reliable IAM domain event publishing."""

    __tablename__ = "outbox_events"
    __table_args__ = (
        Index("ix_outbox_status_next_attempt", "status", "next_attempt_at"),
        Index("ix_outbox_aggregate", "aggregate_type", "aggregate_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    event_type: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    aggregate_type: Mapped[str] = mapped_column(String(64), default="user", nullable=False)
    aggregate_id: Mapped[str] = mapped_column(String(128), nullable=False)
    aggregate_version: Mapped[int] = mapped_column(BigInteger, nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    causation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON_VARIANT, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class ProcessedEventModel(Base):
    """Idempotent inbox table deduplicating consumed IAM events by event_id."""

    __tablename__ = "processed_events"
    __table_args__ = (
        Index("ix_processed_events_aggregate", "aggregate_id", "event_type"),
    )

    event_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(120), nullable=False)
    aggregate_id: Mapped[str] = mapped_column(String(128), nullable=False)
    aggregate_version: Mapped[int] = mapped_column(BigInteger, nullable=False)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
