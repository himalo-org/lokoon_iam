"""Typed domain models for legacy Events/Places exports and migration planning."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


class SourceSystem(StrEnum):
    EVENTS = "events"
    PLACES_STAFF = "places_staff"
    PLACES_VISITOR = "places_visitor"


class CredentialStrategy(StrEnum):
    ARGON2ID_DIRECT_OR_FIRST_LOGIN = "argon2id_direct_or_first_login"
    FEDERATED_OR_RESET_FALLBACK = "federated_or_reset_fallback"
    OTP_OR_FEDERATED_PASSWORDLESS = "otp_or_federated_passwordless"
    RESET_REQUIRED = "reset_required"


class EventsUserRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    email: str
    password_hash: str
    full_name: str
    phone: str | None = None
    avatar_object_key: str | None = None
    bio: str | None = None
    role: str = "ATTENDEE"
    staff_role: str | None = None
    onboarded: bool = False
    email_notifications: bool = False
    terms_version: str | None = None
    terms_accepted_at: datetime | None = None
    email_verified_at: datetime | None = None
    deletion_scheduled_at: datetime | None = None
    google_sub: str | None = None
    password_usable: bool = True
    created_at: datetime | None = None


class EventsOrganizerProfileRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    user_id: UUID
    display_name: str
    bio: str | None = None
    website: str | None = None
    contact_email: str | None = None
    contact_phone: str | None = None
    address: str | None = None
    languages: str | None = None
    verified: bool = False
    verified_as: str | None = None


class EventsTeamMemberRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    organizer_id: UUID
    organizer_name: str = ""
    user_id: UUID
    user_name: str = ""
    user_email: str = ""
    role: str  # MANAGER | FINANCE | CHECKIN
    all_events: bool = True
    status: str = "ACTIVE"  # INVITED | ACTIVE


class PlacesOrganizationRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str  # e.g. "org:kathmandu-heritage" or slug
    name: str
    org_kind: str | None = None
    version: int = 1


class PlacesStaffRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str  # usr_<uuidv7>
    version: int = 1
    email: str | None = None
    email_encrypted: str | None = None
    email_hash: str | None = None
    verified_email: bool = False
    full_name: str | None = None
    org_id: str
    roles: list[str] = Field(default_factory=list)
    enabled: bool = True
    recovering: bool = False
    password_hash: str | None = None
    totp_enrolled: bool = False
    passkey_enrolled: bool = False
    assignments: list[dict[str, Any]] = Field(default_factory=list)


class PlacesVisitorRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str  # vis_<uuidv7>
    created_at: datetime | None = None


class PlacesVisitorIdentityRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    provider: str  # email | google | apple
    subject_hash: str
    visitor_id: str
    # Optional in controlled exports or resolved via HMAC-SHA256 verification
    verified_email: str | None = None
    provider_subject: str | None = None
    email_verified: bool = True


class PlacesVisitorSaveRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    visitor_id: str
    public_id: str  # plc_<uuidv7>
    saved_at: datetime | None = None


class RewardsPlayerRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    visitor_id: str
    erased_at: datetime | None = None


class RewardsStampRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    visitor_id: str
    public_id: str
    stop: int = -1
    type_key: str
    emerging: bool = False
    stops_total: int = 0


class DomainIntegritySummary(BaseModel):
    """Counts of domain records whose IDs/FKs remain untouched during IAM migration."""

    events_count: int = 0
    registrations_count: int = 0
    places_count: int = 0
    visitor_saves_count: int = 0
    rewards_players_count: int = 0
    rewards_stamps_count: int = 0


class LegacyDataset(BaseModel):
    """Unified snapshot extracted from D:\\lokoon_events and D:\\lokoon_places."""

    events_users: list[EventsUserRecord] = Field(default_factory=list)
    events_organizers: list[EventsOrganizerProfileRecord] = Field(default_factory=list)
    events_team_members: list[EventsTeamMemberRecord] = Field(default_factory=list)
    places_organizations: list[PlacesOrganizationRecord] = Field(default_factory=list)
    places_staff: list[PlacesStaffRecord] = Field(default_factory=list)
    places_visitors: list[PlacesVisitorRecord] = Field(default_factory=list)
    places_visitor_identities: list[PlacesVisitorIdentityRecord] = Field(default_factory=list)
    places_visitor_saves: list[PlacesVisitorSaveRecord] = Field(default_factory=list)
    rewards_players: list[RewardsPlayerRecord] = Field(default_factory=list)
    rewards_stamps: list[RewardsStampRecord] = Field(default_factory=list)
    domain_integrity: DomainIntegritySummary = Field(default_factory=DomainIntegritySummary)


class SourceAccountLink(BaseModel):
    source_system: SourceSystem
    source_user_id: str
    email: str | None = None
    verified_email: bool = False
    verification_status: str = "unverified"
    subject_hash: str | None = None
    federated_identities: list[dict[str, str]] = Field(default_factory=list)
    legacy_roles: list[str] = Field(default_factory=list)
    legacy_org_id: str | None = None
    credential_strategy: CredentialStrategy = CredentialStrategy.RESET_REQUIRED
    has_argon2id_hash: bool = False
    argon2id_phc: str | None = Field(default=None, repr=False)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PlannedOrganization(BaseModel):
    slug: str
    name: str
    source_system: SourceSystem
    source_id: str
    org_kind: str | None = None


class PlannedOrgMembership(BaseModel):
    org_slug: str
    roles: list[str] = Field(default_factory=list)


class PlannedUserMigration(BaseModel):
    global_user_id: UUID
    username: str
    email: str | None = None
    email_verified: bool = False
    full_name: str | None = None
    phone_number: str | None = None
    bio: str | None = None
    preferred_language: str = "en"
    status: str = "active"
    realm_roles: list[str] = Field(default_factory=list)
    client_roles: dict[str, list[str]] = Field(default_factory=dict)
    org_memberships: list[PlannedOrgMembership] = Field(default_factory=list)
    credential_strategy: CredentialStrategy = CredentialStrategy.RESET_REQUIRED
    required_actions: list[str] = Field(default_factory=list)
    argon2id_phc: str | None = Field(default=None, repr=False)
    federated_identities: list[dict[str, str]] = Field(default_factory=list)
    source_links: list[SourceAccountLink] = Field(default_factory=list)
    linked_across_products: bool = False
    requires_mfa_enrollment: bool = False


class ConflictRecord(BaseModel):
    conflict_id: str
    reason: str
    email: str | None = None
    subject_hash: str | None = None
    involved_accounts: list[SourceAccountLink] = Field(default_factory=list)
    resolution_required: bool = True
    recommended_action: str = (
        "Require verified email ownership challenge (OTP/OIDC re-auth) before linking."
    )


class MigrationReport(BaseModel):
    generated_at: datetime = Field(default_factory=utc_now)
    dry_run: bool = True
    total_source_accounts: int = 0
    planned_unified_users: int = 0
    verified_cross_product_links: int = 0
    conflict_count: int = 0
    organizations_to_create: int = 0
    argon2id_accounts: int = 0
    reset_fallback_accounts: int = 0
    passwordless_visitor_accounts: int = 0
    domain_integrity: DomainIntegritySummary = Field(default_factory=DomainIntegritySummary)
    conflicts: list[ConflictRecord] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class MigrationPlan(BaseModel):
    organizations: list[PlannedOrganization] = Field(default_factory=list)
    users: list[PlannedUserMigration] = Field(default_factory=list)
    conflicts: list[ConflictRecord] = Field(default_factory=list)
    report: MigrationReport


class MigrationExecutionResult(BaseModel):
    batch_id: str
    dry_run: bool
    users_created: int = 0
    users_updated_or_skipped: int = 0
    mappings_created: int = 0
    mappings_skipped: int = 0
    conflicts_recorded: int = 0
    organizations_upserted: int = 0
    memberships_upserted: int = 0
    role_assignments_upserted: int = 0
    keycloak_users_created: int = 0
    keycloak_users_reused: int = 0
    domain_integrity: DomainIntegritySummary = Field(default_factory=DomainIntegritySummary)
    errors: list[str] = Field(default_factory=list)


class ReconciliationReport(BaseModel):
    checked_at: datetime = Field(default_factory=utc_now)
    total_mappings: int = 0
    completed_mappings: int = 0
    conflict_mappings: int = 0
    missing_user_profiles: int = 0
    missing_keycloak_users: int = 0
    resolved_conflicts: int = 0
    rejected_resolutions: int = 0
    details: list[str] = Field(default_factory=list)


class RollbackResult(BaseModel):
    batch_id: str
    mappings_deleted: int = 0
    user_profiles_deleted: int = 0
    external_identities_deleted: int = 0
    memberships_deleted: int = 0
    organizations_deleted: int = 0
    role_assignments_deleted: int = 0
    keycloak_users_deleted: int = 0
    legacy_domain_data_untouched: bool = True
