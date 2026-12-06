"""Source adapters for reading legacy Lokoon Events and Lokoon Places schemas."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Protocol

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from migrations.models import (
    DomainIntegritySummary,
    EventsOrganizerProfileRecord,
    EventsTeamMemberRecord,
    EventsUserRecord,
    LegacyDataset,
    PlacesOrganizationRecord,
    PlacesStaffRecord,
    PlacesVisitorIdentityRecord,
    PlacesVisitorRecord,
    PlacesVisitorSaveRecord,
    RewardsPlayerRecord,
    RewardsStampRecord,
)


def compute_places_visitor_subject_hash(email: str, hmac_key: bytes) -> str:
    """Compute Lokoon Places visitor HMAC-SHA256 email subject_hash."""
    normalized = email.strip().casefold().encode("utf-8")
    return hmac.new(hmac_key, normalized, hashlib.sha256).hexdigest()


class LegacyDataSource(Protocol):
    """Protocol implemented by JSON export and live PostgreSQL legacy adapters."""

    async def load(self) -> LegacyDataset: ...


class JsonExportSourceAdapter:
    """Loads a LegacyDataset from a JSON file or an in-memory dict."""

    def __init__(self, source: Path | str | dict[str, Any]) -> None:
        self.source = source

    async def load(self) -> LegacyDataset:
        if isinstance(self.source, dict):
            return LegacyDataset.model_validate(self.source)
        path = Path(self.source)
        raw = json.loads(path.read_text(encoding="utf-8"))
        return LegacyDataset.model_validate(raw)


class PostgresSourceAdapter:
    """Reads directly from live Lokoon Events, Lokoon Places IAM, and Lokoon Rewards Postgres DBs."""

    def __init__(
        self,
        *,
        events_db_url: str | None = None,
        places_iam_db_url: str | None = None,
        rewards_db_url: str | None = None,
        places_fernet_key: bytes | None = None,
    ) -> None:
        self.events_db_url = events_db_url
        self.places_iam_db_url = places_iam_db_url
        self.rewards_db_url = rewards_db_url
        self._fernet = Fernet(places_fernet_key) if places_fernet_key else None

    def _decrypt_email(self, ciphertext: str | None) -> str | None:
        if not ciphertext or self._fernet is None:
            return None
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except (InvalidToken, ValueError):
            return None

    async def load(self) -> LegacyDataset:
        events_users: list[EventsUserRecord] = []
        events_organizers: list[EventsOrganizerProfileRecord] = []
        events_team_members: list[EventsTeamMemberRecord] = []
        places_organizations: list[PlacesOrganizationRecord] = []
        places_staff: list[PlacesStaffRecord] = []
        places_visitors: list[PlacesVisitorRecord] = []
        places_visitor_identities: list[PlacesVisitorIdentityRecord] = []
        places_visitor_saves: list[PlacesVisitorSaveRecord] = []
        rewards_players: list[RewardsPlayerRecord] = []
        rewards_stamps: list[RewardsStampRecord] = []
        integrity = DomainIntegritySummary()

        if self.events_db_url:
            engine = create_async_engine(self.events_db_url, pool_pre_ping=True)
            try:
                async with engine.connect() as conn:
                    u_rows = (
                        await conn.execute(
                            text(
                                """
                                SELECT id, email, password_hash, full_name, phone, avatar_object_key,
                                       bio, role, staff_role, onboarded, email_notifications,
                                       terms_version, terms_accepted_at, email_verified_at,
                                       deletion_scheduled_at, google_sub, created_at
                                FROM users.users
                                """
                            )
                        )
                    ).mappings()
                    for row in u_rows:
                        data = dict(row)
                        if data.get("google_sub") and not str(data.get("password_hash", "")).startswith(
                            "$argon2id$"
                        ):
                            data["password_usable"] = False
                        events_users.append(EventsUserRecord.model_validate(data))

                    o_rows = (
                        await conn.execute(
                            text(
                                """
                                SELECT user_id, display_name, bio, website, contact_email,
                                       contact_phone, address, languages, verified, verified_as
                                FROM users.organizer_profiles
                                """
                            )
                        )
                    ).mappings()
                    for row in o_rows:
                        events_organizers.append(EventsOrganizerProfileRecord.model_validate(dict(row)))

                    tm_rows = (
                        await conn.execute(
                            text(
                                """
                                SELECT id, organizer_id, organizer_name, user_id, user_name,
                                       user_email, role, all_events, status
                                FROM events.team_members
                                """
                            )
                        )
                    ).mappings()
                    for row in tm_rows:
                        events_team_members.append(EventsTeamMemberRecord.model_validate(dict(row)))

                    ev_cnt = await conn.scalar(text("SELECT count(*) FROM events.events"))
                    reg_cnt = await conn.scalar(text("SELECT count(*) FROM registrations.registrations"))
                    integrity.events_count = int(ev_cnt or 0)
                    integrity.registrations_count = int(reg_cnt or 0)
            finally:
                await engine.dispose()

        if self.places_iam_db_url:
            engine = create_async_engine(self.places_iam_db_url, pool_pre_ping=True)
            try:
                async with engine.connect() as conn:
                    org_rows = (
                        await conn.execute(
                            text("SELECT id, version, body FROM records WHERE kind = 'organisation'")
                        )
                    ).mappings()
                    for row in org_rows:
                        body = dict(row["body"] or {})
                        places_organizations.append(
                            PlacesOrganizationRecord(
                                id=str(row["id"]),
                                name=str(body.get("name") or str(row["id"]).removeprefix("org:")),
                                org_kind=body.get("org_kind"),
                                version=int(row["version"]),
                            )
                        )

                    staff_rows = (
                        await conn.execute(
                            text("SELECT id, version, body FROM records WHERE kind = 'user'")
                        )
                    ).mappings()
                    for row in staff_rows:
                        body = dict(row["body"] or {})
                        decrypted_email = body.get("email") or self._decrypt_email(
                            body.get("email_encrypted")
                        )
                        places_staff.append(
                            PlacesStaffRecord(
                                id=str(row["id"]),
                                version=int(row["version"]),
                                email=decrypted_email,
                                email_encrypted=body.get("email_encrypted"),
                                email_hash=body.get("email_hash"),
                                verified_email=bool(body.get("verified_email", False)),
                                full_name=body.get("full_name"),
                                org_id=str(body.get("org_id", "lokoon")),
                                roles=list(body.get("roles", [])),
                                enabled=bool(body.get("enabled", True)),
                                recovering=bool(body.get("recovering", False)),
                                password_hash=body.get("password_hash"),
                                totp_enrolled=bool(body.get("totp_secret")),
                                passkey_enrolled=bool(body.get("passkeys")),
                                assignments=list(body.get("assignments", [])),
                            )
                        )

                    vis_rows = (
                        await conn.execute(text("SELECT id, created_at FROM visitors"))
                    ).mappings()
                    for row in vis_rows:
                        places_visitors.append(PlacesVisitorRecord.model_validate(dict(row)))

                    vi_rows = (
                        await conn.execute(
                            text("SELECT provider, subject_hash, visitor_id FROM visitor_identities")
                        )
                    ).mappings()
                    for row in vi_rows:
                        places_visitor_identities.append(
                            PlacesVisitorIdentityRecord.model_validate(dict(row))
                        )

                    vs_rows = (
                        await conn.execute(
                            text("SELECT visitor_id, public_id, saved_at FROM visitor_saves")
                        )
                    ).mappings()
                    for row in vs_rows:
                        places_visitor_saves.append(
                            PlacesVisitorSaveRecord.model_validate(dict(row))
                        )

                    plc_cnt = await conn.scalar(
                        text("SELECT count(*) FROM records WHERE kind = 'place'")
                    )
                    integrity.places_count = int(plc_cnt or 0)
                    integrity.visitor_saves_count = len(places_visitor_saves)
            finally:
                await engine.dispose()

        if self.rewards_db_url:
            engine = create_async_engine(self.rewards_db_url, pool_pre_ping=True)
            try:
                async with engine.connect() as conn:
                    p_rows = (
                        await conn.execute(text("SELECT visitor_id, erased_at FROM players"))
                    ).mappings()
                    for row in p_rows:
                        rewards_players.append(RewardsPlayerRecord.model_validate(dict(row)))

                    s_rows = (
                        await conn.execute(
                            text(
                                "SELECT visitor_id, public_id, stop, type_key, emerging, stops_total FROM stamps"
                            )
                        )
                    ).mappings()
                    for row in s_rows:
                        rewards_stamps.append(RewardsStampRecord.model_validate(dict(row)))
                    integrity.rewards_players_count = len(rewards_players)
                    integrity.rewards_stamps_count = len(rewards_stamps)
            finally:
                await engine.dispose()

        return LegacyDataset(
            events_users=events_users,
            events_organizers=events_organizers,
            events_team_members=events_team_members,
            places_organizations=places_organizations,
            places_staff=places_staff,
            places_visitors=places_visitors,
            places_visitor_identities=places_visitor_identities,
            places_visitor_saves=places_visitor_saves,
            rewards_players=rewards_players,
            rewards_stamps=rewards_stamps,
            domain_integrity=integrity,
        )
