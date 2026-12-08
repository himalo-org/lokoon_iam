"""Phase 6 tests: migration planner/engine, anti-takeover rules, and Places/Events adapters."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from events_adapter import EventsAdapterSettings, EventsAuthBridge, EventsProjectionConsumer
from lokoon_auth import AuthConfig, InvalidAlgorithmError, JWKSCache, JWTValidator
from lokoon_events import IamEventType, UserDeletedPayload, UserSuspendedPayload, build_event
from places_adapter import PlacesAdapterSettings, PlacesAuthBridge, PlacesProjectionConsumer

from migrations import LegacyDataset, MigrationEngine, MigrationPlanner
from migrations.models import (
    DomainIntegritySummary,
    EventsOrganizerProfileRecord,
    EventsUserRecord,
    PlacesOrganizationRecord,
    PlacesStaffRecord,
    PlacesVisitorIdentityRecord,
    PlacesVisitorRecord,
)


def _generate_rsa_pair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    return priv, pub


def _build_mock_validator(public_key, *, issuer: str, audience: str, kid: str = "test-kid-1") -> JWTValidator:
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public_key))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    jwks_url = f"{issuer}/protocol/openid-connect/certs"
    transport = httpx.MockTransport(
        lambda _req: httpx.Response(200, json={"keys": [jwk_dict]})
    )
    cache = JWKSCache(jwks_url, async_client=httpx.AsyncClient(transport=transport))
    return JWTValidator(
        AuthConfig(issuer=issuer, jwks_url=jwks_url, audiences=(audience,)),
        jwks_cache=cache,
    )


@pytest.mark.asyncio
async def test_migration_engine_idempotent_antitakeover_and_rollback() -> None:
    now = datetime.now(UTC)
    hmac_key = b"lokoon-test-hmac-key"
    verified_email = "traveler@lokoon.dev"
    email_hash = hmac.new(hmac_key, verified_email.encode("utf-8"), hashlib.sha256).hexdigest()

    events_uid = uuid.uuid4()
    unverified_events_uid = uuid.uuid4()

    dataset = LegacyDataset(
        events_users=[
            EventsUserRecord(
                id=events_uid,
                email=verified_email,
                password_hash="$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
                full_name="Verified Traveler",
                role="ORGANIZER",
                email_verified_at=now,
            ),
            EventsUserRecord(
                id=unverified_events_uid,
                email="hijack@lokoon.dev",
                password_hash="not-argon2-random",
                full_name="Unverified Claim",
                role="ATTENDEE",
                email_verified_at=None,
                google_sub="google-sub-123",
                password_usable=False,
            ),
        ],
        events_organizers=[
            EventsOrganizerProfileRecord(user_id=events_uid, display_name="Kathmandu Events")
        ],
        places_organizations=[
            PlacesOrganizationRecord(id="org:kathmandu-heritage", name="Kathmandu Heritage")
        ],
        places_staff=[
            PlacesStaffRecord(
                id="usr_01J00000000000000000000001",
                email="hijack@lokoon.dev",
                verified_email=True,
                full_name="Verified Staff",
                org_id="org:kathmandu-heritage",
                roles=["lokoon_admin"],
            )
        ],
        places_visitors=[PlacesVisitorRecord(id="vis_01J00000000000000000000002")],
        places_visitor_identities=[
            PlacesVisitorIdentityRecord(
                provider="email",
                subject_hash=email_hash,
                visitor_id="vis_01J00000000000000000000002",
                verified_email=verified_email,
                email_verified=True,
            )
        ],
        domain_integrity=DomainIntegritySummary(
            events_count=12,
            registrations_count=45,
            places_count=100,
            visitor_saves_count=22,
            rewards_players_count=8,
            rewards_stamps_count=30,
        ),
    )

    planner = MigrationPlanner(visitor_hmac_key=hmac_key)
    dry_plan = planner.build_plan(dataset, dry_run=True)
    assert dry_plan.report.conflict_count == 1  # unverified hijack@lokoon.dev must not auto-merge
    assert dry_plan.report.verified_cross_product_links == 1

    engine = MigrationEngine()
    dry_exec = await engine.execute(dry_plan, batch_id="batch-dry")
    assert dry_exec.dry_run is True
    assert len(engine.mappings) == 0

    live_plan = planner.build_plan(dataset, dry_run=False)
    live_exec = await engine.execute(live_plan, batch_id="batch-live")
    assert live_exec.dry_run is False
    assert live_exec.users_created >= 1
    assert live_exec.conflicts_recorded == 1
    assert live_exec.domain_integrity.events_count == 12
    assert live_exec.domain_integrity.places_count == 100

    # Idempotent second execution does not duplicate users or mappings
    second_exec = await engine.execute(live_plan, batch_id="batch-live-2")
    assert second_exec.users_created == 0
    assert second_exec.mappings_created == 0

    reconcile = await engine.reconcile(live_plan)
    assert reconcile.missing_user_profiles == 0
    assert reconcile.missing_keycloak_users == 0

    rollback = await engine.rollback("batch-live")
    assert rollback.legacy_domain_data_untouched is True
    assert rollback.keycloak_users_deleted == live_exec.keycloak_users_created


@pytest.mark.asyncio
async def test_places_and_events_auth_bridges_and_consumers() -> None:
    priv, pub = _generate_rsa_pair()
    issuer = "http://localhost:8005/realms/lokoon"
    now = datetime.now(UTC)

    places_token = jwt.encode(
        {
            "iss": issuer,
            "sub": "kc-user-1",
            "aud": ["lokoon-places-api"],
            "global_user_id": str(uuid.uuid4()),
            "email": "editor@lokoon.dev",
            "email_verified": True,
            "typ": "Bearer",
            "resource_access": {"lokoon-places-api": {"roles": ["places.editor"]}},
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )

    places_bridge = PlacesAuthBridge(
        PlacesAdapterSettings(kc_issuer_url=issuer),
        validator=_build_mock_validator(pub, issuer=issuer, audience="lokoon-places-api"),
    )
    p_principal = await places_bridge.verify_token(places_token)
    assert "places.editor" in p_principal.places_roles
    assert "places:write" in p_principal.permissions
    assert p_principal.actor_type == "staff"

    # Optional legacy EdDSA transition for Places
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub_pem = ed_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    ed_token = jwt.encode(
        {
            "iss": "lokoon-places-iam",
            "sub": "vis_01J0000000000000000000099",
            "roles": ["lokoon_viewer"],
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        ed_priv,
        algorithm="EdDSA",
    )
    places_transition = PlacesAuthBridge(
        PlacesAdapterSettings(
            kc_issuer_url=issuer,
            enable_legacy_eddsa_transition=True,
            legacy_eddsa_public_key_pem=ed_pub_pem,
        ),
        validator=_build_mock_validator(pub, issuer=issuer, audience="lokoon-places-api"),
    )
    legacy_p = await places_transition.verify_token(ed_token)
    assert legacy_p.auth_source == "legacy_eddsa"
    assert legacy_p.actor_type == "visitor"

    # Events bridge rejects HS256 by default
    hs_secret = "legacy-hs256-test-secret-with-32-bytes"
    hs_token = jwt.encode(
        {
            "iss": "around-user-service",
            "sub": str(uuid.uuid4()),
            "role": "ORGANIZER",
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        hs_secret,
        algorithm="HS256",
    )
    strict_events_bridge = EventsAuthBridge(
        EventsAdapterSettings(kc_issuer_url=issuer, enable_legacy_hs256_transition=False),
        validator=_build_mock_validator(pub, issuer=issuer, audience="lokoon-events-api"),
    )
    with pytest.raises(InvalidAlgorithmError):
        await strict_events_bridge.verify_token(hs_token)

    transition_events_bridge = EventsAuthBridge(
        EventsAdapterSettings(
            kc_issuer_url=issuer,
            enable_legacy_hs256_transition=True,
            legacy_hs256_secret=hs_secret,
        ),
        validator=_build_mock_validator(pub, issuer=issuer, audience="lokoon-events-api"),
    )
    legacy_ev = await transition_events_bridge.verify_token(hs_token)
    assert legacy_ev.auth_source == "legacy_hs256"
    assert legacy_ev.legacy_role == "ORGANIZER"
    assert "events.organizer" in legacy_ev.events_roles

    # Idempotent projection consumers
    places_consumer = PlacesProjectionConsumer()
    events_consumer = EventsProjectionConsumer()
    target_uid = str(uuid.uuid4())
    susp_env = build_event(
        event_type=IamEventType.USER_SUSPENDED,
        aggregate_id=target_uid,
        aggregate_version=1,
        correlation_id="corr-test-1",
        producer="iam-management-api",
        payload=UserSuspendedPayload(user_id=target_uid, reason_code="policy", suspended_by="admin-1"),
    )
    assert await places_consumer.handle_event(susp_env) is True
    assert await places_consumer.handle_event(susp_env) is False
    assert places_consumer.users[target_uid].status == "suspended"

    del_env = build_event(
        event_type=IamEventType.USER_DELETED,
        aggregate_id=target_uid,
        aggregate_version=2,
        correlation_id="corr-test-2",
        producer="user-service",
        payload=UserDeletedPayload(user_id=target_uid, deletion_mode="anonymized", requested_by=target_uid),
    )
    assert await events_consumer.handle_event(del_env) is True
    assert await events_consumer.handle_event(del_env) is False
    assert events_consumer.users[target_uid].deleted is True


@pytest.mark.asyncio
async def test_migration_cli_dry_run_and_reconcile(tmp_path) -> None:
    from migrations.cli import build_parser, run_cli

    input_path = tmp_path / "legacy.json"
    report_path = tmp_path / "report.json"
    input_path.write_text(
        json.dumps(
            {
                "events_users": [
                    {
                        "id": str(uuid.uuid4()),
                        "email": "cli-user@lokoon.dev",
                        "password_hash": "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
                        "full_name": "CLI User",
                        "role": "ATTENDEE",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    parser = build_parser()
    args = parser.parse_args(
        ["--input", str(input_path), "--mode", "reconcile", "--report-out", str(report_path)]
    )
    out = await run_cli(args)
    assert out["mode"] == "reconcile"
    assert out["execution"]["users_created"] == 1
    assert out["reconciliation"]["missing_keycloak_users"] == 0
    assert report_path.exists()

