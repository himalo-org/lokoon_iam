"""Tests for secret rotation metadata, optimistic locking, outbox relay, idempotent consumer, and migrations/privacy."""

from __future__ import annotations

import uuid

from app.models.iam import (
    CredentialMetadata,
    Group,
    GroupMember,
    Organization,
    OrganizationMember,
    OutboxEvent,
    ProcessedEvent,
    Role,
    ScopedAssignment,
)
from app.services.outbox_service import (
    handle_inbound_iam_event,
    publish_pending_outbox_batch,
)
from httpx import AsyncClient
from lokoon_events import IamEventType, UserDeletedPayload, build_event
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


class _FakePublisher:
    def __init__(self) -> None:
        self.published: list = []

    async def publish(self, event) -> None:
        self.published.append(event)


async def test_application_secret_rotation_metadata_and_optimistic_locking(
    api_client: AsyncClient, db_session: AsyncSession, token_factory
) -> None:
    tok = token_factory(roles=["iam_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    apps = (await api_client.get("/api/v1/applications", headers=headers)).json()
    places_api = next(a for a in apps if a["client_id"] == "lokoon-places-api")

    # Rotate secret twice and verify metadata stores prefix + fingerprint ONLY (no plaintext)
    rot1 = await api_client.post(
        f"/api/v1/applications/{places_api['id']}/rotate-secret",
        json={"expires_in_days": 60},
        headers=headers,
    )
    assert rot1.status_code == 200
    secret1 = rot1.json()["client_secret"]
    assert rot1.json()["rotation_number"] == 1

    rot2 = await api_client.post(
        f"/api/v1/applications/{places_api['id']}/rotate-secret",
        json={"expires_in_days": 90},
        headers=headers,
    )
    assert rot2.status_code == 200
    secret2 = rot2.json()["client_secret"]
    assert rot2.json()["rotation_number"] == 2
    assert secret1 != secret2

    creds = list(
        (
            await db_session.execute(
                select(CredentialMetadata)
                .where(CredentialMetadata.application_id == uuid.UUID(places_api["id"]))
                .order_by(CredentialMetadata.rotation_number.asc())
            )
        ).scalars()
    )
    assert len(creds) == 2
    assert creds[0].status == "revoked"
    assert creds[1].status == "active"
    assert creds[0].secret_fingerprint != secret1
    assert creds[1].secret_fingerprint != secret2

    # Optimistic locking conflict (stale version -> 409)
    latest_app = (
        await api_client.get(f"/api/v1/applications/{places_api['id']}", headers=headers)
    ).json()
    upd_ok = await api_client.patch(
        f"/api/v1/applications/{places_api['id']}",
        json={"version": latest_app["version"], "description": "Updated description"},
        headers=headers,
    )
    assert upd_ok.status_code == 200
    assert upd_ok.json()["version"] == latest_app["version"] + 1

    upd_stale = await api_client.patch(
        f"/api/v1/applications/{places_api['id']}",
        json={"version": latest_app["version"], "description": "Stale overwrite"},
        headers=headers,
    )
    assert upd_stale.status_code == 409
    assert upd_stale.json()["error"] == "optimistic_lock_conflict"


async def test_service_account_revocation_and_outbox_relay(
    api_client: AsyncClient, db_session: AsyncSession, token_factory
) -> None:
    tok = token_factory(roles=["iam_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    apps = (await api_client.get("/api/v1/applications", headers=headers)).json()
    target_app = next(a for a in apps if a["client_id"] == "lokoon-events-api")

    sa = (
        await api_client.post(
            "/api/v1/service-accounts",
            json={
                "application_id": target_app["id"],
                "client_id": "lokoon-events-api",
                "name": "Events Worker SA",
                "allowed_scopes": ["events:read"],
            },
            headers=headers,
        )
    ).json()

    rev = await api_client.post(
        f"/api/v1/service-accounts/{sa['id']}/revoke",
        json={"reason": "compromised_token"},
        headers=headers,
    )
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"

    # Outbox event created transactionally and relayable
    pending = list(
        (await db_session.execute(select(OutboxEvent).where(OutboxEvent.status == "pending"))).scalars()
    )
    assert any(e.event_type == "iam.service_account.revoked" for e in pending)

    fake_pub = _FakePublisher()
    published_count = await publish_pending_outbox_batch(db_session, fake_pub)  # type: ignore[arg-type]
    assert published_count >= 1
    assert any(e.event_type == IamEventType.SERVICE_ACCOUNT_REVOKED for e in fake_pub.published)


async def test_idempotent_inbound_user_deleted_event(db_session: AsyncSession) -> None:
    uid = uuid.uuid4()
    org = Organization(slug="cleanup-org", name="Cleanup Org")
    db_session.add(org)
    await db_session.flush()

    dev_role = (await db_session.execute(select(Role).where(Role.name == "developer"))).scalar_one()
    db_session.add(
        ScopedAssignment(user_id=uid, role_id=dev_role.id, scope_type="platform", granted_by=uid)
    )
    db_session.add(OrganizationMember(organization_id=org.id, user_id=uid, roles=["organization.member"]))
    grp = Group(name="cleanup-grp", organization_id=org.id)
    db_session.add(grp)
    await db_session.flush()
    db_session.add(GroupMember(group_id=grp.id, user_id=uid))
    await db_session.commit()

    evt = build_event(
        event_type=IamEventType.USER_DELETED,
        aggregate_id=str(uid),
        aggregate_version=1,
        correlation_id="corr-del-1",
        producer="lokoon-user-service",
        payload=UserDeletedPayload(user_id=str(uid), deletion_mode="hard_delete"),
    )

    await handle_inbound_iam_event(db_session, evt)
    # Duplicate delivery must remain idempotent
    await handle_inbound_iam_event(db_session, evt)

    assignment = (
        await db_session.execute(select(ScopedAssignment).where(ScopedAssignment.user_id == uid))
    ).scalar_one()
    assert assignment.revoked_at is not None

    org_member = (
        await db_session.execute(select(OrganizationMember).where(OrganizationMember.user_id == uid))
    ).scalar_one()
    assert org_member.status == "removed"

    processed = (
        await db_session.execute(select(ProcessedEvent).where(ProcessedEvent.event_id == evt.event_id))
    ).scalar_one_or_none()
    assert processed is not None


async def test_migration_verification_gate_and_privacy_delete_outbox(
    api_client: AsyncClient, db_session: AsyncSession, token_factory
) -> None:
    tok = token_factory(roles=["iam_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    gid = str(uuid.uuid4())
    # Unverified cannot complete migration merge
    bad_mig = await api_client.post(
        "/api/v1/migrations",
        json={
            "source_system": "places_visitor",
            "source_user_id": "vis_01abc",
            "global_user_id": gid,
            "verification_status": "unverified",
            "migration_state": "completed",
        },
        headers=headers,
    )
    assert bad_mig.status_code == 422

    ok_mig = await api_client.post(
        "/api/v1/migrations",
        json={
            "source_system": "events",
            "source_user_id": str(uuid.uuid4()),
            "global_user_id": gid,
            "email": "verified@lokoon.local",
            "verification_status": "email_verified",
            "migration_state": "completed",
        },
        headers=headers,
    )
    assert ok_mig.status_code == 201

    pr = (
        await api_client.post(
            "/api/v1/privacy-requests",
            json={"user_id": gid, "request_type": "delete", "reason": "GDPR erasure"},
            headers=headers,
        )
    ).json()

    done = await api_client.post(
        f"/api/v1/privacy-requests/{pr['id']}/complete",
        json={"status": "completed"},
        headers=headers,
    )
    assert done.status_code == 200
    assert done.json()["status"] == "completed"

    outbox = list((await db_session.execute(select(OutboxEvent))).scalars())
    event_types = {e.event_type for e in outbox}
    assert "iam.user.merged" in event_types
    assert "iam.user.deleted" in event_types


async def test_application_shared_sso_vs_isolated_realm_and_external_modes(
    api_client: AsyncClient, token_factory, idp_mock
) -> None:
    tok = token_factory(roles=["iam_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    # 1. Shared SSO defaults to central 'lokoon' realm
    shared_res = await api_client.post(
        "/api/v1/applications",
        json={
            "client_id": "lokoon-hotels-web",
            "name": "Lokoon Hotels",
            "client_type": "public",
            "auth_mode": "shared_sso",
            "allowed_origins": ["http://localhost:3105"],
            "audiences": ["lokoon-hotels-api"],
        },
        headers=headers,
    )
    assert shared_res.status_code == 201
    shared_app = shared_res.json()
    assert shared_app["auth_mode"] == "shared_sso"
    assert shared_app["idp_realm"] == "lokoon"
    assert shared_app["idp_client_uuid"] is not None
    # Signs in with its own form: an origin and token audiences, never redirect URLs.
    hotels = idp_mock.clients[shared_app["idp_client_uuid"]]
    assert hotels["webOrigins"] == ["http://localhost:3105"] and "redirectUris" not in hotels
    assert hotels["attributes"]["audiences"] == ["lokoon-hotels-api"]
    redirecting = await api_client.post(
        "/api/v1/applications",
        json={"client_id": "redirecting-web", "name": "Redirecting", "client_type": "public",
              "allowed_redirect_uris": ["https://app.example/cb"]},
        headers=headers,
    )
    assert redirecting.status_code == 422

    shared_cfg = (
        await api_client.get(f"/api/v1/applications/{shared_app['id']}/oidc-config", headers=headers)
    ).json()
    assert shared_cfg["sso_enabled"] is True
    assert shared_cfg["idp_realm"] == "lokoon"
    assert shared_cfg["issuer_url"].endswith("/realms/lokoon")

    # 2. Isolated realm creates a dedicated auth-service realm + client with zero SSO sharing
    iso_res = await api_client.post(
        "/api/v1/applications",
        json={
            "client_id": "partner-booking-api",
            "name": "Partner Booking Portal",
            "client_type": "confidential",
            "auth_mode": "isolated_realm",
            "idp_realm": "partner-booking",
            "allowed_origins": ["http://localhost:3200"],
        },
        headers=headers,
    )
    assert iso_res.status_code == 201
    iso_app = iso_res.json()
    assert iso_app["auth_mode"] == "isolated_realm"
    assert iso_app["idp_realm"] == "partner-booking"
    assert "partner-booking" in idp_mock.realms
    assert idp_mock.clients[iso_app["idp_client_uuid"]]["_realm"] == "partner-booking"

    iso_cfg = (
        await api_client.get(f"/api/v1/applications/{iso_app['id']}/oidc-config", headers=headers)
    ).json()
    assert iso_cfg["sso_enabled"] is False
    assert iso_cfg["idp_realm"] == "partner-booking"
    assert iso_cfg["issuer_url"].endswith("/realms/partner-booking")
    assert iso_cfg["jwks_url"].endswith("/realms/partner-booking/protocol/openid-connect/certs")

    # Secret rotation works inside the isolated realm
    rot_iso = await api_client.post(
        f"/api/v1/applications/{iso_app['id']}/rotate-secret",
        json={"expires_in_days": 30},
        headers=headers,
    )
    assert rot_iso.status_code == 200
    assert rot_iso.json()["rotation_number"] == 1

    # 3. External independent app uses no auth-service realm & blocks secret rotation
    ext_res = await api_client.post(
        "/api/v1/applications",
        json={
            "client_id": "legacy-standalone-service",
            "name": "Legacy Standalone",
            "client_type": "confidential",
            "auth_mode": "external_independent",
        },
        headers=headers,
    )
    assert ext_res.status_code == 201
    ext_app = ext_res.json()
    assert ext_app["auth_mode"] == "external_independent"
    assert ext_app["idp_realm"] is None

    ext_cfg = (
        await api_client.get(f"/api/v1/applications/{ext_app['id']}/oidc-config", headers=headers)
    ).json()
    assert ext_cfg["sso_enabled"] is False
    assert ext_cfg["issuer_url"] is None

    ext_rot = await api_client.post(
        f"/api/v1/applications/{ext_app['id']}/rotate-secret",
        json={"expires_in_days": 30},
        headers=headers,
    )
    assert ext_rot.status_code == 422

    # 4. Isolated realm cannot point at 'lokoon'
    bad_iso = await api_client.post(
        "/api/v1/applications",
        json={
            "client_id": "sneaky-app",
            "name": "Sneaky App",
            "client_type": "public",
            "auth_mode": "isolated_realm",
            "idp_realm": "lokoon",
        },
        headers=headers,
    )
    assert bad_iso.status_code == 422


async def test_application_changes_are_synced_to_idp(api_client: AsyncClient, token_factory, idp_mock) -> None:
    headers = {"Authorization": f"Bearer {token_factory(roles=['iam_admin'], amr=['webauthn'])}"}
    apps = (await api_client.get("/api/v1/applications", headers=headers)).json()
    web = next(a for a in apps if a["client_id"] == "lokoon-places-web")
    idp_client = next(c for c in idp_mock.clients.values() if c["clientId"] == "lokoon-places-web")

    async def patch(body: dict) -> dict:
        cur = (await api_client.get(f"/api/v1/applications/{web['id']}", headers=headers)).json()
        resp = await api_client.patch(
            f"/api/v1/applications/{web['id']}", json={"version": cur["version"], **body}, headers=headers
        )
        assert resp.status_code == 200, resp.text
        return resp.json()

    await patch({"status": "suspended"})
    assert idp_client["enabled"] is False  # suspended app can no longer log users in
    await patch({"status": "active", "allowed_origins": ["https://places.example.org"], "audiences": ["places-api"]})
    assert idp_client["enabled"] is True
    assert idp_client["webOrigins"] == ["https://places.example.org"]
    assert idp_client["attributes"]["audiences"] == ["places-api"]

    await patch({"auth_mode": "external_independent"})
    assert idp_client["enabled"] is False  # central login switched off
    assert (await patch({"auth_mode": "shared_sso"}))["idp_realm"] == "lokoon"
    assert idp_client["enabled"] is True


async def test_service_admin_can_switch_only_its_own_sso(api_client: AsyncClient, token_factory) -> None:
    admin = {"Authorization": f"Bearer {token_factory(roles=['iam_admin'], amr=['webauthn'])}"}
    apps = {a["client_id"]: a for a in (await api_client.get("/api/v1/applications", headers=admin)).json()}

    def svc_headers(amr: list[str] | None) -> dict:
        tok = token_factory(
            roles=[],
            amr=amr,
            permissions=["iam:applications:read"],
            extra_claims={"resource_access": {"lokoon-places-api": {"roles": ["places.admin"]}}},
        )
        return {"Authorization": f"Bearer {tok}"}

    places_web, events_web = apps["lokoon-places-web"], apps["lokoon-events-web"]
    url = f"/api/v1/applications/{places_web['id']}"
    body = {"version": places_web["version"], "auth_mode": "external_independent"}

    no_mfa = await api_client.patch(url, json=body, headers=svc_headers(None))
    assert no_mfa.status_code == 403 and "step" in no_mfa.json()["error"]  # step-up MFA required
    ok = await api_client.patch(url, json=body, headers=svc_headers(["webauthn"]))
    assert ok.status_code == 200, ok.text
    assert ok.json()["auth_mode"] == "external_independent"

    other = await api_client.patch(
        f"/api/v1/applications/{events_web['id']}",
        json={"version": events_web["version"], "auth_mode": "external_independent"},
        headers=svc_headers(["webauthn"]),
    )
    assert other.status_code == 403  # not their service
    rename = await api_client.patch(
        url, json={"version": ok.json()["version"], "name": "Hijacked"}, headers=svc_headers(["webauthn"])
    )
    assert rename.status_code == 403  # only the login-mode switch is delegated
