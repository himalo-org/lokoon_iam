"""Tests for REST API endpoints, BOLA/IDOR, optimistic locking, export, and deletion."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.models import ExternalIdentityMappingModel, OutboxEventModel, UserProfileModel


async def test_health_ready_and_prometheus_metrics(api_client: httpx.AsyncClient) -> None:
    hz = await api_client.get("/healthz")
    assert hz.status_code == 200
    assert hz.json()["status"] == "ok"

    rz = await api_client.get("/readyz")
    assert rz.status_code == 200
    assert rz.json()["database"] == "connected"

    metrics = await api_client.get("/metrics")
    assert metrics.status_code == 200
    assert "user_service_http_requests_total" in metrics.text


async def test_me_autoprovision_and_bola_idor_rejection(
    api_client: httpx.AsyncClient,
    make_jwt: Any,
) -> None:
    user_a_id = str(uuid4())
    user_b_id = str(uuid4())
    # Even if user_a's account-portal token carries users:read/users:write scopes,
    # BOLA/IDOR protection MUST forbid accessing user_b's resources.
    token_a = make_jwt(
        sub=user_a_id,
        global_user_id=user_a_id,
        azp="lokoon-account-portal",
        scope="openid profile email users:read users:write",
        realm_roles=["user"],
        username="usera",
        email="usera@lokoon.io",
    )
    token_b = make_jwt(
        sub=user_b_id,
        global_user_id=user_b_id,
        azp="lokoon-account-portal",
        scope="openid profile email users:read users:write",
        realm_roles=["user"],
        username="userb",
        email="userb@lokoon.io",
    )

    me_a = await api_client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token_a}"})
    assert me_a.status_code == 200
    assert me_a.json()["global_user_id"] == user_a_id
    assert me_a.headers.get("x-correlation-id")

    me_b = await api_client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token_b}"})
    assert me_b.status_code == 200

    # User A cannot read, update, export, delete, view/add consents, or touch preferences of User B
    for method, path, payload in [
        ("GET", f"/api/v1/users/{user_b_id}/profile", None),
        (
            "PATCH",
            f"/api/v1/users/{user_b_id}/profile",
            {"profile_version": 1, "display_name": "Hacked"},
        ),
        ("GET", f"/api/v1/users/{user_b_id}/export", None),
        ("POST", f"/api/v1/users/{user_b_id}/delete-request", {}),
        ("GET", f"/api/v1/users/{user_b_id}/consents", None),
        (
            "POST",
            f"/api/v1/users/{user_b_id}/consents",
            {"consent_type": "marketing", "consent_version": "1.0", "granted": True},
        ),
        ("GET", f"/api/v1/users/{user_b_id}/preferences", None),
        (
            "PATCH",
            f"/api/v1/users/{user_b_id}/preferences",
            {"profile_version": 1, "timezone": "UTC"},
        ),
        ("GET", "/api/v1/users/search?q=userb", None),
    ]:
        resp = await api_client.request(
            method,
            path,
            json=payload,
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert resp.status_code == 403, f"Expected 403 for {method} {path}, got {resp.status_code}"


async def test_admin_web_bff_human_user_cannot_escalate_via_client_scopes(
    api_client: httpx.AsyncClient,
    make_jwt: Any,
) -> None:
    """Verify lokoon-admin-web tokens enforce realm roles instead of M2M bypass."""
    target_id = str(uuid4())
    target_tok = make_jwt(
        sub=target_id,
        global_user_id=target_id,
        username="target_user",
        email="target@lokoon.io",
    )
    assert (
        await api_client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {target_tok}"})
    ).status_code == 200

    # support_admin is read-only; even with azp="lokoon-admin-web" and users:write scope,
    # cross-user writes and provisioning MUST return 403 Forbidden.
    for role in ("user", "support_admin"):
        tok = make_jwt(
            sub=str(uuid4()),
            azp="lokoon-admin-web",
            realm_roles=[role],
            scope="openid profile email users:read users:write",
        )
        patch_resp = await api_client.patch(
            f"/api/v1/users/{target_id}/profile",
            headers={"Authorization": f"Bearer {tok}"},
            json={"profile_version": 1, "display_name": "Escalated"},
        )
        assert patch_resp.status_code == 403

        create_resp = await api_client.post(
            "/api/v1/users",
            headers={"Authorization": f"Bearer {tok}"},
            json={"username": f"unauth_{role}", "email": f"{role}@lokoon.io"},
        )
        assert create_resp.status_code == 403

    # Also verify a token with azp=None and users:read:full scope (not an M2M service) gets 403
    untrusted_scope_tok = make_jwt(
        sub=str(uuid4()),
        azp=None,
        realm_roles=["user"],
        scope="openid users:read:full users:write",
    )
    assert (
        await api_client.get(
            f"/api/v1/users/{target_id}/profile",
            headers={"Authorization": f"Bearer {untrusted_scope_tok}"},
        )
    ).status_code == 403


async def test_optimistic_locking_409_conflict_and_secret_rejection(
    api_client: httpx.AsyncClient,
    make_jwt: Any,
) -> None:
    user_id = str(uuid4())
    token = make_jwt(
        sub=user_id,
        global_user_id=user_id,
        username="lockuser",
        email="lock@lokoon.io",
    )
    headers = {"Authorization": f"Bearer {token}"}

    me = await api_client.get("/api/v1/users/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["profile_version"] == 1

    # Valid update increments profile_version to 2
    ok_patch = await api_client.patch(
        f"/api/v1/users/{user_id}/profile",
        headers=headers,
        json={"profile_version": 1, "display_name": "Lock V2", "tags": ["beta", "early"]},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["profile_version"] == 2
    assert ok_patch.json()["display_name"] == "Lock V2"

    # Stale version 1 triggers 409 Conflict
    stale_patch = await api_client.patch(
        f"/api/v1/users/{user_id}/profile",
        headers=headers,
        json={"profile_version": 1, "display_name": "Stale"},
    )
    assert stale_patch.status_code == 409

    # Preferences update with stale version also returns 409; current version 2 succeeds -> 3
    stale_pref = await api_client.patch(
        f"/api/v1/users/{user_id}/preferences",
        headers=headers,
        json={"profile_version": 1, "timezone": "America/New_York"},
    )
    assert stale_pref.status_code == 409

    ok_pref = await api_client.patch(
        f"/api/v1/users/{user_id}/preferences",
        headers=headers,
        json={
            "profile_version": 2,
            "timezone": "America/New_York",
            "notification_preferences": {"email_digest": "weekly"},
        },
    )
    assert ok_pref.status_code == 200
    assert ok_pref.json()["profile_version"] == 3
    assert ok_pref.json()["notification_preferences"] == {"email_digest": "weekly"}

    # Reject secret keys inside custom_attributes
    bad_secret = await api_client.patch(
        f"/api/v1/users/{user_id}/profile",
        headers=headers,
        json={"profile_version": 3, "custom_attributes": {"password_hash": "leak"}},
    )
    assert bad_secret.status_code == 422


async def test_search_pagination_tags_and_scope_minimization(
    api_client: httpx.AsyncClient,
    make_jwt: Any,
) -> None:
    admin_tok = make_jwt(
        sub=str(uuid4()),
        azp="lokoon-admin-web",
        realm_roles=["iam_admin"],
        scope="openid users:read users:write",
    )
    for idx, (lang, tags) in enumerate(
        [
            ("en", ["vip", "places"]),
            ("fr", ["vip", "events"]),
            ("en", ["standard"]),
        ]
    ):
        resp = await api_client.post(
            "/api/v1/users",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "username": f"search_u_{idx}",
                "email": f"search_{idx}@lokoon.io",
                "preferred_language": lang,
                "tags": tags,
                "email_verified": idx < 2,
            },
        )
        assert resp.status_code == 201

    svc_basic = make_jwt(
        sub="service-account-places",
        azp="lokoon-places-api",
        scope="users:read:basic",
        realm_roles=[],
    )
    search_resp = await api_client.get(
        "/api/v1/users/search?tags=vip&preferred_language=en&page=1&page_size=10",
        headers={"Authorization": f"Bearer {svc_basic}"},
    )
    assert search_resp.status_code == 200
    body = search_resp.json()
    assert body["total"] == 1
    assert body["items"][0]["username"] == "search_u_0"
    # PII minimized for users:read:basic
    assert body["items"][0]["email"] is None


async def test_consents_personal_export_and_deletion_anonymization(
    api_client: httpx.AsyncClient,
    make_jwt: Any,
    db_engine_and_factory: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
) -> None:
    _, factory = db_engine_and_factory
    user_id = str(uuid4())
    token = make_jwt(
        sub=user_id,
        global_user_id=user_id,
        username="gdpr_user",
        email="gdpr@lokoon.io",
    )
    headers = {"Authorization": f"Bearer {token}"}

    me = await api_client.get("/api/v1/users/me", headers=headers)
    assert me.status_code == 200

    # Add external identity mapping to verify export and deletion cleanup
    async with factory() as session:
        session.add(
            ExternalIdentityMappingModel(
                user_id=UUID(user_id),
                provider="google",
                provider_subject="google-sub-999",
                verified=True,
            )
        )
        await session.commit()

    # Record consent
    c_resp = await api_client.post(
        f"/api/v1/users/{user_id}/consents",
        headers=headers,
        json={"consent_type": "privacy_policy", "consent_version": "2026.1", "granted": True},
    )
    assert c_resp.status_code == 201
    assert c_resp.json()["consent_version"] == "2026.1"

    c_list = await api_client.get(f"/api/v1/users/{user_id}/consents", headers=headers)
    assert c_list.status_code == 200
    assert len(c_list.json()) == 1

    # Export personal data
    exp = await api_client.get(f"/api/v1/users/{user_id}/export", headers=headers)
    assert exp.status_code == 200
    exp_json = exp.json()
    assert exp_json["profile"]["email"] == "gdpr@lokoon.io"
    assert exp_json["external_identities"][0]["provider"] == "google"
    assert exp_json["consents"][0]["consent_type"] == "privacy_policy"

    # Delete & anonymize
    del_resp = await api_client.post(
        f"/api/v1/users/{user_id}/delete-request",
        headers=headers,
        json={"reason": "user_requested_erasure", "deletion_mode": "anonymized"},
    )
    assert del_resp.status_code == 200
    del_json = del_resp.json()
    assert del_json["status"] == "deleted"
    assert del_json["anonymized_at"] is not None

    async with factory() as session:
        user_row = (
            await session.execute(
                select(UserProfileModel).where(UserProfileModel.global_user_id == UUID(user_id))
            )
        ).scalar_one()
        assert user_row.email is None
        assert user_row.full_name == "Deleted User"
        assert user_row.username.startswith("deleted_")

        ext_rows = (
            await session.execute(
                select(ExternalIdentityMappingModel).where(
                    ExternalIdentityMappingModel.user_id == UUID(user_id)
                )
            )
        ).scalars().all()
        assert ext_rows == []

        deleted_outbox = (
            await session.execute(
                select(OutboxEventModel).where(
                    OutboxEventModel.aggregate_id == user_id,
                    OutboxEventModel.event_type == "iam.user.deleted",
                )
            )
        ).scalars().all()
        assert len(deleted_outbox) == 1
        assert deleted_outbox[0].payload["deletion_mode"] == "anonymized"

    # Calling delete-request again on an already-deleted/anonymized user is idempotent
    repeat_del = await api_client.post(
        f"/api/v1/users/{user_id}/delete-request",
        headers=headers,
        json={"reason": "repeat", "deletion_mode": "anonymized"},
    )
    assert repeat_del.status_code == 200
    assert repeat_del.json()["profile_version"] == del_json["profile_version"]

    async with factory() as session:
        deleted_outbox_after = (
            await session.execute(
                select(OutboxEventModel).where(
                    OutboxEventModel.aggregate_id == user_id,
                    OutboxEventModel.event_type == "iam.user.deleted",
                )
            )
        ).scalars().all()
        assert len(deleted_outbox_after) == 1
