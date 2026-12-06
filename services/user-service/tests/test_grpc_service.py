"""Tests for all 8 gRPC UserService RPCs, Health checks, Auth interceptor, and PII minimization."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import grpc
import grpc.aio
import pytest
from grpc_health.v1 import health_pb2, health_pb2_grpc
from lokoon.iam.user.v1 import user_service_pb2
from lokoon_auth.grpc_sdk import UserServiceClient
from lokoon_auth.validator import JWTValidator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.grpc_server.server import build_grpc_server, mark_grpc_serving
from app.models import (
    OutboxEventModel,
    UserOrganizationMembershipProjectionModel,
    UserPermissionsProjectionModel,
    UserProfileModel,
)


@pytest.fixture
async def grpc_channel_and_client(
    test_settings: Settings,
    jwt_validator: JWTValidator,
    db_engine_and_factory: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
):
    _, factory = db_engine_and_factory
    server, health_servicer, bound_port = build_grpc_server(
        session_factory=factory,
        validator=jwt_validator,
        settings=test_settings,
        bind_address="127.0.0.1:0",
    )
    await server.start()
    await mark_grpc_serving(health_servicer, True)

    channel = grpc.aio.insecure_channel(f"127.0.0.1:{bound_port}")
    client = UserServiceClient(channel=channel)
    health_stub = health_pb2_grpc.HealthStub(channel)
    try:
        yield client, health_stub, factory
    finally:
        await channel.close()
        await server.stop(grace=1.0)


async def _seed_user(factory: async_sessionmaker[AsyncSession]) -> UserProfileModel:
    uid = uuid4()
    kc_id = uuid4()
    org_id = uuid4()
    user = UserProfileModel(
        global_user_id=uid,
        keycloak_user_id=kc_id,
        username="alice.wonder",
        full_name="Alice Wonder",
        first_name="Alice",
        last_name="Wonder",
        display_name="Alice W.",
        bio="Explorer of places",
        email="alice@lokoon.io",
        email_verified=True,
        phone_number="+15551234567",
        phone_verified=True,
        avatar_url="https://cdn.lokoon.io/a.png",
        preferred_language="fr",
        timezone="Europe/Paris",
        country_code="FR",
        city="Paris",
        website_url="https://alice.example",
        status="active",
        mfa_enabled=True,
        verified_factors=["email", "phone", "totp"],
        verified_at=datetime.now(UTC),
        realm_roles=["user", "developer"],
        primary_organization_id=org_id,
        tags=["vip"],
        preferences={"theme": "dark"},
        custom_attributes={"tier": "gold", "password_hash": "must-never-leak"},
    )
    async with factory() as session:
        session.add(user)
        session.add(
            UserOrganizationMembershipProjectionModel(
                user_id=uid,
                organization_id=org_id,
                organization_slug="lokoon-paris",
                organization_name="Lokoon Paris",
                primary_role="organization.admin",
                roles=["organization.admin", "organization.member"],
                permissions=["events:manage", "places:edit"],
                status="active",
                joined_at=datetime.now(UTC),
                last_event_version=1,
            )
        )
        session.add(
            UserOrganizationMembershipProjectionModel(
                user_id=uid,
                organization_id=uuid4(),
                organization_slug="old-org",
                organization_name="Old Org",
                primary_role="organization.member",
                roles=[],
                permissions=[],
                status="removed",
                last_event_version=2,
            )
        )
        session.add(
            UserPermissionsProjectionModel(
                user_id=uid,
                organization_id=None,
                organization_key="",
                service_scope="places",
                realm_roles=["user", "developer"],
                client_roles=["places.editor"],
                effective_permissions=["places:read", "places:write"],
                last_event_version=1,
            )
        )
        session.add(
            UserPermissionsProjectionModel(
                user_id=uid,
                organization_id=org_id,
                organization_key=str(org_id),
                service_scope="events",
                organization_roles=["organization.admin"],
                client_roles=["events.organizer"],
                effective_permissions=["events:publish"],
                last_event_version=1,
            )
        )
        await session.commit()
    return user


async def test_grpc_health_checks_are_public(grpc_channel_and_client: Any) -> None:
    client, health_stub, _ = grpc_channel_and_client

    hc = await client.health_check()
    assert hc.status == user_service_pb2.HealthCheckResponse.SERVING_STATUS_SERVING

    std_hc = await health_stub.Check(
        health_pb2.HealthCheckRequest(service="lokoon.iam.user.v1.UserService")
    )
    assert std_hc.status == health_pb2.HealthCheckResponse.SERVING


async def test_grpc_auth_interceptor_rejects_unauthenticated_and_invalid_tokens(
    grpc_channel_and_client: Any,
    make_jwt: Any,
) -> None:
    client, _, factory = grpc_channel_and_client
    user = await _seed_user(factory)

    # 1. Missing token
    with pytest.raises(grpc.aio.AioRpcError) as exc_info:
        await client.get_user(user_id=str(user.global_user_id))
    assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

    # 2. Expired token
    expired = make_jwt(azp="lokoon-places-api", scope="users:read", exp_offset=-120)
    with pytest.raises(grpc.aio.AioRpcError) as exc_info:
        await client.get_user(user_id=str(user.global_user_id), bearer_token=expired)
    assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

    # 3. Wrong audience
    wrong_aud = make_jwt(
        azp="lokoon-places-api", scope="users:read", aud="lokoon-places-api"
    )
    with pytest.raises(grpc.aio.AioRpcError) as exc_info:
        await client.get_user(user_id=str(user.global_user_id), bearer_token=wrong_aud)
    assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

    # 4. ID token rejected as API access token
    id_tok = make_jwt(azp="lokoon-places-api", scope="openid", typ="ID")
    with pytest.raises(grpc.aio.AioRpcError) as exc_info:
        await client.get_user(user_id=str(user.global_user_id), bearer_token=id_tok)
    assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

    # 5. alg=none rejected
    header_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    payload_b64 = (
        base64.urlsafe_b64encode(json.dumps({"sub": str(user.global_user_id)}).encode())
        .rstrip(b"=")
        .decode()
    )
    alg_none = f"{header_b64}.{payload_b64}."
    with pytest.raises(grpc.aio.AioRpcError) as exc_info:
        await client.get_user(user_id=str(user.global_user_id), bearer_token=alg_none)
    assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

    # 6. Another user without admin/service scope gets PERMISSION_DENIED
    other_user_token = make_jwt(
        sub=str(uuid4()),
        azp="lokoon-account-portal",
        scope="openid profile email users:read",
        realm_roles=["user"],
    )
    with pytest.raises(grpc.aio.AioRpcError) as exc_info:
        await client.get_user(user_id=str(user.global_user_id), bearer_token=other_user_token)
    assert exc_info.value.code() == grpc.StatusCode.PERMISSION_DENIED


async def test_grpc_pii_minimization_by_caller_scope(
    grpc_channel_and_client: Any,
    make_jwt: Any,
) -> None:
    client, _, factory = grpc_channel_and_client
    user = await _seed_user(factory)

    # Basic scope: minimal fields only, NO email/phone/first_name/last_name/metadata
    basic_token = make_jwt(
        sub="service-account-places",
        azp="lokoon-places-api",
        scope="users:read:basic",
        realm_roles=[],
    )
    basic_resp = await client.get_user(user_id=str(user.global_user_id), bearer_token=basic_token)
    assert basic_resp.user.id == str(user.global_user_id)
    assert basic_resp.user.username == "alice.wonder"
    assert basic_resp.user.display_name == "Alice W."
    assert basic_resp.user.email == ""
    assert basic_resp.user.phone_number == ""
    assert basic_resp.user.first_name == ""
    assert basic_resp.user.last_name == ""
    assert dict(basic_resp.user.metadata) == {}

    basic_prof = await client.get_user_profile(
        str(user.global_user_id), bearer_token=basic_token
    )
    assert basic_prof.profile.display_name == "Alice W."
    assert basic_prof.profile.bio == ""
    assert dict(basic_prof.profile.preferences) == {}

    # Profile scope: gets email, first/last name, locale, bio, prefs; omits phone/metadata
    profile_token = make_jwt(
        sub="service-account-events",
        azp="lokoon-events-api",
        scope="users:read:profile",
        realm_roles=[],
    )
    prof_user_resp = await client.get_user(
        user_id=str(user.global_user_id), bearer_token=profile_token
    )
    assert prof_user_resp.user.email == "alice@lokoon.io"
    assert prof_user_resp.user.first_name == "Alice"
    assert prof_user_resp.user.last_name == "Wonder"
    assert prof_user_resp.user.locale == "fr"
    assert prof_user_resp.user.phone_number == ""
    assert dict(prof_user_resp.user.metadata) == {}

    prof_resp = await client.get_user_profile(
        str(user.global_user_id), bearer_token=profile_token
    )
    assert prof_resp.profile.bio == "Explorer of places"
    assert dict(prof_resp.profile.preferences) == {"theme": "dark"}

    # Full scope: gets phone_number and scrubbed metadata (password_hash stripped!)
    full_token = make_jwt(
        sub="service-account-iam",
        azp="lokoon-iam-management-api",
        scope="users:read:full",
        realm_roles=[],
    )
    full_resp = await client.get_user(user_id=str(user.global_user_id), bearer_token=full_token)
    assert full_resp.user.phone_number == "+15551234567"
    assert dict(full_resp.user.metadata) == {"tier": "gold"}
    assert "password_hash" not in dict(full_resp.user.metadata)


async def test_grpc_all_8_rpcs_end_to_end(
    grpc_channel_and_client: Any,
    make_jwt: Any,
) -> None:
    client, _, factory = grpc_channel_and_client
    user = await _seed_user(factory)
    svc_token = make_jwt(
        sub="service-account-iam",
        azp="lokoon-iam-management-api",
        scope="users:read users:write",
        realm_roles=[],
    )

    # 1. GetUser by keycloak_id, email, username
    by_kc = await client.get_user(keycloak_id=str(user.keycloak_user_id), bearer_token=svc_token)
    assert by_kc.user.id == str(user.global_user_id)
    by_email = await client.get_user(email="ALICE@LOKOON.IO", bearer_token=svc_token)
    assert by_email.user.id == str(user.global_user_id)
    by_uname = await client.get_user(username="alice.wonder", bearer_token=svc_token)
    assert by_uname.user.id == str(user.global_user_id)

    # 2. GetUsers
    missing_id = str(uuid4())
    batch = await client.get_users(
        [str(user.global_user_id), missing_id], bearer_token=svc_token
    )
    assert len(batch.users) == 1
    assert batch.not_found_ids == [missing_id]

    # 3. GetUserProfile
    prof = await client.get_user_profile(str(user.global_user_id), bearer_token=svc_token)
    assert prof.profile.city == "Paris"

    # 4. UpdateUserProfile (and verify outbox event emitted)
    upd = await client.update_user_profile(
        str(user.global_user_id),
        user_service_pb2.UserProfile(bio="Updated bio", city="Lyon"),
        ["bio", "city"],
        bearer_token=svc_token,
    )
    assert upd.profile.bio == "Updated bio"
    assert upd.profile.city == "Lyon"

    async with factory() as session:
        outbox = (
            await session.execute(
                select(OutboxEventModel).where(
                    OutboxEventModel.aggregate_id == str(user.global_user_id),
                    OutboxEventModel.event_type == "iam.user.updated",
                )
            )
        ).scalars().all()
        assert len(outbox) == 1
        assert outbox[0].payload["changed_fields"] == ["bio", "city"]

    # Reject secret keys in UpdateUserProfile preferences
    with pytest.raises(grpc.aio.AioRpcError) as sec_err:
        await client.update_user_profile(
            str(user.global_user_id),
            user_service_pb2.UserProfile(preferences={"totp_secret": "JBSWY3DPEHPK3PXP"}),
            ["preferences"],
            bearer_token=svc_token,
        )
    assert sec_err.value.code() == grpc.StatusCode.INVALID_ARGUMENT

    # 5. CheckUserStatus
    status_resp = await client.check_user_status(str(user.global_user_id), bearer_token=svc_token)
    assert status_resp.is_active is True
    assert status_resp.status == user_service_pb2.USER_STATUS_ACTIVE

    # 6. GetUserVerificationStatus
    ver_resp = await client.get_user_verification_status(
        str(user.global_user_id), bearer_token=svc_token
    )
    assert ver_resp.email_verified is True
    assert ver_resp.phone_verified is True
    assert ver_resp.mfa_enabled is True
    assert ver_resp.verification_level == user_service_pb2.VERIFICATION_LEVEL_MFA_ENABLED
    assert set(ver_resp.verified_factors) == {"email", "phone", "totp"}

    # 7. GetUserOrganizationMemberships (active only by default, or include_inactive)
    orgs_active = await client.get_user_organization_memberships(
        str(user.global_user_id), bearer_token=svc_token
    )
    assert len(orgs_active.memberships) == 1
    assert orgs_active.memberships[0].organization_slug == "lokoon-paris"

    orgs_all = await client.get_user_organization_memberships(
        str(user.global_user_id), include_inactive=True, bearer_token=svc_token
    )
    assert len(orgs_all.memberships) == 2

    # 8. GetUserPermissions (filtered by org and scope)
    perms_all = await client.get_user_permissions(
        str(user.global_user_id), bearer_token=svc_token
    )
    assert "developer" in perms_all.realm_roles
    assert "places.editor" in perms_all.client_roles
    assert "organization.admin" in perms_all.organization_roles
    assert "places:write" in perms_all.effective_permissions
    assert "events:publish" in perms_all.effective_permissions

    perms_events = await client.get_user_permissions(
        str(user.global_user_id),
        organization_id=str(user.primary_organization_id),
        service_scope="events",
        bearer_token=svc_token,
    )
    assert "events:publish" in perms_events.effective_permissions
    assert "places:write" not in perms_events.effective_permissions
