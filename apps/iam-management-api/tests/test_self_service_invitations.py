"""Tests for self-service organization invitations endpoints (/invitations/mine, accept, decline)."""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_self_service_organization_invitations_flow(
    api_client: AsyncClient,
    token_factory: Callable[..., str],
) -> None:
    admin_uid = str(uuid.uuid4())
    admin_token = token_factory(
        sub=admin_uid,
        roles=["iam_admin"],
        amr=["pwd", "totp"],
        acr="urn:keycloak:acr:mfa",
    )

    # Create organization
    org_resp = await api_client.post(
        "/api/v1/organizations",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"name": "Invite Test Org", "slug": f"invite-org-{uuid.uuid4().hex[:6]}"},
    )
    assert org_resp.status_code == 201
    org_id = org_resp.json()["id"]

    # Invite invitee@lokoon.dev
    invite_resp = await api_client.post(
        f"/api/v1/organizations/{org_id}/invitations",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"email": "invitee@lokoon.dev", "roles": ["organization.editor"]},
    )
    assert invite_resp.status_code == 201
    invitation_id = invite_resp.json()["id"]

    # Unverified email receives empty list and cannot accept
    unverified_token = token_factory(
        sub=str(uuid.uuid4()),
        roles=["user"],
        extra_claims={"email": "invitee@lokoon.dev", "email_verified": False},
    )
    mine_unverified = await api_client.get(
        "/api/v1/organizations/invitations/mine",
        headers={"Authorization": f"Bearer {unverified_token}"},
    )
    assert mine_unverified.status_code == 200
    assert mine_unverified.json() == []

    # Verified invitee sees and accepts the invitation
    invitee_uid = str(uuid.uuid4())
    verified_token = token_factory(
        sub=invitee_uid,
        roles=["user"],
        extra_claims={"email": "invitee@lokoon.dev", "email_verified": True},
    )
    mine_resp = await api_client.get(
        "/api/v1/organizations/invitations/mine",
        headers={"Authorization": f"Bearer {verified_token}"},
    )
    assert mine_resp.status_code == 200
    assert len(mine_resp.json()) == 1
    assert mine_resp.json()[0]["id"] == invitation_id

    accept_resp = await api_client.post(
        f"/api/v1/organizations/invitations/{invitation_id}/accept",
        headers={"Authorization": f"Bearer {verified_token}"},
    )
    assert accept_resp.status_code == 200
    assert accept_resp.json()["status"] == "accepted"

    # Invitee is now listed in org members
    members_resp = await api_client.get(
        f"/api/v1/organizations/{org_id}/members",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert members_resp.status_code == 200
    assert any(m["user_id"] == invitee_uid for m in members_resp.json())

    # Second invitation can be declined cleanly
    second_inv = await api_client.post(
        f"/api/v1/organizations/{org_id}/invitations",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"email": "invitee@lokoon.dev", "roles": ["organization.viewer"]},
    )
    assert second_inv.status_code == 201
    decline_resp = await api_client.post(
        f"/api/v1/organizations/invitations/{second_inv.json()['id']}/decline",
        headers={"Authorization": f"Bearer {verified_token}"},
    )
    assert decline_resp.status_code == 200
    assert decline_resp.json()["status"] == "declined"
