"""Tests for RBAC cycles, permission dependencies/conflicts, effective permissions, ABAC/ReBAC simulation, and SoD."""

from __future__ import annotations

import uuid

from httpx import AsyncClient


async def test_circular_role_and_group_detection(api_client: AsyncClient, token_factory) -> None:
    tok = token_factory(roles=["super_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    # Roles A -> B, then try updating A.parent_id = B -> cycle!
    r_a = (
        await api_client.post("/api/v1/roles", json={"name": "cycle_a", "hierarchy_level": 20}, headers=headers)
    ).json()
    r_b = (
        await api_client.post(
            "/api/v1/roles",
            json={"name": "cycle_b", "parent_id": r_a["id"], "hierarchy_level": 20},
            headers=headers,
        )
    ).json()

    cycle_resp = await api_client.patch(
        f"/api/v1/roles/{r_a['id']}",
        json={"parent_id": r_b["id"]},
        headers=headers,
    )
    assert cycle_resp.status_code == 422
    assert cycle_resp.json()["error"] == "circular_dependency"

    # Groups G1 -> G2 -> G3 -> G1
    g1 = (await api_client.post("/api/v1/groups", json={"name": "grp-1"}, headers=headers)).json()
    g2 = (
        await api_client.post(
            "/api/v1/groups",
            json={"name": "grp-2", "parent_group_id": g1["id"]},
            headers=headers,
        )
    ).json()
    g3 = (
        await api_client.post(
            "/api/v1/groups",
            json={"name": "grp-3", "parent_group_id": g2["id"]},
            headers=headers,
        )
    ).json()

    g_cycle = await api_client.patch(
        f"/api/v1/groups/{g1['id']}",
        json={"parent_group_id": g3["id"]},
        headers=headers,
    )
    assert g_cycle.status_code == 422
    assert g_cycle.json()["error"] == "circular_dependency"


async def test_permission_dependency_conflict_and_effective_calculation(
    api_client: AsyncClient, token_factory
) -> None:
    tok = token_factory(roles=["super_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    # Create mutually conflicting permissions and a dependent permission
    await api_client.post(
        "/api/v1/permissions",
        json={
            "key": "finance:payout:request",
            "category": "finance",
            "resource": "payout",
            "action": "request",
            "dependencies": [],
            "conflicts": ["finance:payout:approve"],
        },
        headers=headers,
    )
    await api_client.post(
        "/api/v1/permissions",
        json={
            "key": "finance:payout:approve",
            "category": "finance",
            "resource": "payout",
            "action": "approve",
            "dependencies": ["iam:roles:read"],
            "conflicts": ["finance:payout:request"],
        },
        headers=headers,
    )

    role = (
        await api_client.post("/api/v1/roles", json={"name": "finance_role", "hierarchy_level": 40}, headers=headers)
    ).json()

    # Missing dependency (iam:roles:read) -> 422
    dep_fail = await api_client.put(
        f"/api/v1/roles/{role['id']}/permissions",
        json={"permissions": [{"permission_key": "finance:payout:approve", "effect": "allow"}]},
        headers=headers,
    )
    assert dep_fail.status_code == 422
    assert dep_fail.json()["error"] == "permission_dependency_missing"

    # Conflicting permissions -> 409
    conflict_fail = await api_client.put(
        f"/api/v1/roles/{role['id']}/permissions",
        json={
            "permissions": [
                {"permission_key": "iam:roles:read", "effect": "allow"},
                {"permission_key": "finance:payout:request", "effect": "allow"},
                {"permission_key": "finance:payout:approve", "effect": "allow"},
            ]
        },
        headers=headers,
    )
    assert conflict_fail.status_code == 409
    assert conflict_fail.json()["error"] == "permission_conflict"

    # Valid parent role + child role + nested group effective permission calculation
    parent_role = (
        await api_client.post("/api/v1/roles", json={"name": "base_reader", "hierarchy_level": 20}, headers=headers)
    ).json()
    await api_client.put(
        f"/api/v1/roles/{parent_role['id']}/permissions",
        json={"permissions": [{"permission_key": "iam:roles:read", "effect": "allow"}]},
        headers=headers,
    )

    child_role = (
        await api_client.post(
            "/api/v1/roles",
            json={"name": "approver_child", "parent_id": parent_role["id"], "hierarchy_level": 40},
            headers=headers,
        )
    ).json()
    ok_bind = await api_client.put(
        f"/api/v1/roles/{child_role['id']}/permissions",
        json={"permissions": [{"permission_key": "finance:payout:approve", "effect": "allow"}]},
        headers=headers,
    )
    assert ok_bind.status_code == 200
    listed = await api_client.get(f"/api/v1/roles/{child_role['id']}/permissions", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["permissions"] == [{"key": "finance:payout:approve", "effect": "allow"}]
    assert listed.json()["built_in"] == []

    # Assign child_role to parent_group, add user to child_group
    pg = (await api_client.post("/api/v1/groups", json={"name": "finance-parent"}, headers=headers)).json()
    cg = (
        await api_client.post(
            "/api/v1/groups",
            json={"name": "finance-child", "parent_group_id": pg["id"]},
            headers=headers,
        )
    ).json()
    await api_client.post(
        f"/api/v1/groups/{pg['id']}/roles",
        json={"role_id": child_role["id"], "scope_type": "platform"},
        headers=headers,
    )
    user_id = str(uuid.uuid4())
    await api_client.post(f"/api/v1/groups/{cg['id']}/members", json={"user_id": user_id}, headers=headers)

    eff_resp = await api_client.get(f"/api/v1/users/{user_id}/effective-permissions", headers=headers)
    assert eff_resp.status_code == 200
    eff = eff_resp.json()
    assert "iam:roles:read" in eff["effective_permissions"]
    assert "finance:payout:approve" in eff["effective_permissions"]


async def test_policy_simulation_abac_rebac_and_deny_override(
    api_client: AsyncClient, token_factory
) -> None:
    tok = token_factory(roles=["super_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    # Allow owner/delegated verified users with MFA on published/draft listings
    p_allow = await api_client.post(
        "/api/v1/policies",
        json={
            "name": "places-owner-edit",
            "effect": "allow",
            "priority": 100,
            "resource_pattern": "places:listing",
            "action_pattern": "update",
            "require_verified": True,
            "min_auth_strength": "mfa",
            "allowed_resource_states": ["draft", "published"],
            "ownership_rule": "delegated_or_owner",
        },
        headers=headers,
    )
    assert p_allow.status_code == 201

    # Explicit deny when org_attrs.suspended == True
    p_deny = await api_client.post(
        "/api/v1/policies",
        json={
            "name": "deny-suspended-org",
            "effect": "deny",
            "priority": 10,
            "resource_pattern": "places:*",
            "action_pattern": "*",
            "org_attrs": {"suspended": True},
        },
        headers=headers,
    )
    assert p_deny.status_code == 201

    uid = str(uuid.uuid4())
    # Matching owner + verified + MFA + draft -> allow
    sim_ok = await api_client.post(
        "/api/v1/policies/simulate",
        json={
            "user_id": uid,
            "resource": "places:listing",
            "action": "update",
            "resource_state": "draft",
            "owner_id": uid,
            "verified": True,
            "amr": ["totp"],
            "org_attrs": {"suspended": False},
        },
        headers=headers,
    )
    assert sim_ok.status_code == 200
    assert sim_ok.json()["allowed"] is True
    assert "places-owner-edit" in sim_ok.json()["matched_allow_policies"]

    # Unverified user -> deny
    sim_unverified = await api_client.post(
        "/api/v1/policies/simulate",
        json={
            "user_id": uid,
            "resource": "places:listing",
            "action": "update",
            "resource_state": "draft",
            "owner_id": uid,
            "verified": False,
            "amr": ["totp"],
        },
        headers=headers,
    )
    assert sim_unverified.json()["allowed"] is False

    # Suspended org -> explicit deny overrides allow
    sim_deny = await api_client.post(
        "/api/v1/policies/simulate",
        json={
            "user_id": uid,
            "resource": "places:listing",
            "action": "update",
            "resource_state": "draft",
            "owner_id": uid,
            "verified": True,
            "amr": ["totp"],
            "org_attrs": {"suspended": True},
        },
        headers=headers,
    )
    assert sim_deny.json()["allowed"] is False
    assert "deny-suspended-org" in sim_deny.json()["matched_deny_policies"]


async def test_separation_of_duties_access_request_approval(
    api_client: AsyncClient, token_factory, idp_mock
) -> None:
    requester_id = str(uuid.uuid4())
    target_id = str(uuid.uuid4())
    idp_mock.users[target_id] = {"id": target_id}  # approving puts the role in the target's tokens
    approver_id = str(uuid.uuid4())

    req_tok = token_factory(sub=requester_id, roles=["iam_admin"], amr=["webauthn"])
    app_tok = token_factory(sub=approver_id, roles=["iam_admin"], amr=["webauthn"])
    tgt_tok = token_factory(sub=target_id, roles=["iam_admin"], amr=["webauthn"])

    roles_res = await api_client.get("/api/v1/roles", headers={"Authorization": f"Bearer {req_tok}"})
    dev_role = next(r for r in roles_res.json() if r["name"] == "developer")

    ar = (
        await api_client.post(
            "/api/v1/access-requests",
            json={
                "target_user_id": target_id,
                "role_id": dev_role["id"],
                "scope_type": "platform",
                "justification": "Incident response temporary elevation",
                "duration_minutes": 120,
            },
            headers={"Authorization": f"Bearer {req_tok}"},
        )
    ).json()

    # Self-approval by requester -> 403 separation_of_duties_violation
    sod1 = await api_client.post(
        f"/api/v1/access-requests/{ar['id']}/decide",
        json={"decision": "approved", "reason": "self"},
        headers={"Authorization": f"Bearer {req_tok}"},
    )
    assert sod1.status_code == 403
    assert sod1.json()["error"] == "separation_of_duties_violation"

    # Approval by target user -> 403 separation_of_duties_violation
    sod2 = await api_client.post(
        f"/api/v1/access-requests/{ar['id']}/decide",
        json={"decision": "approved", "reason": "target"},
        headers={"Authorization": f"Bearer {tgt_tok}"},
    )
    assert sod2.status_code == 403
    assert sod2.json()["error"] == "separation_of_duties_violation"

    # Independent approver -> approved & creates effective assignment
    ok = await api_client.post(
        f"/api/v1/access-requests/{ar['id']}/decide",
        json={"decision": "approved", "reason": "verified incident"},
        headers={"Authorization": f"Bearer {app_tok}"},
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "approved"
    assert ok.json()["approver_id"] == approver_id
