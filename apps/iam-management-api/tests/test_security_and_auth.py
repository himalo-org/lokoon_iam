"""Security tests: token validation, step-up MFA, tenant isolation, privilege escalation, impersonation, and metrics."""

from __future__ import annotations

import uuid

import jwt
from httpx import AsyncClient


async def test_health_ready_metrics_and_correlation_id(api_client: AsyncClient) -> None:
    res = await api_client.get("/healthz", headers={"X-Correlation-ID": "corr-test-123"})
    assert res.status_code == 200
    assert res.headers["x-correlation-id"] == "corr-test-123"

    ready = await api_client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["database"] == "connected"

    metrics = await api_client.get("/metrics")
    assert metrics.status_code == 200
    body = metrics.text
    assert "iam_http_requests_total" in body
    # Ensure no high-cardinality PII labels
    assert "user_id=" not in body
    assert "email=" not in body


async def test_rejects_unauthenticated_expired_wrong_audience_and_id_tokens(
    api_client: AsyncClient, token_factory, rsa_keys
) -> None:
    # Missing token
    r1 = await api_client.get("/api/v1/applications")
    assert r1.status_code == 401

    # Expired token
    expired = token_factory(roles=["super_admin"], exp_offset_seconds=-120)
    r2 = await api_client.get("/api/v1/applications", headers={"Authorization": f"Bearer {expired}"})
    assert r2.status_code == 401
    assert r2.json()["error"] == "token_expired"

    # Wrong audience token
    wrong_aud = token_factory(roles=["super_admin"], aud="lokoon-places-api")
    r3 = await api_client.get("/api/v1/applications", headers={"Authorization": f"Bearer {wrong_aud}"})
    assert r3.status_code == 401
    assert r3.json()["error"] == "invalid_audience"

    # ID token rejected
    id_tok = token_factory(roles=["super_admin"], typ="ID")
    r4 = await api_client.get("/api/v1/applications", headers={"Authorization": f"Bearer {id_tok}"})
    assert r4.status_code == 401

    # alg=none rejected
    none_tok = jwt.encode(
        {"sub": str(uuid.uuid4()), "iss": "http://localhost:8005/realms/lokoon", "aud": "lokoon-iam-management-api", "exp": 9999999999},
        key=None,
        algorithm="none",
    )
    r5 = await api_client.get("/api/v1/applications", headers={"Authorization": f"Bearer {none_tok}"})
    assert r5.status_code == 401

    # Standard user denied by default
    user_tok = token_factory(roles=["user"])
    r6 = await api_client.get("/api/v1/applications", headers={"Authorization": f"Bearer {user_tok}"})
    assert r6.status_code == 403


async def test_step_up_mfa_enforced_on_sensitive_endpoints(
    api_client: AsyncClient, token_factory
) -> None:
    # Missing amr/acr -> 403 step_up_mfa_required
    no_mfa = token_factory(roles=["iam_admin"], amr=["pwd"], auth_time_offset_seconds=-10)
    r1 = await api_client.post(
        "/api/v1/roles",
        json={"name": "custom_role_no_mfa", "scope_type": "platform", "hierarchy_level": 20},
        headers={"Authorization": f"Bearer {no_mfa}"},
    )
    assert r1.status_code == 403
    assert r1.json()["error"] == "step_up_mfa_required"

    # Stale auth_time (> 900s default) -> 403 step_up_mfa_required
    stale_mfa = token_factory(roles=["iam_admin"], amr=["totp"], auth_time_offset_seconds=-1200)
    r2 = await api_client.post(
        "/api/v1/roles",
        json={"name": "custom_role_stale", "scope_type": "platform", "hierarchy_level": 20},
        headers={"Authorization": f"Bearer {stale_mfa}"},
    )
    assert r2.status_code == 403
    assert r2.json()["error"] == "step_up_mfa_required"

    # Fresh WebAuthn MFA -> succeeds
    fresh_mfa = token_factory(roles=["iam_admin"], amr=["webauthn"], auth_time_offset_seconds=-15)
    r3 = await api_client.post(
        "/api/v1/roles",
        json={"name": "custom_role_ok", "scope_type": "platform", "hierarchy_level": 20},
        headers={"Authorization": f"Bearer {fresh_mfa}"},
    )
    assert r3.status_code == 201


async def test_tenant_isolation_between_organizations(
    api_client: AsyncClient, token_factory
) -> None:
    super_tok = token_factory(roles=["super_admin"], amr=["webauthn"])
    org_a_resp = await api_client.post(
        "/api/v1/organizations",
        json={"slug": "acme-hotels", "name": "Acme Hotels"},
        headers={"Authorization": f"Bearer {super_tok}"},
    )
    org_b_resp = await api_client.post(
        "/api/v1/organizations",
        json={"slug": "beta-events", "name": "Beta Events"},
        headers={"Authorization": f"Bearer {super_tok}"},
    )
    org_a_id = org_a_resp.json()["id"]
    org_b_id = org_b_resp.json()["id"]

    org_a_admin_id = str(uuid.uuid4())
    add_member = await api_client.put(
        f"/api/v1/organizations/{org_a_id}/members",
        json={"user_id": org_a_admin_id, "roles": ["organization.admin"], "status": "active"},
        headers={"Authorization": f"Bearer {super_tok}"},
    )
    assert add_member.status_code == 200

    org_a_admin_tok = token_factory(
        sub=org_a_admin_id,
        roles=[],
        org_id=org_a_id,
        org_roles=["organization.admin"],
        amr=["totp"],
    )

    # Can read & update Org A
    assert (
        await api_client.get(
            f"/api/v1/organizations/{org_a_id}",
            headers={"Authorization": f"Bearer {org_a_admin_tok}"},
        )
    ).status_code == 200

    # Cannot read or mutate Org B
    cross_read = await api_client.get(
        f"/api/v1/organizations/{org_b_id}",
        headers={"Authorization": f"Bearer {org_a_admin_tok}"},
    )
    assert cross_read.status_code == 403
    assert cross_read.json()["error"] == "tenant_isolation_violation"

    cross_write = await api_client.patch(
        f"/api/v1/organizations/{org_b_id}",
        json={"name": "Hijacked Org B"},
        headers={"Authorization": f"Bearer {org_a_admin_tok}"},
    )
    assert cross_write.status_code == 403
    assert cross_write.json()["error"] == "tenant_isolation_violation"


async def test_privilege_escalation_rejected_and_impersonation_disabled(
    api_client: AsyncClient, token_factory
) -> None:
    iam_admin_tok = token_factory(roles=["iam_admin"], amr=["webauthn"])

    # Cannot create a role higher than iam_admin's own rank (80)
    r1 = await api_client.post(
        "/api/v1/roles",
        json={"name": "ultra_admin", "scope_type": "platform", "hierarchy_level": 95},
        headers={"Authorization": f"Bearer {iam_admin_tok}"},
    )
    assert r1.status_code == 403
    assert r1.json()["error"] == "privilege_escalation_denied"

    # Fetch super_admin role id and try assigning it as iam_admin -> rejected
    roles_res = await api_client.get("/api/v1/roles", headers={"Authorization": f"Bearer {iam_admin_tok}"})
    super_role = next(r for r in roles_res.json() if r["name"] == "super_admin")

    assign_res = await api_client.post(
        "/api/v1/assignments",
        json={"user_id": str(uuid.uuid4()), "role_id": super_role["id"], "scope_type": "platform"},
        headers={"Authorization": f"Bearer {iam_admin_tok}"},
    )
    assert assign_res.status_code == 403
    assert assign_res.json()["error"] == "privilege_escalation_denied"

    # Impersonation disabled by default
    imp_res = await api_client.post(
        f"/api/v1/users/{uuid.uuid4()}/impersonate",
        headers={"Authorization": f"Bearer {iam_admin_tok}"},
    )
    assert imp_res.status_code == 403
    assert imp_res.json()["error"] == "impersonation_disabled"


async def test_org_admin_and_manager_tenant_and_escalation_boundaries(
    api_client: AsyncClient, token_factory
) -> None:
    super_tok = token_factory(roles=["super_admin"], amr=["webauthn"])
    super_headers = {"Authorization": f"Bearer {super_tok}"}

    org_a = (
        await api_client.post("/api/v1/organizations", json={"slug": "org-a", "name": "Org A"}, headers=super_headers)
    ).json()
    org_b = (
        await api_client.post("/api/v1/organizations", json={"slug": "org-b", "name": "Org B"}, headers=super_headers)
    ).json()

    org_a_admin_id = str(uuid.uuid4())
    org_a_mgr_id = str(uuid.uuid4())
    await api_client.put(
        f"/api/v1/organizations/{org_a['id']}/members",
        json={"user_id": org_a_admin_id, "roles": ["organization.admin"], "status": "active"},
        headers=super_headers,
    )
    await api_client.put(
        f"/api/v1/organizations/{org_a['id']}/members",
        json={"user_id": org_a_mgr_id, "roles": ["organization.manager"], "status": "active"},
        headers=super_headers,
    )

    # Create groups and service accounts in Org A, Org B, and global (None)
    grp_a = (
        await api_client.post(
            "/api/v1/groups", json={"name": "grp-a", "organization_id": org_a["id"]}, headers=super_headers
        )
    ).json()
    await api_client.post(
        "/api/v1/groups", json={"name": "grp-b", "organization_id": org_b["id"]}, headers=super_headers
    )
    await api_client.post("/api/v1/groups", json={"name": "grp-global"}, headers=super_headers)

    apps = (await api_client.get("/api/v1/applications", headers=super_headers)).json()
    app_id = apps[0]["id"]
    await api_client.post(
        "/api/v1/service-accounts",
        json={"application_id": app_id, "client_id": "sa-org-a", "name": "SA A", "organization_id": org_a["id"]},
        headers=super_headers,
    )
    await api_client.post(
        "/api/v1/service-accounts",
        json={"application_id": app_id, "client_id": "sa-org-b", "name": "SA B", "organization_id": org_b["id"]},
        headers=super_headers,
    )

    org_a_admin_tok = token_factory(
        sub=org_a_admin_id, roles=[], org_id=org_a["id"], org_roles=["organization.admin"], amr=["webauthn"]
    )
    admin_headers = {"Authorization": f"Bearer {org_a_admin_tok}"}

    roles_list = (await api_client.get("/api/v1/roles", headers=super_headers)).json()
    support_role = next(r for r in roles_list if r["name"] == "support_admin")
    org_member_role = next(r for r in roles_list if r["name"] == "organization.member")

    # 1. Org admin CANNOT assign platform role or create platform JIT request or assign platform role to group
    bad_assign = await api_client.post(
        "/api/v1/assignments",
        json={"user_id": str(uuid.uuid4()), "role_id": support_role["id"], "scope_type": "platform"},
        headers=admin_headers,
    )
    assert bad_assign.status_code == 403

    bad_jit = await api_client.post(
        "/api/v1/access-requests",
        json={
            "target_user_id": str(uuid.uuid4()),
            "role_id": support_role["id"],
            "scope_type": "platform",
            "justification": "Attempt platform JIT",
        },
        headers=admin_headers,
    )
    assert bad_jit.status_code == 403

    bad_grp_role = await api_client.post(
        f"/api/v1/groups/{grp_a['id']}/roles",
        json={"role_id": support_role["id"], "scope_type": "platform"},
        headers=admin_headers,
    )
    assert bad_grp_role.status_code == 403

    # Allowed: assign organization.member inside Org A
    ok_assign = await api_client.post(
        "/api/v1/assignments",
        json={
            "user_id": str(uuid.uuid4()),
            "role_id": org_member_role["id"],
            "scope_type": "organization",
            "scope_id": org_a["id"],
        },
        headers=admin_headers,
    )
    assert ok_assign.status_code == 201

    # 2. Cross-tenant isolation on list & org-less endpoints
    visible_groups = (await api_client.get("/api/v1/groups", headers=admin_headers)).json()
    assert [g["name"] for g in visible_groups] == ["grp-a"]

    visible_sas = (await api_client.get("/api/v1/service-accounts", headers=admin_headers)).json()
    assert [s["client_id"] for s in visible_sas] == ["sa-org-a"]

    assert (
        await api_client.post("/api/v1/groups", json={"name": "global-attempt"}, headers=admin_headers)
    ).status_code == 403
    assert (
        await api_client.post(
            "/api/v1/service-accounts",
            json={"application_id": app_id, "client_id": "sa-global", "name": "SA Global"},
            headers=admin_headers,
        )
    ).status_code == 403
    assert (
        await api_client.get(f"/api/v1/users/{org_a_admin_id}/effective-permissions", headers=admin_headers)
    ).status_code == 403
    assert (
        await api_client.get(
            f"/api/v1/users/{org_a_admin_id}/effective-permissions?organization_id={org_a['id']}",
            headers=admin_headers,
        )
    ).status_code == 200

    # 3. Organization manager (rank 55) CANNOT elevate member to organization.owner (80) or super_admin (100)
    org_a_mgr_tok = token_factory(
        sub=org_a_mgr_id, roles=[], org_id=org_a["id"], org_roles=["organization.manager"], amr=["webauthn"]
    )
    mgr_headers = {"Authorization": f"Bearer {org_a_mgr_tok}"}

    elevate_owner = await api_client.put(
        f"/api/v1/organizations/{org_a['id']}/members",
        json={"user_id": str(uuid.uuid4()), "roles": ["organization.owner"], "status": "active"},
        headers=mgr_headers,
    )
    assert elevate_owner.status_code == 403
    assert elevate_owner.json()["error"] == "privilege_escalation_denied"

    elevate_super = await api_client.put(
        f"/api/v1/organizations/{org_a['id']}/members",
        json={"user_id": str(uuid.uuid4()), "roles": ["super_admin"], "status": "active"},
        headers=mgr_headers,
    )
    assert elevate_super.status_code == 403
    assert elevate_super.json()["error"] == "privilege_escalation_denied"

    invite_owner = await api_client.post(
        f"/api/v1/organizations/{org_a['id']}/invitations",
        json={"email": "newowner@example.com", "roles": ["organization.owner"]},
        headers=mgr_headers,
    )
    assert invite_owner.status_code == 403


async def test_client_role_named_like_platform_role_grants_nothing(
    api_client: AsyncClient, token_factory
) -> None:
    # A client role that merely shares a platform role's name must not confer platform admin.
    tok = token_factory(
        roles=[],
        amr=["webauthn"],
        extra_claims={"resource_access": {"some-app": {"roles": ["super_admin", "platform_admin"]}}},
    )
    resp = await api_client.post(
        "/api/v1/organizations",
        json={"slug": "confused-deputy", "name": "Should not exist"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert resp.status_code == 403


async def test_org_role_rank_is_scoped_to_target_org(api_client: AsyncClient, token_factory) -> None:
    super_headers = {"Authorization": f"Bearer {token_factory(roles=['super_admin'], amr=['webauthn'])}"}
    created = await api_client.post(
        "/api/v1/organizations", json={"slug": "org-rank-b", "name": "Org Rank B"}, headers=super_headers
    )
    assert created.status_code == 201, created.text
    org_b = created.json()
    user_id = str(uuid.uuid4())
    await api_client.put(
        f"/api/v1/organizations/{org_b['id']}/members",
        json={"user_id": user_id, "roles": ["organization.viewer"], "status": "active"},
        headers=super_headers,
    )
    org_admin_role = next(
        r for r in (await api_client.get("/api/v1/roles", headers=super_headers)).json()
        if r["name"] == "organization.admin"
    )
    # Owner somewhere (unscoped org_roles claim), but only a viewer in org B.
    tok = token_factory(sub=user_id, roles=[], org_roles=["organization.owner"], amr=["webauthn"])
    resp = await api_client.post(
        "/api/v1/assignments",
        json={
            "user_id": str(uuid.uuid4()),
            "role_id": org_admin_role["id"],
            "scope_type": "organization",
            "scope_id": org_b["id"],
        },
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert resp.status_code == 403
