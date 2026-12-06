"""REST API, RBAC, export, and operational endpoint tests for audit-service."""

from __future__ import annotations

import csv
import io

import httpx


async def test_rbac_enforcement_on_audit_endpoints(audit_app, jwt_factory) -> None:
    user_token = jwt_factory(roles=["user"])
    auditor_token = jwt_factory(roles=["auditor"])
    sec_admin_token = jwt_factory(roles=["security_admin"])
    service_token = jwt_factory(roles=[], scopes="audit:write")

    transport = httpx.ASGITransport(app=audit_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Unauthenticated -> 401
        resp = await client.get("/api/v1/audit/logs")
        assert resp.status_code == 401

        # Regular user -> 403
        resp = await client.get(
            "/api/v1/audit/logs", headers={"Authorization": f"Bearer {user_token}"}
        )
        assert resp.status_code == 403

        resp = await client.post(
            "/api/v1/audit/events",
            headers={"Authorization": f"Bearer {user_token}"},
            json={
                "resource": "user",
                "action": "iam.user.created",
                "correlation_id": "cid-1",
            },
        )
        assert resp.status_code == 403

        # Internal service with audit:write scope -> 201
        resp = await client.post(
            "/api/v1/audit/events",
            headers={"Authorization": f"Bearer {service_token}"},
            json={
                "event_id": "evt-api-1",
                "actor_id": "svc-iam",
                "actor_type": "service",
                "target_id": "usr-100",
                "application": "lokoon-iam-management-api",
                "organization_id": "org-1",
                "resource": "role",
                "action": "iam.role.assigned",
                "result": "success",
                "correlation_id": "cid-api-1",
                "metadata": {"role_name": "security_admin", "password": "do_not_persist"},
            },
        )
        assert resp.status_code == 201
        body = resp.json()
        assert body["status"] == "recorded"
        assert body["alert_generated"] is True
        assert body["log"]["safe_metadata"]["password"] == "[REDACTED]"

        # Duplicate event_id -> 200 duplicate
        dup_resp = await client.post(
            "/api/v1/audit/events",
            headers={"Authorization": f"Bearer {service_token}"},
            json={
                "event_id": "evt-api-1",
                "resource": "role",
                "action": "iam.role.assigned",
                "correlation_id": "cid-api-1",
            },
        )
        assert dup_resp.status_code == 200
        assert dup_resp.json()["status"] == "duplicate"

        # Auditor can query, export CSV/JSON, and verify hash chain
        logs_resp = await client.get(
            "/api/v1/audit/logs?organization_id=org-1&q=role",
            headers={"Authorization": f"Bearer {auditor_token}"},
        )
        assert logs_resp.status_code == 200
        assert logs_resp.json()["total"] == 1

        csv_resp = await client.get(
            "/api/v1/audit/logs/export?format=csv",
            headers={"Authorization": f"Bearer {auditor_token}"},
        )
        assert csv_resp.status_code == 200
        assert csv_resp.headers["content-type"].startswith("text/csv")
        rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
        assert len(rows) == 1
        assert rows[0]["event_id"] == "evt-api-1"
        assert "do_not_persist" not in csv_resp.text

        json_resp = await client.get(
            "/api/v1/audit/logs/export?format=json",
            headers={"Authorization": f"Bearer {auditor_token}"},
        )
        assert json_resp.status_code == 200
        assert json_resp.json()["count"] == 1

        chain_resp = await client.get(
            "/api/v1/audit/verify-chain",
            headers={"Authorization": f"Bearer {auditor_token}"},
        )
        assert chain_resp.status_code == 200
        assert chain_resp.json()["valid"] is True
        assert chain_resp.json()["checked_count"] == 1

        # Security admin can view and acknowledge alert
        alerts_resp = await client.get(
            "/api/v1/audit/alerts?status=open",
            headers={"Authorization": f"Bearer {sec_admin_token}"},
        )
        assert alerts_resp.status_code == 200
        alerts = alerts_resp.json()["items"]
        assert len(alerts) == 1
        alert_id = alerts[0]["id"]

        patch_resp = await client.patch(
            f"/api/v1/audit/alerts/{alert_id}",
            headers={"Authorization": f"Bearer {sec_admin_token}"},
            json={"status": "acknowledged", "resolution_note": "Verified authorized elevation"},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["status"] == "acknowledged"
        assert patch_resp.json()["acknowledger"] is not None

        # Ops endpoints
        assert (await client.get("/healthz")).status_code == 200
        assert (await client.get("/readyz")).status_code == 200
        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "lokoon_audit_events_recorded_total" in metrics_resp.text


async def test_human_ingest_cannot_forge_actor(audit_app, jwt_factory) -> None:
    token = jwt_factory(sub="admin-real", roles=["iam_admin"])
    transport = httpx.ASGITransport(app=audit_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/audit/events",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "actor_id": "someone-else",
                "actor_type": "service",
                "resource": "user",
                "action": "iam.user.deleted",
                "correlation_id": "cid-forge",
            },
        )
        assert resp.status_code == 201
        log = resp.json()["log"]
        assert (log["actor_id"], log["actor_type"]) == ("admin-real", "user")
