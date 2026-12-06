"""REST API, BOLA/IDOR, SSRF endpoint, and real Mailpit SMTP delivery tests."""

from __future__ import annotations

import os
from uuid import uuid4

import httpx
import pytest
from notification_service.config import Settings
from notification_service.providers import SmtpEmailProvider
from notification_service.templates import NotificationTemplateRenderer


async def test_notification_rest_api_and_bola_protection(notif_app, jwt_factory, monkeypatch) -> None:
    monkeypatch.setattr(
        "notification_service.ssrf._default_dns_resolver",
        lambda host, port: ["93.184.216.34"],
    )

    user1_token = jwt_factory(sub="user-1", roles=["user"])
    user2_token = jwt_factory(sub="user-2", roles=["user"])
    admin_token = jwt_factory(sub="admin-1", roles=["iam_admin"])

    transport = httpx.ASGITransport(app=notif_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Regular user cannot call /send
        resp = await client.post(
            "/api/v1/notifications/send",
            headers={"Authorization": f"Bearer {user1_token}"},
            json={
                "channel": "in_app",
                "template_key": "new_device_login",
                "recipient_id": "user-1",
            },
        )
        assert resp.status_code == 403

        # Admin sends in-app notification to user-1
        resp = await client.post(
            "/api/v1/notifications/send",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "channel": "in_app",
                "template_key": "new_device_login",
                "locale": "en",
                "recipient_id": "user-1",
                "context": {"device": "Firefox Linux", "location": "Kathmandu"},
            },
        )
        assert resp.status_code == 201
        assert resp.json()["status"] == "sent"

        # user-1 reads their in-app notifications
        inbox = await client.get(
            "/api/v1/notifications/in-app?unread_only=true",
            headers={"Authorization": f"Bearer {user1_token}"},
        )
        assert inbox.status_code == 200
        data = inbox.json()
        assert data["total"] == 1
        assert data["unread_count"] == 1
        notif_id = data["items"][0]["id"]

        # BOLA check: user-2 cannot mark user-1's notification as read
        bola = await client.post(
            f"/api/v1/notifications/in-app/{notif_id}/read",
            headers={"Authorization": f"Bearer {user2_token}"},
        )
        assert bola.status_code == 403

        # user-1 marks own notification as read
        read_resp = await client.post(
            f"/api/v1/notifications/in-app/{notif_id}/read",
            headers={"Authorization": f"Bearer {user1_token}"},
        )
        assert read_resp.status_code == 200
        assert read_resp.json()["read_at"] is not None

        # Records endpoint
        rec_resp = await client.get(
            "/api/v1/notifications/records?channel=in_app",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert rec_resp.status_code == 200
        assert rec_resp.json()["total"] == 1

        # Webhook SSRF check blocks private/loopback URLs
        ssrf_resp = await client.post(
            "/api/v1/notifications/webhooks",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "name": "Evil Internal",
                "url": "https://169.254.169.254/latest/meta-data/",
                "events": ["iam.security.*"],
            },
        )
        assert ssrf_resp.status_code == 422

        # Valid webhook registers and does not leak secret on GET
        wh_resp = await client.post(
            "/api/v1/notifications/webhooks",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "name": "Valid SIEM",
                "url": "https://siem.partner.example/hook",
                "events": ["iam.security.*"],
            },
        )
        assert wh_resp.status_code == 201
        assert wh_resp.json()["signing_secret"].startswith("whsec_")

        wh_list = await client.get(
            "/api/v1/notifications/webhooks",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert wh_list.status_code == 200
        assert "signing_secret" not in wh_list.text
        assert "secret_encrypted" not in wh_list.text

        # Ops endpoints
        assert (await client.get("/healthz")).status_code == 200
        assert (await client.get("/readyz")).status_code == 200
        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "lokoon_notifications_sent_total" in metrics_resp.text


async def test_real_mailpit_smtp_delivery() -> None:
    smtp_host = os.getenv("TEST_MAILPIT_SMTP_HOST", "127.0.0.1")
    smtp_port = int(os.getenv("TEST_MAILPIT_SMTP_PORT", "1026"))
    mailpit_ui_url = os.getenv("TEST_MAILPIT_UI_URL", "http://127.0.0.1:8026")

    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            probe = await client.get(f"{mailpit_ui_url}/api/v1/messages")
            probe.raise_for_status()
    except Exception as exc:
        pytest.skip(f"Mailpit not reachable at {mailpit_ui_url}: {exc}")

    settings = Settings(
        smtp_host=smtp_host,
        smtp_port=smtp_port,
        smtp_from_address="no-reply@lokoon.local",
        smtp_from_name="Lokoon Identity",
        smtp_use_tls=False,
        smtp_start_tls=False,
    )
    provider = SmtpEmailProvider(settings)
    renderer = NotificationTemplateRenderer()
    unique_tag = str(uuid4())
    recipient = f"verify-{unique_tag[:8]}@lokoon.test"
    rendered = renderer.render(
        "email_verification",
        locale="en",
        context={
            "recipient_name": "Mailpit Tester",
            "code": f"CODE-{unique_tag[:6]}",
            "action_url": f"http://localhost:3101/verify?token={unique_tag}",
        },
    )

    await provider.send_email(
        to_address=recipient,
        subject=rendered.subject,
        text_body=rendered.text_body,
        html_body=rendered.html_body,
        correlation_id=f"cid-mailpit-{unique_tag}",
    )

    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(f"{mailpit_ui_url}/api/v1/search?query=to:{recipient}")
        resp.raise_for_status()
        payload = resp.json()
        messages = payload.get("messages", [])
        assert len(messages) >= 1
        assert messages[0]["Subject"] == rendered.subject
