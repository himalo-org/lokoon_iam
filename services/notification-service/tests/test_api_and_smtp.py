"""REST API, BOLA/IDOR, SSRF endpoint, and SMTP provider tests."""

from __future__ import annotations

import httpx
import pytest
from notification_service.config import Settings
from notification_service.providers import SmtpEmailProvider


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


async def test_smtp_provider_uses_configured_server_credentials_and_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: dict = {}

    async def fake_send(msg, **kwargs):
        sent.update(kwargs, msg=msg)

    monkeypatch.setattr("notification_service.providers.aiosmtplib.send", fake_send)
    settings = Settings(
        SMTP_HOST="smtp.provider.test",
        SMTP_PORT=587,
        SMTP_USERNAME="mailer",
        SMTP_PASSWORD="test-only-smtp-pass",
        SMTP_START_TLS=True,
        SMTP_FROM_ADDRESS="no-reply@lokoon.test",
    )
    await SmtpEmailProvider(settings).send_email(
        to_address="user@lokoon.test", subject="Hi", text_body="t", html_body="<p>h</p>", correlation_id="cid-1"
    )
    assert (sent["hostname"], sent["port"], sent["username"], sent["password"]) == (
        "smtp.provider.test", 587, "mailer", "test-only-smtp-pass"
    )
    assert sent["start_tls"] is True and sent["use_tls"] is False
    assert sent["msg"]["From"].endswith("<no-reply@lokoon.test>")
    assert sent["msg"]["X-Correlation-ID"] == "cid-1"
