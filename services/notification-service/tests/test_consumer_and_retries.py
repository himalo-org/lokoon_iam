"""Tests for RabbitMQ consumer, idempotency, retries, and webhook HMAC signing."""

from __future__ import annotations

import hashlib
import hmac

from conftest import FakeEmailProvider, FakeWebhookProvider
from lokoon_events.events import (
    CredentialsChangedPayload,
    IamEventType,
    SecurityAlertPayload,
    UserCreatedPayload,
    build_event,
)
from notification_service.consumer import NotificationEventConsumer
from notification_service.models import InAppNotification, NotificationRecord
from notification_service.schemas import SendNotificationRequest, WebhookCreateRequest
from notification_service.service import (
    create_webhook_endpoint,
    deliver_notification,
    upsert_user_preferences_cache,
)
from sqlalchemy import select


async def test_consumer_handles_events_idempotently_and_dispatches_webhooks(
    notif_app, monkeypatch
) -> None:
    # Allow public DNS check to succeed for test domain
    monkeypatch.setattr(
        "notification_service.ssrf._default_dns_resolver",
        lambda host, port: ["93.184.216.34"],
    )

    async with notif_app.state.session_factory() as session:
        await upsert_user_preferences_cache(
            session,
            user_id="usr-notif-1",
            email="aarav@example.com",
            preferred_language="ne",
        )
        endpoint, raw_secret = await create_webhook_endpoint(
            session,
            WebhookCreateRequest(
                name="SOC Webhook",
                url="https://soc.partner.example/events",
                events=["iam.security.*"],
            ),
            settings=notif_app.state.settings,
            created_by="admin-1",
        )
        assert endpoint.secret_hmac_hash != raw_secret

    consumer = NotificationEventConsumer(
        notif_app.state.settings,
        notif_app.state.session_factory,
        renderer=notif_app.state.renderer,
        email_provider=notif_app.state.email_provider,
        webhook_provider=notif_app.state.webhook_provider,
    )

    ev_created = build_event(
        event_type=IamEventType.USER_CREATED,
        aggregate_id="usr-notif-1",
        aggregate_version=1,
        correlation_id="cid-n-1",
        producer="user-service",
        payload=UserCreatedPayload(user_id="usr-notif-1", email_verified=False),
    )
    ev_cred = build_event(
        event_type=IamEventType.CREDENTIALS_CHANGED,
        aggregate_id="usr-notif-1",
        aggregate_version=2,
        correlation_id="cid-n-2",
        producer="iam-management-api",
        payload=CredentialsChangedPayload(
            user_id="usr-notif-1", credential_type="totp", action="added"
        ),
    )
    ev_alert = build_event(
        event_type=IamEventType.SECURITY_ALERT,
        aggregate_id="alert-n-1",
        aggregate_version=1,
        correlation_id="cid-n-3",
        producer="keycloak-listener",
        payload=SecurityAlertPayload(
            alert_id="alert-n-1",
            severity="high",
            category="impossible_travel",
            subject_id="usr-notif-1",
        ),
    )

    await consumer.handle_envelope(ev_created)
    await consumer.handle_envelope(ev_created)  # duplicate must be ignored
    await consumer.handle_envelope(ev_cred)
    await consumer.handle_envelope(ev_alert)

    async with notif_app.state.session_factory() as session:
        in_apps = list((await session.execute(select(InAppNotification))).scalars().all())
        records = list((await session.execute(select(NotificationRecord))).scalars().all())

    assert len(in_apps) == 3
    assert len(notif_app.state.email_provider.sent) == 3
    # User preference preferred_language="ne" should have rendered Nepali emails
    assert any("प्रमाणित" in m["subject"] or "MFA" in m["subject"] or "चेतावनी" in m["subject"] for m in notif_app.state.email_provider.sent)

    # Webhook should have fired once for iam.security.alert with valid HMAC-SHA256 signature
    dispatched = notif_app.state.webhook_provider.dispatched
    assert len(dispatched) == 1
    expected_sig = "sha256=" + hmac.new(
        raw_secret.encode("utf-8"), dispatched[0]["payload"], hashlib.sha256
    ).hexdigest()
    assert dispatched[0]["signature"] == expected_sig
    assert any(r.channel == "webhook" and r.status == "sent" for r in records)


async def test_email_delivery_retries_and_tracks_failure(notif_app) -> None:
    flaky_provider = FakeEmailProvider(fail_times=2)
    async with notif_app.state.session_factory() as session:
        rec_ok = await deliver_notification(
            session,
            SendNotificationRequest(
                channel="email",
                template_key="password_reset",
                locale="en",
                recipient_id="usr-retry-1",
                recipient_address="retry@example.com",
                correlation_id="cid-retry-ok",
            ),
            settings=notif_app.state.settings,
            renderer=notif_app.state.renderer,
            email_provider=flaky_provider,
            webhook_provider=FakeWebhookProvider(),
        )
        assert rec_ok.status == "sent"
        assert rec_ok.attempts == 3
        assert rec_ok.sent_at is not None

    always_bad = FakeEmailProvider(always_fail=True)
    async with notif_app.state.session_factory() as session:
        rec_fail = await deliver_notification(
            session,
            SendNotificationRequest(
                channel="email",
                template_key="password_reset",
                locale="en",
                recipient_id="usr-retry-2",
                recipient_address="fail@example.com",
                correlation_id="cid-retry-fail",
            ),
            settings=notif_app.state.settings,
            renderer=notif_app.state.renderer,
            email_provider=always_bad,
            webhook_provider=FakeWebhookProvider(),
        )
        assert rec_fail.status == "failed"
        assert rec_fail.attempts == 3
        assert "Simulated transient SMTP failure" in (rec_fail.error_detail or "")
