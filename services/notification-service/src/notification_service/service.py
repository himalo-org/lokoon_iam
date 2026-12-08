"""Core notification delivery, retry tracking, in-app inbox, and webhook orchestration."""

from __future__ import annotations

import asyncio
import fnmatch
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import Select, and_, delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from notification_service.config import Settings
from notification_service.metrics import NOTIFICATIONS_RETRIES, NOTIFICATIONS_SENT
from notification_service.models import (
    InAppNotification,
    NotificationRecord,
    PushDevice,
    UserNotificationPreferencesCache,
    WebhookEndpoint,
)
from notification_service.providers import EmailProvider, WebhookProvider
from notification_service.schemas import (
    PushDeviceRegisterRequest,
    SendNotificationRequest,
    WebhookCreateRequest,
    WebhookUpdateRequest,
)
from notification_service.ssrf import (
    decrypt_webhook_secret,
    encrypt_webhook_secret,
    generate_webhook_secret,
    hash_webhook_secret,
    validate_webhook_url,
)
from notification_service.templates import NotificationTemplateRenderer

logger = logging.getLogger(__name__)

_SENSITIVE_CONTEXT_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "recovery_code",
        "recovery_codes",
        "totp_secret",
        "private_key",
        "code",
        "reset_token",
        "token",
    }
)


def _safe_summary(context: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for key, val in context.items():
        if str(key).lower() in _SENSITIVE_CONTEXT_KEYS:
            summary[str(key)] = "[REDACTED]"
        elif isinstance(val, dict):
            summary[str(key)] = _safe_summary(val)
        elif isinstance(val, (str, int, float, bool)) or val is None:
            summary[str(key)] = val
        else:
            summary[str(key)] = str(val)
    return summary


async def deliver_notification(
    session: AsyncSession,
    request: SendNotificationRequest,
    *,
    settings: Settings,
    renderer: NotificationTemplateRenderer,
    email_provider: EmailProvider,
    webhook_provider: WebhookProvider,
) -> NotificationRecord:
    """Render template, persist NotificationRecord, and deliver via email, in_app, or webhook."""
    prefs: UserNotificationPreferencesCache | None = None
    if request.recipient_id:
        prefs = await session.get(UserNotificationPreferencesCache, request.recipient_id)

    effective_locale = request.locale
    if prefs is not None and (not request.locale or request.locale == "en"):
        if prefs.preferred_language:
            effective_locale = prefs.preferred_language

    rendered = renderer.render(
        request.template_key,
        locale=effective_locale,
        context=request.context,
    )

    recipient_address = request.recipient_address
    if request.channel == "email" and not recipient_address and prefs is not None:
        recipient_address = prefs.email
    if request.channel == "in_app" and not recipient_address:
        recipient_address = request.recipient_id

    correlation_id = request.correlation_id or str(uuid4())
    now = datetime.now(UTC)

    record = NotificationRecord(
        id=uuid4(),
        channel=request.channel,
        template_key=rendered.template_key,
        locale=rendered.locale,
        recipient_id=request.recipient_id,
        recipient_address=recipient_address,
        subject=rendered.subject,
        status="pending",
        attempts=0,
        correlation_id=correlation_id,
        event_id=request.event_id,
        payload_summary=_safe_summary(request.context),
        created_at=now,
    )
    session.add(record)
    await session.flush()

    if request.channel == "in_app":
        target_user = request.recipient_id or recipient_address
        if not target_user:
            record.status = "failed"
            record.error_detail = "Missing recipient_id for in_app notification"
            NOTIFICATIONS_SENT.labels(
                channel="in_app", template_key=rendered.template_key, status="failed"
            ).inc()
            await session.commit()
            await session.refresh(record)
            return record

        in_app = InAppNotification(
            id=uuid4(),
            user_id=target_user,
            title=rendered.subject[:255],
            body=rendered.text_body,
            category=rendered.category,
            template_key=rendered.template_key,
            correlation_id=correlation_id,
            extra_metadata=_safe_summary(request.context),
            created_at=now,
        )
        session.add(in_app)
        record.status = "sent"
        record.attempts = 1
        record.sent_at = datetime.now(UTC)
        NOTIFICATIONS_SENT.labels(
            channel="in_app", template_key=rendered.template_key, status="sent"
        ).inc()
        await session.commit()
        await session.refresh(record)
        return record

    if request.channel == "email":
        if not recipient_address:
            record.status = "failed"
            record.error_detail = "Missing recipient email address"
            NOTIFICATIONS_SENT.labels(
                channel="email", template_key=rendered.template_key, status="failed"
            ).inc()
            await session.commit()
            await session.refresh(record)
            return record

        await _deliver_with_retries(
            session,
            record,
            max_attempts=settings.delivery_max_attempts,
            send_coro_factory=lambda: email_provider.send_email(
                to_address=recipient_address,
                subject=rendered.subject,
                text_body=rendered.text_body,
                html_body=rendered.html_body,
                correlation_id=correlation_id,
            ),
        )
        return record

    # Webhook channel
    if not recipient_address:
        record.status = "failed"
        record.error_detail = "Missing webhook target URL"
        NOTIFICATIONS_SENT.labels(
            channel="webhook", template_key=rendered.template_key, status="failed"
        ).inc()
        await session.commit()
        await session.refresh(record)
        return record

    payload_bytes = json.dumps(
        {
            "event_id": request.event_id or str(record.id),
            "template_key": rendered.template_key,
            "locale": rendered.locale,
            "correlation_id": correlation_id,
            "subject": rendered.subject,
            "recipient_id": request.recipient_id,
            "data": _safe_summary(request.context),
            "timestamp": now.isoformat(),
        },
        sort_keys=True,
    ).encode("utf-8")

    signing_secret: str | None = request.context.get("_webhook_secret")
    await _deliver_with_retries(
        session,
        record,
        max_attempts=settings.delivery_max_attempts,
        send_coro_factory=lambda: webhook_provider.dispatch_webhook(
            url=recipient_address,
            payload=payload_bytes,
            secret=signing_secret,
            event_type=str(request.context.get("event_type") or rendered.template_key),
            correlation_id=correlation_id,
        ),
    )
    return record


async def _deliver_with_retries(
    session: AsyncSession,
    record: NotificationRecord,
    *,
    max_attempts: int,
    send_coro_factory,
) -> None:
    last_error: str | None = None
    for attempt in range(1, max_attempts + 1):
        record.attempts = attempt
        try:
            await send_coro_factory()
            record.status = "sent"
            record.error_detail = None
            record.sent_at = datetime.now(UTC)
            NOTIFICATIONS_SENT.labels(
                channel=record.channel, template_key=record.template_key, status="sent"
            ).inc()
            await session.commit()
            await session.refresh(record)
            return
        except Exception as exc:
            last_error = str(exc)
            record.error_detail = last_error[:2000]
            if attempt < max_attempts:
                record.status = "retrying"
                NOTIFICATIONS_RETRIES.labels(
                    channel=record.channel, template_key=record.template_key
                ).inc()
                await session.commit()
                await asyncio.sleep(min(0.05 * attempt, 0.25))
            else:
                record.status = "failed"
                NOTIFICATIONS_SENT.labels(
                    channel=record.channel, template_key=record.template_key, status="failed"
                ).inc()
                await session.commit()
                await session.refresh(record)


async def dispatch_matching_webhooks(
    session: AsyncSession,
    *,
    event_type: str,
    template_key: str,
    correlation_id: str,
    event_id: str,
    recipient_id: str | None,
    context: dict[str, Any],
    settings: Settings,
    renderer: NotificationTemplateRenderer,
    email_provider: EmailProvider,
    webhook_provider: WebhookProvider,
) -> list[NotificationRecord]:
    """Find enabled WebhookEndpoints subscribed to event_type and dispatch signed payloads."""
    endpoints = list(
        (await session.execute(select(WebhookEndpoint).where(WebhookEndpoint.enabled.is_(True))))
        .scalars()
        .all()
    )
    records: list[NotificationRecord] = []
    for endpoint in endpoints:
        patterns = endpoint.events or []
        if not any(fnmatch.fnmatch(event_type, pat) for pat in patterns):
            continue
        raw_secret: str | None = None
        if endpoint.secret_encrypted:
            try:
                raw_secret = decrypt_webhook_secret(
                    endpoint.secret_encrypted, settings.webhook_signing_master_key
                )
            except Exception:
                raw_secret = None

        ctx = dict(context)
        ctx["event_type"] = event_type
        if raw_secret:
            ctx["_webhook_secret"] = raw_secret

        rec = await deliver_notification(
            session,
            SendNotificationRequest(
                channel="webhook",
                template_key=template_key,
                locale="en",
                recipient_id=recipient_id,
                recipient_address=endpoint.url,
                correlation_id=correlation_id,
                event_id=event_id,
                context=ctx,
            ),
            settings=settings,
            renderer=renderer,
            email_provider=email_provider,
            webhook_provider=webhook_provider,
        )
        records.append(rec)
    return records


async def upsert_user_preferences_cache(
    session: AsyncSession,
    *,
    user_id: str,
    email: str | None = None,
    preferred_language: str | None = None,
) -> UserNotificationPreferencesCache:
    existing = await session.get(UserNotificationPreferencesCache, user_id)
    now = datetime.now(UTC)
    if existing is None:
        existing = UserNotificationPreferencesCache(
            user_id=user_id,
            email=email,
            preferred_language=preferred_language or "en",
            updated_at=now,
        )
        session.add(existing)
    else:
        if email is not None:
            existing.email = email
        if preferred_language is not None:
            existing.preferred_language = preferred_language
        existing.updated_at = now
    await session.commit()
    await session.refresh(existing)
    return existing


async def list_in_app_notifications(
    session: AsyncSession,
    *,
    user_ids: set[str] | list[str] | tuple[str, ...],
    unread_only: bool = False,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[InAppNotification], int, int]:
    id_list = sorted({uid for uid in user_ids if uid})
    base_stmt: Select[tuple[InAppNotification]] = select(InAppNotification).where(
        InAppNotification.user_id.in_(id_list)
    )
    if unread_only:
        base_stmt = base_stmt.where(InAppNotification.read_at.is_(None))

    total = int(
        (await session.execute(select(func.count()).select_from(base_stmt.subquery()))).scalar_one()
        or 0
    )
    unread_count = int(
        (
            await session.execute(
                select(func.count(InAppNotification.id)).where(
                    InAppNotification.user_id.in_(id_list),
                    InAppNotification.read_at.is_(None),
                )
            )
        ).scalar_one()
        or 0
    )

    offset = (page - 1) * page_size
    rows = list(
        (
            await session.execute(
                base_stmt.order_by(InAppNotification.created_at.desc())
                .offset(offset)
                .limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    return rows, total, unread_count


async def mark_in_app_notification_read(
    session: AsyncSession,
    *,
    notification_id: UUID,
) -> InAppNotification | None:
    item = await session.get(InAppNotification, notification_id)
    if item is None:
        return None
    if item.read_at is None:
        item.read_at = datetime.now(UTC)
        await session.commit()
        await session.refresh(item)
    return item


async def list_notification_records(
    session: AsyncSession,
    *,
    channel: str | None = None,
    status: str | None = None,
    recipient_id: str | None = None,
    template_key: str | None = None,
    correlation_id: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[NotificationRecord], int]:
    stmt = select(NotificationRecord)
    conditions = []
    if channel:
        conditions.append(NotificationRecord.channel == channel)
    if status:
        conditions.append(NotificationRecord.status == status)
    if recipient_id:
        conditions.append(NotificationRecord.recipient_id == recipient_id)
    if template_key:
        conditions.append(NotificationRecord.template_key == template_key)
    if correlation_id:
        conditions.append(NotificationRecord.correlation_id == correlation_id)
    if conditions:
        stmt = stmt.where(and_(*conditions))

    total = int(
        (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
        or 0
    )
    offset = (page - 1) * page_size
    rows = list(
        (
            await session.execute(
                stmt.order_by(NotificationRecord.created_at.desc()).offset(offset).limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    return rows, total


async def create_webhook_endpoint(
    session: AsyncSession,
    req: WebhookCreateRequest,
    *,
    settings: Settings,
    created_by: str,
) -> tuple[WebhookEndpoint, str]:
    validated_url = validate_webhook_url(
        req.url,
        block_private=settings.block_private_webhooks,
        require_https=settings.is_production,
    )
    raw_secret = req.secret or generate_webhook_secret()
    now = datetime.now(UTC)
    endpoint = WebhookEndpoint(
        id=uuid4(),
        organization_id=req.organization_id,
        name=req.name,
        url=validated_url,
        secret_hmac_hash=hash_webhook_secret(raw_secret),
        secret_encrypted=encrypt_webhook_secret(raw_secret, settings.webhook_signing_master_key),
        events=list(req.events),
        enabled=req.enabled,
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    session.add(endpoint)
    await session.commit()
    await session.refresh(endpoint)
    return endpoint, raw_secret


async def list_webhook_endpoints(
    session: AsyncSession,
    *,
    organization_id: str | None = None,
) -> list[WebhookEndpoint]:
    stmt = select(WebhookEndpoint).order_by(WebhookEndpoint.created_at.desc())
    if organization_id:
        stmt = stmt.where(WebhookEndpoint.organization_id == organization_id)
    return list((await session.execute(stmt)).scalars().all())


async def update_webhook_endpoint(
    session: AsyncSession,
    webhook_id: UUID,
    req: WebhookUpdateRequest,
    *,
    settings: Settings,
) -> WebhookEndpoint | None:
    endpoint = await session.get(WebhookEndpoint, webhook_id)
    if endpoint is None:
        return None
    if req.url is not None:
        endpoint.url = validate_webhook_url(
            req.url,
            block_private=settings.block_private_webhooks,
            require_https=settings.is_production,
        )
    if req.name is not None:
        endpoint.name = req.name
    if req.events is not None:
        endpoint.events = list(req.events)
    if req.enabled is not None:
        endpoint.enabled = req.enabled
    endpoint.updated_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(endpoint)
    return endpoint


async def delete_webhook_endpoint(session: AsyncSession, webhook_id: UUID) -> bool:
    endpoint = await session.get(WebhookEndpoint, webhook_id)
    if endpoint is None:
        return False
    await session.delete(endpoint)
    await session.commit()
    return True


MAX_PUSH_DEVICES_PER_USER = 20
# FCM treats tokens unused for 270 days as expired; don't hand those to senders.
PUSH_TOKEN_STALE_AFTER = timedelta(days=270)


async def register_push_device(
    session: AsyncSession, *, user_id: str, body: PushDeviceRegisterRequest
) -> PushDevice:
    """Upsert by token: refreshes last_seen, and moves the token if another user had it."""
    for attempt in (1, 2):
        device = (
            await session.execute(select(PushDevice).where(PushDevice.token == body.token))
        ).scalar_one_or_none()
        now = datetime.now(UTC)
        if device is None:
            device = PushDevice(token=body.token, user_id=user_id, created_at=now)
            session.add(device)
        device.user_id = user_id
        device.platform = body.platform
        device.app_id = body.app_id
        device.device_name = body.device_name
        device.last_seen_at = now
        try:
            await session.flush()
            break
        except IntegrityError:  # same token registered concurrently: retry as an update
            await session.rollback()
            if attempt == 2:
                raise
    # Keep the newest N per user.
    extra = (
        await session.execute(
            select(PushDevice.id)
            .where(PushDevice.user_id == user_id)
            .order_by(PushDevice.last_seen_at.desc())
            .offset(MAX_PUSH_DEVICES_PER_USER)
        )
    ).scalars().all()
    if extra:
        await session.execute(delete(PushDevice).where(PushDevice.id.in_(extra)))
    await session.commit()
    await session.refresh(device)
    return device


async def list_push_devices(
    session: AsyncSession, *, user_ids: set[str] | list[str], fresh_only: bool = False
) -> list[PushDevice]:
    stmt = select(PushDevice).where(PushDevice.user_id.in_(sorted({u for u in user_ids if u})))
    if fresh_only:
        stmt = stmt.where(PushDevice.last_seen_at >= datetime.now(UTC) - PUSH_TOKEN_STALE_AFTER)
    return list((await session.execute(stmt.order_by(PushDevice.last_seen_at.desc()))).scalars())


async def delete_push_devices(
    session: AsyncSession,
    *,
    user_ids: set[str] | list[str],
    device_id: UUID | None = None,
    token: str | None = None,
) -> int:
    """Delete one device (by id or token) or, with neither, all devices of the users."""
    stmt = delete(PushDevice).where(PushDevice.user_id.in_(sorted({u for u in user_ids if u})))
    if device_id is not None:
        stmt = stmt.where(PushDevice.id == device_id)
    if token is not None:
        stmt = stmt.where(PushDevice.token == token)
    result = await session.execute(stmt)
    await session.commit()
    return int(result.rowcount or 0)
