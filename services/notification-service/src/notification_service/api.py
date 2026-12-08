"""FastAPI routes for notification-service."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from lokoon_auth import (
    AuthenticatedPrincipal,
    InsufficientPermissionsError,
    get_correlation_id,
    require_auth,
    require_roles,
)
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from notification_service.config import Settings
from notification_service.schemas import (
    InAppNotificationResponse,
    NotificationRecordResponse,
    PaginatedInAppNotificationsResponse,
    PaginatedNotificationRecordsResponse,
    PushDeviceRegisterRequest,
    PushDeviceResponse,
    SendNotificationRequest,
    WebhookCreateRequest,
    WebhookCreateResponse,
    WebhookEndpointResponse,
    WebhookUpdateRequest,
)
from notification_service.service import (
    create_webhook_endpoint,
    delete_push_devices,
    delete_webhook_endpoint,
    deliver_notification,
    list_in_app_notifications,
    list_notification_records,
    list_push_devices,
    list_webhook_endpoints,
    mark_in_app_notification_read,
    register_push_device,
    update_webhook_endpoint,
)
from notification_service.ssrf import SSRFValidationError
from notification_service.templates import TemplateNotFoundError

SENDER_ROLES = (
    "super_admin",
    "platform_admin",
    "security_admin",
    "iam_admin",
    "support_admin",
    "iam_service",
    "notification_sender",
)
RECORDS_READ_ROLES = (
    "super_admin",
    "platform_admin",
    "security_admin",
    "iam_admin",
    "support_admin",
    "auditor",
)
WEBHOOK_ADMIN_ROLES = (
    "super_admin",
    "platform_admin",
    "security_admin",
    "iam_admin",
)


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    session_factory = request.app.state.session_factory
    async with session_factory() as session:
        yield session


def require_sender(
    principal: AuthenticatedPrincipal = Depends(require_auth()),
) -> AuthenticatedPrincipal:
    if principal.has_any_role(*SENDER_ROLES) or principal.has_scope("notifications:send"):
        return principal
    raise InsufficientPermissionsError(
        "Caller lacks notification sending role or scope",
        details={"required_roles": list(SENDER_ROLES), "required_scope": "notifications:send"},
    )


def _principal_user_ids(principal: AuthenticatedPrincipal) -> set[str]:
    ids = {principal.subject}
    if principal.global_user_id:
        ids.add(principal.global_user_id)
    if principal.idp_id:
        ids.add(principal.idp_id)
    return ids


ops_router = APIRouter(tags=["operations"])
notif_router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"])


@ops_router.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "notification-service"}


@ops_router.get("/readyz")
async def readyz(request: Request, response: Response) -> dict[str, object]:
    db_ok = False
    async def _ping() -> None:
        async with request.app.state.session_factory() as session:
            await session.execute(text("SELECT 1"))

    try:
        await asyncio.wait_for(_ping(), timeout=3)
        db_ok = True
    except Exception:
        db_ok = False

    consumer = getattr(request.app.state, "consumer", None)
    settings: Settings = request.app.state.settings
    rmq_ok = True if not settings.rabbitmq_enabled else bool(consumer and consumer.is_connected)

    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "database": "down", "rabbitmq": "ok" if rmq_ok else "down"}

    return {
        "status": "ready" if rmq_ok else "degraded",
        "database": "ok",
        "rabbitmq": "ok" if rmq_ok else "connecting",
    }


@ops_router.get("/metrics")
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@notif_router.post(
    "/send",
    response_model=NotificationRecordResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def send_notification(
    payload: SendNotificationRequest,
    request: Request,
    response: Response,
    _principal: AuthenticatedPrincipal = Depends(require_sender),
    session: AsyncSession = Depends(get_db_session),
) -> NotificationRecordResponse:
    if not payload.correlation_id:
        payload = payload.model_copy(update={"correlation_id": get_correlation_id()})

    try:
        record = await deliver_notification(
            session,
            payload,
            settings=request.app.state.settings,
            renderer=request.app.state.renderer,
            email_provider=request.app.state.email_provider,
            webhook_provider=request.app.state.webhook_provider,
        )
    except TemplateNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc

    if record.status == "sent":
        response.status_code = status.HTTP_201_CREATED
    return NotificationRecordResponse.model_validate(record)


@notif_router.put("/devices", response_model=PushDeviceResponse)
async def put_my_push_device(
    body: PushDeviceRegisterRequest,
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db_session),
) -> PushDeviceResponse:
    """Register or refresh this device's push token. Call on app start, after sign-in and
    whenever FCM/APNs rotates the token. Idempotent."""
    owner = principal.global_user_id or principal.subject
    device = await register_push_device(session, user_id=owner, body=body)
    return PushDeviceResponse.model_validate(device)


@notif_router.get("/devices", response_model=list[PushDeviceResponse])
async def get_my_push_devices(
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db_session),
) -> list[PushDeviceResponse]:
    rows = await list_push_devices(session, user_ids=_principal_user_ids(principal))
    return [PushDeviceResponse.model_validate(r) for r in rows]


@notif_router.delete("/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_my_push_device(
    device_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Unregister on sign-out. Only the owner can delete (404 otherwise, no existence leak)."""
    if not await delete_push_devices(
        session, user_ids=_principal_user_ids(principal), device_id=device_id
    ):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@notif_router.get("/users/{user_id}/devices", response_model=list[PushDeviceResponse])
async def get_user_push_devices(
    user_id: str,
    _: AuthenticatedPrincipal = Depends(require_sender),
    session: AsyncSession = Depends(get_db_session),
) -> list[PushDeviceResponse]:
    """For sending services (role or `notifications:send` scope): a user's active tokens."""
    rows = await list_push_devices(session, user_ids=[user_id], fresh_only=True)
    return [PushDeviceResponse.model_validate(r) for r in rows]


@notif_router.get("/in-app", response_model=PaginatedInAppNotificationsResponse)
async def get_my_in_app_notifications(
    unread_only: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedInAppNotificationsResponse:
    rows, total, unread_count = await list_in_app_notifications(
        session,
        user_ids=_principal_user_ids(principal),
        unread_only=unread_only,
        page=page,
        page_size=page_size,
    )
    return PaginatedInAppNotificationsResponse(
        items=[InAppNotificationResponse.model_validate(r) for r in rows],
        total=total,
        unread_count=unread_count,
        page=page,
        page_size=page_size,
        has_next=(page * page_size) < total,
    )


@notif_router.post("/in-app/{notification_id}/read", response_model=InAppNotificationResponse)
@notif_router.patch("/in-app/{notification_id}/read", response_model=InAppNotificationResponse)
async def read_in_app_notification(
    notification_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db_session),
) -> InAppNotificationResponse:
    from notification_service.models import InAppNotification

    existing = await session.get(InAppNotification, notification_id)
    if existing is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    if existing.user_id not in _principal_user_ids(principal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot mark another user's notification as read",
        )
    updated = await mark_in_app_notification_read(session, notification_id=notification_id)
    assert updated is not None
    return InAppNotificationResponse.model_validate(updated)


@notif_router.get("/records", response_model=PaginatedNotificationRecordsResponse)
async def get_notification_records(
    channel: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    recipient_id: str | None = None,
    template_key: str | None = None,
    correlation_id: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _principal: AuthenticatedPrincipal = Depends(require_roles(*RECORDS_READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedNotificationRecordsResponse:
    rows, total = await list_notification_records(
        session,
        channel=channel,
        status=status_filter,
        recipient_id=recipient_id,
        template_key=template_key,
        correlation_id=correlation_id,
        page=page,
        page_size=page_size,
    )
    return PaginatedNotificationRecordsResponse(
        items=[NotificationRecordResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        has_next=(page * page_size) < total,
    )


@notif_router.get("/webhooks", response_model=list[WebhookEndpointResponse])
async def get_webhooks(
    organization_id: str | None = None,
    _principal: AuthenticatedPrincipal = Depends(require_roles(*WEBHOOK_ADMIN_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> list[WebhookEndpointResponse]:
    rows = await list_webhook_endpoints(session, organization_id=organization_id)
    return [WebhookEndpointResponse.model_validate(r) for r in rows]


@notif_router.post(
    "/webhooks",
    response_model=WebhookCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_webhook(
    payload: WebhookCreateRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_roles(*WEBHOOK_ADMIN_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> WebhookCreateResponse:
    try:
        endpoint, raw_secret = await create_webhook_endpoint(
            session,
            payload,
            settings=request.app.state.settings,
            created_by=principal.username or principal.subject,
        )
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc

    return WebhookCreateResponse(
        endpoint=WebhookEndpointResponse.model_validate(endpoint),
        signing_secret=raw_secret,
    )


@notif_router.patch("/webhooks/{webhook_id}", response_model=WebhookEndpointResponse)
async def patch_webhook(
    webhook_id: UUID,
    payload: WebhookUpdateRequest,
    request: Request,
    _principal: AuthenticatedPrincipal = Depends(require_roles(*WEBHOOK_ADMIN_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> WebhookEndpointResponse:
    try:
        updated = await update_webhook_endpoint(
            session,
            webhook_id,
            payload,
            settings=request.app.state.settings,
        )
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc

    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    return WebhookEndpointResponse.model_validate(updated)


@notif_router.delete("/webhooks/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_webhook(
    webhook_id: UUID,
    _principal: AuthenticatedPrincipal = Depends(require_roles(*WEBHOOK_ADMIN_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    deleted = await delete_webhook_endpoint(session, webhook_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
