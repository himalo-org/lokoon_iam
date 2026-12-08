"""Pydantic v2 request and response schemas for notification-service."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class SendNotificationRequest(BaseModel):
    """Explicit notification send request."""

    model_config = ConfigDict(extra="forbid")

    channel: Literal["email", "in_app", "webhook"] = "email"
    template_key: str = Field(min_length=1, max_length=128)
    locale: str = Field(default="en", max_length=16)
    recipient_id: str | None = Field(default=None, max_length=255)
    recipient_address: str | None = Field(default=None, max_length=512)
    correlation_id: str | None = Field(default=None, max_length=128)
    event_id: str | None = Field(default=None, max_length=128)
    context: dict[str, Any] = Field(default_factory=dict)


class NotificationRecordResponse(BaseModel):
    """Serialized delivery record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    channel: str
    template_key: str
    locale: str
    recipient_id: str | None
    recipient_address: str | None
    subject: str | None
    status: str
    attempts: int
    correlation_id: str
    event_id: str | None
    error_detail: str | None
    payload_summary: dict[str, Any]
    created_at: datetime
    sent_at: datetime | None


class PaginatedNotificationRecordsResponse(BaseModel):
    items: list[NotificationRecordResponse]
    total: int
    page: int
    page_size: int
    has_next: bool


class PushDeviceRegisterRequest(BaseModel):
    """Register or refresh this device's push token (call at app start and on token refresh)."""

    token: str = Field(min_length=16, max_length=4096, pattern=r"^[A-Za-z0-9_:\-.\[\]]+$")
    platform: Literal["android", "ios", "web"]
    app_id: str | None = Field(default=None, max_length=255)
    device_name: str | None = Field(default=None, max_length=128)


class PushDeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    user_id: str
    token: str
    platform: str
    app_id: str | None
    device_name: str | None
    created_at: datetime
    last_seen_at: datetime


class InAppNotificationResponse(BaseModel):
    """Serialized user in-app notification."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    user_id: str
    title: str
    body: str
    category: str
    template_key: str | None
    correlation_id: str | None
    extra_metadata: dict[str, Any]
    read_at: datetime | None
    created_at: datetime


class PaginatedInAppNotificationsResponse(BaseModel):
    items: list[InAppNotificationResponse]
    total: int
    unread_count: int
    page: int
    page_size: int
    has_next: bool


class WebhookCreateRequest(BaseModel):
    """Register a webhook subscription endpoint."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=2048)
    organization_id: str | None = Field(default=None, max_length=255)
    events: list[str] = Field(default_factory=lambda: ["iam.security.*"])
    enabled: bool = True
    secret: str | None = Field(default=None, min_length=16, max_length=256)


class WebhookUpdateRequest(BaseModel):
    """Update a webhook subscription endpoint."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    url: str | None = Field(default=None, min_length=1, max_length=2048)
    events: list[str] | None = None
    enabled: bool | None = None


class WebhookEndpointResponse(BaseModel):
    """Serialized webhook endpoint (never exposes encrypted secret or raw HMAC key)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: str | None
    name: str
    url: str
    events: list[str]
    enabled: bool
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class WebhookCreateResponse(BaseModel):
    """Returned once upon webhook creation with the plaintext signing secret."""

    endpoint: WebhookEndpointResponse
    signing_secret: str
