"""Async SMTP email provider (aiosmtplib / Mailpit) and SSRF-safe webhook dispatcher."""

from __future__ import annotations

from email.message import EmailMessage
from email.utils import formataddr
from typing import Protocol, runtime_checkable

import aiosmtplib
import httpx

from notification_service.config import Settings
from notification_service.ssrf import sign_webhook_payload, validate_webhook_url


@runtime_checkable
class EmailProvider(Protocol):
    async def send_email(
        self,
        *,
        to_address: str,
        subject: str,
        text_body: str,
        html_body: str,
        correlation_id: str | None = None,
    ) -> None: ...


class SmtpEmailProvider:
    """Async SMTP sender built on aiosmtplib (Mailpit locally or in Docker)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def send_email(
        self,
        *,
        to_address: str,
        subject: str,
        text_body: str,
        html_body: str,
        correlation_id: str | None = None,
    ) -> None:
        msg = EmailMessage()
        msg["From"] = formataddr((self.settings.smtp_from_name, self.settings.smtp_from_address))
        msg["To"] = to_address
        msg["Subject"] = subject
        if correlation_id:
            msg["X-Correlation-ID"] = correlation_id
        msg.set_content(text_body, subtype="plain", charset="utf-8")
        msg.add_alternative(html_body, subtype="html", charset="utf-8")

        await aiosmtplib.send(
            msg,
            hostname=self.settings.smtp_host,
            port=self.settings.smtp_port,
            username=self.settings.smtp_username or None,
            password=self.settings.smtp_password or None,
            use_tls=self.settings.smtp_use_tls,
            start_tls=self.settings.smtp_start_tls,
            timeout=self.settings.smtp_timeout_seconds,
        )


@runtime_checkable
class WebhookProvider(Protocol):
    async def dispatch_webhook(
        self,
        *,
        url: str,
        payload: bytes,
        secret: str | None,
        event_type: str,
        correlation_id: str,
    ) -> int: ...


class HttpWebhookProvider:
    """SSRF-protected async HTTP webhook sender with HMAC-SHA256 signing."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._http_client = http_client

    async def dispatch_webhook(
        self,
        *,
        url: str,
        payload: bytes,
        secret: str | None,
        event_type: str,
        correlation_id: str,
    ) -> int:
        # Re-validate right before sending to defend against DNS rebinding
        validate_webhook_url(
            url,
            block_private=self.settings.block_private_webhooks,
            require_https=self.settings.is_production,
        )

        headers = {
            "Content-Type": "application/json",
            "X-Lokoon-Event": event_type,
            "X-Correlation-ID": correlation_id,
        }
        if secret:
            headers["X-Lokoon-Signature-256"] = sign_webhook_payload(secret, payload)

        if self._http_client is not None:
            resp = await self._http_client.post(url, content=payload, headers=headers)
        else:
            async with httpx.AsyncClient(
                timeout=self.settings.webhook_timeout_seconds,
                follow_redirects=False,
            ) as client:
                resp = await client.post(url, content=payload, headers=headers)

        resp.raise_for_status()
        return resp.status_code
