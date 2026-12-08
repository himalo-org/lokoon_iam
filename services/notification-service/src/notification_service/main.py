"""FastAPI application entrypoint for Lokoon Notification Service."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from lokoon_auth import AuthConfig, JWTValidator, LokoonFastAPIAuth, RevokedTokenBloomFilter
from lokoon_events import follow_revocations
from starlette.responses import Response

from notification_service.api import notif_router, ops_router
from notification_service.config import Settings, get_settings
from notification_service.consumer import NotificationEventConsumer
from notification_service.db import create_engine_and_session_factory
from notification_service.metrics import NOTIF_REQUEST_LATENCY, setup_telemetry
from notification_service.providers import (
    EmailProvider,
    HttpWebhookProvider,
    SmtpEmailProvider,
    WebhookProvider,
)
from notification_service.templates import NotificationTemplateRenderer

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    *,
    jwt_validator: JWTValidator | None = None,
    email_provider: EmailProvider | None = None,
    webhook_provider: WebhookProvider | None = None,
) -> FastAPI:
    """Create and configure the FastAPI notification-service application."""
    cfg = settings or get_settings()
    engine, session_factory = create_engine_and_session_factory(
        cfg.database_url,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
    )
    renderer = NotificationTemplateRenderer()
    resolved_email = email_provider or SmtpEmailProvider(cfg)
    resolved_webhook = webhook_provider or HttpWebhookProvider(cfg)
    consumer = NotificationEventConsumer(
        cfg,
        session_factory,
        renderer=renderer,
        email_provider=resolved_email,
        webhook_provider=resolved_webhook,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        feed = None
        if cfg.rabbitmq_enabled:
            try:
                await consumer.start()
                rev = app.state.revocation_filter
                if rev is not None:  # every replica must see every revocation
                    feed = await follow_revocations(cfg.rabbitmq_url, rev.apply_event)
            except Exception as exc:  # pragma: no cover
                logger.warning("Failed to start RabbitMQ consumer on startup: %s", exc)
        yield
        if feed is not None:
            await feed.close()
        await consumer.close()
        await engine.dispose()

    app = FastAPI(
        title="Lokoon IAM Notification Service",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.renderer = renderer
    app.state.email_provider = resolved_email
    app.state.webhook_provider = resolved_webhook
    app.state.consumer = consumer

    validator = jwt_validator or JWTValidator(
        AuthConfig(
            issuer=cfg.auth_issuer,
            jwks_url=cfg.auth_jwks_url,
            audiences=cfg.audience_tuple,
        ),
        revocation_filter=RevokedTokenBloomFilter(),
    )
    app.state.revocation_filter = validator.revocation_filter
    LokoonFastAPIAuth(validator).configure_app(app)

    @app.middleware("http")
    async def prometheus_latency_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        start = time.perf_counter()
        response: Response = await call_next(request)
        elapsed = time.perf_counter() - start
        route = request.scope.get("route")
        route_path = getattr(route, "path", request.url.path)
        NOTIF_REQUEST_LATENCY.labels(
            method=request.method,
            path=route_path,
            status=str(response.status_code),
        ).observe(elapsed)
        return response

    setup_telemetry(app, cfg.service_name, cfg.otel_exporter_otlp_endpoint, cfg.otel_enabled)
    app.include_router(ops_router)
    app.include_router(notif_router)
    return app


app = create_app()
