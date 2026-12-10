"""FastAPI application entrypoint for Lokoon IAM Management API."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from lokoon_auth import (
    AuthConfig,
    CorrelationIdMiddleware,
    JWTValidator,
    RevokedTokenBloomFilter,
    get_correlation_id,
    install_auth_exception_handlers,
)
from lokoon_events import RabbitMQConfig, RabbitMQPublisher
from sqlalchemy.orm.exc import StaleDataError

from app.clients.idp_admin import IdpAdminClient, IdpAdminProtocol
from app.core.config import Settings, get_settings
from app.core.database import dispose_engine, get_session_factory
from app.core.exceptions import IAMError
from app.core.observability import PrometheusMetricsMiddleware, setup_opentelemetry
from app.routers import (
    access_requests,
    applications,
    groups,
    health,
    migrations,
    organizations,
    policies,
    reconcile,
    roles,
    service_accounts,
    users,
)
from app.services import token_roles
from app.services.outbox_service import OutboxRelayWorker, create_rabbitmq_consumer

logger = logging.getLogger(__name__)


def build_default_jwt_validator(
    settings: Settings,
    revocation_filter: RevokedTokenBloomFilter | None = None,
) -> JWTValidator:
    return JWTValidator(
        AuthConfig(
            issuer=settings.idp_issuer_url,
            jwks_url=settings.idp_jwks_url,
            audiences=(settings.auth_audience,),
            leeway_seconds=settings.auth_leeway_seconds,
        ),
        revocation_filter=revocation_filter or RevokedTokenBloomFilter(),
    )


def build_default_idp_admin(settings: Settings) -> IdpAdminClient:
    return IdpAdminClient(
        base_url=settings.idp_internal_url,
        realm=settings.idp_realm,
        client_id=settings.idp_client_id,
        client_secret=settings.idp_client_secret,
        platform_admin_secret=settings.platform_admin_secret,
        timeout_seconds=settings.idp_request_timeout_seconds,
    )


def create_app(
    *,
    settings: Settings | None = None,
    jwt_validator: JWTValidator | None = None,
    idp_admin: IdpAdminProtocol | None = None,
    enable_background_workers: bool = True,
) -> FastAPI:
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        outbox_worker: OutboxRelayWorker | None = None
        publisher: RabbitMQPublisher | None = None
        consumer = None
        consumer_task: asyncio.Task[None] | None = None
        expiry_task: asyncio.Task[None] | None = None

        if enable_background_workers:

            async def _expire_assignments_forever() -> None:
                # JIT grants end on time in tokens too, not only in the IAM database.
                while True:
                    try:
                        async with get_session_factory()() as s:
                            if await token_roles.expire_assignments(s, app_instance.state.idp_admin):
                                continue  # a full batch: go again straight away
                    except Exception as exc:
                        logger.warning("Expiring role assignments failed: %s", exc)
                    await asyncio.sleep(60)

            expiry_task = asyncio.create_task(_expire_assignments_forever())

        if enable_background_workers and cfg.rabbitmq_enabled:
            session_factory = get_session_factory()
            publisher = RabbitMQPublisher(RabbitMQConfig(url=cfg.rabbitmq_url))
            outbox_worker = OutboxRelayWorker(
                session_factory=session_factory,
                publisher=publisher,
                poll_interval_seconds=cfg.outbox_poll_interval_seconds,
            )
            outbox_worker.start()

            consumer = create_rabbitmq_consumer(cfg.rabbitmq_url, session_factory)

            async def _start_consumer_with_retry() -> None:
                # Broker may be down after a host/daemon restart; keep retrying instead of giving up.
                delay = 2.0
                while True:
                    try:
                        await consumer.start()
                        logger.info("RabbitMQ consumer started")
                        return
                    except Exception as exc:
                        logger.warning("RabbitMQ consumer start failed, retrying in %.0fs: %s", delay, exc)
                        await asyncio.sleep(delay)
                        delay = min(delay * 2, 30.0)

            consumer_task = asyncio.create_task(_start_consumer_with_retry())

        try:
            yield
        finally:
            if expiry_task is not None:
                expiry_task.cancel()
                await asyncio.gather(expiry_task, return_exceptions=True)
            if outbox_worker is not None:
                await outbox_worker.stop()
            if publisher is not None:
                await publisher.close()
            if consumer_task is not None:
                consumer_task.cancel()
                await asyncio.gather(consumer_task, return_exceptions=True)
            if consumer is not None:
                await consumer.close()
            await dispose_engine()

    app = FastAPI(
        title="Lokoon IAM Management API",
        version="0.1.0",
        description="Enterprise IAM governance, RBAC/ABAC/ReBAC, Organizations, Applications, Service Accounts, and auth-service Admin control plane.",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.jwt_validator = jwt_validator or build_default_jwt_validator(cfg)
    app.state.revocation_filter = app.state.jwt_validator.revocation_filter
    app.state.idp_admin = idp_admin or build_default_idp_admin(cfg)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Correlation-ID"],
    )
    app.add_middleware(PrometheusMetricsMiddleware)
    app.add_middleware(CorrelationIdMiddleware)

    install_auth_exception_handlers(app)

    @app.exception_handler(IAMError)
    async def _handle_iam_error(_request: Request, exc: IAMError) -> JSONResponse:
        cid = get_correlation_id()
        headers = {"X-Correlation-ID": cid} if cid else {}
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": exc.error_code,
                "message": exc.message,
                "details": exc.details,
                "correlation_id": cid,
            },
            headers=headers,
        )

    @app.exception_handler(StaleDataError)
    async def _handle_stale_data(_request: Request, _exc: StaleDataError) -> JSONResponse:
        cid = get_correlation_id()
        headers = {"X-Correlation-ID": cid} if cid else {}
        return JSONResponse(
            status_code=409,
            content={
                "error": "optimistic_lock_conflict",
                "message": "Resource was modified concurrently; refresh and retry with latest version",
                "correlation_id": cid,
            },
            headers=headers,
        )

    app.include_router(health.router)
    app.include_router(applications.router)
    app.include_router(roles.router)
    app.include_router(policies.router)
    app.include_router(access_requests.router)
    app.include_router(organizations.router)
    app.include_router(groups.router)
    app.include_router(service_accounts.router)
    app.include_router(users.router)
    app.include_router(migrations.router)
    app.include_router(reconcile.router)

    setup_opentelemetry(
        app,
        service_name=cfg.service_name,
        enabled=cfg.otel_enabled,
        otlp_endpoint=cfg.otel_exporter_otlp_endpoint,
    )

    return app


app = create_app()
