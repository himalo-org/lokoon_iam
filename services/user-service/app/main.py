"""FastAPI application entrypoint, lifespan, health probes, and gRPC/RabbitMQ wiring."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from lokoon_auth.bloom import BreachedPasswordBloomFilter, RevokedTokenBloomFilter
from lokoon_auth.fastapi import CorrelationIdMiddleware, install_auth_exception_handlers
from lokoon_auth.models import AuthConfig
from lokoon_auth.validator import JWTValidator
from lokoon_events import follow_revocations
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.api.v1.users import router as users_router
from app.config import Settings, get_settings
from app.db import create_engine_and_sessionmaker
from app.grpc_server.server import build_grpc_server, mark_grpc_serving
from app.services.consumer import build_user_service_consumer
from app.services.outbox import OutboxRelay, build_outbox_publisher
from app.telemetry import configure_telemetry

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    *,
    jwt_validator: JWTValidator | None = None,
    engine: AsyncEngine | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> FastAPI:
    """Construct the FastAPI application with configurable dependencies for prod and testing."""
    cfg = settings or get_settings()

    if jwt_validator is None:
        auth_cfg = AuthConfig(
            issuer=cfg.auth_issuer_url,
            jwks_url=cfg.resolved_jwks_url,
            audiences=cfg.resolved_audiences,
            leeway_seconds=cfg.auth_leeway_seconds,
            jwks_cache_ttl_seconds=cfg.jwks_cache_ttl_seconds,
        )
        validator = JWTValidator(auth_cfg, revocation_filter=RevokedTokenBloomFilter())
    else:
        validator = jwt_validator

    breached_filter = BreachedPasswordBloomFilter(initial_capacity=100_000)
    for common_pw in (
        "password",
        "123456",
        "12345678",
        "123456789",
        "qwerty",
        "admin",
        "letmein",
        "welcome",
        "Password123!",
        "Admin123!",
    ):
        breached_filter.add_password(common_pw)

    owns_engine = engine is None or session_factory is None
    if engine is None or session_factory is None:
        created_engine, created_factory = create_engine_and_sessionmaker(cfg)
        db_engine = engine or created_engine
        db_session_factory = session_factory or created_factory
    else:
        db_engine = engine
        db_session_factory = session_factory

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        grpc_server = None
        outbox_relay: OutboxRelay | None = None
        outbox_task: asyncio.Task[None] | None = None
        publisher = None
        consumer = None
        consumer_task: asyncio.Task[None] | None = None
        revocation_feed: list = []  # per-replica revocation subscription

        if cfg.enable_grpc_server:
            grpc_server, health_servicer, bound_port = build_grpc_server(
                session_factory=db_session_factory,
                validator=validator,
                settings=cfg,
            )
            await grpc_server.start()
            await mark_grpc_serving(health_servicer, True)
            application.state.grpc_port = bound_port
            logger.info("gRPC UserService listening on port %d", bound_port)

        if cfg.enable_outbox_relay:
            publisher = build_outbox_publisher(cfg)
            outbox_relay = OutboxRelay(
                session_factory=db_session_factory,
                publisher=publisher,
                poll_interval_seconds=cfg.outbox_poll_interval_seconds,
                batch_size=cfg.outbox_batch_size,
            )
            outbox_task = asyncio.create_task(outbox_relay.run_forever())

        if cfg.enable_rabbitmq_consumer:
            consumer = build_user_service_consumer(cfg, db_session_factory)

            async def _start_consumer_with_retry() -> None:
                # Broker may be down after a host/daemon restart; keep retrying instead of giving up.
                delay = 2.0
                while True:
                    try:
                        await consumer.start()
                        logger.info("RabbitMQ consumer started on queue %s", cfg.rabbitmq_queue_name)
                        if validator.revocation_filter is not None:
                            revocation_feed.append(
                                await follow_revocations(
                                    cfg.resolved_rabbitmq_url, validator.revocation_filter.apply_event
                                )
                            )
                        return
                    except Exception as exc:
                        logger.warning("RabbitMQ consumer start failed, retrying in %.0fs: %s", delay, exc)
                        await asyncio.sleep(delay)
                        delay = min(delay * 2, 30.0)

            consumer_task = asyncio.create_task(_start_consumer_with_retry())

        try:
            yield
        finally:
            if consumer_task is not None:
                consumer_task.cancel()
                await asyncio.gather(consumer_task, return_exceptions=True)
            if consumer is not None:
                await consumer.close()
            for conn in revocation_feed:
                await conn.close()
            if outbox_relay is not None and outbox_task is not None:
                outbox_relay.stop()
                await asyncio.gather(outbox_task, return_exceptions=True)
            if publisher is not None:
                await publisher.close()
            if grpc_server is not None:
                await grpc_server.stop(grace=2.0)
            if owns_engine:
                await db_engine.dispose()

    app = FastAPI(
        title="Lokoon User Service",
        version=cfg.service_version,
        description="Centralized global user profile, preferences, consents, and IAM projections.",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.jwt_validator = validator
    app.state.revocation_filter = validator.revocation_filter
    app.state.breached_password_filter = breached_filter
    app.state.db_engine = db_engine
    app.state.session_factory = db_session_factory

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.resolved_cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Correlation-ID"],
    )
    app.add_middleware(CorrelationIdMiddleware)
    install_auth_exception_handlers(app)
    configure_telemetry(app, cfg)

    # Override get_db_session so requests always use the app's configured session_factory
    from app.db import get_db_session

    async def _app_db_session():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db_session] = _app_db_session

    @app.get("/healthz", include_in_schema=False)
    @app.get("/health/live", include_in_schema=False)
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": cfg.service_name,
            "version": cfg.service_version,
        }

    @app.get("/readyz", include_in_schema=False)
    @app.get("/health/ready", include_in_schema=False)
    async def readyz() -> JSONResponse:
        try:
            async def _ping() -> None:
                async with db_session_factory() as session:
                    await session.execute(text("SELECT 1"))

            await asyncio.wait_for(_ping(), timeout=3)
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ready",
                    "service": cfg.service_name,
                    "database": "connected",
                },
            )
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "not_ready",
                    "service": cfg.service_name,
                    "database": "error",
                },
            )

    app.include_router(users_router)
    return app


app = create_app()
