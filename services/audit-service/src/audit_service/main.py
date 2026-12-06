"""FastAPI application entrypoint for Lokoon Audit Service."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from lokoon_auth import AuthConfig, JWTValidator, LokoonFastAPIAuth, RevokedTokenBloomFilter
from starlette.responses import Response

from audit_service.api import audit_router, ops_router
from audit_service.config import Settings, get_settings
from audit_service.consumer import AuditEventConsumer
from audit_service.db import create_engine_and_session_factory
from audit_service.metrics import AUDIT_REQUEST_LATENCY, setup_telemetry

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    *,
    jwt_validator: JWTValidator | None = None,
) -> FastAPI:
    """Create and configure the FastAPI audit-service application."""
    cfg = settings or get_settings()
    engine, session_factory = create_engine_and_session_factory(
        cfg.database_url,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
    )
    consumer = AuditEventConsumer(cfg, session_factory)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if cfg.rabbitmq_enabled:
            try:
                await consumer.start()
            except Exception as exc:  # pragma: no cover - startup tolerance when broker is booting
                logger.warning("Failed to start RabbitMQ consumer on startup: %s", exc)
        yield
        await consumer.close()
        await engine.dispose()

    app = FastAPI(
        title="Lokoon IAM Audit Service",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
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
        AUDIT_REQUEST_LATENCY.labels(
            method=request.method,
            path=route_path,
            status=str(response.status_code),
        ).observe(elapsed)
        return response

    setup_telemetry(app, cfg.service_name, cfg.otel_exporter_otlp_endpoint, cfg.otel_enabled)
    app.include_router(ops_router)
    app.include_router(audit_router)
    return app


app = create_app()
