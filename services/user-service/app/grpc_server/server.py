"""Async gRPC server builder and lifecycle manager."""

from __future__ import annotations

import logging

import grpc
import grpc.aio
from grpc_health.v1 import health_pb2, health_pb2_grpc
from grpc_health.v1.health import aio as health_aio
from lokoon.iam.user.v1 import user_service_pb2_grpc
from lokoon_auth.grpc_sdk import AsyncGrpcAuthServerInterceptor
from lokoon_auth.validator import JWTValidator
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings, get_settings
from app.grpc_server.servicer import UserServiceServicer

logger = logging.getLogger(__name__)


def build_grpc_server(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    validator: JWTValidator,
    settings: Settings | None = None,
    bind_address: str | None = None,
) -> tuple[grpc.aio.Server, health_aio.HealthServicer, int]:
    """Create and configure the async gRPC server with auth interceptor and health check."""
    cfg = settings or get_settings()
    interceptor = AsyncGrpcAuthServerInterceptor(validator)
    server = grpc.aio.server(interceptors=[interceptor])

    servicer = UserServiceServicer(session_factory=session_factory, settings=cfg)
    user_service_pb2_grpc.add_UserServiceServicer_to_server(servicer, server)

    health_servicer = health_aio.HealthServicer()
    health_pb2_grpc.add_HealthServicer_to_server(health_servicer, server)

    address = bind_address or f"{cfg.user_grpc_host}:{cfg.user_grpc_port}"
    bound_port = server.add_insecure_port(address)
    if bound_port == 0:
        raise RuntimeError(f"Failed to bind gRPC server on {address}")

    return server, health_servicer, bound_port


async def mark_grpc_serving(
    health_servicer: health_aio.HealthServicer, serving: bool = True
) -> None:
    status = (
        health_pb2.HealthCheckResponse.SERVING
        if serving
        else health_pb2.HealthCheckResponse.NOT_SERVING
    )
    await health_servicer.set("", status)
    await health_servicer.set("lokoon.iam.user.v1.UserService", status)
