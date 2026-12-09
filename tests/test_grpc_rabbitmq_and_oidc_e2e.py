"""Live E2E verification and latency benchmarks for gRPC, RabbitMQ, and OIDC PKCE BFF."""

from __future__ import annotations

import asyncio
import statistics
import time
import uuid

import aio_pika
import grpc
import httpx
import pytest
from grpc_health.v1 import health_pb2, health_pb2_grpc
from lokoon_auth import ClientCredentialsTokenProvider, UserServiceClient
from lokoon_events import (
    IamEventType,
    RabbitMQConfig,
    RabbitMQPublisher,
    UserUpdatedPayload,
    build_event,
)


def _percentile(samples_ms: list[float], pct: float) -> float:
    ordered = sorted(samples_ms)
    idx = min(len(ordered) - 1, max(0, round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 3)


@pytest.mark.asyncio
async def test_live_grpc_user_service_and_benchmark() -> None:
    # 1. gRPC Health check on 127.0.0.1:50052
    async with grpc.aio.insecure_channel("127.0.0.1:50052") as channel:
        health_stub = health_pb2_grpc.HealthStub(channel)
        health_resp = await health_stub.Check(health_pb2.HealthCheckRequest(service=""))
        assert health_resp.status == health_pb2.HealthCheckResponse.SERVING

    # 2. Unauthenticated UserService.GetUser must be rejected
    unauth_client = UserServiceClient(target="127.0.0.1:50052", max_retries=0)
    try:
        with pytest.raises(grpc.aio.AioRpcError) as exc_info:
            await unauth_client.get_user(user_id=str(uuid.uuid4()))
        assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED
    finally:
        await unauth_client.close()

    # 3. Authenticated gRPC call using live auth-service M2M token + latency benchmark
    m2m = ClientCredentialsTokenProvider(
        token_url="http://localhost:8005/realms/lokoon/protocol/openid-connect/token",
        client_id="lokoon-user-service",
        client_secret="dev_user_service_secret_change_me",
        scopes=("users:read",),
    )
    token = await m2m.get_token()
    auth_client = UserServiceClient(target="127.0.0.1:50052", max_retries=0)
    try:
        # Unknown user should pass auth and return NOT_FOUND (not UNAUTHENTICATED)
        latencies_ms: list[float] = []
        for _ in range(15):
            t0 = time.perf_counter()
            with pytest.raises(grpc.aio.AioRpcError) as rpc_err:
                await auth_client.get_user(user_id=str(uuid.uuid4()), bearer_token=token)
            assert rpc_err.value.code() == grpc.StatusCode.NOT_FOUND
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        print(
            f"\nBENCHMARK_GRPC_GET_USER_MS p50={statistics.median(latencies_ms):.3f} "
            f"p95={_percentile(latencies_ms, 95):.3f} "
            f"p99={_percentile(latencies_ms, 99):.3f}"
        )
    finally:
        await auth_client.close()


@pytest.mark.asyncio
async def test_live_rabbitmq_publish_consume_and_benchmark() -> None:
    rmq_url = "amqp://lokoon_mq:dev_rabbitmq_pass_change_me@127.0.0.1:5673/%2Flokoon"
    publisher = RabbitMQPublisher(RabbitMQConfig(url=rmq_url))
    conn = await aio_pika.connect_robust(rmq_url)
    try:
        ch = await conn.channel()
        ex = await ch.declare_exchange("iam.events", aio_pika.ExchangeType.TOPIC, durable=True)
        q = await ch.declare_queue("", exclusive=True, auto_delete=True)
        await q.bind(ex, routing_key="iam.user.updated")

        await publisher.connect()
        latencies_ms: list[float] = []
        for idx in range(10):
            uid = str(uuid.uuid4())
            env = build_event(
                event_type=IamEventType.USER_UPDATED,
                aggregate_id=uid,
                aggregate_version=idx + 1,
                correlation_id=f"bench-{idx}",
                producer="e2e-benchmark",
                payload=UserUpdatedPayload(user_id=uid, changed_fields=["display_name"]),
            )
            t0 = time.perf_counter()
            await publisher.publish(env)
            msg = await asyncio.wait_for(q.get(timeout=5), timeout=5.0)
            await msg.ack()
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        print(
            f"\nBENCHMARK_RABBITMQ_ROUNDTRIP_MS p50={statistics.median(latencies_ms):.3f} "
            f"p95={_percentile(latencies_ms, 95):.3f} "
            f"p99={_percentile(latencies_ms, 99):.3f}"
        )
    finally:
        await publisher.close()
        await conn.close()


@pytest.mark.asyncio
async def test_live_bff_sign_in_without_redirect_and_auth_guards() -> None:
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        # The console signs in with its own form: no redirect endpoint any more. GET only tells the
        # form what the realm allows.
        opts = await client.get("http://localhost:3102/api/auth/login?returnTo=/users")
        assert opts.status_code == 200 and "location" not in opts.headers
        assert {"phoneLogin", "smsSecondFactor"} <= opts.json().keys()
        assert (await client.get("http://localhost:3102/api/auth/callback")).status_code == 404

        # Credentials are only accepted from the console's own origin (login CSRF).
        body = {"username": "nobody", "password": "wrong"}
        cross = await client.post("http://localhost:3102/api/auth/login", json=body,
                                  headers={"Origin": "https://evil.example"})
        assert cross.status_code == 403
        wrong = await client.post("http://localhost:3102/api/auth/login", json=body,
                                  headers={"Origin": "http://localhost:3102"})
        assert wrong.status_code == 400 and wrong.json()["error"] == "invalid_grant"
        assert "set-cookie" not in wrong.headers

        # Admin Console BFF proxy rejects unauthenticated callers
        proxy_resp = await client.get("http://localhost:3102/api/proxy/iam/roles")
        assert proxy_resp.status_code == 401
