"""gRPC auth & correlation-ID interceptors and UserServiceClient integration tests."""

from __future__ import annotations

import json
import time

import grpc
import grpc.aio
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from lokoon.iam.user.v1 import user_service_pb2, user_service_pb2_grpc
from lokoon_auth import (
    AsyncGrpcAuthServerInterceptor,
    AuthConfig,
    JWKSCache,
    JWTValidator,
    UserServiceClient,
    get_correlation_id,
    get_grpc_principal,
    set_correlation_id,
)


class MockUserServiceServicer(user_service_pb2_grpc.UserServiceServicer):
    def __init__(self) -> None:
        self.fail_first_attempts = 0
        self.seen_cids: list[str | None] = []
        self.seen_subjects: list[str | None] = []

    async def GetUser(
        self, request: user_service_pb2.GetUserRequest, context: grpc.aio.ServicerContext
    ) -> user_service_pb2.GetUserResponse:
        if self.fail_first_attempts > 0:
            self.fail_first_attempts -= 1
            await context.abort(grpc.StatusCode.UNAVAILABLE, "transient failure")
        self.seen_cids.append(get_correlation_id())
        principal = get_grpc_principal()
        self.seen_subjects.append(principal.subject if principal else None)
        return user_service_pb2.GetUserResponse(
            user=user_service_pb2.User(
                id=request.user_id,
                username="alice",
                status=user_service_pb2.USER_STATUS_ACTIVE,
            )
        )

    async def HealthCheck(
        self, request: user_service_pb2.HealthCheckRequest, context: grpc.aio.ServicerContext
    ) -> user_service_pb2.HealthCheckResponse:
        return user_service_pb2.HealthCheckResponse(
            status=user_service_pb2.HealthCheckResponse.SERVING_STATUS_SERVING,
            version="0.1.0",
        )


async def test_grpc_interceptors_and_user_service_client() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": "grpc-k1", "use": "sig", "alg": "RS256"})

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json={"keys": [jwk]}))
    cfg = AuthConfig(
        issuer="https://auth.lokoon.local/realms/lokoon",
        jwks_url="https://auth.lokoon.local/certs",
        audiences=["lokoon-user-service"],
    )
    validator = JWTValidator(
        cfg,
        JWKSCache(cfg.jwks_url, async_client=httpx.AsyncClient(transport=transport)),
    )

    servicer = MockUserServiceServicer()
    server = grpc.aio.server(
        interceptors=[
            AsyncGrpcAuthServerInterceptor(validator, required_roles=("service.user.read",))
        ]
    )
    user_service_pb2_grpc.add_UserServiceServicer_to_server(servicer, server)
    port = server.add_insecure_port("127.0.0.1:0")
    await server.start()

    try:
        client = UserServiceClient(f"127.0.0.1:{port}", default_timeout_seconds=2.0, max_retries=2)

        # 1. Public HealthCheck succeeds without auth token
        health = await client.health_check()
        assert health.status == user_service_pb2.HealthCheckResponse.SERVING_STATUS_SERVING

        # 2. Missing auth -> UNAUTHENTICATED
        with pytest.raises(grpc.aio.AioRpcError) as exc_unauth:
            await client.get_user(user_id="u-1")
        assert exc_unauth.value.code() == grpc.StatusCode.UNAUTHENTICATED

        # 3. Missing required role -> PERMISSION_DENIED
        now = int(time.time())
        no_role_token = jwt.encode(
            {
                "sub": "svc-caller",
                "iss": cfg.issuer,
                "aud": "lokoon-user-service",
                "iat": now,
                "exp": now + 300,
                "typ": "Bearer",
                "realm_access": {"roles": ["user"]},
            },
            priv,
            algorithm="RS256",
            headers={"kid": "grpc-k1"},
        )
        with pytest.raises(grpc.aio.AioRpcError) as exc_perm:
            await client.get_user(user_id="u-1", bearer_token=no_role_token)
        assert exc_perm.value.code() == grpc.StatusCode.PERMISSION_DENIED

        # 4. Valid token + transient failure retries + correlation ID propagated
        servicer.fail_first_attempts = 1
        set_correlation_id("grpc-cid-777")
        valid_token = jwt.encode(
            {
                "sub": "svc-places-api",
                "iss": cfg.issuer,
                "aud": "lokoon-user-service",
                "iat": now,
                "exp": now + 300,
                "typ": "Bearer",
                "realm_access": {"roles": ["service.user.read"]},
            },
            priv,
            algorithm="RS256",
            headers={"kid": "grpc-k1"},
        )
        resp = await client.get_user(user_id="u-42", bearer_token=valid_token)
        assert resp.user.id == "u-42"
        assert resp.user.username == "alice"
        assert servicer.seen_cids == ["grpc-cid-777"]
        assert servicer.seen_subjects == ["svc-places-api"]

        await client.close()
    finally:
        await server.stop(0)
