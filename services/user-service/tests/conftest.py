"""Shared fixtures for User Service tests against real PostgreSQL and RS256 JWKS."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport
from lokoon_auth.jwks import JWKSCache
from lokoon_auth.models import AuthConfig
from lokoon_auth.validator import JWTValidator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.db import create_engine_and_sessionmaker
from app.main import create_app

SERVICE_ROOT = Path(__file__).resolve().parent.parent
TEST_ISSUER = "http://localhost:8005/realms/lokoon"
TEST_JWKS_URL = f"{TEST_ISSUER}/protocol/openid-connect/certs"
TEST_AUDIENCE = "lokoon-user-service"


@pytest.fixture(scope="session")
def rsa_keypair() -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = "user-svc-test-key-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, jwk_dict


@pytest.fixture(scope="session")
def test_settings() -> Settings:
    return Settings(
        auth_issuer_url=TEST_ISSUER,
        auth_jwks_url=TEST_JWKS_URL,
        auth_audiences=TEST_AUDIENCE,
        enable_grpc_server=False,
        enable_rabbitmq_consumer=False,
        enable_outbox_relay=False,
        otel_enabled=False,
    )


@pytest.fixture(scope="session", autouse=True)
def apply_alembic_migrations() -> None:
    """Ensure the PostgreSQL schema is migrated to Alembic head before tests run."""
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(SERVICE_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"alembic upgrade head failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )


@pytest.fixture
async def db_engine_and_factory(
    test_settings: Settings,
) -> AsyncIterator[tuple[AsyncEngine, async_sessionmaker[AsyncSession]]]:
    engine, factory = create_engine_and_sessionmaker(test_settings)
    await _truncate_all_tables(factory)
    try:
        yield engine, factory
    finally:
        await _truncate_all_tables(factory)
        await engine.dispose()


async def _truncate_all_tables(factory: async_sessionmaker[AsyncSession]) -> None:
    async with factory() as session:
        await session.execute(
            text(
                "TRUNCATE TABLE "
                "user_consents, "
                "external_identity_mappings, "
                "user_organization_memberships_projection, "
                "user_permissions_projection, "
                "outbox_events, "
                "processed_events, "
                "user_profiles "
                "RESTART IDENTITY CASCADE"
            )
        )
        await session.commit()


@pytest.fixture
def jwt_validator(rsa_keypair: tuple[Any, dict[str, Any]]) -> JWTValidator:
    _, jwk_dict = rsa_keypair
    jwks_payload = {"keys": [jwk_dict]}

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=jwks_payload)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    cache = JWKSCache(TEST_JWKS_URL, async_client=mock_client)
    cfg = AuthConfig(
        issuer=TEST_ISSUER,
        jwks_url=TEST_JWKS_URL,
        audiences=(TEST_AUDIENCE,),
    )
    return JWTValidator(cfg, jwks_cache=cache)


@pytest.fixture
def make_jwt(rsa_keypair: tuple[Any, dict[str, Any]]) -> Callable[..., str]:
    private_key, jwk_dict = rsa_keypair

    def _mint(
        *,
        sub: str | None = None,
        global_user_id: str | None = None,
        aud: str | list[str] = TEST_AUDIENCE,
        iss: str = TEST_ISSUER,
        azp: str | None = "lokoon-account-portal",
        scope: str = "openid profile email",
        realm_roles: list[str] | None = None,
        client_roles: dict[str, list[str]] | None = None,
        username: str | None = None,
        email: str | None = None,
        email_verified: bool = True,
        typ: str = "Bearer",
        exp_offset: int = 300,
        extra_claims: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        subject = sub or str(uuid4())
        claims: dict[str, Any] = {
            "sub": subject,
            "iss": iss,
            "aud": aud,
            "iat": now,
            "nbf": now - 5,
            "exp": now + exp_offset,
            "typ": typ,
            "scope": scope,
            "realm_access": {"roles": realm_roles if realm_roles is not None else ["user"]},
            "email_verified": email_verified,
        }
        if global_user_id is not None:
            claims["global_user_id"] = global_user_id
        if azp is not None:
            claims["azp"] = azp
        if client_roles is not None:
            claims["resource_access"] = {k: {"roles": v} for k, v in client_roles.items()}
        if username is not None:
            claims["preferred_username"] = username
        if email is not None:
            claims["email"] = email
        if extra_claims:
            claims.update(extra_claims)

        return jwt.encode(
            claims,
            private_key,
            algorithm="RS256",
            headers={"kid": jwk_dict["kid"], "typ": "JWT"},
        )

    return _mint


@pytest.fixture
async def api_client(
    test_settings: Settings,
    jwt_validator: JWTValidator,
    db_engine_and_factory: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
) -> AsyncIterator[httpx.AsyncClient]:
    engine, factory = db_engine_and_factory
    app = create_app(
        test_settings,
        jwt_validator=jwt_validator,
        engine=engine,
        session_factory=factory,
    )
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
