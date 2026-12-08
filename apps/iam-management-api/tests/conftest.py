"""Pytest fixtures for Lokoon IAM Management API against real PostgreSQL and mock/live Keycloak."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import app.core.database as db_module
import httpx
import jwt
import pytest
import pytest_asyncio
from app.clients.keycloak_admin import InMemoryKeycloakAdminClient
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.seed_data import LOKOON_APPLICATIONS, stable_uuid
from app.main import create_app
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from lokoon_auth import AuthConfig, JWKSCache, JWTValidator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

TEST_SCHEMA = "iam_test"
TEST_ISSUER = "http://localhost:8005/realms/lokoon"
TEST_JWKS_URL = "http://localhost:8005/realms/lokoon/protocol/openid-connect/certs"
TEST_AUDIENCE = "lokoon-iam-management-api"
TEST_KID = "test-rs256-key-1"


@pytest.fixture(scope="session")
def rsa_keys() -> dict[str, Any]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public_key))
    jwk_dict["kid"] = TEST_KID
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return {
        "private_key": private_key,
        "public_key": public_key,
        "jwks": {"keys": [jwk_dict]},
    }


@pytest.fixture(scope="session")
def token_factory(rsa_keys: dict[str, Any]) -> Callable[..., str]:
    def _make_token(
        *,
        sub: str | None = None,
        roles: list[str] | None = None,
        permissions: list[str] | None = None,
        aud: str | list[str] = TEST_AUDIENCE,
        iss: str = TEST_ISSUER,
        exp_offset_seconds: int = 300,
        amr: list[str] | None = None,
        acr: str | None = None,
        auth_time_offset_seconds: int | None = -10,
        org_id: str | None = None,
        org_roles: list[str] | None = None,
        typ: str = "Bearer",
        extra_claims: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        uid = sub or str(uuid.uuid4())
        claims: dict[str, Any] = {
            "sub": uid,
            "global_user_id": uid,
            "iss": iss,
            "aud": aud,
            "iat": now,
            "exp": now + exp_offset_seconds,
            "typ": typ,
            "realm_access": {"roles": roles or []},
        }
        if permissions is not None:
            claims["permissions"] = permissions
        if amr is not None:
            claims["amr"] = amr
        if acr is not None:
            claims["acr"] = acr
        if auth_time_offset_seconds is not None:
            claims["auth_time"] = now + auth_time_offset_seconds
        if org_id is not None:
            claims["org_id"] = org_id
        if org_roles is not None:
            claims["organization_roles"] = org_roles
            claims["org_roles"] = org_roles
        if extra_claims:
            claims.update(extra_claims)
        return jwt.encode(
            claims,
            rsa_keys["private_key"],
            algorithm="RS256",
            headers={"kid": TEST_KID, "typ": typ},
        )

    return _make_token


@pytest.fixture(scope="session")
def test_jwt_validator(rsa_keys: dict[str, Any]) -> JWTValidator:
    jwks_payload = rsa_keys["jwks"]

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=jwks_payload)

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    jwks_cache = JWKSCache(TEST_JWKS_URL, async_client=mock_http)
    return JWTValidator(
        AuthConfig(
            issuer=TEST_ISSUER,
            jwks_url=TEST_JWKS_URL,
            audiences=(TEST_AUDIENCE,),
        ),
        jwks_cache=jwks_cache,
    )


@pytest.fixture(scope="session")
def test_db_schema() -> Iterator[str]:
    settings = get_settings()

    async def _setup_schema() -> None:
        admin_engine = create_async_engine(settings.iam_database_url, isolation_level="AUTOCOMMIT")
        async with admin_engine.connect() as conn:
            await conn.execute(text(f"DROP SCHEMA IF EXISTS {TEST_SCHEMA} CASCADE"))
            await conn.execute(text(f"CREATE SCHEMA {TEST_SCHEMA}"))
        await admin_engine.dispose()

    async def _teardown_schema() -> None:
        cleanup_engine = create_async_engine(settings.iam_database_url, isolation_level="AUTOCOMMIT")
        async with cleanup_engine.connect() as conn:
            await conn.execute(text(f"DROP SCHEMA IF EXISTS {TEST_SCHEMA} CASCADE"))
        await cleanup_engine.dispose()

    asyncio.run(_setup_schema())

    project_root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["IAM_DB_SCHEMA"] = TEST_SCHEMA
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(project_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"Alembic upgrade head failed:\n{res.stdout}\n{res.stderr}"

    yield TEST_SCHEMA

    asyncio.run(_teardown_schema())


@pytest_asyncio.fixture()
async def test_db_engine(test_db_schema: str) -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(
        settings.iam_database_url,
        connect_args={"server_settings": {"search_path": test_db_schema}},
        pool_pre_ping=True,
    )
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture()
async def db_session(test_db_engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    factory = async_sessionmaker(bind=test_db_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False)
    async with factory() as session:
        yield session

    # Clean non-seed dynamic data between tests (never TRUNCATE CASCADE organizations -> roles!)
    async with test_db_engine.begin() as conn:
        for tbl in (
            "outbox_events",
            "processed_events",
            "privacy_requests",
            "account_migration_mappings",
            "credential_metadata",
            "service_accounts",
            "group_roles",
            "group_members",
            "groups",
            "access_requests",
            "access_policies",
            "scoped_assignments",
            "role_permissions",
            "organization_identity_providers",
            "organization_security_policies",
            "organization_invitations",
            "organization_members",
        ):
            await conn.execute(text(f"DELETE FROM {TEST_SCHEMA}.{tbl}"))
        await conn.execute(text(f"DELETE FROM {TEST_SCHEMA}.roles WHERE is_system = false"))
        await conn.execute(text(f"UPDATE {TEST_SCHEMA}.roles SET parent_id = NULL WHERE is_system = true"))
        await conn.execute(text(f"DELETE FROM {TEST_SCHEMA}.organizations"))
        seeded_app_ids = [str(stable_uuid("app", a["client_id"])) for a in LOKOON_APPLICATIONS]
        await conn.execute(
            text(f"DELETE FROM {TEST_SCHEMA}.applications WHERE id <> ALL(:ids)").bindparams(
                ids=seeded_app_ids
            )
        )


@pytest.fixture()
def kc_mock() -> InMemoryKeycloakAdminClient:
    client = InMemoryKeycloakAdminClient()
    for app in LOKOON_APPLICATIONS:
        kc_uuid = str(stable_uuid("kc-client", app["client_id"]))
        client.clients[kc_uuid] = {
            "id": kc_uuid,
            "clientId": app["client_id"],
            "name": app["name"],
            "enabled": True,
            "publicClient": app["client_type"] == "public",
        }
    return client


@pytest_asyncio.fixture()
async def api_client(
    test_db_engine: AsyncEngine,
    db_session: AsyncSession,
    test_jwt_validator: JWTValidator,
    kc_mock: InMemoryKeycloakAdminClient,
) -> AsyncIterator[AsyncClient]:
    factory = async_sessionmaker(bind=test_db_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False)
    db_module._engine = test_db_engine
    db_module._session_factory = factory

    settings = Settings(
        IAM_DATABASE_URL=get_settings().iam_database_url,
        RABBITMQ_ENABLED=False,
        OTEL_ENABLED=False,
        IMPERSONATION_ENABLED=False,
    )
    fastapi_app = create_app(
        settings=settings,
        jwt_validator=test_jwt_validator,
        keycloak_admin=kc_mock,
        enable_background_workers=False,
    )

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with factory() as s:
            yield s

    fastapi_app.dependency_overrides[get_db] = _override_get_db

    async with AsyncClient(transport=ASGITransport(app=fastapi_app), base_url="http://test") as client:
        yield client
