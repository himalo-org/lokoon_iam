"""Shared test fixtures for notification-service."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from lokoon_auth import AuthConfig, JWKSCache, JWTValidator
from notification_service.config import Settings
from notification_service.db import Base
from notification_service.main import create_app


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class FakeEmailProvider:
    def __init__(self, fail_times: int = 0, always_fail: bool = False) -> None:
        self.sent: list[dict[str, Any]] = []
        self.fail_times = fail_times
        self.always_fail = always_fail
        self.calls = 0

    async def send_email(
        self,
        *,
        to_address: str,
        subject: str,
        text_body: str,
        html_body: str,
        correlation_id: str | None = None,
    ) -> None:
        self.calls += 1
        if self.always_fail or self.calls <= self.fail_times:
            raise ConnectionError("Simulated transient SMTP failure")
        self.sent.append(
            {
                "to": to_address,
                "subject": subject,
                "text": text_body,
                "html": html_body,
                "correlation_id": correlation_id,
            }
        )


class FakeWebhookProvider:
    def __init__(self) -> None:
        self.dispatched: list[dict[str, Any]] = []

    async def dispatch_webhook(
        self,
        *,
        url: str,
        payload: bytes,
        secret: str | None,
        event_type: str,
        correlation_id: str,
    ) -> int:
        from notification_service.ssrf import sign_webhook_payload

        self.dispatched.append(
            {
                "url": url,
                "payload": payload,
                "secret": secret,
                "signature": sign_webhook_payload(secret, payload) if secret else None,
                "event_type": event_type,
                "correlation_id": correlation_id,
            }
        )
        return 200


@pytest.fixture(scope="session")
def rsa_keypair() -> dict[str, Any]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    kid = "notif-test-kid-1"
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64url_uint(public_numbers.n),
        "e": _b64url_uint(public_numbers.e),
    }
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return {"private_key": private_key, "pem": pem, "kid": kid, "jwk": jwk}


@pytest.fixture
def jwt_factory(rsa_keypair: dict[str, Any]):
    def _make_token(
        *,
        sub: str = "user-123",
        roles: list[str] | None = None,
        scopes: str = "openid profile",
        aud: str = "lokoon-notification-service",
        iss: str = "http://localhost:8005/realms/lokoon",
        exp_delta: timedelta = timedelta(minutes=10),
    ) -> str:
        now = datetime.now(UTC)
        claims: dict[str, Any] = {
            "sub": sub,
            "iss": iss,
            "aud": aud,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()) - 5,
            "exp": int((now + exp_delta).timestamp()),
            "typ": "Bearer",
            "preferred_username": f"user-{sub}",
            "scope": scopes,
            "realm_access": {"roles": roles or []},
        }
        return jwt.encode(
            claims,
            rsa_keypair["pem"],
            algorithm="RS256",
            headers={"kid": rsa_keypair["kid"], "typ": "JWT"},
        )

    return _make_token


@pytest.fixture
async def notif_app(tmp_path, rsa_keypair: dict[str, Any]):
    db_path = tmp_path / "notif_test.db"
    db_url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    settings = Settings(
        environment="production",
        database_url=db_url,
        # Production refuses dev placeholder secrets, so the fixture supplies test-only values.
        rabbitmq_url="amqp://test:test-only-pass@localhost:5672/",
        webhook_signing_master_key="test-only-webhook-signing-key-0123456789",
        rabbitmq_enabled=False,
        auth_issuer="http://localhost:8005/realms/lokoon",
        auth_jwks_url="http://localhost:8005/realms/lokoon/protocol/openid-connect/certs",
        auth_audiences="lokoon-notification-service",
        ssrf_block_private_ips=True,
        delivery_max_attempts=3,
    )
    fake_email = FakeEmailProvider()
    fake_webhook = FakeWebhookProvider()

    jwks_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"keys": [rsa_keypair["jwk"]]})
    )
    async with httpx.AsyncClient(transport=jwks_transport) as jwks_http:
        jwks_cache = JWKSCache(settings.auth_jwks_url, async_client=jwks_http)
        validator = JWTValidator(
            AuthConfig(
                issuer=settings.auth_issuer,
                jwks_url=settings.auth_jwks_url,
                audiences=settings.audience_tuple,
            ),
            jwks_cache=jwks_cache,
        )
        app = create_app(
            settings,
            jwt_validator=validator,
            email_provider=fake_email,
            webhook_provider=fake_webhook,
        )
        async with app.state.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        yield app
        await app.state.engine.dispose()
