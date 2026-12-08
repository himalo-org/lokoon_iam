"""Live dependency-outage drills (spec §32 reliability): pause one container, observe, unpause.

`docker pause` freezes the process, so clients see hung connections rather than refusals — the
harsher failure mode. Every drill unpauses in `finally`.
"""

from __future__ import annotations

import asyncio
import subprocess
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

import httpx
import pytest
from lokoon_auth import ClientCredentialsTokenProvider
from lokoon_events import (
    IamEventType,
    RabbitMQConfig,
    RabbitMQPublisher,
    SecurityAlertPayload,
    build_event,
)
from test_load_and_reliability import _psql_exec

READY_URLS = {
    "iam-management-api": "http://localhost:8001/readyz",
    "user-service": "http://localhost:8002/readyz",
    "notification-service": "http://localhost:8003/readyz",
    "audit-service": "http://localhost:8004/readyz",
}
PROTECTED_URLS = [
    "http://localhost:8080/api/iam/roles",
    "http://localhost:8080/api/users/me",
    "http://localhost:8080/api/audit/logs",
    "http://localhost:8080/api/notifications/in-app",
]
FAST_S = 2.0  # max acceptable latency for a request while a dependency is down


@contextmanager
def paused(container: str) -> Iterator[None]:
    subprocess.run(["docker", "pause", container], check=True, capture_output=True)
    try:
        yield
    finally:
        subprocess.run(["docker", "unpause", container], check=True, capture_output=True)


async def _wait_until(check, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if await check():
                return True
        except httpx.HTTPError:
            pass
        await asyncio.sleep(0.5)
    return False


async def _all_ready(client: httpx.AsyncClient) -> bool:
    codes = [(await client.get(u)).status_code for u in READY_URLS.values()]
    return all(code == 200 for code in codes)


async def test_auth_service_outage_does_not_break_or_slow_token_validation() -> None:
    token = await ClientCredentialsTokenProvider(
        token_url="http://localhost:8005/realms/lokoon/protocol/openid-connect/token",
        client_id="lokoon-iam-management-api",
        client_secret="dev_iam_mgmt_api_secret_change_me",
        scopes=("iam:read", "users:read"),
    ).get_token()
    auth = {"Authorization": f"Bearer {token}"}

    async with httpx.AsyncClient(timeout=10) as client:
        before = {u: (await client.get(u, headers=auth)).status_code for u in PROTECTED_URLS}  # warms JWKS caches
        assert any(code != 401 for code in before.values()), f"token not accepted anywhere: {before}"

        with paused("lokoon-iam-auth-service"):
            for url in PROTECTED_URLS:
                start = time.perf_counter()
                code = (await client.get(url, headers=auth)).status_code
                elapsed = time.perf_counter() - start
                assert code == before[url], f"{url}: {before[url]} -> {code} during auth-service outage"
                assert elapsed < FAST_S, f"{url}: {elapsed:.1f}s during auth-service outage"

        assert await _wait_until(
            lambda: _ok(client, "http://localhost:8005/realms/lokoon/.well-known/openid-configuration"), 60
        ), "auth-service did not recover"


async def _ok(client: httpx.AsyncClient, url: str) -> bool:
    return (await client.get(url)).status_code == 200


async def test_postgres_outage_fails_fast_without_leaking_and_recovers() -> None:
    async with httpx.AsyncClient(timeout=30) as client:
        assert await _all_ready(client), "stack not ready before drill"

        with paused("lokoon-iam-postgres"):
            for name, url in READY_URLS.items():
                start = time.perf_counter()
                resp = await client.get(url)
                elapsed = time.perf_counter() - start
                assert resp.status_code == 503, f"{name}: readyz {resp.status_code} with DB down"
                assert elapsed < 10, f"{name}: readyz took {elapsed:.1f}s with DB down (no DB timeout?)"
                assert "detail" not in resp.json(), f"{name}: readyz leaks exception text: {resp.text[:200]}"

        assert await _wait_until(lambda: _all_ready(client), 60), "services did not recover after DB outage"


async def test_rabbitmq_outage_consumers_reconnect() -> None:
    with paused("lokoon-iam-rabbitmq"):
        await asyncio.sleep(5)

    subject_id = f"outage-{uuid.uuid4().hex[:10]}"
    correlation_id = f"corr-outage-{uuid.uuid4().hex[:10]}"
    event = build_event(
        event_type=IamEventType.SECURITY_ALERT, aggregate_id=subject_id, aggregate_version=1,
        correlation_id=correlation_id, producer="lokoon-outage-drill",
        payload=SecurityAlertPayload(alert_id=f"alert-{uuid.uuid4().hex[:8]}", severity="low",
                                     category="outage_drill", subject_id=subject_id, details={}),
    )
    publisher = RabbitMQPublisher(
        RabbitMQConfig(url="amqp://lokoon_mq:dev_rabbitmq_pass_change_me@127.0.0.1:5673/%2Flokoon")
    )
    try:
        await publisher.connect()
        await publisher.publish(event)
    finally:
        await publisher.close()

    async def recorded() -> bool:
        return int(_psql_exec("lokoon_audit",
                              f"SELECT count(*) FROM audit_logs WHERE event_id = '{event.event_id}';")) >= 1

    assert await _wait_until(recorded, 60), "audit-service did not consume after RabbitMQ outage"


@pytest.fixture(autouse=True)
def _never_leave_paused() -> Iterator[None]:
    yield
    for c in ("lokoon-iam-auth-service", "lokoon-iam-postgres", "lokoon-iam-rabbitmq"):
        subprocess.run(["docker", "unpause", c], capture_output=True, check=False)  # no-op if running
