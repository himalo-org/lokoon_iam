"""Concurrent load, cross-service registration atomicity, K8s YAML, and backup drill tests."""

from __future__ import annotations

import asyncio
import json
import statistics
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from events_adapter import (
    CrossServiceRegistrationBridge,
    EventCapacityExceededError,
    EventsAdapterSettings,
    EventsAuthBridge,
)
from lokoon_auth import (
    AuthConfig,
    ClientCredentialsTokenProvider,
    JWKSCache,
    JWTValidator,
    RevokedTokenBloomFilter,
)
from lokoon_events import (
    IamEventType,
    RabbitMQConfig,
    RabbitMQPublisher,
    SecurityAlertPayload,
    build_event,
)

from scripts.backup_restore import backup_all, restore_database, verify_manifest


@pytest.mark.asyncio
async def test_100_concurrent_jwt_validations_with_scalable_bloom_filter() -> None:
    m2m = ClientCredentialsTokenProvider(
        token_url="http://localhost:8180/realms/lokoon/protocol/openid-connect/token",
        client_id="lokoon-iam-management-api",
        client_secret="dev_iam_mgmt_api_secret_change_me",
        scopes=("iam:read",),
    )
    token = await m2m.get_token()

    rev_filter = RevokedTokenBloomFilter(initial_capacity=1_000, error_rate=0.001)
    rev_filter.revoke("revoked-jti-sample-1")

    validator = JWTValidator(
        AuthConfig(
            issuer="http://localhost:8180/realms/lokoon",
            jwks_url="http://localhost:8180/realms/lokoon/protocol/openid-connect/certs",
            audiences=("lokoon-iam-management-api", "account"),
        ),
        revocation_filter=rev_filter,
    )
    # Warm JWKS cache once, then run 100 concurrent validations
    await validator.validate_token(token)

    async def _validate_once() -> float:
        t0 = time.perf_counter()
        principal = await validator.validate_token(token)
        assert principal.subject
        return (time.perf_counter() - t0) * 1000.0

    latencies = await asyncio.gather(*(_validate_once() for _ in range(100)))
    assert len(latencies) == 100
    assert statistics.median(latencies) < 25.0


@pytest.mark.asyncio
async def test_concurrent_cross_service_event_registration_no_overbooking() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk_dict["kid"] = "ev-kid-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"

    issuer = "http://localhost:8180/realms/lokoon"
    jwks_url = f"{issuer}/protocol/openid-connect/certs"
    cache = JWKSCache(
        jwks_url,
        async_client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"keys": [jwk_dict]}))
        ),
    )
    validator = JWTValidator(
        AuthConfig(issuer=issuer, jwks_url=jwks_url, audiences=("lokoon-events-api",)),
        jwks_cache=cache,
        revocation_filter=RevokedTokenBloomFilter(),
    )
    bridge = CrossServiceRegistrationBridge(
        EventsAuthBridge(EventsAdapterSettings(kc_issuer_url=issuer), validator=validator),
        profile_lookup=lambda uid: asyncio.sleep(0, result={"global_user_id": uid, "status": "active"}),
    )
    bridge.register_event(event_id="evt-ktm-1", title="Kathmandu Heritage Walk", capacity=10)

    now = datetime.now(UTC)

    def _mint_user_token(uid: str) -> str:
        return jwt.encode(
            {
                "iss": issuer,
                "aud": "lokoon-events-api",
                "sub": uid,
                "global_user_id": uid,
                "email_verified": True,
                "typ": "Bearer",
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=5)).timestamp()),
            },
            priv,
            algorithm="RS256",
            headers={"kid": "ev-kid-1"},
        )

    user_ids = [str(uuid.uuid4()) for _ in range(50)]
    tokens = [_mint_user_token(uid) for uid in user_ids]

    async def _try_join(idx: int) -> str:
        try:
            rec = await bridge.join_event_from_places(
                bearer_token=tokens[idx],
                event_id="evt-ktm-1",
                idempotency_key=f"idem-{idx}",
            )
            return rec.registration_id
        except EventCapacityExceededError:
            return "FULL"

    outcomes = await asyncio.gather(*(_try_join(i) for i in range(50)))
    confirmed = [o for o in outcomes if o != "FULL"]
    full = [o for o in outcomes if o == "FULL"]

    assert len(confirmed) == 10
    assert len(full) == 40
    assert bridge.events["evt-ktm-1"].registered_count == 10

    # Idempotent replay for the first confirmed user must return the exact same registration
    first_idx = outcomes.index(confirmed[0])
    replay = await bridge.join_event_from_places(
        bearer_token=tokens[first_idx],
        event_id="evt-ktm-1",
        idempotency_key=f"idem-{first_idx}",
    )
    assert replay.registration_id == confirmed[0]
    assert bridge.events["evt-ktm-1"].registered_count == 10


def test_kubernetes_manifests_yaml_valid() -> None:
    k8s_files = sorted(Path("infrastructure/kubernetes/base").glob("*.yaml"))
    assert len(k8s_files) >= 8
    for path in k8s_files:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        assert len(docs) >= 1


def test_live_postgres_backup_and_checksum_verification(tmp_path: Path) -> None:
    manifest = backup_all(out_dir=tmp_path)
    manifest_file = Path(str(manifest["manifest_file"]))
    assert manifest_file.exists()
    assert verify_manifest(manifest_file) is True
    assert len(manifest["dumps"]) == 5


def _psql_exec(db: str, sql: str) -> str:
    res = subprocess.run(
        ["docker", "exec", "lokoon-iam-postgres", "psql", "-U", "postgres", "-d", db, "-At", "-c", sql],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"psql failed on {db}: {res.stderr.strip()}")
    return res.stdout.strip()


def test_live_postgres_restore_drill(tmp_path: Path) -> None:
    manifest = backup_all(out_dir=tmp_path)
    dumps = manifest["dumps"]
    assert isinstance(dumps, dict)
    iam_dump = Path(str(dumps["lokoon_iam"]["file"]))
    assert iam_dump.exists()

    drill_db = f"lokoon_restore_drill_{uuid.uuid4().hex[:8]}"
    _psql_exec("postgres", f'CREATE DATABASE "{drill_db}";')
    try:
        restore_database(db=drill_db, dump_file=iam_dump)
        role_count = int(_psql_exec(drill_db, "SELECT count(*) FROM roles;"))
        assert role_count >= 30
    finally:
        _psql_exec(
            "postgres",
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{drill_db}';",
        )
        _psql_exec("postgres", f'DROP DATABASE IF EXISTS "{drill_db}";')


@pytest.mark.asyncio
async def test_live_rabbitmq_to_audit_and_notification_pipeline() -> None:
    subject_id = f"e2e-user-{uuid.uuid4().hex[:10]}"
    correlation_id = f"corr-e2e-{uuid.uuid4().hex[:10]}"
    recipient_email = f"{subject_id}@example.lokoon.test"

    _psql_exec(
        "lokoon_notifications",
        (
            "INSERT INTO user_notification_preferences_cache "
            "(user_id, email, preferred_language, email_enabled, in_app_enabled, "
            "security_alerts_enabled, marketing_enabled, preferences, updated_at) "
            f"VALUES ('{subject_id}', '{recipient_email}', 'en', true, true, true, false, '{{}}'::jsonb, NOW()) "
            "ON CONFLICT (user_id) DO UPDATE SET email = EXCLUDED.email, email_enabled = true;"
        ),
    )

    event = build_event(
        event_type=IamEventType.SECURITY_ALERT,
        aggregate_id=subject_id,
        aggregate_version=1,
        correlation_id=correlation_id,
        producer="lokoon-e2e-test",
        payload=SecurityAlertPayload(
            alert_id=f"alert-{uuid.uuid4().hex[:8]}",
            severity="high",
            category="suspicious_login",
            subject_id=subject_id,
            details={"reason": "e2e_pipeline_check"},
        ),
    )

    publisher = RabbitMQPublisher(
        RabbitMQConfig(url="amqp://lokoon_mq:dev_rabbitmq_pass_change_me@127.0.0.1:5673/%2Flokoon")
    )
    try:
        await publisher.connect()
        await publisher.publish(event)
    finally:
        await publisher.close()

    deadline = time.monotonic() + 15.0
    audit_count = 0
    in_app_count = 0
    mail_found = False

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            while time.monotonic() < deadline:
                audit_count = int(
                    _psql_exec(
                        "lokoon_audit",
                        f"SELECT count(*) FROM audit_logs WHERE event_id = '{event.event_id}' AND correlation_id = '{correlation_id}';",
                    )
                )
                in_app_count = int(
                    _psql_exec(
                        "lokoon_notifications",
                        f"SELECT count(*) FROM in_app_notifications WHERE user_id = '{subject_id}' AND correlation_id = '{correlation_id}';",
                    )
                )
                resp = await client.get("http://127.0.0.1:8026/api/v1/messages")
                if resp.status_code == 200:
                    messages = resp.json().get("messages", [])
                    mail_found = any(
                        any(
                            addr.get("Address") == recipient_email
                            for addr in msg.get("To", [])
                        )
                        for msg in messages
                    )
                if audit_count >= 1 and in_app_count >= 1 and mail_found:
                    break
                await asyncio.sleep(0.3)

        assert audit_count >= 1, "Event was not recorded by audit-service consumer"
        assert in_app_count >= 1, "In-app notification was not created by notification-service consumer"
        assert mail_found, "Email notification was not delivered to Mailpit via SMTP"
    finally:
        _psql_exec(
            "lokoon_notifications",
            f"DELETE FROM in_app_notifications WHERE user_id = '{subject_id}';",
        )
        _psql_exec(
            "lokoon_notifications",
            f"DELETE FROM notification_records WHERE recipient_id = '{subject_id}';",
        )
        _psql_exec(
            "lokoon_notifications",
            f"DELETE FROM processed_events WHERE event_id = '{event.event_id}';",
        )
        _psql_exec(
            "lokoon_notifications",
            f"DELETE FROM user_notification_preferences_cache WHERE user_id = '{subject_id}';",
        )
