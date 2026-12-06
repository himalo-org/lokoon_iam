"""Tests for strict recursive secret scrubbing before storage and hashing."""

from __future__ import annotations

import json

from audit_service.repository import append_audit_event
from audit_service.schemas import AuditEventIngestRequest
from audit_service.scrubber import REDACTED, scrub_metadata


def test_recursive_secret_scrubber_redacts_all_forbidden_fields() -> None:
    dirty = {
        "access_token": "eyJhbGciOiJSUzI1NiJ9.secret.sig",
        "refresh_token": "rt_very_secret",
        "password": "SuperSecretPassword!123",
        "client_secret": "cs_secret_value",
        "recovery_code": "REC-9999-8888",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
        "nested": {
            "clientSecret": "camel_case_secret",
            "tokens": [
                {"accessToken": "nested_tok", "safe_flag": True},
                "Bearer header.payload.signature",
                "password=inline_pw&other=ok",
            ],
        },
        "credential_type": "password",
        "user_id": "usr-42",
    }

    cleaned = scrub_metadata(dirty)
    serialized = json.dumps(cleaned)

    assert cleaned["access_token"] == REDACTED
    assert cleaned["refresh_token"] == REDACTED
    assert cleaned["password"] == REDACTED
    assert cleaned["client_secret"] == REDACTED
    assert cleaned["recovery_code"] == REDACTED
    assert cleaned["totp_secret"] == REDACTED
    assert cleaned["private_key"] == REDACTED
    assert cleaned["nested"]["clientSecret"] == REDACTED
    assert cleaned["nested"]["tokens"][0]["accessToken"] == REDACTED
    assert cleaned["nested"]["tokens"][0]["safe_flag"] is True
    assert "header.payload.signature" not in serialized
    assert "inline_pw" not in serialized
    assert "SuperSecretPassword!123" not in serialized
    assert "JBSWY3DPEHPK3PXP" not in serialized
    assert cleaned["credential_type"] == "password"
    assert cleaned["user_id"] == "usr-42"


async def test_secrets_never_persisted_or_hashed(audit_app) -> None:
    async with audit_app.state.session_factory() as session:
        outcome = await append_audit_event(
            session,
            AuditEventIngestRequest(
                actor_id="user-1",
                actor_type="user",
                resource="credentials",
                action="iam.credentials.changed",
                result="success",
                reason="Bearer top.secret.jwt",
                correlation_id="cid-scrub-1",
                user_agent="Mozilla/5.0 access_token=rawtok123",
                metadata={
                    "password": "raw_password_999",
                    "totp_secret": "MYTOTPSECRET",
                    "recovery_code": "REC-1234",
                    "nested": {"refresh_token": "rt-raw-xyz", "private_key": "pk-raw"},
                    "action_detail": "rotated",
                },
            ),
        )

    raw_dump = json.dumps(outcome.log.safe_metadata)
    assert "raw_password_999" not in raw_dump
    assert "MYTOTPSECRET" not in raw_dump
    assert "REC-1234" not in raw_dump
    assert "rt-raw-xyz" not in raw_dump
    assert "pk-raw" not in raw_dump
    assert "top.secret.jwt" not in (outcome.log.reason or "")
    assert "rawtok123" not in (outcome.log.user_agent or "")
    assert outcome.log.safe_metadata["action_detail"] == "rotated"
