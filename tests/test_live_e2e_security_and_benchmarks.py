"""Phase 7 live E2E verification, security regression checks, and benchmark probes."""

from __future__ import annotations

import statistics
import time

import httpx
import jwt
import pytest
from lokoon_auth import (
    AuthConfig,
    ClientCredentialsTokenProvider,
    InvalidAlgorithmError,
    InvalidAudienceError,
    JWTValidator,
)


def _percentile(samples_ms: list[float], pct: float) -> float:
    ordered = sorted(samples_ms)
    idx = min(len(ordered) - 1, max(0, round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 3)


@pytest.mark.asyncio
async def test_live_stack_oidc_gateway_auth_security_and_benchmarks() -> None:
    async with httpx.AsyncClient(timeout=10.0) as client:
        # 1. Gateway & service liveness/readiness
        for url in [
            "http://localhost:8080/",
            "http://localhost:8080/healthz",
            "http://localhost:8080/api/iam/healthz",
            "http://localhost:8080/api/users/healthz",
            "http://localhost:8080/api/notifications/healthz",
            "http://localhost:8080/api/audit/healthz",
            "http://localhost:3101/",
            "http://localhost:3102/api/auth/session",
        ]:
            resp = await client.get(url)
            assert resp.status_code == 200, f"{url} returned {resp.status_code}"

        # 1b. Security headers on Next.js portals
        for portal_url in ["http://localhost:3101/", "http://localhost:3102/"]:
            p_resp = await client.get(portal_url)
            assert p_resp.status_code == 200
            assert p_resp.headers.get("x-frame-options") == "DENY"
            assert p_resp.headers.get("x-content-type-options") == "nosniff"

        # 2. Live auth-service OIDC discovery & JWKS
        oidc_resp = await client.get(
            "http://localhost:8080/api/auth/realms/lokoon/.well-known/openid-configuration"
        )
        assert oidc_resp.status_code == 200
        oidc_doc = oidc_resp.json()
        assert oidc_doc["issuer"] == "http://localhost:8005/realms/lokoon"

        jwks_resp = await client.get(
            "http://localhost:8005/realms/lokoon/protocol/openid-connect/certs"
        )
        assert jwks_resp.status_code == 200
        assert len(jwks_resp.json().get("keys", [])) >= 1

        # 3. Unauthenticated & spoofed-header requests are denied (401)
        for protected_url in [
            "http://localhost:8080/api/iam/roles",
            "http://localhost:8080/api/users/me",
            "http://localhost:8080/api/audit/logs",
            "http://localhost:8080/api/notifications/in-app",
        ]:
            spoofed = await client.get(
                protected_url,
                headers={"X-User-Id": "spoofed-admin", "X-User-Roles": "super_admin"},
            )
            assert spoofed.status_code == 401, f"{protected_url} accepted unauthenticated request!"

        # 4. Live M2M client_credentials token issuance from auth-service
        m2m = ClientCredentialsTokenProvider(
            token_url="http://localhost:8005/realms/lokoon/protocol/openid-connect/token",
            client_id="lokoon-iam-management-api",
            client_secret="dev_iam_mgmt_api_secret_change_me",
            scopes=("iam:read", "users:read"),
        )
        access_token = await m2m.get_token()
        assert access_token

        # 5. Live JWKS validation + security rejection checks
        validator = JWTValidator(
            AuthConfig(
                issuer="http://localhost:8005/realms/lokoon",
                jwks_url="http://localhost:8005/realms/lokoon/protocol/openid-connect/certs",
                audiences=("lokoon-iam-management-api", "account"),
            )
        )
        principal = await validator.validate_token(access_token)
        assert principal.subject

        # Reject alg=none
        none_tok = jwt.encode(
            {"iss": "http://localhost:8005/realms/lokoon", "sub": "attacker", "exp": 9999999999},
            key="",
            algorithm="none",
        )
        with pytest.raises(InvalidAlgorithmError):
            await validator.validate_token(none_tok)

        # Reject wrong audience
        strict_aud_validator = JWTValidator(
            AuthConfig(
                issuer="http://localhost:8005/realms/lokoon",
                jwks_url="http://localhost:8005/realms/lokoon/protocol/openid-connect/certs",
                audiences=("non-existent-audience",),
            )
        )
        with pytest.raises(InvalidAudienceError):
            await strict_aud_validator.validate_token(access_token)

        # 6. Live gateway-proxied user-service call with valid M2M token (service account lacks admin role -> 403 or 200)
        roles_resp = await client.get(
            "http://localhost:8080/api/iam/roles",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert roles_resp.status_code in {200, 403}

        # 7. Micro-benchmarks (20 cached JWT validations + 10 gateway /healthz calls)
        jwt_latencies_ms: list[float] = []
        for _ in range(20):
            t0 = time.perf_counter()
            await validator.validate_token(access_token)
            jwt_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        gw_latencies_ms: list[float] = []
        for _ in range(10):
            t0 = time.perf_counter()
            r = await client.get("http://localhost:8080/healthz")
            assert r.status_code == 200
            gw_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        print(
            f"\nBENCHMARK_JWT_MS p50={statistics.median(jwt_latencies_ms):.3f} "
            f"p95={_percentile(jwt_latencies_ms, 95):.3f} "
            f"p99={_percentile(jwt_latencies_ms, 99):.3f}"
        )
        print(
            f"BENCHMARK_GW_HEALTHZ_MS p50={statistics.median(gw_latencies_ms):.3f} "
            f"p95={_percentile(gw_latencies_ms, 95):.3f} "
            f"p99={_percentile(gw_latencies_ms, 99):.3f}"
        )
