"""Async and thread-safe JWKS fetcher and cache with safe key-rotation refresh."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import httpx
from jwt import PyJWK

from lokoon_auth.exceptions import JWKSFetchError, KeyNotFoundError


class JWKSCache:
    """Thread-safe and asyncio-safe JWKS cache supporting safe key rotation."""

    def __init__(
        self,
        jwks_url: str,
        *,
        ttl_seconds: int = 300,
        min_refresh_interval_seconds: int = 10,
        timeout_seconds: float = 5.0,
        async_client: httpx.AsyncClient | None = None,
        sync_client: httpx.Client | None = None,
    ) -> None:
        self.jwks_url = jwks_url
        self.ttl_seconds = ttl_seconds
        self.min_refresh_interval_seconds = min_refresh_interval_seconds
        self.timeout_seconds = timeout_seconds
        self._async_client = async_client
        self._sync_client = sync_client

        self._thread_lock = threading.RLock()
        self._async_lock: asyncio.Lock | None = None
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at: float = 0.0
        self._last_refresh_attempt_at: float = 0.0

    def _get_async_lock(self) -> asyncio.Lock:
        if self._async_lock is None:
            self._async_lock = asyncio.Lock()
        return self._async_lock

    def _is_expired(self, now: float) -> bool:
        return not self._keys or (now - self._fetched_at) >= self.ttl_seconds

    def _can_force_refresh(self, now: float) -> bool:
        if self._fetched_at == 0.0:
            return True
        return (now - self._last_refresh_attempt_at) >= self.min_refresh_interval_seconds

    def _parse_jwks_payload(self, data: dict[str, Any]) -> dict[str, PyJWK]:
        raw_keys = data.get("keys")
        if not isinstance(raw_keys, list):
            raise JWKSFetchError("JWKS response missing 'keys' array")
        parsed: dict[str, PyJWK] = {}
        for item in raw_keys:
            if not isinstance(item, dict):
                continue
            # Only cache signing keys (use == "sig" or omitted)
            use = item.get("use")
            if use is not None and use != "sig":
                continue
            kid = item.get("kid")
            if not kid or not isinstance(kid, str):
                continue
            try:
                parsed[kid] = PyJWK.from_dict(item)
            except Exception:  # noqa: BLE001, S112 -- skip a key we can't use; one bad key mustn't stop the rest
                continue
        if not parsed:
            raise JWKSFetchError("JWKS endpoint returned zero usable signing keys")
        return parsed

    def _lookup_key(self, kid: str | None) -> PyJWK | None:
        with self._thread_lock:
            if kid is not None:
                return self._keys.get(kid)
            if len(self._keys) == 1:
                return next(iter(self._keys.values()))
            return None

    def _backing_off(self, now: float) -> bool:
        """Stale keys + a recent attempt: serve the cache instead of hammering a down IdP."""
        return bool(self._keys) and (now - self._last_refresh_attempt_at) < self.min_refresh_interval_seconds

    async def refresh_async(self, *, force: bool = False) -> None:
        lock = self._get_async_lock()
        if not force and self._keys and lock.locked():
            return  # refresh already in flight (maybe hung on a down IdP); don't queue behind it
        async with lock:
            now = time.monotonic()
            if not force and (not self._is_expired(now) or self._backing_off(now)):
                return
            if force and not self._can_force_refresh(now):
                return
            self._last_refresh_attempt_at = now
            try:
                if self._async_client is not None:
                    response = await self._async_client.get(self.jwks_url, timeout=self.timeout_seconds)
                else:
                    async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                        response = await client.get(self.jwks_url)
                response.raise_for_status()
                parsed = self._parse_jwks_payload(response.json())
            except JWKSFetchError:
                if self._keys and not force:
                    return
                raise
            except Exception as exc:
                if self._keys and not force:
                    return
                raise JWKSFetchError(f"Failed to fetch JWKS from {self.jwks_url}: {exc}") from exc

            with self._thread_lock:
                self._keys = parsed
                self._fetched_at = time.monotonic()

    def refresh_sync(self, *, force: bool = False) -> None:
        with self._thread_lock:
            now = time.monotonic()
            if not force and (not self._is_expired(now) or self._backing_off(now)):
                return
            if force and not self._can_force_refresh(now):
                return
            self._last_refresh_attempt_at = now
            try:
                if self._sync_client is not None:
                    response = self._sync_client.get(self.jwks_url, timeout=self.timeout_seconds)
                else:
                    with httpx.Client(timeout=self.timeout_seconds) as client:
                        response = client.get(self.jwks_url)
                response.raise_for_status()
                parsed = self._parse_jwks_payload(response.json())
            except JWKSFetchError:
                if self._keys and not force:
                    return
                raise
            except Exception as exc:
                if self._keys and not force:
                    return
                raise JWKSFetchError(f"Failed to fetch JWKS from {self.jwks_url}: {exc}") from exc

            self._keys = parsed
            self._fetched_at = time.monotonic()

    async def get_signing_key(self, kid: str | None) -> PyJWK:
        now = time.monotonic()
        if self._is_expired(now):
            await self.refresh_async(force=False)

        key = self._lookup_key(kid)
        if key is not None:
            return key

        # Key rotation support: refresh once (rate-limited) if unknown kid appears
        if kid is not None:
            await self.refresh_async(force=True)
            key = self._lookup_key(kid)
            if key is not None:
                return key

        raise KeyNotFoundError(f"Signing key '{kid or '<missing>'}' not found in JWKS")

    def get_signing_key_sync(self, kid: str | None) -> PyJWK:
        now = time.monotonic()
        if self._is_expired(now):
            self.refresh_sync(force=False)

        key = self._lookup_key(kid)
        if key is not None:
            return key

        if kid is not None:
            self.refresh_sync(force=True)
            key = self._lookup_key(kid)
            if key is not None:
                return key

        raise KeyNotFoundError(f"Signing key '{kid or '<missing>'}' not found in JWKS")
