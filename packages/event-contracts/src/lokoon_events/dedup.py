"""Idempotent event deduplication interfaces and implementations."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Protocol, runtime_checkable
from uuid import UUID


@runtime_checkable
class EventDeduplicationStore(Protocol):
    """Contract for idempotent consumer deduplication by unique event_id."""

    async def is_processed(self, event_id: UUID) -> bool:
        """Return True if event_id has already been processed."""
        ...

    async def mark_processed(self, event_id: UUID, ttl_seconds: int = 86400) -> None:
        """Record event_id as processed for ttl_seconds."""
        ...

    async def check_and_mark(self, event_id: UUID, ttl_seconds: int = 86400) -> bool:
        """Atomically check and mark; returns True if newly claimed, False if duplicate."""
        ...


class InMemoryDeduplicationStore:
    """Asyncio-safe in-memory deduplication store with TTL expiration."""

    def __init__(self) -> None:
        self._entries: dict[UUID, float] = {}
        self._lock = asyncio.Lock()

    def _evict_expired(self, now: float) -> None:
        expired = [key for key, exp in self._entries.items() if exp <= now]
        for key in expired:
            del self._entries[key]

    async def is_processed(self, event_id: UUID) -> bool:
        async with self._lock:
            now = time.monotonic()
            self._evict_expired(now)
            return event_id in self._entries

    async def mark_processed(self, event_id: UUID, ttl_seconds: int = 86400) -> None:
        async with self._lock:
            now = time.monotonic()
            self._evict_expired(now)
            self._entries[event_id] = now + ttl_seconds

    async def check_and_mark(self, event_id: UUID, ttl_seconds: int = 86400) -> bool:
        async with self._lock:
            now = time.monotonic()
            self._evict_expired(now)
            if event_id in self._entries:
                return False
            self._entries[event_id] = now + ttl_seconds
            return True


@runtime_checkable
class AsyncRedisLike(Protocol):
    async def set(self, name: str, value: str, ex: int | None = None, nx: bool = False) -> Any: ...
    async def exists(self, *names: str) -> int: ...


class RedisDeduplicationStore:
    """Redis-backed atomic idempotent deduplication store (SET key 1 EX ttl NX)."""

    def __init__(self, redis_client: AsyncRedisLike, key_prefix: str = "lokoon:iam:dedup:") -> None:
        self._redis = redis_client
        self._key_prefix = key_prefix

    def _key(self, event_id: UUID) -> str:
        return f"{self._key_prefix}{event_id}"

    async def is_processed(self, event_id: UUID) -> bool:
        return bool(await self._redis.exists(self._key(event_id)))

    async def mark_processed(self, event_id: UUID, ttl_seconds: int = 86400) -> None:
        await self._redis.set(self._key(event_id), "1", ex=ttl_seconds)

    async def check_and_mark(self, event_id: UUID, ttl_seconds: int = 86400) -> bool:
        acquired = await self._redis.set(self._key(event_id), "1", ex=ttl_seconds, nx=True)
        return bool(acquired)
