"""Thread-safe Bloom filters for high-throughput IAM pre-filtering (revoked JTI & breached passwords)."""

from __future__ import annotations

import hashlib
import math
import struct
import threading
import time
from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime


def _optimal_bit_size(capacity: int, error_rate: float) -> int:
    if capacity < 1:
        raise ValueError("BloomFilter capacity must be >= 1")
    if not (0.0 < error_rate < 1.0):
        raise ValueError("BloomFilter error_rate must be between 0 and 1")
    bits = math.ceil(-(capacity * math.log(error_rate)) / (math.log(2.0) ** 2))
    return max(64, bits)


def _optimal_num_hashes(bit_size: int, capacity: int) -> int:
    return max(1, round((bit_size / capacity) * math.log(2.0)))


class BloomFilter:
    """Fixed-capacity, thread-safe Bloom filter using double hashing over BLAKE2b."""

    def __init__(self, capacity: int = 100_000, error_rate: float = 0.001) -> None:
        self.capacity = capacity
        self.error_rate = error_rate
        self.bit_size = _optimal_bit_size(capacity, error_rate)
        self.num_hashes = _optimal_num_hashes(self.bit_size, capacity)
        self._bytes = bytearray((self.bit_size + 7) // 8)
        self._count = 0
        self._lock = threading.RLock()

    def _positions(self, item: str | bytes) -> tuple[int, ...]:
        raw = item.encode("utf-8") if isinstance(item, str) else item
        digest = hashlib.blake2b(raw, digest_size=16).digest()
        h1, h2 = struct.unpack("<QQ", digest)
        h2 = (h2 % (self.bit_size - 1)) + 1
        return tuple((h1 + i * h2) % self.bit_size for i in range(self.num_hashes))

    def add(self, item: str | bytes) -> None:
        positions = self._positions(item)
        with self._lock:
            for pos in positions:
                self._bytes[pos >> 3] |= 1 << (pos & 7)
            self._count += 1

    def update(self, items: Iterable[str | bytes]) -> None:
        with self._lock:
            for item in items:
                self.add(item)

    def __contains__(self, item: str | bytes) -> bool:
        return self.might_contain(item)

    def might_contain(self, item: str | bytes) -> bool:
        positions = self._positions(item)
        with self._lock:
            return all((self._bytes[pos >> 3] & (1 << (pos & 7))) != 0 for pos in positions)

    def __len__(self) -> int:
        with self._lock:
            return self._count

    @property
    def estimated_false_positive_rate(self) -> float:
        with self._lock:
            if self._count == 0:
                return 0.0
            exponent = -(self.num_hashes * self._count) / self.bit_size
            return (1.0 - math.exp(exponent)) ** self.num_hashes

    def to_bytes(self) -> bytes:
        with self._lock:
            header = struct.pack("<IQdI", self.capacity, self.bit_size, self.error_rate, self._count)
            return header + bytes(self._bytes)

    @classmethod
    def from_bytes(cls, payload: bytes) -> BloomFilter:
        header_size = struct.calcsize("<IQdI")
        if len(payload) < header_size:
            raise ValueError("Invalid serialized BloomFilter payload")
        capacity, bit_size, error_rate, count = struct.unpack("<IQdI", payload[:header_size])
        bf = cls(capacity=capacity, error_rate=error_rate)
        if bf.bit_size != bit_size:
            bf.bit_size = bit_size
            bf.num_hashes = _optimal_num_hashes(bit_size, capacity)
        expected_len = (bf.bit_size + 7) // 8
        raw_bits = payload[header_size:]
        if len(raw_bits) != expected_len:
            raise ValueError("Corrupted BloomFilter bitset length")
        bf._bytes = bytearray(raw_bits)
        bf._count = count
        return bf


class ScalableBloomFilter:
    """Auto-expanding Bloom filter preserving target false-positive rate as items grow."""

    def __init__(
        self,
        initial_capacity: int = 10_000,
        error_rate: float = 0.001,
        *,
        growth_factor: int = 2,
        tightening_ratio: float = 0.5,
    ) -> None:
        if growth_factor < 2:
            raise ValueError("growth_factor must be >= 2")
        if not (0.0 < tightening_ratio < 1.0):
            raise ValueError("tightening_ratio must be between 0 and 1")
        self.growth_factor = growth_factor
        self.tightening_ratio = tightening_ratio
        self._lock = threading.RLock()
        self._filters: list[BloomFilter] = [
            BloomFilter(capacity=initial_capacity, error_rate=error_rate * (1.0 - tightening_ratio))
        ]

    def add(self, item: str | bytes) -> None:
        with self._lock:
            if self.might_contain(item):
                return
            current = self._filters[-1]
            if len(current) >= current.capacity:
                next_cap = current.capacity * self.growth_factor
                next_err = current.error_rate * self.tightening_ratio
                current = BloomFilter(capacity=next_cap, error_rate=next_err)
                self._filters.append(current)
            current.add(item)

    def might_contain(self, item: str | bytes) -> bool:
        with self._lock:
            return any(bf.might_contain(item) for bf in self._filters)

    def __contains__(self, item: str | bytes) -> bool:
        return self.might_contain(item)

    def __len__(self) -> int:
        with self._lock:
            return sum(len(bf) for bf in self._filters)

    @property
    def slice_count(self) -> int:
        with self._lock:
            return len(self._filters)


RevocationVerifier = Callable[[str], Awaitable[bool]]


class RevokedTokenBloomFilter:
    """Bloom pre-filter for revoked tokens, sessions and users.

    Keys are a token ``jti``, a session id (the token's ``sid``) or ``user:<id>``. ``JWTValidator``
    checks all three, so revoking a session or a user rejects every access token issued for it
    *before* the revocation; a fresh sign-in afterwards works.

    Fast path: a Bloom miss means "not revoked" (O(1), no I/O). On a hit, the exact local record
    (with its revocation time) or the optional ``exact_verifier`` (e.g. Redis/DB, for revocations
    made by other replicas) decides, so false positives never reject a valid token.
    Entries are kept ``retention_seconds`` (the longest access-token lifetime): an older token has
    expired anyway, so the exact record never grows without bound.
    """

    def __init__(
        self,
        *,
        initial_capacity: int = 50_000,
        error_rate: float = 0.0005,
        exact_verifier: RevocationVerifier | None = None,
        retention_seconds: float = 3600.0,
    ) -> None:
        self._bloom = ScalableBloomFilter(initial_capacity=initial_capacity, error_rate=error_rate)
        self._revoked_at: dict[str, float] = {}
        self._exact_verifier = exact_verifier
        self._retention = retention_seconds
        self._lock = threading.RLock()

    def revoke(self, key: str, *, at: float | None = None) -> None:
        if not key:
            return
        now = time.time()
        with self._lock:
            self._bloom.add(key)
            self._revoked_at[key] = at if at is not None else now
            if len(self._revoked_at) % 1024 == 0:
                cutoff = now - self._retention
                self._revoked_at = {k: t for k, t in self._revoked_at.items() if t >= cutoff}

    def might_be_revoked(self, key: str) -> bool:
        if not key:
            return False
        return self._bloom.might_contain(key)

    def _local(self, key: str, issued_at: float | None) -> bool | None:
        """True/False if the local record decides, None if it doesn't know the key."""
        with self._lock:
            at = self._revoked_at.get(key)
        if at is None or at < time.time() - self._retention:
            return None
        # A token issued after the revocation (a new sign-in) stays valid.
        return issued_at is None or issued_at <= at

    async def is_revoked(self, key: str, issued_at: float | None = None) -> bool:
        if not key or not self.might_be_revoked(key):
            return False
        local = self._local(key, issued_at)
        if local is not None:
            return local
        if self._exact_verifier is not None:
            return await self._exact_verifier(key)
        return False

    def is_revoked_sync(self, key: str, issued_at: float | None = None) -> bool:
        if not key or not self.might_be_revoked(key):
            return False
        return bool(self._local(key, issued_at))


    def apply_event(self, envelope: dict[str, object]) -> bool:
        """Apply an IAM event envelope (``iam.session.revoked``, ``iam.user.suspended``,
        ``iam.user.deleted``); returns whether it revoked anything. Feed it from a per-replica
        subscription (``lokoon_events.follow_revocations``) so every replica sees every revocation.
        """
        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            return False
        at = _event_time(envelope.get("timestamp"))
        uid = payload.get("user_id")
        kind = envelope.get("event_type")
        if kind == "iam.session.revoked":
            if payload.get("revoke_all") and uid:
                self.revoke(f"user:{uid}", at=at)
                return True
            if payload.get("session_id"):
                self.revoke(str(payload["session_id"]), at=at)
                return True
        elif kind in {"iam.user.suspended", "iam.user.deleted"} and uid:
            self.revoke(f"user:{uid}", at=at)
            return True
        return False


REVOCATION_EVENT_TYPES = ("iam.session.revoked", "iam.user.suspended", "iam.user.deleted")


def _event_time(value: object) -> float | None:
    """Event time, so a sign-in between the revocation and its delivery stays valid."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def revocation_keys(claims: dict[str, object]) -> list[tuple[str, bool]]:
    """(key, issued-before-revocation-only) pairs a token is checked against."""
    keys: list[tuple[str, bool]] = []
    if isinstance(claims.get("jti"), str) and claims["jti"]:
        keys.append((str(claims["jti"]), False))
    if isinstance(claims.get("sid"), str) and claims["sid"]:
        keys.append((str(claims["sid"]), True))
    for claim in ("sub", "global_user_id"):
        if isinstance(claims.get(claim), str) and claims[claim]:
            keys.append((f"user:{claims[claim]}", True))
    return keys


class BreachedPasswordBloomFilter:
    """Fast O(1) breached-password pre-filter keyed by uppercase SHA-1 digest."""

    def __init__(self, *, initial_capacity: int = 100_000, error_rate: float = 0.001) -> None:
        self._bloom = ScalableBloomFilter(initial_capacity=initial_capacity, error_rate=error_rate)

    @staticmethod
    def _hash_password(password: str) -> str:
        return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()

    def add_password(self, password: str) -> None:
        self._bloom.add(self._hash_password(password))

    def add_sha1_hashes(self, sha1_hashes: Iterable[str]) -> None:
        for digest in sha1_hashes:
            norm = digest.strip().upper()
            if norm:
                self._bloom.add(norm)

    def might_be_breached(self, password: str) -> bool:
        return self._bloom.might_contain(self._hash_password(password))
