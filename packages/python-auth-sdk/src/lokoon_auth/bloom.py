"""Thread-safe Bloom filters for high-throughput IAM pre-filtering (revoked JTI & breached passwords)."""

from __future__ import annotations

import hashlib
import math
import struct
import threading
from collections.abc import Awaitable, Callable, Iterable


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
    """Zero-false-negative Bloom pre-filter for revoked JWT `jti` / session IDs.

    Fast path: if `jti` is not in the Bloom filter, it is guaranteed not revoked (O(1), no I/O).
    Slow path: if the Bloom filter hits, an optional exact verifier (e.g. Redis/DB) confirms
    whether the `jti` is truly revoked so false positives never reject valid tokens.
    """

    def __init__(
        self,
        *,
        initial_capacity: int = 50_000,
        error_rate: float = 0.0005,
        exact_verifier: RevocationVerifier | None = None,
    ) -> None:
        self._bloom = ScalableBloomFilter(initial_capacity=initial_capacity, error_rate=error_rate)
        self._exact_revoked: set[str] = set()
        self._exact_verifier = exact_verifier
        self._lock = threading.RLock()

    def revoke(self, jti: str) -> None:
        if not jti:
            return
        with self._lock:
            self._bloom.add(jti)
            self._exact_revoked.add(jti)

    def might_be_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        return self._bloom.might_contain(jti)

    async def is_revoked(self, jti: str) -> bool:
        if not jti or not self.might_be_revoked(jti):
            return False
        with self._lock:
            if jti in self._exact_revoked:
                return True
        if self._exact_verifier is not None:
            return await self._exact_verifier(jti)
        return False

    def is_revoked_sync(self, jti: str) -> bool:
        if not jti or not self.might_be_revoked(jti):
            return False
        with self._lock:
            return jti in self._exact_revoked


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
