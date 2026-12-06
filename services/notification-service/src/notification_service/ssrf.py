"""SSRF protection and HMAC secret utilities for webhook endpoints."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import secrets
import socket
from collections.abc import Callable
from urllib.parse import urlparse

from cryptography.fernet import Fernet

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
    }
)


class SSRFValidationError(ValueError):
    """Raised when a webhook URL violates SSRF safety rules."""


ResolverFn = Callable[[str, int], list[str]]


def _default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            ips.append(sockaddr[0])
    return ips


def is_forbidden_ip(ip_str: str) -> bool:
    """Return True if the IP address is private, loopback, link-local, multicast, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NETWORK:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return is_forbidden_ip(str(addr.ipv4_mapped))
    return False


def validate_webhook_url(
    url: str,
    *,
    block_private: bool = True,
    require_https: bool = True,
    resolver: ResolverFn | None = None,
) -> str:
    """Validate webhook URL scheme, hostname, and resolved IP addresses against SSRF."""
    if not url or not isinstance(url, str):
        raise SSRFValidationError("Webhook URL must be a non-empty string")
    stripped = url.strip()
    parsed = urlparse(stripped)

    scheme = (parsed.scheme or "").lower()
    allowed_schemes = {"https"} if require_https else {"http", "https"}
    if scheme not in allowed_schemes:
        raise SSRFValidationError(
            f"Webhook URL scheme '{scheme}' is not allowed (allowed: {sorted(allowed_schemes)})"
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Webhook URL must not contain embedded credentials")

    host = parsed.hostname
    if not host:
        raise SSRFValidationError("Webhook URL must contain a valid hostname")
    host_lower = host.lower().rstrip(".")

    port = parsed.port or (443 if scheme == "https" else 80)

    if block_private:
        if host_lower in BLOCKED_HOSTNAMES or host_lower.endswith(
            (".localhost", ".local", ".internal")
        ):
            raise SSRFValidationError(f"Webhook host '{host}' is forbidden in production")

        # Check literal IP first
        try:
            ip_obj = ipaddress.ip_address(host_lower.split("%", 1)[0])
            if is_forbidden_ip(str(ip_obj)):
                raise SSRFValidationError(
                    f"Webhook IP '{ip_obj}' is private, loopback, or link-local"
                )
            return stripped
        except ValueError:
            pass

        resolve = resolver or _default_dns_resolver
        try:
            resolved_ips = resolve(host_lower, port)
        except OSError as exc:
            raise SSRFValidationError(f"Unable to resolve webhook hostname '{host}': {exc}") from exc

        if not resolved_ips:
            raise SSRFValidationError(f"Webhook hostname '{host}' resolved to no IP addresses")

        for ip_str in resolved_ips:
            if is_forbidden_ip(ip_str):
                raise SSRFValidationError(
                    f"Webhook host '{host}' resolved to forbidden IP '{ip_str}'"
                )

    return stripped


def generate_webhook_secret() -> str:
    return f"whsec_{secrets.token_urlsafe(32)}"


def hash_webhook_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _fernet_from_master_key(master_key: str) -> Fernet:
    digest = hashlib.sha256(master_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_webhook_secret(secret: str, master_key: str) -> str:
    return _fernet_from_master_key(master_key).encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_webhook_secret(ciphertext: str, master_key: str) -> str:
    return _fernet_from_master_key(master_key).decrypt(ciphertext.encode("ascii")).decode("utf-8")


def sign_webhook_payload(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"
