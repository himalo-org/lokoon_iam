"""Tests for localized Jinja2 templates (en/ne + fallback) and SSRF webhook validation."""

from __future__ import annotations

import pytest
from notification_service.ssrf import SSRFValidationError, validate_webhook_url
from notification_service.templates import (
    NotificationTemplateRenderer,
    TemplateNotFoundError,
    list_template_keys,
)

REQUIRED_TEMPLATE_KEYS = {
    "email_verification",
    "phone_verification",
    "password_reset",
    "new_device_login",
    "suspicious_login",
    "password_change",
    "mfa_change",
    "account_suspension",
    "role_assignment",
    "role_revocation",
    "org_invitation",
    "org_membership_change",
    "session_revocation",
    "credential_expiration",
    "security_alert",
    "account_deletion",
    "admin_approval_request",
}


def test_all_templates_render_en_ne_and_fallback() -> None:
    renderer = NotificationTemplateRenderer()
    available = set(list_template_keys())
    assert REQUIRED_TEMPLATE_KEYS.issubset(available)

    for key in REQUIRED_TEMPLATE_KEYS:
        en = renderer.render(key, locale="en", context={"recipient_name": "Aarav", "code": "123456"})
        ne = renderer.render(key, locale="ne", context={"recipient_name": "आरव", "code": "123456"})
        fb = renderer.render(key, locale="fr", context={"recipient_name": "Aarav"})
        assert en.locale == "en"
        assert ne.locale == "ne"
        assert fb.locale == "en"
        assert en.subject
        assert ne.subject
        assert "<html" in en.html_body
        assert "<html" in ne.html_body

    # HTML autoescaping check
    xss = renderer.render(
        "security_alert",
        locale="en",
        context={"recipient_name": "<script>alert(1)</script>", "category": "test"},
    )
    assert "<script>" not in xss.html_body
    assert "&lt;script&gt;" in xss.html_body

    with pytest.raises(TemplateNotFoundError):
        renderer.render("non_existent_template")


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://hooks.example.com/callback",  # non-HTTPS in production
        "file:///etc/passwd",
        "ftp://example.com/hook",
        "https://user:pass@hooks.example.com/cb",
        "https://localhost/webhook",
        "https://127.0.0.1/webhook",
        "https://10.0.0.5/webhook",
        "https://172.16.0.10/webhook",
        "https://192.168.1.50/webhook",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[::1]/webhook",
        "https://[fe80::1]/webhook",
        "https://100.64.0.10/webhook",
    ],
)
def test_ssrf_blocks_unsafe_urls_in_production(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_webhook_url(bad_url, block_private=True, require_https=True)


def test_ssrf_blocks_dns_resolving_to_private_ip_and_allows_public_ip() -> None:
    with pytest.raises(SSRFValidationError):
        validate_webhook_url(
            "https://rebind.attacker.example/hook",
            block_private=True,
            require_https=True,
            resolver=lambda _host, _port: ["10.20.30.40"],
        )

    valid = validate_webhook_url(
        "https://hooks.partner.example/iam-events",
        block_private=True,
        require_https=True,
        resolver=lambda _host, _port: ["93.184.216.34"],
    )
    assert valid == "https://hooks.partner.example/iam-events"
