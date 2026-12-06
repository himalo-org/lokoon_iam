"""Localized Jinja2 transactional notification templates (en, ne with en fallback)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from jinja2 import BaseLoader, Environment, select_autoescape

SUPPORTED_LOCALES = ("en", "ne")


@dataclass(frozen=True)
class RenderedTemplate:
    template_key: str
    locale: str
    subject: str
    text_body: str
    html_body: str
    category: str


_BASE_HTML = """<!DOCTYPE html>
<html lang="{{ locale }}">
<head><meta charset="utf-8"><title>{{ subject }}</title></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; background: #f9fafb; padding: 24px;">
  <div style="max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 24px;">
    <h2 style="margin-top: 0; color: #111827;">{{ heading }}</h2>
    <p style="line-height: 1.6;">{{ greeting }}</p>
    <p style="line-height: 1.6;">{{ body_line }}</p>
    {% if detail_items %}
    <ul style="background: #f3f4f6; padding: 12px 24px; border-radius: 6px;">
      {% for label, value in detail_items %}
      <li><strong>{{ label }}:</strong> {{ value }}</li>
      {% endfor %}
    </ul>
    {% endif %}
    {% if action_url %}
    <p style="margin: 24px 0;">
      <a href="{{ action_url }}" style="background: #2563eb; color: #ffffff; padding: 10px 18px; border-radius: 6px; text-decoration: none; display: inline-block;">{{ action_label }}</a>
    </p>
    {% endif %}
    <p style="font-size: 13px; color: #6b7280; margin-top: 24px;">{{ footer }}</p>
  </div>
</body>
</html>"""

_BASE_TEXT = """{{ heading }}

{{ greeting }}

{{ body_line }}
{% if detail_items %}
{% for label, value in detail_items %}
- {{ label }}: {{ value }}
{% endfor %}
{% endif %}
{% if action_url %}
{{ action_label }}: {{ action_url }}
{% endif %}

{{ footer }}
"""


# All 17 required IAM notification templates in English (en) and Nepali (ne).
TEMPLATES: dict[str, dict[str, dict[str, str]]] = {
    "email_verification": {
        "category": {"en": "account", "ne": "account"},
        "en": {
            "subject": "Verify your Lokoon email address",
            "heading": "Verify your email address",
            "body_line": "Please verify your email address to activate your Lokoon Identity account. Verification code: {{ code | default('see link below') }}.",
            "action_label": "Verify Email",
        },
        "ne": {
            "subject": "आफ्नो Lokoon इमेल ठेगाना प्रमाणित गर्नुहोस्",
            "heading": "इमेल ठेगाना प्रमाणीकरण",
            "body_line": "आफ्नो Lokoon खाता सक्रिय गर्न कृपया इमेल ठेगाना प्रमाणित गर्नुहोस्। प्रमाणीकरण कोड: {{ code | default('तलको लिङ्क प्रयोग गर्नुहोस्') }}।",
            "action_label": "इमेल प्रमाणित गर्नुहोस्",
        },
    },
    "phone_verification": {
        "category": {"en": "account", "ne": "account"},
        "en": {
            "subject": "Your Lokoon phone verification code",
            "heading": "Phone number verification",
            "body_line": "Use verification code {{ code | default('N/A') }} to confirm your phone number {{ phone_number | default('') }}. This code expires in {{ expires_minutes | default(10) }} minutes.",
            "action_label": "Confirm Phone",
        },
        "ne": {
            "subject": "तपाईंको Lokoon फोन प्रमाणीकरण कोड",
            "heading": "फोन नम्बर प्रमाणीकरण",
            "body_line": "आफ्नो फोन नम्बर {{ phone_number | default('') }} प्रमाणित गर्न कोड {{ code | default('N/A') }} प्रयोग गर्नुहोस्। यो कोड {{ expires_minutes | default(10) }} मिनेटमा समाप्त हुन्छ।",
            "action_label": "फोन प्रमाणित गर्नुहोस्",
        },
    },
    "password_reset": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "Reset your Lokoon password",
            "heading": "Password reset request",
            "body_line": "We received a request to reset your Lokoon password. If you did not request this, you can safely ignore this message.",
            "action_label": "Reset Password",
        },
        "ne": {
            "subject": "आफ्नो Lokoon पासवर्ड रिसेट गर्नुहोस्",
            "heading": "पासवर्ड रिसेट अनुरोध",
            "body_line": "तपाईंको Lokoon पासवर्ड रिसेट गर्ने अनुरोध प्राप्त भएको छ। यदि यो तपाईंले गर्नुभएको होइन भने यो सन्देश बेवास्ता गर्नुहोस्।",
            "action_label": "पासवर्ड रिसेट गर्नुहोस्",
        },
    },
    "new_device_login": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "New device sign-in to your Lokoon account",
            "heading": "New device detected",
            "body_line": "A sign-in occurred from a new device ({{ device | default('Unknown device') }}) at {{ location | default('Unknown location') }}.",
            "action_label": "Review Active Sessions",
        },
        "ne": {
            "subject": "तपाईंको Lokoon खातामा नयाँ उपकरणबाट लगइन",
            "heading": "नयाँ उपकरण पहिचान गरियो",
            "body_line": "नयाँ उपकरण ({{ device | default('अज्ञात उपकरण') }}) बाट {{ location | default('अज्ञात स्थान') }} मा लगइन गरिएको छ।",
            "action_label": "सत्रहरू समीक्षा गर्नुहोस्",
        },
    },
    "suspicious_login": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "URGENT: Suspicious sign-in attempt blocked",
            "heading": "Suspicious activity detected",
            "body_line": "We detected suspicious login activity ({{ reason | default('anomalous access') }}) on your account. Please review your security settings immediately.",
            "action_label": "Secure Account",
        },
        "ne": {
            "subject": "अत्यावश्यक: शंकास्पद लगइन प्रयास रोकियो",
            "heading": "शंकास्पद गतिविधि पत्ता लाग्यो",
            "body_line": "तपाईंको खातामा शंकास्पद लगइन गतिविधि ({{ reason | default('असामान्य पहुँच') }}) देखिएको छ। कृपया तुरुन्तै सुरक्षा सेटिङ जाँच गर्नुहोस्।",
            "action_label": "खाता सुरक्षित गर्नुहोस्",
        },
    },
    "password_change": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "Your Lokoon password was changed",
            "heading": "Password updated",
            "body_line": "Your Lokoon account password was changed successfully. If this was not you, contact security immediately.",
            "action_label": "Review Security",
        },
        "ne": {
            "subject": "तपाईंको Lokoon पासवर्ड परिवर्तन गरियो",
            "heading": "पासवर्ड अद्यावधिक भयो",
            "body_line": "तपाईंको Lokoon खाताको पासवर्ड सफलतापूर्वक परिवर्तन गरिएको छ। यदि यो तपाईंले गर्नुभएको होइन भने तुरुन्तै सुरक्षा टोलीलाई सम्पर्क गर्नुहोस्।",
            "action_label": "सुरक्षा जाँच गर्नुहोस्",
        },
    },
    "mfa_change": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "Multi-factor authentication updated on your account",
            "heading": "MFA settings changed",
            "body_line": "Your multi-factor authentication configuration ({{ credential_type | default('MFA') }} - {{ action | default('updated') }}) was modified.",
            "action_label": "Manage MFA",
        },
        "ne": {
            "subject": "तपाईंको खाताको बहु-तह प्रमाणीकरण (MFA) अद्यावधिक गरियो",
            "heading": "MFA सेटिङ परिवर्तन",
            "body_line": "तपाईंको MFA कन्फिगरेसन ({{ credential_type | default('MFA') }} - {{ action | default('अद्यावधिक') }}) परिवर्तन गरिएको छ।",
            "action_label": "MFA व्यवस्थापन गर्नुहोस्",
        },
    },
    "account_suspension": {
        "category": {"en": "account", "ne": "account"},
        "en": {
            "subject": "Your Lokoon account has been suspended",
            "heading": "Account suspended",
            "body_line": "Your account has been suspended. Reason: {{ reason_code | default('policy_review') }}.",
            "action_label": "Contact Support",
        },
        "ne": {
            "subject": "तपाईंको Lokoon खाता निलम्बन गरिएको छ",
            "heading": "खाता निलम्बित",
            "body_line": "तपाईंको खाता निलम्बन गरिएको छ। कारण: {{ reason_code | default('policy_review') }}।",
            "action_label": "सहायता सम्पर्क गर्नुहोस्",
        },
    },
    "role_assignment": {
        "category": {"en": "organization", "ne": "organization"},
        "en": {
            "subject": "New role assigned: {{ role_name | default('role') }}",
            "heading": "Role assigned",
            "body_line": "You have been assigned the role '{{ role_name | default('role') }}' in scope '{{ scope | default('realm') }}'.",
            "action_label": "View Permissions",
        },
        "ne": {
            "subject": "नयाँ भूमिका प्रदान गरियो: {{ role_name | default('role') }}",
            "heading": "भूमिका प्रदान गरियो",
            "body_line": "तपाईंलाई '{{ scope | default('realm') }}' दायरामा '{{ role_name | default('role') }}' भूमिका प्रदान गरिएको छ।",
            "action_label": "अनुमतिहरू हेर्नुहोस्",
        },
    },
    "role_revocation": {
        "category": {"en": "organization", "ne": "organization"},
        "en": {
            "subject": "Role revoked: {{ role_name | default('role') }}",
            "heading": "Role revoked",
            "body_line": "The role '{{ role_name | default('role') }}' in scope '{{ scope | default('realm') }}' has been revoked from your account.",
            "action_label": "View Account",
        },
        "ne": {
            "subject": "भूमिका फिर्ता लिइयो: {{ role_name | default('role') }}",
            "heading": "भूमिका फिर्ता",
            "body_line": "'{{ scope | default('realm') }}' दायराबाट '{{ role_name | default('role') }}' भूमिका हटाइएको छ।",
            "action_label": "खाता हेर्नुहोस्",
        },
    },
    "org_invitation": {
        "category": {"en": "organization", "ne": "organization"},
        "en": {
            "subject": "You were added to organization {{ organization_name | default(organization_id | default('Lokoon Org')) }}",
            "heading": "Organization invitation & membership",
            "body_line": "You have been invited or added to organization {{ organization_name | default(organization_id | default('')) }}.",
            "action_label": "Open Organization",
        },
        "ne": {
            "subject": "तपाईंलाई संस्था {{ organization_name | default(organization_id | default('Lokoon Org')) }} मा आमन्त्रण गरिएको छ",
            "heading": "संस्था सदस्यता आमन्त्रण",
            "body_line": "तपाईंलाई {{ organization_name | default(organization_id | default('')) }} संस्थामा थपिएको वा आमन्त्रण गरिएको छ।",
            "action_label": "संस्था खोल्नुहोस्",
        },
    },
    "org_membership_change": {
        "category": {"en": "organization", "ne": "organization"},
        "en": {
            "subject": "Organization membership updated",
            "heading": "Organization membership changed",
            "body_line": "Your membership in organization {{ organization_id | default('') }} has been updated ({{ change_type | default('updated') }}).",
            "action_label": "View Organization",
        },
        "ne": {
            "subject": "संस्थाको सदस्यता अद्यावधिक गरियो",
            "heading": "संस्था सदस्यता परिवर्तन",
            "body_line": "संस्था {{ organization_id | default('') }} मा तपाईंको सदस्यता अद्यावधिक ({{ change_type | default('updated') }}) गरिएको छ।",
            "action_label": "संस्था हेर्नुहोस्",
        },
    },
    "session_revocation": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "Your Lokoon session was revoked",
            "heading": "Session revoked",
            "body_line": "One or more active sessions were terminated (reason: {{ reason | default('explicit_logout') }}).",
            "action_label": "Sign In Again",
        },
        "ne": {
            "subject": "तपाईंको Lokoon सत्र रद्द गरियो",
            "heading": "सत्र रद्द भयो",
            "body_line": "तपाईंको एक वा बढी सक्रिय सत्रहरू समाप्त गरिएका छन् (कारण: {{ reason | default('explicit_logout') }})।",
            "action_label": "पुनः लगइन गर्नुहोस्",
        },
    },
    "credential_expiration": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "Action required: Credential expiring soon",
            "heading": "Credential expiration notice",
            "body_line": "Your {{ credential_type | default('API credential') }} will expire on {{ expires_at | default('soon') }}. Please rotate it to avoid interruption.",
            "action_label": "Rotate Credential",
        },
        "ne": {
            "subject": "कारबाही आवश्यक: प्रमाणपत्र छिट्टै समाप्त हुँदैछ",
            "heading": "प्रमाणपत्र समाप्ति सूचना",
            "body_line": "तपाईंको {{ credential_type | default('API प्रमाणपत्र') }} मिति {{ expires_at | default('चाँडै') }} मा समाप्त हुँदैछ। कृपया समयमै नवीकरण गर्नुहोस्।",
            "action_label": "नवीकरण गर्नुहोस्",
        },
    },
    "security_alert": {
        "category": {"en": "security", "ne": "security"},
        "en": {
            "subject": "[{{ severity | default('HIGH') | upper }}] Lokoon security alert: {{ category | default('alert') }}",
            "heading": "Security alert",
            "body_line": "A {{ severity | default('high') }} severity security alert ({{ category | default('security_event') }}) was triggered for your account.",
            "action_label": "Inspect Alert",
        },
        "ne": {
            "subject": "[{{ severity | default('HIGH') | upper }}] Lokoon सुरक्षा चेतावनी: {{ category | default('alert') }}",
            "heading": "सुरक्षा चेतावनी",
            "body_line": "तपाईंको खाताको लागि {{ severity | default('high') }} स्तरको सुरक्षा चेतावनी ({{ category | default('security_event') }}) जारी गरिएको छ।",
            "action_label": "चेतावनी हेर्नुहोस्",
        },
    },
    "account_deletion": {
        "category": {"en": "account", "ne": "account"},
        "en": {
            "subject": "Lokoon account deletion confirmation",
            "heading": "Account deletion processed",
            "body_line": "Your Lokoon account deletion request (mode: {{ deletion_mode | default('soft_delete') }}) has been processed.",
            "action_label": "Contact Support",
        },
        "ne": {
            "subject": "Lokoon खाता मेटाउने पुष्टि",
            "heading": "खाता मेटाउने प्रक्रिया पूरा भयो",
            "body_line": "तपाईंको Lokoon खाता मेटाउने अनुरोध ({{ deletion_mode | default('soft_delete') }}) प्रक्रिया गरिएको छ।",
            "action_label": "सहायता सम्पर्क गर्नुहोस्",
        },
    },
    "admin_approval_request": {
        "category": {"en": "admin", "ne": "admin"},
        "en": {
            "subject": "Admin approval required: {{ request_type | default('privileged action') }}",
            "heading": "Admin approval requested",
            "body_line": "An administrative approval request ({{ request_type | default('privileged_operation') }}) requires your review.",
            "action_label": "Review Request",
        },
        "ne": {
            "subject": "प्रशासक स्वीकृति आवश्यक: {{ request_type | default('privileged action') }}",
            "heading": "प्रशासक स्वीकृति अनुरोध",
            "body_line": "प्रशासनिक स्वीकृति अनुरोध ({{ request_type | default('privileged_operation') }}) तपाईंको समीक्षाको प्रतीक्षामा छ।",
            "action_label": "अनुरोध समीक्षा गर्नुहोस्",
        },
    },
}

_LOCALE_CHROME: dict[str, dict[str, str]] = {
    "en": {
        "greeting_named": "Hello {{ recipient_name }},",
        "greeting_default": "Hello,",
        "footer": "This is an automated security/service notification from Lokoon Identity. Do not share verification codes or links.",
    },
    "ne": {
        "greeting_named": "नमस्कार {{ recipient_name }},",
        "greeting_default": "नमस्कार,",
        "footer": "यो Lokoon Identity बाट स्वचालित रूपमा पठाइएको सुरक्षा/सेवा सूचना हो। प्रमाणीकरण कोड कसैसँग साझा नगर्नुहोस्।",
    },
}


class TemplateNotFoundError(ValueError):
    """Raised when an unknown notification template_key is requested."""


def list_template_keys() -> tuple[str, ...]:
    return tuple(sorted(TEMPLATES.keys()))


class NotificationTemplateRenderer:
    """Renders localized (en/ne with en fallback) transactional email and in-app content."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=BaseLoader(),
            autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True),
        )
        self._text_env = Environment(loader=BaseLoader(), autoescape=False)

    def resolve_locale(self, locale: str | None) -> str:
        if not locale:
            return "en"
        normalized = locale.strip().lower().split("-")[0].split("_")[0]
        return normalized if normalized in SUPPORTED_LOCALES else "en"

    def render(
        self,
        template_key: str,
        *,
        locale: str | None = "en",
        context: dict[str, Any] | None = None,
    ) -> RenderedTemplate:
        spec = TEMPLATES.get(template_key)
        if spec is None:
            raise TemplateNotFoundError(f"Unknown notification template '{template_key}'")

        resolved_locale = self.resolve_locale(locale)
        localized = spec.get(resolved_locale) or spec["en"]
        chrome = _LOCALE_CHROME.get(resolved_locale) or _LOCALE_CHROME["en"]
        ctx = dict(context or {})

        subject = self._text_env.from_string(localized["subject"]).render(**ctx)
        heading = self._text_env.from_string(localized["heading"]).render(**ctx)
        body_line = self._text_env.from_string(localized["body_line"]).render(**ctx)
        action_label = self._text_env.from_string(localized["action_label"]).render(**ctx)
        greeting_tpl = chrome["greeting_named"] if ctx.get("recipient_name") else chrome["greeting_default"]
        greeting = self._text_env.from_string(greeting_tpl).render(**ctx)

        detail_items: list[tuple[str, str]] = []
        raw_details = ctx.get("details")
        if isinstance(raw_details, dict):
            detail_items = [(str(k), str(v)) for k, v in raw_details.items()]

        render_vars = {
            "locale": resolved_locale,
            "subject": subject,
            "heading": heading,
            "greeting": greeting,
            "body_line": body_line,
            "detail_items": detail_items,
            "action_url": ctx.get("action_url"),
            "action_label": action_label,
            "footer": chrome["footer"],
        }

        html_body = self._env.from_string(_BASE_HTML).render(**render_vars)
        text_body = self._text_env.from_string(_BASE_TEXT).render(**render_vars).strip()
        category = spec.get("category", {}).get("en", "security")

        return RenderedTemplate(
            template_key=template_key,
            locale=resolved_locale,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            category=category,
        )
