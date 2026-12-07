"""keycloak_patch_existing_realm._url_list must accept the .env forms that reach it."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from keycloak_patch_existing_realm import _url_list  # noqa: E402

WANT = ["https://a.lokoon.com/auth/callback", "https://b.lokoon.com/x"]


def test_json_array() -> None:
    assert _url_list('["https://a.lokoon.com/auth/callback", "https://b.lokoon.com/x"]') == WANT


def test_bash_sourced_env_strips_quotes() -> None:
    assert _url_list("[https://a.lokoon.com/auth/callback, https://b.lokoon.com/x]") == WANT


def test_plain_list() -> None:
    assert _url_list("https://a.lokoon.com/auth/callback https://b.lokoon.com/x") == WANT
