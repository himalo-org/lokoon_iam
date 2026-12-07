"""Bring an already-imported `lokoon` realm up to the current realm template.

Keycloak only imports the realm template on first boot, so existing environments need this
one-time patch (fresh environments get the same flow from lokoon-realm.json.template).

Fix: the old `lokoon-mfa-methods` (REQUIRED, OTP|WebAuthn ALTERNATIVE) failed the login for
admins with no second factor yet, so they could never enroll. Now:
  admin with a 2nd factor  -> challenged (lokoon-mfa-methods, conditional on "user configured")
  admin without one        -> forced TOTP enrollment (lokoon-admin-mfa-enroll)
  admins skip lokoon-user-optional-mfa (no double OTP prompt)

Also: `basic` scope (sub claim) on lokoon-* clients, Keycloak Account API access for the account
portal, amr claim for admin MFA, client URLs + SMTP from env. Also grants the lokoon-iam-management-api service account its realm-scoped admin roles, so the
IAM API never needs the master-realm bootstrap admin.

Idempotent. Runs automatically as the `keycloak-config` Compose service (IAM API service account).
Manual: python scripts/keycloak_patch_existing_realm.py   (reads KC_URL and KC_CLIENT_IAM_MGMT_API_SECRET,
or KC_BOOTSTRAP_ADMIN_*)
"""

from __future__ import annotations

import json
import os
import re
import sys

import httpx

KC = os.getenv("KC_URL", "http://localhost:8180")
REALM = os.getenv("KC_REALM", "lokoon")
BASE = f"{KC}/admin/realms/{REALM}/authentication"


def _token() -> str:
    """Prefer the IAM API service account (realm-management roles, no master password needed);
    fall back to the master-realm bootstrap admin."""
    secret = os.getenv("KC_CLIENT_IAM_MGMT_API_SECRET")
    if secret:
        resp = httpx.post(
            f"{KC}/realms/{REALM}/protocol/openid-connect/token",
            data={"grant_type": "client_credentials", "client_id": "lokoon-iam-management-api",
                  "client_secret": secret},
        )
    else:
        resp = httpx.post(
            f"{KC}/realms/master/protocol/openid-connect/token",
            data={"grant_type": "password", "client_id": "admin-cli",
                  "username": os.getenv("KC_BOOTSTRAP_ADMIN_USERNAME", "kc-bootstrap-admin"),
                  "password": os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"]},
        )
    resp.raise_for_status()
    return resp.json()["access_token"]


IAM_API_ADMIN_ROLES = ("view-realm", "manage-realm", "view-users", "query-users", "manage-users",
                       "query-groups", "view-clients", "query-clients", "manage-clients", "view-events")


SA_MAPPERS = ({
    "name": "sa-client-roles",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-usermodel-client-role-mapper",
    "config": {"multivalued": "true", "access.token.claim": "true", "id.token.claim": "false",
               "userinfo.token.claim": "false", "claim.name": "resource_access.${client_id}.roles",
               "jsonType.label": "String"},
},)


def grant_iam_api_admin_roles(c: httpx.Client) -> None:
    admin = f"{KC}/admin/realms/{REALM}"
    client = c.get(f"{admin}/clients", params={"clientId": "lokoon-iam-management-api"}).json()[0]
    sa = c.get(f"{admin}/clients/{client['id']}/service-account-user").json()
    rm = c.get(f"{admin}/clients", params={"clientId": "realm-management"}).json()[0]
    roles = [r for r in c.get(f"{admin}/clients/{rm['id']}/roles").json() if r["name"] in IAM_API_ADMIN_ROLES]
    assert len(roles) == len(IAM_API_ADMIN_ROLES), [r["name"] for r in roles]
    # Only POST what is missing: when this script runs as that service account it can read
    # but not necessarily re-grant its own roles.
    have_roles = {r["name"] for r in c.get(f"{admin}/users/{sa['id']}/role-mappings/clients/{rm['id']}").json()}
    if missing := [r for r in roles if r["name"] not in have_roles]:
        c.post(f"{admin}/users/{sa['id']}/role-mappings/clients/{rm['id']}", json=missing).raise_for_status()
    # fullScopeAllowed=false: roles reach the token only if scope-mapped too.
    scoped = {r["name"] for r in c.get(f"{admin}/clients/{client['id']}/scope-mappings/clients/{rm['id']}").json()}
    if missing := [r for r in roles if r["name"] not in scoped]:
        c.post(f"{admin}/clients/{client['id']}/scope-mappings/clients/{rm['id']}", json=missing).raise_for_status()
    # lokoon-roles only applies to human role holders, so the SA needs its own client-role mapper.
    have = {m["name"] for m in client.get("protocolMappers", [])}
    for mapper in SA_MAPPERS:
        if mapper["name"] not in have:
            c.post(f"{admin}/clients/{client['id']}/protocol-mappers/models", json=mapper).raise_for_status()
    # KC 26.8 admin REST requires the built-in kc-admin-api scope (admin API audience).
    scope = next(x for x in c.get(f"{admin}/client-scopes").json() if x["name"] == "kc-admin-api")
    c.put(f"{admin}/clients/{client['id']}/default-client-scopes/{scope['id']}").raise_for_status()
    print(f"IAM API service account has {len(roles)} realm-management roles.")


BASIC_SCOPE = {
    "name": "basic",
    "protocol": "openid-connect",
    "attributes": {"include.in.token.scope": "false", "display.on.consent.screen": "false"},
    "protocolMappers": [
        {"name": "sub", "protocol": "openid-connect", "protocolMapper": "oidc-sub-mapper",
         "config": {"introspection.token.claim": "true", "access.token.claim": "true"}},
        {"name": "auth_time", "protocol": "openid-connect",
         "protocolMapper": "oidc-usersessionmodel-note-mapper",
         "config": {"user.session.note": "AUTH_TIME", "id.token.claim": "true",
                    "introspection.token.claim": "true", "access.token.claim": "true",
                    "claim.name": "auth_time", "jsonType.label": "long"}},
    ],
}


def ensure_basic_scope(c: httpx.Client) -> None:
    """KC 25+ only puts `sub` in access tokens via the built-in `basic` scope; the realm
    template replaced the built-ins without it, so every API rejected tokens (no `sub`)."""
    admin = f"{KC}/admin/realms/{REALM}"
    scope = next((x for x in c.get(f"{admin}/client-scopes").json() if x["name"] == "basic"), None)
    if scope is None:
        c.post(f"{admin}/client-scopes", json=BASIC_SCOPE).raise_for_status()
        scope = next(x for x in c.get(f"{admin}/client-scopes").json() if x["name"] == "basic")
    def put_ok(url: str) -> None:  # 409 = already linked
        r = c.put(url)
        if r.status_code != 409:
            r.raise_for_status()

    put_ok(f"{admin}/default-default-client-scopes/{scope['id']}")
    for client in c.get(f"{admin}/clients").json():
        if client["clientId"].startswith("lokoon-"):  # built-in KC clients are read-only
            put_ok(f"{admin}/clients/{client['id']}/default-client-scopes/{scope['id']}")
    print("basic scope (sub claim) attached to all lokoon-* clients.")


PORTAL_ACCOUNT_MAPPERS = (
    {"name": "account-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
     "config": {"included.client.audience": "account", "access.token.claim": "true",
                "id.token.claim": "false", "introspection.token.claim": "true"}},
    {"name": "account-client-roles", "protocol": "openid-connect",
     "protocolMapper": "oidc-usermodel-client-role-mapper",
     "config": {"usermodel.clientRoleMapping.clientId": "account", "claim.name": "resource_access.account.roles",
                "multivalued": "true", "jsonType.label": "String", "access.token.claim": "true",
                "id.token.claim": "false", "userinfo.token.claim": "false", "introspection.token.claim": "true"}},
)


def grant_portal_account_api(c: httpx.Client) -> None:
    """The account portal calls Keycloak's Account REST API (sessions, credentials, linked
    accounts), which needs aud=account plus the user's account roles in the token."""
    admin = f"{KC}/admin/realms/{REALM}"
    portal = c.get(f"{admin}/clients", params={"clientId": "lokoon-account-portal"}).json()[0]
    have = {m["name"] for m in portal.get("protocolMappers", [])}
    for mapper in PORTAL_ACCOUNT_MAPPERS:
        if mapper["name"] not in have:
            c.post(f"{admin}/clients/{portal['id']}/protocol-mappers/models", json=mapper).raise_for_status()
    account = c.get(f"{admin}/clients", params={"clientId": "account"}).json()[0]
    roles = [r for r in c.get(f"{admin}/clients/{account['id']}/roles").json()
             if r["name"] in ("manage-account", "view-profile")]
    c.post(f"{admin}/clients/{portal['id']}/scope-mappings/clients/{account['id']}", json=roles).raise_for_status()
    # Organization invitations (notifications page) live in the IAM API.
    aud_iam = next(x for x in c.get(f"{admin}/client-scopes").json() if x["name"] == "aud-iam")
    r = c.put(f"{admin}/clients/{portal['id']}/default-client-scopes/{aud_iam['id']}")
    if r.status_code != 409:
        r.raise_for_status()
    print("Account portal can call the Keycloak Account API and IAM API.")


AMR_VALUES = {"auth-otp-form": "otp", "webauthn-authenticator": "hwk"}


def enable_amr_claim(c: httpx.Client) -> None:
    """Admin console + IAM API require amr/acr MFA evidence. Keycloak's AMR mapper only emits a
    value for executions whose config sets default.reference.value; without it, admins who just
    did TOTP were still told "Step-up MFA needed" and sensitive IAM calls were rejected."""
    admin = f"{KC}/admin/realms/{REALM}"
    for flow in c.get(f"{admin}/authentication/flows").json():
        if flow.get("builtIn"):
            continue
        alias = flow["alias"]
        for e in c.get(f"{admin}/authentication/flows/{alias}/executions").json():
            value = AMR_VALUES.get(e.get("providerId", ""))
            if value and not e.get("authenticationConfig"):
                c.post(f"{admin}/authentication/executions/{e['id']}/config",
                       json={"alias": f"lokoon-amr-{value}-{e['id'][:8]}",
                             "config": {"default.reference.value": value}}).raise_for_status()
    client = c.get(f"{admin}/clients", params={"clientId": "lokoon-admin-web"}).json()[0]
    if not any(m["protocolMapper"] == "oidc-amr-mapper" for m in client.get("protocolMappers", [])):
        c.post(f"{admin}/clients/{client['id']}/protocol-mappers/models",
               json={"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper",
                     "config": {"id.token.claim": "true", "access.token.claim": "true",
                                "introspection.token.claim": "true"}}).raise_for_status()
    print("amr claim (otp/hwk) enabled for lokoon-admin-web.")


CLIENT_URL_ENV = {
    "lokoon-account-portal": "KC_LOKOON_ACCOUNT_PORTAL",
    "lokoon-admin-web": "KC_LOKOON_ADMIN_WEB",
    "lokoon-places-web": "KC_LOKOON_PLACES_WEB",
    "lokoon-events-web": "KC_LOKOON_EVENTS_WEB",
    "lokoon-mobile": "KC_LOKOON_MOBILE",
}


def _url_list(raw: str) -> list[str]:
    """JSON array as in .env.example, or the same with quotes stripped (what `. ./.env` in bash
    leaves), or a plain comma/space separated list."""
    try:
        value = json.loads(raw)
        if isinstance(value, list):
            return [str(v) for v in value]
    except json.JSONDecodeError:
        pass
    return [u.strip("\"' ") for u in re.split(r"[,\s]+", raw.strip("[] ")) if u.strip("\"' ")]


def apply_client_urls(c: httpx.Client) -> None:
    """Realm import runs once, so KC_LOKOON_<CLIENT>_{REDIRECT_URIS,WEB_ORIGINS,POST_LOGOUT_URIS}
    set later (e.g. moving behind a public domain) never reached Keycloak -> "Invalid parameter:
    redirect_uri". Push any that are set; same formats as .env.example (JSON arrays, ## list)."""
    admin = f"{KC}/admin/realms/{REALM}"
    for client_id, prefix in CLIENT_URL_ENV.items():
        redirects = os.getenv(f"{prefix}_REDIRECT_URIS", "").strip()
        origins = os.getenv(f"{prefix}_WEB_ORIGINS", "").strip()
        logout = os.getenv(f"{prefix}_POST_LOGOUT_URIS", "").strip()
        if not (redirects or origins or logout):
            continue
        found = c.get(f"{admin}/clients", params={"clientId": client_id}).json()
        if not found:
            continue
        rep = found[0]
        if redirects:
            rep["redirectUris"] = _url_list(redirects)
        if origins:
            rep["webOrigins"] = _url_list(origins)
        if logout:
            rep.setdefault("attributes", {})["post.logout.redirect.uris"] = logout
        c.put(f"{admin}/clients/{rep['id']}", json=rep).raise_for_status()
        print(f"{client_id}: redirectUris={rep['redirectUris']} webOrigins={rep['webOrigins']}")


def apply_smtp(c: httpx.Client) -> None:
    """Realm import runs once; push the SMTP server from env to an existing realm."""
    host = os.getenv("SMTP_HOST", "")
    if not host:
        print("SMTP_HOST unset: realm SMTP left unchanged.")
        return
    user = os.getenv("SMTP_USERNAME", "")
    smtp = {
        "host": host,
        "port": os.getenv("SMTP_PORT", "587"),
        "from": os.environ["SMTP_FROM_ADDRESS"],
        "fromDisplayName": os.getenv("SMTP_FROM_NAME", "Lokoon Identity"),
        "replyTo": os.environ["SMTP_FROM_ADDRESS"],
        "starttls": os.getenv("SMTP_START_TLS", "true"),
        "ssl": os.getenv("SMTP_USE_TLS", "false"),
        "auth": "true" if user else "false",
        "user": user,
        "password": os.getenv("SMTP_PASSWORD", ""),
    }
    c.put(f"{KC}/admin/realms/{REALM}", json={"smtpServer": smtp}).raise_for_status()
    print(f"Realm SMTP set to {host}:{smtp['port']} (auth={smtp['auth']}).")


def main() -> int:
    c = httpx.Client(headers={"Authorization": f"Bearer {_token()}"}, timeout=15)

    def executions(flow: str) -> list[dict]:
        r = c.get(f"{BASE}/flows/{flow}/executions")
        r.raise_for_status()
        return r.json()

    def direct(flow: str) -> list[dict]:
        return [e for e in executions(flow) if e["level"] == 0]

    def set_requirement(flow: str, name: str, requirement: str) -> None:
        ex = next(e for e in direct(flow) if e.get("displayName") == name or e.get("providerId") == name)
        ex["requirement"] = requirement
        c.put(f"{BASE}/flows/{flow}/executions", json=ex).raise_for_status()

    def add(flow: str, provider: str, requirement: str, config: dict | None = None,
            to_top: bool = False) -> None:
        c.post(f"{BASE}/flows/{flow}/executions/execution", json={"provider": provider}).raise_for_status()
        new = direct(flow)[-1]
        assert new["providerId"] == provider, new
        new["requirement"] = requirement
        c.put(f"{BASE}/flows/{flow}/executions", json=new).raise_for_status()
        if config:
            c.post(f"{BASE}/executions/{new['id']}/config", json=config).raise_for_status()
        if to_top:
            for _ in range(len(direct(flow)) - 1):
                c.post(f"{BASE}/executions/{new['id']}/raise-priority").raise_for_status()

    grant_iam_api_admin_roles(c)
    ensure_basic_scope(c)
    grant_portal_account_api(c)
    enable_amr_claim(c)
    apply_client_urls(c)
    apply_smtp(c)

    if any(e.get("displayName") == "lokoon-admin-mfa-enroll" for e in executions("lokoon-browser")):
        print("MFA flow already applied.")
        return 0

    # 1. Challenge branch: only when the admin already has OTP or WebAuthn.
    set_requirement("lokoon-admin-mandatory-mfa", "lokoon-mfa-methods", "CONDITIONAL")
    add("lokoon-mfa-methods", "conditional-user-configured", "REQUIRED", to_top=True)

    # 2. Enrollment branch: runs when the challenge branch did not.
    c.post(f"{BASE}/flows/lokoon-admin-mandatory-mfa/executions/flow",
           json={"alias": "lokoon-admin-mfa-enroll", "type": "basic-flow", "provider": "registration-page-form",
                 "description": "Admins with no second factor yet: force TOTP enrollment"}).raise_for_status()
    set_requirement("lokoon-admin-mandatory-mfa", "lokoon-admin-mfa-enroll", "CONDITIONAL")
    add("lokoon-admin-mfa-enroll", "conditional-sub-flow-executed", "REQUIRED",
        config={"alias": "lokoon-cond-mfa-methods-not-executed",
                "config": {"flow_to_check": "lokoon-mfa-methods", "check_result": "not-executed"}})
    add("lokoon-admin-mfa-enroll", "auth-otp-form", "REQUIRED")

    # 3. Admins already handled above: keep them out of the optional-MFA branch.
    add("lokoon-user-optional-mfa", "conditional-user-role", "REQUIRED", to_top=True,
        config={"alias": "lokoon-cond-not-admin-mfa-role",
                "config": {"condUserRole": "mfa_required", "negate": "true"}})

    enable_amr_claim(c)  # again: the OTP execution added above needs its amr config too
    for e in executions("lokoon-browser"):
        print("  " * e["level"] + f"{e.get('displayName')} {e['requirement']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
