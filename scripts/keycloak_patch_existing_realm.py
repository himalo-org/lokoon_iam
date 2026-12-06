"""Bring an already-imported `lokoon` realm up to the current realm template.

Keycloak only imports the realm template on first boot, so existing environments need this
one-time patch (fresh environments get the same flow from lokoon-realm.json.template).

Fix: the old `lokoon-mfa-methods` (REQUIRED, OTP|WebAuthn ALTERNATIVE) failed the login for
admins with no second factor yet, so they could never enroll. Now:
  admin with a 2nd factor  -> challenged (lokoon-mfa-methods, conditional on "user configured")
  admin without one        -> forced TOTP enrollment (lokoon-admin-mfa-enroll)
  admins skip lokoon-user-optional-mfa (no double OTP prompt)

Also grants the lokoon-iam-management-api service account its realm-scoped admin roles, so the
IAM API never needs the master-realm bootstrap admin.

Idempotent. Usage: python scripts/keycloak_patch_existing_realm.py   (reads KC_URL, KC_BOOTSTRAP_ADMIN_*)
"""

from __future__ import annotations

import os
import sys

import httpx

KC = os.getenv("KC_URL", "http://localhost:8180")
REALM = os.getenv("KC_REALM", "lokoon")
BASE = f"{KC}/admin/realms/{REALM}/authentication"


def _token() -> str:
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
    c.post(f"{admin}/users/{sa['id']}/role-mappings/clients/{rm['id']}", json=roles).raise_for_status()
    # fullScopeAllowed=false: roles reach the token only if scope-mapped too.
    c.post(f"{admin}/clients/{client['id']}/scope-mappings/clients/{rm['id']}", json=roles).raise_for_status()
    # lokoon-roles only applies to human role holders, so the SA needs its own client-role mapper.
    have = {m["name"] for m in client.get("protocolMappers", [])}
    for mapper in SA_MAPPERS:
        if mapper["name"] not in have:
            c.post(f"{admin}/clients/{client['id']}/protocol-mappers/models", json=mapper).raise_for_status()
    # KC 26.8 admin REST requires the built-in kc-admin-api scope (admin API audience).
    scope = next(x for x in c.get(f"{admin}/client-scopes").json() if x["name"] == "kc-admin-api")
    c.put(f"{admin}/clients/{client['id']}/default-client-scopes/{scope['id']}").raise_for_status()
    print(f"IAM API service account has {len(roles)} realm-management roles.")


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

    for e in executions("lokoon-browser"):
        print("  " * e["level"] + f"{e.get('displayName')} {e['requirement']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
