"""Acceptance journey for a deployed cluster, through the public ingress (DEPLOYMENT.md §4).

Sign-up from the app's own form -> email verification -> sign-in (no redirect) -> SDK validation -> user-service profile from events
-> push device -> refresh rotation and reuse detection (session ends, every pod rejects the access token)
-> fresh sign-in -> per-IP credential rate limit.

Needs `lokoon-auth-sdk` installed and the hosts resolving to the ingress. Hosts default to overlays/example:
    AUTH_URL=https://auth.<domain> API_URL=https://api.<domain>     python scripts/k8s_acceptance.py http://<smtp-sink>:8025
Creates one test user per run. TLS is not verified (local clusters use self-signed certificates).
"""
import asyncio, base64, hashlib, html, os, re, secrets, sys, time
from urllib.parse import parse_qs, urlparse

import httpx
from lokoon_auth import AuthConfig, JWTValidator

AUTH = os.environ.get("AUTH_URL", "https://auth.iam.example-corp.net")
API = os.environ.get("API_URL", "https://api.iam.example-corp.net")
REALM = f"{AUTH}/realms/lokoon"
OIDC = f"{REALM}/protocol/openid-connect"
CID = "lokoon-account-portal"
MAIL = sys.argv[1]  # smtp-sink web API (in-cluster)
PASSWORD = "Correct-Horse-9-Battery"
results: list[tuple[str, bool, str]] = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), str(detail)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def pkce():
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def form_action(text, form_id):
    for tag in re.findall(r"<form[^>]*>", text):
        if f'id="{form_id}"' in tag:
            m = re.search(r'action="([^"]+)"', tag)
            return html.unescape(m.group(1)) if m else None


def link(text, fragment):
    return re.search(r'href="([^"]*' + re.escape(fragment) + r'[^"]*)"', html.unescape(text)).group(1)


def query(loc):
    return {k: v[0] for k, v in parse_qs(urlparse(loc).query).items()}


async def mail_link(to):
    async with httpx.AsyncClient(base_url=MAIL, timeout=10) as m:
        for _ in range(60):
            for msg in (await m.get("/api/v1/search", params={"query": f'to:"{to}"'})).json().get("messages", []):
                text = (await m.get(f"/api/v1/message/{msg['ID']}")).json()["Text"]
                urls = re.findall(r"https?://\S+/login-actions/action-token\?key=\S+", text)
                if urls:
                    return urls[0]
            await asyncio.sleep(0.5)
    raise AssertionError("no verification email")


async def sign_in(c, username):
    return await c.post(f"{OIDC}/token", data={"grant_type": "password", "client_id": CID, "username": username,
                                               "password": PASSWORD, "scope": "openid"})


async def main():
    c = httpx.AsyncClient(base_url=AUTH, verify=False, timeout=20)
    # 1. Discovery and keys over the public URL
    d = (await c.get(f"{REALM}/.well-known/openid-configuration")).json()
    check("discovery issuer is the public https URL", d["issuer"] == REALM, d["issuer"])
    check("token endpoint is public https", d["token_endpoint"].startswith(AUTH), d["token_endpoint"])
    check("JWKS served", len((await c.get(d["jwks_uri"])).json()["keys"]) >= 1)
    check("Admin API not public", (await c.get(f"{AUTH}/admin/realms/lokoon/users")).status_code == 404)

    # 2. Sign-up from the account portal's own form (the built-in apps have no redirects)
    email = f"prod-e2e-{secrets.token_hex(4)}@example-corp.net"
    username = f"e2e{secrets.token_hex(3)}"
    r = await c.post(f"{REALM}/login-actions/register", json={
        "email": email, "firstName": "Ada", "lastName": "Lovelace", "username": username, "password": PASSWORD})
    check("sign-up accepted, email verification required", r.status_code == 201 and r.json().get("verify_email"), r.text[:80])
    check("nosniff on API answers", r.headers.get("x-content-type-options") == "nosniff")
    check("HSTS over https", "strict-transport-security" in r.headers)
    pending = (await sign_in(c, username)).json()
    check("sign-in waits for the email link", pending.get("error") == "action_required", pending.get("error"))
    url = await mail_link(email)
    check("verification email delivered via SMTP", url.startswith(AUTH), url[:60])
    await c.get(url)
    await c.post(url, data={"confirm": "1"})
    t = await sign_in(c, username)
    tok = t.json()
    check("signed in after verifying", t.status_code == 200 and "refresh_token" in tok, t.status_code)
    at = tok["access_token"]

    # 3. Tokens validate with the SDK against the public JWKS
    v = JWTValidator(AuthConfig(issuer=REALM, jwks_url=d["jwks_uri"], audiences=("lokoon-user-service",)))
    v.jwks_cache._async_client = httpx.AsyncClient(verify=False)
    p = await v.validate_token(at)
    check("Python SDK validates the access token", p.username == username, p.username)
    bearer = {"Authorization": f"Bearer {at}"}

    # 4. Services through the gateway
    me = None
    for _ in range(20):  # profile arrives via iam.user.created
        me = await c.get(f"{API}/api/users/me", headers=bearer)
        if me.status_code == 200 and me.json().get("username") and me.json().get("email_verified"):
            break
        await asyncio.sleep(0.5)
    check("user-service profile created from events (username, verified)",
          me.status_code == 200 and me.json().get("username") == username and me.json().get("email_verified"),
          f"{me.status_code} {str(me.json())[:90]}")
    dev = await c.put(f"{API}/api/notifications/devices", headers=bearer,
                      json={"token": "fcm-" + secrets.token_hex(20), "platform": "android", "device_name": "Pixel 8"})
    check("push device registered", dev.status_code in (200, 201), dev.status_code)
    check("no token -> 401 at the service", (await c.get(f"{API}/api/users/me")).status_code == 401)

    # 5. Refresh rotation and reuse detection
    r1 = await c.post(f"{OIDC}/token", data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": CID})
    check("refresh rotates", r1.status_code == 200 and r1.json()["refresh_token"] != tok["refresh_token"])
    replay = await c.post(f"{OIDC}/token", data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": CID})
    check("replayed refresh token rejected", replay.status_code == 400, replay.json().get("error"))
    fam = await c.post(f"{OIDC}/token", data={"grant_type": "refresh_token", "refresh_token": r1.json()["refresh_token"], "client_id": CID})
    check("reuse revokes the whole token family", fam.status_code == 400, fam.json().get("error"))

    # 6. Revocation reaches every pod: the original access token dies after the family revoke
    t0 = time.monotonic()
    rejected = False
    for _ in range(40):
        codes = {(await c.get(f"{API}/api/notifications/devices", headers=bearer)).status_code for _ in range(4)}
        if codes == {401}:
            rejected = True
            break
        await asyncio.sleep(0.25)
    check("reuse ends the session: its access token rejected on all notification pods",
          rejected, f"{time.monotonic() - t0:.2f}s")

    # 7. Fresh sign-in still works; form guessing is rate-limited
    r = await sign_in(c, username)
    check("fresh sign-in after revocation", r.status_code == 200 and "access_token" in r.json(), r.status_code)
    # Sign-in-form POSTs (login-actions) are limited per client IP, per pod (30/min each): 2 pods -> ~60/min.
    statuses = [(await c.post(f"{REALM}/login-actions/register", json={"email": f"nobody-{i}@x.net", "password": "x"})).status_code
                for i in range(200)]
    check("form guessing rate-limited per IP", 429 in statuses,
          f"first 429 at attempt {statuses.index(429) + 1 if 429 in statuses else '-'}, {statuses.count(429)} of 200 refused (limit is 30/min per replica)")

    print(f"\n{sum(ok for _, ok, _ in results)}/{len(results)} passed")
    sys.exit(0 if all(ok for _, ok, _ in results) else 1)


asyncio.run(main())
