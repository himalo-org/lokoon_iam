"""Keycloak 26 Admin REST client and in-memory double for account migration."""

from __future__ import annotations

import uuid
from typing import Any, Protocol

import httpx


class MigrationKeycloakProtocol(Protocol):
    async def search_users(
        self, *, email: str | None = None, username: str | None = None
    ) -> list[dict[str, Any]]: ...

    async def get_user(self, user_id: str) -> dict[str, Any] | None: ...
    async def create_user(self, payload: dict[str, Any]) -> str: ...
    async def update_user(self, user_id: str, payload: dict[str, Any]) -> None: ...
    async def delete_user(self, user_id: str) -> None: ...
    async def assign_realm_roles(self, user_id: str, role_names: list[str]) -> None: ...
    async def assign_client_roles(
        self, user_id: str, client_id: str, role_names: list[str]
    ) -> None: ...
    async def add_federated_identity(
        self, user_id: str, provider: str, provider_user_id: str, provider_username: str
    ) -> None: ...


class InMemoryKeycloakAdmin:
    """In-memory Keycloak Admin double for unit testing without network calls."""

    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {}
        self.realm_roles: dict[str, set[str]] = {}
        self.client_roles: dict[str, dict[str, set[str]]] = {}
        self.federated: dict[str, list[dict[str, str]]] = {}

    async def search_users(
        self, *, email: str | None = None, username: str | None = None
    ) -> list[dict[str, Any]]:
        results = []
        for user in self.users.values():
            email_match = bool(email and (user.get("email") or "").casefold() == email.casefold())
            uname_match = bool(
                username and (user.get("username") or "").casefold() == username.casefold()
            )
            if email_match or uname_match:
                results.append(dict(user))
        return results

    async def get_user(self, user_id: str) -> dict[str, Any] | None:
        u = self.users.get(user_id)
        return dict(u) if u else None

    async def create_user(self, payload: dict[str, Any]) -> str:
        uid = str(uuid.uuid4())
        stored = dict(payload)
        stored["id"] = uid
        self.users[uid] = stored
        return uid

    async def update_user(self, user_id: str, payload: dict[str, Any]) -> None:
        if user_id in self.users:
            self.users[user_id].update(payload)

    async def delete_user(self, user_id: str) -> None:
        self.users.pop(user_id, None)
        self.realm_roles.pop(user_id, None)
        self.client_roles.pop(user_id, None)
        self.federated.pop(user_id, None)

    async def assign_realm_roles(self, user_id: str, role_names: list[str]) -> None:
        self.realm_roles.setdefault(user_id, set()).update(role_names)

    async def assign_client_roles(
        self, user_id: str, client_id: str, role_names: list[str]
    ) -> None:
        self.client_roles.setdefault(user_id, {}).setdefault(client_id, set()).update(role_names)

    async def add_federated_identity(
        self, user_id: str, provider: str, provider_user_id: str, provider_username: str
    ) -> None:
        self.federated.setdefault(user_id, []).append(
            {
                "identityProvider": provider,
                "userId": provider_user_id,
                "userName": provider_username,
            }
        )


class MigrationKeycloakClient:
    """Async httpx Keycloak 26 Admin REST client for account migration & rollback."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8180",
        realm: str = "lokoon",
        admin_username: str = "kc-bootstrap-admin",
        admin_password: str = "DevAdminChangeMe!2026",
        client_id: str | None = None,
        client_secret: str | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.realm = realm
        self.admin_username = admin_username
        self.admin_password = admin_password
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout_seconds = timeout_seconds
        self._token: str | None = None
        self._realm_roles_cache: dict[str, dict[str, Any]] | None = None
        self._client_uuids: dict[str, str] = {}

    async def _get_token(self, client: httpx.AsyncClient, *, force: bool = False) -> str:
        if self._token and not force:
            return self._token
        if self.client_id and self.client_secret:
            url = f"{self.base_url}/realms/{self.realm}/protocol/openid-connect/token"
            resp = await client.post(
                url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                },
            )
            if resp.status_code == 200:
                self._token = resp.json()["access_token"]
                return self._token
        url = f"{self.base_url}/realms/master/protocol/openid-connect/token"
        resp = await client.post(
            url,
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": self.admin_username,
                "password": self.admin_password,
            },
        )
        resp.raise_for_status()
        self._token = resp.json()["access_token"]
        return self._token

    async def _req(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        allow_404: bool = False,
    ) -> httpx.Response:
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            token = await self._get_token(client)
            resp = await client.request(
                method,
                f"{self.base_url}{path}",
                params=params,
                json=json_body,
                headers={"Authorization": f"Bearer {token}"},
            )
            if resp.status_code == 401:
                token = await self._get_token(client, force=True)
                resp = await client.request(
                    method,
                    f"{self.base_url}{path}",
                    params=params,
                    json=json_body,
                    headers={"Authorization": f"Bearer {token}"},
                )
            if allow_404 and resp.status_code == 404:
                return resp
            resp.raise_for_status()
            return resp

    def _prefix(self) -> str:
        return f"/admin/realms/{self.realm}"

    async def search_users(
        self, *, email: str | None = None, username: str | None = None
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"exact": "true", "max": 20}
        if email:
            params["email"] = email
        if username:
            params["username"] = username
        resp = await self._req("GET", f"{self._prefix()}/users", params=params)
        return list(resp.json())

    async def get_user(self, user_id: str) -> dict[str, Any] | None:
        resp = await self._req("GET", f"{self._prefix()}/users/{user_id}", allow_404=True)
        if resp.status_code == 404:
            return None
        return dict(resp.json())

    async def create_user(self, payload: dict[str, Any]) -> str:
        resp = await self._req("POST", f"{self._prefix()}/users", json_body=payload)
        location = resp.headers.get("location", "")
        return location.rstrip("/").split("/")[-1]

    async def update_user(self, user_id: str, payload: dict[str, Any]) -> None:
        await self._req("PUT", f"{self._prefix()}/users/{user_id}", json_body=payload)

    async def delete_user(self, user_id: str) -> None:
        await self._req("DELETE", f"{self._prefix()}/users/{user_id}", allow_404=True)

    async def assign_realm_roles(self, user_id: str, role_names: list[str]) -> None:
        if not role_names:
            return
        if self._realm_roles_cache is None:
            resp = await self._req("GET", f"{self._prefix()}/roles")
            self._realm_roles_cache = {r["name"]: r for r in resp.json()}
        reps = [
            {"id": self._realm_roles_cache[name]["id"], "name": name}
            for name in role_names
            if name in self._realm_roles_cache
        ]
        if reps:
            await self._req(
                "POST",
                f"{self._prefix()}/users/{user_id}/role-mappings/realm",
                json_body=reps,
            )

    async def assign_client_roles(
        self, user_id: str, client_id: str, role_names: list[str]
    ) -> None:
        if not role_names:
            return
        if client_id not in self._client_uuids:
            c_resp = await self._req(
                "GET", f"{self._prefix()}/clients", params={"clientId": client_id}
            )
            clients = list(c_resp.json())
            if not clients:
                return
            self._client_uuids[client_id] = clients[0]["id"]
        client_uuid = self._client_uuids[client_id]
        r_resp = await self._req("GET", f"{self._prefix()}/clients/{client_uuid}/roles")
        by_name = {r["name"]: r for r in r_resp.json()}
        reps = [
            {"id": by_name[name]["id"], "name": name}
            for name in role_names
            if name in by_name
        ]
        if reps:
            await self._req(
                "POST",
                f"{self._prefix()}/users/{user_id}/role-mappings/clients/{client_uuid}",
                json_body=reps,
            )

    async def add_federated_identity(
        self, user_id: str, provider: str, provider_user_id: str, provider_username: str
    ) -> None:
        await self._req(
            "POST",
            f"{self._prefix()}/users/{user_id}/federated-identity/{provider}",
            json_body={
                "identityProvider": provider,
                "userId": provider_user_id,
                "userName": provider_username,
            },
        )
