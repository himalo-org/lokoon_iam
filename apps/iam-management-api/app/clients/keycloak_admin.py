"""Async client for the auth-service Admin REST API (Keycloak-compatible): realm service account,
plus the master-realm platform-admin client for explicit cross-realm operations."""

from __future__ import annotations

import asyncio
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from app.core.exceptions import KeycloakSyncError


class KeycloakAdminProtocol(Protocol):
    """Protocol implemented by both live KeycloakAdminClient and in-memory test double."""

    async def search_users(
        self,
        *,
        search: str | None = None,
        email: str | None = None,
        username: str | None = None,
        first: int = 0,
        max_results: int = 50,
    ) -> list[dict[str, Any]]: ...

    async def get_user(self, user_id: str) -> dict[str, Any]: ...
    async def create_user(self, payload: dict[str, Any]) -> str: ...
    async def update_user(self, user_id: str, payload: dict[str, Any]) -> None: ...
    async def set_user_enabled(self, user_id: str, enabled: bool) -> None: ...
    async def delete_user(self, user_id: str) -> None: ...
    async def list_user_sessions(self, user_id: str) -> list[dict[str, Any]]: ...
    async def revoke_user_sessions(self, user_id: str) -> None: ...
    async def revoke_session(self, session_id: str) -> None: ...
    async def list_user_credentials(self, user_id: str) -> list[dict[str, Any]]: ...
    async def delete_user_credential(self, user_id: str, credential_id: str) -> None: ...
    async def execute_actions_email(self, user_id: str, actions: list[str]) -> None: ...
    async def list_federated_identities(self, user_id: str) -> list[dict[str, Any]]: ...
    async def unlink_federated_identity(self, user_id: str, provider: str) -> None: ...

    async def list_realm_roles(self) -> list[dict[str, Any]]: ...
    async def create_realm_role(self, name: str, description: str | None = None) -> dict[str, Any]: ...
    async def update_realm_role(self, name: str, description: str | None = None) -> None: ...
    async def delete_realm_role(self, name: str) -> None: ...
    async def assign_realm_roles_to_user(self, user_id: str, roles: list[dict[str, Any]]) -> None: ...
    async def revoke_realm_roles_from_user(self, user_id: str, roles: list[dict[str, Any]]) -> None: ...

    async def get_realm(self, realm: str) -> dict[str, Any] | None: ...
    async def ensure_realm(
        self,
        realm: str,
        *,
        display_name: str | None = None,
        registration_allowed: bool = True,
    ) -> dict[str, Any]: ...

    async def list_clients(
        self, client_id: str | None = None, *, realm: str | None = None
    ) -> list[dict[str, Any]]: ...
    async def get_client(self, client_uuid: str, *, realm: str | None = None) -> dict[str, Any]: ...
    async def create_client(self, payload: dict[str, Any], *, realm: str | None = None) -> str: ...
    async def update_client(
        self, client_uuid: str, payload: dict[str, Any], *, realm: str | None = None
    ) -> None: ...
    async def list_client_roles(
        self, client_uuid: str, *, realm: str | None = None
    ) -> list[dict[str, Any]]: ...
    async def create_client_role(
        self,
        client_uuid: str,
        name: str,
        description: str | None = None,
        *,
        realm: str | None = None,
    ) -> dict[str, Any]: ...
    async def assign_client_roles_to_user(
        self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]
    ) -> None: ...
    async def revoke_client_roles_from_user(
        self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]
    ) -> None: ...
    async def rotate_client_secret(
        self, client_uuid: str, *, realm: str | None = None
    ) -> dict[str, Any]: ...
    async def get_service_account_user(self, client_uuid: str) -> dict[str, Any]: ...

    async def get_realm_keys(self) -> dict[str, Any]: ...
    async def get_jwks(self) -> dict[str, Any]: ...


@dataclass
class _CachedToken:
    access_token: str
    expires_at: float


class KeycloakAdminClient:
    """Async httpx Keycloak Admin REST API client."""

    def __init__(
        self,
        *,
        base_url: str,
        realm: str,
        client_id: str | None = None,
        client_secret: str | None = None,
        platform_admin_secret: str | None = None,
        timeout_seconds: float = 10.0,
        async_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.realm = realm
        self.client_id = client_id
        self.client_secret = client_secret
        self.platform_admin_secret = platform_admin_secret
        self.timeout_seconds = timeout_seconds
        self._external_client = async_client
        self._token: _CachedToken | None = None
        self._lock = asyncio.Lock()

    def _client_ctx(self) -> httpx.AsyncClient:
        if self._external_client is not None:
            return self._external_client
        return httpx.AsyncClient(timeout=self.timeout_seconds)

    async def _fetch_token(self, *, force_bootstrap: bool = False) -> str:
        # The master platform-admin client is used ONLY for explicit cross-realm operations and is never
        # cached or used as a fallback: a 401/403 for the service account must surface, not escalate.
        if force_bootstrap:
            return await self._fetch_token_unlocked_bootstrap()
        async with self._lock:
            now = time.monotonic()
            if self._token is not None and now < self._token.expires_at - 15:
                return self._token.access_token

            if self.client_id and self.client_secret:
                token_url = f"{self.base_url}/realms/{self.realm}/protocol/openid-connect/token"
                data = {
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                }
            else:
                raise KeycloakSyncError("No Keycloak service-account credentials configured")

            try:
                if self._external_client is not None:
                    resp = await self._external_client.post(token_url, data=data)
                else:
                    async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                        resp = await client.post(token_url, data=data)
                resp.raise_for_status()
                body = resp.json()
            except Exception as exc:
                raise KeycloakSyncError(f"Keycloak admin authentication failed: {exc}") from exc

            access_token = body.get("access_token")
            if not access_token:
                raise KeycloakSyncError("Keycloak token response missing access_token")
            expires_in = int(body.get("expires_in", 60))
            self._token = _CachedToken(
                access_token=access_token,
                expires_at=time.monotonic() + max(expires_in, 10),
            )
            return access_token

    async def _fetch_token_unlocked_bootstrap(self) -> str:
        if not self.platform_admin_secret:
            raise KeycloakSyncError(
                "Cross-realm operation needs the platform-admin client secret (AUTH_PLATFORM_ADMIN_SECRET); "
                "in production create isolated realms as an operator task"
            )
        token_url = f"{self.base_url}/realms/master/protocol/openid-connect/token"
        data = {
            "grant_type": "client_credentials",
            "client_id": "lokoon-platform-admin",
            "client_secret": self.platform_admin_secret,
        }
        try:
            if self._external_client is not None:
                resp = await self._external_client.post(token_url, data=data)
            else:
                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.post(token_url, data=data)
            resp.raise_for_status()
            body = resp.json()
        except Exception as exc:
            raise KeycloakSyncError(f"Platform-admin authentication failed: {exc}") from exc

        return str(body["access_token"])

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        allow_404: bool = False,
        force_bootstrap: bool = False,
    ) -> httpx.Response:
        url = f"{self.base_url}{path}"
        token = await self._fetch_token(force_bootstrap=force_bootstrap)

        async def _send(tok: str) -> httpx.Response:
            headers = {"Authorization": f"Bearer {tok}"}
            if self._external_client is not None:
                return await self._external_client.request(
                    method, url, params=params, json=json_body, headers=headers
                )
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                return await client.request(
                    method, url, params=params, json=json_body, headers=headers
                )

        try:
            resp = await _send(token)
            if resp.status_code == 401 and not force_bootstrap:
                self._token = None
                token = await self._fetch_token()
                resp = await _send(token)

            if allow_404 and resp.status_code == 404:
                return resp
            resp.raise_for_status()
            return resp
        except KeycloakSyncError:
            raise
        except httpx.HTTPStatusError as exc:
            raise KeycloakSyncError(
                f"Keycloak Admin API error {exc.response.status_code} on {method} {path}: {exc.response.text}"
            ) from exc
        except Exception as exc:
            raise KeycloakSyncError(f"Keycloak Admin API request failed on {method} {path}: {exc}") from exc

    def _admin_prefix(self, realm: str | None = None) -> str:
        return f"/admin/realms/{realm or self.realm}"

    def _requires_cross_realm_admin(self, realm: str | None) -> bool:
        return bool(realm and realm != self.realm)

    async def get_realm(self, realm: str) -> dict[str, Any] | None:
        resp = await self._request(
            "GET",
            f"/admin/realms/{realm}",
            allow_404=True,
            force_bootstrap=self._requires_cross_realm_admin(realm),
        )
        if resp.status_code == 404:
            return None
        return dict(resp.json())

    async def ensure_realm(
        self,
        realm: str,
        *,
        display_name: str | None = None,
        registration_allowed: bool = True,
    ) -> dict[str, Any]:
        existing = await self.get_realm(realm)
        if existing is not None:
            return existing
        payload: dict[str, Any] = {
            "realm": realm,
            "displayName": display_name or realm,
            "enabled": True,
            "registrationAllowed": registration_allowed,
            "registrationEmailAsUsername": False,
            "resetPasswordAllowed": True,
            "rememberMe": True,
            "verifyEmail": True,
            "loginWithEmailAllowed": True,
            "duplicateEmailsAllowed": False,
            "ssoSessionIdleTimeout": 1800,
            "ssoSessionMaxLifespan": 28800,
            "accessTokenLifespan": 600,
        }
        await self._request(
            "POST",
            "/admin/realms",
            json_body=payload,
            force_bootstrap=True,
        )
        created = await self.get_realm(realm)
        return created or payload

    async def search_users(
        self,
        *,
        search: str | None = None,
        email: str | None = None,
        username: str | None = None,
        first: int = 0,
        max_results: int = 50,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"first": first, "max": max_results}
        if search:
            params["search"] = search
        if email:
            params["email"] = email
        if username:
            params["username"] = username
        resp = await self._request("GET", f"{self._admin_prefix()}/users", params=params)
        return list(resp.json())

    async def get_user(self, user_id: str) -> dict[str, Any]:
        resp = await self._request("GET", f"{self._admin_prefix()}/users/{user_id}")
        return dict(resp.json())

    async def create_user(self, payload: dict[str, Any]) -> str:
        resp = await self._request("POST", f"{self._admin_prefix()}/users", json_body=payload)
        location = resp.headers.get("location", "")
        return location.rstrip("/").split("/")[-1] if location else ""

    async def update_user(self, user_id: str, payload: dict[str, Any]) -> None:
        await self._request("PUT", f"{self._admin_prefix()}/users/{user_id}", json_body=payload)

    async def set_user_enabled(self, user_id: str, enabled: bool) -> None:
        await self.update_user(user_id, {"enabled": enabled})
        if not enabled:
            await self.revoke_user_sessions(user_id)

    async def delete_user(self, user_id: str) -> None:
        await self._request("DELETE", f"{self._admin_prefix()}/users/{user_id}")

    async def list_user_sessions(self, user_id: str) -> list[dict[str, Any]]:
        resp = await self._request("GET", f"{self._admin_prefix()}/users/{user_id}/sessions")
        return list(resp.json())

    async def revoke_user_sessions(self, user_id: str) -> None:
        await self._request("POST", f"{self._admin_prefix()}/users/{user_id}/logout")

    async def revoke_session(self, session_id: str) -> None:
        await self._request("DELETE", f"{self._admin_prefix()}/sessions/{session_id}")

    async def list_user_credentials(self, user_id: str) -> list[dict[str, Any]]:
        resp = await self._request("GET", f"{self._admin_prefix()}/users/{user_id}/credentials")
        return list(resp.json())

    async def delete_user_credential(self, user_id: str, credential_id: str) -> None:
        await self._request("DELETE", f"{self._admin_prefix()}/users/{user_id}/credentials/{credential_id}")

    async def execute_actions_email(self, user_id: str, actions: list[str]) -> None:
        await self._request(
            "PUT",
            f"{self._admin_prefix()}/users/{user_id}/execute-actions-email",
            json_body=actions,
        )

    async def list_federated_identities(self, user_id: str) -> list[dict[str, Any]]:
        resp = await self._request("GET", f"{self._admin_prefix()}/users/{user_id}/federated-identity")
        return list(resp.json())

    async def unlink_federated_identity(self, user_id: str, provider: str) -> None:
        await self._request(
            "DELETE", f"{self._admin_prefix()}/users/{user_id}/federated-identity/{provider}"
        )

    async def list_realm_roles(self) -> list[dict[str, Any]]:
        resp = await self._request("GET", f"{self._admin_prefix()}/roles")
        return list(resp.json())

    async def create_realm_role(self, name: str, description: str | None = None) -> dict[str, Any]:
        await self._request(
            "POST",
            f"{self._admin_prefix()}/roles",
            json_body={"name": name, "description": description or ""},
        )
        resp = await self._request("GET", f"{self._admin_prefix()}/roles/{name}")
        return dict(resp.json())

    async def update_realm_role(self, name: str, description: str | None = None) -> None:
        await self._request(
            "PUT",
            f"{self._admin_prefix()}/roles/{name}",
            json_body={"name": name, "description": description or ""},
        )

    async def delete_realm_role(self, name: str) -> None:
        await self._request("DELETE", f"{self._admin_prefix()}/roles/{name}")

    async def assign_realm_roles_to_user(self, user_id: str, roles: list[dict[str, Any]]) -> None:
        await self._request(
            "POST",
            f"{self._admin_prefix()}/users/{user_id}/role-mappings/realm",
            json_body=roles,
        )

    async def revoke_realm_roles_from_user(self, user_id: str, roles: list[dict[str, Any]]) -> None:
        await self._request(
            "DELETE",
            f"{self._admin_prefix()}/users/{user_id}/role-mappings/realm",
            json_body=roles,
        )

    async def list_clients(
        self, client_id: str | None = None, *, realm: str | None = None
    ) -> list[dict[str, Any]]:
        params = {"clientId": client_id} if client_id else None
        resp = await self._request(
            "GET",
            f"{self._admin_prefix(realm)}/clients",
            params=params,
            force_bootstrap=self._requires_cross_realm_admin(realm),
        )
        return list(resp.json())

    async def get_client(self, client_uuid: str, *, realm: str | None = None) -> dict[str, Any]:
        resp = await self._request(
            "GET",
            f"{self._admin_prefix(realm)}/clients/{client_uuid}",
            force_bootstrap=self._requires_cross_realm_admin(realm),
        )
        return dict(resp.json())

    async def create_client(self, payload: dict[str, Any], *, realm: str | None = None) -> str:
        resp = await self._request(
            "POST",
            f"{self._admin_prefix(realm)}/clients",
            json_body=payload,
            force_bootstrap=self._requires_cross_realm_admin(realm),
        )
        location = resp.headers.get("location", "")
        return location.rstrip("/").split("/")[-1] if location else ""

    async def update_client(
        self, client_uuid: str, payload: dict[str, Any], *, realm: str | None = None
    ) -> None:
        await self._request(
            "PUT",
            f"{self._admin_prefix(realm)}/clients/{client_uuid}",
            json_body=payload,
            force_bootstrap=self._requires_cross_realm_admin(realm),
        )

    async def list_client_roles(
        self, client_uuid: str, *, realm: str | None = None
    ) -> list[dict[str, Any]]:
        resp = await self._request(
            "GET",
            f"{self._admin_prefix(realm)}/clients/{client_uuid}/roles",
            force_bootstrap=self._requires_cross_realm_admin(realm),
        )
        return list(resp.json())

    async def create_client_role(
        self,
        client_uuid: str,
        name: str,
        description: str | None = None,
        *,
        realm: str | None = None,
    ) -> dict[str, Any]:
        prefix = self._admin_prefix(realm)
        force = self._requires_cross_realm_admin(realm)
        await self._request(
            "POST",
            f"{prefix}/clients/{client_uuid}/roles",
            json_body={"name": name, "description": description or ""},
            force_bootstrap=force,
        )
        resp = await self._request("GET", f"{prefix}/clients/{client_uuid}/roles/{name}", force_bootstrap=force)
        return dict(resp.json())

    async def assign_client_roles_to_user(
        self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]
    ) -> None:
        await self._request(
            "POST",
            f"{self._admin_prefix()}/users/{user_id}/role-mappings/clients/{client_uuid}",
            json_body=roles,
        )

    async def revoke_client_roles_from_user(
        self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]
    ) -> None:
        await self._request(
            "DELETE",
            f"{self._admin_prefix()}/users/{user_id}/role-mappings/clients/{client_uuid}",
            json_body=roles,
        )

    async def rotate_client_secret(
        self, client_uuid: str, *, realm: str | None = None
    ) -> dict[str, Any]:
        resp = await self._request(
            "POST",
            f"{self._admin_prefix(realm)}/clients/{client_uuid}/client-secret",
            force_bootstrap=self._requires_cross_realm_admin(realm),
        )
        return dict(resp.json())

    async def get_service_account_user(self, client_uuid: str) -> dict[str, Any]:
        resp = await self._request(
            "GET", f"{self._admin_prefix()}/clients/{client_uuid}/service-account-user"
        )
        return dict(resp.json())

    async def get_realm_keys(self) -> dict[str, Any]:
        resp = await self._request("GET", f"{self._admin_prefix()}/keys")
        return dict(resp.json())

    async def get_jwks(self) -> dict[str, Any]:
        url = f"{self.base_url}/realms/{self.realm}/protocol/openid-connect/certs"
        try:
            if self._external_client is not None:
                resp = await self._external_client.get(url)
            else:
                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.get(url)
            resp.raise_for_status()
            return dict(resp.json())
        except Exception as exc:
            raise KeycloakSyncError(f"Failed to fetch JWKS metadata: {exc}") from exc


class InMemoryKeycloakAdminClient:
    """In-memory Keycloak Admin double for deterministic unit tests without live Keycloak."""

    def __init__(self) -> None:
        self.realms: dict[str, dict[str, Any]] = {"lokoon": {"realm": "lokoon", "enabled": True}}
        self.users: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, list[dict[str, Any]]] = {}
        self.credentials: dict[str, list[dict[str, Any]]] = {}
        self.federated_identities: dict[str, list[dict[str, Any]]] = {}
        self.realm_roles: dict[str, dict[str, Any]] = {}
        self.clients: dict[str, dict[str, Any]] = {}
        self.client_roles: dict[str, dict[str, dict[str, Any]]] = {}
        self.user_realm_roles: dict[str, set[str]] = {}
        self.user_client_roles: dict[tuple[str, str], set[str]] = {}
        self.executed_actions: list[tuple[str, list[str]]] = []
        self.keys_metadata: dict[str, Any] = {
            "active": {"RS256": "test-kid-1"},
            "keys": [{"kid": "test-kid-1", "algorithm": "RS256", "status": "ACTIVE", "use": "SIG"}],
        }
        self.jwks_metadata: dict[str, Any] = {
            "keys": [{"kid": "test-kid-1", "kty": "RSA", "alg": "RS256", "use": "sig"}]
        }

    async def search_users(
        self,
        *,
        search: str | None = None,
        email: str | None = None,
        username: str | None = None,
        first: int = 0,
        max_results: int = 50,
    ) -> list[dict[str, Any]]:
        items = list(self.users.values())
        if email:
            items = [u for u in items if u.get("email") == email]
        if username:
            items = [u for u in items if u.get("username") == username]
        if search:
            s = search.lower()
            items = [
                u
                for u in items
                if s in str(u.get("username", "")).lower()
                or s in str(u.get("email", "")).lower()
                or s in str(u.get("firstName", "")).lower()
            ]
        return items[first : first + max_results]

    async def get_user(self, user_id: str) -> dict[str, Any]:
        if user_id not in self.users:
            raise KeycloakSyncError(f"Keycloak user {user_id} not found")
        return dict(self.users[user_id])

    async def create_user(self, payload: dict[str, Any]) -> str:
        uid = payload.get("id") or str(uuid.uuid4())
        self.users[uid] = {"id": uid, "enabled": True, **payload}
        return uid

    async def update_user(self, user_id: str, payload: dict[str, Any]) -> None:
        if user_id not in self.users:
            raise KeycloakSyncError(f"Keycloak user {user_id} not found")
        self.users[user_id].update(payload)

    async def set_user_enabled(self, user_id: str, enabled: bool) -> None:
        await self.update_user(user_id, {"enabled": enabled})
        if not enabled:
            await self.revoke_user_sessions(user_id)

    async def delete_user(self, user_id: str) -> None:
        self.users.pop(user_id, None)
        self.sessions.pop(user_id, None)

    async def list_user_sessions(self, user_id: str) -> list[dict[str, Any]]:
        return list(self.sessions.get(user_id, []))

    async def revoke_user_sessions(self, user_id: str) -> None:
        self.sessions[user_id] = []

    async def revoke_session(self, session_id: str) -> None:
        for uid, sess_list in self.sessions.items():
            self.sessions[uid] = [s for s in sess_list if s.get("id") != session_id]

    async def list_user_credentials(self, user_id: str) -> list[dict[str, Any]]:
        return list(self.credentials.get(user_id, []))

    async def delete_user_credential(self, user_id: str, credential_id: str) -> None:
        creds = self.credentials.get(user_id, [])
        self.credentials[user_id] = [c for c in creds if c.get("id") != credential_id]

    async def execute_actions_email(self, user_id: str, actions: list[str]) -> None:
        self.executed_actions.append((user_id, list(actions)))

    async def list_federated_identities(self, user_id: str) -> list[dict[str, Any]]:
        return list(self.federated_identities.get(user_id, []))

    async def unlink_federated_identity(self, user_id: str, provider: str) -> None:
        links = self.federated_identities.get(user_id, [])
        self.federated_identities[user_id] = [
            item for item in links if item.get("identityProvider") != provider
        ]

    async def list_realm_roles(self) -> list[dict[str, Any]]:
        return list(self.realm_roles.values())

    async def create_realm_role(self, name: str, description: str | None = None) -> dict[str, Any]:
        role = {"id": str(uuid.uuid4()), "name": name, "description": description or ""}
        self.realm_roles[name] = role
        return role

    async def update_realm_role(self, name: str, description: str | None = None) -> None:
        if name in self.realm_roles:
            self.realm_roles[name]["description"] = description or ""

    async def delete_realm_role(self, name: str) -> None:
        self.realm_roles.pop(name, None)

    async def assign_realm_roles_to_user(self, user_id: str, roles: list[dict[str, Any]]) -> None:
        current = self.user_realm_roles.setdefault(user_id, set())
        for role in roles:
            current.add(role["name"])

    async def revoke_realm_roles_from_user(self, user_id: str, roles: list[dict[str, Any]]) -> None:
        current = self.user_realm_roles.setdefault(user_id, set())
        for role in roles:
            current.discard(role["name"])

    async def get_realm(self, realm: str) -> dict[str, Any] | None:
        existing = self.realms.get(realm)
        return dict(existing) if existing is not None else None

    async def ensure_realm(
        self,
        realm: str,
        *,
        display_name: str | None = None,
        registration_allowed: bool = True,
    ) -> dict[str, Any]:
        if realm not in self.realms:
            self.realms[realm] = {
                "realm": realm,
                "displayName": display_name or realm,
                "enabled": True,
                "registrationAllowed": registration_allowed,
            }
        return dict(self.realms[realm])

    async def list_clients(
        self, client_id: str | None = None, *, realm: str | None = None
    ) -> list[dict[str, Any]]:
        target_realm = realm or "lokoon"
        clients = [c for c in self.clients.values() if c.get("_realm", "lokoon") == target_realm]
        if client_id:
            return [c for c in clients if c.get("clientId") == client_id]
        return clients

    async def get_client(self, client_uuid: str, *, realm: str | None = None) -> dict[str, Any]:
        if client_uuid not in self.clients:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found")
        c = self.clients[client_uuid]
        if realm and c.get("_realm", "lokoon") != realm:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found in realm {realm}")
        return dict(c)

    async def create_client(self, payload: dict[str, Any], *, realm: str | None = None) -> str:
        cid = str(uuid.uuid4())
        target_realm = realm or "lokoon"
        self.clients[cid] = {"id": cid, "_realm": target_realm, **payload}
        return cid

    async def update_client(
        self, client_uuid: str, payload: dict[str, Any], *, realm: str | None = None
    ) -> None:
        if client_uuid not in self.clients:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found")
        if realm and self.clients[client_uuid].get("_realm", "lokoon") != realm:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found in realm {realm}")
        self.clients[client_uuid].update(payload)

    async def list_client_roles(
        self, client_uuid: str, *, realm: str | None = None
    ) -> list[dict[str, Any]]:
        if realm and client_uuid in self.clients and self.clients[client_uuid].get("_realm", "lokoon") != realm:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found in realm {realm}")
        return list(self.client_roles.get(client_uuid, {}).values())

    async def create_client_role(
        self,
        client_uuid: str,
        name: str,
        description: str | None = None,
        *,
        realm: str | None = None,
    ) -> dict[str, Any]:
        if realm and client_uuid in self.clients and self.clients[client_uuid].get("_realm", "lokoon") != realm:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found in realm {realm}")
        roles_map = self.client_roles.setdefault(client_uuid, {})
        role = {"id": str(uuid.uuid4()), "name": name, "description": description or ""}
        roles_map[name] = role
        return role

    async def assign_client_roles_to_user(
        self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]
    ) -> None:
        current = self.user_client_roles.setdefault((user_id, client_uuid), set())
        for role in roles:
            current.add(role["name"])

    async def revoke_client_roles_from_user(
        self, user_id: str, client_uuid: str, roles: list[dict[str, Any]]
    ) -> None:
        current = self.user_client_roles.setdefault((user_id, client_uuid), set())
        for role in roles:
            current.discard(role["name"])

    async def rotate_client_secret(
        self, client_uuid: str, *, realm: str | None = None
    ) -> dict[str, Any]:
        if client_uuid not in self.clients:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found")
        if realm and self.clients[client_uuid].get("_realm", "lokoon") != realm:
            raise KeycloakSyncError(f"Keycloak client {client_uuid} not found in realm {realm}")
        new_secret = f"kc_rot_{secrets.token_urlsafe(24)}"
        return {"type": "secret", "value": new_secret}

    async def get_service_account_user(self, client_uuid: str) -> dict[str, Any]:
        return {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"sa:{client_uuid}")), "username": f"service-account-{client_uuid}"}

    async def get_realm_keys(self) -> dict[str, Any]:
        return dict(self.keys_metadata)

    async def get_jwks(self) -> dict[str, Any]:
        return dict(self.jwks_metadata)
