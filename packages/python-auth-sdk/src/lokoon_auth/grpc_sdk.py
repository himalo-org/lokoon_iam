"""gRPC auth & correlation-ID interceptors and UserService gRPC client wrapper."""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Awaitable, Callable
from typing import Any

import grpc
import grpc.aio
from google.protobuf.field_mask_pb2 import FieldMask
from lokoon.iam.user.v1 import user_service_pb2, user_service_pb2_grpc

from lokoon_auth.context import (
    get_or_create_correlation_id,
    reset_correlation_id,
    set_correlation_id,
)
from lokoon_auth.exceptions import AuthError, InsufficientPermissionsError
from lokoon_auth.m2m import ClientCredentialsTokenProvider
from lokoon_auth.models import AuthenticatedPrincipal
from lokoon_auth.validator import JWTValidator

_GRPC_PRINCIPAL_CTX: contextvars.ContextVar[AuthenticatedPrincipal | None] = (
    contextvars.ContextVar("lokoon_grpc_principal", default=None)
)

TRANSIENT_GRPC_CODES = frozenset(
    {
        grpc.StatusCode.UNAVAILABLE,
        grpc.StatusCode.DEADLINE_EXCEEDED,
        grpc.StatusCode.RESOURCE_EXHAUSTED,
    }
)


def get_grpc_principal() -> AuthenticatedPrincipal | None:
    """Return the authenticated principal bound by the gRPC server auth interceptor."""
    return _GRPC_PRINCIPAL_CTX.get()


def _extract_metadata_value(metadata: Any, key: str) -> str | None:
    if not metadata:
        return None
    target = key.lower()
    for k, v in metadata:
        if k.lower() == target:
            return v.decode("utf-8") if isinstance(v, bytes) else str(v)
    return None


def _upsert_metadata(metadata: Any, updates: dict[str, str]) -> list[tuple[str, str]]:
    existing = list(metadata or [])
    lower_keys = {k.lower() for k in updates}
    filtered = [(k, v) for k, v in existing if k.lower() not in lower_keys]
    for k, v in updates.items():
        filtered.append((k, v))
    return filtered


class AsyncGrpcAuthClientInterceptor(grpc.aio.UnaryUnaryClientInterceptor):
    """Async gRPC client interceptor injecting Bearer token, correlation ID, and default timeout."""

    def __init__(
        self,
        *,
        token_provider: ClientCredentialsTokenProvider | None = None,
        static_token_getter: Callable[[], str | None] | None = None,
        default_timeout_seconds: float = 5.0,
    ) -> None:
        self.token_provider = token_provider
        self.static_token_getter = static_token_getter
        self.default_timeout_seconds = default_timeout_seconds

    async def intercept_unary_unary(
        self,
        continuation: Callable[[grpc.aio.ClientCallDetails, Any], Awaitable[Any]],
        client_call_details: grpc.aio.ClientCallDetails,
        request: Any,
    ) -> Any:
        updates: dict[str, str] = {"x-correlation-id": get_or_create_correlation_id()}
        token: str | None = None
        if self.token_provider is not None:
            token = await self.token_provider.get_token()
        elif self.static_token_getter is not None:
            token = self.static_token_getter()
        if token:
            updates["authorization"] = f"Bearer {token}"

        new_metadata = _upsert_metadata(client_call_details.metadata, updates)
        timeout = (
            client_call_details.timeout
            if client_call_details.timeout is not None
            else self.default_timeout_seconds
        )
        new_details = grpc.aio.ClientCallDetails(
            method=client_call_details.method,
            timeout=timeout,
            metadata=new_metadata,
            credentials=client_call_details.credentials,
            wait_for_ready=client_call_details.wait_for_ready,
        )
        return await continuation(new_details, request)


class SyncGrpcAuthClientInterceptor(grpc.UnaryUnaryClientInterceptor):
    """Sync gRPC client interceptor injecting Bearer token, correlation ID, and default timeout."""

    def __init__(
        self,
        *,
        token_getter: Callable[[], str | None] | None = None,
        default_timeout_seconds: float = 5.0,
    ) -> None:
        self.token_getter = token_getter
        self.default_timeout_seconds = default_timeout_seconds

    def intercept_unary_unary(self, continuation: Any, client_call_details: Any, request: Any) -> Any:
        updates: dict[str, str] = {"x-correlation-id": get_or_create_correlation_id()}
        if self.token_getter is not None:
            token = self.token_getter()
            if token:
                updates["authorization"] = f"Bearer {token}"

        new_metadata = _upsert_metadata(client_call_details.metadata, updates)
        timeout = (
            client_call_details.timeout
            if client_call_details.timeout is not None
            else self.default_timeout_seconds
        )

        class _CallDetails(grpc.ClientCallDetails):
            method = client_call_details.method
            timeout_val = timeout
            metadata = new_metadata
            credentials = client_call_details.credentials
            wait_for_ready = getattr(client_call_details, "wait_for_ready", None)
            compression = getattr(client_call_details, "compression", None)

        details = _CallDetails()
        details.timeout = timeout  # type: ignore[attr-defined]
        return continuation(details, request)


class AsyncGrpcAuthServerInterceptor(grpc.aio.ServerInterceptor):
    """Async gRPC server interceptor validating JWT access tokens and correlation IDs."""

    def __init__(
        self,
        validator: JWTValidator,
        *,
        public_methods: frozenset[str] = frozenset(
            {
                "/grpc.health.v1.Health/Check",
                "/lokoon.iam.user.v1.UserService/HealthCheck",
            }
        ),
        required_roles: tuple[str, ...] = (),
    ) -> None:
        self.validator = validator
        self.public_methods = public_methods
        self.required_roles = required_roles

    async def intercept_service(
        self,
        continuation: Callable[[grpc.HandlerCallDetails], Awaitable[grpc.RpcMethodHandler]],
        handler_call_details: grpc.HandlerCallDetails,
    ) -> grpc.RpcMethodHandler:
        metadata = handler_call_details.invocation_metadata
        cid = _extract_metadata_value(metadata, "x-correlation-id")
        cid_token = set_correlation_id(cid)
        try:
            method = handler_call_details.method
            if method in self.public_methods:
                return await continuation(handler_call_details)

            auth_header = _extract_metadata_value(metadata, "authorization")
            if not auth_header or not auth_header.lower().startswith("bearer "):
                return _unauthenticated_handler("Missing or malformed Bearer token")

            raw_token = auth_header.split(None, 1)[1].strip()
            try:
                principal = await self.validator.validate_token(raw_token)
                if self.required_roles and not principal.has_any_role(*self.required_roles):
                    raise InsufficientPermissionsError("Caller lacks required gRPC role")
            except InsufficientPermissionsError as exc:
                return _abort_handler(grpc.StatusCode.PERMISSION_DENIED, exc.message)
            except AuthError as exc:
                return _unauthenticated_handler(exc.message)

            handler = await continuation(handler_call_details)
            if handler is None or handler.unary_unary is None:
                return handler

            original_unary = handler.unary_unary

            async def wrapped_unary(request: Any, context: grpc.aio.ServicerContext) -> Any:
                p_token = _GRPC_PRINCIPAL_CTX.set(principal)
                c_token = set_correlation_id(cid)
                try:
                    return await original_unary(request, context)
                finally:
                    reset_correlation_id(c_token)
                    _GRPC_PRINCIPAL_CTX.reset(p_token)

            return grpc.unary_unary_rpc_method_handler(
                wrapped_unary,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        finally:
            reset_correlation_id(cid_token)


def _unauthenticated_handler(message: str) -> grpc.RpcMethodHandler:
    return _abort_handler(grpc.StatusCode.UNAUTHENTICATED, message)


def _abort_handler(code: grpc.StatusCode, message: str) -> grpc.RpcMethodHandler:
    async def _abort(_request: Any, context: grpc.aio.ServicerContext) -> None:
        await context.abort(code, message)

    return grpc.unary_unary_rpc_method_handler(_abort)


class UserServiceClient:
    """Async UserService gRPC client wrapper with deadlines, retries, and auth metadata."""

    def __init__(
        self,
        target: str | None = None,
        *,
        channel: grpc.aio.Channel | None = None,
        token_provider: ClientCredentialsTokenProvider | None = None,
        default_timeout_seconds: float = 3.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.05,
    ) -> None:
        self.default_timeout_seconds = default_timeout_seconds
        self.max_retries = max_retries
        self.backoff_base_seconds = backoff_base_seconds
        self._owns_channel = channel is None

        if channel is None:
            if not target:
                raise ValueError("Either target or channel must be provided")
            interceptors: list[grpc.aio.ClientInterceptor] = [
                AsyncGrpcAuthClientInterceptor(
                    token_provider=token_provider,
                    default_timeout_seconds=default_timeout_seconds,
                )
            ]
            channel = grpc.aio.insecure_channel(target, interceptors=interceptors)
        self._channel = channel
        self._stub = user_service_pb2_grpc.UserServiceStub(channel)
        self._token_provider = token_provider

    async def _call_with_retry(
        self,
        rpc_callable: Callable[..., Awaitable[Any]],
        request: Any,
        *,
        timeout: float | None = None,
        bearer_token: str | None = None,
    ) -> Any:
        deadline = timeout if timeout is not None else self.default_timeout_seconds
        metadata: list[tuple[str, str]] = [("x-correlation-id", get_or_create_correlation_id())]
        if bearer_token:
            metadata.append(("authorization", f"Bearer {bearer_token}"))
        elif self._token_provider is not None and not self._owns_channel:
            # When caller injected a pre-built channel without our interceptor, attach token directly
            token = await self._token_provider.get_token()
            metadata.append(("authorization", f"Bearer {token}"))

        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                return await rpc_callable(request, timeout=deadline, metadata=metadata)
            except grpc.aio.AioRpcError as exc:
                last_exc = exc
                if exc.code() not in TRANSIENT_GRPC_CODES or attempt >= self.max_retries:
                    raise
                await asyncio.sleep(self.backoff_base_seconds * (2**attempt))
        assert last_exc is not None
        raise last_exc

    async def get_user(
        self,
        *,
        user_id: str | None = None,
        keycloak_id: str | None = None,
        email: str | None = None,
        username: str | None = None,
        timeout: float | None = None,
        bearer_token: str | None = None,
    ) -> user_service_pb2.GetUserResponse:
        if user_id:
            req = user_service_pb2.GetUserRequest(user_id=user_id)
        elif keycloak_id:
            req = user_service_pb2.GetUserRequest(keycloak_id=keycloak_id)
        elif email:
            req = user_service_pb2.GetUserRequest(email=email)
        elif username:
            req = user_service_pb2.GetUserRequest(username=username)
        else:
            raise ValueError("One of user_id, keycloak_id, email, or username must be supplied")
        return await self._call_with_retry(
            self._stub.GetUser, req, timeout=timeout, bearer_token=bearer_token
        )

    async def get_users(
        self,
        user_ids: list[str],
        *,
        include_inactive: bool = False,
        timeout: float | None = None,
        bearer_token: str | None = None,
    ) -> user_service_pb2.GetUsersResponse:
        req = user_service_pb2.GetUsersRequest(
            user_ids=user_ids, include_inactive=include_inactive
        )
        return await self._call_with_retry(
            self._stub.GetUsers, req, timeout=timeout, bearer_token=bearer_token
        )

    async def get_user_profile(
        self, user_id: str, *, timeout: float | None = None, bearer_token: str | None = None
    ) -> user_service_pb2.GetUserProfileResponse:
        req = user_service_pb2.GetUserProfileRequest(user_id=user_id)
        return await self._call_with_retry(
            self._stub.GetUserProfile, req, timeout=timeout, bearer_token=bearer_token
        )

    async def update_user_profile(
        self,
        user_id: str,
        profile: user_service_pb2.UserProfile,
        update_paths: list[str],
        *,
        timeout: float | None = None,
        bearer_token: str | None = None,
    ) -> user_service_pb2.UpdateUserProfileResponse:
        req = user_service_pb2.UpdateUserProfileRequest(
            user_id=user_id,
            profile=profile,
            update_mask=FieldMask(paths=update_paths),
        )
        return await self._call_with_retry(
            self._stub.UpdateUserProfile, req, timeout=timeout, bearer_token=bearer_token
        )

    async def check_user_status(
        self, user_id: str, *, timeout: float | None = None, bearer_token: str | None = None
    ) -> user_service_pb2.CheckUserStatusResponse:
        req = user_service_pb2.CheckUserStatusRequest(user_id=user_id)
        return await self._call_with_retry(
            self._stub.CheckUserStatus, req, timeout=timeout, bearer_token=bearer_token
        )

    async def get_user_verification_status(
        self, user_id: str, *, timeout: float | None = None, bearer_token: str | None = None
    ) -> user_service_pb2.GetUserVerificationStatusResponse:
        req = user_service_pb2.GetUserVerificationStatusRequest(user_id=user_id)
        return await self._call_with_retry(
            self._stub.GetUserVerificationStatus, req, timeout=timeout, bearer_token=bearer_token
        )

    async def get_user_organization_memberships(
        self,
        user_id: str,
        *,
        include_inactive: bool = False,
        timeout: float | None = None,
        bearer_token: str | None = None,
    ) -> user_service_pb2.GetUserOrganizationMembershipsResponse:
        req = user_service_pb2.GetUserOrganizationMembershipsRequest(
            user_id=user_id, include_inactive=include_inactive
        )
        return await self._call_with_retry(
            self._stub.GetUserOrganizationMemberships,
            req,
            timeout=timeout,
            bearer_token=bearer_token,
        )

    async def get_user_permissions(
        self,
        user_id: str,
        *,
        organization_id: str = "",
        service_scope: str = "",
        timeout: float | None = None,
        bearer_token: str | None = None,
    ) -> user_service_pb2.GetUserPermissionsResponse:
        req = user_service_pb2.GetUserPermissionsRequest(
            user_id=user_id,
            organization_id=organization_id,
            service_scope=service_scope,
        )
        return await self._call_with_retry(
            self._stub.GetUserPermissions, req, timeout=timeout, bearer_token=bearer_token
        )

    async def health_check(
        self, service: str = "", *, timeout: float | None = None
    ) -> user_service_pb2.HealthCheckResponse:
        req = user_service_pb2.HealthCheckRequest(service=service)
        return await self._call_with_retry(self._stub.HealthCheck, req, timeout=timeout)

    async def close(self) -> None:
        if self._owns_channel:
            await self._channel.close()
