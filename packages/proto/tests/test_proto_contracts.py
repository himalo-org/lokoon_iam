"""Contract and security tests for Lokoon IAM protobuf definitions."""

from __future__ import annotations

from google.protobuf.field_mask_pb2 import FieldMask
from google.protobuf.timestamp_pb2 import Timestamp
from grpc_health.v1 import health_pb2, health_pb2_grpc
from lokoon.iam.user.v1 import user_service_pb2, user_service_pb2_grpc

FORBIDDEN_FIELD_TOKENS = (
    "password",
    "secret",
    "recovery_code",
    "recovery_codes",
    "private_key",
    "salt",
    "hash",
    "totp_seed",
    "access_token",
    "refresh_token",
)

EXPECTED_RPCS = (
    "GetUser",
    "GetUsers",
    "GetUserProfile",
    "UpdateUserProfile",
    "CheckUserStatus",
    "GetUserVerificationStatus",
    "GetUserOrganizationMemberships",
    "GetUserPermissions",
    "HealthCheck",
)


def test_grpc_stubs_and_health_importable() -> None:
    assert hasattr(user_service_pb2_grpc, "UserServiceStub")
    assert hasattr(user_service_pb2_grpc, "UserServiceServicer")
    assert hasattr(health_pb2_grpc, "HealthStub")
    assert hasattr(health_pb2, "HealthCheckResponse")
    for rpc_name in EXPECTED_RPCS:
        assert hasattr(user_service_pb2_grpc.UserServiceServicer, rpc_name)


def test_no_secret_fields_in_proto_descriptors() -> None:
    descriptor = user_service_pb2.DESCRIPTOR
    for message_name, msg_desc in descriptor.message_types_by_name.items():
        for field in msg_desc.fields:
            field_lower = field.name.lower()
            for forbidden in FORBIDDEN_FIELD_TOKENS:
                assert forbidden not in field_lower, (
                    f"Forbidden sensitive field '{field.name}' found in message '{message_name}'"
                )


def test_proto_roundtrip_serialization() -> None:
    now = Timestamp(seconds=1733472000, nanos=0)
    user = user_service_pb2.User(
        id="user-123",
        keycloak_id="kc-123",
        username="alice",
        email="alice@lokoon.io",
        email_verified=True,
        display_name="Alice",
        status=user_service_pb2.USER_STATUS_ACTIVE,
        mfa_enabled=True,
        roles=["user", "places.editor"],
        primary_organization_id="org-1",
        created_at=now,
        updated_at=now,
    )
    resp = user_service_pb2.GetUserResponse(user=user)
    decoded = user_service_pb2.GetUserResponse.FromString(resp.SerializeToString())
    assert decoded.user.id == "user-123"
    assert decoded.user.status == user_service_pb2.USER_STATUS_ACTIVE
    assert list(decoded.user.roles) == ["user", "places.editor"]


def test_update_profile_and_permissions_messages() -> None:
    req = user_service_pb2.UpdateUserProfileRequest(
        user_id="user-123",
        profile=user_service_pb2.UserProfile(
            user_id="user-123",
            display_name="Alice L.",
            locale="en-US",
        ),
        update_mask=FieldMask(paths=["display_name", "locale"]),
    )
    decoded = user_service_pb2.UpdateUserProfileRequest.FromString(req.SerializeToString())
    assert list(decoded.update_mask.paths) == ["display_name", "locale"]

    perms = user_service_pb2.GetUserPermissionsResponse(
        user_id="user-123",
        realm_roles=["user"],
        client_roles=["events.organizer"],
        organization_roles=["organization.admin"],
        effective_permissions=["events:create", "events:publish"],
    )
    assert "events:create" in perms.effective_permissions

    health = user_service_pb2.HealthCheckResponse(
        status=user_service_pb2.HealthCheckResponse.SERVING_STATUS_SERVING,
        version="0.1.0",
    )
    assert health.status == user_service_pb2.HealthCheckResponse.SERVING_STATUS_SERVING
