"""Idempotent RabbitMQ iam.events projection consumer for Lokoon Places."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from lokoon_events import (
    EventDeduplicationStore,
    EventEnvelope,
    IamEventType,
    InMemoryDeduplicationStore,
)


@dataclass
class PlacesUserProjection:
    global_user_id: str
    status: str = "active"
    full_name: str | None = None
    email_verified: bool = False
    deleted: bool = False
    organization_roles: dict[str, list[str]] = field(default_factory=dict)


class PlacesProjectionConsumer:
    """Consumes iam.events and updates Places local user/organization projections idempotently."""

    def __init__(self, dedup_store: EventDeduplicationStore | None = None) -> None:
        self.dedup_store: EventDeduplicationStore = dedup_store or InMemoryDeduplicationStore()
        self.users: dict[str, PlacesUserProjection] = {}
        self.organizations: dict[str, dict[str, Any]] = {}

    async def handle_event(self, envelope: EventEnvelope) -> bool:
        """Process an EventEnvelope once; return False if duplicate."""
        if not await self.dedup_store.check_and_mark(envelope.event_id):
            return False

        et = str(getattr(envelope.event_type, "value", envelope.event_type))
        payload: dict[str, Any] = (
            envelope.payload.model_dump()
            if hasattr(envelope.payload, "model_dump")
            else dict(envelope.payload)
        )
        uid = str(payload.get("global_user_id") or payload.get("user_id") or envelope.aggregate_id)

        if et in {IamEventType.USER_CREATED.value, IamEventType.USER_UPDATED.value}:
            proj = self.users.setdefault(uid, PlacesUserProjection(global_user_id=uid))
            if "full_name" in payload:
                proj.full_name = payload.get("full_name")
            if "status" in payload:
                proj.status = str(payload["status"])
        elif et == IamEventType.USER_VERIFIED.value:
            proj = self.users.setdefault(uid, PlacesUserProjection(global_user_id=uid))
            proj.email_verified = True
        elif et == IamEventType.USER_SUSPENDED.value:
            proj = self.users.setdefault(uid, PlacesUserProjection(global_user_id=uid))
            proj.status = "suspended"
        elif et == IamEventType.USER_REACTIVATED.value:
            proj = self.users.setdefault(uid, PlacesUserProjection(global_user_id=uid))
            proj.status = "active"
        elif et == IamEventType.USER_DELETED.value:
            proj = self.users.setdefault(uid, PlacesUserProjection(global_user_id=uid))
            proj.status = "deleted"
            proj.deleted = True
            proj.full_name = "Deleted User"
        elif et in {IamEventType.ORGANIZATION_CREATED.value, IamEventType.ORGANIZATION_UPDATED.value}:
            oid = str(payload.get("organization_id") or envelope.aggregate_id)
            self.organizations[oid] = {
                "organization_id": oid,
                "slug": payload.get("slug"),
                "name": payload.get("name"),
                "status": payload.get("status", "active"),
            }
        elif et == IamEventType.ORGANIZATION_MEMBER_ADDED.value:
            oid = str(payload.get("organization_id", ""))
            member_uid = str(payload.get("user_id", ""))
            proj = self.users.setdefault(member_uid, PlacesUserProjection(global_user_id=member_uid))
            proj.organization_roles[oid] = list(payload.get("roles", []))
        elif et == IamEventType.ORGANIZATION_MEMBER_REMOVED.value:
            oid = str(payload.get("organization_id", ""))
            member_uid = str(payload.get("user_id", ""))
            if member_uid in self.users:
                self.users[member_uid].organization_roles.pop(oid, None)

        return True
