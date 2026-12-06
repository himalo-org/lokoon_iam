"""Cross-service event registration bridge (Places -> Events) with idempotency & atomic capacity."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from events_adapter.auth import EventsAuthBridge, EventsPrincipal
from events_adapter.consumer import EventsProjectionConsumer, EventsUserProjection


class EventCapacityExceededError(RuntimeError):
    """Raised when an event has reached maximum capacity."""


class UserSuspendedRegistrationError(PermissionError):
    """Raised when a suspended or deleted user attempts registration."""


@dataclass
class EventCapacitySlot:
    event_id: str
    title: str
    capacity: int
    registered_count: int = 0
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)


@dataclass(frozen=True)
class RegistrationRecord:
    registration_id: str
    event_id: str
    global_user_id: str
    idempotency_key: str
    status: str
    created_at: datetime


ProfileLookupFn = Callable[[str], Awaitable[dict[str, object]]]


class CrossServiceRegistrationBridge:
    """Implements Section 16 cross-service registration flow from Lokoon Places to Events."""

    def __init__(
        self,
        auth_bridge: EventsAuthBridge,
        projection_consumer: EventsProjectionConsumer | None = None,
        profile_lookup: ProfileLookupFn | None = None,
    ) -> None:
        self.auth_bridge = auth_bridge
        self.projections = projection_consumer or EventsProjectionConsumer()
        self.profile_lookup = profile_lookup
        self.events: dict[str, EventCapacitySlot] = {}
        self.registrations: dict[tuple[str, str], RegistrationRecord] = {}
        self.idempotency_cache: dict[tuple[str, str, str], RegistrationRecord] = {}
        self.emitted_notifications: list[dict[str, object]] = []

    def register_event(self, *, event_id: str, title: str, capacity: int) -> EventCapacitySlot:
        slot = EventCapacitySlot(event_id=event_id, title=title, capacity=capacity)
        self.events[event_id] = slot
        return slot

    async def join_event_from_places(
        self,
        *,
        bearer_token: str,
        event_id: str,
        idempotency_key: str,
    ) -> RegistrationRecord:
        # 1. Validate JWT intended for Events API & extract authoritative global_user_id
        principal: EventsPrincipal = await self.auth_bridge.verify_token(bearer_token)
        uid = principal.global_user_id or principal.keycloak_sub

        # 2. Retrieve / verify user profile if lookup configured & sync local projection
        proj = self.projections.users.get(uid)
        if self.profile_lookup is not None:
            profile = await self.profile_lookup(uid)
            status = str(profile.get("status", "active"))
            if status in {"suspended", "deleted"}:
                raise UserSuspendedRegistrationError(f"User {uid} is {status}")
            proj = self.projections.users.setdefault(uid, EventsUserProjection(global_user_id=uid))
            proj.status = status
            if "full_name" in profile and profile["full_name"] is not None:
                proj.full_name = str(profile["full_name"])
            if "email_verified" in profile:
                proj.email_verified = bool(profile["email_verified"])
        elif proj and proj.status in {"suspended", "deleted"}:
            raise UserSuspendedRegistrationError(f"User {uid} is {proj.status}")

        slot = self.events.get(event_id)
        if slot is None:
            raise KeyError(f"Event {event_id} not found")

        # 3. Atomic idempotency & capacity reservation
        idem_key = (uid, event_id, idempotency_key)
        async with slot._lock:
            existing_idem = self.idempotency_cache.get(idem_key)
            if existing_idem is not None:
                return existing_idem

            existing_reg = self.registrations.get((uid, event_id))
            if existing_reg is not None:
                self.idempotency_cache[idem_key] = existing_reg
                return existing_reg

            if slot.registered_count >= slot.capacity:
                raise EventCapacityExceededError(f"Event {event_id} is at capacity ({slot.capacity})")

            slot.registered_count += 1
            record = RegistrationRecord(
                registration_id=f"reg_{uuid.uuid4().hex[:12]}",
                event_id=event_id,
                global_user_id=uid,
                idempotency_key=idempotency_key,
                status="confirmed",
                created_at=datetime.now(UTC),
            )
            self.registrations[(uid, event_id)] = record
            self.idempotency_cache[idem_key] = record
            self.emitted_notifications.append(
                {
                    "event_type": "events.registration.confirmed",
                    "event_id": event_id,
                    "global_user_id": uid,
                    "registration_id": record.registration_id,
                }
            )
            return record
