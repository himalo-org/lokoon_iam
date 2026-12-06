"""Lokoon Events IAM integration adapter."""

from events_adapter.auth import (
    EVENTS_CLIENT_ID,
    EVENTS_ROLE_PERMISSIONS,
    EventsAuthBridge,
    EventsPrincipal,
    map_principal_to_events,
)
from events_adapter.config import EventsAdapterSettings
from events_adapter.consumer import EventsProjectionConsumer, EventsUserProjection
from events_adapter.registration import (
    CrossServiceRegistrationBridge,
    EventCapacityExceededError,
    EventCapacitySlot,
    RegistrationRecord,
    UserSuspendedRegistrationError,
)

__all__ = [
    "EVENTS_CLIENT_ID",
    "EVENTS_ROLE_PERMISSIONS",
    "CrossServiceRegistrationBridge",
    "EventCapacityExceededError",
    "EventCapacitySlot",
    "EventsAdapterSettings",
    "EventsAuthBridge",
    "EventsPrincipal",
    "EventsProjectionConsumer",
    "EventsUserProjection",
    "RegistrationRecord",
    "UserSuspendedRegistrationError",
    "map_principal_to_events",
]
