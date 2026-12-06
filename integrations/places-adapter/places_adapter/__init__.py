"""Lokoon Places IAM integration adapter."""

from places_adapter.auth import (
    PLACES_CLIENT_ID,
    PLACES_ROLE_PERMISSIONS,
    PlacesAuthBridge,
    PlacesPrincipal,
    map_principal_to_places,
)
from places_adapter.config import PlacesAdapterSettings
from places_adapter.consumer import PlacesProjectionConsumer, PlacesUserProjection

__all__ = [
    "PLACES_CLIENT_ID",
    "PLACES_ROLE_PERMISSIONS",
    "PlacesAdapterSettings",
    "PlacesAuthBridge",
    "PlacesPrincipal",
    "PlacesProjectionConsumer",
    "PlacesUserProjection",
    "map_principal_to_places",
]
