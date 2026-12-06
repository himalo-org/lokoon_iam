"""Role and organization mapping matrix from legacy Events & Places into Lokoon IAM."""

from __future__ import annotations

from dataclasses import dataclass, field

ADMIN_MFA_REALM_ROLES = frozenset(
    {
        "super_admin",
        "platform_admin",
        "security_admin",
        "iam_admin",
        "support_admin",
        "auditor",
    }
)


@dataclass(frozen=True)
class MappedRoles:
    realm_roles: set[str] = field(default_factory=set)
    events_client_roles: set[str] = field(default_factory=set)
    places_client_roles: set[str] = field(default_factory=set)
    organization_roles: set[str] = field(default_factory=set)

    def requires_mfa(self) -> bool:
        return bool(self.realm_roles & ADMIN_MFA_REALM_ROLES)


def map_events_roles(
    *,
    role: str,
    staff_role: str | None = None,
    has_organizer_profile: bool = False,
    team_roles: list[str] | None = None,
) -> MappedRoles:
    """Map legacy Lokoon Events user.role, staff_role, and team_members roles."""
    realm: set[str] = {"user"}
    events_roles: set[str] = set()
    org_roles: set[str] = set()

    upper_role = (role or "ATTENDEE").upper()
    if upper_role == "ATTENDEE":
        events_roles.add("events.attendee")
    elif upper_role == "ORGANIZER":
        events_roles.add("events.organizer")
        org_roles.add("organization.owner")
    elif upper_role == "ADMIN":
        realm.add("platform_admin")
        events_roles.add("events.admin")

    if has_organizer_profile:
        events_roles.add("events.organizer")
        org_roles.add("organization.owner")

    if staff_role:
        sr = staff_role.upper()
        if sr == "MANAGER":
            events_roles.add("events.manager")
        elif sr == "MODERATOR":
            events_roles.add("events.moderator")
        elif sr == "SUPPORT":
            realm.add("support_admin")
            events_roles.add("events.support")
        elif sr == "MARKETING":
            events_roles.add("events.manager")

    for tr in team_roles or ():
        tr_upper = tr.upper()
        if tr_upper == "MANAGER":
            events_roles.add("events.manager")
            org_roles.add("organization.manager")
        elif tr_upper == "FINANCE":
            events_roles.add("events.finance")
            org_roles.add("organization.finance")
        elif tr_upper == "CHECKIN":
            events_roles.add("events.checkin_staff")
            org_roles.add("organization.staff")

    return MappedRoles(
        realm_roles=realm,
        events_client_roles=events_roles,
        organization_roles=org_roles,
    )


def map_places_staff_roles(legacy_roles: list[str]) -> MappedRoles:
    """Map legacy Lokoon Places staff roles into Lokoon IAM realm/client/org roles."""
    realm: set[str] = {"user"}
    places_roles: set[str] = set()
    org_roles: set[str] = set()

    for r in legacy_roles:
        norm = r.strip().lower()
        if norm == "super_admin":
            realm.add("super_admin")
            places_roles.add("places.admin")
        elif norm == "lokoon_admin":
            realm.add("iam_admin")
            places_roles.add("places.admin")
        elif norm == "lokoon_editor":
            places_roles.add("places.editor")
        elif norm == "lokoon_viewer":
            places_roles.add("places.traveler")
        elif norm == "auditor":
            realm.add("auditor")
        elif norm == "org_admin":
            org_roles.add("organization.admin")
        elif norm == "steward_editor":
            places_roles.add("places.editor")
            org_roles.add("organization.editor")
        elif norm == "steward_verifier":
            places_roles.add("places.moderator")
            org_roles.add("organization.staff")
        elif norm == "contributor":
            places_roles.add("places.contributor")

    return MappedRoles(
        realm_roles=realm,
        places_client_roles=places_roles,
        organization_roles=org_roles,
    )


def map_places_visitor_roles() -> MappedRoles:
    """Map legacy Lokoon Places visitor realm account to standard user + places.traveler."""
    return MappedRoles(
        realm_roles={"user"},
        places_client_roles={"places.traveler"},
    )
