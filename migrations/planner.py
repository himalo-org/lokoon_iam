"""Migration planner with anti-takeover verified-email conflict detection."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from uuid import UUID, uuid5

from migrations.adapters import compute_places_visitor_subject_hash
from migrations.models import (
    ConflictRecord,
    CredentialStrategy,
    LegacyDataset,
    MigrationPlan,
    MigrationReport,
    PlannedOrganization,
    PlannedOrgMembership,
    PlannedUserMigration,
    SourceAccountLink,
    SourceSystem,
)
from migrations.role_mapping import (
    map_events_roles,
    map_places_staff_roles,
    map_places_visitor_roles,
)

# Deterministic namespace for global_user_id derivation during idempotent re-runs
LOKOON_MIGRATION_NAMESPACE = UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
ARGON2ID_PHC_RE = re.compile(r"^\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$")


def is_valid_argon2id_phc(password_hash: str | None) -> bool:
    return bool(password_hash and ARGON2ID_PHC_RE.match(password_hash.strip()))


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "-", value.strip().lower()).strip("-")
    return slug[:120] or "lokoon-org"


def deterministic_global_user_id(source_system: SourceSystem, source_id: str) -> UUID:
    return uuid5(LOKOON_MIGRATION_NAMESPACE, f"{source_system.value}:{source_id}")


class MigrationPlanner:
    """Builds an idempotent, anti-takeover-safe migration plan from a LegacyDataset."""

    def __init__(self, *, visitor_hmac_key: bytes | None = None) -> None:
        self.visitor_hmac_key = visitor_hmac_key

    def build_plan(self, dataset: LegacyDataset, *, dry_run: bool = True) -> MigrationPlan:
        organizers_by_user = {org.user_id: org for org in dataset.events_organizers}
        team_roles_by_user: dict[UUID, list[str]] = defaultdict(list)
        team_orgs_by_user: dict[UUID, list[tuple[UUID, str, str]]] = defaultdict(list)
        for tm in dataset.events_team_members:
            if tm.status == "ACTIVE":
                team_roles_by_user[tm.user_id].append(tm.role)
                team_orgs_by_user[tm.user_id].append((tm.organizer_id, tm.organizer_name, tm.role))

        planned_orgs: dict[str, PlannedOrganization] = {}
        for org in dataset.places_organizations:
            slug = _slugify(org.id.removeprefix("org:"))
            planned_orgs[slug] = PlannedOrganization(
                slug=slug,
                name=org.name,
                source_system=SourceSystem.PLACES_STAFF,
                source_id=org.id,
                org_kind=org.org_kind,
            )
        for org_profile in dataset.events_organizers:
            slug = _slugify(f"events-org-{org_profile.user_id}")
            planned_orgs[slug] = PlannedOrganization(
                slug=slug,
                name=org_profile.display_name,
                source_system=SourceSystem.EVENTS,
                source_id=str(org_profile.user_id),
                org_kind="organizer",
            )

        # Normalize all source accounts into SourceAccountLink
        all_links: list[SourceAccountLink] = []
        link_roles: dict[tuple[SourceSystem, str], tuple[set[str], set[str], set[str], list[PlannedOrgMembership]]] = {}

        for eu in dataset.events_users:
            email_norm = eu.email.strip().casefold()
            verified = eu.email_verified_at is not None
            org_profile = organizers_by_user.get(eu.id)
            mapped = map_events_roles(
                role=eu.role,
                staff_role=eu.staff_role,
                has_organizer_profile=org_profile is not None,
                team_roles=team_roles_by_user.get(eu.id, []),
            )
            memberships: list[PlannedOrgMembership] = []
            if org_profile is not None:
                memberships.append(
                    PlannedOrgMembership(
                        org_slug=_slugify(f"events-org-{eu.id}"),
                        roles=["organization.owner"],
                    )
                )
            for org_uid, _org_name, tm_role in team_orgs_by_user.get(eu.id, []):
                org_slug = _slugify(f"events-org-{org_uid}")
                if org_slug not in planned_orgs:
                    planned_orgs[org_slug] = PlannedOrganization(
                        slug=org_slug,
                        name=_org_name or org_slug,
                        source_system=SourceSystem.EVENTS,
                        source_id=str(org_uid),
                        org_kind="organizer",
                    )
                role_name = {
                    "MANAGER": "organization.manager",
                    "FINANCE": "organization.finance",
                    "CHECKIN": "organization.staff",
                }.get(tm_role.upper(), "organization.member")
                memberships.append(PlannedOrgMembership(org_slug=org_slug, roles=[role_name]))

            has_argon2 = eu.password_usable and is_valid_argon2id_phc(eu.password_hash)
            if eu.google_sub and not has_argon2:
                strategy = CredentialStrategy.FEDERATED_OR_RESET_FALLBACK
            elif has_argon2:
                strategy = CredentialStrategy.ARGON2ID_DIRECT_OR_FIRST_LOGIN
            else:
                strategy = CredentialStrategy.RESET_REQUIRED

            federated = (
                [{"provider": "google", "subject": eu.google_sub}] if eu.google_sub else []
            )
            link = SourceAccountLink(
                source_system=SourceSystem.EVENTS,
                source_user_id=str(eu.id),
                email=email_norm,
                verified_email=verified,
                verification_status="email_verified" if verified else "unverified",
                federated_identities=federated,
                legacy_roles=sorted(
                    mapped.realm_roles | mapped.events_client_roles | mapped.organization_roles
                ),
                credential_strategy=strategy,
                has_argon2id_hash=has_argon2,
                argon2id_phc=eu.password_hash if has_argon2 else None,
                metadata={
                    "full_name": eu.full_name,
                    "phone": eu.phone,
                    "bio": eu.bio,
                    "deletion_scheduled_at": (
                        eu.deletion_scheduled_at.isoformat() if eu.deletion_scheduled_at else None
                    ),
                    "terms_version": eu.terms_version,
                    "onboarded": eu.onboarded,
                },
            )
            all_links.append(link)
            link_roles[(link.source_system, link.source_user_id)] = (
                mapped.realm_roles,
                mapped.events_client_roles,
                mapped.places_client_roles,
                memberships,
            )

        for ps in dataset.places_staff:
            email_norm = ps.email.strip().casefold() if ps.email else None
            mapped = map_places_staff_roles(ps.roles)
            org_slug = _slugify(ps.org_id.removeprefix("org:"))
            if org_slug and org_slug not in planned_orgs:
                planned_orgs[org_slug] = PlannedOrganization(
                    slug=org_slug,
                    name=org_slug,
                    source_system=SourceSystem.PLACES_STAFF,
                    source_id=f"org:{org_slug}",
                )
            memberships = (
                [
                    PlannedOrgMembership(
                        org_slug=org_slug,
                        roles=sorted(mapped.organization_roles or {"organization.member"}),
                    )
                ]
                if org_slug
                else []
            )
            has_argon2 = is_valid_argon2id_phc(ps.password_hash)
            strategy = (
                CredentialStrategy.ARGON2ID_DIRECT_OR_FIRST_LOGIN
                if has_argon2
                else CredentialStrategy.RESET_REQUIRED
            )
            sub_hash = ps.email_hash
            if not sub_hash and email_norm and self.visitor_hmac_key:
                sub_hash = compute_places_visitor_subject_hash(email_norm, self.visitor_hmac_key)

            link = SourceAccountLink(
                source_system=SourceSystem.PLACES_STAFF,
                source_user_id=ps.id,
                email=email_norm,
                verified_email=ps.verified_email,
                verification_status="email_verified" if ps.verified_email else "unverified",
                subject_hash=sub_hash,
                legacy_roles=sorted(ps.roles),
                legacy_org_id=org_slug,
                credential_strategy=strategy,
                has_argon2id_hash=has_argon2,
                argon2id_phc=ps.password_hash if has_argon2 else None,
                metadata={
                    "full_name": ps.full_name,
                    "enabled": ps.enabled,
                    "recovering": ps.recovering,
                    "totp_enrolled": ps.totp_enrolled,
                    "passkey_enrolled": ps.passkey_enrolled,
                },
            )
            all_links.append(link)
            link_roles[(link.source_system, link.source_user_id)] = (
                mapped.realm_roles,
                mapped.events_client_roles,
                mapped.places_client_roles,
                memberships,
            )

        identities_by_visitor: dict[str, list] = defaultdict(list)
        for vi in dataset.places_visitor_identities:
            identities_by_visitor[vi.visitor_id].append(vi)

        saves_count_by_visitor: dict[str, int] = defaultdict(int)
        for sv in dataset.places_visitor_saves:
            saves_count_by_visitor[sv.visitor_id] += 1

        stamps_count_by_visitor: dict[str, int] = defaultdict(int)
        for st in dataset.rewards_stamps:
            stamps_count_by_visitor[st.visitor_id] += 1

        for pv in dataset.places_visitors:
            vis_identities = identities_by_visitor.get(pv.id, [])
            verified_email: str | None = None
            email_verified = False
            sub_hash: str | None = None
            federated = []
            for vi in vis_identities:
                if vi.provider == "email":
                    sub_hash = vi.subject_hash
                    if vi.verified_email and vi.email_verified:
                        verified_email = vi.verified_email.strip().casefold()
                        email_verified = True
                else:
                    if vi.provider_subject:
                        federated.append({"provider": vi.provider, "subject": vi.provider_subject})
                    if vi.verified_email and vi.email_verified and verified_email is None:
                        verified_email = vi.verified_email.strip().casefold()
                        email_verified = True
            if sub_hash is None and vis_identities:
                sub_hash = vis_identities[0].subject_hash

            mapped = map_places_visitor_roles()
            link = SourceAccountLink(
                source_system=SourceSystem.PLACES_VISITOR,
                source_user_id=pv.id,
                email=verified_email,
                verified_email=email_verified,
                verification_status=(
                    "email_verified"
                    if email_verified
                    else ("identity_verified" if federated else "unverified")
                ),
                subject_hash=sub_hash,
                federated_identities=federated,
                legacy_roles=["visitor"],
                credential_strategy=CredentialStrategy.OTP_OR_FEDERATED_PASSWORDLESS,
                has_argon2id_hash=False,
                metadata={
                    "visitor_saves_count": saves_count_by_visitor.get(pv.id, 0),
                    "rewards_stamps_count": stamps_count_by_visitor.get(pv.id, 0),
                },
            )
            all_links.append(link)
            link_roles[(link.source_system, link.source_user_id)] = (
                mapped.realm_roles,
                mapped.events_client_roles,
                mapped.places_client_roles,
                [],
            )

        # Group by email (and fallback subject_hash if HMAC key matches verified emails)
        email_to_links: dict[str, list[SourceAccountLink]] = defaultdict(list)
        unmatched_links: list[SourceAccountLink] = []

        # Build verified email -> subject_hash index when HMAC key is configured
        hash_to_verified_email: dict[str, str] = {}
        if self.visitor_hmac_key:
            for link in all_links:
                if link.email and link.verified_email:
                    h = compute_places_visitor_subject_hash(link.email, self.visitor_hmac_key)
                    hash_to_verified_email[h] = link.email

        for link in all_links:
            if link.email:
                email_to_links[link.email].append(link)
            elif (
                link.subject_hash
                and link.subject_hash in hash_to_verified_email
                and link.verification_status in {"email_verified", "identity_verified"}
            ):
                resolved_email = hash_to_verified_email[link.subject_hash]
                link.email = resolved_email
                link.verified_email = True
                email_to_links[resolved_email].append(link)
            else:
                unmatched_links.append(link)

        planned_users: list[PlannedUserMigration] = []
        conflicts: list[ConflictRecord] = []

        def _make_single_user(link: SourceAccountLink) -> PlannedUserMigration:
            r_roles, e_roles, p_roles, mems = link_roles[(link.source_system, link.source_user_id)]
            gid = deterministic_global_user_id(link.source_system, link.source_user_id)
            return self._build_planned_user(
                global_user_id=gid,
                links=[link],
                realm_roles=r_roles,
                events_roles=e_roles,
                places_roles=p_roles,
                memberships=mems,
                linked_across_products=False,
            )

        for email, links in sorted(email_to_links.items(), key=lambda kv: kv[0]):
            if len(links) == 1:
                planned_users.append(_make_single_user(links[0]))
                continue

            # Multiple accounts share the same email string.
            # SECURITY RULE: NEVER auto-merge unless EVERY account has verified email ownership!
            all_verified = all(item.verified_email for item in links)
            if not all_verified:
                conflicts.append(
                    ConflictRecord(
                        conflict_id=f"conflict:{email}",
                        reason="unverified_email_collision",
                        email=email,
                        involved_accounts=links,
                        resolution_required=True,
                        recommended_action=(
                            "Auto-merge blocked: at least one account lacks verified email ownership. "
                            "Require OTP or OIDC email verification challenge before linking."
                        ),
                    )
                )
                # Keep verified side(s) isolated individually if present; block unverified collision merge
                for item in links:
                    planned_users.append(_make_single_user(item))
                continue

            # All accounts have verified email ownership -> safe unified global_user_id!
            # Prefer Events UUID as global_user_id if present, else deterministic UUID5 of primary link
            events_link = next((x for x in links if x.source_system == SourceSystem.EVENTS), None)
            if events_link is not None:
                gid = UUID(events_link.source_user_id)
            else:
                gid = deterministic_global_user_id(links[0].source_system, links[0].source_user_id)

            realm_roles: set[str] = set()
            events_roles: set[str] = set()
            places_roles: set[str] = set()
            memberships: list[PlannedOrgMembership] = []
            for item in links:
                r, e, p, mems = link_roles[(item.source_system, item.source_user_id)]
                realm_roles |= r
                events_roles |= e
                places_roles |= p
                memberships.extend(mems)

            planned_users.append(
                self._build_planned_user(
                    global_user_id=gid,
                    links=links,
                    realm_roles=realm_roles,
                    events_roles=events_roles,
                    places_roles=places_roles,
                    memberships=memberships,
                    linked_across_products=len({x.source_system for x in links}) > 1,
                )
            )

        for link in unmatched_links:
            planned_users.append(_make_single_user(link))

        argon2_count = sum(
            1
            for u in planned_users
            if u.credential_strategy == CredentialStrategy.ARGON2ID_DIRECT_OR_FIRST_LOGIN
        )
        reset_count = sum(
            1
            for u in planned_users
            if u.credential_strategy
            in {CredentialStrategy.FEDERATED_OR_RESET_FALLBACK, CredentialStrategy.RESET_REQUIRED}
        )
        visitor_pwdless = sum(
            1
            for u in planned_users
            if u.credential_strategy == CredentialStrategy.OTP_OR_FEDERATED_PASSWORDLESS
        )

        report = MigrationReport(
            dry_run=dry_run,
            total_source_accounts=len(all_links),
            planned_unified_users=len(planned_users),
            verified_cross_product_links=sum(1 for u in planned_users if u.linked_across_products),
            conflict_count=len(conflicts),
            organizations_to_create=len(planned_orgs),
            argon2id_accounts=argon2_count,
            reset_fallback_accounts=reset_count,
            passwordless_visitor_accounts=visitor_pwdless,
            domain_integrity=dataset.domain_integrity,
            conflicts=conflicts,
            warnings=(
                [
                    f"{len(conflicts)} unverified email collision(s) detected and blocked from auto-merge."
                ]
                if conflicts
                else []
            ),
        )

        return MigrationPlan(
            organizations=list(planned_orgs.values()),
            users=planned_users,
            conflicts=conflicts,
            report=report,
        )

    def _build_planned_user(
        self,
        *,
        global_user_id: UUID,
        links: list[SourceAccountLink],
        realm_roles: set[str],
        events_roles: set[str],
        places_roles: set[str],
        memberships: list[PlannedOrgMembership],
        linked_across_products: bool,
    ) -> PlannedUserMigration:
        primary = links[0]
        email = next((x.email for x in links if x.email), None)
        email_verified = all(x.verified_email for x in links) if email else False
        full_name = next((x.metadata.get("full_name") for x in links if x.metadata.get("full_name")), None)
        phone = next((x.metadata.get("phone") for x in links if x.metadata.get("phone")), None)
        bio = next((x.metadata.get("bio") for x in links if x.metadata.get("bio")), None)

        # Credential strategy priority: Argon2id > Federated > Passwordless > Reset
        argon2_link = next((x for x in links if x.has_argon2id_hash and x.argon2id_phc), None)
        if argon2_link is not None:
            cred_strategy = CredentialStrategy.ARGON2ID_DIRECT_OR_FIRST_LOGIN
            argon2_phc = argon2_link.argon2id_phc
            required_actions: list[str] = []
        elif any(
            x.credential_strategy == CredentialStrategy.FEDERATED_OR_RESET_FALLBACK for x in links
        ):
            cred_strategy = CredentialStrategy.FEDERATED_OR_RESET_FALLBACK
            argon2_phc = None
            required_actions = ["UPDATE_PASSWORD"]
        elif any(
            x.credential_strategy == CredentialStrategy.OTP_OR_FEDERATED_PASSWORDLESS
            for x in links
        ):
            cred_strategy = CredentialStrategy.OTP_OR_FEDERATED_PASSWORDLESS
            argon2_phc = None
            required_actions = []
        else:
            cred_strategy = CredentialStrategy.RESET_REQUIRED
            argon2_phc = None
            required_actions = ["UPDATE_PASSWORD"]

        if not email_verified and email:
            required_actions.append("VERIFY_EMAIL")

        from migrations.role_mapping import ADMIN_MFA_REALM_ROLES

        requires_mfa = bool(realm_roles & ADMIN_MFA_REALM_ROLES)
        if requires_mfa:
            required_actions.append("CONFIGURE_TOTP")

        # Determine status
        is_disabled = any(x.metadata.get("enabled") is False for x in links)
        is_deleted = any(x.metadata.get("deletion_scheduled_at") is not None for x in links)
        if is_disabled:
            status = "suspended"
        elif is_deleted:
            status = "disabled"
        elif email and not email_verified:
            status = "pending_verification"
        else:
            status = "active"

        username_base = email.split("@", 1)[0] if email else primary.source_user_id
        clean_username = re.sub(r"[^a-z0-9._-]+", "_", username_base.lower())[:80]
        if len(clean_username) < 2:
            clean_username = f"usr_{str(global_user_id)[:8]}"
        # Ensure uniqueness across unverified collisions by appending short gid suffix if needed
        if email and not email_verified:
            clean_username = f"{clean_username}_{str(global_user_id)[:8]}"

        federated: list[dict[str, str]] = []
        seen_fed: set[tuple[str, str]] = set()
        for link in links:
            for fed in link.federated_identities:
                key = (fed["provider"], fed["subject"])
                if key not in seen_fed:
                    seen_fed.add(key)
                    federated.append(fed)

        client_roles: dict[str, list[str]] = {}
        if events_roles:
            client_roles["lokoon-events-api"] = sorted(events_roles)
        if places_roles:
            client_roles["lokoon-places-api"] = sorted(places_roles)

        # Merge memberships by org_slug
        merged_mems: dict[str, set[str]] = defaultdict(set)
        for m in memberships:
            merged_mems[m.org_slug].update(m.roles)

        return PlannedUserMigration(
            global_user_id=global_user_id,
            username=clean_username,
            email=email,
            email_verified=email_verified,
            full_name=full_name,
            phone_number=phone,
            bio=bio,
            status=status,
            realm_roles=sorted(realm_roles),
            client_roles=client_roles,
            org_memberships=[
                PlannedOrgMembership(org_slug=slug, roles=sorted(rset))
                for slug, rset in sorted(merged_mems.items())
            ],
            credential_strategy=cred_strategy,
            required_actions=sorted(set(required_actions)),
            argon2id_phc=argon2_phc,
            federated_identities=federated,
            source_links=links,
            linked_across_products=linked_across_products,
            requires_mfa_enrollment=requires_mfa,
        )

    @staticmethod
    def render_json_report(report: MigrationReport) -> str:
        return json.dumps(report.model_dump(mode="json"), indent=2)

    @staticmethod
    def render_markdown_report(report: MigrationReport) -> str:
        lines = [
            "# Lokoon Account Migration Reconciliation Report",
            "",
            f"- **Generated At**: `{report.generated_at.isoformat()}`",
            f"- **Mode**: `{'DRY-RUN' if report.dry_run else 'LIVE MIGRATION'}`",
            f"- **Total Source Accounts**: {report.total_source_accounts}",
            f"- **Planned Unified Users**: {report.planned_unified_users}",
            f"- **Verified Cross-Product Links**: {report.verified_cross_product_links}",
            f"- **Conflicts Flagged (Blocked Auto-Merge)**: {report.conflict_count}",
            f"- **Organizations to Upsert**: {report.organizations_to_create}",
            "",
            "## Credential Strategy Breakdown",
            f"- Argon2id First-Login / Direct: {report.argon2id_accounts}",
            f"- Federated / Password Reset Fallback: {report.reset_fallback_accounts}",
            f"- Passwordless OTP / Social Visitors: {report.passwordless_visitor_accounts}",
            "",
            "## Preserved Domain Integrity Counts",
            f"- Events: {report.domain_integrity.events_count}",
            f"- Registrations: {report.domain_integrity.registrations_count}",
            f"- Places: {report.domain_integrity.places_count}",
            f"- Visitor Saves: {report.domain_integrity.visitor_saves_count}",
            f"- Rewards Players: {report.domain_integrity.rewards_players_count}",
            f"- Rewards Stamps: {report.domain_integrity.rewards_stamps_count}",
            "",
            "## Conflicts & Manual Reconciliation Queue",
        ]
        if not report.conflicts:
            lines.append("- None")
        else:
            for c in report.conflicts:
                sources = ", ".join(
                    f"{a.source_system.value}:{a.source_user_id} (verified={a.verified_email})"
                    for a in c.involved_accounts
                )
                lines.append(f"- **{c.conflict_id}** (`{c.reason}`): {sources} — {c.recommended_action}")
        return "\n".join(lines) + "\n"
