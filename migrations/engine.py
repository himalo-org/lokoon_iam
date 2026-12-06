"""Idempotent migration execution, reconciliation, and rollback engine."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from migrations.keycloak_sync import InMemoryKeycloakAdmin, MigrationKeycloakProtocol
from migrations.models import (
    MigrationExecutionResult,
    MigrationPlan,
    ReconciliationReport,
    RollbackResult,
)


@dataclass
class _BatchJournal:
    created_kc_users: list[str] = field(default_factory=list)
    created_mappings: list[tuple[str, str]] = field(default_factory=list)
    created_user_ids: list[uuid.UUID] = field(default_factory=list)
    created_org_slugs: list[str] = field(default_factory=list)
    created_memberships: list[tuple[str, uuid.UUID]] = field(default_factory=list)


class MigrationEngine:
    """Executes MigrationPlan idempotently against Keycloak and records mappings/rollbacks."""

    def __init__(self, keycloak: MigrationKeycloakProtocol | None = None) -> None:
        self.keycloak: MigrationKeycloakProtocol = keycloak or InMemoryKeycloakAdmin()
        self.mappings: dict[tuple[str, str], dict[str, Any]] = {}
        self.user_profiles: dict[uuid.UUID, dict[str, Any]] = {}
        self.organizations: dict[str, dict[str, Any]] = {}
        self.memberships: dict[tuple[str, uuid.UUID], list[str]] = {}
        self._batches: dict[str, _BatchJournal] = {}

    async def execute(
        self,
        plan: MigrationPlan,
        *,
        batch_id: str | None = None,
    ) -> MigrationExecutionResult:
        resolved_batch_id = batch_id or f"mig-{uuid.uuid4().hex[:12]}"
        dry_run = plan.report.dry_run
        result = MigrationExecutionResult(
            batch_id=resolved_batch_id,
            dry_run=dry_run,
            domain_integrity=plan.report.domain_integrity,
        )
        journal = _BatchJournal()

        for conflict in plan.conflicts:
            result.conflicts_recorded += 1
            for link in conflict.involved_accounts:
                key = (link.source_system.value, link.source_user_id)
                if key not in self.mappings and not dry_run:
                    self.mappings[key] = {
                        "source_system": link.source_system.value,
                        "source_user_id": link.source_user_id,
                        "email": link.email,
                        "verification_status": link.verification_status,
                        "migration_state": "conflict",
                        "conflict_id": conflict.conflict_id,
                        "batch_id": resolved_batch_id,
                    }
                    journal.created_mappings.append(key)

        for org in plan.organizations:
            result.organizations_upserted += 1
            if not dry_run and org.slug not in self.organizations:
                self.organizations[org.slug] = org.model_dump()
                journal.created_org_slugs.append(org.slug)

        for user in plan.users:
            if dry_run:
                result.users_created += 1
                result.mappings_created += len(user.source_links)
                result.memberships_upserted += len(user.org_memberships)
                result.role_assignments_upserted += len(user.realm_roles) + sum(
                    len(v) for v in user.client_roles.values()
                )
                continue

            if user.global_user_id in self.user_profiles:
                result.users_updated_or_skipped += 1
            else:
                self.user_profiles[user.global_user_id] = {
                    "global_user_id": str(user.global_user_id),
                    "username": user.username,
                    "email": user.email,
                    "email_verified": user.email_verified,
                    "full_name": user.full_name,
                    "status": user.status,
                }
                journal.created_user_ids.append(user.global_user_id)
                result.users_created += 1

            kc_user_id: str | None = None
            if user.email:
                found = await self.keycloak.search_users(email=user.email)
                if found:
                    kc_user_id = str(found[0]["id"])
                    result.keycloak_users_reused += 1
            if kc_user_id is None:
                found_by_uname = await self.keycloak.search_users(username=user.username)
                if found_by_uname:
                    kc_user_id = str(found_by_uname[0]["id"])
                    result.keycloak_users_reused += 1

            if kc_user_id is None:
                kc_payload: dict[str, Any] = {
                    "username": user.username,
                    "enabled": user.status == "active",
                    "emailVerified": user.email_verified,
                    "attributes": {"global_user_id": [str(user.global_user_id)]},
                }
                if user.email:
                    kc_payload["email"] = user.email
                if user.full_name:
                    parts = user.full_name.strip().split(maxsplit=1)
                    kc_payload["firstName"] = parts[0]
                    if len(parts) > 1:
                        kc_payload["lastName"] = parts[1]
                if user.required_actions:
                    kc_payload["requiredActions"] = list(user.required_actions)
                kc_user_id = await self.keycloak.create_user(kc_payload)
                journal.created_kc_users.append(kc_user_id)
                result.keycloak_users_created += 1

            if user.realm_roles:
                await self.keycloak.assign_realm_roles(kc_user_id, list(user.realm_roles))
                result.role_assignments_upserted += len(user.realm_roles)

            for client_id, roles in user.client_roles.items():
                if roles:
                    await self.keycloak.assign_client_roles(kc_user_id, client_id, list(roles))
                    result.role_assignments_upserted += len(roles)

            for fed in user.federated_identities:
                provider = fed.get("provider")
                sub = fed.get("provider_subject")
                if provider and sub:
                    await self.keycloak.add_federated_identity(
                        kc_user_id,
                        provider,
                        sub,
                        user.email or user.username,
                    )

            for membership in user.org_memberships:
                m_key = (membership.org_slug, user.global_user_id)
                if m_key not in self.memberships:
                    journal.created_memberships.append(m_key)
                self.memberships[m_key] = list(membership.roles)
                result.memberships_upserted += 1

            for link in user.source_links:
                key = (link.source_system.value, link.source_user_id)
                if key in self.mappings:
                    result.mappings_skipped += 1
                else:
                    self.mappings[key] = {
                        "source_system": link.source_system.value,
                        "source_user_id": link.source_user_id,
                        "global_user_id": str(user.global_user_id),
                        "keycloak_user_id": kc_user_id,
                        "email": link.email,
                        "verification_status": link.verification_status,
                        "migration_state": "completed",
                        "subject_hash": link.subject_hash,
                        "batch_id": resolved_batch_id,
                    }
                    journal.created_mappings.append(key)
                    result.mappings_created += 1

        if not dry_run:
            self._batches[resolved_batch_id] = journal
        return result

    async def reconcile(self, plan: MigrationPlan) -> ReconciliationReport:
        report = ReconciliationReport(total_mappings=len(self.mappings))
        for m in self.mappings.values():
            state = m.get("migration_state")
            if state == "completed":
                report.completed_mappings += 1
                gid = uuid.UUID(str(m["global_user_id"]))
                if gid not in self.user_profiles:
                    report.missing_user_profiles += 1
                kc_id = m.get("keycloak_user_id")
                if not kc_id or await self.keycloak.get_user(str(kc_id)) is None:
                    report.missing_keycloak_users += 1
            elif state == "conflict":
                report.conflict_mappings += 1

        for conflict in plan.conflicts:
            if not conflict.resolution_required:
                report.resolved_conflicts += 1
        return report

    async def rollback(self, batch_id: str) -> RollbackResult:
        journal = self._batches.pop(batch_id, _BatchJournal())
        res = RollbackResult(batch_id=batch_id, legacy_domain_data_untouched=True)

        for key in journal.created_mappings:
            if self.mappings.pop(key, None) is not None:
                res.mappings_deleted += 1

        for uid in journal.created_user_ids:
            if self.user_profiles.pop(uid, None) is not None:
                res.user_profiles_deleted += 1

        for m_key in journal.created_memberships:
            if self.memberships.pop(m_key, None) is not None:
                res.memberships_deleted += 1

        for slug in journal.created_org_slugs:
            if self.organizations.pop(slug, None) is not None:
                res.organizations_deleted += 1

        for kc_id in journal.created_kc_users:
            await self.keycloak.delete_user(kc_id)
            res.keycloak_users_deleted += 1

        return res
