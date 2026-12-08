# ADR-0002: Hybrid RBAC + ABAC Authorization Model Across Platform, Products, & Orgs

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

Lokoon spans platform-wide operators (`super_admin`, `auditor`, `support_admin`), vertical-specific roles (`events.*` including `events.checkin_staff` and `events.finance`; `places.*` including `places.editor` and `places.contributor`), and tenant/organization-scoped roles (`organization.owner` through `organization.viewer`, replacing Events' missing `organizations` entity and Places' `org_admin`/`steward_*` roles). Pure coarse RBAC in JWTs cannot enforce dynamic tenant boundaries, resource ownership, or MFA freshness.

## Decision

Implement a **two-layer Hybrid RBAC + ABAC model**:
1. **Coarse RBAC via OIDC Claims (auth-service):**
   - **Realm Roles:** `super_admin`, `platform_admin`, `security_admin`, `iam_admin`, `support_admin`, `auditor`, `developer`, `user`.
   - **Client Roles:** `lokoon-events-api` (`events.*`) and `lokoon-places-api` (`places.*`).
2. **Fine-Grained Organization & Attribute Policies (`iam-management-api` + `lokoon-auth-sdk`):**
   - **Organization Roles:** `organization.owner`, `organization.admin`, `organization.manager`, `organization.finance`, `organization.editor`, `organization.staff`, `organization.member`, `organization.viewer`.
   - **ABAC Attributes Evaluated at Request Time:** `org_id` membership, resource ownership, user/organization `status == active`, email/organizer verification state, and step-up MFA recency (`auth_time <= 300s`).

## Consequences

- **Positive:** Keeps JWT payloads compact and avoids stale organization permissions; enforces strict cross-tenant isolation even if a user belongs to multiple organizations.
- **Negative:** Requires fast indexed/Redis-cached membership & permission lookups (`GetUserOrganizationMemberships`, `GetUserPermissions`) for dynamic org checks.
