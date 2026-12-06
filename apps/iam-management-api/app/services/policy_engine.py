"""ABAC / ReBAC access policy evaluation and simulation engine."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.core.security import MFA_ACR_VALUES, MFA_AMR_VALUES
from app.models.iam import AccessPolicy


@dataclass
class SimulationContext:
    user_id: str | None = None
    user_roles: list[str] = field(default_factory=list)
    user_attrs: dict[str, Any] = field(default_factory=dict)
    org_id: str | None = None
    org_attrs: dict[str, Any] = field(default_factory=dict)
    resource: str = ""
    resource_id: str | None = None
    resource_state: str | None = None
    resource_attrs: dict[str, Any] = field(default_factory=dict)
    owner_id: str | None = None
    delegated_to: list[str] = field(default_factory=list)
    action: str = ""
    verified: bool = False
    amr: list[str] = field(default_factory=list)
    acr: str | None = None
    auth_time: int | float | None = None
    evaluation_time: datetime | None = None
    effective_permissions: list[str] = field(default_factory=list)


@dataclass
class PolicySimulationOutcome:
    allowed: bool
    decision: str
    matched_allow_policies: list[str] = field(default_factory=list)
    matched_deny_policies: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    effective_permissions: list[str] = field(default_factory=list)


def _match_attrs(required: dict[str, Any], actual: dict[str, Any]) -> bool:
    for key, expected in required.items():
        if key not in actual:
            return False
        val = actual[key]
        if isinstance(expected, list):
            if val not in expected and not (isinstance(val, list) and bool(set(val) & set(expected))):
                return False
        elif val != expected:
            return False
    return True


def _check_time_window(window: dict[str, Any], eval_time: datetime) -> bool:
    if not window:
        return True
    not_before = window.get("not_before")
    if not_before and eval_time < datetime.fromisoformat(str(not_before)):
        return False
    not_after = window.get("not_after")
    if not_after and eval_time > datetime.fromisoformat(str(not_after)):
        return False
    allowed_days = window.get("allowed_days")
    if isinstance(allowed_days, list) and eval_time.weekday() not in allowed_days:
        return False
    start_hour = window.get("start_hour_utc")
    end_hour = window.get("end_hour_utc")
    if start_hour is not None and end_hour is not None:
        h = eval_time.hour
        if start_hour <= end_hour:
            if not (start_hour <= h < end_hour):
                return False
        else:
            if not (h >= start_hour or h < end_hour):
                return False
    return True


def _check_auth_strength(policy: AccessPolicy, ctx: SimulationContext) -> bool:
    amr_lower = {a.lower() for a in ctx.amr}
    acr_lower = ctx.acr.lower() if ctx.acr else ""
    if policy.min_auth_strength:
        req = policy.min_auth_strength.lower()
        if req in {"mfa", "aal2", "strong"}:
            if not (amr_lower & MFA_AMR_VALUES or acr_lower in MFA_ACR_VALUES):
                return False
        elif req in {"webauthn", "passkey", "aal3"}:
            if not (amr_lower & {"webauthn", "passkey", "hwk"} or acr_lower == "aal3"):
                return False
    if policy.allowed_amr:
        allowed = {a.lower() for a in policy.allowed_amr}
        if not (amr_lower & allowed):
            return False
    return True


def _check_ownership(rule: str | None, ctx: SimulationContext) -> bool:
    if not rule:
        return True
    if rule == "owner_only":
        return bool(ctx.user_id and ctx.owner_id and ctx.user_id == ctx.owner_id)
    if rule == "delegated_or_owner":
        return bool(
            ctx.user_id
            and (ctx.user_id == ctx.owner_id or ctx.user_id in (ctx.delegated_to or []))
        )
    if rule == "org_member":
        return bool(ctx.org_id)
    return False


def policy_matches(policy: AccessPolicy, ctx: SimulationContext, eval_time: datetime) -> tuple[bool, str | None]:
    if not policy.enabled:
        return False, None
    if not fnmatch.fnmatchcase(ctx.resource, policy.resource_pattern):
        return False, None
    if not fnmatch.fnmatchcase(ctx.action, policy.action_pattern):
        return False, None
    if policy.require_verified and not ctx.verified:
        return False, f"policy:{policy.name}:unverified_user"
    if policy.user_attrs and not _match_attrs(policy.user_attrs, ctx.user_attrs):
        return False, f"policy:{policy.name}:user_attrs_mismatch"
    if policy.org_attrs and not _match_attrs(policy.org_attrs, ctx.org_attrs):
        return False, f"policy:{policy.name}:org_attrs_mismatch"
    if policy.resource_attrs and not _match_attrs(policy.resource_attrs, ctx.resource_attrs):
        return False, f"policy:{policy.name}:resource_attrs_mismatch"
    if policy.allowed_resource_states and (ctx.resource_state not in policy.allowed_resource_states):
        return False, f"policy:{policy.name}:resource_state_disallowed"
    if not _check_time_window(policy.time_window, eval_time):
        return False, f"policy:{policy.name}:outside_time_window"
    if not _check_auth_strength(policy, ctx):
        return False, f"policy:{policy.name}:insufficient_auth_strength"
    if not _check_ownership(policy.ownership_rule, ctx):
        return False, f"policy:{policy.name}:ownership_check_failed"
    return True, None


def evaluate_policies(
    policies: list[AccessPolicy],
    ctx: SimulationContext,
    *,
    use_rbac_baseline: bool = True,
) -> PolicySimulationOutcome:
    """Evaluate ABAC/ReBAC policies (deny overrides allow; deny-by-default)."""
    eval_time = ctx.evaluation_time or datetime.now(UTC)
    ordered = sorted(policies, key=lambda p: p.priority)

    matched_allow: list[str] = []
    matched_deny: list[str] = []
    reasons: list[str] = []

    for policy in ordered:
        matched, fail_reason = policy_matches(policy, ctx, eval_time)
        if matched:
            if policy.effect == "deny":
                matched_deny.append(policy.name)
                reasons.append(f"denied_by_policy:{policy.name}")
            else:
                matched_allow.append(policy.name)
                reasons.append(f"allowed_by_policy:{policy.name}")
        elif fail_reason:
            reasons.append(fail_reason)

    rbac_perm_key = f"{ctx.resource}:{ctx.action}"
    rbac_allowed = use_rbac_baseline and (
        "*" in ctx.effective_permissions
        or rbac_perm_key in ctx.effective_permissions
        or f"iam:{rbac_perm_key}" in ctx.effective_permissions
    )
    if rbac_allowed:
        reasons.append(f"rbac_permission_present:{rbac_perm_key}")

    if matched_deny:
        return PolicySimulationOutcome(
            allowed=False,
            decision="deny",
            matched_allow_policies=matched_allow,
            matched_deny_policies=matched_deny,
            reasons=reasons,
            effective_permissions=ctx.effective_permissions,
        )

    if matched_allow or rbac_allowed:
        return PolicySimulationOutcome(
            allowed=True,
            decision="allow",
            matched_allow_policies=matched_allow,
            matched_deny_policies=[],
            reasons=reasons,
            effective_permissions=ctx.effective_permissions,
        )

    reasons.append("default_deny:no_matching_allow_policy_or_permission")
    return PolicySimulationOutcome(
        allowed=False,
        decision="deny",
        matched_allow_policies=[],
        matched_deny_policies=[],
        reasons=reasons,
        effective_permissions=ctx.effective_permissions,
    )
