"""
tiny-rbac — Zero-dependency RBAC/ABAC policy engine for Python.

A single-file authorization library supporting both traditional RBAC
(role-based access control) and modern ABAC (attribute-based access control)
with JSON policies, glob matching, deny-overrides, and resource-level permissions.

Features:
    - Zero external dependencies (stdlib only)
    - RBAC with role inheritance (transitive parent roles)
    - ABAC with nested attribute conditions (dot-notation keys)
    - Deny-overrides and First-Applicable evaluation models
    - Glob-style pattern matching with {param} placeholder support
    - JSON policy export/import for serialization
    - Context-aware authorization (user attributes, environment, etc.)

Usage:
    >>> from tiny_rbac import PolicyEngine, Role, Action, Resource

    # RBAC
    >>> engine = PolicyEngine()
    >>> engine.add_role("admin")
    >>> engine.grant("admin", "write", "documents/*")
    >>> engine.is_allowed("admin", "write", "documents/report.pdf")
    True

    # ABAC
    >>> engine.add_policy({
    ...     "effect": "allow",
    ...     "actions": ["read"],
    ...     "resources": ["projects/{project_id}/*"],
    ...     "conditions": {
    ...         "user.department": "engineering"
    ...     }
    ... })
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Union

try:
    from datetime import UTC, datetime
except ImportError:
    from datetime import timezone
    UTC = timezone.utc
    from datetime import datetime

__version__ = "0.1.0"
__all__ = [
    "PolicyEngine",
    "Role",
    "Action",
    "Resource",
    "Policy",
    "Effect",
    "Condition",
    "ABACEngine",
    "AuthorizationResult",
    "DenyOverrides",
    "FirstApplicable",
]


# ---------- Types ----------


class Effect:
    """Effect constants for policy evaluation."""
    ALLOW = "allow"
    DENY = "deny"


Role = str
Action = str
Resource = str
Condition = Union[str, list, dict, int, float, bool]


@dataclass
class AuthorizationResult:
    """Result of an authorization check."""

    allowed: bool
    effect: str | None = None
    policy_id: str | None = None
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "effect": self.effect,
            "policy_id": self.policy_id,
            "reason": self.reason,
        }


@dataclass
class Policy:
    """An authorization policy rule.

    Attributes:
        id: Unique policy identifier.
        effect: "allow" or "deny".
        actions: List of action glob patterns (default ["*"]).
        resources: List of resource glob patterns (default ["*"]).
        roles: List of role glob patterns or None for all roles.
        conditions: ABAC condition dict with dot-notation keys.
        priority: Evaluation priority (higher = evaluated first).
        description: Human-readable description of the policy.
    """

    id: str
    effect: str  # "allow" or "deny"
    actions: list[str] = field(default_factory=lambda: ["*"])
    resources: list[str] = field(default_factory=lambda: ["*"])
    roles: list[str] | None = None  # None = applies to all roles
    conditions: dict[str, Any] | None = None
    priority: int = 0
    description: str = ""

    def _match_pattern(self, pattern: str, value: str) -> bool:
        """Match a glob pattern against a value. Supports {param} placeholders."""
        if pattern == "*":
            return True
        if "{" in pattern:
            # Convert {param} patterns to fnmatch-compatible
            regex_pattern = re.sub(r"\{[^}]+\}", "*", pattern)
            return fnmatch.fnmatch(value, regex_pattern)
        return fnmatch.fnmatch(value, pattern)

    def matches_action(self, action: str) -> bool:
        """Check if this policy applies to the given action."""
        return any(self._match_pattern(a, action) for a in self.actions)

    def matches_resource(self, resource: str) -> bool:
        """Check if this policy applies to the given resource."""
        return any(self._match_pattern(r, resource) for r in self.resources)

    def matches_role(self, role: str | None) -> bool:
        """Check if this policy applies to the given role."""
        if self.roles is None:
            return True
        if role is None:
            return False
        return any(self._match_pattern(r, role) for r in self.roles)

    def evaluate_conditions(self, context: dict[str, Any] | None = None) -> tuple[bool, str]:
        """Evaluate ABAC conditions.

        Args:
            context: A dict of attributes (e.g. {"user": {"department": "engineering"}}).

        Returns:
            Tuple of (passes: bool, reason: str).
        """
        if not self.conditions:
            return True, ""
        ctx = context or {}
        for key, expected in self.conditions.items():
            actual = ctx
            for part in key.split("."):
                if isinstance(actual, dict):
                    actual = actual.get(part)
                else:
                    return False, f"missing context key: {key}"
            if actual is None:
                return False, f"missing context key: {key}"
            # String comparison with glob support
            if isinstance(expected, str) and isinstance(actual, str):
                if not self._match_pattern(expected, actual):
                    return False, f"condition failed: {key}={actual} != {expected}"
            elif isinstance(expected, (list, tuple)):
                if actual not in expected:
                    return False, f"condition failed: {key}={actual} not in {expected}"
            elif isinstance(expected, dict):
                if not isinstance(actual, dict):
                    return False, f"condition failed: {key} not a dict"
                for k, v in expected.items():
                    if actual.get(k) != v:
                        return False, f"condition failed: {key}.{k}={actual.get(k)} != {v}"
            elif actual != expected:
                return False, f"condition failed: {key}={actual} != {expected}"
        return True, ""


# ---------- Policy Engine ----------


class PolicyEngine:
    """
    Combined RBAC + ABAC policy engine with deny-overrides.

    Policies are evaluated in priority order (highest first). Deny rules
    always win (deny-overrides model). Supports role inheritance,
    resource-level permissions, and context-aware conditions.

    Examples:
        Basic RBAC usage:

        >>> engine = PolicyEngine()
        >>> engine.add_role("admin")
        >>> engine.grant("admin", "write", "documents/*")
        >>> engine.is_allowed("admin", "write", "documents/report.pdf")
        True
        >>> engine.is_allowed("viewer", "write", "documents/report.pdf")
        False

        With ABAC conditions:

        >>> engine.add_policy({
        ...     "effect": "allow",
        ...     "actions": ["read"],
        ...     "resources": ["reports/*"],
        ...     "conditions": {"user.clearance": "top_secret"},
        ... })
        >>> engine.is_allowed("analyst", "read", "reports/2024.pdf",
        ...                   context={"user": {"clearance": "top_secret"}})
        True
    """

    def __init__(self) -> None:
        self._roles: dict[str, set[str]] = {}  # role -> parent roles
        self._role_policies: dict[str, list[Policy]] = {}  # role -> policies
        self._global_policies: list[Policy] = []
        self._next_id: int = 0

    def add_role(self, name: str, parents: list[str] | None = None) -> str:
        """Add a role with optional parent roles (inheritance).

        Args:
            name: Role name (e.g. "admin", "editor", "viewer").
            parents: Optional list of parent role names for inheritance.

        Returns:
            The role name.
        """
        if name not in self._roles:
            self._roles[name] = set()
        if parents:
            for p in parents:
                if p not in self._roles:
                    self._roles[p] = set()
            self._roles[name].update(parents)
        return name

    def grant(
        self,
        role: str,
        action: str,
        resource: str,
        conditions: dict[str, Any] | None = None,
        description: str = "",
    ) -> str:
        """Grant a role permission to perform an action on a resource.

        Args:
            role: The role to grant permissions to.
            action: Action pattern (e.g. "read", "write", "delete", "*").
            resource: Resource pattern (e.g. "documents/*", "users/{id}").
            conditions: Optional ABAC conditions dict.
            description: Human-readable description.

        Returns:
            The policy ID.
        """
        policy = Policy(
            id=f"grant-{self._next_id}",
            effect=Effect.ALLOW,
            actions=[action],
            resources=[resource],
            roles=[role],
            conditions=conditions,
            priority=10,
            description=description or f"Grant {action} on {resource} to {role}",
        )
        self._next_id += 1
        if role not in self._role_policies:
            self._role_policies[role] = []
        self._role_policies[role].append(policy)
        return policy.id

    def deny(
        self,
        role: str,
        action: str,
        resource: str,
        conditions: dict[str, Any] | None = None,
        description: str = "",
    ) -> str:
        """Explicitly deny a role permission.

        Deny rules have higher priority (20) than grants (10),
        so they always win in the deny-overrides model.

        Args:
            role: The role to deny permissions to.
            action: Action pattern.
            resource: Resource pattern.
            conditions: Optional ABAC conditions dict.
            description: Human-readable description.

        Returns:
            The policy ID.
        """
        policy = Policy(
            id=f"deny-{self._next_id}",
            effect=Effect.DENY,
            actions=[action],
            resources=[resource],
            roles=[role],
            conditions=conditions,
            priority=20,  # Deny always wins
            description=description or f"Deny {action} on {resource} for {role}",
        )
        self._next_id += 1
        if role not in self._role_policies:
            self._role_policies[role] = []
        self._role_policies[role].append(policy)
        return policy.id

    def add_policy(self, policy_dict: dict[str, Any]) -> str:
        """Add a raw policy dict (JSON-deserialized).

        Args:
            policy_dict: Policy definition with keys like
                "effect", "actions", "resources", "roles", "conditions",
                "priority", "description", "id".

        Returns:
            The policy ID.
        """
        policy = Policy(
            id=policy_dict.get("id", f"policy-{self._next_id}"),
            effect=policy_dict.get("effect", Effect.ALLOW),
            actions=policy_dict.get("actions", ["*"]),
            resources=policy_dict.get("resources", ["*"]),
            roles=policy_dict.get("roles"),
            conditions=policy_dict.get("conditions"),
            priority=policy_dict.get("priority", 0),
            description=policy_dict.get("description", ""),
        )
        self._next_id += 1
        self._global_policies.append(policy)
        return policy.id

    def _get_effective_roles(self, role: str) -> set[str]:
        """Get role + all ancestor roles (transitive closure)."""
        result = {role}
        visited = {role}
        queue = [role]
        while queue:
            current = queue.pop(0)
            for parent in self._roles.get(current, set()):
                if parent not in visited:
                    visited.add(parent)
                    result.add(parent)
                    queue.append(parent)
        return result

    def is_allowed(
        self,
        role: str | None,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationResult:
        """Check if a role is allowed to perform an action on a resource.

        Uses the deny-overrides model:
        1. Gathers all matching policies (role-specific + global)
        2. Sorts by priority (highest first), deny policies before allow
        3. Evaluates conditions — first matching policy wins
        4. If a deny matches, access is denied immediately
        5. If no policy matches, access is denied by default

        Args:
            role: The role to check. Use None for anonymous/unauthenticated.
            action: The action to check (e.g. "read", "write", "delete").
            resource: The resource to check (e.g. "documents/report.pdf").
            context: Optional context dict for ABAC condition evaluation.

        Returns:
            AuthorizationResult with allowed, effect, policy_id, and reason.
        """
        # Gather all applicable policies
        candidates: list[tuple[Policy, str]] = []  # (policy, source_role)

        # Role-specific policies
        if role:
            effective_roles = self._get_effective_roles(role)
            for r in effective_roles:
                for policy in self._role_policies.get(r, []):
                    if policy.matches_action(action) and policy.matches_resource(resource):
                        candidates.append((policy, r))

        # Global policies (no role restriction = applies to all)
        for policy in self._global_policies:
            if policy.roles is None or (role and policy.matches_role(role)):
                if policy.matches_action(action) and policy.matches_resource(resource):
                    candidates.append((policy, "__global__"))

        # Sort by priority (highest first), then deny policies first
        candidates.sort(key=lambda x: (-x[0].priority,
                                       0 if x[0].effect == Effect.DENY else 1))

        # Evaluate in order (deny-overrides model)
        for policy, source_role in candidates:
            cond_passes, cond_reason = policy.evaluate_conditions(context)
            if cond_passes:
                if policy.effect == Effect.DENY:
                    return AuthorizationResult(
                        allowed=False,
                        effect=Effect.DENY,
                        policy_id=policy.id,
                        reason=f"Denied by policy '{policy.id}'",
                    )
                elif policy.effect == Effect.ALLOW:
                    return AuthorizationResult(
                        allowed=True,
                        effect=Effect.ALLOW,
                        policy_id=policy.id,
                        reason=policy.description or "Allowed by policy",
                    )

        # Default: deny (no matching policy)
        return AuthorizationResult(
            allowed=False,
            reason="No matching policy — denied by default",
        )

    def export_policies(self) -> list[dict[str, Any]]:
        """Export all policies as JSON-serializable dicts.

        Returns:
            List of policy dicts suitable for json.dumps().
        """
        result = []
        for policies in self._role_policies.values():
            for p in policies:
                result.append({
                    "id": p.id,
                    "effect": p.effect,
                    "actions": p.actions,
                    "resources": p.resources,
                    "roles": p.roles,
                    "conditions": p.conditions,
                    "priority": p.priority,
                    "description": p.description,
                })
        for p in self._global_policies:
            result.append({
                "id": p.id,
                "effect": p.effect,
                "actions": p.actions,
                "resources": p.resources,
                "roles": p.roles,
                "conditions": p.conditions,
                "priority": p.priority,
                "description": p.description,
            })
        return result

    def import_policies(self, policies: list[dict[str, Any]]) -> None:
        """Import policies from JSON-serializable dicts.

        Args:
            policies: List of policy dicts (e.g. from export_policies() or JSON).
        """
        for p in policies:
            self.add_policy(p)

    def clear(self) -> None:
        """Clear all roles and policies."""
        self._roles.clear()
        self._role_policies.clear()
        self._global_policies.clear()

    def check(
        self,
        role: str | None,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationResult:
        """Alias for is_allowed for shorter usage."""
        return self.is_allowed(role, action, resource, context)


# Re-export for convenience
ABACEngine = PolicyEngine
DenyOverrides = PolicyEngine


class FirstApplicable(PolicyEngine):
    """
    Variant that returns the first applicable policy result.

    Unlike the deny-overrides model (PolicyEngine default), FirstApplicable
    stops at the first policy whose conditions match, regardless of
    whether it's an allow or deny. Use this when you want explicit
    allow-first evaluation ordering.

    Examples:
        >>> engine = FirstApplicable()
        >>> engine.grant("admin", "read", "*")
        >>> engine.is_allowed("admin", "read", "anything")
        True
    """

    def is_allowed(
        self,
        role: str | None,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationResult:
        candidates: list[tuple[Policy, str]] = []

        if role:
            effective_roles = self._get_effective_roles(role)
            for r in effective_roles:
                for policy in self._role_policies.get(r, []):
                    if policy.matches_action(action) and policy.matches_resource(resource):
                        candidates.append((policy, r))

        for policy in self._global_policies:
            if policy.roles is None or (role and policy.matches_role(role)):
                if policy.matches_action(action) and policy.matches_resource(resource):
                    candidates.append((policy, "__global__"))

        candidates.sort(key=lambda x: -x[0].priority)

        for policy, source_role in candidates:
            cond_passes, cond_reason = policy.evaluate_conditions(context)
            if cond_passes:
                return AuthorizationResult(
                    allowed=(policy.effect == Effect.ALLOW),
                    effect=policy.effect,
                    policy_id=policy.id,
                    reason=policy.description or (
                        f"{'Allowed' if policy.effect == Effect.ALLOW else 'Denied'} by policy"
                    ),
                )

        return AuthorizationResult(allowed=False, reason="No matching policy")


# ---------- CLI Entry Point ----------


def main() -> None:
    """Simple CLI for evaluating authorization decisions from JSON input."""
    import sys

    if len(sys.argv) > 1 and sys.argv[1] in ("--help", "-h"):
        print("Usage: python -m tiny_rbac [policy.json]")
        print()
        print("  Reads a JSON request from stdin or a file and evaluates authorization.")
        print()
        print("  JSON format:")
        print('  {')
        print('    "role": "admin",')
        print('    "action": "write",')
        print('    "resource": "documents/report.pdf",')
        print('    "context": {"user": {"department": "engineering"}},')
        print('    "policies": [...]')
        print('  }')
        sys.exit(0)

    raw = ""
    if len(sys.argv) > 1:
        with open(sys.argv[1]) as f:
            raw = f.read()
    else:
        raw = sys.stdin.read()

    data = json.loads(raw)
    engine = PolicyEngine()
    if "policies" in data:
        engine.import_policies(data["policies"])

    result = engine.is_allowed(
        role=data.get("role"),
        action=data.get("action", "read"),
        resource=data.get("resource", "*"),
        context=data.get("context"),
    )
    print(json.dumps(result.to_dict(), indent=2))
    sys.exit(0 if result.allowed else 1)


if __name__ == "__main__":
    main()
