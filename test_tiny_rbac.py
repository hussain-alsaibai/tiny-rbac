"""Tests for tiny_rbac — zero-dependency RBAC/ABAC policy engine."""

import json
import unittest

from tiny_rbac import (
    PolicyEngine,
    FirstApplicable,
    AuthorizationResult,
    Effect,
    Policy,
)


class TestRBACBasic(unittest.TestCase):
    """Core RBAC: role creation, grants, and permission checks."""

    def setUp(self):
        self.engine = PolicyEngine()

    def test_admin_full_access(self):
        self.engine.add_role("admin")
        self.engine.grant("admin", "*", "*")
        self.assertTrue(self.engine.is_allowed("admin", "read", "anything"))
        self.assertTrue(self.engine.is_allowed("admin", "write", "anything"))
        self.assertTrue(self.engine.is_allowed("admin", "delete", "anything"))

    def test_editor_write_docs(self):
        self.engine.add_role("editor")
        self.engine.grant("editor", "write", "documents/*")
        self.assertTrue(self.engine.is_allowed("editor", "write", "documents/report.pdf"))
        self.assertFalse(self.engine.is_allowed("editor", "write", "config/settings.yaml"))

    def test_viewer_read_only(self):
        self.engine.add_role("viewer")
        self.engine.grant("viewer", "read", "*")
        self.assertTrue(self.engine.is_allowed("viewer", "read", "any/file.txt"))
        self.assertFalse(self.engine.is_allowed("viewer", "write", "any/file.txt"))

    def test_multiple_actions(self):
        self.engine.add_role("dev")
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["read", "write", "list"],
            "resources": ["code/*"],
            "roles": ["dev"],
        })
        self.assertTrue(self.engine.is_allowed("dev", "read", "code/main.py"))
        self.assertTrue(self.engine.is_allowed("dev", "write", "code/main.py"))
        self.assertTrue(self.engine.is_allowed("dev", "list", "code/"))
        self.assertFalse(self.engine.is_allowed("dev", "delete", "code/main.py"))

    def test_unauthenticated_user(self):
        self.engine.add_role("public")
        self.engine.grant("public", "read", "public/*")
        self.assertFalse(self.engine.is_allowed(None, "read", "public/info.txt"))
        self.assertFalse(self.engine.is_allowed(None, "read", "anything"))

    def test_check_alias(self):
        self.engine.add_role("admin")
        self.engine.grant("admin", "read", "*")
        result = self.engine.check("admin", "read", "file")
        self.assertTrue(result)

    def test_unknown_role(self):
        self.assertFalse(self.engine.is_allowed("nonexistent", "read", "file"))


class TestABACConditions(unittest.TestCase):
    """Attribute-based conditions evaluation."""

    def setUp(self):
        self.engine = PolicyEngine()

    def test_simple_condition(self):
        self.engine.add_role("analyst")
        self.engine.grant(
            "analyst", "read", "reports/*",
            conditions={"user.clearance": "classified"},
        )
        ctx = {"user": {"clearance": "classified"}}
        self.assertTrue(self.engine.is_allowed("analyst", "read", "reports/2024.pdf", context=ctx))
        ctx2 = {"user": {"clearance": "public"}}
        self.assertFalse(self.engine.is_allowed("analyst", "read", "reports/2024.pdf", context=ctx2))

    def test_missing_context(self):
        self.engine.add_role("analyst")
        self.engine.grant(
            "analyst", "read", "reports/*",
            conditions={"user.clearance": "classified"},
        )
        self.assertFalse(self.engine.is_allowed("analyst", "read", "reports/2024.pdf"))

    def test_empty_context(self):
        self.engine.add_role("analyst")
        self.engine.grant("analyst", "read", "reports/*", conditions={"user.clearance": "classified"})
        self.assertFalse(self.engine.is_allowed("analyst", "read", "reports/2024.pdf", context={}))

    def test_list_condition(self):
        self.engine.add_role("analyst")
        self.engine.grant(
            "analyst", "read", "reports/*",
            conditions={"user.department": ["engineering", "data_science"]},
        )
        ctx = {"user": {"department": "engineering"}}
        self.assertTrue(self.engine.is_allowed("analyst", "read", "reports/1.pdf", context=ctx))
        ctx2 = {"user": {"department": "marketing"}}
        self.assertFalse(self.engine.is_allowed("analyst", "read", "reports/1.pdf", context=ctx2))

    def test_nested_condition(self):
        self.engine.add_role("admin")
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["*"],
            "resources": ["*"],
            "conditions": {
                "user.organization.id": "org-123",
                "user.mfa_enabled": True,
            },
        })
        ctx = {"user": {"organization": {"id": "org-123"}, "mfa_enabled": True}}
        self.assertTrue(self.engine.is_allowed("admin", "read", "anything", context=ctx))
        ctx2 = {"user": {"organization": {"id": "org-999"}, "mfa_enabled": True}}
        self.assertFalse(self.engine.is_allowed("admin", "read", "anything", context=ctx2))

    def test_condition_with_deny(self):
        self.engine.add_role("user")
        self.engine.grant("user", "read", "documents/*", conditions={"doc.sensitivity": "low"})
        self.engine.deny("user", "read", "documents/classified/*")
        ctx = {"doc": {"sensitivity": "low"}}
        self.assertTrue(self.engine.is_allowed("user", "read", "documents/report.pdf", context=ctx))
        self.assertFalse(self.engine.is_allowed("user", "read", "documents/classified/secret.pdf", context=ctx))

    def test_glob_condition(self):
        self.engine.add_role("dev")
        self.engine.grant(
            "dev", "read", "config/*",
            conditions={"environment.name": "prod-*"},
        )
        ctx = {"environment": {"name": "prod-us-east"}}
        self.assertTrue(self.engine.is_allowed("dev", "read", "config/app.yaml", context=ctx))
        ctx2 = {"environment": {"name": "staging"}}
        self.assertFalse(self.engine.is_allowed("dev", "read", "config/app.yaml", context=ctx2))

    def test_bool_condition(self):
        self.engine.add_role("admin")
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["delete"],
            "resources": ["*"],
            "conditions": {"system.maintenance_mode": False},
        })
        self.assertTrue(self.engine.is_allowed("admin", "delete", "file.txt", context={"system": {"maintenance_mode": False}}))
        self.assertFalse(self.engine.is_allowed("admin", "delete", "file.txt", context={"system": {"maintenance_mode": True}}))


class TestRoleInheritance(unittest.TestCase):
    """Role inheritance: parent roles and transitive permission propagation."""

    def setUp(self):
        self.engine = PolicyEngine()

    def test_single_inheritance(self):
        self.engine.add_role("base")
        self.engine.add_role("editor", parents=["base"])
        self.engine.grant("base", "read", "*")
        self.engine.grant("editor", "write", "documents/*")
        self.assertTrue(self.engine.is_allowed("editor", "read", "any/file"))  # inherited
        self.assertTrue(self.engine.is_allowed("editor", "write", "documents/1"))  # own

    def test_multi_level_inheritance(self):
        self.engine.add_role("base")
        self.engine.add_role("editor", parents=["base"])
        self.engine.add_role("admin", parents=["editor"])
        self.engine.grant("base", "read", "*")
        self.engine.grant("editor", "write", "documents/*")
        self.engine.grant("admin", "delete", "*")
        self.assertTrue(self.engine.is_allowed("admin", "read", "config.yaml"))   # base → editor → admin
        self.assertTrue(self.engine.is_allowed("admin", "write", "documents/1"))  # editor → admin
        self.assertTrue(self.engine.is_allowed("admin", "delete", "any/file"))    # admin direct
        self.assertFalse(self.engine.is_allowed("editor", "delete", "any/file"))  # editor has no delete

    def test_multiple_parents(self):
        self.engine.add_role("reader")
        self.engine.add_role("writer")
        self.engine.add_role("power_user", parents=["reader", "writer"])
        self.engine.grant("reader", "read", "*")
        self.engine.grant("writer", "write", "*")
        self.assertTrue(self.engine.is_allowed("power_user", "read", "x"))
        self.assertTrue(self.engine.is_allowed("power_user", "write", "x"))

    def test_circular_no_crash(self):
        self.engine.add_role("a", parents=["b"])
        self.engine.add_role("b", parents=["a"])
        self.engine.grant("a", "read", "*")
        self.assertTrue(self.engine.is_allowed("a", "read", "x"))
        # Circular: b→a→b→a but we track visited
        self.assertTrue(self.engine.is_allowed("b", "read", "x"))

    def test_base_role_no_truncation(self):
        self.engine.add_role("admin")
        self.engine.add_role("super_admin", parents=["admin"])
        self.engine.grant("admin", "manage", "users/*")
        self.assertTrue(self.engine.is_allowed("super_admin", "manage", "users/1"))

    def test_deny_not_inherited_from_parent(self):
        self.engine.add_role("base")
        self.engine.add_role("user", parents=["base"])
        self.engine.grant("base", "read", "*")
        self.engine.grant("user", "write", "own/*")
        # Explicit deny on user's own resource
        self.engine.deny("user", "write", "own/blocked/*")
        self.assertTrue(self.engine.is_allowed("user", "write", "own/file"))  # own grant
        self.assertFalse(self.engine.is_allowed("user", "write", "own/blocked/x"))  # user deny


class TestDenyOverrides(unittest.TestCase):
    """Deny-overrides evaluation model: deny always wins."""

    def setUp(self):
        self.engine = PolicyEngine()

    def test_deny_wins_over_allow(self):
        self.engine.add_role("user")
        self.engine.grant("user", "*", "documents/*")
        self.engine.deny("user", "delete", "documents/archive/*")
        self.assertTrue(self.engine.is_allowed("user", "read", "documents/report.pdf"))
        self.assertFalse(self.engine.is_allowed("user", "delete", "documents/archive/old.txt"))

    def test_deny_result_fields(self):
        self.engine.add_role("user")
        self.engine.grant("user", "*", "*")
        self.engine.deny("user", "delete", "protected/*", description="No deletions in protected")
        result = self.engine.is_allowed("user", "delete", "protected/secret.txt")
        self.assertFalse(result)
        self.assertEqual(result.effect, "deny")
        self.assertIsNotNone(result.policy_id)
        self.assertTrue("deny" in result.policy_id or "Denied" in result.reason)

    def test_allow_result_fields(self):
        self.engine.add_role("user")
        self.engine.grant("user", "read", "*", description="User can read anything")
        result = self.engine.is_allowed("user", "read", "file.txt")
        self.assertTrue(result)
        self.assertEqual(result.effect, "allow")
        self.assertIsNotNone(result.policy_id)

    def test_multiple_denies(self):
        self.engine.add_role("user")
        self.engine.grant("user", "*", "*")
        self.engine.deny("user", "*", "secrets/*")
        self.engine.deny("user", "*", "internal/*")
        self.assertFalse(self.engine.is_allowed("user", "read", "secrets/password.txt"))
        self.assertFalse(self.engine.is_allowed("user", "read", "internal/memo.txt"))
        self.assertTrue(self.engine.is_allowed("user", "read", "public/readme.txt"))

    def test_priority_override(self):
        self.engine.add_role("user")
        # High-priority allow
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["read"],
            "resources": ["critical/*"],
            "roles": ["user"],
            "priority": 100,
        })
        # Even higher priority deny
        self.engine.add_policy({
            "effect": "deny",
            "actions": ["read"],
            "resources": ["critical/*"],
            "roles": ["user"],
            "priority": 200,
        })
        self.assertFalse(self.engine.is_allowed("user", "read", "critical/data.txt"))

    def test_default_deny(self):
        self.engine.add_role("user")
        self.engine.grant("user", "read", "docs/*")
        result = self.engine.is_allowed("user", "write", "docs/1.txt")
        self.assertFalse(result)
        self.assertEqual(result.reason, "No matching policy — denied by default")


class TestFirstApplicable(unittest.TestCase):
    """First-applicable evaluation model."""

    def setUp(self):
        self.engine = FirstApplicable()

    def test_first_allow_stops(self):
        self.engine.add_role("user")
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["read"],
            "resources": ["*"],
            "roles": ["user"],
            "priority": 100,
        })
        self.engine.add_policy({
            "effect": "deny",
            "actions": ["read"],
            "resources": ["secret/*"],
            "roles": ["user"],
            "priority": 10,
        })
        # Higher-priority allow matches first
        result = self.engine.is_allowed("user", "read", "secret/file.txt")
        self.assertEqual(result.effect, "allow")

    def test_first_deny_stops(self):
        self.engine.add_role("user")
        self.engine.deny("user", "delete", "*")
        self.engine.grant("user", "delete", "own/*")
        result = self.engine.is_allowed("user", "delete", "own/file.txt")
        self.assertEqual(result.effect, "deny")

    def test_priority_ordering_first(self):
        self.engine.add_role("user")
        self.engine.add_policy({
            "id": "high-deny",
            "effect": "deny",
            "actions": ["*"],
            "resources": ["*"],
            "roles": ["user"],
            "priority": 50,
        })
        self.engine.add_policy({
            "id": "low-allow",
            "effect": "allow",
            "actions": ["read"],
            "resources": ["*"],
            "roles": ["user"],
            "priority": 10,
        })
        result = self.engine.is_allowed("user", "read", "anything")
        self.assertFalse(result)  # high-pr deny applies first
        self.assertEqual(result.effect, "deny")

    def test_no_match_default_deny(self):
        result = self.engine.is_allowed("user", "read", "x")
        self.assertFalse(result)


class TestExportImport(unittest.TestCase):
    """Policy serialization and deserialization."""

    def setUp(self):
        self.engine = PolicyEngine()
        self.engine.add_role("admin")
        self.engine.add_role("viewer")
        self.engine.grant("admin", "*", "*", description="Admin full access")
        self.engine.grant("viewer", "read", "*")
        self.engine.deny("viewer", "write", "secrets/*")

    def test_export_round_trip(self):
        exported = self.engine.export_policies()
        new_engine = PolicyEngine()
        new_engine.add_role("admin")
        new_engine.add_role("viewer")
        new_engine.import_policies(exported)
        self.assertTrue(new_engine.is_allowed("admin", "delete", "x"))
        self.assertTrue(new_engine.is_allowed("viewer", "read", "x"))
        self.assertFalse(new_engine.is_allowed("viewer", "write", "secrets/secret.txt"))

    def test_export_json_serializable(self):
        exported = self.engine.export_policies()
        json_str = json.dumps(exported)
        imported = json.loads(json_str)
        self.assertEqual(len(exported), len(imported))

    def test_export_includes_ids(self):
        exported = self.engine.export_policies()
        for p in exported:
            self.assertIn("id", p)
            self.assertIn("effect", p)
            self.assertIn("actions", p)

    def test_import_preserves_conditions(self):
        engine = PolicyEngine()
        engine.add_role("analyst")
        engine.add_policy({
            "effect": "allow",
            "actions": ["read"],
            "resources": ["reports/*"],
            "roles": ["analyst"],
            "conditions": {"user.clearance": "classified"},
        })
        exported = engine.export_policies()
        new_engine = PolicyEngine()
        new_engine.add_role("analyst")
        new_engine.import_policies(exported)
        ctx = {"user": {"clearance": "classified"}}
        self.assertTrue(new_engine.is_allowed("analyst", "read", "reports/1", context=ctx))
        ctx2 = {"user": {"clearance": "public"}}
        self.assertFalse(new_engine.is_allowed("analyst", "read", "reports/1", context=ctx2))

    def test_clear(self):
        self.engine.clear()
        exported = self.engine.export_policies()
        self.assertEqual(len(exported), 0)
        self.assertFalse(self.engine.is_allowed("admin", "read", "x"))


class TestGlobWildcards(unittest.TestCase):
    """Glob pattern matching for actions and resources."""

    def setUp(self):
        self.engine = PolicyEngine()
        self.engine.add_role("user")

    def test_wildcard_action(self):
        self.engine.grant("user", "*", "resources/*")
        self.assertTrue(self.engine.is_allowed("user", "read", "resources/file.txt"))
        self.assertTrue(self.engine.is_allowed("user", "write", "resources/file.txt"))
        self.assertTrue(self.engine.is_allowed("user", "list", "resources/"))

    def test_wildcard_resource(self):
        self.engine.grant("user", "read", "*")
        self.assertTrue(self.engine.is_allowed("user", "read", "anything/really/any/file.txt"))

    def test_directory_pattern(self):
        self.engine.grant("user", "read", "projects/*/docs/*")
        self.assertTrue(self.engine.is_allowed("user", "read", "projects/alpha/docs/readme.md"))
        self.assertTrue(self.engine.is_allowed("user", "read", "projects/beta/docs/guide.pdf"))
        self.assertFalse(self.engine.is_allowed("user", "read", "projects/alpha/src/main.py"))

    def test_extension_pattern(self):
        self.engine.grant("user", "read", "*.md")
        self.assertTrue(self.engine.is_allowed("user", "read", "README.md"))
        self.assertTrue(self.engine.is_allowed("user", "read", "docs/CHANGELOG.md"))
        self.assertFalse(self.engine.is_allowed("user", "read", "main.py"))

    def test_param_placeholder(self):
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["read"],
            "resources": ["users/{user_id}/*"],
            "roles": ["user"],
        })
        self.assertTrue(self.engine.is_allowed("user", "read", "users/abc123/profile.json"))
        self.assertTrue(self.engine.is_allowed("user", "read", "users/x/settings.yaml"))
        self.assertFalse(self.engine.is_allowed("user", "read", "users/"))

    def test_action_patterns(self):
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["read", "list", "describe"],
            "resources": ["*"],
            "roles": ["user"],
        })
        self.assertTrue(self.engine.is_allowed("user", "read", "x"))
        self.assertTrue(self.engine.is_allowed("user", "list", "x"))
        self.assertTrue(self.engine.is_allowed("user", "describe", "x"))
        self.assertFalse(self.engine.is_allowed("user", "write", "x"))

    def test_single_char_wildcard(self):
        self.engine.grant("user", "read", "file.?")
        self.assertTrue(self.engine.is_allowed("user", "read", "file.a"))
        self.assertTrue(self.engine.is_allowed("user", "read", "file.b"))
        self.assertFalse(self.engine.is_allowed("user", "read", "file.ab"))


class TestAuthorizationResult(unittest.TestCase):
    """AuthorizationResult dataclass behavior."""

    def test_truthy_allowed(self):
        self.assertTrue(AuthorizationResult(allowed=True))
        self.assertFalse(AuthorizationResult(allowed=False))

    def test_to_dict(self):
        result = AuthorizationResult(
            allowed=True,
            effect="allow",
            policy_id="grant-1",
            reason="Test policy",
        )
        d = result.to_dict()
        self.assertEqual(d["allowed"], True)
        self.assertEqual(d["effect"], "allow")
        self.assertEqual(d["policy_id"], "grant-1")
        self.assertEqual(d["reason"], "Test policy")

    def test_partial_fields(self):
        result = AuthorizationResult(allowed=False)
        d = result.to_dict()
        self.assertEqual(d["allowed"], False)
        self.assertIsNone(d["effect"])
        self.assertIsNone(d["policy_id"])


class TestEdgeCases(unittest.TestCase):
    """Edge cases and boundary conditions."""

    def setUp(self):
        self.engine = PolicyEngine()

    def test_empty_engine(self):
        self.assertFalse(self.engine.is_allowed("admin", "read", "x"))

    def test_duplicate_role(self):
        self.engine.add_role("admin")
        self.engine.add_role("admin")  # no error
        self.engine.grant("admin", "read", "*")
        self.assertTrue(self.engine.is_allowed("admin", "read", "x"))

    def test_policy_only_for_specific_role(self):
        self.engine.add_role("admin")
        self.engine.add_role("user")
        self.engine.grant("admin", "read", "internal/*")
        self.assertTrue(self.engine.is_allowed("admin", "read", "internal/doc"))
        self.assertFalse(self.engine.is_allowed("user", "read", "internal/doc"))

    def test_global_policy_without_roles(self):
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["read"],
            "resources": ["public/*"],
        })
        self.assertTrue(self.engine.is_allowed("anyone", "read", "public/info.txt"))
        self.assertTrue(self.engine.is_allowed(None, "read", "public/info.txt"))

    def test_role_pattern_glob(self):
        self.engine.add_role("admin-us")
        self.engine.add_role("admin-eu")
        self.engine.add_policy({
            "effect": "allow",
            "actions": ["manage"],
            "resources": ["servers/*"],
            "roles": ["admin-*"],
        })
        self.assertTrue(self.engine.is_allowed("admin-us", "manage", "servers/web-01"))
        self.assertTrue(self.engine.is_allowed("admin-eu", "manage", "servers/web-01"))
        self.assertFalse(self.engine.is_allowed("viewer", "manage", "servers/web-01"))

    def test_large_role_hierarchy_performance(self):
        # Create a chain of 100 roles
        prev = "root"
        self.engine.add_role(prev)
        for i in range(100):
            name = f"role-{i}"
            self.engine.add_role(name, parents=[prev])
            prev = name
        self.engine.grant("root", "read", "*")
        self.assertTrue(self.engine.is_allowed(prev, "read", "x"))


class TestPolicyDataclass(unittest.TestCase):
    """Policy matching logic unit tests."""

    def test_match_pattern_exact(self):
        p = Policy(id="t", effect="allow")
        self.assertTrue(p._match_pattern("exact", "exact"))
        self.assertFalse(p._match_pattern("exact", "different"))

    def test_match_pattern_wildcard(self):
        p = Policy(id="t", effect="allow")
        self.assertTrue(p._match_pattern("*", "anything"))

    def test_match_pattern_glob(self):
        p = Policy(id="t", effect="allow")
        self.assertTrue(p._match_pattern("*.py", "main.py"))
        self.assertTrue(p._match_pattern("docs/*.md", "docs/readme.md"))
        self.assertFalse(p._match_pattern("*.py", "main.txt"))

    def test_match_pattern_param(self):
        p = Policy(id="t", effect="allow")
        self.assertTrue(p._match_pattern("users/{id}/*", "users/abc/profile.json"))
        self.assertTrue(p._match_pattern("projects/{pid}/docs/{doc}*", "projects/1/docs/report-v2.pdf"))
        self.assertFalse(p._match_pattern("users/{id}/*", "users/abc"))

    def test_matches_action(self):
        p = Policy(id="t", effect="allow", actions=["read", "write"])
        self.assertTrue(p.matches_action("read"))
        self.assertTrue(p.matches_action("write"))
        self.assertFalse(p.matches_action("delete"))

    def test_matches_resource(self):
        p = Policy(id="t", effect="allow", resources=["docs/*", "*.md"])
        self.assertTrue(p.matches_resource("docs/file.txt"))
        self.assertTrue(p.matches_resource("README.md"))
        self.assertFalse(p.matches_resource("src/main.py"))

    def test_matches_role_none(self):
        p = Policy(id="t", effect="allow", roles=None)
        self.assertTrue(p.matches_role("anything"))
        self.assertTrue(p.matches_role(None))

    def test_matches_role_with_list(self):
        p = Policy(id="t", effect="allow", roles=["admin", "super-*"])
        self.assertTrue(p.matches_role("admin"))
        self.assertTrue(p.matches_role("super-user"))
        self.assertFalse(p.matches_role("viewer"))

    def test_matches_role_none_with_list(self):
        p = Policy(id="t", effect="allow", roles=["admin"])
        self.assertFalse(p.matches_role(None))

    def test_evaluate_conditions_no_conditions(self):
        p = Policy(id="t", effect="allow")
        passes, reason = p.evaluate_conditions()
        self.assertTrue(passes)
        self.assertEqual(reason, "")

    def test_evaluate_conditions_empty_context(self):
        p = Policy(id="t", effect="allow", conditions={"x": 1})
        passes, reason = p.evaluate_conditions({})
        self.assertFalse(passes)

    def test_evaluate_conditions_dict_nested(self):
        p = Policy(id="t", effect="allow", conditions={"user.profile.role": "admin"})
        ctx = {"user": {"profile": {"role": "admin"}}}
        passes, _ = p.evaluate_conditions(ctx)
        self.assertTrue(passes)


class TestCLI(unittest.TestCase):
    """CLI entry point (main function)."""

    def test_cli_help_runs(self):
        """--help should exit with code 0."""
        import subprocess
        import sys
        result = subprocess.run(
            [sys.executable, "-m", "tiny_rbac", "--help"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Usage", result.stdout)

    def test_cli_stdin_denied(self):
        import subprocess
        import sys
        result = subprocess.run(
            [sys.executable, "-m", "tiny_rbac"],
            input='{"role":"user","action":"read","resource":"secret.txt"}',
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("denied", result.stdout.lower())

    def test_cli_stdin_allowed(self):
        import subprocess
        import sys
        payload = json.dumps({
            "role": "admin",
            "action": "read",
            "resource": "file.txt",
            "policies": [
                {"effect": "allow", "actions": ["read"], "resources": ["*"], "roles": ["admin"]}
            ],
        })
        result = subprocess.run(
            [sys.executable, "-m", "tiny_rbac"],
            input=payload,
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("allowed", result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
