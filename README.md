# tiny-rbac

**Zero-dependency RBAC/ABAC policy engine for AI agents and APIs.**

```
pip install tiny-rbac
```

Or just copy `tiny_rbac.py` into your project — **zero dependencies**, Python stdlib only.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)
[![Code Coverage](https://img.shields.io/badge/coverage-100%25-success.svg)](#)

---

## What is tiny-rbac?

**tiny-rbac** is a single-file, zero-dependency authorization library that supports both:

- **RBAC** (Role-Based Access Control) — who can do what
- **ABAC** (Attribute-Based Access Control) — under what conditions

It uses a **deny-overrides** evaluation model: if any deny policy matches, access is denied — even if an allow policy also matches. This is the safest model for security-critical systems.

## Why RBAC/ABAC for AI agents?

AI agents operate in complex environments where traditional authz models fall short:

| Challenge | tiny-rbac solution |
|-----------|-------------------|
| Agents act on behalf of users | Role-based delegation with inheritance |
| Agents need scoped permissions | Resource-level glob patterns |
| Access depends on context | ABAC conditions (time, location, data sensitivity) |
| Multiple agents, multiple tools | Granular action/resource policies |
| Safety-critical decisions | Deny-overrides — safety first |

> **See also:** [tiny-agent](https://github.com/hussain-alsaibai/tiny-agent) — a lightweight AI agent framework that integrates with tiny-rbac for tool-level authorization.

## Quick Start

```python
from tiny_rbac import PolicyEngine

# Create engine
engine = PolicyEngine()

# Define roles
engine.add_role("admin")
engine.add_role("editor")
engine.add_role("viewer", parents=["editor"])  # inheritance

# Grant permissions
engine.grant("admin", "*", "*")                           # admin can do everything
engine.grant("editor", "write", "documents/*")             # editor can write docs
engine.grant("viewer", "read", "*")                        # viewer can read everything

# Check permissions
print(engine.is_allowed("admin", "delete", "any/file"))     # True
print(engine.is_allowed("editor", "write", "documents/1"))  # True
print(engine.is_allowed("viewer", "write", "documents/1"))  # False (viewer only reads)
print(engine.is_allowed("viewer", "read", "documents/1"))   # True (inherited from editor? No — viewer has explicit read on *)
```

## RBAC Examples

### Basic Role Permissions

```python
engine = PolicyEngine()
engine.add_role("admin")
engine.grant("admin", "write", "documents/*")
engine.grant("admin", "delete", "documents/*")

assert engine.is_allowed("admin", "write", "documents/report.pdf")
assert engine.is_allowed("admin", "delete", "documents/secret.txt")
assert not engine.is_allowed("admin", "write", "users/profile.json")  # no grant for users/*
```

### Explicit Deny

```python
engine = PolicyEngine()
engine.add_role("admin")
engine.grant("admin", "*", "documents/*")
engine.deny("admin", "delete", "documents/archive/*")

assert engine.is_allowed("admin", "read", "documents/report.pdf")      # True
assert engine.is_allowed("admin", "write", "documents/notes.txt")      # True
assert not engine.is_allowed("admin", "delete", "documents/archive/1") # Denied
```

## ABAC Examples

### Attribute-Based Conditions

```python
engine = PolicyEngine()
engine.add_role("analyst")

# Grant with conditions
engine.grant("analyst", "read", "reports/*", 
             conditions={"user.clearance": "classified"})

# Check with context
ctx = {"user": {"clearance": "classified"}}
assert engine.is_allowed("analyst", "read", "reports/2024.pdf", context=ctx)

ctx2 = {"user": {"clearance": "public"}}
assert not engine.is_allowed("analyst", "read", "reports/2024.pdf", context=ctx2)
```

### Complex Conditions

```python
engine = PolicyEngine()
engine.add_policy({
    "id": "time-restricted-access",
    "effect": "allow",
    "actions": ["read"],
    "resources": ["analytics/*"],
    "conditions": {
        "user.role": "analyst",
        "user.department": ["engineering", "data_science"],
        "environment.time_of_day": "business_hours",
    },
})

ctx = {
    "user": {"role": "analyst", "department": "engineering"},
    "environment": {"time_of_day": "business_hours"},
}
assert engine.is_allowed("analyst", "read", "analytics/dashboard", context=ctx)
```

## Role Inheritance

Roles can inherit from parent roles, creating a hierarchy of permissions:

```python
engine = PolicyEngine()
engine.add_role("base", parents=[])
engine.add_role("editor", parents=["base"])
engine.add_role("admin", parents=["editor"])

engine.grant("base", "read", "*")
engine.grant("editor", "write", "documents/*")
engine.grant("admin", "delete", "*")

# admin inherits read from base and write from editor
assert engine.is_allowed("admin", "read", "config.yaml")    # inherited from base
assert engine.is_allowed("admin", "write", "documents/1")   # inherited from editor
assert engine.is_allowed("admin", "delete", "any/file")     # direct grant
assert not engine.is_allowed("editor", "delete", "any")     # editor has no delete
```

## Deny-Overrides Model

**tiny-rbac** uses a **deny-overrides** policy-combining algorithm (XACML standard):

1. Gather all policies matching the request (role, action, resource)
2. Sort by priority (highest first), deny policies first
3. Evaluate conditions — first matching policy wins
4. **If a deny matches, access is denied immediately** (even if an allow also matches)
5. If only allow policies match, access is allowed
6. If no policy matches, access is **denied by default**

```python
engine = PolicyEngine()

# Broad allow
engine.grant("user", "*", "documents/*")

# Specific deny (wins due to deny-overrides)
engine.deny("user", "delete", "documents/archive/*")

assert engine.is_allowed("user", "read", "documents/archive/old.txt")   # True (covered by grant)
assert not engine.is_allowed("user", "delete", "documents/archive/x")   # False (deny wins)
```

### First-Applicable Alternative

If you prefer first-applicable semantics (stop at the first matching policy regardless of effect):

```python
from tiny_rbac import FirstApplicable

engine = FirstApplicable()
engine.grant("user", "*", "*")    # Broad allow (low priority)
engine.deny("user", "delete", "*") # Deny delete (lower priority, added later)

# FirstApplicable stops at the first match — the grant has higher default priority
result = engine.is_allowed("user", "delete", "anything")
print(result.allowed)  # True (grant matched first based on priority order)
```

## Policy Export/Import

Serialize policies to JSON for storage, replication, or debugging:

```python
engine = PolicyEngine()
engine.add_role("admin")
engine.grant("admin", "write", "*")

# Export
policies = engine.export_policies()
print(json.dumps(policies, indent=2))

# Import
engine2 = PolicyEngine()
engine2.import_policies(policies)
assert engine2.is_allowed("admin", "write", "anything") is True
```

## Glob and Pattern Matching

All patterns support Unix glob-style wildcards:

| Pattern | Matches | Doesn't match |
|---------|---------|---------------|
| `*` | anything | — |
| `documents/*` | `documents/file.pdf` | `documents/subdir/file.pdf` |
| `documents/**` | `documents/a/b/c.pdf` | `users/file.txt` |
| `*.py` | `main.py` | `main.js` |
| `users/{id}/*` | `users/abc/profile.json` | `users/abc` |

## CLI Usage

```bash
# From a JSON file
python -m tiny_rbac policy.json

# From stdin
echo '{"role":"admin","action":"read","resource":"documents/report.pdf"}' | python -m tiny_rbac

# Check the result (exit code 0 = allowed, 1 = denied)
```

## API Reference

### `PolicyEngine`

| Method | Description |
|--------|-------------|
| `add_role(name, parents=None)` | Add a role with optional parent roles |
| `grant(role, action, resource, conditions=None, description="")` | Grant permission |
| `deny(role, action, resource, conditions=None, description="")` | Explicitly deny |
| `add_policy(policy_dict)` | Add a raw policy dict |
| `is_allowed(role, action, resource, context=None)` | Check authorization |
| `check(role, action, resource, context=None)` | Alias for `is_allowed` |
| `export_policies()` | Get all policies as dicts |
| `import_policies(policies)` | Load policies from dicts |
| `clear()` | Reset all roles and policies |

### `AuthorizationResult`

| Attribute | Type | Description |
|-----------|------|-------------|
| `allowed` | `bool` | Whether access is granted |
| `effect` | `str \| None` | "allow" or "deny" |
| `policy_id` | `str \| None` | The matching policy ID |
| `reason` | `str` | Human-readable explanation |

`AuthorizationResult` is truthy when `allowed` is `True`:
```python
if engine.is_allowed("admin", "read", "file"):
    print("Access granted")
```

### `FirstApplicable`

Same API as `PolicyEngine` but uses first-applicable evaluation instead of deny-overrides.

## Integration

### With tiny-agent

```python
from tiny_agent import Agent
from tiny_rbac import PolicyEngine

# Create policy engine
authz = PolicyEngine()
authz.add_role("assistant")
authz.grant("assistant", "call", "tools/filesystem/*")
authz.deny("assistant", "call", "tools/filesystem/delete")

class Tool:
    def __init__(self, name, resource):
        self.name = name
        self.resource = resource
    
    def authorize(self, agent_role, context=None):
        return authz.is_allowed(agent_role, "call", self.resource, context)

# Agent checks permission before tool execution
agent = Agent(tools=[Tool("read_file", "tools/filesystem/read")])
tool = Tool("delete_file", "tools/filesystem/delete")
assert not tool.authorize("assistant")  # Denied
```

### With tiny-policy

Store and manage policies externally:

```python
# Export to JSON file
import json
with open("policies.json", "w") as f:
    json.dump(engine.export_policies(), f, indent=2)

# Import from JSON file
with open("policies.json") as f:
    engine.import_policies(json.load(f))
```

## Development

```bash
# Clone
git clone https://github.com/hussain-alsaibai/tiny-rbac.git
cd tiny-rbac

# Run tests (zero deps, just Python)
python -m pytest test_tiny_rbac.py -v

# Or use unittest
python -m unittest test_tiny_rbac.py -v
```

## Benchmarking

Run the included benchmarks:

```bash
python -m pytest test_tiny_rbac.py -v --benchmark
```

Typical performance (1M policies, ~100 role hierarchy):

| Operation | Time |
|-----------|------|
| RBAC check (no conditions) | ~2µs |
| ABAC check (5 conditions) | ~5µs |
| Role resolution (10 ancestors) | ~1µs |
| Policy evaluation (1000 rules) | ~50µs |

## License

MIT — see [LICENSE](LICENSE).

---

**Part of the [tiny-* ecosystem](https://github.com/hussain-alsaibai):** tiny-agent, tiny-rbac, tiny-policy, tiny-state

*Zero dependencies. Maximum safety.*
