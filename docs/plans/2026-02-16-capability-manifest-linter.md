# Capability Manifest Linter Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Implement a CLI tool to validate agent capability manifests with JSON/YAML parsing, required field validation, and security checks.

**Architecture:** Single package with CLI entry point. Uses Python's json/yaml libraries for parsing, regex for semver validation, and structured error reporting.

**Tech Stack:** Python 3.9+, standard library + pytest/ruff for testing/linting.

---

### Task 1: Core manifest parsing and validation

**Files:**
- Modify: `src/__init__.py`
- Create: `src/validator.py`
- Create: `tests/test_validator.py`

**Step 1: Write the failing test**

```python
# tests/test_validator.py
import pytest
from src.validator import validate_manifest, ValidationError

def test_validate_manifest_valid():
    manifest = {
        "name": "test-agent",
        "version": "1.0.0",
        "capabilities": ["read", "write"],
        "permissions": ["file:read"],
        "security_policy": {"allowed_actions": [], "denied_actions": []}
    }
    errors = validate_manifest(manifest)
    assert errors == []

def test_validate_manifest_missing_name():
    manifest = {
        "version": "1.0.0",
        "capabilities": ["read"],
        "permissions": [],
        "security_policy": {}
    }
    errors = validate_manifest(manifest)
    assert len(errors) > 0
    assert any("name" in e.lower() for e in errors)
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_validator.py::test_validate_manifest_valid -v`
Expected: FAIL with "ModuleNotFoundError: No module named 'src.validator'"

**Step 3: Write minimal implementation**

```python
# src/validator.py
from typing import Any

def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    errors = []
    if not manifest.get("name"):
        errors.append("Missing required field: name")
    if not manifest.get("version"):
        errors.append("Missing required field: version")
    if not manifest.get("capabilities"):
        errors.append("Missing required field: capabilities")
    if not manifest.get("permissions"):
        errors.append("Missing required field: permissions")
    if not manifest.get("security_policy"):
        errors.append("Missing required field: security_policy")
    return errors
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_validator.py -v`
Expected: PASS

**Step 5: Commit**

```bash
git add src/validator.py tests/test_validator.py
git commit -m "feat: add core manifest validation for required fields"
```

---

### Task 2: Add semantic version validation

**Files:**
- Modify: `src/validator.py`
- Modify: `tests/test_validator.py`

**Step 1: Write the failing test**

```python
def test_validate_manifest_invalid_version():
    manifest = {
        "name": "test-agent",
        "version": "not-semver",
        "capabilities": ["read"],
        "permissions": [],
        "security_policy": {}
    }
    errors = validate_manifest(manifest)
    assert any("version" in e.lower() and "semver" in e.lower() for e in errors)
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_validator.py::test_validate_manifest_invalid_version -v`
Expected: FAIL (test assertion fails - no semver error)

**Step 3: Write implementation**

```python
# Add to src/validator.py
import re

SEMVER_PATTERN = r'^\d+\.\d+\.\d+$'

def validate_version(version: str) -> list[str]:
    errors = []
    if not re.match(SEMVER_PATTERN, version):
        errors.append(f"Invalid version '{version}': must be semantic versioning format (e.g., 1.0.0)")
    return errors

def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    errors = []
    # ... existing code ...
    if manifest.get("version"):
        errors.extend(validate_version(manifest["version"]))
    return errors
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_validator.py::test_validate_manifest_invalid_version -v`
Expected: PASS

**Step 5: Commit**

```bash
git add src/validator.py tests/test_validator.py
git commit -m "feat: add semantic version validation"
```

---

### Task 3: Add security checks

**Files:**
- Modify: `src/validator.py`
- Modify: `tests/test_validator.py`

**Step 1: Write the failing test**

```python
def test_validate_manifest_wildcard_permission():
    manifest = {
        "name": "test-agent",
        "version": "1.0.0",
        "capabilities": ["read"],
        "permissions": ["*"],
        "security_policy": {}
    }
    errors = validate_manifest(manifest)
    assert any("wildcard" in e.lower() or "*" in e for e in errors)

def test_validate_manifest_dangerous_capability():
    manifest = {
        "name": "test-agent",
        "version": "1.0.0",
        "capabilities": ["shell_exec", "modify_system"],
        "permissions": [],
        "security_policy": {}
    }
    errors = validate_manifest(manifest)
    assert any("shell_exec" in e.lower() or "dangerous" in e.lower() for e in errors)
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_validator.py::test_validate_manifest_wildcard_permission -v`
Expected: FAIL

**Step 3: Write implementation**

```python
# Add to src/validator.py
DANGEROUS_CAPABILITIES = {"shell_exec", "modify_system", "exec", "run_shell"}

def validate_security(manifest: dict[str, Any]) -> list[str]:
    errors = []
    permissions = manifest.get("permissions", [])
    for perm in permissions:
        if perm == "*":
            errors.append("Security: Wildcard permission '*' is not allowed")
        if perm.endswith(":*"):
            errors.append(f"Security: Overly broad permission '{perm}' is not allowed")
    
    capabilities = manifest.get("capabilities", [])
    dangerous = set(capabilities) & DANGEROUS_CAPABILITIES
    for cap in dangerous:
        errors.append(f"Security: Dangerous capability '{cap}' is not allowed")
    
    return errors

def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    errors = []
    # ... existing code ...
    errors.extend(validate_security(manifest))
    return errors
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_validator.py -v`
Expected: PASS

**Step 5: Commit**

```bash
git add src/validator.py tests/test_validator.py
git commit -m "feat: add security checks for permissions and capabilities"
```

---

### Task 4: Add JSON/YAML file parsing

**Files:**
- Modify: `src/validator.py`
- Modify: `tests/test_validator.py`

**Step 1: Write the failing test**

```python
import json
import tempfile
import yaml

def test_parse_json_manifest():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump({"name": "test", "version": "1.0.0", "capabilities": [], "permissions": [], "security_policy": {}}, f)
        f.flush()
        manifest = parse_manifest_file(f.name)
        assert manifest["name"] == "test"

def test_parse_yaml_manifest():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump({"name": "test", "version": "1.0.0", "capabilities": [], "permissions": [], "security_policy": {}}, f)
        f.flush()
        manifest = parse_manifest_file(f.name)
        assert manifest["name"] == "test"
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_validator.py::test_parse_json_manifest -v`
Expected: FAIL with "parse_manifest_file not defined"

**Step 3: Write implementation**

```python
# Add to src/validator.py
import json
import yaml
from pathlib import Path

def parse_manifest_file(path: str) -> dict[str, Any]:
    path_obj = Path(path)
    content = path_obj.read_text()
    
    if path_obj.suffix in (".json",):
        return json.loads(content)
    elif path_obj.suffix in (".yaml", ".yml"):
        return yaml.safe_load(content)
    else:
        raise ValueError(f"Unsupported file format: {path_obj.suffix}")
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_validator.py::test_parse_json_manifest tests/test_validator.py::test_parse_yaml_manifest -v`
Expected: PASS

**Step 5: Commit**

```bash
git add src/validator.py tests/test_validator.py
git commit -m "feat: add JSON/YAML file parsing"
```

---

### Task 5: Implement CLI

**Files:**
- Modify: `src/cli.py`
- Modify: `tests/test_validator.py` (add CLI test)

**Step 1: Write the failing test**

```python
def test_cli_main(capsys):
    # Test with valid manifest
    import sys
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump({"name": "test", "version": "1.0.0", "capabilities": ["read"], "permissions": ["file:read"], "security_policy": {"allowed_actions": [], "denied_actions": []}}, f)
        f.flush()
        sys.argv = ["cli", f.name]
        from src import cli
        result = cli.main()
        assert result == 0
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_validator.py::test_cli_main -v`
Expected: FAIL

**Step 3: Write implementation**

```python
# src/cli.py
"""CLI interface."""
import sys
import argparse
from pathlib import Path
from src.validator import parse_manifest_file, validate_manifest

def main() -> int:
    parser = argparse.ArgumentParser(description="Validate capability manifests")
    parser.add_argument("file", help="Path to manifest file (JSON or YAML)")
    parser.add_argument("--exit-zero", action="store_true", help="Exit with 0 even on errors")
    args = parser.parse_args()
    
    try:
        manifest = parse_manifest_file(args.file)
    except Exception as e:
        print(f"Error parsing file: {e}")
        return 1
    
    errors = validate_manifest(manifest)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1 if not args.exit_zero else 0
    
    print(f"Manifest '{manifest.get('name')}' is valid")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_validator.py -v`
Expected: PASS

**Step 5: Commit**

```bash
git add src/cli.py tests/test_validator.py
git commit -m "feat: implement CLI for manifest validation"
```

---

### Task 6: Update README

**Files:**
- Modify: `README.md`

**Step 1: Write the failing test** (skip - documentation)

**Step 2: Update README with actual content**

```markdown
# Capability Manifest Linter

Validate agent capability definitions

## Features

- Parse JSON and YAML manifest files
- Validate required fields (name, version, capabilities, permissions, security_policy)
- Check semantic versioning format
- Security checks for overly broad permissions and dangerous capabilities

## Usage

```bash
pip install capability-manifest-linter
python -m src.cli manifest.json
python -m src.cli manifest.yaml
```

### Exit Codes

- 0: Manifest is valid
- 1: Manifest has errors or file could not be parsed

## Testing

```bash
pytest tests/ -v
```

## Security

- Uses synthetic/test data only
- No real credentials or production systems

## License

MIT
```

**Step 3: Commit**

```bash
git add README.md
git commit -m "docs: update README with usage instructions"
```

---

### Task 7: Run full test suite and lint

**Step 1: Run pytest with coverage**

Run: `pytest tests/ -v --tb=short`
Expected: All tests pass

**Step 2: Run ruff**

Run: `ruff check src/`
Expected: No errors

**Step 3: Final commit if changes needed**

---

## Execution Choice

**Plan complete and saved to `docs/plans/2026-02-16-capability-manifest-linter.md`. Two execution options:**

**1. Subagent-Driven (this session)** - I dispatch fresh subagent per task, review between tasks, fast iteration

**2. Parallel Session (separate)** - Open new session with executing-plans, batch execution with checkpoints

**Which approach?**
