"""Validator module for capability manifests."""

import re
from dataclasses import dataclass, field
from typing import Set


class ValidationError(Exception):
    """Exception raised for validation errors."""

    pass


DANGEROUS_CAPABILITIES: Set[str] = {"shell_exec", "modify_system"}


SEMVER_PATTERN = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


@dataclass
class ValidationResult:
    """Result of manifest validation."""

    is_valid: bool
    errors: dict = field(default_factory=dict)


def validate_manifest(manifest: dict) -> ValidationResult:
    """Validate a capability manifest.

    Args:
        manifest: The manifest dictionary to validate.

    Returns:
        ValidationResult with is_valid True if manifest passes all checks.
    """
    errors: dict = {}

    if not _validate_required_fields(manifest, errors):
        return ValidationResult(is_valid=False, errors=errors)

    _validate_field_types(manifest, errors)
    _validate_semver(manifest, errors)
    _validate_permissions(manifest, errors)
    _validate_capabilities(manifest, errors)

    return ValidationResult(is_valid=len(errors) == 0, errors=errors)


def _validate_required_fields(manifest: dict, errors: dict) -> bool:
    """Validate all required fields are present."""
    required_fields = ["name", "version", "capabilities", "permissions", "security_policy"]
    all_present = True

    for field_name in required_fields:
        if field_name not in manifest:
            errors[field_name] = f"Missing required field: {field_name}"
            all_present = False

    return all_present


def _validate_field_types(manifest: dict, errors: dict) -> None:
    """Validate field types."""
    if "name" in manifest and not isinstance(manifest["name"], str):
        errors["name"] = "name must be a string"

    if "version" in manifest and not isinstance(manifest["version"], str):
        errors["version"] = "version must be a string"

    if "capabilities" in manifest and not isinstance(manifest["capabilities"], list):
        errors["capabilities"] = "capabilities must be a list"

    if "permissions" in manifest and not isinstance(manifest["permissions"], list):
        errors["permissions"] = "permissions must be a list"

    if "security_policy" in manifest and not isinstance(manifest["security_policy"], dict):
        errors["security_policy"] = "security_policy must be an object"


def _validate_semver(manifest: dict, errors: dict) -> None:
    """Validate version is valid semver."""
    version = manifest.get("version")
    if version and isinstance(version, str) and not SEMVER_PATTERN.match(version):
        errors["version"] = f"Invalid semver: {version}"


def _validate_permissions(manifest: dict, errors: dict) -> None:
    """Validate permissions don't have wildcards."""
    permissions = manifest.get("permissions", [])

    for perm in permissions:
        if "*" in perm:
            errors["permissions"] = f"Overly broad permission: {perm} (wildcard not allowed)"
            return


def _validate_capabilities(manifest: dict, errors: dict) -> None:
    """Validate no dangerous capabilities."""
    capabilities = manifest.get("capabilities", [])

    dangerous = [cap for cap in capabilities if cap in DANGEROUS_CAPABILITIES]
    if dangerous:
        errors["capabilities"] = f"Dangerous capabilities not allowed: {dangerous}"
