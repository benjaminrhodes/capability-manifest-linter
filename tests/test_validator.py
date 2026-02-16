"""Tests for validator module."""

from src.validator import validate_manifest


class TestManifestSchema:
    """Tests for manifest schema validation."""

    def test_valid_manifest(self):
        """Valid manifest passes validation."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read", "write"],
            "permissions": ["file:read", "network:fetch"],
            "security_policy": {"allow": True},
        }
        result = validate_manifest(manifest)
        assert result.is_valid

    def test_missing_required_field_name(self):
        """Manifest missing name fails."""
        manifest = {
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "name" in result.errors

    def test_missing_required_field_version(self):
        """Manifest missing version fails."""
        manifest = {
            "name": "test-agent",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "version" in result.errors

    def test_missing_required_field_capabilities(self):
        """Manifest missing capabilities fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "capabilities" in result.errors

    def test_missing_required_field_permissions(self):
        """Manifest missing permissions fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "permissions" in result.errors

    def test_missing_required_field_security_policy(self):
        """Manifest missing security_policy fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["file:read"],
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "security_policy" in result.errors


class TestSemverValidation:
    """Tests for semver validation."""

    def test_valid_semver(self):
        """Valid semver passes."""
        manifest = {
            "name": "test-agent",
            "version": "1.2.3",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert result.is_valid

    def test_valid_semver_prerelease(self):
        """Semver with prerelease passes."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0-beta.1",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert result.is_valid

    def test_valid_semver_build(self):
        """Semver with build metadata passes."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0+build.123",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert result.is_valid

    def test_invalid_semver(self):
        """Invalid semver fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "version" in result.errors

    def test_invalid_semver_letter(self):
        """Semver with letter fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.x",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid


class TestPermissionSecurity:
    """Tests for permission security checks."""

    def test_wildcard_permission_fails(self):
        """Permission with wildcard fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["file:*"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "permissions" in result.errors

    def test_all_permissions_fails(self):
        """Permission with all fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["*"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "permissions" in result.errors

    def test_network_all_fails(self):
        """Network all permission fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["network:*"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "permissions" in result.errors


class TestDangerousCapabilities:
    """Tests for dangerous capability detection."""

    def test_shell_exec_fails(self):
        """shell_exec capability fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["shell_exec"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "capabilities" in result.errors

    def test_modify_system_fails(self):
        """modify_system capability fails."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["modify_system"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "capabilities" in result.errors

    def test_multiple_dangerous_capabilities(self):
        """Multiple dangerous capabilities all detected."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["shell_exec", "modify_system", "read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "capabilities" in result.errors


class TestValidCapabilities:
    """Tests for valid capabilities."""

    def test_valid_capabilities_pass(self):
        """Valid capabilities pass."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read", "write", "compute"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert result.is_valid


class TestFieldTypes:
    """Tests for field type validation."""

    def test_name_must_be_string(self):
        """Name must be string."""
        manifest = {
            "name": 123,
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "name" in result.errors

    def test_version_must_be_string(self):
        """Version must be string."""
        manifest = {
            "name": "test",
            "version": 123,
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid

    def test_capabilities_must_be_list(self):
        """Capabilities must be list."""
        manifest = {
            "name": "test",
            "version": "1.0.0",
            "capabilities": "read",
            "permissions": ["file:read"],
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "capabilities" in result.errors

    def test_permissions_must_be_list(self):
        """Permissions must be list."""
        manifest = {
            "name": "test",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": "file:read",
            "security_policy": {},
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "permissions" in result.errors

    def test_security_policy_must_be_object(self):
        """Security policy must be dict."""
        manifest = {
            "name": "test",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": "invalid",
        }
        result = validate_manifest(manifest)
        assert not result.is_valid
        assert "security_policy" in result.errors
