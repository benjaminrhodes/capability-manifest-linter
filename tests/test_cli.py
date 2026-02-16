"""Tests for CLI module."""

import json
from src.cli import main, validate_file


class TestValidateFile:
    """Tests for validate_file function."""

    def test_valid_manifest(self, tmp_path):
        """Valid manifest passes."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        f = tmp_path / "manifest.json"
        f.write_text(json.dumps(manifest))

        result = validate_file(str(f))
        assert result.is_valid

    def test_invalid_manifest(self, tmp_path):
        """Invalid manifest fails."""
        manifest = {
            "name": "test-agent",
            "version": "invalid",
            "capabilities": ["shell_exec"],
            "permissions": ["file:*"],
            "security_policy": {},
        }
        f = tmp_path / "manifest.json"
        f.write_text(json.dumps(manifest))

        result = validate_file(str(f))
        assert not result.is_valid

    def test_invalid_json(self, tmp_path):
        """Invalid JSON fails."""
        f = tmp_path / "manifest.json"
        f.write_text("not json")

        result = validate_file(str(f))
        assert not result.is_valid

    def test_missing_file(self):
        """Missing file returns error."""
        result = validate_file("/nonexistent/path.json")
        assert not result.is_valid


class TestMain:
    """Tests for main CLI function."""

    def test_valid_manifest_exit_code(self, tmp_path, capsys):
        """Valid manifest returns exit code 0."""
        manifest = {
            "name": "test-agent",
            "version": "1.0.0",
            "capabilities": ["read"],
            "permissions": ["file:read"],
            "security_policy": {},
        }
        f = tmp_path / "manifest.json"
        f.write_text(json.dumps(manifest))

        exit_code = main([str(f)])
        assert exit_code == 0

    def test_invalid_manifest_exit_code(self, tmp_path, capsys):
        """Invalid manifest returns exit code 1."""
        manifest = {
            "name": "test-agent",
            "version": "invalid",
            "capabilities": ["shell_exec"],
            "permissions": ["file:*"],
            "security_policy": {},
        }
        f = tmp_path / "manifest.json"
        f.write_text(json.dumps(manifest))

        exit_code = main([str(f)])
        assert exit_code == 1

    def test_missing_file_exit_code(self, capsys):
        """Missing file returns exit code 1."""
        exit_code = main(["/nonexistent/path.json"])
        assert exit_code == 1

    def test_output_shows_errors(self, tmp_path, capsys):
        """Output shows validation errors."""
        manifest = {
            "name": "test-agent",
            "version": "1.0",
            "capabilities": ["shell_exec"],
            "permissions": ["file:*"],
            "security_policy": {},
        }
        f = tmp_path / "manifest.json"
        f.write_text(json.dumps(manifest))

        exit_code = main([str(f)])
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "version" in captured.out.lower() or "permission" in captured.out.lower()

    def test_no_args_shows_usage(self, capsys):
        """No arguments shows usage."""
        exit_code = main([])
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "usage" in captured.out.lower() or "argument" in captured.out.lower()
