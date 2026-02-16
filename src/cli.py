"""CLI interface."""

import json
import sys
from pathlib import Path
from src.validator import validate_manifest, ValidationResult


def validate_file(filepath: str) -> ValidationResult:
    """Validate a manifest file.

    Args:
        filepath: Path to the manifest JSON file.

    Returns:
        ValidationResult with validation status and errors.
    """
    path = Path(filepath)

    if not path.exists():
        return ValidationResult(is_valid=False, errors={"file": f"File not found: {filepath}"})

    try:
        with open(path, "r") as f:
            manifest = json.load(f)
    except json.JSONDecodeError as e:
        return ValidationResult(is_valid=False, errors={"file": f"Invalid JSON: {e}"})
    except Exception as e:
        return ValidationResult(is_valid=False, errors={"file": f"Error reading file: {e}"})

    return validate_manifest(manifest)


def main(args=None):
    """Main CLI entry point.

    Args:
        args: Command line arguments. If None, uses sys.argv.

    Returns:
        Exit code (0 for success, 1 for failure).
    """
    if args is None:
        args = sys.argv[1:]

    if not args:
        print("Usage: capability-manifest-linter <manifest.json>")
        print("Validates agent capability manifests for security issues.")
        return 1

    filepath = args[0]
    result = validate_file(filepath)

    if result.is_valid:
        print(f"✓ {filepath}: Valid manifest")
        return 0
    else:
        print(f"✗ {filepath}: Invalid manifest")
        for field, error in result.errors.items():
            print(f"  - {field}: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
