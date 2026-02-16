# Capability Manifest Linter

Validate agent capability manifests for security issues.

## Features

- Validates manifest schema (name, version, capabilities, permissions, security_policy)
- Checks for overly broad permissions (* wildcard)
- Detects dangerous capabilities (shell_exec, modify_system)
- Validates semver format

## Usage

```bash
pip install capability-manifest-linter
python -m src.cli manifest.json
```

## Testing

```bash
pytest tests/ -v --cov=src
```

## Security

- Uses synthetic/test data only
- No real credentials or production systems

## License

MIT
