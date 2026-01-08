# Development Guide

This guide covers development setup, DEV MODE bypass mechanisms, contributing guidelines, and testing procedures.

---

## Table of Contents

- [Development Setup](#development-setup)
- [DEV MODE - Testing Without License](#dev-mode---testing-without-license)
- [Project Structure](#project-structure)
- [Code Quality](#code-quality)
- [Testing](#testing)
- [Contributing](#contributing)
- [Release Process](#release-process)

---

## Development Setup

### Prerequisites

- Python 3.11+
- Poetry (package manager)
- Git
- AWS account (for integration testing)

### Clone and Install

```bash
# Clone repository
git clone https://github.com/complio/complio.git
cd complio

# Install dependencies
poetry install

# Verify installation
poetry run complio --version
```

### Development Tools

```bash
# Black (code formatting)
poetry run black complio/ tests/

# Ruff (linting)
poetry run ruff check complio/ tests/

# mypy (type checking)
poetry run mypy complio/

# pytest (testing)
poetry run pytest tests/ -v
```

### IDE Setup

**VS Code** (`settings.json`):
```json
{
  "python.linting.enabled": true,
  "python.linting.mypyEnabled": true,
  "python.formatting.provider": "black",
  "python.formatting.blackArgs": ["--line-length", "100"],
  "editor.formatOnSave": true
}
```

**PyCharm**:
- Settings → Tools → Black → Enable on save
- Settings → Tools → External Tools → Add mypy
- Settings → Editor → Code Style → Python → Set line length to 100

---

## DEV MODE - Testing Without License

Complio includes **three bypass mechanisms** for development and testing without requiring a backend API or paid license.

### ⚠️ Important Warnings

**DEV MODE is for development only**:
- Do NOT use in production
- Do NOT distribute test keys to end users
- Bypasses are removed in production builds

---

### Method 1: COMPLIO_DEV_MODE Environment Variable

**Recommended for local development**

**How It Works**:
- Sets environment variable `COMPLIO_DEV_MODE=true`
- Grants Early Access tier with all features
- Bypasses all license checks

**Usage**:

```bash
# Set environment variable
export COMPLIO_DEV_MODE=true

# Verify DEV MODE is active
complio license

# Output:
# ╔══════════════════════════════════════╗
# ║    ⚠️  DEV MODE ACTIVE ⚠️              ║
# ╚══════════════════════════════════════╝
#
# All licensing checks are bypassed.
# You have Early Access tier with all features enabled.

# Run scans without license
complio scan

# Disable DEV MODE
unset COMPLIO_DEV_MODE
```

**Add to shell profile** (optional):
```bash
# Add to ~/.bashrc or ~/.zshrc
echo 'export COMPLIO_DEV_MODE=true' >> ~/.bashrc
source ~/.bashrc
```

**Implementation**:
```python
# complio/licensing/validator.py
DEV_MODE = os.getenv("COMPLIO_DEV_MODE", "false").lower() == "true"

# Checked FIRST in all validation methods
def get_current_tier(self) -> str:
    if DEV_MODE:
        return "early_access"
    # ... normal license check
```

---

### Method 2: Test License Keys (Hardcoded)

**Best for automated testing**

**How It Works**:
- Hardcoded test keys in `complio/licensing/validator.py`
- Always return Early Access tier with founder badge
- No backend API required

**Test Keys**:
```
TEST-TEST-TEST-TEST
DEV0-DEV0-DEV0-DEV0
DEMO-DEMO-DEMO-DEMO
```

**Usage**:

```bash
# Activate with test key
complio activate --license-key TEST-TEST-TEST-TEST

# Output:
# 🎉 WELCOME, FOUNDER! 🎉
#
# Tier: EARLY_ACCESS
# Price: €0.0/month (locked forever)
# Email: test@dev.local
# Status: 🏆 FOUNDER BADGE
# ...

# Verify activation
complio license

# Run scans
complio scan

# Deactivate
complio deactivate
```

**Implementation**:
```python
# complio/licensing/validator.py
TEST_LICENSE_KEYS = [
    "TEST-TEST-TEST-TEST",
    "DEV0-DEV0-DEV0-DEV0",
    "DEMO-DEMO-DEMO-DEMO",
]

def _validate_online(self, license_key: str) -> LicenseInfo:
    # FIRST: Check if this is a test license key
    if license_key in TEST_LICENSE_KEYS:
        logger.info("test_license_key_accepted", key=license_key)
        return LicenseInfo(
            valid=True,
            tier="early_access",
            early_access=True,
            founder_badge=True,
            # ... all features
        )
    # ... normal API validation
```

**Use in Tests**:
```python
# tests/integration/test_licensing_flow.py
def test_activate_test_key_works(cli_runner):
    result = cli_runner.invoke(
        activate,
        ["--license-key", "TEST-TEST-TEST-TEST"]
    )
    assert result.exit_code == 0
    assert "FOUNDER" in result.output
```

---

### Method 3: Offline Mode with Localhost API

**Best for testing offline behavior**

**How It Works**:
- Set `COMPLIO_LICENSE_API_URL` to localhost URL
- When API is unreachable, grant offline dev access
- Simulates production offline mode

**Usage**:

```bash
# Set API URL to localhost (non-existent server)
export COMPLIO_LICENSE_API_URL=http://localhost:8000/v1/licenses/validate

# Activate with ANY license key
complio activate --license-key ANY-KEY-HERE-0000

# Output:
# 🔐 Validating license key...
# ⚠️  License API unreachable - granting offline dev access
#
# ✅ License activated successfully!
# Tier: EARLY_ACCESS (offline mode)
# Email: offline@dev.local

# Run scans
complio scan

# Cleanup
unset COMPLIO_LICENSE_API_URL
complio deactivate
```

**Implementation**:
```python
# complio/licensing/validator.py
LICENSE_API_URL = os.getenv(
    "COMPLIO_LICENSE_API_URL",
    "https://api.compl.io/v1/licenses/validate"
)

def _validate_online(self, license_key: str) -> LicenseInfo:
    try:
        response = requests.post(LICENSE_API_URL, ...)
        # ... handle response
    except requests.exceptions.RequestException as e:
        # Check if localhost API
        if "localhost" in LICENSE_API_URL or "127.0.0.1" in LICENSE_API_URL:
            logger.warning("offline_dev_mode_granted")
            return LicenseInfo(
                valid=True,
                tier="early_access",
                # ... offline dev access
            )
        # Production API unreachable - raise error
        raise LicenseAPIError(...)
```

---

### Choosing the Right Method

| Method | Use Case | Pros | Cons |
|--------|----------|------|------|
| **COMPLIO_DEV_MODE** | Local development | Easy, no activation needed | Must set env var |
| **Test License Keys** | Automated tests, CI/CD | No configuration, works everywhere | Must activate first |
| **Localhost API** | Offline testing | Tests real activation flow | Requires env var + activation |

**Recommendations**:
- **Local dev**: Use `COMPLIO_DEV_MODE=true`
- **Automated tests**: Use test license keys
- **Offline testing**: Use localhost API method
- **CI/CD**: Combine test keys + `COMPLIO_DEV_MODE`

---

## Project Structure

```
complio/
├── complio/
│   ├── __init__.py              # Package exports
│   ├── py.typed                 # PEP 561 type marker
│   │
│   ├── cli/                     # CLI layer
│   │   ├── main.py              # Main CLI entry point
│   │   ├── output.py            # Rich terminal output
│   │   ├── banner.py            # ASCII banner
│   │   └── commands/
│   │       ├── scan.py          # Scan command
│   │       ├── activate.py      # License activation
│   │       ├── license_info.py  # License status
│   │       └── deactivate.py    # License deactivation
│   │
│   ├── config/                  # Configuration
│   │   └── settings.py          # App settings
│   │
│   ├── connectors/              # Cloud connectors
│   │   └── aws/
│   │       └── client.py        # AWS boto3 wrapper
│   │
│   ├── core/                    # Test execution framework
│   │   ├── registry.py          # Test registry
│   │   └── runner.py            # Test runner
│   │
│   ├── licensing/               # Licensing system
│   │   ├── exceptions.py        # License exceptions
│   │   ├── models.py            # License models
│   │   └── validator.py         # License validator (DEV MODE here)
│   │
│   ├── reporters/               # Report generation
│   │   └── generator.py         # JSON/Markdown reports
│   │
│   ├── tests_library/           # Compliance tests
│   │   ├── base.py              # Base classes
│   │   ├── storage/
│   │   │   └── s3_encryption.py
│   │   └── infrastructure/
│   │       ├── ec2_security_groups.py
│   │       ├── iam_password_policy.py
│   │       └── cloudtrail_logging.py
│   │
│   └── utils/                   # Utilities
│       ├── crypto.py            # Credential encryption
│       ├── exceptions.py        # Custom exceptions
│       └── logger.py            # Structured logging
│
├── tests/                       # Unit & integration tests
│   ├── unit/
│   └── integration/
│
├── docs/                        # Documentation
│   ├── INSTALLATION.md
│   ├── LICENSING.md
│   └── DEVELOPMENT.md (this file)
│
├── pyproject.toml               # Poetry dependencies
├── CHANGELOG.md                 # Version history
├── MANIFEST.in                  # Package includes
└── README.md                    # Project README
```

---

## Code Quality

### Formatting

**Black** (line length 100):
```bash
# Format all code
poetry run black complio/ tests/

# Check without modifying
poetry run black --check complio/ tests/
```

### Linting

**Ruff** (fast Python linter):
```bash
# Run linter
poetry run ruff check complio/ tests/

# Auto-fix issues
poetry run ruff check --fix complio/ tests/
```

**Enabled rules**:
- E/W: pycodestyle
- F: pyflakes
- I: isort (import sorting)
- B: flake8-bugbear
- C4: flake8-comprehensions
- UP: pyupgrade

### Type Checking

**mypy** (strict mode):
```bash
# Type check entire project
poetry run mypy complio/

# Check specific file
poetry run mypy complio/licensing/validator.py
```

**Configuration** (`pyproject.toml`):
```toml
[tool.mypy]
python_version = "3.11"
strict = true
disallow_untyped_defs = true
```

### Pre-commit Hooks

```bash
# Install pre-commit
pip install pre-commit

# Setup hooks
pre-commit install

# Run manually
pre-commit run --all-files
```

**`.pre-commit-config.yaml`**:
```yaml
repos:
  - repo: https://github.com/psf/black
    rev: 24.1.1
    hooks:
      - id: black
  - repo: https://github.com/charliermarsh/ruff-pre-commit
    rev: v0.2.0
    hooks:
      - id: ruff
```

---

## Testing

### Run All Tests

```bash
# Run all tests with coverage
poetry run pytest tests/ -v --cov=complio

# Expected: 131 passed
```

### Test Categories

```bash
# Unit tests only
poetry run pytest tests/unit/ -v

# Integration tests only
poetry run pytest tests/integration/ -v

# Specific test file
poetry run pytest tests/unit/test_licensing_validator.py -v

# Specific test function
poetry run pytest tests/unit/test_licensing_validator.py::test_dev_mode_bypasses_licensing -v
```

### Licensing Tests

**Unit Tests** (`tests/unit/test_licensing_validator.py`):
```python
def test_dev_mode_bypasses_licensing(monkeypatch):
    """Test that DEV_MODE environment variable bypasses all licensing."""
    monkeypatch.setenv("COMPLIO_DEV_MODE", "true")
    validator = LicenseValidator()

    assert validator.get_current_tier() == "early_access"
    assert validator.has_feature("scanning") is True

def test_test_license_key_accepted():
    """Test that hardcoded test keys always work."""
    validator = LicenseValidator()
    license_info = validator.activate("TEST-TEST-TEST-TEST")

    assert license_info.valid is True
    assert license_info.tier == "early_access"
    assert license_info.founder_badge is True
```

**Integration Tests** (`tests/integration/test_licensing_flow.py`):
```python
def test_scan_works_with_test_key(cli_runner, aws_credentials):
    """Test that scan command works after activating test key."""
    # Activate test key
    result = cli_runner.invoke(activate, ["--license-key", "TEST-TEST-TEST-TEST"])
    assert result.exit_code == 0

    # Run scan
    result = cli_runner.invoke(scan, ["--profile", "test"])
    assert result.exit_code == 0
    assert "Compliance Scan" in result.output
```

### Mocking AWS

Use **moto** for AWS mocking:

```python
import boto3
from moto import mock_s3

@mock_s3
def test_s3_encryption_test():
    # Create mock S3 bucket
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="test-bucket")

    # Run test
    test = S3EncryptionTest(connector=mock_connector)
    result = test.execute()

    assert result.status == TestStatus.FAILED  # No encryption
```

### Coverage

```bash
# Generate coverage report
poetry run pytest --cov=complio --cov-report=html

# Open report
open htmlcov/index.html
```

**Target**: 80% coverage minimum

---

## Contributing

### Workflow

1. **Fork repository**
2. **Create feature branch**:
   ```bash
   git checkout -b feature/amazing-feature
   ```

3. **Make changes with tests**:
   ```bash
   # Write code
   # Write tests
   poetry run pytest tests/ -v
   ```

4. **Format and lint**:
   ```bash
   poetry run black .
   poetry run ruff check --fix .
   poetry run mypy complio/
   ```

5. **Commit**:
   ```bash
   git commit -m "feat: add amazing feature"
   ```

6. **Push**:
   ```bash
   git push origin feature/amazing-feature
   ```

7. **Open Pull Request**

### Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
feat: add new compliance test for RDS encryption
fix: resolve license validation error on Windows
docs: update installation guide
refactor: improve test runner performance
test: add integration tests for scan command
```

### Pull Request Checklist

- [ ] Tests pass (`poetry run pytest`)
- [ ] Code formatted (`poetry run black .`)
- [ ] Linting clean (`poetry run ruff check .`)
- [ ] Type checking passes (`poetry run mypy complio/`)
- [ ] Documentation updated
- [ ] CHANGELOG.md updated
- [ ] Commit messages follow convention

---

## Release Process

### Version Bumping

```bash
# Update version in pyproject.toml
poetry version patch  # 0.1.0 → 0.1.1
poetry version minor  # 0.1.0 → 0.2.0
poetry version major  # 0.1.0 → 1.0.0
```

### Build Package

```bash
# Build distribution
poetry build

# Output:
# dist/
#   complio-0.1.0.tar.gz
#   complio-0.1.0-py3-none-any.whl
```

### Publish to PyPI

```bash
# Test PyPI (first time)
poetry publish -r testpypi

# Production PyPI
poetry publish
```

### Create Release

```bash
# Tag release
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0

# Create GitHub release
gh release create v0.1.0 \
  --title "v0.1.0 - Initial Release" \
  --notes-file CHANGELOG.md \
  dist/*
```

---

## Support

**Developer Questions**:
- Email: dev@compl.io
- Discussions: https://github.com/complio/complio/discussions

**Bug Reports**:
- Issues: https://github.com/complio/complio/issues

**Slack**:
- Join: https://compl.io/slack

---

**Last Updated**: 2025-12-29
**Version**: 0.1.0
