# Complio - Local Testing Guide

Complete guide to test Complio on your local workstation.

---

## 📋 Prerequisites

- **Python 3.11+** installed
- **Poetry** (Python dependency manager)
- **Git** (for cloning)

### Install Poetry (if not installed)

```bash
# Linux/macOS/WSL
curl -sSL https://install.python-poetry.org | python3 -

# Or using pip
pip install poetry

# Verify installation
poetry --version
```

---

## 🚀 Step 1: Clone and Setup

```bash
# Clone the repository
git clone https://github.com/Tiger972/Complio.git
cd Complio

# Checkout the development branch
git checkout claude/build-compliance-cli-tool-jxCvj

# Install dependencies with Poetry
poetry install

# This creates a virtual environment and installs all packages
```

---

## ✅ Step 2: Run All Tests

### Run Complete Test Suite

```bash
# Run all tests with verbose output
poetry run pytest tests/ -v

# Expected output: 50 passed
```

### Run Tests with Coverage Report

```bash
# Generate coverage report
poetry run pytest tests/ -v --cov=complio --cov-report=term-missing

# Expected coverage: ~82%
```

### Run Specific Test Modules

```bash
# Test crypto module only
poetry run pytest tests/unit/test_crypto.py -v

# Test CLI module only
poetry run pytest tests/unit/test_cli.py -v

# Test banner module only
poetry run pytest tests/unit/test_banner.py -v
```

---

## 🎯 Step 3: Test CLI Commands

### 1. View the Banner

```bash
# Just run complio (shows banner + help)
poetry run complio
```

**Expected Output:**
```
 ██████╗ ██████╗ ███╗   ███╗██████╗ ██╗     ██╗ ██████╗
██╔════╝██╔═══██╗████╗ ████║██╔══██╗██║     ██║██╔═══██╗
██║     ██║   ██║██╔████╔██║██████╔╝██║     ██║██║   ██║
██║     ██║   ██║██║╚██╔╝██║██╔═══╝ ██║     ██║██║   ██║
╚██████╗╚██████╔╝██║ ╚═╝ ██║██║     ███████╗██║╚██████╔╝
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝╚═╝     ╚══════╝╚═╝ ╚═════╝

Automated ISO 27001 compliance testing for AWS infrastructure.

Usage: complio [OPTIONS] COMMAND [ARGS]...
...
```

### 2. Test Help Commands

```bash
# Main help
poetry run complio --help

# Version
poetry run complio --version

# Command-specific help
poetry run complio configure --help
poetry run complio list-profiles --help
poetry run complio remove-profile --help
```

### 3. Configure Credentials (Interactive Mode)

```bash
# Start interactive configuration
poetry run complio configure
```

**You'll be prompted for:**
1. AWS Access Key ID (e.g., `AKIAIOSFODNN7EXAMPLE`)
2. AWS Secret Access Key (hidden input)
3. Session token? (y/N) - say `n` for testing
4. Encryption password (min 8 chars, hidden)
5. Confirm password (hidden)

**Example Session:**
```
═══════════════════════════════════════════
  AWS Credential Configuration
═══════════════════════════════════════════

ℹ AWS credentials can be found in AWS Console → IAM → Security Credentials
AWS Access Key ID: AKIAIOSFODNN7EXAMPLE
AWS Secret Access Key: [hidden]
Using temporary credentials (session token)? [y/N]: n

ℹ Choose a strong encryption password
  Minimum 8 characters, use letters, numbers, and symbols
Encryption password: [hidden]
Confirm password: [hidden]

ℹ Encrypting credentials for profile 'default'...

✓ Credentials configured successfully
  Profile: default

ℹ Credentials stored at: ~/.complio/credentials.enc
```

### 4. Configure Non-Interactive Mode

```bash
# Configure with all parameters
poetry run complio configure \
  --profile production \
  --access-key AKIAIOSFODNN7EXAMPLE \
  --secret-key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \
  --password MySecurePassword123!
```

### 5. List Profiles

```bash
# List all configured profiles
poetry run complio list-profiles
```

**Expected Output:**
```
═══════════════════════════════════════════
  Stored Credential Profiles
═══════════════════════════════════════════

┏━━━━━━━━━━━━┓
┃ Profile    ┃
┡━━━━━━━━━━━━┩
│ default    │
│ production │
└────────────┘
Profiles (2 total)

ℹ To use a profile, specify it with --profile flag
  Example: complio scan --profile production
```

### 6. Remove Profile

```bash
# Remove with confirmation
poetry run complio remove-profile default

# Remove without confirmation (force)
poetry run complio remove-profile default --force
```

---

## 🔐 Step 4: Test Credential Manager Directly

You can test the crypto module directly in Python:

```bash
# Start Python shell with Poetry environment
poetry run python
```

```python
from complio.utils.crypto import CredentialManager
from pathlib import Path

# Create manager
manager = CredentialManager()

# Encrypt credentials
manager.encrypt_credentials(
    access_key="AKIAIOSFODNN7EXAMPLE",
    secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    password="TestPassword123!",
    profile_name="test"
)

# List profiles
print(manager.list_profiles())
# Output: ['test']

# Decrypt credentials
creds = manager.decrypt_credentials(
    password="TestPassword123!",
    profile_name="test"
)
print(creds["access_key"])
# Output: AKIAIOSFODNN7EXAMPLE

# Delete profile
manager.delete_profile("test")
```

---

## 🔍 Step 5: Verify File Security

### Check Credentials File Permissions

```bash
# Configure a profile first
poetry run complio configure --profile test \
  --access-key AKIAIOSFODNN7EXAMPLE \
  --secret-key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \
  --password TestPass123!

# Check file permissions
ls -la ~/.complio/credentials.enc

# Expected output:
# -rw-------  (600) - only owner can read/write
```

### Verify Encryption

```bash
# Try to read encrypted file directly (should be gibberish)
cat ~/.complio/credentials.enc

# Output should be JSON with base64-encoded encrypted data
# Example:
# {
#   "test": {
#     "salt": "base64_string...",
#     "encrypted_data": "gAAAAA...encrypted..."
#   }
# }
```

---

## 🧪 Step 6: Test Error Handling

### Test Wrong Password

```bash
# Create a profile
poetry run complio configure --profile errortest \
  --access-key AKIAIOSFODNN7EXAMPLE \
  --secret-key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \
  --password CorrectPass123!

# Try to decrypt with Python
poetry run python
```

```python
from complio.utils.crypto import CredentialManager
from complio.utils.exceptions import DecryptionError

manager = CredentialManager()

try:
    creds = manager.decrypt_credentials(
        password="WrongPassword!",
        profile_name="errortest"
    )
except DecryptionError as e:
    print(f"Error caught: {e.message}")
    # Output: Decryption failed: invalid password or corrupted data
```

### Test Invalid Credentials

```bash
poetry run python
```

```python
from complio.utils.crypto import CredentialManager
from complio.utils.exceptions import InvalidCredentialsError

manager = CredentialManager()

try:
    manager.encrypt_credentials(
        access_key="INVALID_KEY",  # Wrong prefix
        secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        password="TestPass123!",
        profile_name="test"
    )
except InvalidCredentialsError as e:
    print(f"Error caught: {e.message}")
    # Output: Invalid access key format: must start with AKIA or ASIA
```

---

## 📊 Step 7: Code Quality Checks

### Run Linting

```bash
# Check code style with Ruff
poetry run ruff check complio/

# Format code with Black
poetry run black complio/ tests/ --check

# Type checking with mypy
poetry run mypy complio/
```

---

## 🗂️ Step 8: Test Project Structure

Verify all files exist:

```bash
# List project structure
tree -L 3 complio/

# Expected output:
# complio/
# ├── __init__.py
# ├── cli/
# │   ├── __init__.py
# │   ├── banner.py
# │   ├── commands/
# │   ├── main.py
# │   └── output.py
# └── utils/
#     ├── __init__.py
#     ├── crypto.py
#     └── exceptions.py
```

---

## 🧹 Step 9: Clean Up Test Data

```bash
# Remove all test credentials
rm -rf ~/.complio/

# Or remove specific profile
poetry run complio remove-profile test --force
```

---

## 📈 Step 10: Performance Testing

### Measure Encryption Speed

```bash
poetry run python
```

```python
import time
from complio.utils.crypto import CredentialManager

manager = CredentialManager()

# Measure encryption time
start = time.time()
manager.encrypt_credentials(
    access_key="AKIAIOSFODNN7EXAMPLE",
    secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    password="TestPass123!",
    profile_name="perf_test"
)
end = time.time()

print(f"Encryption took: {(end - start)*1000:.2f}ms")
# Expected: ~500-2000ms (due to 480,000 PBKDF2 iterations)

# Measure decryption time
start = time.time()
creds = manager.decrypt_credentials(
    password="TestPass123!",
    profile_name="perf_test"
)
end = time.time()

print(f"Decryption took: {(end - start)*1000:.2f}ms")
# Expected: ~500-2000ms
```

---

## ✅ Expected Test Results Summary

After running all tests, you should see:

- ✅ **50/50 tests passing** (100%)
- ✅ **~82% code coverage**
- ✅ **All CLI commands working**
- ✅ **Encryption/decryption working**
- ✅ **File permissions correct (600)**
- ✅ **Error handling working**
- ✅ **No security vulnerabilities**

---

## 🐛 Troubleshooting

### Poetry Installation Issues

```bash
# If Poetry not found, add to PATH
export PATH="$HOME/.local/bin:$PATH"

# Or reinstall
curl -sSL https://install.python-poetry.org | python3 - --uninstall
curl -sSL https://install.python-poetry.org | python3 -
```

### Python Version Issues

```bash
# Check Python version
python --version  # Should be 3.11+

# If wrong version, install Python 3.11+
# Ubuntu/Debian:
sudo apt update
sudo apt install python3.11

# macOS:
brew install python@3.11
```

### Permission Issues

```bash
# If credentials file has wrong permissions
chmod 600 ~/.complio/credentials.enc
chmod 700 ~/.complio/
```

### Module Import Errors

```bash
# Ensure Poetry environment is active
poetry install

# If still failing, try:
poetry env remove python
poetry install
```

---

## 📝 Next Steps

Once all tests pass locally:

1. ✅ Week 1-2 Complete (Crypto + CLI)
2. 🚀 Week 3: AWS Connector (boto3 integration)
3. 🔍 Week 4: First Compliance Tests
4. 📊 Week 5: Report Generation

---

## 🆘 Getting Help

If you encounter issues:

1. Check `~/.complio/logs/` for error logs (coming in Week 3)
2. Run with verbose output: `poetry run complio -v`
3. Check GitHub issues: https://github.com/complio/complio/issues
4. Review test failures: `poetry run pytest tests/ -vv --tb=short`

---

**Happy Testing! 🎉**
