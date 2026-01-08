# Installation Guide

This guide provides detailed instructions for installing Complio on various platforms and environments.

---

## Table of Contents

- [Prerequisites](#prerequisites)
- [Installation Methods](#installation-methods)
  - [Install via pip (Recommended)](#install-via-pip-recommended)
  - [Install from Source](#install-from-source)
  - [Install with Poetry](#install-with-poetry)
- [Verify Installation](#verify-installation)
- [AWS Configuration](#aws-configuration)
- [License Activation](#license-activation)
- [Troubleshooting](#troubleshooting)
- [Uninstallation](#uninstallation)

---

## Prerequisites

### Required

- **Python 3.11 or higher**
  ```bash
  python3 --version  # Should show 3.11.x or higher
  ```

- **pip (Python package manager)**
  ```bash
  pip3 --version  # Should show pip 21.0 or higher
  ```

### Optional

- **Poetry** (for development or source installation)
  ```bash
  curl -sSL https://install.python-poetry.org | python3 -
  ```

- **Git** (for source installation)
  ```bash
  git --version
  ```

### AWS Requirements

- Active AWS account
- AWS credentials (Access Key ID + Secret Access Key)
- Read-only IAM permissions (see [AWS Configuration](#aws-configuration))

---

## Installation Methods

### Install via pip (Recommended)

The easiest way to install Complio is via pip:

```bash
# Install latest version
pip install complio

# Install specific version
pip install complio==0.1.0

# Upgrade to latest version
pip install --upgrade complio
```

**Verify installation:**

```bash
complio --version
# Output: complio, version 0.1.0
```

---

### Install from Source

For development or to get the latest features:

```bash
# Clone repository
git clone https://github.com/complio/complio.git
cd complio

# Install with pip in editable mode
pip install -e .

# Verify
complio --version
```

---

### Install with Poetry

For contributors or advanced users:

```bash
# Clone repository
git clone https://github.com/complio/complio.git
cd complio

# Install dependencies
poetry install

# Run complio via poetry
poetry run complio --version

# Or activate virtual environment
poetry shell
complio --version
```

---

## Verify Installation

After installation, verify everything works:

```bash
# Check version
complio --version

# Show help
complio --help

# Expected output:
#  ██████╗ ██████╗ ███╗   ███╗██████╗ ██╗     ██╗ ██████╗
# ██╔════╝██╔═══██╗████╗ ████║██╔══██╗██║     ██║██╔═══██╗
# ... (ASCII banner)
#
# Complio - Compliance-as-Code Platform
#
# Common Commands:
#   configure        Set up AWS credentials securely
#   license          Show license information and pricing
#   activate         Activate a license key
#   scan             Run compliance tests
#   ...
```

---

## AWS Configuration

### Step 1: Create IAM User

Create an IAM user with **read-only** permissions for compliance scanning:

**Option A: Use AWS Managed Policy (Easiest)**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketEncryption",
        "s3:ListAllMyBuckets",
        "ec2:DescribeSecurityGroups",
        "iam:GetAccountPasswordPolicy",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

**Option B: Attach ReadOnlyAccess Policy (More Permissions)**

For comprehensive scanning, attach the AWS managed `ReadOnlyAccess` policy.

### Step 2: Generate Access Keys

1. Go to IAM → Users → [Your User] → Security Credentials
2. Click "Create Access Key"
3. Choose "Command Line Interface (CLI)"
4. Copy the Access Key ID and Secret Access Key
5. **Important**: Keep these secure - they cannot be retrieved later

### Step 3: Configure Complio

```bash
# Interactive credential setup
complio configure

# You'll be prompted for:
# - Profile name (e.g., "production")
# - AWS Access Key ID
# - AWS Secret Access Key
# - Session Token (optional, press Enter to skip)
# - Encryption password (to protect credentials)
```

**Security Notes:**
- Credentials are encrypted with AES-256 and stored at `~/.complio/credentials.enc`
- File permissions automatically set to `chmod 600` (owner-only)
- Password is never stored - only used for encryption/decryption
- Credentials never logged or displayed

### Step 4: Verify Connection

```bash
# Test AWS connection (will prompt for password)
complio list-profiles

# Expected output:
# ╔══════════════════════════════════╗
# ║     Configured Profiles          ║
# ╚══════════════════════════════════╝
#
#  Profile Name
# ──────────────────
#  production
```

---

## License Activation

Complio requires a license for compliance scanning.

### Get Early Access License

📧 **Email**: founders@compl.io
🌐 **Website**: https://compl.io/early-access

**Pricing**: €99/month for first 50 founders (regular price €299/month)

### Activate License

```bash
# Activate with license key
complio activate --license-key YOUR-LICENSE-KEY

# Expected output:
# 🎉 WELCOME, FOUNDER! 🎉
#
# Tier: EARLY_ACCESS
# Price: €99/month (locked forever)
# ...
```

### Check License Status

```bash
complio license

# Shows:
# - Current tier
# - Active features
# - Expiration date
# - Pricing information
```

### Development/Testing Mode

For development without a license:

```bash
# Set DEV_MODE environment variable
export COMPLIO_DEV_MODE=true

# Or use test license key
complio activate --license-key TEST-TEST-TEST-TEST
```

See [DEVELOPMENT.md](DEVELOPMENT.md) for details.

---

## Troubleshooting

### Python Version Issues

**Problem**: `python3: command not found` or version < 3.11

**Solution**:
```bash
# Install Python 3.11+ via apt (Ubuntu/Debian)
sudo apt update
sudo apt install python3.11 python3-pip

# Or via brew (macOS)
brew install python@3.11

# Or via pyenv
pyenv install 3.11.8
pyenv global 3.11.8
```

### pip Installation Fails

**Problem**: `ERROR: Could not find a version that satisfies the requirement complio`

**Solution**:
```bash
# Upgrade pip
pip install --upgrade pip

# Try again
pip install complio

# Or install from source
git clone https://github.com/complio/complio.git
cd complio
pip install -e .
```

### ModuleNotFoundError

**Problem**: `ModuleNotFoundError: No module named 'complio'`

**Solutions**:

1. **Check installation**:
   ```bash
   pip list | grep complio
   ```

2. **Reinstall**:
   ```bash
   pip uninstall complio
   pip install complio
   ```

3. **Check Python path**:
   ```bash
   which python3
   which pip3
   # Ensure both use same Python installation
   ```

### Command Not Found

**Problem**: `complio: command not found`

**Solutions**:

1. **Add pip bin directory to PATH**:
   ```bash
   # Find pip bin directory
   python3 -m site --user-base

   # Add to PATH (add to ~/.bashrc or ~/.zshrc)
   export PATH="$HOME/.local/bin:$PATH"

   # Reload shell
   source ~/.bashrc  # or source ~/.zshrc
   ```

2. **Use python -m**:
   ```bash
   python3 -m complio --version
   ```

3. **Use poetry** (if installed from source):
   ```bash
   poetry run complio --version
   ```

### AWS Connection Errors

**Problem**: `AWS credentials invalid` or `Access Denied`

**Solutions**:

1. **Verify credentials**:
   ```bash
   # Test with AWS CLI
   aws sts get-caller-identity

   # If fails, reconfigure
   complio configure
   ```

2. **Check IAM permissions**:
   - Ensure user has required read permissions
   - Verify no deny policies blocking access

3. **Check region**:
   ```bash
   # Specify region explicitly
   complio scan --region us-east-1
   ```

### License Activation Fails

**Problem**: `License key not recognized` or `API unreachable`

**Solutions**:

1. **Check key format**:
   - Must be format: `XXXX-XXXX-XXXX-XXXX`
   - All uppercase letters/numbers

2. **Check internet connection**:
   ```bash
   curl https://api.compl.io/health
   ```

3. **Use DEV_MODE** (testing only):
   ```bash
   export COMPLIO_DEV_MODE=true
   complio scan
   ```

4. **Contact support**:
   - Email: support@compl.io
   - Include error message and license key (last 4 chars only)

---

## Uninstallation

### Via pip

```bash
# Remove complio package
pip uninstall complio

# Remove configuration files (optional)
rm -rf ~/.complio
```

### Via Poetry

```bash
cd /path/to/complio
poetry env remove python3.11
cd ..
rm -rf complio
```

### Complete Removal

```bash
# Uninstall package
pip uninstall complio

# Remove all configuration, credentials, and cache
rm -rf ~/.complio

# Remove from PATH (if added manually)
# Edit ~/.bashrc or ~/.zshrc and remove Complio PATH entry
```

---

## Next Steps

After installation:

1. **Configure AWS credentials**: `complio configure`
2. **Activate license**: `complio activate --license-key YOUR-KEY`
3. **Run first scan**: `complio scan`
4. **Read guides**:
   - [Quick Start Guide](../QUICKSTART.md)
   - [Licensing Guide](LICENSING.md)
   - [Development Guide](DEVELOPMENT.md)

---

## Support

- **Email**: support@compl.io
- **Issues**: https://github.com/complio/complio/issues
- **Documentation**: https://docs.compl.io

---

**Last Updated**: 2025-12-29
**Version**: 0.1.0
