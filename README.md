# Compl.io - Compliance-as-Code Platform

```
 ██████╗ ██████╗ ███╗   ███╗██████╗ ██╗     ██╗ ██████╗
██╔════╝██╔═══██╗████╗ ████║██╔══██╗██║     ██║██╔═══██╗
██║     ██║   ██║██╔████╔██║██████╔╝██║     ██║██║   ██║
██║     ██║   ██║██║╚██╔╝██║██╔═══╝ ██║     ██║██║   ██║
╚██████╗╚██████╔╝██║ ╚═╝ ██║██║     ███████╗██║╚██████╔╝
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝╚═╝     ╚══════╝╚═╝ ╚═════╝
```

Automated ISO 27001 infrastructure compliance testing for AWS environments.

## Overview

Compl.io is a Python CLI tool that automates compliance testing for cloud infrastructure. It scans AWS resources (EC2, S3, IAM, CloudTrail, VPC, etc.) and generates cryptographically signed evidence reports.

## Features

- 🔒 **Secure Credential Management**: AES-256 encrypted credential storage
- 🎨 **Rich CLI Interface**: Interactive commands with beautiful terminal output
- 🔍 **Automated Testing**: 40+ ISO 27001 Annex A compliance tests (coming soon)
- 📊 **Evidence Reports**: Markdown, JSON, and PDF report generation (coming soon)
- 🔐 **Cryptographic Signing**: SHA-256 signed evidence for audit trails (coming soon)
- 🎯 **Production-Ready**: Built with security-first principles

## Installation

```bash
# Clone repository
git clone https://github.com/Tiger972/Complio.git
cd Complio

# Install with Poetry
poetry install

# Run Complio
poetry run complio
```

## Quick Start

```bash
# View banner and help
poetry run complio

# Configure AWS credentials (interactive)
poetry run complio configure

# List all configured profiles
poetry run complio list-profiles

# Remove a profile
poetry run complio remove-profile <profile-name>
```

For detailed testing instructions, see:
- **[QUICKSTART.md](./QUICKSTART.md)** - Get started in 5 minutes
- **[TESTING_GUIDE.md](./TESTING_GUIDE.md)** - Comprehensive testing guide

## Security

- All credentials encrypted at rest with AES-256
- PBKDF2 key derivation with 480,000 iterations
- Secure file permissions (chmod 600)
- Zero credential logging
- Read-only AWS permissions required

## Development Status

**Current Phase**: MVP Development (Week 2/10)
**Status**: ✅ Credential Management + Interactive CLI Complete

### Completed Features
- ✅ Week 1: Secure credential encryption and storage
- ✅ Week 2: Interactive CLI with rich terminal output
- ✅ 50 tests passing (82% coverage)

### Coming Soon
- 🚧 Week 3: AWS Connector (boto3 integration)
- 🚧 Week 4: First Compliance Tests (S3, EC2, IAM)
- 🚧 Week 5: Report Generation (Markdown, JSON, PDF)

## Testing

```bash
# Run all tests
poetry run pytest tests/ -v

# Expected: 50 passed, 82% coverage
```

## License

MIT License
