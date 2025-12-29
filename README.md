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
- 🔍 **Automated Testing**: 4 ISO 27001 Annex A compliance tests (40+ coming soon)
- 📊 **Evidence Reports**: Markdown and JSON report generation
- 🔐 **Cryptographic Signing**: SHA-256 signed evidence for audit trails
- ⚡ **Parallel Execution**: Run tests concurrently for faster scans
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

# Run compliance scan
poetry run complio scan

# List available tests
poetry run complio scan --list-tests

# Run specific test
poetry run complio scan --test s3_encryption

# Run in parallel mode
poetry run complio scan --parallel

# Save report to file
poetry run complio scan --output report.json --format json
poetry run complio scan --output report.md --format markdown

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

**Current Phase**: MVP Development (Week 4/10)
**Status**: ✅ Compliance Testing Framework Complete

### Completed Features
- ✅ Week 1: Secure credential encryption and storage
- ✅ Week 2: Interactive CLI with rich terminal output
- ✅ Week 3: AWS Connector with boto3 integration
- ✅ Week 4: First 4 Compliance Tests + Test Execution Framework
  - S3 Encryption (ISO 27001 A.8.2.3)
  - EC2 Security Groups (ISO 27001 A.13.1.1)
  - IAM Password Policy (ISO 27001 A.9.4.3)
  - CloudTrail Logging (ISO 27001 A.12.4.1)
  - Test Runner with parallel execution
  - Report generation (JSON and Markdown)
  - Rich CLI with progress bars
- ✅ 131 tests passing (security audit completed)

### Coming Soon
- 🚧 Week 5: Expand test coverage (10+ tests)
- 🚧 Week 6: PDF report generation
- 🚧 Week 7: Advanced evidence collection

## Testing

```bash
# Run all tests
poetry run pytest tests/ -v

# Expected: 131 passed (includes security audit tests)

# Run compliance scan on AWS
poetry run complio scan --list-tests
poetry run complio scan
```

## License

MIT License
