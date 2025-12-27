# Compl.io - Compliance-as-Code Platform

Automated ISO 27001 infrastructure compliance testing for AWS environments.

## Overview

Compl.io is a Python CLI tool that automates compliance testing for cloud infrastructure. It scans AWS resources (EC2, S3, IAM, CloudTrail, VPC, etc.) and generates cryptographically signed evidence reports.

## Features

- 🔒 **Secure Credential Management**: AES-256 encrypted credential storage
- 🔍 **Automated Testing**: 40+ ISO 27001 Annex A compliance tests
- 📊 **Evidence Reports**: Markdown, JSON, and PDF report generation
- 🔐 **Cryptographic Signing**: SHA-256 signed evidence for audit trails
- 🎯 **Production-Ready**: Built with security-first principles

## Installation

```bash
# Install with Poetry
poetry install

# Or with pip
pip install -e .
```

## Quick Start

```bash
# Configure AWS credentials
complio configure --profile production

# Run compliance scan
complio scan --region eu-west-1 --framework iso27001-infra

# Generate report
complio report --format pdf --output compliance-report.pdf
```

## Security

- All credentials encrypted at rest with AES-256
- PBKDF2 key derivation with 480,000 iterations
- Secure file permissions (chmod 600)
- Zero credential logging
- Read-only AWS permissions required

## Development Status

**Current Phase**: MVP Development (Week 1/10)
**Status**: Building core credential management system

## License

MIT License
