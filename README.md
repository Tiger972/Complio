# Complio - Compliance-as-Code Platform

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Code Style](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Type Checked](https://img.shields.io/badge/type%20checked-mypy-blue)](https://mypy-lang.org/)

```
 ██████╗ ██████╗ ███╗   ███╗██████╗ ██╗     ██╗ ██████╗
██╔════╝██╔═══██╗████╗ ████║██╔══██╗██║     ██║██╔═══██╗
██║     ██║   ██║██╔████╔██║██████╔╝██║     ██║██║   ██║
██║     ██║   ██║██║╚██╔╝██║██╔═══╝ ██║     ██║██║   ██║
╚██████╗╚██████╔╝██║ ╚═╝ ██║██║     ███████╗██║╚██████╔╝
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝╚═╝     ╚══════╝╚═╝ ╚═════╝
```

**Automated ISO 27001 compliance testing for AWS infrastructure**

Built for DevSecOps teams who need continuous compliance monitoring without the manual overhead.

---

## 🎯 What is Complio?

Complio automates compliance testing for cloud infrastructure, helping you:

- ✅ **Pass audits faster** - Automated evidence collection with cryptographic signatures
- ✅ **Reduce manual work** - Continuous compliance monitoring instead of quarterly sprints
- ✅ **Catch issues early** - Real-time scanning with detailed remediation steps
- ✅ **Scale compliance** - Test hundreds of resources in parallel across multiple regions

**Current Coverage**: 4 ISO 27001 Annex A compliance tests
**Coming Soon**: 10+ additional tests, SOC 2 framework, PDF reports, CI/CD integration

---

## 🚀 Installation

### Via pip (Recommended)

```bash
pip install complio
```

### From source

```bash
git clone https://github.com/complio/complio.git
cd complio
poetry install
```

---

## ⚡ Quick Start

### 1. Configure AWS Credentials

```bash
# Interactive credential setup (encrypted with AES-256)
complio configure

# Or use existing AWS profile
complio configure --profile production
```

### 2. Activate License

```bash
# Get Early Access license at https://compl.io/early-access
complio activate --license-key YOUR-LICENSE-KEY

# Check license status
complio license
```

### 3. Run Compliance Scan

```bash
# Scan all tests
complio scan

# Scan specific test
complio scan --test s3_encryption

# Run in parallel (4x faster)
complio scan --parallel

# Save report
complio scan --output report.json --format json
```

**Example Output:**

```
╔════════════════════════════════════════════════════════╗
║              Compliance Scan Complete                  ║
╚════════════════════════════════════════════════════════╝

Summary
───────────────────────────────────────────────────────
Overall Score:    95%  ✅ COMPLIANT
Total Tests:      4
Passed:           ✅ 3
Failed:           ❌ 1
Execution Time:   8.2s

Test Results
───────────────────────────────────────────────────────
✅ S3 Bucket Encryption                        100%
✅ IAM Password Policy                         95%
❌ EC2 Security Groups                         75%
✅ CloudTrail Logging                          100%
```

---

## 📦 Features

### Core Capabilities

- 🔒 **Secure Credential Management** - AES-256 encrypted storage with PBKDF2 key derivation
- 🔍 **Compliance Testing** - ISO 27001 Annex A automated tests
- 📊 **Evidence Reports** - JSON and Markdown reports with SHA-256 signed evidence
- ⚡ **Parallel Execution** - Run multiple tests concurrently
- 🎨 **Rich CLI** - Beautiful terminal output with progress bars
- 🌍 **Multi-Region** - Scan across multiple AWS regions
- 👥 **Multi-Profile** - Manage multiple AWS accounts

### Current Tests (4 Total)

| Test | ISO 27001 Control | Description |
|------|-------------------|-------------|
| **S3 Encryption** | A.8.2.3 | Validates S3 bucket encryption (SSE-S3, SSE-KMS) |
| **EC2 Security Groups** | A.13.1.1 | Detects overly permissive rules (SSH, RDP, databases) |
| **IAM Password Policy** | A.9.4.3 | Validates password requirements (length, complexity, expiration) |
| **CloudTrail Logging** | A.12.4.1 | Verifies audit logging with log file validation |

### Coming in Next 6 Weeks

- 📈 **10+ Additional Tests** - VPC, RDS, Lambda, KMS, Secrets Manager
- 📊 **PDF Reports** - Executive summaries with charts and trend analysis
- 📧 **Email Notifications** - Scheduled scans with automated alerts
- 🛡️ **SOC 2 Framework** - Type I and Type II compliance testing
- 📉 **Historical Trends** - Track compliance scores over time
- 🔄 **CI/CD Integration** - GitHub Actions, GitLab CI, Jenkins plugins
- 🌍 **Multi-Cloud** - Azure and GCP support

---

## 💰 Pricing

### Early Access - Limited to 50 Founders

|  | Early Access (Founder) | Regular Price |
|---|------------------------|---------------|
| **Monthly** | €99 | €299 |
| **Annual** | €1,188 | €3,588 |
| **Savings** | **€2,400/year** | — |
| **Price Guarantee** | **Locked Forever 🔒** | Subject to increase |

### What's Included

✅ All current features (4 compliance tests)
✅ All features releasing in next 6 weeks
✅ Unlimited AWS accounts
✅ Unlimited test executions
✅ JSON, Markdown, and PDF reports
✅ Priority support

### Founder Benefits 🏆

- 💰 **Price locked at €99/month forever** - Even when we raise prices
- 🏆 **Founder badge** on your profile
- 🎯 **Priority feature requests** - Direct influence on roadmap
- 💬 **Direct Slack channel** access to engineering team
- ♾️ **Lifetime updates** included

### Get Early Access

📧 **Email**: founders@compl.io
🌐 **Website**: https://compl.io/early-access

Limited to **first 50 customers** only. Price increases to €299/month after launch.

---

## 🔐 Security

Complio is built with security-first principles:

- **Encrypted at Rest**: AES-256 encryption for all credentials
- **Key Derivation**: PBKDF2 with 480,000 iterations (OWASP recommended)
- **Secure Permissions**: All config files set to `chmod 600` (owner-only)
- **Zero Logging**: Credentials never logged, filtered from all output
- **Read-Only**: Only requires read permissions on AWS resources
- **Signed Evidence**: SHA-256 cryptographic signatures for tamper detection

---

## 📚 Documentation

- **[Installation Guide](docs/INSTALLATION.md)** - Detailed installation instructions
- **[Quick Start](QUICKSTART.md)** - Get started in 5 minutes
- **[Testing Guide](TESTING_GUIDE.md)** - Comprehensive testing documentation
- **[Licensing Guide](docs/LICENSING.md)** - License activation and management
- **[Development Guide](docs/DEVELOPMENT.md)** - Contributing and DEV MODE

---

## 🛠️ Development

### Requirements

- Python 3.11+
- Poetry (package manager)
- AWS account with credentials

### Setup

```bash
# Clone repository
git clone https://github.com/complio/complio.git
cd complio

# Install dependencies
poetry install

# Run tests
poetry run pytest -v

# Expected: 131 passed (includes security audit)
```

### DEV MODE (for contributors)

Three bypass mechanisms for testing without a backend:

```bash
# 1. Environment variable (recommended)
export COMPLIO_DEV_MODE=true
complio scan  # Works without license

# 2. Test license keys
complio activate --license-key TEST-TEST-TEST-TEST

# 3. Offline mode with localhost API
export COMPLIO_LICENSE_API_URL=http://localhost:8000
```

See [DEVELOPMENT.md](docs/DEVELOPMENT.md) for details.

---

## 📊 Development Status

**Current Phase**: Week 4/10 - MVP Complete
**Status**: ✅ Core compliance testing framework operational

### Completed Milestones

- ✅ **Week 1**: Secure credential encryption and storage
- ✅ **Week 2**: Interactive CLI with rich terminal output
- ✅ **Week 3**: AWS connector with boto3 integration
- ✅ **Week 4**:
  - 4 compliance tests (S3, EC2, IAM, CloudTrail)
  - Test runner with parallel execution
  - Report generation (JSON and Markdown)
  - Rich CLI with progress bars
  - Early Access licensing system

**Test Coverage**: 131 tests passing (includes security audit)

### Roadmap

- **Week 5**: Expand to 10+ compliance tests
- **Week 6**: PDF report generation with charts
- **Week 7**: Email notifications and scheduling
- **Week 8**: SOC 2 compliance framework
- **Week 9**: Historical trend analysis
- **Week 10**: CI/CD integration and multi-cloud support

---

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

### Development Setup

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes with tests
4. Run linters and tests (`poetry run black . && poetry run pytest`)
5. Commit your changes (`git commit -m 'Add amazing feature'`)
6. Push to the branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Support

- **Email**: support@compl.io
- **Issues**: https://github.com/complio/complio/issues
- **Discussions**: https://github.com/complio/complio/discussions

---

## ⭐ Show Your Support

If you find Complio useful, please consider:

- ⭐ Starring the repository
- 🐦 Sharing on social media
- 📝 Writing a blog post or tutorial
- 🎯 Becoming an Early Access founder

---

**Built with ❤️ by the Complio Team**
