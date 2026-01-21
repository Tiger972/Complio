# Complio - ISO 27001 Compliance Scanner for AWS

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Tests](https://img.shields.io/badge/tests-40-success)](https://github.com/Tiger972/complio)

```
 ██████╗ ██████╗ ███╗   ███╗██████╗ ██╗     ██╗ ██████╗
██╔════╝██╔═══██╗████╗ ████║██╔══██╗██║     ██║██╔═══██╗
██║     ██║   ██║██╔████╔██║██████╔╝██║     ██║██║   ██║
██║     ██║   ██║██║╚██╔╝██║██╔═══╝ ██║     ██║██║   ██║
╚██████╗╚██████╔╝██║ ╚═╝ ██║██║     ███████╗██║╚██████╔╝
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝╚═╝     ╚══════╝╚═╝ ╚═════╝
```

**Open source automated compliance testing for AWS infrastructure against ISO 27001:2022 controls.**

Complio helps DevSecOps teams pass audits faster by automating infrastructure compliance checks, providing actionable remediation guidance, and generating audit-ready evidence reports.

---

## 🎯 Features

- ✅ **40 ISO 27001:2022 Tests** - Comprehensive coverage across encryption, network, IAM, and logging
- ⚡ **Fast Scans** - Parallel execution with progress tracking
- 📊 **Multiple Report Formats** - JSON and Markdown reports with SHA-256 signed evidence
- 📈 **Scan History** - Track compliance over time and compare results
- 🔒 **Read-Only** - Uses standard AWS CLI credentials, requires only read permissions
- 🎨 **Beautiful CLI** - Rich terminal output with color-coded results

---

## 🚀 Quick Start

### Prerequisites

- Python 3.11 or higher
- AWS CLI configured (`aws configure`)
- AWS credentials with read-only access

### Installation

```bash
pip install complio
```

### First Scan

```bash
# Configure AWS CLI if not already done
aws configure

# Run your first compliance scan
complio scan

# Scan specific region
complio scan --region eu-west-3

# Use specific AWS profile
complio scan --profile production
```

**Example Output:**

```
╔════════════════════════════════════════════════════════╗
║              Compliance Scan Complete                  ║
╚════════════════════════════════════════════════════════╝

Summary
───────────────────────────────────────────────────────
Overall Score:    92%  ✅ COMPLIANT
Total Tests:      40
Passed:           ✅ 37
Failed:           ❌ 3
Execution Time:   4.2s

Test Results by Category
───────────────────────────────────────────────────────
🔐 Encryption & Data Security     (12/12) 100%  ✅
🌐 Network Security                (9/11)  82%   ⚠️
👤 Identity & Access Management    (7/7)   100%  ✅
📊 Logging & Monitoring            (9/10)  90%   ✅
```

---

## 📦 Complete Test Coverage (40 Tests)

### 🔐 Encryption & Data Security (12 tests)

| # | Test | ISO Control | Description |
|---|------|-------------|-------------|
| 1 | **S3 Bucket Encryption** | A.8.2 | Validates S3 bucket encryption (AES-256, KMS) |
| 2 | **S3 Versioning** | A.8.13 | Checks S3 bucket versioning for data recovery |
| 3 | **EBS Volume Encryption** | A.8.2 | Verifies EBS volume encryption at rest |
| 4 | **RDS Instance Encryption** | A.8.2 | Validates RDS database encryption |
| 5 | **DynamoDB Encryption** | A.8.2 | Checks DynamoDB table encryption (KMS) |
| 6 | **ElastiCache Encryption** | A.8.24 | Verifies Redis/Memcached encryption |
| 7 | **Redshift Encryption** | A.8.24 | Validates Redshift cluster encryption |
| 8 | **EFS Encryption** | A.8.11 | Checks EFS file system encryption |
| 9 | **Backup Encryption** | A.8.24 | Verifies AWS Backup vault encryption |
| 10 | **Secrets Manager Encryption** | A.8.2 | Validates Secrets Manager KMS encryption |
| 11 | **SNS Topic Encryption** | A.8.24 | Checks SNS topic encryption with KMS |
| 12 | **CloudWatch Logs Encryption** | A.8.24 | Verifies CloudWatch log group encryption |

### 🌐 Network Security (11 tests)

| # | Test | ISO Control | Description |
|---|------|-------------|-------------|
| 13 | **EC2 Security Groups** | A.8.20 | Detects overly permissive rules (SSH, RDP) |
| 14 | **Network ACLs** | A.8.20 | Validates NACL configuration |
| 15 | **S3 Public Access Block** | A.8.22 | Checks S3 public access block settings |
| 16 | **VPC Flow Logs** | A.8.15 | Verifies VPC flow logs enabled |
| 17 | **WAF Configuration** | A.8.20 | Checks WAF WebACL rules and logging |
| 18 | **API Gateway Security** | A.8.22 | Validates API Gateway auth & throttling |
| 19 | **CloudFront HTTPS** | A.8.24 | Enforces HTTPS for distributions |
| 20 | **VPN Security** | A.8.22 | Checks VPN tunnel encryption |
| 21 | **Transit Gateway Security** | A.8.22 | Validates Transit Gateway settings |
| 22 | **VPC Endpoint Security** | A.8.22 | Checks VPC endpoint policies |
| 23 | **Network Firewall** | A.8.20 | Verifies AWS Network Firewall deployment |

### 👤 Identity & Access Management (7 tests)

| # | Test | ISO Control | Description |
|---|------|-------------|-------------|
| 24 | **IAM Password Policy** | A.9.4.3 | Validates password requirements |
| 25 | **MFA Enforcement** | A.9.4.3 | Checks MFA enabled for IAM users |
| 26 | **Root Account Protection** | A.9.2.1 | Verifies root account MFA |
| 27 | **IAM Access Key Rotation** | A.9.2.4 | Validates key age (max 90 days) |
| 28 | **IAM User Permissions** | A.9.2.3 | Checks excessive privileges |
| 29 | **IAM Role Trust Policies** | A.9.2.5 | Validates role trust relationships |
| 30 | **KMS Key Rotation** | A.8.24 | Checks KMS key rotation |

### 📊 Logging & Monitoring (10 tests)

| # | Test | ISO Control | Description |
|---|------|-------------|-------------|
| 31 | **CloudTrail Logging** | A.8.15 | Verifies multi-region CloudTrail |
| 32 | **CloudTrail Log Validation** | A.8.16 | Checks log file validation enabled |
| 33 | **CloudTrail Encryption** | A.8.24 | Validates log encryption with KMS |
| 34 | **CloudWatch Log Retention** | A.8.15 | Ensures retention policies (90+ days) |
| 35 | **CloudWatch Alarms** | A.8.16 | Checks alarm configuration |
| 36 | **AWS Config Enabled** | A.8.16 | Verifies Config recording |
| 37 | **GuardDuty Enabled** | A.8.16 | Checks GuardDuty threat detection |
| 38 | **Security Hub Enabled** | A.8.16 | Validates Security Hub |
| 39 | **EventBridge Rules** | A.8.16 | Checks security event rules |
| 40 | **VPC Flow Logs Coverage** | A.8.15 | Verifies comprehensive coverage |

**All tests mapped to ISO 27001:2022 Annex A controls (A.8.x, A.9.x)**

---

## 📖 Usage

### Commands

```bash
# Run compliance scan
complio scan [OPTIONS]

# View scan history
complio history [OPTIONS]

# Compare two scans
complio compare <scan-id-1> <scan-id-2>

# Clear scan history
complio clear-history
```

### Scan Options

```bash
# Scan specific region
complio scan --region us-east-1

# Use specific AWS profile
complio scan --profile production

# Save report to file
complio scan --output report.json --format json
complio scan --output report.md --format markdown

# Run in parallel (faster)
complio scan --parallel

# Scan all regions
complio scan --all-regions

# List available tests
complio scan --list-tests
```

### History & Comparison

```bash
# View past scans
complio history

# Show last 10 scans
complio history --limit 10

# Compare two scans to see changes
complio compare scan-abc123 scan-def456

# Clear old scan history
complio clear-history
```

---

## 🔧 Configuration

Complio uses standard AWS CLI credentials from `~/.aws/credentials` and `~/.aws/config`.

### AWS Permissions

Complio requires **read-only** access to AWS services. Example IAM policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketEncryption",
        "s3:GetBucketVersioning",
        "s3:GetBucketPublicAccessBlock",
        "s3:ListAllMyBuckets",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:DescribeVpcs",
        "ec2:DescribeFlowLogs",
        "rds:DescribeDBInstances",
        "dynamodb:DescribeTable",
        "iam:GetAccountPasswordPolicy",
        "iam:ListUsers",
        "iam:ListVirtualMFADevices",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "logs:DescribeLogGroups",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "guardduty:ListDetectors",
        "securityhub:DescribeHub",
        "wafv2:ListWebACLs"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## 🛡️ Security

- **Read-Only Operations**: All tests perform read-only API calls
- **No Data Collection**: No data is sent to external servers
- **Local Storage**: Scan results stored locally in `~/.complio/history`
- **AWS Standard Auth**: Uses boto3 standard credential chain

---

## 📊 Report Formats

### JSON Report

```bash
complio scan --output report.json --format json
```

Structured JSON with:
- Overall compliance score
- Per-test results with pass/fail status
- Evidence data with SHA-256 signatures
- Findings with remediation steps
- Metadata (timestamp, region, AWS account)

### Markdown Report

```bash
complio scan --output report.md --format markdown
```

Human-readable Markdown with:
- Executive summary
- Test results by category
- Detailed findings with remediation
- Evidence references

---

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

### Development Setup

```bash
# Clone repository
git clone https://github.com/Tiger972/complio.git
cd complio

# Install with Poetry
poetry install

# Run tests
poetry run pytest

# Run linters
poetry run black .
poetry run ruff check .
poetry run mypy complio
```

### Running Tests

```bash
# All tests
poetry run pytest

# Unit tests only
poetry run pytest tests/unit

# Integration tests (requires AWS credentials)
poetry run pytest tests/integration

# With coverage
poetry run pytest --cov=complio --cov-report=html
```

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Support

- **Issues**: [GitHub Issues](https://github.com/Tiger972/complio/issues)
- **Email**: andy.piquonne@complio.tech
- **Documentation**: [GitHub Wiki](https://github.com/Tiger972/complio/wiki)

---

## ⭐ Show Your Support

If you find Complio useful, please consider:

- ⭐ Starring the repository
- 🐛 Reporting bugs and suggesting features
- 📝 Contributing code or documentation
- 📢 Sharing with your network

---

## 🗺️ Roadmap

- [ ] PDF report generation
- [ ] HTML dashboard
- [ ] CI/CD integrations (GitHub Actions, GitLab CI)
- [ ] Additional compliance frameworks (SOC 2, HIPAA, NIST)
- [ ] Multi-cloud support (Azure, GCP)
- [ ] Custom test creation
- [ ] Slack/Email notifications

---

## 📝 Changelog

See [CHANGELOG.md](CHANGELOG.md) for details on releases.

---

**Built with ❤️ for the DevSecOps community**
