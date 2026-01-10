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

**Current Coverage**: 40 ISO 27001:2022 Annex A compliance tests
**Status**: Complete coverage across encryption, network, identity, and logging controls

---

## 🚀 Installation

### Via pip (Recommended)

```bash
pip install complio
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

### 2. Run Compliance Scan

```bash
# Scan all tests
complio scan

# Save report
complio scan --output report.json --format json
complio scan --output report.md --format markdown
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

## 📦 Features

### Core Capabilities

- 🔒 **Secure Credential Management** - AES-256 encrypted storage with PBKDF2 key derivation
- 🔍 **Compliance Testing** - 40 ISO 27001:2022 Annex A automated tests
- 📊 **Evidence Reports** - JSON and Markdown reports with SHA-256 signed evidence
- ⚡ **Parallel Execution** - Run multiple tests concurrently (10x faster)
- 🎨 **Rich CLI** - Beautiful terminal output with progress bars
- 🌍 **Multi-Region** - Scan across multiple AWS regions
- 👥 **Multi-Profile** - Manage multiple AWS accounts
- 🛡️ **Enterprise Security** - HMAC-signed licenses, path traversal prevention, rate limiting

### Complete Test Coverage (40 Tests)

#### 🔐 Encryption & Data Security (12 tests)

| # | Test | ISO 27001 Control | Description |
|---|------|-------------------|-------------|
| 1 | **S3 Bucket Encryption** | A.8.2 | Validates S3 bucket encryption (AES-256, KMS) |
| 2 | **S3 Versioning** | A.8.13 | Checks S3 bucket versioning for data recovery |
| 3 | **EBS Volume Encryption** | A.8.2 | Verifies EBS volume encryption at rest |
| 4 | **RDS Instance Encryption** | A.8.2 | Validates RDS database encryption |
| 5 | **DynamoDB Encryption** | A.8.2 | Checks DynamoDB table encryption (KMS) |
| 6 | **ElastiCache Encryption** | A.8.24 | Verifies Redis/Memcached at-rest & in-transit encryption |
| 7 | **Redshift Encryption** | A.8.24 | Validates Redshift cluster encryption |
| 8 | **EFS Encryption** | A.8.11 | Checks EFS file system encryption |
| 9 | **Backup Encryption** | A.8.24 | Verifies AWS Backup vault encryption |
| 10 | **Secrets Manager Encryption** | A.8.2 | Validates Secrets Manager KMS encryption |
| 11 | **SNS Topic Encryption** | A.8.24 | Checks SNS topic encryption with KMS |
| 12 | **CloudWatch Logs Encryption** | A.8.24 | Verifies CloudWatch log group encryption |

#### 🌐 Network Security (11 tests)

| # | Test | ISO 27001 Control | Description |
|---|------|-------------------|-------------|
| 13 | **EC2 Security Groups** | A.8.20 | Detects overly permissive rules (SSH, RDP, databases) |
| 14 | **Network ACLs** | A.8.20 | Validates NACL rule configuration and best practices |
| 15 | **S3 Public Access Block** | A.8.22 | Checks S3 bucket public access block settings |
| 16 | **VPC Flow Logs** | A.8.15 | Verifies VPC flow logs enabled for network monitoring |
| 17 | **WAF Configuration** | A.8.20 | Checks WAF WebACL rules and logging |
| 18 | **API Gateway Security** | A.8.22 | Validates API Gateway authentication, throttling, WAF |
| 19 | **CloudFront HTTPS** | A.8.24 | Enforces HTTPS for CloudFront distributions |
| 20 | **VPN Security** | A.8.22 | Checks VPN tunnel encryption and configuration |
| 21 | **Transit Gateway Security** | A.8.22 | Validates Transit Gateway security settings |
| 22 | **VPC Endpoint Security** | A.8.22 | Checks VPC endpoint policies and Private DNS |
| 23 | **Network Firewall** | A.8.20 | Verifies AWS Network Firewall deployment |

#### 👤 Identity & Access Management (7 tests)

| # | Test | ISO 27001 Control | Description |
|---|------|-------------------|-------------|
| 24 | **IAM Password Policy** | A.9.4.3 | Validates password requirements (length, complexity, expiration) |
| 25 | **MFA Enforcement** | A.9.4.3 | Checks MFA enabled for IAM users |
| 26 | **Root Account Protection** | A.9.2.1 | Verifies root account MFA and access key rotation |
| 27 | **IAM Access Key Rotation** | A.9.2.4 | Validates IAM access key age (max 90 days) |
| 28 | **IAM User Permissions** | A.9.2.3 | Checks excessive IAM user privileges |
| 29 | **IAM Role Trust Policies** | A.9.2.5 | Validates IAM role trust relationship security |
| 30 | **KMS Key Rotation** | A.8.24 | Checks KMS customer managed key rotation |

#### 📊 Logging & Monitoring (10 tests)

| # | Test | ISO 27001 Control | Description |
|---|------|-------------------|-------------|
| 31 | **CloudTrail Logging** | A.8.15 | Verifies multi-region CloudTrail enabled |
| 32 | **CloudTrail Log Validation** | A.8.16 | Checks CloudTrail log file validation enabled |
| 33 | **CloudTrail Encryption** | A.8.24 | Validates CloudTrail log encryption with KMS |
| 34 | **CloudWatch Log Retention** | A.8.15 | Ensures log groups have retention policies (90+ days) |
| 35 | **CloudWatch Alarms** | A.8.16 | Checks CloudWatch alarm configuration |
| 36 | **AWS Config Enabled** | A.8.16 | Verifies AWS Config recording configuration changes |
| 37 | **GuardDuty Enabled** | A.8.16 | Checks GuardDuty threat detection (S3, EKS, Malware) |
| 38 | **Security Hub Enabled** | A.8.16 | Validates Security Hub for centralized security monitoring |
| 39 | **EventBridge Rules** | A.8.16 | Checks EventBridge rules for critical security events |
| 40 | **VPC Flow Logs Coverage** | A.8.15 | Verifies comprehensive VPC flow log coverage |

**All tests mapped to ISO 27001:2022 controls (A.8.x, A.9.x)**

### Coming Soon

- 📊 **PDF Reports** - Executive summaries with charts and trend analysis
- 📧 **Email Notifications** - Scheduled scans with automated alerts
- 🛡️ **SOC 2 Framework** - Type I and Type II compliance testing
- 🌍 **Multi-Cloud** - Azure and GCP support

---

## 🔐 Security

Complio is built with security-first principles:

- **Encrypted at Rest**: AES-256 encryption for all credentials
- **Key Derivation**: PBKDF2 with 480,000 iterations (OWASP recommended)
- **Secure Permissions**: All config files set to `chmod 600` (owner-only)
- **Zero Logging**: Credentials never logged, filtered from all output
- **Read-Only**: Only requires read permissions on AWS resources
- **Signed Evidence**: SHA-256 cryptographic signatures for tamper detection
- **Path Traversal Prevention**: Strict validation on all file operations
- **Rate Limiting**: Client-side protection against brute-force attacks
- **HMAC Verification**: Cryptographic verification for license validation

**Security Audit**: All critical vulnerabilities fixed (3 CRITICAL, 2 MEDIUM issues resolved)

---

## 📚 Documentation

For more information, visit our complete documentation:

**📖 [Getting Started Guide](https://www.complio.tech/documentation/getting-started/introduction)**

---

## 📊 Development Status

**Current Phase**: Complete - 40 ISO 27001:2022 compliance tests ✅

### Completed Milestones

- ✅ **Phase 1**: 4 foundation tests
- ✅ **Phase 2**: 16 core tests (storage, security, identity)
- ✅ **Phase 3**: 20 advanced tests (network, encryption, monitoring)
- ✅ **Total**: 40 ISO 27001:2022 compliance tests
- ✅ Security audit and critical vulnerability fixes
- ✅ Comprehensive test suite (160+ tests)

**Test Coverage**: 160+ tests passing (40 compliance + 33 security + unit/integration tests)

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Support

**Email**: andy.piquonne@complio.tech

---

## ⭐ Show Your Support

If you find Complio useful, please consider:

- ⭐ Starring the repository
- 🐦 Sharing on social media
- 📝 Writing a blog post or tutorial

---

**Built with ❤️ by the Complio Team**
