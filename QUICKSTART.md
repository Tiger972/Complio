# Complio - Quick Start Guide

Get up and running with Complio in 5 minutes.

---

## ⚡ Quick Installation

```bash
# 1. Clone repository
git clone https://github.com/Tiger972/Complio.git
cd Complio

# 2. Install dependencies
poetry install

# 3. Run Complio
poetry run complio
```

---

## 🎯 Essential Commands

### View Banner & Help
```bash
poetry run complio
```

### Configure AWS Credentials
```bash
# Interactive mode (recommended)
poetry run complio configure

# Non-interactive mode
poetry run complio configure \
  --profile production \
  --access-key AKIAIOSFODNN7EXAMPLE \
  --secret-key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \
  --password MySecurePassword123!
```

### List Profiles
```bash
poetry run complio list-profiles
```

### Remove Profile
```bash
# With confirmation
poetry run complio remove-profile staging

# Without confirmation
poetry run complio remove-profile staging --force
```

---

## 🧪 Run Tests

```bash
# All tests
poetry run pytest tests/ -v

# With coverage
poetry run pytest tests/ -v --cov=complio
```

---

## 📍 Where Are My Credentials?

```bash
# Credentials stored at:
~/.complio/credentials.enc

# Check file exists
ls -la ~/.complio/

# View (encrypted, not readable)
cat ~/.complio/credentials.enc
```

---

## 🔐 Security Features

- ✅ AES-256 encryption (Fernet)
- ✅ PBKDF2 with 480,000 iterations
- ✅ File permissions: 600 (owner read/write only)
- ✅ Zero credential logging
- ✅ Password masking in terminal
- ✅ Tamper detection (HMAC)

---

## 📊 Project Status

- ✅ Week 1: Credential Manager (32 tests passing)
- ✅ Week 2: Interactive CLI (14 tests passing + 4 banner tests)
- 🚀 **Total: 50 tests passing, 82% coverage**

---

## 🆘 Need Help?

```bash
# Any command help
poetry run complio <command> --help

# Examples:
poetry run complio configure --help
poetry run complio list-profiles --help
poetry run complio remove-profile --help
```

---

## 📚 Full Documentation

See [TESTING_GUIDE.md](./TESTING_GUIDE.md) for comprehensive testing instructions.

---

**Ready to secure your AWS infrastructure! 🚀**
