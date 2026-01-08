# Licensing Guide

This guide explains Complio's licensing model, pricing tiers, activation process, and license management.

---

## Table of Contents

- [Overview](#overview)
- [Pricing Tiers](#pricing-tiers)
- [Early Access Program](#early-access-program)
- [License Activation](#license-activation)
- [Managing Your License](#managing-your-license)
- [Offline Mode](#offline-mode)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)

---

## Overview

Complio uses a subscription-based licensing model with feature gating per tier. All licenses include:

- Automated compliance scanning
- Unlimited AWS accounts
- Unlimited test executions
- JSON and Markdown reports
- Priority support

**License Storage**: Licenses are cached locally at `~/.complio/license.json` for offline usage with a 7-day grace period.

---

## Pricing Tiers

### FREE Tier

**Price**: €0/month

**Features**:
- Access to CLI commands
- Credential management
- View documentation

**Limitations**:
- ❌ No compliance scanning
- ❌ No reports
- ❌ No test execution

**Use Case**: Evaluation and exploration

---

### EARLY ACCESS Tier (Founder Program)

**Price**: €99/month (**Limited to first 50 customers**)
**Regular Price**: €299/month (after founder program)

**Everything in FREE, plus**:
- ✅ All 4 compliance tests
- ✅ Parallel test execution
- ✅ JSON & Markdown reports
- ✅ Multi-profile support
- ✅ Multi-region support
- ✅ All features releasing in next 6 weeks

**Founder Benefits** 🏆:
- **€99/month locked forever** - Even when regular price increases to €299
- **Founder badge** on profile
- **Priority feature requests** - Direct influence on roadmap
- **Direct Slack access** to engineering team
- **Lifetime updates** included
- **€2,400/year savings** compared to regular price

**Annual Savings**: €2,400/year (€3,588 - €1,188)

**Get Early Access**:
- 📧 Email: founders@compl.io
- 🌐 Website: https://compl.io/early-access

---

### PRO Tier (Coming Soon)

**Price**: €299/month (regular price after launch)

**Everything in EARLY ACCESS, plus**:
- All current and future compliance tests (40+ tests)
- PDF report generation
- Email notifications
- Scheduled scanning
- Historical trend analysis

---

### ENTERPRISE Tier (Coming Q1 2026)

**Price**: Custom pricing

**Everything in PRO, plus**:
- Multi-cloud support (Azure, GCP)
- SOC 2 compliance framework
- API access
- SSO integration
- Multi-user support
- Audit logs
- Custom tests
- Dedicated support
- SLA guarantees

**Contact**: enterprise@compl.io

---

## Early Access Program

### Why Join as a Founder?

**Price Protection**:
- Lock in €99/month forever
- Regular price will be €299/month
- Save €200/month = €2,400/year

**Influence Product**:
- Priority feature requests
- Direct feedback to engineering
- Shape the roadmap

**Community Access**:
- Private Slack channel
- Exclusive webinars
- Early access to new features

### Eligibility

✅ **Limited to first 50 customers only**
✅ Monthly or annual billing
✅ Cancel anytime (price guarantee remains if you rejoin)
✅ All features included

### How to Join

1. **Apply for Early Access**:
   - Email: founders@compl.io
   - Website: https://compl.io/early-access

2. **Receive License Key**:
   - Format: `XXXX-XXXX-XXXX-XXXX`
   - Sent via email within 24 hours

3. **Activate License**:
   ```bash
   complio activate --license-key YOUR-LICENSE-KEY
   ```

4. **Start Scanning**:
   ```bash
   complio scan
   ```

---

## License Activation

### Step 1: Get License Key

After purchasing, you'll receive a license key via email:
- Format: `XXXX-XXXX-XXXX-XXXX`
- Example: `AB12-CD34-EF56-GH78`

**Keep it secure** - treat like a password.

### Step 2: Activate License

```bash
complio activate --license-key YOUR-LICENSE-KEY
```

**Example**:
```bash
complio activate --license-key AB12-CD34-EF56-GH78

# Output:
# 🔐 Validating license key...
#
# ╔════════════════════════════════════════╗
# ║      🎉 WELCOME, FOUNDER! 🎉           ║
# ╚════════════════════════════════════════╝
#
# Tier: EARLY_ACCESS
# Price: €99/month (locked forever)
# Email: founder@example.com
# Status: 🏆 FOUNDER BADGE
#
# You're one of the first 50 customers!
# Annual Savings: €2,400/year
#
# ✅ License activated successfully!
```

### Step 3: Verify Activation

```bash
complio license

# Shows:
# - Current tier
# - Active features
# - Expiration date
# - Founder status
```

---

## Managing Your License

### Check License Status

```bash
complio license
```

Displays:
- License tier
- Active features
- Expiration date (if applicable)
- Founder badge status
- Annual savings

### Deactivate License

To move license to another machine:

```bash
complio deactivate

# Prompts for confirmation:
# Are you sure you want to deactivate this license? [y/N]: y
#
# ✅ License deactivated successfully
#
# The license has been removed from this machine.
# Your license key remains valid and can be used
# on this or other machines.
```

**Note**: License remains valid - just removed from local cache.

### Move License to Another Machine

1. **On old machine** (optional):
   ```bash
   complio deactivate
   ```

2. **On new machine**:
   ```bash
   complio activate --license-key YOUR-LICENSE-KEY
   ```

**Multi-Machine Usage**:
- **Early Access**: 3 concurrent activations
- **Pro**: 5 concurrent activations
- **Enterprise**: Unlimited activations

---

## Offline Mode

### How It Works

Licenses are cached locally for **7 days** after activation, allowing offline usage:

1. **First activation** (online):
   ```bash
   complio activate --license-key YOUR-KEY
   # Validates with API, caches license
   ```

2. **Offline usage** (up to 7 days):
   ```bash
   complio scan
   # Uses cached license, no internet required
   ```

3. **After 7 days**:
   - Complio attempts to refresh license
   - If offline, uses stale cache with warning
   - Scans still work with stale cache

### Cache Location

```bash
~/.complio/license.json
```

**Security**: File permissions set to `chmod 600` (owner-only)

### Grace Period

If license expires while offline:
- 7-day grace period to renew
- Scans continue working
- Warning displayed during execution

---

## Troubleshooting

### License Activation Fails

**Problem**: `Invalid license key` or `License key not recognized`

**Solutions**:

1. **Check key format**:
   - Must be: `XXXX-XXXX-XXXX-XXXX`
   - All uppercase
   - No spaces

2. **Verify license status**:
   - Email support@compl.io with:
     - Last 4 characters of key
     - Email used for purchase

3. **Check internet connection**:
   ```bash
   curl https://api.compl.io/health
   ```

4. **Try again**:
   ```bash
   complio activate --license-key YOUR-KEY
   ```

---

### License API Unreachable

**Problem**: `Could not reach license API`

**Solutions**:

1. **Check internet**:
   ```bash
   ping google.com
   ```

2. **Check firewall**:
   - Ensure `api.compl.io` is not blocked
   - Port 443 (HTTPS) must be open

3. **Use cached license** (if already activated):
   - Scans work for 7 days offline
   - `complio scan` will use cache

4. **Retry later**:
   - API may be temporarily down
   - Check status: https://status.compl.io

---

### License Expired

**Problem**: `License expired on YYYY-MM-DD`

**Solutions**:

1. **Renew subscription**:
   - Email: billing@compl.io
   - Update payment method

2. **Reactivate**:
   ```bash
   complio activate --license-key YOUR-KEY
   ```

3. **Downgrade to FREE**:
   ```bash
   complio deactivate
   ```

---

### Feature Not Available

**Problem**: `Feature 'scanning' requires EARLY_ACCESS tier`

**Solutions**:

1. **Check current tier**:
   ```bash
   complio license
   ```

2. **Upgrade**:
   - Visit: https://compl.io/early-access
   - Email: founders@compl.io

3. **Activate license** (if purchased):
   ```bash
   complio activate --license-key YOUR-KEY
   ```

---

## FAQ

### Can I cancel anytime?

Yes. Cancel anytime - no questions asked. Your data and configurations remain on your machine.

### What happens if I cancel?

- License remains valid until end of billing period
- After expiration, reverts to FREE tier
- Can reactivate with same key if within grace period

### Do founder prices increase?

**No**. Founder price is **locked forever at €99/month**, even when regular price increases to €299/month.

### Can I use one license on multiple machines?

Yes:
- **Early Access**: 3 concurrent machines
- **Pro**: 5 concurrent machines
- **Enterprise**: Unlimited machines

### Is there a free trial?

Yes - use **DEV_MODE** for testing:

```bash
export COMPLIO_DEV_MODE=true
complio scan
```

Or test license keys:
```bash
complio activate --license-key TEST-TEST-TEST-TEST
```

### What payment methods are accepted?

- Credit/Debit cards (Visa, Mastercard, Amex)
- Bank transfer (annual plans only)
- Purchase orders (Enterprise only)

### Is there an annual plan discount?

Yes - contact sales@compl.io for annual pricing.

### Can I get a refund?

Yes - 30-day money-back guarantee, no questions asked.

---

## Support

**License Issues**:
- Email: licensing@compl.io
- Response time: < 24 hours

**Billing Questions**:
- Email: billing@compl.io
- Response time: < 48 hours

**General Support**:
- Email: support@compl.io
- Issues: https://github.com/complio/complio/issues

---

**Last Updated**: 2025-12-29
**Version**: 0.1.0
