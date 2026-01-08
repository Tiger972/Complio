# Production Deployment Guide

Complete guide for deploying Complio's production licensing system.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Step 1: Supabase Setup](#step-1-supabase-setup)
- [Step 2: Vercel Backend Deployment](#step-2-vercel-backend-deployment)
- [Step 3: Stripe Configuration](#step-3-stripe-configuration)
- [Step 4: Resend Email Setup](#step-4-resend-email-setup)
- [Step 5: End-to-End Testing](#step-5-end-to-end-testing)
- [Step 6: Production Launch](#step-6-production-launch)
- [Monitoring & Maintenance](#monitoring--maintenance)
- [Troubleshooting](#troubleshooting)

---

## Overview

This deployment guide covers the complete production licensing system:

**Flow:**
1. Customer pays via Stripe checkout (€99/month Early Access)
2. Stripe webhook → `/api/generate-license` on Vercel
3. Backend generates HMAC-signed license key
4. License stored in Supabase PostgreSQL
5. Email sent via Resend
6. Customer activates: `complio activate --license-key COMPL-XXXX...`
7. CLI validates via `/api/validate-license` for each scan

**Components:**
- **Backend**: `/home/user/complio-backend/` (Vercel serverless)
- **CLI**: `/home/user/Complio/` (Python package on PyPI)
- **Database**: Supabase (PostgreSQL with RLS)
- **Payments**: Stripe (webhooks + checkout)
- **Email**: Resend

---

## Architecture

```
┌─────────────┐
│   Customer  │
│   Payment   │
└──────┬──────┘
       │ Stripe Checkout
       ▼
┌─────────────────────────────────────┐
│  Stripe Webhook (checkout.completed) │
└──────┬──────────────────────────────┘
       │ POST to /api/generate-license
       ▼
┌──────────────────────────────────────┐
│   Vercel Backend (complio-backend)   │
│                                      │
│  1. Verify webhook signature         │
│  2. Generate license key             │
│  3. Sign with HMAC-SHA256           │
│  4. Store in Supabase               │
│  5. Send email via Resend           │
└──────┬───────────────────────────────┘
       │
       ▼
┌──────────────────┐     ┌──────────────┐
│   Supabase DB    │     │   Resend     │
│  (licenses +     │     │   (Email)    │
│   validations)   │     └──────────────┘
└──────────────────┘
       ▲
       │ POST /api/validate-license
       │
┌──────────────────────────────────────┐
│    Complio CLI (customer machine)    │
│                                      │
│  complio activate --license-key ...  │
│  complio scan                       │
└──────────────────────────────────────┘
```

---

## Prerequisites

**Required Accounts:**
- [x] GitHub account (for code hosting)
- [x] Vercel account (for backend hosting) - https://vercel.com/signup
- [x] Supabase account (for database) - https://supabase.com/dashboard
- [x] Stripe account (for payments) - https://dashboard.stripe.com/register
- [x] Resend account (for email) - https://resend.com/signup

**Required Tools:**
- [x] Git
- [x] Python 3.11+
- [x] Node.js 18+ (for Vercel CLI)
- [x] pip
- [x] curl (for testing)

**Domain Requirements:**
- Domain for email (e.g., `complio.tech`)
- Access to DNS settings for email verification

---

## Step 1: Supabase Setup

### 1.1 Create Supabase Project

1. Go to https://supabase.com/dashboard
2. Click "New Project"
3. Fill in:
   - **Project name**: `complio-production`
   - **Database password**: [Generate strong password, save securely]
   - **Region**: Choose closest to your users (e.g., `us-east-1`)
4. Click "Create new project" (takes ~2 minutes)

### 1.2 Create Database Tables

1. In Supabase Dashboard → SQL Editor
2. Click "New Query"
3. Paste the following SQL:

```sql
-- ============================================================================
-- Complio Licensing Database Schema
-- ============================================================================

-- Table: licenses
-- Stores all generated license keys with signatures
CREATE TABLE licenses (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  license_key TEXT UNIQUE NOT NULL,
  signature TEXT NOT NULL,
  email TEXT NOT NULL,
  tier TEXT NOT NULL CHECK (tier IN ('FREE', 'EARLY_ACCESS', 'PRO', 'ENTERPRISE')),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'CANCELLED', 'EXPIRED')),
  stripe_customer_id TEXT,
  stripe_session_id TEXT,
  stripe_subscription_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  validated_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ
);

-- Table: validations
-- Audit trail of all license validation attempts
CREATE TABLE validations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  license_key TEXT NOT NULL,
  success BOOLEAN NOT NULL,
  error_message TEXT,
  ip_address TEXT,
  user_agent TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for performance
CREATE INDEX idx_licenses_license_key ON licenses(license_key);
CREATE INDEX idx_licenses_email ON licenses(email);
CREATE INDEX idx_licenses_status ON licenses(status);
CREATE INDEX idx_licenses_tier ON licenses(tier);
CREATE INDEX idx_licenses_validated_at ON licenses(validated_at);

CREATE INDEX idx_validations_license_key ON validations(license_key);
CREATE INDEX idx_validations_created_at ON validations(created_at);
CREATE INDEX idx_validations_success ON validations(success);

-- Enable Row Level Security
ALTER TABLE licenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE validations ENABLE ROW LEVEL SECURITY;

-- Policies (service_role bypasses RLS automatically)
-- These ensure only backend with service_role key can access data
CREATE POLICY "Service role full access licenses" ON licenses
  FOR ALL USING (auth.role() = 'service_role');

CREATE POLICY "Service role full access validations" ON validations
  FOR ALL USING (auth.role() = 'service_role');

-- Grant permissions
GRANT ALL ON licenses TO service_role;
GRANT ALL ON validations TO service_role;
```

4. Click "Run" (bottom right)
5. Verify success: Should see "Success. No rows returned"

### 1.3 Get API Credentials

1. In Supabase Dashboard → Settings → API
2. Copy the following (save securely):
   - **Project URL**: `https://xxxxx.supabase.co`
   - **anon public** key: (not needed for backend)
   - **service_role** key: (⚠️ KEEP SECRET - has full database access)

### 1.4 Test Database Connection

```bash
# Using curl to test
curl 'https://YOUR-PROJECT.supabase.co/rest/v1/licenses?select=*' \
  -H "apikey: YOUR-SERVICE-ROLE-KEY" \
  -H "Authorization: Bearer YOUR-SERVICE-ROLE-KEY"

# Expected: {"message":"The result contains 0 rows"}
```

---

## Step 2: Vercel Backend Deployment

### 2.1 Install Vercel CLI

```bash
npm install -g vercel

# Login to Vercel
vercel login
```

### 2.2 Prepare Backend Code

```bash
cd /home/user/complio-backend

# Verify all files exist
ls -la
# Should see: api/, lib/, requirements.txt, vercel.json, .env.example, README.md

# Create .env file (for local testing)
cp .env.example .env
```

### 2.3 Generate License Signing Key

This is the secret key used to sign licenses with HMAC-SHA256:

```bash
# Generate 256-bit (64 hex chars) signing key
openssl rand -hex 32

# Example output: a3f2e1d4b5c6a7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2
# SAVE THIS SECURELY - needed for both license generation and validation
```

### 2.4 Configure Environment Variables

Edit `/home/user/complio-backend/.env`:

```bash
# Stripe (get from Step 3)
STRIPE_SECRET_KEY=sk_live_...
STRIPE_WEBHOOK_SECRET=whsec_...

# Supabase (from Step 1.3)
SUPABASE_URL=https://xxxxx.supabase.co
SUPABASE_SERVICE_KEY=eyJhbGc...

# License signing key (from Step 2.3)
LICENSE_SIGNING_KEY=a3f2e1d4b5c6a7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2

# Resend (get from Step 4)
RESEND_API_KEY=re_...
```

### 2.5 Deploy to Vercel

```bash
cd /home/user/complio-backend

# Deploy to production
vercel --prod

# Expected output:
# 🔍  Inspect: https://vercel.com/xxx
# ✅  Production: https://complio-backend.vercel.app [copied to clipboard]
```

### 2.6 Set Environment Variables in Vercel

**Option A: Via Vercel CLI**

```bash
# Set each environment variable
vercel env add STRIPE_SECRET_KEY production
# Paste value when prompted

vercel env add STRIPE_WEBHOOK_SECRET production
vercel env add SUPABASE_URL production
vercel env add SUPABASE_SERVICE_KEY production
vercel env add LICENSE_SIGNING_KEY production
vercel env add RESEND_API_KEY production
```

**Option B: Via Vercel Dashboard**

1. Go to https://vercel.com/dashboard
2. Select your project: `complio-backend`
3. Settings → Environment Variables
4. Add each variable:
   - Key: `STRIPE_SECRET_KEY`
   - Value: `sk_live_...`
   - Environment: Production ✓
   - Click "Save"
5. Repeat for all 6 variables

### 2.7 Redeploy with Environment Variables

```bash
# After adding env vars, redeploy
vercel --prod

# Verify deployment
curl https://complio-backend.vercel.app/
# Expected: 404 (root path not defined - this is OK)
```

### 2.8 Test API Endpoints

```bash
# Test validation endpoint (should fail - no license yet)
curl -X POST https://complio-backend.vercel.app/api/validate-license \
  -H "Content-Type: application/json" \
  -d '{"license_key": "TEST-TEST-TEST-TEST"}'

# Expected: {"valid": false, "error": "License key not found"}
```

---

## Step 3: Stripe Configuration

### 3.1 Create Stripe Product

1. Go to https://dashboard.stripe.com/products
2. Click "Add product"
3. Fill in:
   - **Name**: `Complio Early Access`
   - **Description**: `Compliance-as-Code for AWS - Founder Program`
   - **Pricing model**: Recurring
   - **Price**: `€99.00 EUR`
   - **Billing period**: Monthly
4. Click "Save product"
5. **Copy Product ID**: `prod_xxxxx` (save for later)

### 3.2 Create Stripe Checkout

Create a checkout page for customers to purchase:

```bash
# Via Stripe Dashboard:
# 1. Products → [Your Product] → "Create payment link"
# 2. Configure:
#    - Quantity: 1 (fixed)
#    - After payment: Redirect to https://compl.io/success
#    - Metadata: tier=EARLY_ACCESS
# 3. Copy payment link: https://buy.stripe.com/xxxxx
```

### 3.3 Configure Webhook

1. Go to https://dashboard.stripe.com/webhooks
2. Click "Add endpoint"
3. Fill in:
   - **Endpoint URL**: `https://complio-backend.vercel.app/api/generate-license`
   - **Description**: `Complio license generation`
   - **Events to send**: Select `checkout.session.completed`
4. Click "Add endpoint"
5. **Copy Webhook Signing Secret**: `whsec_xxxxx`
6. Update `.env` and Vercel environment variable `STRIPE_WEBHOOK_SECRET`

### 3.4 Test Webhook (Test Mode)

```bash
# Install Stripe CLI
brew install stripe/stripe-brew/stripe
# or: https://stripe.com/docs/stripe-cli

# Login
stripe login

# Forward webhooks to local backend (for testing)
stripe listen --forward-to https://complio-backend.vercel.app/api/generate-license

# In another terminal, trigger test event
stripe trigger checkout.session.completed

# Expected output in first terminal:
# ✅ Webhook received: checkout.session.completed
```

### 3.5 Get Stripe API Keys

1. Go to https://dashboard.stripe.com/apikeys
2. Copy:
   - **Publishable key**: `pk_live_xxxxx` (for frontend)
   - **Secret key**: `sk_live_xxxxx` (for backend)
3. Update `.env` and Vercel environment variable `STRIPE_SECRET_KEY`

---

## Step 4: Resend Email Setup

### 4.1 Create Resend Account

1. Go to https://resend.com/signup
2. Sign up with email
3. Verify email address

### 4.2 Add Domain

1. In Resend Dashboard → Domains
2. Click "Add Domain"
3. Enter your domain: `complio.tech`
4. Copy DNS records provided:

```
Type: TXT
Name: resend._domainkey
Value: p=MIGfMA0GCS...
```

5. Add DNS records to your domain provider (e.g., Cloudflare, Namecheap)
6. Wait for verification (usually 5-10 minutes)
7. Click "Verify" in Resend Dashboard

### 4.3 Create API Key

1. In Resend Dashboard → API Keys
2. Click "Create API Key"
3. Fill in:
   - **Name**: `complio-backend-production`
   - **Permission**: Full access
4. Copy API key: `re_xxxxx`
5. Update `.env` and Vercel environment variable `RESEND_API_KEY`

### 4.4 Test Email Sending

```bash
# Using curl to test
curl -X POST https://api.resend.com/emails \
  -H "Authorization: Bearer re_xxxxx" \
  -H "Content-Type: application/json" \
  -d '{
    "from": "Complio <licenses@complio.tech>",
    "to": ["your-email@example.com"],
    "subject": "Test Email",
    "html": "<strong>It works!</strong>"
  }'

# Expected: {"id":"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"}
# Check your inbox!
```

---

## Step 5: End-to-End Testing

### 5.1 Test License Generation (Manual)

Simulate Stripe webhook to test license generation:

```bash
# Create fake checkout session payload
cat > test_webhook.json <<EOF
{
  "type": "checkout.session.completed",
  "data": {
    "object": {
      "id": "cs_test_123",
      "customer": "cus_test_123",
      "customer_details": {
        "email": "test@example.com"
      },
      "metadata": {
        "tier": "EARLY_ACCESS"
      },
      "subscription": "sub_test_123"
    }
  }
}
EOF

# Sign and send webhook (requires Stripe CLI)
stripe trigger checkout.session.completed \
  --override customer_email=test@example.com

# Expected:
# 1. License generated in Supabase
# 2. Email sent to test@example.com
# 3. Check Vercel logs: vercel logs --follow
```

### 5.2 Verify Database Entry

```bash
# Query Supabase for new license
curl 'https://YOUR-PROJECT.supabase.co/rest/v1/licenses?email=eq.test@example.com' \
  -H "apikey: YOUR-SERVICE-ROLE-KEY" \
  -H "Authorization: Bearer YOUR-SERVICE-ROLE-KEY"

# Expected:
# [{
#   "license_key": "COMPL-XXXX-XXXX-XXXX-XXXX",
#   "email": "test@example.com",
#   "tier": "EARLY_ACCESS",
#   "status": "ACTIVE",
#   ...
# }]
```

### 5.3 Test CLI Activation

```bash
# Install Complio CLI (if not already)
pip install complio

# Activate with generated license key
complio activate --license-key COMPL-XXXX-XXXX-XXXX-XXXX

# Expected output:
# 🔐 Validating license key...
#
# ╔════════════════════════════════════════╗
# ║      🎉 WELCOME, FOUNDER! 🎉           ║
# ╚════════════════════════════════════════╝
#
# Tier: EARLY_ACCESS
# Email: test@example.com
# Status: ACTIVE
#
# ✅ License activated successfully!
```

### 5.4 Test License Validation

```bash
# Run scan to trigger validation
complio scan --region us-east-1

# Expected:
# - License validated via API
# - Scan executes successfully
# - Check Supabase validations table for audit log
```

### 5.5 Verify Validation Audit Log

```bash
# Query validations table
curl 'https://YOUR-PROJECT.supabase.co/rest/v1/validations?license_key=eq.COMPL-XXXX-XXXX-XXXX-XXXX' \
  -H "apikey: YOUR-SERVICE-ROLE-KEY" \
  -H "Authorization: Bearer YOUR-SERVICE-ROLE-KEY"

# Expected:
# [{
#   "license_key": "COMPL-XXXX-XXXX-XXXX-XXXX",
#   "success": true,
#   "created_at": "2026-01-04T13:00:00Z",
#   ...
# }]
```

---

## Step 6: Production Launch

### 6.1 Switch Stripe to Live Mode

1. In Stripe Dashboard → Developers
2. Toggle "Viewing test data" → "Viewing live data"
3. Recreate webhook with live mode endpoint
4. Update `STRIPE_SECRET_KEY` with live key (`sk_live_...`)
5. Update `STRIPE_WEBHOOK_SECRET` with live webhook secret

### 6.2 Update CLI to Production API

Verify CLI is pointing to production:

```bash
# Check environment variable (should NOT be set for production)
echo $COMPLIO_LICENSE_API_URL
# Expected: (empty)

# If set to localhost, unset it
unset COMPLIO_LICENSE_API_URL

# CLI will default to: https://complio-backend.vercel.app/api/validate-license
```

### 6.3 Test Real Payment

1. Use Stripe payment link: `https://buy.stripe.com/xxxxx`
2. Complete real payment with test card: `4242 4242 4242 4242`
3. Verify:
   - License generated
   - Email received
   - CLI activation works
   - Scan executes

### 6.4 Monitor First 24 Hours

**Check:**
- Vercel function logs: `vercel logs --follow`
- Supabase logs: Supabase Dashboard → Database → Logs
- Stripe webhook logs: Stripe Dashboard → Webhooks
- Email delivery: Resend Dashboard → Logs

---

## Monitoring & Maintenance

### Key Metrics to Track

**License Generation:**
- Total licenses generated
- Success vs failure rate
- Average time to generate

**License Validation:**
- Validation API response time
- Success vs failure rate
- Failed validation attempts (possible attacks)

**Email Delivery:**
- Email send success rate
- Bounce rate
- Open rate (if tracking enabled)

**Payments:**
- Successful payments
- Failed payments
- Churn rate (cancellations)

### Logging

**Vercel Logs:**
```bash
# Stream live logs
vercel logs --follow

# Filter by function
vercel logs --follow --query "path:/api/generate-license"
```

**Supabase Logs:**
- Database → Logs → Filter by table

**Stripe Logs:**
- Dashboard → Webhooks → [Your endpoint] → Events

### Alerts

Set up alerts for:
- ⚠️ License generation failures (> 5% failure rate)
- ⚠️ Email delivery failures (> 10% failure rate)
- ⚠️ API validation errors (> 1% error rate)
- ⚠️ Database connection errors
- ⚠️ Unusual validation patterns (possible attack)

---

## Troubleshooting

### Webhook Not Received

**Symptoms:** Payment succeeds but no license generated

**Diagnosis:**
```bash
# Check Stripe webhook logs
# Dashboard → Webhooks → [Endpoint] → Events

# Check Vercel logs
vercel logs --query "path:/api/generate-license"
```

**Solutions:**
1. Verify webhook URL matches Vercel deployment
2. Check webhook secret is correct
3. Ensure `checkout.session.completed` event is selected
4. Test with Stripe CLI: `stripe trigger checkout.session.completed`

### License Not Stored in Database

**Symptoms:** Webhook succeeds but license not in Supabase

**Diagnosis:**
```bash
# Check Vercel logs for database errors
vercel logs --query "error"

# Test Supabase connection
curl 'https://YOUR-PROJECT.supabase.co/rest/v1/licenses?select=*' \
  -H "apikey: YOUR-SERVICE-ROLE-KEY"
```

**Solutions:**
1. Verify `SUPABASE_SERVICE_KEY` is correct
2. Check RLS policies allow service_role access
3. Verify network connectivity from Vercel to Supabase

### Email Not Sending

**Symptoms:** License generated but email not received

**Diagnosis:**
```bash
# Check Resend logs
# Dashboard → Logs

# Check Vercel logs
vercel logs --query "email"
```

**Solutions:**
1. Verify domain is verified in Resend
2. Check `RESEND_API_KEY` is valid
3. Verify "from" address matches verified domain
4. Check email didn't go to spam folder

### CLI Validation Fails

**Symptoms:** `complio activate` fails with API error

**Diagnosis:**
```bash
# Test API directly
curl -X POST https://complio-backend.vercel.app/api/validate-license \
  -H "Content-Type: application/json" \
  -d '{"license_key": "YOUR-LICENSE-KEY"}'

# Check response
```

**Solutions:**
1. Verify license exists in Supabase
2. Check license status is ACTIVE
3. Verify `LICENSE_SIGNING_KEY` matches between generation and validation
4. Test signature validation

### Signature Verification Fails

**Symptoms:** API returns "Invalid license signature"

**Diagnosis:**
```bash
# Query license from database
curl 'https://YOUR-PROJECT.supabase.co/rest/v1/licenses?license_key=eq.COMPL-XXXX' \
  -H "apikey: YOUR-SERVICE-ROLE-KEY"

# Check signature matches
```

**Solutions:**
1. Verify `LICENSE_SIGNING_KEY` is same for generation and validation
2. Check no trailing whitespace in signing key
3. Regenerate license if signing key was rotated

---

## Support

**Issues:** https://github.com/complio/complio/issues
**Email:** support@compl.io

---

**Last Updated:** 2026-01-04
**Version:** 0.1.0
