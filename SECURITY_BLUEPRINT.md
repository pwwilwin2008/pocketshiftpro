# PocketShift Pro — Software Architecture & Cybersecurity Master Blueprint

Prepared against the *Technical & Cybersecurity Analysis Report* (30 December 2026) and OWASP Top 10:2025 baseline.

## 1. Architecture & Trust Boundaries

```text
[Public Browser / Android & iOS PWAs]
  ├── /               Landing & Install Portal (public)
  ├── /legal/*        Terms, Privacy, Refund, Contact (public)
  ├── /student/       Student Portal (JWT auth)
  ├── /shopkeeper/    Merchant Console (JWT auth)
  ├── /chat/ & /ai/   PocketShift AI (JWT auth)
  └── /admin-vault/   Admin Vault (separate Admin JWT + TOTP 2FA, noindex)
         │
         ▼ HTTPS + Strict CORS + CSP + Rate Limits
[Backend API — Python FastAPI (Docker, host-neutral: Render / Azure App Service / Container Apps)]
  ├── Auth & RBAC     scrypt password hashing, JWT, Firebase ID token verification, TOTP 2FA
  ├── Payments        Server-side plan pricing, atomic UsedUtr deduplication, Razorpay HMAC webhook
  ├── Files           KYC proof (1.5 MB image check) & Student PDF Resume (15 MB %PDF- check)
  ├── WhatsApp        Meta Cloud API webhook HMAC-SHA256, STOP/START opt-out, weekly loop
  └── AI Gateway      Server-side Gemini/Anthropic calls, PII redaction, untrusted-data framing
         │
         ├──► Neon PostgreSQL (TLS, parameterized SQLAlchemy queries)
         ├──► Cloudflare R2 (encrypted object storage for KYC proofs & PDF resumes)
         ├──► Firebase Auth / Firestore (claim-based default-deny rules, immutable ledger)
         └──► External APIs (Google Sign-In, Razorpay, Meta Graph API, Gemini/Anthropic, public HTTPS KYC)
```

## 2. Role & Permission Matrix

| Capability | Public Visitor | Student (Auth) | Merchant (Auth) | Team Admin | Primary Owner |
| --- | --- | --- | --- | --- | --- |
| Browse landing, legal pages, open shifts | Yes | Yes | Yes | Yes | Yes |
| Register / manage own profile & delete account | No | Own only | Own only | No | No |
| Upload/view student PDF resume | No | Own only | Applicants only | Admin audit | Admin audit |
| Post shifts & view `start_otp` | No | No | Verified + active plan | No | No |
| Apply to shifts / submit 0-star safety report | No | Active plan | No | No | No |
| Approve/reject manual UPI UTR payments | No | No | No | Yes | Yes |
| Review KYC photo proof & decide KYC | No | No | No | Yes | Yes |
| Manage Admin Team, free passes, audit logs, 2FA | No | No | No | No | Yes |
| Trigger weekly WhatsApp reminders manually | No | No | No | No | Yes |

## 3. Environment Separation

| Environment | Purpose | Data & Secrets Policy |
| --- | --- | --- |
| **Development** (local / AI Studio preview) | Feature work & UI previews | Synthetic data only; `archive/server.ts` preview; no production secrets |
| **Staging** (recommended separate service/branch) | Pre-release QA, security & webhook checks | Dedicated staging DB/R2 bucket, Razorpay test keys, masked test data |
| **Production** (`https://pocketshift.onrender.com` or Azure) | Live students & merchants | `APP_ENV=production`, fail-fast `validate_production_config()`, restricted dashboard access, strong unique `SECRET_KEY`, backups & alerts |

## 4. Backup, Recovery & DR Baseline

- **Recommended initial targets** (adjust with business owner):
  - **RPO (max data loss window):** ≤ 24 hours (daily automated snapshots), or ≤ 15 minutes with Neon Point-in-Time Recovery (PITR).
  - **RTO (max restore time):** ≤ 2 hours for PostgreSQL + container redeploy.
- **Database & Object Storage Backups:**
  1. Enable automated daily snapshots + PITR in Neon PostgreSQL (keep encrypted retention per plan).
  2. Enable versioning / lifecycle backup replication on the Cloudflare R2 bucket storing KYC photo proofs and student PDF resumes.
  3. Export and store environment variable inventory securely in a password manager / cloud secret manager (never in Git).
- **Quarterly Restoration Drill Checklist:**
  1. Restore the latest Neon snapshot to a **temporary isolated branch/database**.
  2. Verify row counts for `users`, `payment_orders`, `used_utrs`, `shifts`, `shift_applications`, and `admin_audit_logs`.
  3. Verify a sample student PDF resume and KYC proof load from R2 without error.
  4. Record drill date, elapsed restore time (actual RTO), and verifier name; delete the temporary database branch afterward.

## 5. Incident Response Runbook (India CERT-In Aligned)

1. **Detect & Triage:** Check uptime alerts (UptimeRobot / Azure Monitor), HTTP `5xx` spikes, admin audit logs, or Meta/Razorpay webhook anomalies.
2. **Contain:** Rotate compromised secrets (`SECRET_KEY`, `RAZORPAY_*`, `WHATSAPP_*`, `GEMINI_API_KEY`, `DATABASE_URL`) immediately; revoke rogue admin team emails; disable affected routes or scale to maintenance mode if needed.
3. **Preserve Evidence:** Export server logs, database audit logs (`admin_audit_logs`), and payment UTR records **before** overwriting or deleting anything.
4. **Remediate & Recover:** Patch root cause, verify via automated tests, redeploy from clean Git commit, restore from known-good snapshot if data corruption occurred.
5. **Notify:** Assess legal notification deadlines under CERT-In directions and India's DPDP Act, 2023; communicate clearly to affected users via email/WhatsApp and update the Grievance Officer log.

## 6. Scaling Roadmap (Toward 1,00,000 Active Users)

1. **Decouple Background Jobs:** Move `_hourly_renewal_loop()` (student auto-renewals + weekly WhatsApp reminders) out of the web container into a dedicated scheduled job/worker before running multiple web replicas.
2. **Database Connection Pooling:** Use Neon pooled connection string (`-pooler`) or PgBouncer so concurrent Gunicorn/Uvicorn workers stay within DB connection limits.
3. **Cache & Rate Limiting:** Move in-memory rate limiters to Redis (or Azure Cache / Upstash) when running more than 1 web replica so brute-force limits apply cluster-wide.
4. **CDN & Asset Caching:** Serve static portal assets and `/vendor/*` behind Cloudflare or Azure Front Door CDN; keep API routes uncached.
5. **Azure for Students Hosting Option:** Deploy the existing host-neutral `Dockerfile` to Azure Container Apps or App Service, keep Neon PostgreSQL + Cloudflare R2, and configure Azure Application Insights alerts & Key Vault secrets.

## 7. Production Readiness Checklist (Honest Status)

| Status | Requirement | Notes |
| --- | --- | --- |
| Done in Code | Requirements, modules & architecture documented | `SECURITY_BLUEPRINT.md`, `security_spec.md` |
| Done in Code | Default-deny Firestore rules & immutable ledger | `firestore.rules` (claim-based, no hardcoded email) |
| Done in Code | No server secrets hardcoded in frontend or Git | Scoped Firebase web key only; secrets read from env |
| Done in Code | Strong password hashing, JWT, rate limits & admin TOTP 2FA | `backend/security.py`, `backend/routes/admin.py` |
| Done in Code | Server-side RBAC & object-level ownership (IDOR) checks | Verified across `shifts`, `reports`, `safety`, `rtc`, `auth`, `admin` |
| Done in Code | Payment verification, atomic UTR dedupe & webhook HMAC | `backend/routes/payments.py` |
| Done in Code | File upload allowlists, magic-byte checks & auth downloads | KYC 1.5 MB image; Resume 15 MB `%PDF-` |
| Done in Code | CSP, security headers & safe generic global `500` handler | `backend/main.py`, `archive/src/security.ts` |
| Done in Code | Outbound SSRF protection on `KYC_API_URL` | `validate_external_kyc_url()` in `backend/kyc.py` |
| Done in Code | AI PII redaction & prompt-injection isolation | `backend/ai_service.py`, `backend/whatsapp_service.py` |
| Done in Code | Dependabot config committed | `.github/dependabot.yml` (npm, pip, docker) |
| Done in Code | DPDP Act 2023 privacy/terms disclosures drafted | `web_landing/legal/privacy.html`, `terms.html` |
| **Manual Pending** | Fill legal placeholders (`[ADD LAUNCH DATE]`, business details, Grievance Officer) & get legal review | Required in `/web_landing/legal/*.html` |
| **Manual Pending** | Rotate/configure all prod secrets in Render/Azure & set WhatsApp Meta secrets | `SECRET_KEY`, `DATABASE_URL`, `R2_*`, `GEMINI_API_KEY`, `WHATSAPP_*` |
| **Manual Pending** | Set up separate Staging environment & GitHub branch protection / Dependabot alerts | GitHub repo settings + hosting dashboard |
| **Manual Pending** | Configure automated Neon/R2 backups & complete first restore drill | Verify RPO/RTO and record results |
| **Manual Pending** | Configure uptime monitoring, error/cost alerts & log retention | UptimeRobot / Azure Monitor / Sentry |
| **Manual Pending** | Run load testing & independent external penetration test before 1 lakh scale | Close any critical/high findings before approval |
