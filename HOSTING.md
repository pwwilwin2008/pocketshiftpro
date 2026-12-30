# Hosting & Production Security Guide — PocketShift Pro

PocketShift Pro deploys as a hardened **Python FastAPI + PostgreSQL (Neon or managed Postgres)** container using **`Dockerfile`**, **`requirements.txt`**, **`render.yaml`**, and **`backend/schema.sql`**.

## 1. Required Production Environment Variables

Configure all secrets in your host's Environment / Secrets Manager (never commit real secrets to Git):

| Variable | Required | Description |
|---|---|---|
| `APP_ENV` | Yes | Set to `production` to enforce strict startup checks, TLS Postgres, CSRF Origin checks, and fail-closed encryption. |
| `DATABASE_URL` | Yes | PostgreSQL connection string (`sslmode=require` is automatically enforced for remote hosts). |
| `SECRET_KEY` | Yes | Random 40+ character hex/base64 secret for JWT signing and OTP hashing. |
| `ENCRYPTION_KEY` | Yes | 32-byte key (64 hex chars or base64) for **AES-256-GCM** encryption of TOTP secrets, KYC ID numbers, and local proof files. |
| `ENCRYPTION_KEY_PREVIOUS` | Rotation | Comma-separated previous AES-256-GCM key(s) kept during key rotation windows so existing records remain readable. |
| `ALLOWED_ORIGINS` | Yes | Exact comma-separated frontend origins allowed for CORS & CSRF Origin checks (e.g. `https://pocketshift.onrender.com,https://pocketshift.in`). |
| `APP_PUBLIC_URL` | Yes | Canonical public URL for password reset links and SEO tags (prevents Host-header poisoning). |
| `ADMIN_OWNER_EMAIL` | Yes | Primary Owner email allowed to unlock `/admin-vault/`. |
| `ADMIN_OWNER_PHONE` | Yes | Authorized 10-digit Primary Owner phone number. |
| `ADMIN_PASSCODE` | Yes | Strong private Owner password (12+ characters with letters and numbers). |
| `ADMIN_OWNER_TOTP_SECRET` | Recommended | Base32 RFC 6238 TOTP secret (or configure inside Admin Panel with owner password confirmation). |
| `R2_ACCOUNT_ID`, `R2_ENDPOINT_URL`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET` | Yes (prod default) | Private Cloudflare R2 object storage for KYC ID proofs (public bucket access MUST remain blocked). |
| `ALLOW_LOCAL_KYC_STORAGE_IN_PROD` | Default `false` | Leave `false` when using R2. Set `true` only if intentionally mounting an encrypted persistent volume at `DATA_DIR`. |
| `REDIS_URL` | Recommended | Managed Redis (`rediss://...`) for distributed rate limiting across multiple instances. Falls back automatically to SQL `rate_limit_buckets`. |
| `GOOGLE_CLIENT_ID` | Recommended | Google OAuth Web Client ID for verified `aud`/`iss`/`exp` Google Sign-In checks. |
| `FIREBASE_WEB_API_KEY`, `FIREBASE_PROJECT_ID` | Recommended | Firebase Admin Google Sign-In verification keys (`email_verified` strictly enforced server-side). |
| `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET` | Optional | Razorpay credentials. Keep blank for manual UPI UTR approval mode. |
| `RAZORPAY_VERIFY_PROVIDER_API` | Default `true` | Confirms captured status, amount, and INR currency directly with Razorpay REST API when live keys are set. |
| `CLAMAV_HOST`, `CLAMAV_PORT` / `MALWARE_SCAN_WEBHOOK_URL`, `MALWARE_SCAN_WEBHOOK_TOKEN`, `MALWARE_SCAN_FAIL_CLOSED` | Optional | Optional malware scanning hook for KYC uploads (static executable/SVG/HTML/PDF-script checks always run). |

Generate strong secrets locally before pasting into Render:
```bash
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48))"
python3 -c "import secrets; print('ENCRYPTION_KEY=' + secrets.token_hex(32))"
```

## 2. Database Migration & Additive Upgrades

- On startup, SQLAlchemy creates any new tables (`admin_handoff_tokens`, `rate_limit_buckets`, `idempotency_keys`, `webhook_events`) and applies additive non-destructive column migrations (`token_version`, `idempotency_key`, `owner_token_version`, `permissions_json`) and non-negative balance `CHECK` constraints.
- Reference DDL lives in `backend/schema.sql`.
- **Backup before deploying:** Take a Neon branch or `pg_dump` snapshot first:
  ```bash
  pg_dump "$DATABASE_URL" --format=custom --file=pocketshift_backup_$(date +%Y%m%d).dump
  ```
- **Recovery / Restore:**
  ```bash
  pg_restore --clean --if-exists --dbname="$TARGET_DATABASE_URL" pocketshift_backup_YYYYMMDD.dump
  ```
- **Encryption Migration (zero data loss):** After setting `ENCRYPTION_KEY` in production and signing in as Primary Owner, run `POST /api/admin/security/migrate-encryption` once to re-encrypt any legacy `enc2$` TOTP secrets, KYC ID numbers, or review notes into standard **AES-256-GCM (`enc3$`)**. Legacy values are preserved untouched if any row fails migration.

## 3. Private Cloudflare R2 KYC Storage Setup

1. Create a **private** R2 bucket (e.g., `pocketshift-kyc-private`). Ensure **Public Development URL** and public custom domains are **OFF**.
2. Create an R2 API token scoped **only** to Object Read & Write on that bucket.
3. Set `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET`, and leave `ALLOW_LOCAL_KYC_STORAGE_IN_PROD=false`.
4. All uploads use random UUID object keys (`kyc_{uuid4}.ext`), validate magic bytes + image dimensions (rejecting decompression bombs & executables), and are only accessible via authenticated short-lived (120s) HMAC-signed admin routes with `kyc:view_docs` / `kyc:download_docs` permission checks and audit logging.
5. Configure an R2 lifecycle retention policy or trigger owner-only `POST /api/admin/kyc/{user_id}/purge-documents` for privacy deletion requests.

## 4. Deployment & Health Probes

- **Build:** Docker builds `./Dockerfile` (non-root `appuser`, pinned `requirements.txt` including `cryptography`, `redis`, `Pillow`).
- **Start:** `gunicorn -k uvicorn.workers.UvicornWorker backend.main:app --bind 0.0.0.0:${PORT:-8000} --workers ${WEB_CONCURRENCY:-1} --timeout 120 --graceful-timeout 30`
- **Liveness Probe:** `GET /api/health`
- **Readiness Probe:** `GET /api/ready` (verifies database connectivity and reports Redis availability).

## 5. Granular Admin RBAC Roles

- **`owner`**: Full access including team management, refunds, audited ID reveal, support sessions, encryption migration, and KYC document purge.
- **`admin`**: Standard operations including KYC review & document viewing, payments approval/rejection, shifts, safety reports, and CSV exports.
- **`kyc_reviewer`**: Reviews KYC records and makes approve/reject/resubmission decisions **without** access to ID photo images unless explicitly granted `kyc:view_docs`.
- **`support`**: Views customers (masked PII) and shifts; resolves safety reports.
- **`finance`**: Views/approves/rejects manual payments and exports ledger CSVs.
