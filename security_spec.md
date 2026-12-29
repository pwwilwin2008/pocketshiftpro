# PocketShift Pro Security Specification

## 1. Data & Access Invariants
1. **Default-Deny Catch-All**: Every Firestore path not explicitly authorized in `firestore.rules` is denied (`allow read, write: if false`).
2. **Claim-Based Owner & Admin Vault**: Administrative Firestore access requires `request.auth.token.email_verified == true` AND either a custom `admin == true` token claim or an explicitly provisioned `/admins/{uid}` document. No hardcoded email addresses exist in `firestore.rules`. On the FastAPI backend, every `/api/admin/*` route enforces `get_current_admin` or `require_primary_owner`, and password logins require TOTP 2FA once enabled.
3. **Immutable Financial Ledger**: `/financial_ledger/{txId}` is strictly append-only (`allow update, delete: if false`). No client can alter or erase a recorded money transfer, UTR, or payout.
4. **PII Isolation**: Phone numbers, emails, and masked document references reside in `/users/{userId}/private/{docId}`, strictly blocked from public reads and cross-user reads.
5. **No Secret / OTP Leakage**: `start_otp` is NEVER written to Firestore shift documents and NEVER returned to students via `/api/shifts/my-student-shifts`. Only the owning merchant receives `start_otp`.
6. **Password Security**: All passwords are hashed server-side using per-user random salt + `scrypt` and verified with constant-time comparison. Plaintext passwords are never logged, persisted, or serialized.
7. **HTTP Hardening & Safe Errors**: Both FastAPI (`backend/main.py`) and the archived Express preview (`archive/src/security.ts`) enforce `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies: none`, and production `Strict-Transport-Security` + `X-Frame-Options: SAMEORIGIN`. Unhandled exceptions return safe generic JSON `500` responses without stack traces or internal config.
8. **Outbound SSRF & Webhook Protections**: External KYC provider URLs (`KYC_API_URL`) are validated to require public `https://` hosts (blocking loopback, private, link-local, metadata `169.254.169.254`, multicast, and reserved IPs). Razorpay and Meta WhatsApp webhooks verify HMAC-SHA256 signatures with constant-time comparison.
9. **File Upload & Download Controls**: KYC proofs are image-verified and size-capped (1.5 MB). Student PDF resumes enforce `.pdf` + `%PDF-` magic-header validation, 15 MB cap, and strict ownership/applicant authorization on `GET /api/auth/student-resume/{student_id}`.
10. **AI Guardrails**: All AI prompts isolate untrusted user inputs, redact common Aadhaar/PAN/mobile patterns before free-text AI processing, and enforce backend authorization for all account/payment actions.

## 2. Adversarial Test Matrix ("Dirty Dozen+")
1. **Unauthenticated read of `/users/{id}` or `/financial_ledger/{txId}`** -> MUST DENY.
2. **Non-admin Google account reading `/kyc_submissions/{id}`** -> MUST DENY.
3. **Unverified email attempting admin access (`email_verified: false`)** -> MUST DENY.
4. **Client attempting to escalate into `/admins/{uid}`** -> MUST DENY (`allow write: if false`).
5. **Client attempting to update or delete a `/financial_ledger/{txId}` record** -> MUST DENY (`allow update, delete: if false`).
6. **Negative amount or oversized string injection in `/financial_ledger/{txId}`** -> MUST DENY (`amount >= 0`, `size()` caps).
7. **Unexpected extra fields (`isAdmin: true`, `__proto__`) on any document** -> MUST DENY (`keys().hasOnly(...)`).
8. **Invalid document ID (`../admins/x` or >64 chars)** -> MUST DENY (`isValidId()`).
9. **Student calling `/api/admin/*` with student JWT** -> MUST return HTTP 403.
10. **Student reading `/api/shifts/my-student-shifts` expecting `start_otp`** -> `start_otp` MUST be undefined/omitted.
11. **Brute-force password login attempts** -> MUST return HTTP 429 Too Many Requests / admin lockout.
12. **Duplicate UTR replay on `/api/payments/gateway/verify`** -> MUST return HTTP 409 Conflict.
13. **Student or unrelated merchant fetching `/api/auth/student-resume/{other_id}`** -> MUST return HTTP 403 Forbidden.
14. **SSRF target in `KYC_API_URL` (`http://169.254.169.254`, `https://127.0.0.1`, `https://localhost`)** -> MUST be rejected by `validate_external_kyc_url()`.
15. **Tampered Meta WhatsApp or Razorpay webhook HMAC signature** -> MUST be rejected (HTTP 401/403).
16. **Unexpected server exception** -> MUST return generic JSON `500` with no stack trace or env leakage.
