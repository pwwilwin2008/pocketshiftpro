# PocketShift Security Specification

## 1. Data & Access Invariants
1. **Default-Deny Catch-All**: Every path not explicitly authorized in `firestore.rules` is denied (`allow read, write: if false`).
2. **Owner-Only Admin Vault**: Only the verified owner account (`wilwin2008pw@gmail.com` with `email_verified == true`) or an explicitly provisioned `/admins/{uid}` document can read or sync full platform spreadsheets, inspect KYC records, approve/reject KYC, register free students, or read all financial ledger rows.
3. **Immutable Financial Ledger**: `/financial_ledger/{txId}` is strictly append-only (`allow update, delete: if false`). No client — not even an authenticated user — can alter or erase a recorded money transfer, UTR, or payout.
4. **PII Isolation**: Phone numbers, emails, and masked document references reside in `/users/{userId}/private/{docId}`, strictly blocked from public reads and cross-user reads.
5. **No Secret / OTP Leakage**: `start_otp` is NEVER written to Firestore shift documents and NEVER returned to students via `/api/shifts/my-student-shifts`. Only the owning merchant receives `start_otp`.
6. **Password Security**: All passwords are hashed server-side using per-user 16-byte random salt + `crypto.scryptSync` (64-byte key) and verified via `crypto.timingSafeEqual`. Plaintext passwords are never logged, persisted, or serialized.

## 2. Adversarial Test Matrix ("Dirty Dozen")
1. **Unauthenticated read of `/users/{id}` or `/financial_ledger/{txId}`** -> MUST DENY.
2. **Non-owner Google account reading `/kyc_submissions/{id}`** -> MUST DENY.
3. **Unverified email claiming owner address (`email_verified: false`)** -> MUST DENY.
4. **Client attempting to escalate into `/admins/{uid}`** -> MUST DENY (`allow write: if false`).
5. **Client attempting to update or delete a `/financial_ledger/{txId}` record** -> MUST DENY (`allow update, delete: if false`).
6. **Negative amount or oversized string injection in `/financial_ledger/{txId}`** -> MUST DENY (`amount >= 0`, `size()` caps).
7. **Unexpected extra fields (`isAdmin: true`, `__proto__`) on any document** -> MUST DENY (`keys().hasOnly(...)`).
8. **Invalid document ID (`../admins/x` or >64 chars)** -> MUST DENY (`isValidId()`).
9. **Student calling `/api/admin/*` with student JWT** -> MUST return HTTP 403.
10. **Student reading `/api/shifts/my-student-shifts` expecting `start_otp`** -> `start_otp` MUST be undefined/omitted.
11. **Brute-force password login attempts (>20/min)** -> MUST return HTTP 429 Too Many Requests.
12. **Duplicate UTR replay on `/api/payments/gateway/verify`** -> MUST return HTTP 409 Conflict.
