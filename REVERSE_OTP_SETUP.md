# PocketShift Pro — WhatsApp Reverse OTP Setup Guide

PocketShift Pro implements **inbound-only WhatsApp Reverse OTP** on both the **Student** and **Merchant** registration pages using Meta's official **WhatsApp Cloud API**.

No outbound OTP message or automatic WhatsApp reply is sent for `VERIFY <32-hex>` challenges. The user taps **Verify via WhatsApp**, opens a prefilled `wa.me` link, and presses **Send** manually.

---

## 1. How It Works

1. User enters their phone number (with country selector) on Student or Merchant registration and clicks **Verify via WhatsApp**.
2. Backend calls `POST /api/whatsapp/reverse-otp/start`:
   - Normalizes to E.164 (uses `phonenumbers` if installed, otherwise strict per-country fallback rules).
   - Enforces distributed rate limiting (`SlidingWindowRateLimiter`: 20/hr per trusted IP, 5/hr per hashed role+phone).
   - Generates a **128-bit random challenge code**, a separate **Bearer poll token**, and a separate **signup claim token** (stores **SHA-256 hashes only**).
   - Returns `https://wa.me/<business_number>?text=VERIFY%20<code>` with a 10-minute expiry (`Cache-Control: no-store`).
3. Browser polls `GET /api/whatsapp/reverse-otp/status/{id}` every 3 seconds with `Authorization: Bearer <poll_token>` (rate-limited 60/min per IP+challenge).
4. Meta sends the inbound message webhook to `POST /webhook/whatsapp` (also handled silently on `POST /api/whatsapp/webhook` so the AI auto-reply never answers `VERIFY` messages):
   - Rejects payloads > 1 MB (`413`).
   - Verifies `X-Hub-Signature-256` with HMAC-SHA256 + `hmac.compare_digest` over **raw request bytes before JSON parsing** (`403` on mismatch).
   - Validates `object == "whatsapp_business_account"`, `field == "messages"`, `metadata.phone_number_id`, and optional `entry.id` (`WHATSAPP_WABA_ID`).
   - Deduplicates atomically by Meta `message.id` (`whatsapp_inbound_events`).
   - Requires exact `VERIFY <32-hex>` text body and a trusted top-level `from` phone matching the challenge's intended E.164 phone.
   - Commits durably before returning HTTP `200`. Sends **zero outbound messages**.
5. On signup submission (`POST /api/auth/student/register` or `POST /api/auth/merchant/register`), the backend atomically checks `challenge_id`, `claim_token` hash, `role`, normalized E.164 phone, `status == "verified"`, and non-expiry, then flips status to `"consumed"` in a single conditional `UPDATE` and marks `phone_verified = true`, `phone_verification_method = "whatsapp_reverse_otp"`.

Expired/consumed challenges and webhook dedupe events older than 24 hours are automatically purged during normal operation.

---

## 2. Official Meta Cloud API Setup

1. Go to [developers.facebook.com/apps](https://developers.facebook.com/apps), create or open your app, and select the **Connect with customers through WhatsApp** use case.
2. In **WhatsApp → Quickstart / API Setup**, note:
   - **Business phone number** (international digits only, no `+` or spaces) → `WHATSAPP_SENDER_NUMBER`
   - **Phone Number ID** (Meta's numeric ID, *not* the phone number) → `WHATSAPP_PHONE_NUMBER_ID`
   - **WhatsApp Business Account ID (WABA ID)** → `WHATSAPP_WABA_ID` *(strongly recommended)*
3. In **App Settings → Basic**, copy the **App Secret** → `WHATSAPP_APP_SECRET` (keep server-side only; never commit to git).
4. Generate a random webhook verify token:
   ```bash
   python3 -c "import secrets; print(secrets.token_hex(32))"
   ```
   Save it as `WHATSAPP_VERIFY_TOKEN`.
5. Set the webhook callback URL in Meta's **WhatsApp → Configuration → Webhooks**:
   - **Callback URL:** `https://<your-domain>/webhook/whatsapp`
   - **Verify token:** exact value of `WHATSAPP_VERIFY_TOKEN`
   - Click **Verify and Save** (`GET /webhook/whatsapp` checks `hub.mode` and `hub.verify_token` and returns `hub.challenge` as plain text, or `403` on mismatch).
6. Subscribe to the **`messages`** webhook field and ensure your app is subscribed to your specific WABA.

---

## 3. Environment Variables

Set these in your host environment (Render / Cloudflare / secret manager) — **never** commit real values:

```env
WHATSAPP_SENDER_NUMBER=918078836082
WHATSAPP_PHONE_NUMBER_ID=<meta-numeric-phone-number-id>
WHATSAPP_WABA_ID=<meta-waba-id>
WHATSAPP_APP_SECRET=<meta-app-secret>
WHATSAPP_VERIFY_TOKEN=<random-64-hex-token>
WHATSAPP_REVERSE_OTP_REQUIRED=false
```

- Start with `WHATSAPP_REVERSE_OTP_REQUIRED=false` so existing Student/Merchant registration continues to work while you test the webhook live.
- Flip `WHATSAPP_REVERSE_OTP_REQUIRED=true` **only after** live real-device tests pass (Section 5).
- `WHATSAPP_ACCESS_TOKEN` is **not** needed for Reverse OTP itself (only for outbound weekly reminders / AI replies).

---

## 4. Cost Scope, Privacy & Known Limitations

- **Cost scope:** Meta does not charge for user-to-business inbound messages. This Reverse OTP flow sends no paid outbound OTP or auto-reply. However, server hosting, business phone numbers, optional outbound replies/templates, and any SMS/voice fallback channel **can still incur costs**. Always verify current Meta pricing and policies before public launch.
- **What it proves (and doesn't):** When Meta supplies the sender's `from` number, Reverse OTP proves control of that WhatsApp phone account at signup time. It does **not** verify legal identity and does **not** eliminate all fake or automated signups. Pair it with rate limits, KYC review, and monitoring.
- **2026 WhatsApp username / BSUID privacy change:** WhatsApp usernames may hide the sender's phone number and deliver a Business-Scoped User ID (`user_id` / BSUID) instead of `from`. PocketShift **strictly refuses** to infer a phone number from `user_id` (BSUID), `contacts` cards, or phone numbers typed in the message body. If `from` is missing or mismatched, the challenge remains `pending` and the UI instructs the user to use a fallback option.
- **Fallback limitation:** Email verification alone does **not** prove phone ownership. If you enable `WHATSAPP_REVERSE_OTP_REQUIRED=true`, users with hidden WhatsApp numbers (BSUID-only) or without WhatsApp will need a trusted alternative verification channel (such as SMS/missed-call OTP or manual KYC check) before registering.
- **Database migrations:** On startup, `init_db()` creates `whatsapp_otp_challenges` and `whatsapp_inbound_events` and adds `phone_verified`, `phone_verified_at`, and `phone_verification_method` to `users`. Production PostgreSQL schema DDL is synced in `backend/schema.sql`.
- **Logging:** Raw challenge codes, poll tokens, claim tokens, app secrets, and raw phone numbers are never logged.

---

## 5. Automated vs. Live Meta Tests

### Automated Tests (No Live Credentials Needed)
Run:
```bash
python3 -m compileall -q backend
python3 -m unittest -v backend.test_backend
node --check shared/reverse_otp.js student_app/js/student.js shopkeeper_app/js/shopkeeper.js
```

Synthetic tests cover:
- Country + E.164 normalization (`+91`, UAE, UK, invalid inputs) and URL-encoding of `wa.me` links
- Exact `VERIFY <32-hex>` matching (rejects extra text, non-hex, wrong prefix)
- `GET /webhook/whatsapp` handshake and `POST` HMAC-SHA256 verification over raw bytes (`403` on forged signature)
- Valid sender match, wrong sender, missing sender / BSUID-only, wrong `phone_number_id` / `waba_id`, expired challenge, duplicate message ID / replay, contact card / non-text ignored
- Unauthorized polling (`404` on missing/wrong Bearer token), rate limiting (`429`), single-use signup consumption, and Student vs. Merchant role isolation

### Live Meta Tests Still Required (With Your Real Credentials)
Automated tests use synthetic signed payloads and **cannot** verify live Meta delivery. After setting your real Meta credentials, manually verify:
1. **Webhook verification:** Click **Verify and Save** in Meta's dashboard against `https://<your-domain>/webhook/whatsapp` and confirm HTTP `200`.
2. **Real-device valid match:** Register on Student & Merchant pages using an allowed test WhatsApp number, press Send, return to the browser, and confirm the UI switches to **Verified** within ~3–6 seconds with **zero** auto-reply sent back.
3. **Real-device wrong sender:** Generate a link for Phone A, send the `VERIFY` message from Phone B, and confirm status stays `pending`.
4. **BSUID / hidden-number behavior:** If testing with a WhatsApp username that hides the phone number, confirm verification stays `pending` and never verifies from `user_id`.
5. **Single-use & role enforcement:** Complete signup, confirm `phone_verified: true` in user profile/DB, and confirm refreshing/re-submitting the same `wa_verify_id` + `wa_claim_token` fails with `403`.
6. **Production switch:** Set `WHATSAPP_REVERSE_OTP_REQUIRED=true` only after steps 1–5 succeed.
