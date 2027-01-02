# PocketShift Pro — Vercel (Backend) + Cloudflare Pages (Frontend) + Neon (PostgreSQL) Guide

This architecture keeps **all frontend requests same-origin** under your single Cloudflare domain while running your Python FastAPI backend on **Vercel** and storing data in **Neon PostgreSQL**.

- **Frontend:** Cloudflare Pages (`cf_pages_dist/` built by `scripts/build_cf_pages.mjs`)
- **Reverse Proxy:** Cloudflare Pages Functions (`functions/api/[[path]].ts`, `functions/webhook/[[path]].ts`, `functions/legal/[[path]].ts`, `functions/.well-known/[[path]].ts`, `functions/robots.txt.ts`, `functions/sitemap.xml.ts`) — preserves **exact raw request bytes** for Meta `X-Hub-Signature-256` and Razorpay webhook HMAC verification!
- **Backend API:** Vercel Python FastAPI app (`pyproject.toml` `[tool.vercel] entrypoint = "backend.main:app"` + `vercel.json` cron)
- **Database:** Neon PostgreSQL (`DATABASE_URL`)
- **KYC / Resume File Storage:** **Cloudflare R2** *(required on Vercel because Vercel's filesystem is read-only)*

> **Plan & Cost Note:** Vercel's free **Hobby** plan is for non-commercial projects only (commercial apps require Pro). If you need a free commercial-friendly option with no card, consider your GitHub Student Developer Pack (**Azure for Students** $100 credit) running the existing `Dockerfile`.

---

## Step 1: Set Up Cloudflare R2 (Required for Vercel)
Because Vercel does **not** have persistent disk storage, `ALLOW_LOCAL_KYC_STORAGE_IN_PROD=true` will **not** keep uploaded KYC photos or student resumes. Set up a private R2 bucket and save:
- `R2_ACCOUNT_ID`
- `R2_ACCESS_KEY_ID`
- `R2_SECRET_ACCESS_KEY`
- `R2_BUCKET`
- `ALLOW_LOCAL_KYC_STORAGE_IN_PROD=false`

---

## Step 2: Deploy the Backend to Vercel
1. Push your latest repo to GitHub.
2. Go to [vercel.com/new](https://vercel.com/new), import your GitHub repository, and keep Framework Preset as **Other**.
   - Vercel automatically detects `pyproject.toml` (`[tool.vercel] entrypoint = "backend.main:app"`) and `vercel.json` (which schedules the daily cron at `/api/internal/cron-hourly`).
3. Under **Project Settings → Environment Variables**, add all required production variables from `.env.example`:
   ```env
   APP_ENV=production
   TRUST_PROXY=true
   DATABASE_URL=<your Neon PostgreSQL connection string with ?sslmode=require>
   SECRET_KEY=<same 40+ char secret as before>
   ENCRYPTION_KEY=<EXACT SAME 32-byte key as Render so existing encrypted data still decrypts>
   ADMIN_OWNER_EMAIL=wilwin2008pw@gmail.com
   ADMIN_OWNER_PHONE=<your 10-digit phone>
   ADMIN_PASSCODE=<your strong admin password>
   ALLOWED_ORIGINS=https://<your-cloudflare-domain>
   APP_PUBLIC_URL=https://<your-cloudflare-domain>
   ALLOW_LOCAL_KYC_STORAGE_IN_PROD=false
   R2_ACCOUNT_ID=<your R2 account ID>
   R2_ACCESS_KEY_ID=<your R2 access key>
   R2_SECRET_ACCESS_KEY=<your R2 secret key>
   R2_BUCKET=<your R2 bucket name>
   CRON_SECRET=<generate a random 32+ char hex secret>
   WHATSAPP_SENDER_NUMBER=918078836082
   WHATSAPP_PHONE_NUMBER_ID=<new Phone Number ID for 8078836082>
   WHATSAPP_WABA_ID=2907163743012774
   WHATSAPP_APP_SECRET=<your Meta App Secret>
   WHATSAPP_VERIFY_TOKEN=<your random verify token>
   WHATSAPP_REVERSE_OTP_REQUIRED=false
   ```
   *(Add `GEMINI_API_KEY`, `GOOGLE_CLIENT_ID`, `RAZORPAY_*`, `SMTP_*`, etc. as needed.)*
4. Click **Deploy** and copy your Vercel URL (e.g. `https://pocketshift-api.vercel.app`).
5. Test readiness:
   ```text
   https://<your-vercel-url>/api/ready
   ```
   Confirm `"status": "ready"` and `"database": {"connected": true}` and `"kyc_storage": {"mode": "r2", "ready": true}`.

*(Note: Vercel Cron automatically sends `Authorization: Bearer <CRON_SECRET>` to `GET /api/internal/cron-hourly` once per day at 03:00 UTC.)*

---

## Step 3: Deploy the Frontend to Cloudflare Pages
1. Go to **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**.
2. Select your same GitHub repository.
3. Configure the build settings:
   - **Build command:** `node scripts/build_cf_pages.mjs`
   - **Build output directory:** `cf_pages_dist`
   - **Root directory:** `/` (leave default — Cloudflare automatically loads `/functions/*` from the repo root!)
4. Under **Settings → Environment variables** (Production), add:
   ```env
   BACKEND_ORIGIN=https://<your-vercel-url>
   ```
   *(No trailing slash — must be `https://` only.)*
5. Deploy! Open your Cloudflare Pages URL (or attach your custom domain, e.g. `https://pocketshift.in`).
6. Confirm the proxy works:
   ```text
   https://<your-cloudflare-domain>/api/ready
   ```
   You should get the exact same `"status": "ready"` JSON response.
7. Go back to **Vercel → Environment Variables** and make sure `ALLOWED_ORIGINS` and `APP_PUBLIC_URL` match your exact Cloudflare domain (`https://<your-cloudflare-domain>`), then redeploy Vercel.

---

## Step 4: Connect Meta WhatsApp Reverse OTP Webhook
In Meta Developer Console → **WhatsApp → Configuration → Webhooks → Edit**:
- **Callback URL:** `https://<your-cloudflare-domain>/webhook/whatsapp` *(or directly `https://<your-vercel-url>/webhook/whatsapp`)*
- **Verify token:** exact value of `WHATSAPP_VERIFY_TOKEN`
- Click **Verify and Save**, and confirm **`messages`** is subscribed.
- Privacy Policy URL in Meta App Settings: `https://<your-cloudflare-domain>/legal/privacy.html`

Test one real verification on `/student/` — once it turns **Verified** with no auto-reply, set `WHATSAPP_REVERSE_OTP_REQUIRED=true` in Vercel and redeploy.

---

## Step 5: Other External URLs to Update
- **Google Cloud OAuth (if enabled):** Add `https://<your-cloudflare-domain>` to Authorized JavaScript origins.
- **Razorpay Webhook (when live):** `https://<your-cloudflare-domain>/api/payments/razorpay/webhook`
