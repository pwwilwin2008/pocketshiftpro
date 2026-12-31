# Switching PocketShift from Render to Cloudflare

PocketShift's backend is a **Python 3.11 FastAPI + SQLAlchemy + PostgreSQL (Neon) + Gunicorn** container (`./Dockerfile`).

> **Important Billing Requirement:**
> Cloudflare's **Free** tier (Pages / free Workers) **cannot** run PocketShift's Python Docker backend directly. To run `./Dockerfile` on Cloudflare, you must use **Cloudflare Containers**, which requires the **Workers Paid plan ($5 USD/month)** and a valid payment card on file. Once enabled, **Cloudflare R2** also gives you **10 GB/month free** for private KYC storage.
>
> *(If you do not have a card yet, keep your existing Render deployment running—your Neon PostgreSQL database keeps all data safe—and add `ALLOWED_ORIGINS=https://pocketshift.onrender.com` on Render until you are ready to switch.)*

---

## Files Added for Cloudflare Containers

- **`wrangler.jsonc`** — Configures the `pocketshift` Worker, `PocketShiftContainer` Durable Object, and points directly to your existing `./Dockerfile` on port `8000`.
- **`cloudflare/worker.ts`** — Proxies all HTTPS traffic to the warm container instance and securely forwards your Cloudflare Worker secrets (`envVars`) on container startup.

---

## Step-by-Step Migration (Zero Downtime)

> Keep **Render running** until Step 5 succeeds so your live app stays online while switching.

### 1. Enable Workers Paid + Private R2 in Cloudflare
1. Go to **dash.cloudflare.com** → select your **`pocketshift`** account.
2. Enable **Workers Paid ($5/month)** under **Workers & Pages → Plans**.
3. Open **R2 Object Storage** → click **Create bucket** → name it `pocketshift-kyc-private` (keep **Public access OFF**).
4. Open **Manage R2 API Tokens → Create API Token** → **Object Read & Write** scoped only to `pocketshift-kyc-private`. Copy:
   - `R2_ACCOUNT_ID`
   - `R2_ACCESS_KEY_ID`
   - `R2_SECRET_ACCESS_KEY`
   - `R2_BUCKET` = `pocketshift-kyc-private`
   - `R2_ENDPOINT_URL` = `https://<R2_ACCOUNT_ID>.r2.cloudflarestorage.com`

### 2. Install Wrangler & Container Helper on Your Laptop (Once)
Open PowerShell or Terminal in your PocketShift project folder and run:

```powershell
npm install --no-save @cloudflare/containers wrangler
npx wrangler login
```

*(Using `--no-save` keeps your existing `package.json` clean for AI Studio and Render.)*

Make sure **Docker Desktop** is installed and running on your laptop — Wrangler builds `./Dockerfile` locally and uploads the image to Cloudflare.

### 3. Upload Your Production Secrets to Cloudflare
Run these commands **one by one** (Wrangler prompts privately so secrets never appear in code or Git):

**Required:**
```powershell
npx wrangler secret put DATABASE_URL
npx wrangler secret put SECRET_KEY
npx wrangler secret put ENCRYPTION_KEY
npx wrangler secret put ADMIN_OWNER_EMAIL
npx wrangler secret put ADMIN_OWNER_PHONE
npx wrangler secret put ADMIN_PASSCODE
npx wrangler secret put R2_ACCOUNT_ID
npx wrangler secret put R2_ENDPOINT_URL
npx wrangler secret put R2_BUCKET
npx wrangler secret put R2_ACCESS_KEY_ID
npx wrangler secret put R2_SECRET_ACCESS_KEY
npx wrangler secret put ALLOWED_ORIGINS
npx wrangler secret put APP_PUBLIC_URL
```

*(For `ALLOWED_ORIGINS` and `APP_PUBLIC_URL`, enter your Cloudflare URL after first deploy — e.g. `https://pocketshift.<your-subdomain>.workers.dev` or your custom domain `https://pocketshift.in` with no trailing slash. Add optional secrets like `ADMIN_OWNER_TOTP_SECRET`, `MERCHANT_UPI_ID`, `RAZORPAY_*`, `GOOGLE_CLIENT_ID`, `FIREBASE_*`, `GEMINI_API_KEY`, `SMTP_*`, or `WHATSAPP_*` the same way.)*

### 4. Deploy PocketShift to Cloudflare
```powershell
npx wrangler deploy
```

Wrangler builds `./Dockerfile`, deploys the container, and prints your live URL (`https://pocketshift.<your-subdomain>.workers.dev`).

*(If you did not know your exact `workers.dev` URL in Step 3 yet, run `npx wrangler secret put ALLOWED_ORIGINS` and `npx wrangler secret put APP_PUBLIC_URL` with that URL now, then run `npx wrangler deploy` once more.)*

### 5. Verify Before Turning Off Render
1. Open `https://<your-cloudflare-url>/api/ready` → confirm database reports ready/OK.
2. Open your live homepage, test **Student Signup/Login**, **Merchant Signup/Login** (verify no cross-origin error), and **Admin Vault** login.
3. Confirm a test KYC upload succeeds into your private R2 bucket.
4. *(Optional but recommended)* Add a custom domain (e.g. `pocketshift.in`) under **Workers & Pages → pocketshift → Settings → Domains & Routes**, then update `ALLOWED_ORIGINS` and `APP_PUBLIC_URL` to match it.
5. Once everything works on Cloudflare, pause or delete the Render service.

---

## Security Notes
- Never set `ALLOW_LOCAL_KYC_STORAGE_IN_PROD=true` on Cloudflare Containers — container disk is ephemeral. Always use private **Cloudflare R2**.
- Keep your **Neon PostgreSQL `DATABASE_URL`** unchanged so no users, shifts, wallets, or records are lost during the switch.
- If you add a custom domain later, also add it to **Firebase Auth → Authorized Domains** and **Google Cloud OAuth Authorized Origins** so Google Sign-In keeps working.
