# Hosting PocketShift Live on Render (Python `backend/` + SQL Database)

PocketShift includes a complete **Python FastAPI + SQL (SQLAlchemy)** backend inside the **`backend/`** folder with **`requirements.txt`**, **`runtime.txt`**, **`render.yaml`**, **`Procfile`**, and **`backend/schema.sql`** ready for live deployment on Render.

## 1. Deploy 100% Free on Render (Recommended — One-Click Blueprint)

1. Push this repository to GitHub (public or private).
2. Go to [render.com](https://render.com) -> Sign up / Log in with GitHub -> click **New + -> Blueprint** and select your repository.
3. Render automatically reads **`render.yaml`**, which provisions both services on the **Free plan ($0/month)**:
   - **`pocketshift-db`**: Free Managed PostgreSQL SQL database (`DATABASE_URL` is auto-linked).
   - **`pocketshift-web`**: Free Python 3.11 Web Service running `backend.main:app` with `requirements.txt` and health check `/api/health`.
4. Add your secret environment variables in **Render Dashboard -> Environment** (never commit real secrets to Git):

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | Auto-linked on Render | PostgreSQL SQL connection string (falls back to local SQLite `data/pocketshift.db` when unset locally). |
| `ANTHROPIC_API_KEY` | Yes (for PocketShift AI) | Server-side Anthropic API key powering PocketShift AI (`/api/chat`, `claude-sonnet-5-5`). |
| `GEMINI_API_KEY` | Optional | Optional server-side Gemini API key for enhanced translation and vacancy drafting (`google-genai` SDK). |
| `ADMIN_OWNER_EMAIL` | Yes | Primary Admin Owner email (`wilwin2008pw@gmail.com`). |
| `ADMIN_OWNER_PHONE` | Yes | Authorized 10-digit Primary Admin phone number. |
| `ADMIN_PASSCODE` | Yes | Strong private Admin Password (10+ characters with letters and numbers). |
| `ALLOWED_ORIGINS` | Recommended | Comma-separated live custom domains (e.g., `https://pocketshift.in`). |
| `MERCHANT_UPI_ID` | Recommended | Official UPI ID for annual passes & settlements. |
| `GOOGLE_CLIENT_ID` | Optional | Google OAuth Web Client ID for student/merchant sign-in. |
| `RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET` / `RAZORPAY_WEBHOOK_SECRET` | Optional | Razorpay credentials for automated UPI checkout/webhooks. |

## 2. Manual Free Render Web Service Settings (No Credit Card Required)

- **Instance Type:** Free ($0/month)
- **Runtime:** Python 3 (`runtime.txt` sets `python-3.11.11`)
- **Build Command:** `pip install --upgrade pip && pip install -r requirements.txt`
- **Start Command:** `gunicorn -k uvicorn.workers.UvicornWorker backend.main:app --bind 0.0.0.0:$PORT --workers 1`
- **Health Check Path:** `/api/health`
- **SQL Tables:** Created automatically on startup by SQLAlchemy (`backend/models.py`), with reference DDL in `backend/schema.sql`.

## 3. Running Locally (Python + SQL)

```bash
pip install -r requirements.txt
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

## 4. Hidden Admin Panel Access & 3-Credential Entry

There is **no visible Admin link** on the Landing Page, Student App, or Merchant Console, and `/robots.txt` blocks search indexing of `/admin-vault/` and `/api/`.

- **Hidden Footer Trigger:** Click/tap **`PocketShift India`** in the Landing Page footer **5 times within 3 seconds**.
- **Hidden Keyboard Shortcut:** Press **`Ctrl + Shift + A`** (`Cmd + Shift + A` on Mac) on the Landing Page.
- **Direct URL:** `https://<your-render-url>/admin-vault/`
- **Strict Entry:** Requires **Authorized Admin Email + 10-Digit Admin Phone Number + Private Admin Password**.
