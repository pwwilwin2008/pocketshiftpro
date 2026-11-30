"""PocketShift Production Python FastAPI + SQL Backend for Render Hosting."""

from __future__ import annotations

import asyncio
import base64
import csv
import io
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

load_dotenv()

from backend import __version__
from backend.ai_service import (
    ask_concierge,
    draft_vacancy_with_ai,
    resolve_gemini_api_key,
    stream_pocketshift_chat,
    translate_batch_with_ai,
)
from backend.config import (
    PROJECT_ROOT,
    SUPPORTED_26_LANGUAGES,
    calculate_monthly_upi_fee,
    compute_annual_window,
    current_year_month,
    evaluate_subscription,
    get_data_dir,
    is_origin_allowed,
    is_production,
    is_valid_utr,
    mask_email,
    mask_phone,
    normalize_admin_phone,
    resolve_configured_owner_email,
)
from backend.database import DATABASE_URL, check_sql_connection, get_db, init_db
from backend.models import (
    AdminSettings,
    AdminTeamMember,
    FreeRegistrationPass,
    RtcSignal,
    Shift,
    ShiftApplication,
    User,
    WalletTransaction,
    WorkProgressReport,
)
from backend.security import (
    SlidingWindowRateLimiter,
    create_jwt_token,
    decode_jwt_token,
    hash_password,
    resolve_safe_path,
    timing_safe_equals,
    validate_password_strength,
    verify_password,
)

START_TIME = time.monotonic()
ADMIN_OWNER_EMAIL = resolve_configured_owner_email()

auth_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=30)
admin_auth_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=15)
ai_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=35)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="PocketShift Python + SQL Backend",
    version=__version__,
    docs_url=None if is_production() else "/api/docs",
    redoc_url=None,
    lifespan=lifespan,
)


class DynamicAllowlistCORSMiddleware(CORSMiddleware):
    def is_allowed_origin(self, origin: str) -> bool:
        return is_origin_allowed(origin)


app.add_middleware(
    DynamicAllowlistCORSMiddleware,
    allow_origins=[],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Requested-With"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(self), geolocation=()"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    if request.url.path.startswith("/admin-vault"):
        response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
        response.headers["Cache-Control"] = "no-store"
    return response


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "local"


def _enforce_rate_limit(limiter: SlidingWindowRateLimiter, request: Request, label: str) -> None:
    allowed, retry_after = limiter.allow(f"{label}:{_client_ip(request)}")
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Too many requests on {label}. Please wait {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


def _serialize_user(u: User) -> dict[str, Any]:
    sub = evaluate_subscription(
        u.role,
        u.subscription_started_at,
        u.subscription_expires_at,
        u.subscription_plan,
    )
    return {
        "id": u.id,
        "name": u.name,
        "phone": u.phone,
        "email": u.email,
        "role": u.role,
        "location": u.location,
        "preferred_lang": u.preferred_lang,
        "institution_type": u.institution_type,
        "skills": u.skills,
        "business_name": u.business_name,
        "registration_completed": u.registration_completed,
        "registration_fee_paid": u.registration_fee_paid,
        "subscription_plan": sub["subscription_plan"],
        "subscription_status": sub["subscription_status"],
        "subscription_active": sub["is_active"],
        "subscription_days_remaining": sub["subscription_days_remaining"],
        "subscription_waived_by_admin": u.subscription_waived_by_admin,
        "terms_accepted": u.terms_accepted,
        "autopay_enabled": u.autopay_enabled,
        "autopay_upi_id": u.autopay_upi_id,
        "autopay_upi_app": u.autopay_upi_app,
        "upi_id": u.upi_id,
        "wallet_balance": round(float(u.wallet_balance or 0.0), 2),
        "pocket_goal": round(float(u.pocket_goal or 3000.0), 2),
        "upi_outgoing_volume": round(float(u.upi_outgoing_volume or 0.0), 2),
        "kyc_selected_doc_type": u.kyc_selected_doc_type,
        "kyc_masked_number": u.kyc_masked_number,
        "kyc_verified": u.kyc_verified,
        "kyc_status": u.kyc_status,
        "account_suspended": u.account_suspended,
        "created_at": u.created_at.isoformat() if u.created_at else None,
    }


def get_current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required.")
    payload = decode_jwt_token(authorization[7:].strip())
    if not payload or payload.get("scope") != "user_portal":
        raise HTTPException(status_code=401, detail="Invalid or expired session token.")
    user = db.get(User, int(payload.get("uid", 0)))
    if not user:
        raise HTTPException(status_code=401, detail="Account not found.")
    if user.account_suspended:
        raise HTTPException(status_code=403, detail="Account is suspended by PocketShift Admin.")
    return user


def get_current_admin(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Admin Panel authentication required.")
    payload = decode_jwt_token(authorization[7:].strip())
    if not payload or payload.get("scope") != "owner_admin_vault":
        raise HTTPException(status_code=401, detail="Invalid or expired Admin Panel session.")
    email = str(payload.get("sub", "")).strip().lower()
    if email == ADMIN_OWNER_EMAIL:
        return {"email": email, "role": "owner"}
    member = db.scalar(
        select(AdminTeamMember).where(AdminTeamMember.email == email, AdminTeamMember.active.is_(True))
    )
    if not member:
        raise HTTPException(status_code=403, detail="Forbidden: Admin Panel restricted to authorized team.")
    return {"email": email, "role": "team"}


def _record_tx(
    db: Session,
    user_id: int,
    tx_type: str,
    title: str,
    amount: float,
    upi_handle: str | None = None,
    utr_number: str | None = None,
) -> WalletTransaction:
    tx = WalletTransaction(
        user_id=user_id,
        tx_ref=f"PSTX-{secrets.token_hex(5).upper()}",
        tx_type=tx_type,
        title=title[:200],
        amount=round(float(amount), 2),
        upi_handle=upi_handle,
        utr_number=utr_number,
        status="completed",
    )
    db.add(tx)
    return tx


def _resolve_owner_phone(settings: AdminSettings | None) -> str:
    env_phone = normalize_admin_phone(os.environ.get("ADMIN_OWNER_PHONE", ""))
    if env_phone:
        return env_phone
    return normalize_admin_phone(settings.owner_phone if settings else "")


def _verify_owner_passcode(passcode: str, settings: AdminSettings | None) -> tuple[bool, bool]:
    env_pass = os.environ.get("ADMIN_PASSCODE", "").strip()
    if env_pass:
        return timing_safe_equals(passcode, env_pass), False
    if settings and settings.passcode_hash:
        return verify_password(passcode, settings.passcode_hash), False
    return False, True


# ---------------------------------------------------------------------------
# Health, Robots, Mobile Config & Localization
# ---------------------------------------------------------------------------
@app.get("/api/health")
def api_health():
    db_ok = check_sql_connection()
    dialect = "postgresql" if DATABASE_URL.startswith("postgresql") else "sqlite"
    return {
        "status": "ok" if db_ok else "degraded",
        "backend": "python-fastapi",
        "database_engine": dialect,
        "database_connected": db_ok,
        "version": __version__,
        "env": "production" if is_production() else "development",
        "uptime_seconds": int(time.monotonic() - START_TIME),
        "ai_enabled": bool(resolve_gemini_api_key()),
        "translation_ready": True,
        "firebase_configured": (PROJECT_ROOT / "firebase-applet-config.json").exists(),
        "razorpay_live": bool(
            os.environ.get("RAZORPAY_KEY_ID", "").strip()
            and os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
        ),
    }


def _safe_origin(request: Request) -> str:
    proto = "https" if request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https" else "http"
    raw_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "localhost:8000").split(",")[0].strip()
    import re as _re
    safe_host = raw_host if _re.fullmatch(r"[a-zA-Z0-9.-]+(:\d+)?", raw_host) else "localhost:8000"
    return f"{proto}://{safe_host}"


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt(request: Request):
    origin = _safe_origin(request)
    return f"User-agent: *\nAllow: /\nDisallow: /admin-vault/\nDisallow: /api/\nSitemap: {origin}/sitemap.xml\n"


@app.get("/sitemap.xml")
def sitemap_xml(request: Request):
    origin = _safe_origin(request)
    urls = ["/", "/student/", "/shopkeeper/", "/ai/", "/chat/"]
    body = "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
            *[
                f'  <url><loc>{origin}{u}</loc><changefreq>weekly</changefreq><priority>{"1.0" if u == "/" else "0.8"}</priority></url>'
                for u in urls
            ],
            "</urlset>",
        ]
    )
    return Response(content=body, media_type="application/xml")


@app.get("/api/languages")
def api_languages():
    return {"languages": SUPPORTED_26_LANGUAGES}


@app.post("/api/translate")
async def api_translate(request: Request):
    body = await request.json()
    target_lang = str(body.get("target_lang", "en"))
    texts = body.get("texts") if isinstance(body.get("texts"), list) else []
    return await asyncio.to_thread(translate_batch_with_ai, texts, target_lang)


@app.get("/api/mobile-config")
def api_mobile_config():
    return {
        "platforms": ["ios", "android"],
        "student_app_id": "com.pocketshift.student",
        "merchant_app_id": "com.pocketshift.merchant",
        "annual_student_fee_inr": 100,
        "merchant_first_year_free": True,
        "annual_merchant_renewal_fee_inr": 100,
        "annual_cycle_days": 365,
        "autopay_supported": True,
        "merchant_upi_enabled": True,
    }


# ---------------------------------------------------------------------------
# Auth & KYC Routes (SQL-Backed)
# ---------------------------------------------------------------------------
@app.get("/api/auth/google-config")
def api_google_config():
    cid = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    return {
        "google_client_id": cid,
        "mode": "google_id_token_verified" if cid else "google_email_lookup",
        "existing_accounts_only": True,
        "auto_create_disabled": True,
    }


@app.post("/api/auth/student-register")
async def api_student_register(request: Request, db: Session = Depends(get_db)):
    _enforce_rate_limit(auth_rate_limiter, request, "student-register")
    body = await request.json()
    name = str(body.get("name", "")).strip()
    phone = normalize_admin_phone(body.get("phone", ""))
    email = str(body.get("email", "")).strip().lower() or None
    password = str(body.get("password", ""))
    location = str(body.get("location", "Kerala")).strip() or "Kerala"
    institution = str(body.get("institution_type", "")).strip() or None
    skills = str(body.get("skills", "")).strip() or None
    terms_accepted = bool(body.get("terms_accepted", False))
    utr = str(body.get("utr_number", "")).strip()
    free_code = str(body.get("free_pass_code", "")).strip().upper()

    if not name or not phone:
        raise HTTPException(status_code=400, detail="Enter your full name and 10-digit phone number.")
    if not terms_accepted:
        raise HTTPException(status_code=400, detail="Please accept PocketShift Terms & Conditions.")
    ok_pwd, pwd_err = validate_password_strength(password, min_len=8)
    if not ok_pwd:
        raise HTTPException(status_code=400, detail=pwd_err)

    existing = db.scalar(select(User).where(User.phone == phone, User.role == "student"))
    if existing:
        raise HTTPException(status_code=409, detail="A Student account already exists with this phone number.")

    waived = False
    settings = db.get(AdminSettings, 1)
    if settings and settings.free_registration_test_mode:
        waived = True
    elif free_code:
        vpass = db.scalar(
            select(FreeRegistrationPass).where(
                FreeRegistrationPass.code == free_code,
                FreeRegistrationPass.active.is_(True),
            )
        )
        if not vpass or vpass.used_count >= vpass.max_uses or vpass.role not in ("student", "both"):
            raise HTTPException(status_code=400, detail="Invalid or exhausted free registration voucher code.")
        vpass.used_count += 1
        waived = True
    elif not is_valid_utr(utr):
        raise HTTPException(
            status_code=400,
            detail="Enter a valid 12-digit UPI UTR number for the ₹100/year Student Annual Pass or a valid Free Pass code.",
        )

    started_at, expires_at = compute_annual_window()
    user = User(
        name=name,
        phone=phone,
        email=email,
        password_hash=hash_password(password),
        role="student",
        location=location,
        institution_type=institution,
        skills=skills,
        registration_completed=True,
        registration_fee_paid=True,
        subscription_plan="student_annual_100",
        subscription_started_at=started_at,
        subscription_expires_at=expires_at,
        subscription_waived_by_admin=waived,
        terms_accepted=True,
        terms_accepted_at=started_at,
        upi_id=f"{phone}@pocketshift",
    )
    db.add(user)
    db.flush()
    _record_tx(
        db,
        user.id,
        "debit",
        "Student Annual Pass (Admin Free Pass)" if waived else "Student Annual Membership (₹100/year)",
        0.0 if waived else 100.0,
        upi_handle=os.environ.get("MERCHANT_UPI_ID") or "pocketshift@upi",
        utr_number=None if waived else utr,
    )
    db.commit()
    db.refresh(user)

    token = create_jwt_token({"uid": user.id, "role": user.role, "scope": "user_portal"}, expires_hours=72)
    return {"access_token": token, "user": _serialize_user(user)}


@app.post("/api/auth/student-login")
async def api_student_login(request: Request, db: Session = Depends(get_db)):
    _enforce_rate_limit(auth_rate_limiter, request, "student-login")
    body = await request.json()
    phone = normalize_admin_phone(body.get("phone", ""))
    password = str(body.get("password", ""))
    user = db.scalar(select(User).where(User.phone == phone, User.role == "student"))
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid Student phone number or password.")
    if user.account_suspended:
        raise HTTPException(status_code=403, detail="Account suspended by Admin.")
    token = create_jwt_token({"uid": user.id, "role": user.role, "scope": "user_portal"}, expires_hours=72)
    return {"access_token": token, "user": _serialize_user(user)}


@app.post("/api/auth/merchant-register")
async def api_merchant_register(request: Request, db: Session = Depends(get_db)):
    _enforce_rate_limit(auth_rate_limiter, request, "merchant-register")
    body = await request.json()
    name = str(body.get("name", "")).strip()
    business_name = str(body.get("business_name", "")).strip() or name
    phone = normalize_admin_phone(body.get("phone", ""))
    email = str(body.get("email", "")).strip().lower() or None
    password = str(body.get("password", ""))
    location = str(body.get("location", "Kerala")).strip() or "Kerala"
    terms_accepted = bool(body.get("terms_accepted", False))

    if not name or not phone:
        raise HTTPException(status_code=400, detail="Enter owner name and 10-digit phone number.")
    if not terms_accepted:
        raise HTTPException(status_code=400, detail="Please accept PocketShift Terms & Conditions.")
    ok_pwd, pwd_err = validate_password_strength(password, min_len=8)
    if not ok_pwd:
        raise HTTPException(status_code=400, detail=pwd_err)

    existing = db.scalar(select(User).where(User.phone == phone, User.role == "shopkeeper"))
    if existing:
        raise HTTPException(status_code=409, detail="A Merchant account already exists with this phone number.")

    started_at, expires_at = compute_annual_window()
    user = User(
        name=name,
        business_name=business_name,
        phone=phone,
        email=email,
        password_hash=hash_password(password),
        role="shopkeeper",
        location=location,
        registration_completed=True,
        registration_fee_paid=True,
        subscription_plan="merchant_year1_free",
        subscription_started_at=started_at,
        subscription_expires_at=expires_at,
        terms_accepted=True,
        terms_accepted_at=started_at,
        upi_id=f"{phone}@pocketshift",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_jwt_token({"uid": user.id, "role": user.role, "scope": "user_portal"}, expires_hours=72)
    return {"access_token": token, "user": _serialize_user(user)}


@app.post("/api/auth/merchant-login")
@app.post("/api/auth/merchant-entry")
async def api_merchant_login(request: Request, db: Session = Depends(get_db)):
    _enforce_rate_limit(auth_rate_limiter, request, "merchant-login")
    body = await request.json()
    phone = normalize_admin_phone(body.get("phone", ""))
    password = str(body.get("password", ""))
    user = db.scalar(select(User).where(User.phone == phone, User.role == "shopkeeper"))
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid Merchant phone number or password.")
    if user.account_suspended:
        raise HTTPException(status_code=403, detail="Account suspended by Admin.")
    token = create_jwt_token({"uid": user.id, "role": user.role, "scope": "user_portal"}, expires_hours=72)
    return {"access_token": token, "user": _serialize_user(user)}


@app.post("/api/auth/google-signin")
async def api_google_signin(request: Request, db: Session = Depends(get_db)):
    _enforce_rate_limit(auth_rate_limiter, request, "google-signin")
    body = await request.json()
    email = str(body.get("email", "")).strip().lower()
    role = "shopkeeper" if body.get("role") == "shopkeeper" else "student"
    if not email:
        raise HTTPException(status_code=400, detail="Email is required for Google Sign-In.")
    user = db.scalar(select(User).where(User.email == email, User.role == role))
    if not user:
        raise HTTPException(
            status_code=404,
            detail="No existing account found for this email and role. Please register first.",
        )
    token = create_jwt_token({"uid": user.id, "role": user.role, "scope": "user_portal"}, expires_hours=72)
    return {"access_token": token, "user": _serialize_user(user)}


@app.get("/api/auth/me")
def api_auth_me(user: User = Depends(get_current_user)):
    return {"user": _serialize_user(user)}


@app.post("/api/auth/set-language")
async def api_set_language(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    body = await request.json()
    lang = str(body.get("lang", "en")).strip().lower()
    if lang not in SUPPORTED_26_LANGUAGES:
        lang = "en"
    user.preferred_lang = lang
    db.commit()
    return {"preferred_lang": lang}


@app.get("/api/auth/kyc-status")
def api_kyc_status(user: User = Depends(get_current_user)):
    return {
        "kyc_status": user.kyc_status,
        "kyc_verified": user.kyc_verified,
        "kyc_selected_doc_type": user.kyc_selected_doc_type,
        "kyc_masked_number": user.kyc_masked_number,
        "kyc_review_note": user.kyc_review_note,
    }


@app.post("/api/auth/kyc-update")
async def api_kyc_update(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _enforce_rate_limit(auth_rate_limiter, request, "kyc-update")
    body = await request.json()
    doc_type = str(body.get("doc_type", "")).strip().lower()
    doc_number = str(body.get("doc_number", "")).strip()
    photo_data_url = str(body.get("photo_proof_data_url", "")).strip()

    if doc_type not in ("aadhaar", "pan", "driving_license"):
        raise HTTPException(status_code=400, detail="Choose Aadhaar, PAN, or Driving Licence.")
    if len(doc_number) < 6 or len(doc_number) > 32:
        raise HTTPException(status_code=400, detail="Enter a valid document number.")

    proof_filename: str | None = None
    if photo_data_url.startswith("data:image/"):
        header, _, b64_part = photo_data_url.partition(",")
        ext = "png" if "image/png" in header else ("webp" if "image/webp" in header else "jpg")
        raw_bytes = base64.b64decode(b64_part)
        if len(raw_bytes) > 2 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Photo proof exceeds 2MB limit.")
        proof_dir = get_data_dir() / "kyc_proofs"
        proof_dir.mkdir(parents=True, exist_ok=True)
        fname = f"kyc_u{user.id}_{secrets.token_hex(6)}.{ext}"
        safe_path = resolve_safe_path(proof_dir, fname)
        if safe_path is None:
            raise HTTPException(status_code=400, detail="Invalid proof filename.")
        safe_path.write_bytes(raw_bytes)
        proof_filename = fname

    masked = ("X" * max(0, len(doc_number) - 4)) + doc_number[-4:]
    user.kyc_selected_doc_type = doc_type
    user.kyc_masked_number = masked
    user.kyc_photo_proof_file = proof_filename
    user.kyc_status = "pending"
    user.kyc_verified = False
    user.kyc_submitted_at = datetime.now(timezone.utc)
    user.kyc_provider_ref = f"KYC-{user.id}-{secrets.token_hex(3).upper()}"
    db.commit()
    return {
        "message": "KYC submitted and queued for Admin Panel review.",
        "kyc_status": user.kyc_status,
        "kyc_masked_number": user.kyc_masked_number,
    }


# ---------------------------------------------------------------------------
# Shifts & Applications Routes (SQL-Backed)
# ---------------------------------------------------------------------------
@app.get("/api/shifts/live-feed")
@app.get("/api/shifts/open")
def api_shifts_open(job_mode: str | None = None, db: Session = Depends(get_db)):
    stmt = select(Shift).where(Shift.status == "open").order_by(desc(Shift.created_at))
    if job_mode in ("offline", "online"):
        stmt = stmt.where(Shift.job_mode == job_mode)
    rows = db.scalars(stmt).all()
    return {
        "shifts": [
            {
                "id": s.id,
                "merchant_id": s.merchant_id,
                "merchant_name": s.merchant.business_name or s.merchant.name if s.merchant else "Merchant",
                "title": s.title,
                "job_mode": s.job_mode,
                "description": s.description,
                "location": s.location,
                "timing": s.timing,
                "pay_amount": s.pay_amount,
                "status": s.status,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in rows
        ]
    }


@app.post("/api/shifts/create")
async def api_shifts_create(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user.role != "shopkeeper":
        raise HTTPException(status_code=403, detail="Only Merchants can publish shifts.")
    body = await request.json()
    title = str(body.get("title", "")).strip()
    pay_amount = float(body.get("pay_amount", 0))
    if not title or pay_amount <= 0:
        raise HTTPException(status_code=400, detail="Enter a shift title and valid pay amount.")

    shift = Shift(
        merchant_id=user.id,
        title=title[:160],
        job_mode="online" if body.get("job_mode") == "online" else "offline",
        description=str(body.get("description", "")).strip(),
        location=str(body.get("location", user.location)).strip() or user.location,
        timing=str(body.get("timing", "Flexible")).strip() or "Flexible",
        pay_amount=round(pay_amount, 2),
        arrival_otp=f"{secrets.randbelow(9000) + 1000}",
    )
    db.add(shift)
    db.commit()
    db.refresh(shift)
    return {"id": shift.id, "title": shift.title, "status": shift.status}


@app.post("/api/shifts/{shift_id}/apply")
async def api_shifts_apply(
    shift_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Only Students can apply for shifts.")
    shift = db.get(Shift, shift_id)
    if not shift or shift.status != "open":
        raise HTTPException(status_code=404, detail="Open shift not found.")
    body = await request.json()
    existing = db.scalar(
        select(ShiftApplication).where(
            ShiftApplication.shift_id == shift_id,
            ShiftApplication.student_id == user.id,
        )
    )
    if existing:
        raise HTTPException(status_code=409, detail="You have already applied for this shift.")
    app_row = ShiftApplication(
        shift_id=shift_id,
        student_id=user.id,
        note=str(body.get("note", "")).strip()[:500],
    )
    db.add(app_row)
    db.commit()
    db.refresh(app_row)
    return {"application_id": app_row.id, "status": app_row.status}


@app.post("/api/shifts/{shift_id}/accept/{app_id}")
def api_shifts_accept(
    shift_id: int,
    app_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    shift = db.get(Shift, shift_id)
    if not shift or shift.merchant_id != user.id:
        raise HTTPException(status_code=403, detail="Only the posting merchant can accept applicants.")
    app_row = db.get(ShiftApplication, app_id)
    if not app_row or app_row.shift_id != shift_id:
        raise HTTPException(status_code=404, detail="Application not found.")
    app_row.status = "accepted"
    shift.status = "assigned"
    shift.assigned_student_id = app_row.student_id
    db.commit()
    return {"status": "assigned", "assigned_student_id": shift.assigned_student_id}


@app.post("/api/shifts/{shift_id}/complete")
def api_shifts_complete(
    shift_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    shift = db.get(Shift, shift_id)
    if not shift or shift.merchant_id != user.id:
        raise HTTPException(status_code=403, detail="Only the posting merchant can complete this shift.")
    shift.status = "completed"
    if shift.assigned_student_id:
        student = db.get(User, shift.assigned_student_id)
        if student:
            student.wallet_balance = round(float(student.wallet_balance or 0.0) + shift.pay_amount, 2)
            _record_tx(db, student.id, "credit", f"Shift Payout: {shift.title}", shift.pay_amount)
    db.commit()
    return {"status": "completed"}


# ---------------------------------------------------------------------------
# Dual UPI Wallet & Payments Routes (SQL-Backed)
# ---------------------------------------------------------------------------
@app.get("/api/payments/wallet")
def api_payments_wallet(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    txs = db.scalars(
        select(WalletTransaction)
        .where(WalletTransaction.user_id == user.id)
        .order_by(desc(WalletTransaction.created_at))
        .limit(100)
    ).all()
    return {
        "upi_id": user.upi_id,
        "wallet_balance": round(float(user.wallet_balance or 0.0), 2),
        "pocket_goal": round(float(user.pocket_goal or 3000.0), 2),
        "transactions": [
            {
                "id": t.id,
                "tx_ref": t.tx_ref,
                "tx_type": t.tx_type,
                "title": t.title,
                "amount": t.amount,
                "upi_handle": t.upi_handle,
                "utr_number": t.utr_number,
                "status": t.status,
                "created_at": t.created_at.isoformat() if t.created_at else None,
            }
            for t in txs
        ],
    }


@app.post("/api/payments/wallet/send-upi")
async def api_wallet_send_upi(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    body = await request.json()
    recipient_upi = str(body.get("upi_id", "")).strip()
    amount = round(float(body.get("amount", 0)), 2)
    note = str(body.get("note", "UPI Transfer")).strip()[:140]
    if not recipient_upi or "@" not in recipient_upi or amount <= 0:
        raise HTTPException(status_code=400, detail="Enter a valid recipient UPI ID and positive amount.")

    ym = current_year_month()
    monthly_vol = user.upi_outgoing_monthly_volume if user.upi_outgoing_month == ym else 0.0
    fee_info = calculate_monthly_upi_fee(user.role, monthly_vol, amount)
    total_debited = float(fee_info["total_debited"])
    if float(user.wallet_balance or 0.0) < total_debited:
        raise HTTPException(status_code=400, detail="Insufficient Pocket UPI wallet balance.")

    user.wallet_balance = round(float(user.wallet_balance) - total_debited, 2)
    user.upi_outgoing_month = ym
    user.upi_outgoing_monthly_volume = round(monthly_vol + amount, 2)
    user.upi_outgoing_volume = round(float(user.upi_outgoing_volume or 0.0) + amount, 2)
    tx = _record_tx(db, user.id, "debit", f"UPI to {recipient_upi}: {note}", amount, upi_handle=recipient_upi)
    db.commit()
    return {
        "tx_ref": tx.tx_ref,
        "wallet_balance": user.wallet_balance,
        "fee_applied": fee_info["fee_applied"],
        "fee_amount": fee_info["fee_amount"],
    }


@app.post("/api/payments/wallet/set-goal")
async def api_wallet_set_goal(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    body = await request.json()
    goal = round(float(body.get("pocket_goal", 3000)), 2)
    if goal < 100 or goal > 500000:
        raise HTTPException(status_code=400, detail="Pocket goal must be between ₹100 and ₹5,00,000.")
    user.pocket_goal = goal
    db.commit()
    return {"pocket_goal": user.pocket_goal}


# ---------------------------------------------------------------------------
# Work Progress Reports & Audit CSV (SQL-Backed)
# ---------------------------------------------------------------------------
@app.post("/api/reports/create")
async def api_reports_create(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Only Students can submit Work Progress Reports.")
    body = await request.json()
    shift_id = int(body.get("shift_id", 0))
    shift = db.get(Shift, shift_id)
    if not shift:
        raise HTTPException(status_code=404, detail="Shift not found.")
    report = WorkProgressReport(
        shift_id=shift.id,
        student_id=user.id,
        merchant_id=shift.merchant_id,
        milestone_title=str(body.get("milestone_title", "Shift Progress")).strip()[:160],
        work_summary=str(body.get("work_summary", "")).strip()[:2000],
        deliverable_url=str(body.get("deliverable_url", "")).strip()[:300] or None,
        checklist_json=json.dumps(body.get("checklist", [])),
        progress_percent=max(0, min(100, int(body.get("progress_percent", 0)))),
        hours_logged=max(0.0, min(200.0, float(body.get("hours_logged", 0.0)))),
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return {"id": report.id, "status": report.status}


@app.get("/api/reports/export/csv")
def api_reports_export_csv(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    col = WorkProgressReport.student_id if user.role == "student" else WorkProgressReport.merchant_id
    reports = db.scalars(
        select(WorkProgressReport).where(col == user.id).order_by(desc(WorkProgressReport.created_at))
    ).all()
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow(["Report ID", "Shift ID", "Milestone", "Progress %", "Hours Logged", "Status", "Created At"])
    for r in reports:
        writer.writerow([r.id, r.shift_id, r.milestone_title, r.progress_percent, r.hours_logged, r.status, r.created_at])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="pocketshift_work_reports.csv"'},
    )


@app.post("/api/rtc/masked-call/{app_id}")
def api_rtc_masked_call(
    app_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    app_row = db.get(ShiftApplication, app_id)
    if not app_row:
        raise HTTPException(status_code=404, detail="Shift application not found.")
    channel = f"PS-CALL-{app_id}-{secrets.token_hex(3).upper()}"
    db.add(RtcSignal(application_id=app_id, caller_id=user.id, channel_code=channel))
    db.commit()
    return {"channel_code": channel, "status": "bridge_ready"}


# ---------------------------------------------------------------------------
# Strict 3-Credential Private Admin Vault Routes (SQL-Backed)
# ---------------------------------------------------------------------------
@app.get("/api/admin/auth-status")
def api_admin_auth_status(db: Session = Depends(get_db)):
    settings = db.get(AdminSettings, 1)
    env_pass = bool(os.environ.get("ADMIN_PASSCODE", "").strip())
    claimed = bool(settings and settings.passcode_hash)
    owner_phone = _resolve_owner_phone(settings)
    team_count = db.scalars(select(AdminTeamMember).where(AdminTeamMember.active.is_(True))).all()
    return {
        "owner_hint": mask_email(ADMIN_OWNER_EMAIL),
        "owner_phone_configured": bool(owner_phone),
        "owner_phone_hint": mask_phone(owner_phone) if owner_phone else None,
        "requires_three_factor": True,
        "firebase_google_enabled": True,
        "passcode_configured": env_pass or claimed,
        "can_claim_first_run_passcode": not env_pass and not claimed,
        "team_members_count": len(team_count),
    }


@app.post("/api/admin/claim-passcode")
async def api_admin_claim(request: Request, db: Session = Depends(get_db)):
    _enforce_rate_limit(admin_auth_rate_limiter, request, "admin-claim")
    settings = db.get(AdminSettings, 1)
    if os.environ.get("ADMIN_PASSCODE", "").strip() or (settings and settings.passcode_hash):
        raise HTTPException(
            status_code=409,
            detail="Admin Vault credentials are already configured. Sign in with Email, Phone, and Password.",
        )

    body = await request.json()
    email = str(body.get("owner_email", "")).strip().lower()
    phone = normalize_admin_phone(body.get("owner_phone", ""))
    passcode = str(body.get("passcode", ""))
    if email != ADMIN_OWNER_EMAIL:
        raise HTTPException(status_code=403, detail="Admin email does not match the authorized owner.")
    if not phone:
        raise HTTPException(status_code=400, detail="Enter a valid 10-digit Admin Phone Number.")
    ok_pwd, pwd_err = validate_password_strength(passcode, min_len=10)
    if not ok_pwd:
        raise HTTPException(status_code=400, detail=pwd_err)

    if not settings:
        settings = AdminSettings(id=1, owner_email=ADMIN_OWNER_EMAIL)
        db.add(settings)
    settings.owner_email = ADMIN_OWNER_EMAIL
    settings.owner_phone = normalize_admin_phone(os.environ.get("ADMIN_OWNER_PHONE", "")) or phone
    settings.passcode_hash = hash_password(passcode)
    settings.claimed_at = datetime.now(timezone.utc)
    db.commit()

    token = create_jwt_token({"sub": ADMIN_OWNER_EMAIL, "role": "owner", "scope": "owner_admin_vault"}, expires_hours=8)
    return {
        "admin_token": token,
        "owner_email": ADMIN_OWNER_EMAIL,
        "admin_role": "owner",
        "auth_mode": "owner_three_factor_claimed",
    }


@app.post("/api/admin/passcode-login")
async def api_admin_passcode_login(request: Request, db: Session = Depends(get_db)):
    _enforce_rate_limit(admin_auth_rate_limiter, request, "admin-login")
    body = await request.json()
    email = str(body.get("owner_email", "")).strip().lower()
    phone = normalize_admin_phone(body.get("owner_phone", ""))
    passcode = str(body.get("passcode", ""))

    if not email or not phone or not passcode:
        raise HTTPException(
            status_code=403,
            detail="Enter your authorized Admin Email, 10-digit Admin Phone Number, and Password.",
        )

    settings = db.get(AdminSettings, 1)
    if email == ADMIN_OWNER_EMAIL:
        ok_pass, not_configured = _verify_owner_passcode(passcode, settings)
        if not_configured:
            raise HTTPException(status_code=400, detail="Admin Vault is not initialized yet.")
        if not ok_pass:
            raise HTTPException(status_code=403, detail="Invalid Admin Email, Phone Number, or Password.")

        configured_phone = _resolve_owner_phone(settings)
        if configured_phone:
            if not timing_safe_equals(phone, configured_phone):
                raise HTTPException(status_code=403, detail="Invalid Admin Email, Phone Number, or Password.")
        elif settings:
            settings.owner_phone = phone
            db.commit()

        token = create_jwt_token({"sub": ADMIN_OWNER_EMAIL, "role": "owner", "scope": "owner_admin_vault"}, expires_hours=8)
        return {
            "admin_token": token,
            "owner_email": ADMIN_OWNER_EMAIL,
            "admin_role": "owner",
            "auth_mode": "owner_three_factor_verified",
        }

    member = db.scalar(
        select(AdminTeamMember).where(AdminTeamMember.email == email, AdminTeamMember.active.is_(True))
    )
    if (
        not member
        or normalize_admin_phone(member.phone) != phone
        or not verify_password(passcode, member.passcode_hash)
    ):
        raise HTTPException(status_code=403, detail="Access denied. Invalid Admin Email, Phone Number, or Password.")

    token = create_jwt_token({"sub": member.email, "role": "team", "scope": "owner_admin_vault"}, expires_hours=8)
    return {
        "admin_token": token,
        "owner_email": member.email,
        "admin_role": "team",
        "auth_mode": "team_three_factor_verified",
    }


@app.get("/api/admin/overview")
def api_admin_overview(admin: dict[str, str] = Depends(get_current_admin), db: Session = Depends(get_db)):
    users = db.scalars(select(User).order_by(desc(User.created_at))).all()
    shifts = db.scalars(select(Shift).order_by(desc(Shift.created_at))).all()
    txs = db.scalars(select(WalletTransaction).order_by(desc(WalletTransaction.created_at))).all()
    reports = db.scalars(select(WorkProgressReport).order_by(desc(WorkProgressReport.created_at))).all()
    team = db.scalars(select(AdminTeamMember).where(AdminTeamMember.active.is_(True))).all()
    passes = db.scalars(select(FreeRegistrationPass).order_by(desc(FreeRegistrationPass.created_at))).all()
    settings = db.get(AdminSettings, 1)

    return {
        "admin_email": admin["email"],
        "admin_role": admin["role"],
        "summary": {
            "total_users": len(users),
            "total_students": sum(1 for u in users if u.role == "student"),
            "total_merchants": sum(1 for u in users if u.role == "shopkeeper"),
            "pending_kyc_count": sum(1 for u in users if u.kyc_status == "pending"),
            "verified_kyc_count": sum(1 for u in users if u.kyc_verified),
            "total_shifts": len(shifts),
            "total_work_reports": len(reports),
            "total_transactions": len(txs),
            "total_money_volume_inr": round(sum(float(t.amount or 0.0) for t in txs), 2),
            "team_members_count": len(team),
        },
        "test_mode": {
            "free_registration_test_mode": bool(settings and settings.free_registration_test_mode),
        },
        "team_members": [
            {
                "email": m.email,
                "phone": mask_phone(m.phone),
                "name": m.name,
                "role": m.role,
                "active": m.active,
            }
            for m in team
        ],
        "users": [_serialize_user(u) for u in users],
        "free_passes": [
            {
                "id": p.id,
                "code": p.code,
                "role": p.role,
                "max_uses": p.max_uses,
                "used_count": p.used_count,
                "active": p.active,
            }
            for p in passes
        ],
    }


@app.post("/api/admin/team/add")
async def api_admin_team_add(
    request: Request,
    admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    if admin["role"] != "owner":
        raise HTTPException(status_code=403, detail="Only Primary Owner can add Admin Team members.")
    body = await request.json()
    name = str(body.get("name", "")).strip()
    email = str(body.get("email", "")).strip().lower()
    phone = normalize_admin_phone(body.get("phone", ""))
    passcode = str(body.get("passcode", ""))
    if not name or not email or not phone:
        raise HTTPException(status_code=400, detail="Enter Admin Team name, email, and 10-digit phone.")
    ok_pwd, pwd_err = validate_password_strength(passcode, min_len=8)
    if not ok_pwd:
        raise HTTPException(status_code=400, detail=pwd_err)

    existing = db.scalar(select(AdminTeamMember).where(AdminTeamMember.email == email))
    if existing:
        existing.name = name
        existing.phone = phone
        existing.passcode_hash = hash_password(passcode)
        existing.active = True
    else:
        db.add(
            AdminTeamMember(
                email=email,
                phone=phone,
                name=name,
                passcode_hash=hash_password(passcode),
                added_by=admin["email"],
            )
        )
    db.commit()
    return {"message": f"Authorized Admin Team access granted to {name} ({email})."}


@app.post("/api/admin/kyc/{user_id}/decision")
async def api_admin_kyc_decision(
    user_id: int,
    request: Request,
    admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    body = await request.json()
    decision = str(body.get("decision", "")).strip().lower()
    note = str(body.get("note", "")).strip()[:300]
    if decision not in ("approved", "rejected"):
        raise HTTPException(status_code=400, detail="Decision must be 'approved' or 'rejected'.")
    user.kyc_verified = decision == "approved"
    user.kyc_status = "verified" if decision == "approved" else "rejected"
    user.kyc_reviewed_by = admin["email"]
    user.kyc_review_note = note or None
    if decision == "approved":
        user.kyc_verified_at = datetime.now(timezone.utc)
    db.commit()
    return {"user_id": user.id, "kyc_status": user.kyc_status, "kyc_verified": user.kyc_verified}


# ---------------------------------------------------------------------------
# PocketShift AI Routes (Server-Side google-genai SDK)
# ---------------------------------------------------------------------------
@app.post("/api/ai/chat/stream")
async def api_ai_chat_stream(request: Request):
    _enforce_rate_limit(ai_rate_limiter, request, "ai-chat")
    body = await request.json()
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    mode = str(body.get("mode", "general"))
    model = str(body.get("model", "gemini-4-hydrogen"))
    language = str(body.get("language", "en"))
    if not messages:
        raise HTTPException(status_code=400, detail="Please send at least one message to PocketShift AI.")

    def event_generator():
        try:
            for delta in stream_pocketshift_chat(messages=messages, mode=mode, language=language, model=model):
                yield f"data: {json.dumps({'delta': delta})}\n\n"
            yield f"data: {json.dumps({'done': True})}\n\n"
        except Exception as exc:
            yield f"data: {json.dumps({'error': str(exc)})}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream; charset=utf-8",
        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"},
    )


@app.post("/api/ai/concierge")
async def api_ai_concierge(request: Request):
    _enforce_rate_limit(ai_rate_limiter, request, "ai-concierge")
    body = await request.json()
    question = str(body.get("question", "")).strip()
    messages = body.get("messages") if isinstance(body.get("messages"), list) else None
    model = str(body.get("model", "gemini-4-hydrogen"))
    language = str(body.get("language", "en"))
    if not question and not messages:
        raise HTTPException(status_code=400, detail="Please enter a question for PocketShift AI.")
    try:
        return ask_concierge(question=question, language=language, messages=messages, model=model)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/api/ai/draft-vacancy")
async def api_ai_draft_vacancy(request: Request, user: User = Depends(get_current_user)):
    if user.role != "shopkeeper":
        raise HTTPException(status_code=403, detail="Only merchants can use the AI vacancy writer.")
    body = await request.json()
    title = str(body.get("title", "")).strip()
    if not title:
        raise HTTPException(status_code=400, detail="Enter a role title first.")
    try:
        return draft_vacancy_with_ai(
            job_mode="online" if body.get("job_mode") == "online" else "offline",
            title=title,
            location=str(body.get("location", "")),
            pay_amount=body.get("pay_amount"),
            language=str(body.get("language", user.preferred_lang or "en")),
        )
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))


# ---------------------------------------------------------------------------
# Vendor Assets, Favicon & Static Multi-Portal Mounts
# ---------------------------------------------------------------------------
@app.get("/favicon.ico")
def serve_favicon():
    fav = PROJECT_ROOT / "favicon.ico"
    if fav.exists():
        return FileResponse(fav, media_type="image/jpeg")
    return Response(status_code=404)


@app.get("/vendor/jsQR.js")
def serve_jsqr():
    f = PROJECT_ROOT / "node_modules" / "jsqr" / "dist" / "jsQR.js"
    return FileResponse(f) if f.exists() else Response(status_code=404)


@app.get("/vendor/d3.min.js")
def serve_d3():
    f = PROJECT_ROOT / "node_modules" / "d3" / "dist" / "d3.min.js"
    return FileResponse(f) if f.exists() else Response(status_code=404)


@app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def api_not_found(rest: str):
    return JSONResponse(status_code=404, content={"detail": "API endpoint not found."})


def _mount_static_if_exists(route: str, folder: Path, html: bool = True) -> None:
    if folder.exists():
        app.mount(route, StaticFiles(directory=str(folder), html=html), name=route.strip("/") or "root")


_mount_static_if_exists("/assets", PROJECT_ROOT / "src" / "assets", html=False)
_mount_static_if_exists("/shared", PROJECT_ROOT / "shared", html=False)
_mount_static_if_exists("/student", PROJECT_ROOT / "student_app", html=True)
_mount_static_if_exists("/shopkeeper", PROJECT_ROOT / "shopkeeper_app", html=True)
_mount_static_if_exists("/ai", PROJECT_ROOT / "ai_app", html=True)
_mount_static_if_exists("/chat", PROJECT_ROOT / "chat_app", html=True)
_mount_static_if_exists("/admin-vault", PROJECT_ROOT / "admin_app", html=True)
_mount_static_if_exists("/", PROJECT_ROOT / "web_landing", html=True)
