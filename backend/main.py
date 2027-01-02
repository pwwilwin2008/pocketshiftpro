"""PocketShift Production FastAPI Backend (Host-Neutral Docker + Neon PostgreSQL)."""

from __future__ import annotations

import asyncio
import hmac
import html as html_lib
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

logger = logging.getLogger("pocketshift")

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from sqlalchemy.orm import Session

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from backend.ai_service import (  # noqa: E402
    draft_vacancy_with_ai,
    extract_student_registration_from_resume,
    extract_vacancy_from_poster,
    match_shifts_with_ai,
    resolve_anthropic_api_key,
    resolve_gemini_api_key,
    run_pocketshift_gemini_chat,
    translate_batch_with_ai,
)
from backend.config import (  # noqa: E402
    PROJECT_ROOT as BASE_DIR,
    SUPPORTED_26_LANGUAGES,
    get_allowed_origins_list,
    get_app_public_url,
    get_data_dir,
    get_legal_site_config,
    is_manual_payment_mode,
    is_origin_allowed,
    is_production,
    is_same_origin_request,
    validate_production_config,
)
from backend.database import SessionLocal, get_db, init_db  # noqa: E402
from backend.helpers import (  # noqa: E402
    ai_rate_limiter,
    enforce_ai_daily_quota,
    enforce_rate_limit,
    get_current_user,
    read_json_body,
    run_scheduled_student_auto_renewals,
)
from backend.models import Shift, User  # noqa: E402
from backend.routes.admin import router as admin_router  # noqa: E402
from backend.routes.auth import router as auth_router  # noqa: E402
from backend.routes.cloud import router as cloud_router  # noqa: E402
from backend.routes.payments import router as payments_router  # noqa: E402
from backend.routes.reports import router as reports_router  # noqa: E402
from backend.routes.rtc import router as rtc_router  # noqa: E402
from backend.routes.safety import router as safety_router  # noqa: E402
from backend.routes.shifts import router as shifts_router  # noqa: E402
from backend.routes.whatsapp import (  # noqa: E402
    public_webhook_router as whatsapp_public_webhook_router,
    router as whatsapp_router,
)
from backend.whatsapp_service import process_weekly_whatsapp_reminders  # noqa: E402

from backend.security import PiiRedactingFilter  # noqa: E402
from backend.database import check_db_readiness  # noqa: E402
from backend.security import check_redis_readiness  # noqa: E402

# Attach PII & secret redaction filter to application and uvicorn loggers.
_redactor = PiiRedactingFilter()
for _lname in ("pocketshift", "uvicorn", "uvicorn.access", "uvicorn.error"):
    logging.getLogger(_lname).addFilter(_redactor)

SERVER_START_TIME = time.monotonic()

# Fail fast in production if required secrets/database config are missing or weak.
validate_production_config()

ASSETS_DIR = BASE_DIR / "assets" if (BASE_DIR / "assets").exists() else (BASE_DIR / "src" / "assets")
SHARED_DIR = BASE_DIR / "shared"
STUDENT_DIR = BASE_DIR / "student_app"
SHOPKEEPER_DIR = BASE_DIR / "shopkeeper_app"
CHAT_DIR = BASE_DIR / "chat_app"
ADMIN_DIR = BASE_DIR / "admin_app"
LANDING_DIR = BASE_DIR / "web_landing"
LEGAL_DIR = LANDING_DIR / "legal"


async def _hourly_renewal_loop() -> None:
    while True:
        await asyncio.sleep(3600)
        try:
            run_scheduled_student_auto_renewals()
        except Exception:
            pass
        try:
            with SessionLocal() as db:
                process_weekly_whatsapp_reminders(db)
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_production_config()
    init_db()
    if os.environ.get("VERCEL", "").strip():
        # Serverless functions freeze between requests; scheduled jobs run via /api/internal/cron-hourly.
        yield
        return
    try:
        run_scheduled_student_auto_renewals()
    except Exception:
        pass
    task = asyncio.create_task(_hourly_renewal_loop())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(
    title="PocketShift API",
    version="26.1.0",
    lifespan=lifespan,
    docs_url=None if is_production() else "/docs",
    redoc_url=None if is_production() else "/redoc",
)

# Strict CORS: in production ONLY explicit ALLOWED_ORIGINS are accepted.
if is_production():
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_allowed_origins_list(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-Requested-With", "Idempotency-Key", "X-Idempotency-Key"],
    )
else:
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$|^capacitor://localhost$",
        allow_origins=get_allowed_origins_list(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-Requested-With", "Idempotency-Key", "X-Idempotency-Key"],
    )


def _build_content_security_policy() -> str:
    directives = [
        "default-src 'self'",
        "script-src 'self' https://accounts.google.com https://checkout.razorpay.com https://apis.google.com https://www.gstatic.com",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com",
        "font-src 'self' https://fonts.gstatic.com data:",
        "img-src 'self' data: blob: https://*.googleusercontent.com https://*.razorpay.com https://www.gstatic.com",
        "connect-src 'self' https://accounts.google.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://firebase.googleapis.com https://firebaseinstallations.googleapis.com https://api.razorpay.com https://lumberjack.razorpay.com https://translate.googleapis.com https://api.mymemory.translated.net",
        "frame-src 'self' https://accounts.google.com https://api.razorpay.com https://checkout.razorpay.com https://*.firebaseapp.com blob: data:",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self' https://api.razorpay.com",
    ]
    if is_production():
        directives.append("frame-ancestors 'self'")
        directives.append("upgrade-insecure-requests")
    return "; ".join(directives)


CONTENT_SECURITY_POLICY = _build_content_security_policy()


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/"):
        # Defense-in-depth CSRF / cross-origin mutation guard (exempt server-to-server webhooks with no Origin header).
        same_origin_ok = is_same_origin_request(
            origin,
            request.headers.get("host"),
            request.url.scheme,
            request.headers.get("sec-fetch-site"),
        )
        if origin and not is_origin_allowed(origin) and not same_origin_ok:
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-origin request denied by security policy."},
                headers={"X-Content-Type-Options": "nosniff"},
            )
        allowed_support_post_paths = (
            "/api/auth/support-session/exit",
            "/api/auth/support-session/exchange",
            "/api/auth/admin-handoff-exchange",
        )
        if request.url.path not in allowed_support_post_paths:
            auth_hdr = request.headers.get("authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                from backend.security import decode_jwt_token

                claims = decode_jwt_token(auth_hdr[7:].strip())
                if claims and claims.get("scope") == "admin_support_session":
                    blocked = JSONResponse(
                        status_code=403,
                        content={
                            "detail": "Read-only Admin Support Session: modifying customer account, KYC, password, or financial data is disabled."
                        },
                    )
                    if origin and is_origin_allowed(origin):
                        blocked.headers.setdefault("Access-Control-Allow-Origin", origin)
                        blocked.headers.setdefault("Access-Control-Allow-Credentials", "true")
                    blocked.headers["X-Content-Type-Options"] = "nosniff"
                    return blocked

    response = await call_next(request)
    if origin and is_origin_allowed(origin):
        response.headers.setdefault("Access-Control-Allow-Origin", origin)
        response.headers.setdefault("Access-Control-Allow-Credentials", "true")
    response.headers["X-Content-Type-Options"] = "nosniff"
    if is_production():
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    if request.url.path.startswith("/admin-vault"):
        response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
        response.headers["Cache-Control"] = "no-store"
    elif (
        request.url.path.endswith(".html")
        or request.url.path in ("/", "/student/", "/shopkeeper/", "/chat/", "/ai/")
    ):
        response.headers.setdefault("Cache-Control", "no-cache, no-store, must-revalidate")
    return response


# Mount all domain routers
app.include_router(auth_router)
app.include_router(payments_router)
app.include_router(shifts_router)
app.include_router(safety_router)
app.include_router(rtc_router)
app.include_router(reports_router)
app.include_router(admin_router)
app.include_router(cloud_router)
app.include_router(whatsapp_router)
app.include_router(whatsapp_public_webhook_router)


def _resolve_safe_origin(request: Request) -> str:
    proto = (
        "https"
        if request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https"
        else "http"
    )
    raw_host = (
        str(request.headers.get("x-forwarded-host") or request.headers.get("host") or "localhost:3000")
        .split(",")[0]
        .strip()
    )
    safe_host = raw_host if re.fullmatch(r"[a-zA-Z0-9.-]+(:\d+)?", raw_host) else "localhost:3000"
    return f"{proto}://{safe_host}"


# ---------------------------------------------------------------------------
# Core Health, Languages, Translation, Mobile Config & Authenticated AI Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/health")
def api_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": "26.1.0",
        "env": "production" if is_production() else "development",
        "uptime_seconds": int(round(time.monotonic() - SERVER_START_TIME)),
        "data_dir_ready": get_data_dir().exists(),
        "ai_enabled": bool(resolve_anthropic_api_key() or resolve_gemini_api_key()),
        "translation_ready": True,
        "firebase_configured": (BASE_DIR / "firebase-applet-config.json").exists(),
        "razorpay_live": not is_manual_payment_mode(),
        "manual_payment_mode": is_manual_payment_mode(),
    }


@app.get("/api/ready")
def api_ready() -> JSONResponse:
    """Deep readiness probe checking database connectivity, storage mode, and rate-limiter backend."""
    from backend.config import allow_local_kyc_storage_in_prod, is_r2_configured
    from backend.security import has_aesgcm_support

    db_info = check_db_readiness()
    redis_info = check_redis_readiness()
    r2_ok = is_r2_configured()
    storage_ok = r2_ok or (not is_production()) or allow_local_kyc_storage_in_prod()
    crypto_ok = has_aesgcm_support() or (not is_production())
    ready = bool(db_info["connected"] and storage_ok and crypto_ok)
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "ready" if ready else "degraded",
            "database": db_info,
            "rate_limiter": redis_info,
            "kyc_storage": {"mode": "r2" if r2_ok else "local_volume", "ready": storage_ok},
            "authenticated_encryption": "aes-256-gcm" if has_aesgcm_support() else "unavailable",
        },
    )


@app.get("/api/internal/cron-hourly")
def api_internal_cron_hourly(request: Request) -> JSONResponse:
    """Secret-protected endpoint for Vercel Cron / external schedulers on serverless hosts."""
    expected = (os.environ.get("CRON_SECRET") or "").strip()
    if len(expected) < 16:
        raise HTTPException(
            status_code=503,
            detail="CRON_SECRET (min 16 characters) must be configured on the server.",
        )
    auth_hdr = request.headers.get("authorization", "")
    provided = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid cron authorization token.")

    init_db()
    renewals_ran = True
    try:
        run_scheduled_student_auto_renewals()
    except Exception:
        renewals_ran = False

    wa_result: dict[str, Any] = {"ok": False}
    try:
        with SessionLocal() as db:
            wa_result = process_weekly_whatsapp_reminders(db)
    except Exception:
        wa_result = {"ok": False}

    return JSONResponse(
        content={"ok": True, "renewals_ran": renewals_ran, "whatsapp": wa_result},
        headers={"Cache-Control": "no-store"},
    )


@app.get("/api/languages")
def api_languages() -> dict[str, Any]:
    return {"languages": SUPPORTED_26_LANGUAGES}


@app.post("/api/translate")
async def api_translate(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(ai_rate_limiter, request, "AI translation")
    enforce_ai_daily_quota(db, user.id, "translate")
    body = await read_json_body(request)
    target_lang = str(body.get("target_lang") or "en").strip()[:10]
    raw_texts = body.get("texts") if isinstance(body.get("texts"), list) else []
    if len(raw_texts) > 120:
        raise HTTPException(
            status_code=413, detail="Translation request exceeds maximum batch size (120 items)."
        )
    cleaned_texts = [str(t)[:500] for t in raw_texts]
    if sum(len(t) for t in cleaned_texts) > 25000:
        raise HTTPException(
            status_code=413, detail="Translation payload exceeds maximum text size (25,000 chars)."
        )
    return translate_batch_with_ai(cleaned_texts, target_lang)


@app.post("/api/chat")
async def api_chat(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> JSONResponse:
    enforce_rate_limit(ai_rate_limiter, request, "PocketShift AI chat")
    enforce_ai_daily_quota(db, user.id, "chat")
    body = await read_json_body(request)
    raw_messages = body.get("messages")
    if not isinstance(raw_messages, list) or len(raw_messages) == 0:
        return JSONResponse(status_code=400, content={"error": "Please enter a message."})
    if len(raw_messages) > 25:
        return JSONResponse(
            status_code=413, content={"error": "Conversation history exceeds maximum size (25 messages)."}
        )
    try:
        result = run_pocketshift_gemini_chat(raw_messages)
        return JSONResponse(content=result)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    except LookupError as exc:
        return JSONResponse(status_code=503, content={"error": str(exc)})
    except RuntimeError as exc:
        return JSONResponse(status_code=502, content={"error": str(exc)})
    except Exception:
        return JSONResponse(status_code=500, content={"error": "PocketShift AI request failed."})


@app.post("/api/ai/extract-vacancy-poster")
async def api_ai_extract_vacancy_poster(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(ai_rate_limiter, request, "PocketShift AI poster scan")
    if user.role != "shopkeeper":
        raise HTTPException(
            status_code=403, detail="Only merchants can scan job posters with AI."
        )
    enforce_ai_daily_quota(db, user.id, "extract_vacancy_poster")
    body = await read_json_body(request)
    image_data_url = str(body.get("image_data_url") or "").strip()
    if not image_data_url:
        raise HTTPException(status_code=400, detail="Please upload a job poster or photo first.")
    if len(image_data_url) > 6_000_000:
        raise HTTPException(status_code=413, detail="Poster image payload exceeds 4 MB limit.")
    try:
        return extract_vacancy_from_poster(
            image_data_url=image_data_url,
            preferred_mode="online" if body.get("preferred_mode") == "online" else "offline",
            default_location=str(body.get("default_location") or user.location or "")[:120],
            language=str(body.get("language") or "en")[:10],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except LookupError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=502, detail="AI poster scan failed. Please try again.")


@app.post("/api/ai/extract-student-resume")
async def api_ai_extract_student_resume(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(ai_rate_limiter, request, "PocketShift AI resume scan")
    enforce_ai_daily_quota(db, user.id, "extract_student_resume")
    body = await read_json_body(request)
    file_data_url = str(body.get("file_data_url") or "").strip()
    if not file_data_url:
        raise HTTPException(
            status_code=400,
            detail="Please upload your resume in PDF format (.pdf).",
        )
    if len(file_data_url) > 21_500_000:
        raise HTTPException(status_code=413, detail="Resume PDF payload exceeds 15 MB limit.")
    extracted_text = str(body.get("extracted_text") or "")[:25000]
    try:
        return extract_student_registration_from_resume(
            file_data_url=file_data_url,
            file_name=str(body.get("file_name") or "")[:160],
            language=str(body.get("language") or "en")[:10],
            extracted_text=extracted_text,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except LookupError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=502, detail="Automatic resume scan failed.")


@app.post("/api/ai/draft-vacancy")
async def api_ai_draft_vacancy(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(ai_rate_limiter, request, "PocketShift AI vacancy writer")
    if user.role != "shopkeeper":
        raise HTTPException(
            status_code=403, detail="Only merchants can use the AI vacancy writer."
        )
    enforce_ai_daily_quota(db, user.id, "draft_vacancy")
    body = await read_json_body(request)
    title = str(body.get("title") or "").strip()[:140]
    if not title:
        raise HTTPException(
            status_code=400,
            detail="Enter a role title or tap a preset first so AI can draft it.",
        )
    pay_val: float | None = None
    if body.get("pay_amount") is not None and str(body.get("pay_amount")).strip() != "":
        try:
            pay_val = float(body["pay_amount"])
        except (TypeError, ValueError):
            pay_val = None
    try:
        return draft_vacancy_with_ai(
            job_mode="online" if body.get("job_mode") == "online" else "offline",
            title=title,
            location=str(body.get("location") or "")[:120],
            pay_amount=pay_val,
            language=str(body.get("language") or user.preferred_lang or "en")[:10],
        )
    except Exception:
        raise HTTPException(status_code=503, detail="AI draft generation failed.")


@app.post("/api/ai/match-shifts")
async def api_ai_match_shifts(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(ai_rate_limiter, request, "PocketShift AI shift matcher")
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Only students can run AI shift matching.")
    enforce_ai_daily_quota(db, user.id, "match_shifts")
    body = await read_json_body(request)
    open_rows = db.scalars(select(Shift).where(Shift.status == "open")).all()
    open_shifts = [
        {
            "id": s.id,
            "title": s.title,
            "job_mode": s.job_mode,
            "location": s.location,
            "pay_amount": s.pay_amount,
            "description": s.description,
        }
        for s in open_rows[:50]
    ]
    try:
        return match_shifts_with_ai(
            student_name=user.name,
            skills=user.skills or "General",
            location=user.location,
            institution=user.institution_type or "Student",
            open_shifts=open_shifts,
            language=str(body.get("language") or user.preferred_lang or "en")[:10],
        )
    except Exception:
        raise HTTPException(status_code=503, detail="AI shift matching failed.")


@app.get("/api/mobile-config")
def api_mobile_config() -> dict[str, Any]:
    return {
        "platforms": ["ios", "android"],
        "student_app_id": "com.pocketshift.student",
        "merchant_app_id": "com.pocketshift.merchant",
        "monthly_student_fee_inr": 100,
        "student_cycle_days": 30,
        "merchant_first_year_free": True,
        "annual_merchant_renewal_fee_inr": 100,
        "annual_cycle_days": 365,
        "autopay_supported": True,
        "merchant_upi_enabled": True,
        "manual_payment_mode": is_manual_payment_mode(),
    }


# ---------------------------------------------------------------------------
# SEO, Vendor Libraries, PWA Manifests, Service Workers, Well-Known & Landing
# ---------------------------------------------------------------------------


@app.get("/api/public/site-config")
def api_public_site_config(request: Request) -> dict[str, Any]:
    origin = get_app_public_url(_resolve_safe_origin(request))
    cfg = get_legal_site_config()
    return {
        "app_public_url": origin,
        "manual_payment_mode": is_manual_payment_mode(),
        "legal": cfg,
    }


ALLOWED_LEGAL_PAGES = frozenset(
    {"terms.html", "privacy.html", "cookies.html", "refund.html", "contact.html"}
)


def _render_legal_page(page_name: str, request: Request) -> Response:
    if page_name not in ALLOWED_LEGAL_PAGES:
        raise HTTPException(status_code=404, detail="Legal page not found.")
    file_path = LEGAL_DIR / page_name
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Legal page not found.")
    cfg = get_legal_site_config()
    origin = get_app_public_url(_resolve_safe_origin(request))
    canonical = f"{origin}/legal/{page_name}"
    raw_html = file_path.read_text(encoding="utf-8")
    replacements = {
        "__PS_LEGAL_BUSINESS_NAME__": html_lib.escape(cfg["business_name"]),
        "__PS_LEGAL_LAUNCH_DATE__": html_lib.escape(cfg["launch_date"]),
        "__PS_LEGAL_SUPPORT_EMAIL__": html_lib.escape(cfg["support_email"]),
        "__PS_LEGAL_SUPPORT_PHONE__": html_lib.escape(cfg["support_phone"]),
        "__PS_LEGAL_POSTAL_ADDRESS__": html_lib.escape(cfg["postal_address"]),
        "__PS_LEGAL_CITY_STATE__": html_lib.escape(cfg["city_state"]),
        "__PS_LEGAL_GRIEVANCE_OFFICER__": html_lib.escape(cfg["grievance_officer"]),
        "__PS_LEGAL_GRIEVANCE_EMAIL__": html_lib.escape(cfg["grievance_email"]),
        "__PS_LEGAL_GRIEVANCE_HOURS__": html_lib.escape(cfg["grievance_hours"]),
        "__PS_LEGAL_WHATSAPP__": html_lib.escape(cfg["whatsapp_sender_display"]),
        "__PS_CANONICAL_URL__": html_lib.escape(canonical),
    }
    for token, val in replacements.items():
        raw_html = raw_html.replace(token, val)
    return HTMLResponse(
        content=raw_html,
        headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
    )


@app.get("/legal/{page_name}")
def legal_page(page_name: str, request: Request) -> Response:
    return _render_legal_page(page_name, request)


@app.get("/robots.txt")
def robots_txt(request: Request) -> PlainTextResponse:
    origin = get_app_public_url(_resolve_safe_origin(request))
    return PlainTextResponse(
        f"User-agent: *\nAllow: /\nDisallow: /admin-vault/\nDisallow: /api/\nSitemap: {origin}/sitemap.xml\n"
    )


@app.get("/sitemap.xml")
def sitemap_xml(request: Request) -> Response:
    origin = get_app_public_url(_resolve_safe_origin(request))
    public_routes = [
        "/",
        "/student/",
        "/shopkeeper/",
        "/chat/",
        "/legal/terms.html",
        "/legal/privacy.html",
        "/legal/cookies.html",
        "/legal/refund.html",
        "/legal/contact.html",
    ]
    xml = "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
            *[
                f"  <url><loc>{html_lib.escape(origin + r)}</loc><changefreq>weekly</changefreq>"
                f"<priority>{'1.0' if r == '/' else '0.8'}</priority></url>"
                for r in public_routes
            ],
            "</urlset>",
        ]
    )
    return Response(content=xml, media_type="application/xml")


@app.get("/favicon.ico")
def favicon() -> Response:
    fav = BASE_DIR / "favicon.ico"
    if fav.exists():
        return FileResponse(str(fav), media_type="image/jpeg")
    return Response(status_code=404)


@app.get("/vendor/jsQR.js")
def vendor_jsqr() -> Response:
    for candidate in (
        SHARED_DIR / "vendor" / "jsQR.js",
        BASE_DIR / "node_modules" / "jsqr" / "dist" / "jsQR.js",
    ):
        if candidate.exists():
            return FileResponse(str(candidate), media_type="application/javascript; charset=utf-8")
    return PlainTextResponse("// jsQR not found", status_code=404)


@app.get("/vendor/d3.min.js")
def vendor_d3() -> Response:
    for candidate in (
        SHARED_DIR / "vendor" / "d3.min.js",
        BASE_DIR / "node_modules" / "d3" / "dist" / "d3.min.js",
    ):
        if candidate.exists():
            return FileResponse(str(candidate), media_type="application/javascript; charset=utf-8")
    return PlainTextResponse("// d3 not found", status_code=404)


def _serve_no_cache_file(file_path: Path, media_type: str, sw_scope: str | None = None) -> Response:
    if not file_path.exists():
        return Response(status_code=404)
    headers = {"Cache-Control": "no-cache, no-store, must-revalidate"}
    if sw_scope:
        headers["Service-Worker-Allowed"] = sw_scope
    return FileResponse(str(file_path), media_type=media_type, headers=headers)


@app.get("/sw.js")
def root_sw() -> Response:
    return _serve_no_cache_file(LANDING_DIR / "sw.js", "application/javascript; charset=utf-8", "/")


@app.get("/manifest.json")
def root_manifest() -> Response:
    return _serve_no_cache_file(
        LANDING_DIR / "manifest.json", "application/manifest+json; charset=utf-8"
    )


@app.get("/shared/pwa_install.js")
def shared_pwa_install() -> Response:
    return _serve_no_cache_file(
        SHARED_DIR / "pwa_install.js", "application/javascript; charset=utf-8"
    )


@app.get("/student/sw.js")
def student_sw() -> Response:
    return _serve_no_cache_file(
        STUDENT_DIR / "sw.js", "application/javascript; charset=utf-8", "/student/"
    )


@app.get("/student/manifest.json")
def student_manifest() -> Response:
    return _serve_no_cache_file(
        STUDENT_DIR / "manifest.json", "application/manifest+json; charset=utf-8"
    )


@app.get("/shopkeeper/sw.js")
def shopkeeper_sw() -> Response:
    return _serve_no_cache_file(
        SHOPKEEPER_DIR / "sw.js", "application/javascript; charset=utf-8", "/shopkeeper/"
    )


@app.get("/shopkeeper/manifest.json")
def shopkeeper_manifest() -> Response:
    return _serve_no_cache_file(
        SHOPKEEPER_DIR / "manifest.json", "application/manifest+json; charset=utf-8"
    )


@app.get("/admin-vault/sw.js")
def admin_sw() -> Response:
    return _serve_no_cache_file(
        ADMIN_DIR / "sw.js", "application/javascript; charset=utf-8", "/admin-vault/"
    )


@app.get("/admin-vault/manifest.json")
def admin_manifest() -> Response:
    return _serve_no_cache_file(
        ADMIN_DIR / "manifest.json", "application/manifest+json; charset=utf-8"
    )


def _render_landing_html(manifest_role: str, request: Request | None = None) -> Response:
    landing_html = LANDING_DIR / "index.html"
    if not landing_html.exists():
        return Response(status_code=404)

    manifest_tag = ""
    apple_title = "PocketShift"
    standalone_redirect = ""
    if manifest_role == "student":
        manifest_tag = '<link id="psManifestLink" rel="manifest" href="/student/manifest.json?v=8" />'
        apple_title = "PS Student"
        standalone_redirect = "/student/?source=pwa"
    elif manifest_role == "merchant":
        manifest_tag = '<link id="psManifestLink" rel="manifest" href="/shopkeeper/manifest.json?v=8" />'
        apple_title = "PS Merchant"
        standalone_redirect = "/shopkeeper/?source=pwa"

    fallback_origin = _resolve_safe_origin(request) if request is not None else "https://pocketshift.onrender.com"
    origin = get_app_public_url(fallback_origin)
    canonical = f"{origin}/"
    og_image = f"{origin}/shared/icons/pocketshift-512.png?v=6"

    html = (
        landing_html.read_text(encoding="utf-8")
        .replace("__PS_MANIFEST_TAG__", manifest_tag)
        .replace("__PS_APPLE_TITLE__", apple_title)
        .replace("__PS_MANIFEST_ROLE__", manifest_role)
        .replace("__PS_STANDALONE_REDIRECT__", standalone_redirect)
        .replace("__PS_CANONICAL_URL__", html_lib.escape(canonical))
        .replace("__PS_OG_IMAGE_URL__", html_lib.escape(og_image))
    )
    return HTMLResponse(
        content=html,
        headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
    )


@app.get("/student/install")
@app.get("/student/install/")
def student_install_page(request: Request) -> Response:
    return _render_landing_html("student", request)


@app.get("/shopkeeper/install")
@app.get("/shopkeeper/install/")
def shopkeeper_install_page(request: Request) -> Response:
    return _render_landing_html("merchant", request)


@app.get("/.well-known/assetlinks.json")
def well_known_assetlinks() -> JSONResponse:
    student_fp = (os.environ.get("ANDROID_STUDENT_SHA256") or "").strip()
    merchant_fp = (os.environ.get("ANDROID_MERCHANT_SHA256") or "").strip()
    links = [
        {
            "relation": ["delegate_permission/common.handle_all_urls"],
            "target": {
                "namespace": "android_app",
                "package_name": "com.pocketshift.student",
                "sha256_cert_fingerprints": [student_fp] if student_fp else [],
            },
        },
        {
            "relation": ["delegate_permission/common.handle_all_urls"],
            "target": {
                "namespace": "android_app",
                "package_name": "com.pocketshift.merchant",
                "sha256_cert_fingerprints": [merchant_fp] if merchant_fp else [],
            },
        },
    ]
    return JSONResponse(content=links, headers={"Cache-Control": "no-cache"})


@app.get("/.well-known/apple-app-site-association")
def well_known_aasa() -> JSONResponse:
    team_id = (os.environ.get("APPLE_TEAM_ID") or "TEAMID").strip()
    return JSONResponse(
        content={
            "applinks": {
                "apps": [],
                "details": [
                    {"appID": f"{team_id}.com.pocketshift.student", "paths": ["/student/*"]},
                    {"appID": f"{team_id}.com.pocketshift.merchant", "paths": ["/shopkeeper/*"]},
                ],
            }
        },
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/")
@app.get("/index.html")
def root_landing(request: Request) -> Response:
    app_param = str(request.query_params.get("app") or "").lower()
    if app_param in ("merchant", "shopkeeper"):
        return RedirectResponse(url="/shopkeeper/install", status_code=302)
    if app_param == "student":
        return RedirectResponse(url="/student/install", status_code=302)
    return _render_landing_html("none", request)


# Structured JSON 404 for unknown /api/* routes
@app.api_route("/api/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def api_not_found(full_path: str) -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": "API endpoint not found."})


# Static Portal Mounts
if ASSETS_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(ASSETS_DIR)), name="assets")
if SHARED_DIR.exists():
    app.mount("/shared", StaticFiles(directory=str(SHARED_DIR)), name="shared")
if LEGAL_DIR.exists():
    app.mount("/legal", StaticFiles(directory=str(LEGAL_DIR), html=True), name="legal")
if STUDENT_DIR.exists():
    app.mount("/student", StaticFiles(directory=str(STUDENT_DIR), html=True), name="student")
if SHOPKEEPER_DIR.exists():
    app.mount(
        "/shopkeeper", StaticFiles(directory=str(SHOPKEEPER_DIR), html=True), name="shopkeeper"
    )
if CHAT_DIR.exists():
    app.mount("/chat", StaticFiles(directory=str(CHAT_DIR), html=True), name="chat")
    app.mount("/ai", StaticFiles(directory=str(CHAT_DIR), html=True), name="ai")
if ADMIN_DIR.exists():
    app.mount("/admin-vault", StaticFiles(directory=str(ADMIN_DIR), html=True), name="admin_vault")
if LANDING_DIR.exists():
    app.mount("/", StaticFiles(directory=str(LANDING_DIR), html=False), name="landing")


@app.exception_handler(404)
async def custom_404_handler(request: Request, exc: Any) -> Response:
    if request.url.path.startswith("/api/"):
        detail = getattr(exc, "detail", None) or "API endpoint not found."
        return JSONResponse(status_code=404, content={"detail": detail})
    return HTMLResponse(
        status_code=404,
        content="""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Page Not Found — PocketShift</title>
  <link rel="icon" href="/favicon.ico" />
  <link rel="stylesheet" href="/shared/theme.css" />
</head>
<body class="landing-royal" style="min-height:100vh; display:grid; place-items:center; padding:24px;">
  <main style="max-width:520px; text-align:center; background:rgba(13,35,105,0.82); border:1px solid rgba(147,197,253,0.35); border-radius:20px; padding:36px 28px; color:#f8fafc;">
    <div style="font-size:0.85rem; font-weight:700; letter-spacing:0.12em; text-transform:uppercase; color:#67e8f9; margin-bottom:10px;">404 · Page Not Found</div>
    <h1 style="font-size:1.85rem; font-weight:800; margin:0 0 12px;">We couldn't find that PocketShift page.</h1>
    <p style="color:#dbeafe; margin:0 0 24px; line-height:1.55;">Use one of the portals below to get back to verified student shifts, merchant hiring, or PocketShift AI.</p>
    <div style="display:flex; flex-wrap:wrap; justify-content:center; gap:10px;">
      <a href="/" class="btn btn-primary">Home Page</a>
      <a href="/student/" class="btn btn-ghost" style="color:#fff; border-color:rgba(255,255,255,0.3);">Student Portal</a>
      <a href="/shopkeeper/" class="btn btn-ghost" style="color:#fff; border-color:rgba(255,255,255,0.3);">Merchant Console</a>
      <a href="/chat/" class="btn btn-ghost" style="color:#fff; border-color:rgba(255,255,255,0.3);">PocketShift AI</a>
    </div>
  </main>
</body>
</html>""",
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a safe generic error response without leaking stack traces or internals."""
    logger.error(
        "Unhandled server error on %s %s (%s)",
        request.method,
        request.url.path,
        type(exc).__name__,
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Please try again shortly."},
    )
