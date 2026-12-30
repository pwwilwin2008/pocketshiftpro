"""Centralized configuration, production startup validation, SQL URL normalization, CORS allowlist, and shared constants."""

from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ADMIN_OWNER_EMAIL = "wilwin2008pw@gmail.com"
ANNUAL_SUBSCRIPTION_DAYS = 365
MONTHLY_SUBSCRIPTION_DAYS = 30
MONTHLY_UPI_FREE_LIMIT_INR = 10_000.0

ADMIN_JWT_EXPIRE_SECONDS = 60 * 60 * 2  # 2 hours
ADMIN_LOCKOUT_MAX_ATTEMPTS = 5
ADMIN_LOCKOUT_MINUTES = 15

ARRIVAL_OTP_TTL_MINUTES = 30
ARRIVAL_OTP_MAX_ATTEMPTS = 5
ARRIVAL_OTP_LOCKOUT_MINUTES = 15

SUPPORTED_26_LANGUAGES: dict[str, str] = {
    "en": "English",
    "ml": "Malayalam (മലയാളം)",
    "hi": "Hindi (हिन्दी)",
    "ta": "Tamil (தமிழ்)",
    "te": "Telugu (తెలుగు)",
    "kn": "Kannada (ಕನ್ನಡ)",
    "mr": "Marathi (मराठी)",
    "bn": "Bengali (বাংলা)",
    "gu": "Gujarati (ગુજરાતી)",
    "pa": "Punjabi (ਪੰਜਾਬੀ)",
    "or": "Odia (ଓଡ଼ିଆ)",
    "as": "Assamese (অসমীয়া)",
    "ur": "Urdu (اردو)",
    "ar": "Arabic (العربية)",
    "es": "Spanish (Español)",
    "fr": "French (Français)",
    "de": "German (Deutsch)",
    "pt": "Portuguese (Português)",
    "ru": "Russian (Русский)",
    "ja": "Japanese (日本語)",
    "ko": "Korean (한국어)",
    "zh": "Chinese (中文)",
    "it": "Italian (Italiano)",
    "tr": "Turkish (Türkçe)",
    "vi": "Vietnamese (Tiếng Việt)",
    "th": "Thai (ไทย)",
}


def get_data_dir() -> Path:
    raw = os.environ.get("DATA_DIR", "").strip()
    data_dir = Path(raw).resolve() if raw else (PROJECT_ROOT / "data").resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def is_production() -> bool:
    return (
        os.environ.get("APP_ENV", "").strip().lower() == "production"
        or os.environ.get("PYTHON_ENV", "").strip().lower() == "production"
        or os.environ.get("NODE_ENV", "").strip().lower() == "production"
    )


def is_manual_payment_mode() -> bool:
    """True when Razorpay keys are not configured (manual UPI review mode)."""
    key_id = os.environ.get("RAZORPAY_KEY_ID", "").strip()
    key_secret = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
    return not (key_id and key_secret)


def get_ai_user_daily_limit() -> int:
    try:
        return max(1, int(os.environ.get("AI_USER_DAILY_LIMIT", "40").strip() or "40"))
    except ValueError:
        return 40


def get_ai_global_daily_limit() -> int:
    try:
        return max(1, int(os.environ.get("AI_GLOBAL_DAILY_LIMIT", "1000").strip() or "1000"))
    except ValueError:
        return 1000


def _is_valid_email(value: str) -> bool:
    return bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value.strip()))


def validate_production_config() -> None:
    """Refuse to start in production if mandatory security/database environment variables are missing or weak."""
    if not is_production():
        return

    errors: list[str] = []

    secret_key = os.environ.get("SECRET_KEY", "").strip()
    if len(secret_key) < 40:
        errors.append("SECRET_KEY must be set and at least 40 characters long in production.")

    admin_passcode = os.environ.get("ADMIN_PASSCODE", "").strip()
    if len(admin_passcode) < 12:
        errors.append("ADMIN_PASSCODE must be set and at least 12 characters long in production.")

    owner_email = os.environ.get("ADMIN_OWNER_EMAIL", "").strip().lower()
    if not owner_email or not _is_valid_email(owner_email):
        errors.append("ADMIN_OWNER_EMAIL must be set to a valid email address in production.")

    db_url = os.environ.get("DATABASE_URL", "").strip()
    if not db_url:
        errors.append("DATABASE_URL must be set to a PostgreSQL connection string in production.")
    elif db_url.lower().startswith("sqlite"):
        errors.append("SQLite DATABASE_URL is forbidden in production. Configure PostgreSQL (Neon).")
    elif not db_url.startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
        errors.append("DATABASE_URL must use a PostgreSQL scheme (postgresql://) in production.")

    if errors:
        raise RuntimeError("Refusing to start in production due to missing/invalid configuration:\n- " + "\n- ".join(errors))


def normalize_database_url(raw_url: str | None = None) -> str:
    """Normalize PostgreSQL URLs to SQLAlchemy psycopg3 format; allow SQLite fallback ONLY outside production."""
    candidate = (raw_url if raw_url is not None else os.environ.get("DATABASE_URL", "")).strip()
    if not candidate:
        if is_production():
            raise RuntimeError("DATABASE_URL is required in production (SQLite fallback is disabled).")
        db_file = get_data_dir() / "pocketshift.db"
        return f"sqlite:///{db_file.as_posix()}"
    if candidate.lower().startswith("sqlite") and is_production():
        raise RuntimeError("SQLite DATABASE_URL is forbidden in production.")
    if candidate.startswith("postgres://"):
        return "postgresql+psycopg://" + candidate[len("postgres://") :]
    if candidate.startswith("postgresql://") and "+psycopg" not in candidate:
        return "postgresql+psycopg://" + candidate[len("postgresql://") :]
    return candidate


def resolve_configured_owner_email(raw_env: str | None = None) -> str:
    """Resolve Primary Owner admin email. In production, NEVER falls back to a hardcoded default."""
    value = (raw_env if raw_env is not None else os.environ.get("ADMIN_OWNER_EMAIL", "")).strip().lower()
    if _is_valid_email(value):
        return value
    if is_production():
        return ""
    return DEFAULT_ADMIN_OWNER_EMAIL


def normalize_admin_phone(raw: Any) -> str:
    digits = re.sub(r"\D", "", str(raw or ""))
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits if len(digits) == 10 else ""


def mask_email(email: str) -> str:
    if "@" not in email:
        return "owner@***"
    local, domain = email.split("@", 1)
    return f"{local[:2]}***@{domain}"


def mask_phone(phone: str) -> str:
    digits = normalize_admin_phone(phone)
    if not digits:
        return "******"
    return f"{digits[:2]}****{digits[-4:]}"


def get_allowed_origins_list(extra_csv: str | None = None) -> list[str]:
    csv_val = extra_csv if extra_csv is not None else os.environ.get("ALLOWED_ORIGINS", "")
    origins: list[str] = []
    for item in csv_val.split(","):
        cleaned = item.strip().rstrip("/")
        if cleaned and cleaned != "*":
            origins.append(cleaned)
    return origins


def is_origin_allowed(origin: str | None, extra_csv: str | None = None) -> bool:
    """Strict CORS validator. In production, ONLY origins listed in ALLOWED_ORIGINS are permitted."""
    if not origin:
        return True
    cleaned = origin.strip().rstrip("/")
    if not cleaned:
        return True

    allowed_set = set(get_allowed_origins_list(extra_csv))
    if cleaned in allowed_set:
        return True

    if is_production():
        return False

    # Development / local testing convenience only
    if cleaned.startswith(("capacitor://", "ionic://")):
        return True

    try:
        parsed = urlparse(cleaned)
    except Exception:
        return False

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False

    host = parsed.hostname.lower()
    return host in ("localhost", "127.0.0.1")


def compute_annual_window(now: datetime | None = None) -> tuple[datetime, datetime]:
    start = now or datetime.now(timezone.utc)
    return start, start + timedelta(days=ANNUAL_SUBSCRIPTION_DAYS)


def current_year_month(now: datetime | None = None) -> str:
    ref = now or datetime.now(timezone.utc)
    return ref.strftime("%Y-%m")


# Re-export pure domain helpers for backward compatibility with existing imports/tests
from backend.domain import (  # noqa: E402, F401
    calculate_monthly_upi_fee,
    evaluate_subscription,
    is_valid_utr_number as is_valid_utr,
)


def get_whatsapp_access_token() -> str:
    return os.environ.get("WHATSAPP_ACCESS_TOKEN", "").strip()


def get_whatsapp_phone_number_id() -> str:
    raw = os.environ.get("WHATSAPP_PHONE_NUMBER_ID", "").strip()
    return raw if re.fullmatch(r"\d{5,30}", raw) else ""


def get_whatsapp_verify_token() -> str:
    return os.environ.get("WHATSAPP_VERIFY_TOKEN", "").strip()


def get_whatsapp_app_secret() -> str:
    return os.environ.get("WHATSAPP_APP_SECRET", "").strip()


def get_whatsapp_api_version() -> str:
    raw = os.environ.get("WHATSAPP_API_VERSION", "v21.0").strip()
    return raw if re.fullmatch(r"v\d+\.\d+", raw) else "v21.0"


def get_whatsapp_reminder_template() -> str:
    raw = os.environ.get("WHATSAPP_REMINDER_TEMPLATE", "").strip()
    return raw if re.fullmatch(r"[a-z0-9_]{2,128}", raw) else ""


def get_whatsapp_weekly_interval_days() -> int:
    try:
        return max(1, min(30, int(os.environ.get("WHATSAPP_WEEKLY_INTERVAL_DAYS", "7").strip() or "7")))
    except ValueError:
        return 7


def get_whatsapp_sender_number() -> str:
    raw = os.environ.get("WHATSAPP_SENDER_NUMBER", "918078836082").strip()
    digits = re.sub(r"\D", "", raw)
    if len(digits) == 10 and re.fullmatch(r"[6-9]\d{9}", digits):
        return f"91{digits}"
    if 11 <= len(digits) <= 15:
        return digits
    return "918078836082"


def get_whatsapp_chat_url() -> str:
    return f"https://wa.me/{get_whatsapp_sender_number()}"


def is_whatsapp_configured() -> bool:
    return bool(get_whatsapp_access_token() and get_whatsapp_phone_number_id())


def get_app_public_url(fallback_origin: str = "") -> str:
    raw = os.environ.get("APP_PUBLIC_URL", "").strip().rstrip("/")
    if raw and re.match(r"^https?://[a-zA-Z0-9.-]+(:\d+)?$", raw):
        return raw
    return fallback_origin.strip().rstrip("/")


def _env_or_pending(name: str, pending_label: str = "Pending owner configuration") -> tuple[str, bool]:
    val = os.environ.get(name, "").strip()
    if val:
        return val, True
    return pending_label, False


def get_legal_site_config() -> dict[str, Any]:
    """Return owner-configured legal & contact details without inventing business facts."""
    business_name, has_biz = _env_or_pending("LEGAL_BUSINESS_NAME", "PocketShift (operator details pending)")
    launch_date, has_date = _env_or_pending("LEGAL_LAUNCH_DATE", "Pending launch date")
    support_email, has_email = _env_or_pending("LEGAL_SUPPORT_EMAIL", "Not configured yet")
    support_phone, has_phone = _env_or_pending("LEGAL_SUPPORT_PHONE", "Not configured yet")
    postal_address, has_addr = _env_or_pending("LEGAL_POSTAL_ADDRESS", "Pending business address")
    city_state, has_city = _env_or_pending("LEGAL_CITY_STATE", "India (jurisdiction pending)")
    grievance_officer, has_go = _env_or_pending("LEGAL_GRIEVANCE_OFFICER", "Pending designation")
    grievance_email, has_go_email = _env_or_pending("LEGAL_GRIEVANCE_EMAIL", support_email)
    grievance_hours, has_hours = _env_or_pending(
        "LEGAL_GRIEVANCE_HOURS", "Monday – Saturday, 10:00 AM – 6:00 PM IST (pending confirmation)"
    )
    missing_fields = [
        env_key
        for env_key, is_set in (
            ("LEGAL_BUSINESS_NAME", has_biz),
            ("LEGAL_LAUNCH_DATE", has_date),
            ("LEGAL_SUPPORT_EMAIL", has_email),
            ("LEGAL_SUPPORT_PHONE", has_phone),
            ("LEGAL_POSTAL_ADDRESS", has_addr),
            ("LEGAL_CITY_STATE", has_city),
            ("LEGAL_GRIEVANCE_OFFICER", has_go),
        )
        if not is_set
    ]
    return {
        "business_name": business_name,
        "launch_date": launch_date,
        "support_email": support_email,
        "support_phone": support_phone,
        "postal_address": postal_address,
        "city_state": city_state,
        "grievance_officer": grievance_officer,
        "grievance_email": grievance_email,
        "grievance_hours": grievance_hours,
        "configured": len(missing_fields) == 0,
        "missing_fields": missing_fields,
        "has_support_email": has_email,
        "has_grievance_email": has_go_email or has_email,
        "whatsapp_sender_display": f"+{get_whatsapp_sender_number()}",
    }


def get_smtp_config() -> dict[str, Any] | None:
    host = os.environ.get("SMTP_HOST", "").strip()
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    from_addr = os.environ.get("SMTP_FROM", "").strip() or user
    if not (host and user and password and from_addr):
        return None
    try:
        port = max(1, min(65535, int(os.environ.get("SMTP_PORT", "587").strip() or "587")))
    except ValueError:
        port = 587
    use_tls = os.environ.get("SMTP_USE_TLS", "true").strip().lower() not in ("0", "false", "no")
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "from_addr": from_addr,
        "use_tls": use_tls,
    }


def is_smtp_configured() -> bool:
    return get_smtp_config() is not None

