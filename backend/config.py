"""Centralized configuration, SQL URL normalization, CORS allowlist, and shared constants."""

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
        os.environ.get("NODE_ENV", "").strip().lower() == "production"
        or os.environ.get("RENDER", "").strip().lower() == "true"
        or os.environ.get("PYTHON_ENV", "").strip().lower() == "production"
    )


def normalize_database_url(raw_url: str | None = None) -> str:
    """Normalize Render PostgreSQL URLs to SQLAlchemy psycopg3 format; fallback to local SQLite."""
    candidate = (raw_url if raw_url is not None else os.environ.get("DATABASE_URL", "")).strip()
    if not candidate:
        db_file = get_data_dir() / "pocketshift.db"
        return f"sqlite:///{db_file.as_posix()}"
    if candidate.startswith("postgres://"):
        return "postgresql+psycopg://" + candidate[len("postgres://") :]
    if candidate.startswith("postgresql://") and "+psycopg" not in candidate:
        return "postgresql+psycopg://" + candidate[len("postgresql://") :]
    return candidate


def resolve_configured_owner_email(raw_env: str | None = None) -> str:
    value = (raw_env if raw_env is not None else os.environ.get("ADMIN_OWNER_EMAIL", "")).strip().lower()
    if re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        return value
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


def is_origin_allowed(origin: str | None, extra_csv: str | None = None) -> bool:
    """Strict CORS validator — never uses wildcard with credentials."""
    if not origin:
        return True
    cleaned = origin.strip().rstrip("/")
    if not cleaned:
        return True

    if cleaned.startswith(("capacitor://", "ionic://")):
        return True

    csv_val = extra_csv if extra_csv is not None else os.environ.get("ALLOWED_ORIGINS", "")
    extra_origins = {item.strip().rstrip("/") for item in csv_val.split(",") if item.strip()}
    if cleaned in extra_origins:
        return True

    try:
        parsed = urlparse(cleaned)
    except Exception:
        return False

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False

    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1"):
        return True

    trusted_suffixes = (
        ".onrender.com",
        ".run.app",
        ".googleusercontent.com",
        ".web.app",
        ".firebaseapp.com",
        ".up.railway.app",
    )
    return any(host.endswith(suffix) for suffix in trusted_suffixes)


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
