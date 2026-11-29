"""Centralized configuration, SQL URL normalization, CORS allowlist, and pure domain helpers."""

from __future__ import annotations

import math
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ADMIN_OWNER_EMAIL = "wilwin2008pw@gmail.com"
ANNUAL_SUBSCRIPTION_DAYS = 365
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


def is_valid_utr(utr: Any) -> bool:
    cleaned = re.sub(r"[\s-]", "", str(utr or ""))
    return bool(re.fullmatch(r"\d{12}", cleaned))


def calculate_monthly_upi_fee(role: str, current_monthly_volume: float, amount: float) -> dict[str, Any]:
    """Monthly UPI fee above ₹10,000/month: Student 0.20% (₹1–₹5), Merchant 0.40% (₹2–₹10)."""
    vol = max(0.0, float(current_monthly_volume or 0.0))
    amt = max(0.0, float(amount or 0.0))
    projected = vol + amt
    free_remaining_before = max(0.0, MONTHLY_UPI_FREE_LIMIT_INR - vol)

    if projected <= MONTHLY_UPI_FREE_LIMIT_INR:
        return {
            "fee_applied": False,
            "taxable_amount": 0.0,
            "fee_amount": 0.0,
            "total_debited": round(amt, 2),
            "free_remaining_after": round(max(0.0, MONTHLY_UPI_FREE_LIMIT_INR - projected), 2),
        }

    taxable = round(min(amt, projected - MONTHLY_UPI_FREE_LIMIT_INR), 2)
    is_merchant = role == "shopkeeper"
    rate = 0.004 if is_merchant else 0.002
    min_fee = 2.0 if is_merchant else 1.0
    max_fee = 10.0 if is_merchant else 5.0

    raw_fee = round(taxable * rate, 2)
    fee = min(max_fee, max(min_fee, raw_fee)) if taxable > 0 else 0.0
    return {
        "fee_applied": fee > 0,
        "taxable_amount": taxable,
        "fee_amount": round(fee, 2),
        "total_debited": round(amt + fee, 2),
        "free_remaining_after": 0.0,
        "free_remaining_before": round(free_remaining_before, 2),
    }


def evaluate_subscription(
    role: str,
    started_at: datetime | None,
    expires_at: datetime | None,
    plan: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    ref_now = now or datetime.now(timezone.utc)
    default_plan = "merchant_year1_free" if role == "shopkeeper" else "student_annual_100"
    active_plan = plan or default_plan
    if not started_at or not expires_at:
        return {
            "subscription_plan": active_plan,
            "subscription_status": "inactive",
            "is_active": False,
            "subscription_days_remaining": 0,
        }
    exp = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
    diff_sec = (exp - ref_now).total_seconds()
    if diff_sec <= 0:
        return {
            "subscription_plan": active_plan,
            "subscription_status": "expired",
            "is_active": False,
            "subscription_days_remaining": 0,
        }
    return {
        "subscription_plan": active_plan,
        "subscription_status": "active",
        "is_active": True,
        "subscription_days_remaining": int(math.ceil(diff_sec / 86400.0)),
    }


def compute_annual_window(now: datetime | None = None) -> tuple[datetime, datetime]:
    start = now or datetime.now(timezone.utc)
    return start, start + timedelta(days=ANNUAL_SUBSCRIPTION_DAYS)


def current_year_month(now: datetime | None = None) -> str:
    ref = now or datetime.now(timezone.utc)
    return ref.strftime("%Y-%m")
