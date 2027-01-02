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

# --- Granular Admin RBAC Matrix ---
VALID_ADMIN_TEAM_ROLES = ("admin", "kyc_reviewer", "support", "finance")
ALL_ADMIN_PERMISSIONS = frozenset(
    {
        "dashboard:read",
        "customers:read",
        "customers:read_pii",
        "customers:suspend",
        "shifts:read",
        "shifts:manage",
        "safety:read",
        "safety:resolve",
        "kyc:read_records",
        "kyc:review",
        "kyc:notes",
        "kyc:view_docs",
        "kyc:download_docs",
        "kyc:reveal_id",
        "kyc:purge_docs",
        "payments:read",
        "payments:approve",
        "payments:reject",
        "payments:refund",
        "money:export",
        "support_session:start",
        "team:manage",
        "audit:read",
        "settings:manage",
        "free_pass:manage",
        "security:migrate",
    }
)
ADMIN_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": ALL_ADMIN_PERMISSIONS,
    "admin": frozenset(
        {
            "dashboard:read",
            "customers:read",
            "customers:read_pii",
            "customers:suspend",
            "shifts:read",
            "shifts:manage",
            "safety:read",
            "safety:resolve",
            "kyc:read_records",
            "kyc:review",
            "kyc:notes",
            "kyc:view_docs",
            "kyc:download_docs",
            "payments:read",
            "payments:approve",
            "payments:reject",
            "money:export",
        }
    ),
    # Legacy "team" role is preserved for backward compatibility with existing DB rows,
    # scoped to standard ops without owner-only reveal/refund/team/audit/support-session powers.
    "team": frozenset(
        {
            "dashboard:read",
            "customers:read",
            "shifts:read",
            "safety:read",
            "safety:resolve",
            "kyc:read_records",
            "kyc:review",
            "kyc:notes",
            "payments:read",
            "payments:approve",
            "payments:reject",
        }
    ),
    # Separate KYC review from document viewing: kyc_reviewer CANNOT view/download ID photos
    # unless explicitly granted "kyc:view_docs" in permissions_json.
    "kyc_reviewer": frozenset(
        {
            "dashboard:read",
            "customers:read",
            "kyc:read_records",
            "kyc:review",
            "kyc:notes",
        }
    ),
    "support": frozenset(
        {
            "dashboard:read",
            "customers:read",
            "shifts:read",
            "safety:read",
            "safety:resolve",
        }
    ),
    "finance": frozenset(
        {
            "dashboard:read",
            "customers:read",
            "payments:read",
            "payments:approve",
            "payments:reject",
            "money:export",
        }
    ),
}
GRANTABLE_EXTRA_PERMISSIONS = frozenset({"kyc:view_docs", "kyc:download_docs", "customers:read_pii", "money:export"})


def normalize_admin_role(raw_role: str | None) -> str:
    cleaned = str(raw_role or "").strip().lower()
    if cleaned in ADMIN_ROLE_PERMISSIONS:
        return cleaned
    return "support"


def has_admin_permission(
    role: str | None,
    permission: str,
    extra_permissions: list[str] | set[str] | frozenset[str] | None = None,
) -> bool:
    norm_role = str(role or "").strip().lower()
    if norm_role == "owner":
        return permission in ALL_ADMIN_PERMISSIONS
    base_perms = ADMIN_ROLE_PERMISSIONS.get(norm_role, frozenset())
    if permission in base_perms:
        return True
    if extra_permissions and permission in GRANTABLE_EXTRA_PERMISSIONS and permission in extra_permissions:
        return True
    return False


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
    if raw:
        data_dir = Path(raw).resolve()
    elif os.environ.get("VERCEL", "").strip():
        data_dir = Path("/tmp/pocketshift_data")
    else:
        data_dir = (PROJECT_ROOT / "data").resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def is_production() -> bool:
    return (
        os.environ.get("APP_ENV", "").strip().lower() == "production"
        or os.environ.get("PYTHON_ENV", "").strip().lower() == "production"
        or os.environ.get("NODE_ENV", "").strip().lower() == "production"
    )


def is_admin_strict_mode() -> bool:
    """Enforce fail-closed Admin Panel authentication in production and Vercel deployments."""
    return (
        is_production()
        or os.environ.get("VERCEL_ENV", "").strip().lower() == "production"
        or os.environ.get("VERCEL", "").strip() == "1"
        or os.environ.get("ADMIN_STRICT_2FA", "").strip().lower() in ("1", "true", "yes")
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


def is_r2_configured() -> bool:
    endpoint = os.environ.get("R2_ENDPOINT_URL", "").strip()
    account_id = os.environ.get("R2_ACCOUNT_ID", "").strip()
    bucket = os.environ.get("R2_BUCKET", "").strip()
    access_key = os.environ.get("R2_ACCESS_KEY_ID", "").strip()
    secret_key = os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()
    return bool((endpoint or account_id) and bucket and access_key and secret_key)


def allow_local_kyc_storage_in_prod() -> bool:
    return os.environ.get("ALLOW_LOCAL_KYC_STORAGE_IN_PROD", "").strip().lower() in ("1", "true", "yes")


def get_redis_url() -> str:
    return os.environ.get("REDIS_URL", "").strip()


def get_google_client_id() -> str:
    return os.environ.get("GOOGLE_CLIENT_ID", "").strip()


def get_firebase_project_id() -> str:
    raw = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
    if raw:
        return raw
    cfg_path = PROJECT_ROOT / "firebase-applet-config.json"
    if cfg_path.exists():
        try:
            import json

            parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
            return str(parsed.get("projectId") or "").strip()
        except Exception:
            return ""
    return ""


def _parse_raw_key_material(raw: str) -> bytes | None:
    """Accept 64-char hex, URL-safe/std base64 decoding to 32 bytes, or raw string >=32 bytes."""
    import base64

    cleaned = str(raw or "").strip()
    if not cleaned:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{64}", cleaned):
        return bytes.fromhex(cleaned)
    try:
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    try:
        decoded = base64.b64decode(cleaned.encode("ascii"), validate=True)
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return None


def validate_encryption_key_strength(raw: str | None = None) -> tuple[bool, str | None]:
    candidate = (os.environ.get("ENCRYPTION_KEY", "") if raw is None else raw).strip()
    if not candidate:
        return False, "ENCRYPTION_KEY must be set to a 32-byte key (64 hex chars or base64) in production."
    if _parse_raw_key_material(candidate) is None:
        return False, "ENCRYPTION_KEY must decode to exactly 32 bytes (64 hex chars or base64-encoded 32 bytes)."
    return True, None


def validate_production_config() -> None:
    """Refuse to start in production if mandatory security/database environment variables are missing or weak."""
    if not is_production():
        return

    errors: list[str] = []

    secret_key = os.environ.get("SECRET_KEY", "").strip()
    if len(secret_key) < 40:
        errors.append("SECRET_KEY must be set and at least 40 characters long in production.")

    enc_ok, enc_err = validate_encryption_key_strength()
    if not enc_ok and enc_err:
        errors.append(enc_err)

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

    if not is_r2_configured() and not allow_local_kyc_storage_in_prod():
        errors.append(
            "Private Cloudflare R2 storage (R2_ACCOUNT_ID/R2_ENDPOINT_URL, R2_BUCKET, R2_ACCESS_KEY_ID, "
            "R2_SECRET_ACCESS_KEY) is required for KYC documents in production. Set "
            "ALLOW_LOCAL_KYC_STORAGE_IN_PROD=true only if using an encrypted persistent volume."
        )

    if errors:
        raise RuntimeError("Refusing to start in production due to missing/invalid configuration:\n- " + "\n- ".join(errors))


def _ensure_pg_sslmode(url: str) -> str:
    """Enforce sslmode=require for remote PostgreSQL URLs in production when omitted."""
    if not is_production():
        return url
    try:
        parsed = urlparse(url)
    except Exception:
        return url
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return url
    query = parsed.query or ""
    if "sslmode=" in query.lower():
        return url
    sep = "&" if query else "?"
    return f"{url}{sep}sslmode=require"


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
        candidate = "postgresql+psycopg://" + candidate[len("postgres://") :]
    elif candidate.startswith("postgresql://") and "+psycopg" not in candidate:
        candidate = "postgresql+psycopg://" + candidate[len("postgresql://") :]
    if candidate.startswith("postgresql+psycopg://"):
        candidate = _ensure_pg_sslmode(candidate)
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


def _normalize_host_header(raw_host: str | None, scheme: str) -> str | None:
    if not raw_host:
        return None
    cleaned = raw_host.strip().lower()
    if not cleaned or any(ch in cleaned for ch in (" ", "\t", "\r", "\n", ",", "/", "\\", "@", "?", "#")):
        return None
    try:
        parsed = urlparse(f"{scheme}://{cleaned}")
    except Exception:
        return None
    if not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return None
    hostname = parsed.hostname.lower()
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    port = parsed.port
    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return hostname
    return f"{hostname}:{port}"


def is_same_origin_request(
    origin: str | None,
    request_host: str | None,
    request_scheme: str | None = None,
    sec_fetch_site: str | None = None,
) -> bool:
    """Strictly verify that a browser Origin header matches this server's own Host and scheme."""
    if not origin or not request_host:
        return False
    if sec_fetch_site and sec_fetch_site.strip().lower() == "cross-site":
        return False

    raw_origin = origin.strip()
    if not raw_origin or raw_origin.lower() == "null":
        return False
    try:
        parsed = urlparse(raw_origin)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        return False

    origin_scheme = parsed.scheme.lower()
    if is_production():
        if origin_scheme != "https":
            return False
    elif request_scheme and origin_scheme != request_scheme.strip().lower():
        return False

    origin_host = parsed.hostname.lower()
    if ":" in origin_host and not origin_host.startswith("["):
        origin_host = f"[{origin_host}]"
    port = parsed.port
    if port is None or (origin_scheme == "https" and port == 443) or (origin_scheme == "http" and port == 80):
        origin_netloc = origin_host
    else:
        origin_netloc = f"{origin_host}:{port}"

    expected_host = _normalize_host_header(request_host, origin_scheme)
    if not expected_host:
        return False
    return origin_netloc == expected_host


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


def get_whatsapp_waba_id() -> str:
    raw = os.environ.get("WHATSAPP_WABA_ID", "").strip()
    return raw if re.fullmatch(r"\d{5,30}", raw) else ""


def is_whatsapp_reverse_otp_configured() -> bool:
    """True when official Meta inbound webhook credentials + business number are set."""
    return bool(
        get_whatsapp_phone_number_id()
        and get_whatsapp_app_secret()
        and get_whatsapp_verify_token()
        and get_whatsapp_sender_number()
    )


def is_whatsapp_reverse_otp_required() -> bool:
    """Require verified inbound WhatsApp Reverse OTP on signup only when explicitly enabled and configured."""
    flag = os.environ.get("WHATSAPP_REVERSE_OTP_REQUIRED", "").strip().lower() in ("1", "true", "yes")
    return flag and is_whatsapp_reverse_otp_configured()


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

