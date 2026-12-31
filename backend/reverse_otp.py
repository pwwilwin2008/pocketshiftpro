"""Production inbound-only WhatsApp Reverse OTP verification service.

Uses the official Meta WhatsApp Cloud API webhook (NO outbound OTP, NO automatic reply).
Security guarantees:
- Cryptographically random 128-bit single-use challenge code (only SHA-256 hash stored).
- Separate Bearer poll token and separate signup claim token (both stored hashed).
- Bound strictly to signup role ("student" | "shopkeeper") and normalized E.164 phone.
- 10-minute expiry and atomic one-time consumption on signup completion.
- Never infers a phone number from BSUID (user_id), contact cards, or user-typed message text.
- Zero raw codes, tokens, or phone numbers logged.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from sqlalchemy import delete, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.models import WhatsAppInboundEvent, WhatsAppOtpChallenge

CHALLENGE_TTL_SECONDS = 600  # 10 minutes
RETENTION_HOURS = 24
MAX_WEBHOOK_BODY_BYTES = 1024 * 1024  # 1 MB

E164_DIGITS_RE = re.compile(r"^[1-9][0-9]{7,14}$")
VERIFY_COMMAND_RE = re.compile(r"^VERIFY ([a-f0-9]{32})$", re.IGNORECASE)

COUNTRY_OPTIONS: list[dict[str, str]] = [
    {"code": "IN", "dial": "91", "label": "India (+91)"},
    {"code": "AE", "dial": "971", "label": "UAE (+971)"},
    {"code": "SA", "dial": "966", "label": "Saudi Arabia (+966)"},
    {"code": "QA", "dial": "974", "label": "Qatar (+974)"},
    {"code": "OM", "dial": "968", "label": "Oman (+968)"},
    {"code": "KW", "dial": "965", "label": "Kuwait (+965)"},
    {"code": "BH", "dial": "973", "label": "Bahrain (+973)"},
    {"code": "GB", "dial": "44", "label": "United Kingdom (+44)"},
    {"code": "US", "dial": "1", "label": "US / Canada (+1)"},
    {"code": "SG", "dial": "65", "label": "Singapore (+65)"},
    {"code": "MY", "dial": "60", "label": "Malaysia (+60)"},
    {"code": "AU", "dial": "61", "label": "Australia (+61)"},
]


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def mask_e164_phone(phone_e164: str) -> str:
    digits = re.sub(r"\D", "", str(phone_e164 or ""))
    if len(digits) < 6:
        return "+***"
    return f"+{digits[:2]}****{digits[-4:]}"


def normalize_meta_sender_digits(value: Any) -> str | None:
    """Strictly parse Meta Cloud API `from` field as digits-only international E.164."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.startswith("+"):
        cleaned = cleaned[1:]
    return cleaned if E164_DIGITS_RE.fullmatch(cleaned) else None


def normalize_e164_phone(raw_phone: Any, country_code: str | None = None) -> str | None:
    """Normalize user-entered phone + optional country selector to digits-only E.164.

    Uses `phonenumbers` (libphonenumber port) when installed, with strict deterministic fallback rules.
    """
    raw_str = str(raw_phone or "").strip()
    if not raw_str or not re.fullmatch(r"[+\d\s\-().]+", raw_str):
        return None

    cc = str(country_code or "").strip().upper()
    dial_override = re.sub(r"\D", "", cc) if cc.isdigit() or cc.startswith("+") else ""
    region = cc if (len(cc) == 2 and cc.isalpha()) else None

    try:
        import phonenumbers  # type: ignore[import-not-found]

        candidate = raw_str
        if not candidate.startswith("+") and dial_override:
            raw_digits = re.sub(r"\D", "", candidate)
            candidate = f"+{dial_override}{raw_digits}"
        parsed = phonenumbers.parse(candidate, region or ("IN" if not candidate.startswith("+") else None))
        if not phonenumbers.is_valid_number(parsed):
            return None
        formatted = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        digits = formatted.lstrip("+")
        return digits if E164_DIGITS_RE.fullmatch(digits) else None
    except ImportError:
        pass
    except Exception:
        return None

    digits = re.sub(r"\D", "", raw_str)
    if not digits:
        return None

    if raw_str.startswith("+"):
        if digits.startswith("91") and len(digits) == 12:
            return digits if re.fullmatch(r"91[6-9]\d{9}", digits) else None
        return digits if E164_DIGITS_RE.fullmatch(digits) else None

    dial_by_region = {item["code"]: item["dial"] for item in COUNTRY_OPTIONS}
    dial = dial_override or dial_by_region.get(region or "IN", "")

    if dial == "91" or (not region and not dial_override):
        local = digits[1:] if (len(digits) == 11 and digits.startswith("0")) else digits
        if len(local) == 10 and re.fullmatch(r"[6-9]\d{9}", local):
            return f"91{local}"
        if len(digits) == 12 and re.fullmatch(r"91[6-9]\d{9}", digits):
            return digits
        return None

    # Country-specific length validation for common Gulf/global corridors
    expected_lengths: dict[str, tuple[int, ...]] = {
        "971": (9,),
        "966": (9,),
        "974": (8,),
        "968": (8,),
        "965": (8,),
        "973": (8,),
        "44": (10,),
        "1": (10,),
        "65": (8,),
        "60": (9, 10),
        "61": (9,),
    }
    local = digits.lstrip("0") if digits.startswith("0") else digits
    if dial in expected_lengths:
        if len(local) in expected_lengths[dial]:
            combined = f"{dial}{local}"
            return combined if E164_DIGITS_RE.fullmatch(combined) else None
        if digits.startswith(dial) and len(digits) - len(dial) in expected_lengths[dial]:
            return digits if E164_DIGITS_RE.fullmatch(digits) else None
        return None

    combined = f"{dial}{local}" if dial and not digits.startswith(dial) else digits
    return combined if E164_DIGITS_RE.fullmatch(combined) else None


def is_reverse_otp_command(text: Any) -> bool:
    """Return True if message body strictly matches `VERIFY <32-hex>`."""
    if not isinstance(text, str):
        return False
    return bool(VERIFY_COMMAND_RE.fullmatch(text.strip()))


def build_reverse_otp_url(business_number: str, challenge_code: str) -> str:
    digits = normalize_meta_sender_digits(business_number)
    if not digits:
        raise ValueError("Invalid WhatsApp business number configured.")
    return f"https://wa.me/{digits}?text={quote(f'VERIFY {challenge_code}', safe='')}"


def cleanup_expired_reverse_otp_records(db: Session, now: datetime | None = None) -> None:
    """Data minimization: purge old expired/consumed challenges and webhook dedupe IDs (>24h)."""
    ref = now or datetime.now(timezone.utc)
    cutoff = ref - timedelta(hours=RETENTION_HOURS)
    db.execute(delete(WhatsAppOtpChallenge).where(WhatsAppOtpChallenge.expires_at < cutoff))
    db.execute(delete(WhatsAppInboundEvent).where(WhatsAppInboundEvent.received_at < cutoff))
    db.commit()


def create_reverse_otp_challenge(
    db: Session,
    *,
    role: str,
    phone_e164: str,
    client_ip: str,
    business_number: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a 128-bit hashed single-use challenge bound to role & E.164 phone."""
    clean_role = str(role or "").strip().lower()
    if clean_role not in ("student", "shopkeeper"):
        raise ValueError("Role must be 'student' or 'shopkeeper'.")
    clean_phone = normalize_meta_sender_digits(phone_e164)
    if not clean_phone:
        raise ValueError("Invalid E.164 phone number.")

    ref = now or datetime.now(timezone.utc)
    expires_at = ref + timedelta(seconds=CHALLENGE_TTL_SECONDS)

    challenge_id = secrets.token_hex(16)
    code = secrets.token_hex(16)  # 128-bit random challenge code
    poll_token = secrets.token_urlsafe(32)
    claim_token = secrets.token_urlsafe(32)

    row = WhatsAppOtpChallenge(
        id=challenge_id,
        role=clean_role,
        phone_e164=clean_phone,
        code_hash=_sha256_hex(code),
        poll_token_hash=_sha256_hex(poll_token),
        claim_token_hash=_sha256_hex(claim_token),
        client_ip_hash=_sha256_hex(str(client_ip or "unknown")),
        status="pending",
        created_at=ref,
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()

    # Best-effort retention cleanup (never breaks challenge creation)
    try:
        cleanup_expired_reverse_otp_records(db, ref)
    except Exception:
        db.rollback()

    return {
        "id": challenge_id,
        "poll_token": poll_token,
        "claim_token": claim_token,
        "url": build_reverse_otp_url(business_number, code),
        "expires_in": CHALLENGE_TTL_SECONDS,
        "phone_masked": mask_e164_phone(clean_phone),
        "phone_e164": clean_phone,
    }


def get_reverse_otp_status(
    db: Session,
    *,
    challenge_id: str,
    poll_token: str | None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Return status only when Bearer poll token matches constant-time hash check."""
    cid = str(challenge_id or "").strip()
    token = str(poll_token or "").strip()
    if not cid or not token:
        return None
    row = db.get(WhatsAppOtpChallenge, cid)
    if not row:
        return None
    if not hmac.compare_digest(row.poll_token_hash, _sha256_hex(token)):
        return None

    ref = now or datetime.now(timezone.utc)
    expires_at = _as_utc(row.expires_at)
    if row.status == "consumed":
        state = "consumed"
    elif row.status == "verified":
        state = "verified" if (expires_at and expires_at > ref) else "expired"
    elif expires_at and expires_at <= ref:
        state = "expired"
    else:
        state = "pending"

    return {
        "status": state,
        "phone_masked": mask_e164_phone(row.phone_e164),
        "verified": state == "verified",
    }


def process_reverse_otp_webhook_payload(
    db: Session,
    payload: Any,
    *,
    expected_phone_number_id: str,
    expected_waba_id: str = "",
    now: datetime | None = None,
) -> dict[str, int]:
    """Process signed Meta WhatsApp Cloud API inbound text messages strictly for Reverse OTP.

    - Iterates all entry/changes/messages arrays.
    - Checks field == "messages", metadata.phone_number_id, and optional entry.id (WABA ID).
    - Accepts ONLY text messages strictly matching `VERIFY <32-hex>`.
    - Deduplicates atomically by Meta message ID.
    - Verifies ONLY when Meta provides an actual `from` phone matching the intended E.164 phone.
    - NEVER infers phone numbers from `user_id` (BSUID), contact cards, or user-typed text.
    - Commits before returning so the route acknowledges HTTP 200 only after durable commit.
    """
    stats = {
        "verified": 0,
        "ignored_non_command": 0,
        "ignored_wrong_recipient": 0,
        "ignored_missing_sender": 0,
        "ignored_duplicate": 0,
        "ignored_unmatched": 0,
    }
    if not isinstance(payload, dict) or payload.get("object") != "whatsapp_business_account":
        return stats

    ref = now or datetime.now(timezone.utc)
    entries = payload.get("entry")
    if not isinstance(entries, list):
        return stats

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if expected_waba_id and str(entry.get("id") or "").strip() != expected_waba_id:
            stats["ignored_wrong_recipient"] += 1
            continue
        changes = entry.get("changes")
        if not isinstance(changes, list):
            continue
        for change in changes:
            if not isinstance(change, dict):
                continue
            if change.get("field") != "messages":
                continue
            value = change.get("value")
            if not isinstance(value, dict):
                continue
            meta = value.get("metadata")
            if not isinstance(meta, dict):
                continue
            if str(meta.get("phone_number_id") or "").strip() != expected_phone_number_id:
                stats["ignored_wrong_recipient"] += 1
                continue
            messages = value.get("messages")
            if not isinstance(messages, list):
                continue
            for msg in messages:
                if not isinstance(msg, dict):
                    continue
                if msg.get("type") != "text":
                    stats["ignored_non_command"] += 1
                    continue
                msg_id = str(msg.get("id") or "").strip()[:180]
                if not msg_id:
                    continue
                text_obj = msg.get("text")
                body = text_obj.get("body", "") if isinstance(text_obj, dict) else ""
                match = VERIFY_COMMAND_RE.fullmatch(str(body or "").strip())
                if not match:
                    stats["ignored_non_command"] += 1
                    continue

                # Atomic message-ID deduplication (commit before acknowledging webhook)
                db.add(WhatsAppInboundEvent(message_id=msg_id, received_at=ref))
                try:
                    db.flush()
                except IntegrityError:
                    db.rollback()
                    stats["ignored_duplicate"] += 1
                    continue

                # 2026 privacy rule: ONLY trust Meta's top-level `from` sender phone.
                # NEVER inspect `user_id` (BSUID), `contacts` cards, or phone text in body.
                sender_e164 = normalize_meta_sender_digits(msg.get("from"))
                if not sender_e164:
                    db.commit()
                    stats["ignored_missing_sender"] += 1
                    continue

                code_hash = _sha256_hex(match.group(1).lower())
                result = db.execute(
                    update(WhatsAppOtpChallenge)
                    .where(
                        WhatsAppOtpChallenge.code_hash == code_hash,
                        WhatsAppOtpChallenge.phone_e164 == sender_e164,
                        WhatsAppOtpChallenge.status == "pending",
                        WhatsAppOtpChallenge.expires_at > ref,
                    )
                    .values(status="verified", verified_at=ref)
                )
                db.commit()
                if (result.rowcount or 0) == 1:
                    stats["verified"] += 1
                else:
                    stats["ignored_unmatched"] += 1

    return stats


def consume_verified_reverse_otp_challenge(
    db: Session,
    *,
    challenge_id: str | None,
    claim_token: str | None,
    role: str,
    phone_e164: str | None,
    now: datetime | None = None,
) -> bool:
    """Atomically verify and consume a single-use verified Reverse OTP challenge on signup.

    Requires exact match of challenge_id, claim_token hash, role, and normalized E.164 phone.
    """
    cid = str(challenge_id or "").strip()
    token = str(claim_token or "").strip()
    clean_role = str(role or "").strip().lower()
    clean_phone = normalize_meta_sender_digits(phone_e164)
    if not cid or not token or clean_role not in ("student", "shopkeeper") or not clean_phone:
        return False

    row = db.get(WhatsAppOtpChallenge, cid)
    if not row:
        return False
    if not hmac.compare_digest(row.claim_token_hash, _sha256_hex(token)):
        return False

    ref = now or datetime.now(timezone.utc)
    result = db.execute(
        update(WhatsAppOtpChallenge)
        .where(
            WhatsAppOtpChallenge.id == cid,
            WhatsAppOtpChallenge.role == clean_role,
            WhatsAppOtpChallenge.phone_e164 == clean_phone,
            WhatsAppOtpChallenge.status == "verified",
            WhatsAppOtpChallenge.expires_at > ref,
        )
        .values(status="consumed", consumed_at=ref)
    )
    return (result.rowcount or 0) == 1
