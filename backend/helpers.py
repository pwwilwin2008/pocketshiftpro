"""Shared SQL helpers, user serializer, auto-renewal engine, AI daily quota, admin audit log, block lists, and FastAPI auth/rate-limit dependencies."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from backend.config import (
    get_ai_global_daily_limit,
    get_ai_user_daily_limit,
    has_admin_permission,
    is_manual_payment_mode,
    normalize_admin_role,
    resolve_configured_owner_email,
)
from backend.database import SessionLocal, get_db
from backend.domain import (
    STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
    calculate_auto_renewal_split,
    calculate_student_referral_wallet_breakdown,
    compute_monthly_expiry,
    evaluate_subscription,
    generate_student_referral_code,
    pick_next_global_referral_reset_threshold,
)
from backend.kyc import load_user_kyc_documents
from backend.models import (
    AdminAuditLog,
    AdminSettings,
    AdminSupportSession,
    AdminTeamMember,
    AiDailyUsage,
    User,
    UserBlock,
    WalletTransaction,
)
from backend.security import (
    ProgressiveAuthBackoff,
    SlidingWindowRateLimiter,
    decode_jwt_token,
    sanitize_json_payload,
)

auth_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=20, namespace="auth")
password_reset_rate_limiter = SlidingWindowRateLimiter(window_seconds=300, max_requests=6, namespace="pw_reset")
kyc_upload_rate_limiter = SlidingWindowRateLimiter(window_seconds=300, max_requests=8, namespace="kyc_upload")
admin_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=15, namespace="admin")
payment_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=20, namespace="payment")
otp_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=10, namespace="otp")
ai_rate_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=30, namespace="ai")

login_backoff = ProgressiveAuthBackoff(max_free_attempts=5, max_lockout_seconds=900)


def client_ip(request: Request) -> str:
    """Resolve client IP safely; only trust X-Forwarded-For when TRUST_PROXY=true."""
    if os.environ.get("TRUST_PROXY", "").strip().lower() in ("1", "true", "yes"):
        raw_xff = request.headers.get("x-forwarded-for", "")
        if raw_xff:
            parts = [p.strip() for p in raw_xff.split(",") if p.strip()]
            if parts:
                candidate = parts[0]
                if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", candidate):
                    return candidate
    return request.client.host if request.client else "local"


def enforce_rate_limit(limiter: SlidingWindowRateLimiter, request: Request, label: str) -> None:
    allowed, retry = limiter.allow(f"{label}:{client_ip(request)}")
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Too many requests on {label}. Please wait {retry}s before trying again.",
            headers={"Retry-After": str(retry)},
        )


def enforce_account_rate_limit(
    limiter: SlidingWindowRateLimiter,
    request: Request,
    account_key: str,
    label: str,
) -> None:
    """Apply both IP-level and account-level rate limits to defend against distributed credential stuffing."""
    enforce_rate_limit(limiter, request, label)
    clean_acct = str(account_key or "").strip().lower()[:160]
    if clean_acct:
        allowed, retry = limiter.allow(f"{label}:acct:{clean_acct}")
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Too many attempts for this account. Please wait {retry}s before trying again.",
                headers={"Retry-After": str(retry)},
            )


def enforce_ai_daily_quota(db: Session, user_id: int, endpoint: str) -> None:
    """Enforce persistent per-user daily limit and global daily cap on AI endpoints."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    user_cap = get_ai_user_daily_limit()
    global_cap = get_ai_global_daily_limit()

    global_used = int(
        db.scalar(
            select(func.coalesce(func.sum(AiDailyUsage.request_count), 0)).where(
                AiDailyUsage.usage_date == today
            )
        )
        or 0
    )
    if global_used >= global_cap:
        raise HTTPException(
            status_code=429,
            detail="Daily AI service capacity reached across the platform. Please try again tomorrow.",
        )

    user_used = int(
        db.scalar(
            select(func.coalesce(func.sum(AiDailyUsage.request_count), 0)).where(
                AiDailyUsage.usage_date == today,
                AiDailyUsage.user_id == user_id,
            )
        )
        or 0
    )
    if user_used >= user_cap:
        raise HTTPException(
            status_code=429,
            detail=f"You have reached your daily AI limit ({user_cap} requests/day). Please try again tomorrow.",
        )

    row = db.scalar(
        select(AiDailyUsage).where(
            AiDailyUsage.usage_date == today,
            AiDailyUsage.user_id == user_id,
            AiDailyUsage.endpoint == endpoint,
        )
    )
    if not row:
        row = AiDailyUsage(
            usage_date=today,
            user_id=user_id,
            endpoint=endpoint,
            request_count=1,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(row)
    else:
        row.request_count = int(row.request_count or 0) + 1
        row.updated_at = datetime.now(timezone.utc)
    db.commit()


def log_admin_audit(
    db: Session,
    actor_email: str,
    actor_role: str,
    action: str,
    request: Request | None = None,
    target_user_id: int | None = None,
    target_label: str | None = None,
    details: dict[str, Any] | str | None = None,
    ip_address: str | None = None,
) -> AdminAuditLog:
    resolved_ip = (
        str(ip_address).strip()[:80]
        if ip_address is not None and str(ip_address).strip()
        else (client_ip(request) if request is not None else None)
    )
    if isinstance(details, str):
        details_payload: dict[str, Any] = {"summary": details}
    elif isinstance(details, dict):
        details_payload = details
    else:
        details_payload = {}
    entry = AdminAuditLog(
        actor_email=str(actor_email or "").strip().lower(),
        actor_role=str(actor_role or "unknown").strip(),
        action=str(action or "unknown").strip(),
        target_user_id=target_user_id,
        target_label=(str(target_label)[:200] if target_label else None),
        ip_address=resolved_ip,
        details_json=json.dumps(details_payload, ensure_ascii=False),
    )
    db.add(entry)
    return entry


def get_blocked_user_ids(db: Session, user_id: int) -> set[int]:
    """Return all user IDs that this user has blocked or who have blocked this user."""
    rows = db.scalars(
        select(UserBlock).where(
            or_(UserBlock.blocker_user_id == user_id, UserBlock.blocked_user_id == user_id)
        )
    ).all()
    blocked: set[int] = set()
    for row in rows:
        if row.blocker_user_id == user_id:
            blocked.add(int(row.blocked_user_id))
        else:
            blocked.add(int(row.blocker_user_id))
    return blocked


async def read_json_body(request: Request) -> dict[str, Any]:
    try:
        raw = await request.json()
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    return sanitize_json_payload(raw)


def format_date_time(dt: datetime | None) -> str:
    if dt is None:
        return ""
    utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc.strftime("%Y-%m-%d %H:%M")


def to_iso_z(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_upi_id(phone: str) -> str:
    digits = re.sub(r"\D", "", str(phone or "")) or "user"
    return f"{digits}@pocketshift"


def mask_phone_6x(phone: str) -> str:
    digits = re.sub(r"\D", "", str(phone or ""))
    if len(digits) >= 4:
        return f"XXXXXX{digits[-4:]}"
    return "XXXXXXXXXX"


def make_qr_data_url(payload: str, dark_color: str = "#0F172A") -> str:
    try:
        import qrcode

        qr = qrcode.QRCode(border=2, box_size=7)
        qr.add_data(payload)
        qr.make(fit=True)
        img = qr.make_image(fill_color=dark_color, back_color="#FFFFFF")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return ""


def get_or_init_admin_settings(db: Session) -> AdminSettings:
    settings = db.get(AdminSettings, 1)
    if not settings:
        settings = AdminSettings(
            id=1,
            owner_email=resolve_configured_owner_email() or "unconfigured@invalid.local",
            free_registration_test_mode=False,
            free_test_auto_kyc=False,
            total_platform_referrals=0,
            global_cycle_count=0,
            global_reset_threshold=pick_next_global_referral_reset_threshold(),
        )
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return settings


def is_account_subscription_active(user: User) -> bool:
    sub = evaluate_subscription(
        user.role,
        user.subscription_started_at,
        user.subscription_expires_at,
        user.subscription_plan,
    )
    return bool(sub["is_active"])


def is_merchant_vacancy_suspended(user: User, now: datetime | None = None) -> bool:
    if user.permanently_banned or user.account_suspended or user.deleted_at is not None:
        return True
    if not user.vacancy_suspended_until:
        return False
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    until = (
        user.vacancy_suspended_until
        if user.vacancy_suspended_until.tzinfo
        else user.vacancy_suspended_until.replace(tzinfo=timezone.utc)
    )
    return until > ref


def record_transaction(
    db: Session,
    user_id: int,
    tx_type: str,
    title: str,
    amount: float,
    upi_handle: str | None = None,
    order_id: str | None = None,
    utr_number: str | None = None,
    status: str = "SUCCESS",
) -> WalletTransaction:
    tx = WalletTransaction(
        user_id=user_id,
        tx_ref=f"PSUPI{secrets.token_hex(4).upper()}",
        gateway_order_id=order_id,
        utr_number=utr_number,
        tx_type=tx_type,
        title=title,
        upi_handle=upi_handle,
        amount=round(float(amount), 2),
        status=status,
    )
    db.add(tx)
    return tx


def serialize_user(user: User) -> dict[str, Any]:
    sub = evaluate_subscription(
        user.role,
        user.subscription_started_at,
        user.subscription_expires_at,
        user.subscription_plan,
    )
    kyc_verified = bool(user.kyc_status == "verified" and user.kyc_verified)
    outgoing_vol = round(float(user.upi_outgoing_volume or 0.0), 2)
    vacancy_suspended = is_merchant_vacancy_suspended(user)
    credits = round(float(user.pocket_shift_credits or 0.0), 2)
    ref_code = user.referral_code or (
        generate_student_referral_code(user.id, user.phone) if user.role == "student" else None
    )
    kyc_docs = load_user_kyc_documents(user)

    return {
        "id": user.id,
        "name": user.name,
        "phone": user.phone,
        "email": user.email,
        "role": user.role,
        "has_password": bool(user.password_hash),
        "location": user.location,
        "preferred_lang": user.preferred_lang,
        "institution_type": user.institution_type,
        "skills": user.skills,
        "registration_completed": bool(user.registration_completed),
        "registration_fee_paid": bool(sub["is_active"]),
        "subscription_plan": (
            "admin_free_annual" if user.subscription_waived_by_admin else sub["subscription_plan"]
        ),
        "subscription_waived_by_admin": bool(user.subscription_waived_by_admin),
        "subscription_status": sub["subscription_status"],
        "subscription_started_at": sub["subscription_started_at"],
        "subscription_expires_at": sub["subscription_expires_at"],
        "subscription_days_remaining": sub["subscription_days_remaining"],
        "terms_accepted": bool(user.terms_accepted),
        "terms_accepted_at": to_iso_z(user.terms_accepted_at),
        "autopay_enabled": bool(user.autopay_enabled),
        "autopay_mandate_id": user.autopay_mandate_id,
        "autopay_upi_id": user.autopay_upi_id,
        "autopay_upi_app": user.autopay_upi_app,
        "autopay_next_charge_at": to_iso_z(user.autopay_next_charge_at),
        "upi_id": user.upi_id or build_upi_id(user.phone),
        "bank_upi_id": user.bank_upi_id or user.autopay_upi_id,
        "wallet_balance": round(float(user.wallet_balance or 0.0), 2),
        "total_bank_wages_earned": round(
            float(
                user.total_bank_wages_earned
                if user.total_bank_wages_earned is not None
                else (user.wallet_balance or 0.0)
            ),
            2,
        ),
        "pocket_shift_credits": credits,
        "manual_payment_mode": is_manual_payment_mode(),
        "referral_wallet_breakdown": (
            calculate_student_referral_wallet_breakdown(credits) if user.role == "student" else None
        ),
        "next_renewal_split": (
            calculate_auto_renewal_split(
                wallet_balance_inr=credits,
                autopay_enabled=bool(user.autopay_enabled),
                autopay_upi_id=user.autopay_upi_id or user.bank_upi_id,
            )
            if user.role == "student"
            else None
        ),
        "referral_code": ref_code,
        "referred_by_user_id": user.referred_by_user_id,
        "referral_total_count": max(0, int(user.referral_total_count or 0)),
        "referral_cycle_count": max(0, int(user.referral_cycle_count or 0)),
        "referral_total_earned": round(float(user.referral_total_earned or 0.0), 2),
        "pocket_goal": round(float(user.pocket_goal or 3000.0), 2),
        "upi_outgoing_volume": outgoing_vol,
        "dob": getattr(user, "dob", None),
        "email_verified": bool(getattr(user, "email_verified", False)),
        "phone_verified": bool(getattr(user, "phone_verified", False)),
        "phone_verification_method": getattr(user, "phone_verification_method", None),
        "business_name": user.business_name,
        "business_reg_type": getattr(user, "business_reg_type", None),
        "business_reg_number": getattr(user, "business_reg_number", None),
        "has_business_proof": bool(getattr(user, "business_proof_file", None)),
        "aadhaar_number": kyc_docs["aadhaar"]["masked_number"],
        "pan_number": kyc_docs["pan"]["masked_number"],
        "driving_license": kyc_docs["driving_license"]["masked_number"],
        "kyc_masked_number": user.kyc_masked_number,
        "kyc_selected_doc_type": user.kyc_selected_doc_type,
        "has_kyc_photo_proof": bool(user.kyc_photo_proof_file),
        "has_kyc_back_photo_proof": bool(getattr(user, "kyc_back_photo_proof_file", None)),
        "kyc_photo_proof_uploaded_at": to_iso_z(user.kyc_photo_proof_uploaded_at),
        "kyc_verified": kyc_verified,
        "kyc_status": user.kyc_status,
        "kyc_verification_mode": user.kyc_verification_mode or "not_submitted",
        "kyc_provider_ref": user.kyc_provider_ref,
        "kyc_provider_message": user.kyc_provider_message,
        "kyc_submitted_at": to_iso_z(user.kyc_submitted_at),
        "kyc_verified_at": to_iso_z(user.kyc_verified_at),
        "kyc_review_note": user.kyc_review_note,
        "kyc_documents": kyc_docs,
        "has_resume": bool(getattr(user, "resume_file", None)),
        "resume_filename": getattr(user, "resume_filename", None),
        "resume_uploaded_at": to_iso_z(getattr(user, "resume_uploaded_at", None)),
        "account_suspended": bool(user.account_suspended),
        "permanently_banned": bool(user.permanently_banned),
        "violation_strike_count": max(0, int(user.violation_strike_count or 0)),
        "vacancy_suspended_until": to_iso_z(user.vacancy_suspended_until),
        "is_vacancy_suspended": vacancy_suspended,
        "suspension_public_notice": user.suspension_public_notice,
        "rating_average": round(float(user.rating_average if user.rating_average is not None else 5.0), 1),
        "rating_count": max(0, int(user.rating_count or 0)),
        "whatsapp_opt_in": bool(getattr(user, "whatsapp_opt_in", True)),
        "whatsapp_last_reminder_at": to_iso_z(getattr(user, "whatsapp_last_reminder_at", None)),
        "last_login_at": to_iso_z(getattr(user, "last_login_at", None)),
        "created_at": to_iso_z(getattr(user, "created_at", None)),
    }


def process_due_student_monthly_renewal(
    db: Session,
    user: User,
    force: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    if user.role != "student" or user.deleted_at is not None:
        return {"renewed": False, "reason": "not_due", "split": None}
    if user.subscription_waived_by_admin:
        return {"renewed": False, "reason": "waived", "split": None}

    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    is_expired = False
    if user.subscription_expires_at is not None:
        exp = (
            user.subscription_expires_at
            if user.subscription_expires_at.tzinfo
            else user.subscription_expires_at.replace(tzinfo=timezone.utc)
        )
        is_expired = exp <= ref_now

    if not force and not is_expired:
        return {"renewed": False, "reason": "not_due", "split": None}

    split = calculate_auto_renewal_split(
        wallet_balance_inr=float(user.pocket_shift_credits or 0.0),
        autopay_enabled=bool(user.autopay_enabled),
        autopay_upi_id=user.autopay_upi_id or user.bank_upi_id,
        subscription_fee_inr=STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
    )
    if not split["can_auto_renew"]:
        return {"renewed": False, "reason": "autopay_required", "split": split}

    start_dt, exp_dt = compute_monthly_expiry(user.subscription_expires_at, ref_now)
    user.pocket_shift_credits = max(0.0, float(split["remaining_wallet_after_inr"]))
    user.subscription_plan = "student_monthly_100"
    user.subscription_started_at = start_dt
    user.subscription_expires_at = exp_dt
    user.registration_fee_paid = True
    if user.autopay_enabled:
        user.autopay_next_charge_at = exp_dt

    renewal_ref = f"REN{secrets.token_hex(4).upper()}"
    if split["wallet_deducted_inr"] > 0:
        w_amt = split["wallet_deducted_inr"]
        w_label = str(int(w_amt)) if w_amt == int(w_amt) else f"{w_amt:.2f}"
        record_transaction(
            db,
            user.id,
            "debit",
            (
                f"Auto-Renewal Wallet Deduction (₹{w_label} of ₹100 Plan)"
                if split["autopay_deducted_inr"] > 0
                else "Auto-Renewal Wallet Deduction — ₹100/Month Plan (30 Days)"
            ),
            w_amt,
            "wallet@pocketshift",
            renewal_ref,
            None,
        )
    if split["autopay_deducted_inr"] > 0:
        record_transaction(
            db,
            user.id,
            "debit",
            (
                f"Auto-Renewal UPI Auto-Pay Balance ({split['autopay_upi_id'] or 'UPI'})"
                if split["wallet_deducted_inr"] > 0
                else f"Auto-Renewal UPI Auto-Pay — ₹100/Month Plan ({split['autopay_upi_id'] or 'UPI'})"
            ),
            split["autopay_deducted_inr"],
            split["autopay_upi_id"] or user.upi_id,
            renewal_ref,
            None,
        )

    db.commit()
    return {"renewed": True, "reason": "renewed", "split": split}


def run_scheduled_student_auto_renewals() -> int:
    count = 0
    with SessionLocal() as db:
        students = db.scalars(select(User).where(User.role == "student")).all()
        for student in students:
            res = process_due_student_monthly_renewal(db, student, force=False)
            if res["renewed"]:
                count += 1
    return count


def _extract_bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    token = auth[7:].strip()
    return token or None


def _validate_support_session_claim(
    db: Session, payload: dict[str, Any], user_id: int
) -> dict[str, Any] | None:
    sid = str(payload.get("sid") or "").strip()
    if not sid:
        return None
    sess = db.get(AdminSupportSession, sid)
    if not sess or not sess.is_active or sess.ended_at is not None:
        return None
    if int(sess.target_user_id) != int(user_id):
        return None
    exp = sess.expires_at
    if exp is not None and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp is None or exp <= datetime.now(timezone.utc):
        sess.is_active = False
        sess.ended_at = datetime.now(timezone.utc)
        db.commit()
        return None
    return {
        "id": sess.id,
        "target_user_id": sess.target_user_id,
        "target_role": sess.target_role,
        "admin_email": sess.admin_email,
        "admin_role": sess.admin_role,
        "reason": sess.reason,
        "read_only": bool(sess.read_only),
        "started_at": to_iso_z(sess.started_at),
        "expires_at": to_iso_z(exp),
    }


def get_optional_current_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = _extract_bearer(request)
    if not token:
        return None
    payload = decode_jwt_token(token)
    if not payload or payload.get("scope") == "owner_admin_vault":
        return None
    try:
        user_id = int(payload.get("sub", ""))
    except (TypeError, ValueError):
        return None
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        return None
    if payload.get("scope") == "admin_support_session":
        sess_info = _validate_support_session_claim(db, payload, user_id)
        if not sess_info:
            return None
        request.state.is_support_session = True
        request.state.support_session = sess_info
        return user
    if user.permanently_banned or user.account_suspended:
        return None
    try:
        token_sv = int(payload.get("sv") if payload.get("sv") is not None else 1)
    except (TypeError, ValueError):
        return None
    if token_sv != int(getattr(user, "token_version", 1) or 1):
        return None
    request.state.is_support_session = False
    request.state.support_session = None
    return user


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = _extract_bearer(request)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    payload = decode_jwt_token(token)
    if not payload or payload.get("scope") == "owner_admin_vault":
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    try:
        user_id = int(payload.get("sub", ""))
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=401, detail="User not found")
    if payload.get("scope") == "admin_support_session":
        sess_info = _validate_support_session_claim(db, payload, user_id)
        if not sess_info:
            raise HTTPException(
                status_code=401,
                detail="Admin support session has expired or ended. Return to the Admin Panel to start a new session.",
            )
        request.state.is_support_session = True
        request.state.support_session = sess_info
        return user
    if user.permanently_banned or user.account_suspended:
        raise HTTPException(
            status_code=403,
            detail=(
                "This account has been permanently blocked and suspended from PocketShift due to repeated verified safety/policy violations."
                if user.permanently_banned
                else "This account has been suspended by the administrator. Please contact support."
            ),
        )
    try:
        token_sv = int(payload.get("sv") if payload.get("sv") is not None else 1)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    if token_sv != int(getattr(user, "token_version", 1) or 1):
        raise HTTPException(
            status_code=401,
            detail="Your session has expired after a security update. Please sign in again.",
        )
    request.state.is_support_session = False
    request.state.support_session = None
    return user


def _parse_extra_permissions(raw_json: str | None) -> list[str]:
    if not raw_json:
        return []
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, list):
            return [str(p).strip() for p in parsed if isinstance(p, str) and str(p).strip()]
    except Exception:
        pass
    return []


def resolve_admin_identity(db: Session, email: str) -> dict[str, Any] | None:
    clean = str(email or "").strip().lower()
    if not clean:
        return None
    owner_email = resolve_configured_owner_email()
    if owner_email and clean == owner_email:
        settings = db.get(AdminSettings, 1)
        return {
            "email": clean,
            "role": "owner",
            "extra_permissions": [],
            "token_version": int(getattr(settings, "owner_token_version", 1) or 1),
        }
    member = db.scalar(
        select(AdminTeamMember).where(AdminTeamMember.email == clean, AdminTeamMember.active.is_(True))
    )
    if not member:
        return None
    norm_role = normalize_admin_role(member.role)
    if norm_role == "owner":
        norm_role = "admin"  # Only the configured owner email may hold owner role.
    return {
        "email": clean,
        "role": norm_role,
        "extra_permissions": _parse_extra_permissions(getattr(member, "permissions_json", None)),
        "token_version": int(getattr(member, "token_version", 1) or 1),
    }


def resolve_admin_role(db: Session, email: str) -> str | None:
    identity = resolve_admin_identity(db, email)
    return str(identity["role"]) if identity else None


def get_current_admin(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Missing/invalid token -> 401; valid student/merchant JWT, revoked session, or non-admin -> 401/403."""
    token = _extract_bearer(request)
    if not token:
        raise HTTPException(status_code=401, detail="Admin Panel authentication required.")
    payload = decode_jwt_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired Admin Panel session.")

    email = str(payload.get("sub") or "").strip().lower()
    identity = resolve_admin_identity(db, email)
    if payload.get("scope") != "owner_admin_vault" or not identity:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Private Admin Panel restricted to Owner & authorized Admin Team.",
        )
    try:
        token_sv = int(payload.get("sv") if payload.get("sv") is not None else 1)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired Admin Panel session.")
    if token_sv != int(identity.get("token_version", 1) or 1):
        raise HTTPException(
            status_code=401,
            detail="Admin session has been revoked or rotated. Please sign in again.",
        )
    return {
        "email": identity["email"],
        "role": identity["role"],
        "extra_permissions": identity["extra_permissions"],
    }


def admin_has_perm(admin: dict[str, Any], permission: str) -> bool:
    return has_admin_permission(
        admin.get("role"),
        permission,
        admin.get("extra_permissions") or [],
    )


def require_admin_permission(permission: str):
    """FastAPI dependency enforcing granular RBAC permission on admin endpoints."""

    def _checker(admin: dict[str, Any] = Depends(get_current_admin)) -> dict[str, Any]:
        if not admin_has_perm(admin, permission):
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: Your admin role ({admin.get('role')}) does not have permission '{permission}'.",
            )
        return admin

    return _checker


def require_primary_owner(admin: dict[str, Any] = Depends(get_current_admin)) -> dict[str, Any]:
    if admin["role"] != "owner":
        raise HTTPException(
            status_code=403, detail="Only the Primary Owner can perform this action."
        )
    return admin

