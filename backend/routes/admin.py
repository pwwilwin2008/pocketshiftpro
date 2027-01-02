"""Private Owner & Authorized Team Admin Panel routes (/api/admin/*).

Hardened security model:
- No first-run /claim-passcode route in production (404).
- Database-backed account lockout after 5 failed admin logins with cool-down (AdminLoginLockout).
- Real second factor for owner: verified Firebase/Google Sign-In OR RFC 6238 TOTP authenticator.
- 2-hour admin JWT lifetime (7200s).
- Strict owner-only RBAC on /impersonate (logged to AdminAuditLog), /team/*, /free-passes/*,
  /students/register-free, /users/{id}/grant-free-pass, /2fa/*, and /audit-logs.
- Free-registration test mode disabled in production and owner-only in dev.
- Manual UPI Payment approval queue (/payments/pending, /payments/{order_id}/approve|reject).
- Safety & Wage-Not-Received report queue + admin suspend action.
- Masked KYC IDs only (never stores, decrypts, or exports full Aadhaar/PAN/DL numbers).
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from backend.config import (
    ADMIN_JWT_EXPIRE_SECONDS,
    ADMIN_LOCKOUT_MAX_ATTEMPTS,
    ADMIN_LOCKOUT_MINUTES,
    GRANTABLE_EXTRA_PERMISSIONS,
    VALID_ADMIN_TEAM_ROLES,
    get_data_dir,
    has_admin_permission,
    is_admin_strict_mode,
    is_manual_payment_mode,
    is_production,
    mask_email as mask_email_hint,
    mask_phone as mask_phone_hint,
    normalize_admin_phone,
    normalize_admin_role,
    resolve_configured_owner_email,
)
from backend.database import get_db
from backend.domain import (
    compute_annual_expiry,
    current_year_month,
    escape_csv_cell,
    evaluate_subscription,
    generate_student_referral_code,
    is_iso_date_in_range,
)
from backend.helpers import (
    admin_has_perm,
    admin_rate_limiter,
    build_upi_id,
    client_ip,
    enforce_rate_limit,
    format_date_time,
    get_current_admin,
    get_or_init_admin_settings,
    log_admin_audit,
    make_qr_data_url,
    read_json_body,
    record_transaction,
    require_admin_permission,
    require_primary_owner,
    resolve_admin_identity,
    resolve_admin_role,
    serialize_user,
    to_iso_z,
)
from backend.kyc import (
    append_user_kyc_history,
    apply_admin_kyc_decision,
    create_empty_kyc_documents,
    has_kyc_photo_proof,
    load_user_kyc_history,
    mask_aadhaar,
    mask_driving_license,
    mask_pan,
    purge_user_kyc_proofs,
    read_kyc_photo_proof,
)
from backend.models import (
    AdminAuditLog,
    AdminLoginLockout,
    AdminSettings,
    AdminSnapshotArchive,
    AdminSupportSession,
    AdminTeamMember,
    FreeRegistrationPass,
    PaymentOrder,
    SafetyReport,
    Shift,
    ShiftApplication,
    ShopReview,
    User,
    WalletTransaction,
    WorkProgressReport,
)
from backend.routes.payments import _settle_order_for_user
from backend.security import (
    KYC_SIGNED_LINK_TTL_SECONDS,
    SUPPORT_SESSION_TTL_SECONDS,
    build_totp_uri,
    create_jwt_token,
    create_persistent_handoff_token,
    create_signed_doc_token,
    decode_jwt_token,
    decrypt_sensitive_value,
    encrypt_sensitive_value,
    generate_totp_secret,
    hash_password,
    is_encrypted_envelope,
    needs_encryption_migration,
    reencrypt_legacy_value,
    resolve_safe_path,
    validate_password_strength,
    verify_firebase_id_token_via_rest,
    verify_password,
    verify_signed_doc_token,
    verify_totp_code,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _spreadsheets_dir() -> Path:
    d = get_data_dir() / "master_spreadsheets"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _archives_dir() -> Path:
    d = _spreadsheets_dir() / "archives"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _normalize_date_param(val: str | None) -> str | None:
    clean = str(val or "").strip()
    return clean if re.fullmatch(r"\d{4}-\d{2}-\d{2}", clean) else None


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _resolve_configured_owner_phone(settings: AdminSettings) -> str:
    env_phone = normalize_admin_phone(os.environ.get("ADMIN_OWNER_PHONE") or "")
    if env_phone:
        return env_phone
    return normalize_admin_phone(settings.owner_phone or "")


def _resolve_owner_totp_state(settings: AdminSettings) -> tuple[str, bool, bool]:
    """Return (secret, is_enabled_or_env, decrypt_failed). Never silently disable 2FA on decrypt error."""
    env_secret = (os.environ.get("ADMIN_OWNER_TOTP_SECRET") or "").strip().replace(" ", "").upper()
    if env_secret:
        return env_secret, True, False
    if bool(settings.owner_totp_enabled):
        if settings.owner_totp_secret_enc:
            dec = decrypt_sensitive_value(settings.owner_totp_secret_enc)
            if dec and dec.strip():
                return dec.strip().upper(), True, False
        return "", True, True
    return "", False, False


def _resolve_owner_totp_secret(settings: AdminSettings) -> str:
    secret, _enabled, _decrypt_failed = _resolve_owner_totp_state(settings)
    return secret


def _verify_owner_passcode(settings: AdminSettings, passcode: str) -> dict[str, Any]:
    env_pass = (os.environ.get("ADMIN_PASSCODE") or "").strip()
    if env_pass:
        return {"ok": hmac.compare_digest(passcode.encode("utf-8"), env_pass.encode("utf-8"))}
    if not is_admin_strict_mode() and settings.passcode_hash:
        return {"ok": verify_password(passcode, settings.passcode_hash)}
    return {"ok": False, "notConfigured": True}


def _create_admin_token(email: str, admin_role: str, token_version: int = 1) -> str:
    return create_jwt_token(
        {
            "sub": email.strip().lower(),
            "scope": "owner_admin_vault",
            "admin_role": admin_role,
            "sv": int(token_version or 1),
        },
        expires_seconds=ADMIN_JWT_EXPIRE_SECONDS,
    )


# ---------------------------------------------------------------------------
# Database-backed Admin Account Lockout (5 failed attempts -> cool-down)
# ---------------------------------------------------------------------------


def _lockout_key(email: str) -> str:
    return f"admin:{email.strip().lower()[:160]}"


def _check_admin_lockout(db: Session, email: str) -> None:
    if not email:
        return
    row = db.get(AdminLoginLockout, _lockout_key(email))
    if not row:
        return
    now_dt = datetime.now(timezone.utc)
    locked_until = _as_utc(row.locked_until)
    if locked_until and locked_until > now_dt:
        remaining_min = max(1, int((locked_until - now_dt).total_seconds() // 60) + 1)
        raise HTTPException(
            status_code=429,
            detail=(
                f"Admin account temporarily locked after {ADMIN_LOCKOUT_MAX_ATTEMPTS} failed login attempts. "
                f"Try again in {remaining_min} minute(s)."
            ),
        )


def _record_admin_login_failure(db: Session, email: str, ip: str) -> None:
    if not email:
        return
    key = _lockout_key(email)
    now_dt = datetime.now(timezone.utc)
    row = db.get(AdminLoginLockout, key)
    if not row:
        row = AdminLoginLockout(
            identifier=key,
            failed_attempts=1,
            last_attempt_at=now_dt,
            last_ip=ip[:64],
            locked_until=None,
        )
        db.add(row)
    else:
        locked_until = _as_utc(row.locked_until)
        if locked_until and locked_until <= now_dt:
            row.failed_attempts = 1
            row.locked_until = None
        else:
            row.failed_attempts = int(row.failed_attempts or 0) + 1
        row.last_attempt_at = now_dt
        row.last_ip = ip[:64]

    if int(row.failed_attempts or 0) >= ADMIN_LOCKOUT_MAX_ATTEMPTS:
        row.locked_until = now_dt + timedelta(minutes=ADMIN_LOCKOUT_MINUTES)
    db.commit()


def _clear_admin_login_lockout(db: Session, email: str) -> None:
    if not email:
        return
    row = db.get(AdminLoginLockout, _lockout_key(email))
    if row:
        row.failed_attempts = 0
        row.locked_until = None
        db.commit()


def _resolve_user_kyc_summary(u: User) -> dict[str, str | None]:
    doc_type = u.kyc_selected_doc_type
    masked_number = u.kyc_masked_number
    if not masked_number:
        if doc_type == "aadhaar" and u.aadhaar_number:
            masked_number = mask_aadhaar(u.aadhaar_number)
        elif doc_type == "pan" and u.pan_number:
            masked_number = mask_pan(u.pan_number)
        elif doc_type == "driving_license" and u.driving_license:
            masked_number = mask_driving_license(u.driving_license)
    return {
        "docType": doc_type,
        "maskedNumber": masked_number,
    }


def _parse_member_permissions(raw_json: str | None) -> list[str]:
    if not raw_json:
        return []
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, list):
            return [str(p).strip() for p in parsed if str(p).strip() in GRANTABLE_EXTRA_PERMISSIONS]
    except Exception:
        pass
    return []


def _serialize_team_member(m: AdminTeamMember) -> dict[str, Any]:
    return {
        "email": m.email,
        "phone": mask_phone_hint(m.phone) if m.phone else "Not Set",
        "name": m.name,
        "role": normalize_admin_role(m.role),
        "permissions": _parse_member_permissions(getattr(m, "permissions_json", None)),
        "has_passcode": bool(m.passcode_hash),
        "active": bool(m.active),
        "added_by": m.added_by,
        "added_at": to_iso_z(m.added_at),
    }


def _serialize_free_pass(fp: FreeRegistrationPass) -> dict[str, Any]:
    try:
        redeemed = json.loads(fp.redeemed_by_json or "[]")
        if not isinstance(redeemed, list):
            redeemed = []
    except Exception:
        redeemed = []
    return {
        "id": fp.id,
        "code": fp.code,
        "role": fp.role,
        "target_phone": fp.target_phone,
        "target_email": fp.target_email,
        "max_uses": int(fp.max_uses or 1),
        "used_count": int(fp.used_count or 0),
        "auto_approve_kyc": False,
        "note": fp.note or "",
        "active": bool(fp.active),
        "created_by": fp.created_by,
        "created_at": format_date_time(fp.created_at),
        "redeemed_by_user_ids": redeemed,
    }


def _serialize_pending_payment(o: PaymentOrder, user: User | None) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if o.review_note:
        try:
            parsed = json.loads(o.review_note)
            if isinstance(parsed, dict):
                meta = parsed
        except Exception:
            pass
    return {
        "order_id": o.order_id,
        "user_id": o.user_id,
        "user_name": (user.business_name or user.name) if user else f"User #{o.user_id}",
        "student_name": user.name if user else f"User #{o.user_id}",
        "phone": user.phone if user else "",
        "user_phone": user.phone if user else "",
        "role": user.role if user else "student",
        "user_role": user.role if user else "student",
        "purpose": o.purpose,
        "amount": round(float(o.amount or 0.0), 2),
        "utr_number": o.utr_number or "",
        "upi_app": str(meta.get("upi_app") or "UPI"),
        "sender_upi_id": str(meta.get("sender_upi_id") or ""),
        "status": o.status,
        "created_at": format_date_time(o.created_at),
        "created_at_iso": to_iso_z(o.created_at),
    }


def _build_admin_overview_payload(
    db: Session,
    from_date_raw: str | None = None,
    to_date_raw: str | None = None,
    admin: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from_date = _normalize_date_param(from_date_raw)
    to_date = _normalize_date_param(to_date_raw)
    can_read_pii = admin is None or admin_has_perm(admin, "customers:read_pii")
    can_read_payments = admin is None or admin_has_perm(admin, "payments:read")
    can_view_kyc_docs = admin is None or admin_has_perm(admin, "kyc:view_docs")
    can_read_shifts = admin is None or admin_has_perm(admin, "shifts:read")
    can_read_safety = admin is None or admin_has_perm(admin, "safety:read")
    can_manage_team = admin is None or admin_has_perm(admin, "team:manage")
    can_manage_free_passes = admin is None or admin_has_perm(admin, "free_pass:manage")

    all_users_rows = db.scalars(
        select(User).where(User.deleted_at.is_(None)).order_by(desc(User.id))
    ).all()
    user_by_id = {u.id: u for u in all_users_rows}

    users_in_range_ids = {
        u.id for u in all_users_rows if is_iso_date_in_range(u.created_at, from_date, to_date)
    }

    txs_rows = (
        [
            t
            for t in db.scalars(select(WalletTransaction).order_by(desc(WalletTransaction.id))).all()
            if is_iso_date_in_range(t.created_at, from_date, to_date)
        ]
        if can_read_payments
        else []
    )
    shifts_rows = (
        [
            s
            for s in db.scalars(select(Shift).order_by(desc(Shift.id))).all()
            if is_iso_date_in_range(s.created_at, from_date, to_date)
        ]
        if can_read_shifts
        else []
    )
    all_shifts_by_id = (
        {s.id: s for s in db.scalars(select(Shift)).all()} if (can_read_shifts or can_read_safety) else {}
    )
    reports_rows = (
        [
            r
            for r in db.scalars(select(WorkProgressReport).order_by(desc(WorkProgressReport.id))).all()
            if is_iso_date_in_range(r.created_at, from_date, to_date)
        ]
        if can_read_shifts
        else []
    )

    pending_orders_rows = (
        db.scalars(
            select(PaymentOrder)
            .where(PaymentOrder.status == "pending_review")
            .order_by(desc(PaymentOrder.created_at))
        ).all()
        if can_read_payments
        else []
    )
    pending_payments = [
        _serialize_pending_payment(o, user_by_id.get(o.user_id)) for o in pending_orders_rows
    ]
    if not can_read_pii:
        for pp in pending_payments:
            pp["phone"] = mask_phone_hint(pp.get("phone") or "") if pp.get("phone") else ""
            pp["user_phone"] = pp["phone"]
            pp["sender_upi_id"] = "Masked" if pp.get("sender_upi_id") else ""

    safety_rows = (
        db.scalars(select(SafetyReport).order_by(desc(SafetyReport.id)).limit(100)).all()
        if can_read_safety
        else []
    )
    safety_reports = []
    for sr in safety_rows:
        rep = user_by_id.get(sr.reporter_user_id)
        tgt = user_by_id.get(sr.target_user_id)
        sh = all_shifts_by_id.get(sr.shift_id) if sr.shift_id else None
        safety_reports.append(
            {
                "id": sr.id,
                "category": sr.category,
                "reporter_user_id": sr.reporter_user_id,
                "reporter_name": rep.name if rep else f"User #{sr.reporter_user_id}",
                "reporter_phone": (rep.phone if can_read_pii else mask_phone_hint(rep.phone)) if (rep and rep.phone) else "",
                "target_user_id": sr.target_user_id,
                "target_name": (tgt.business_name or tgt.name) if tgt else f"User #{sr.target_user_id}",
                "target_role": tgt.role if tgt else "unknown",
                "target_suspended": bool(tgt and tgt.account_suspended),
                "shift_id": sr.shift_id,
                "shift_title": sh.title if sh else None,
                "description": sr.description,
                "status": sr.status,
                "reviewed_by": sr.reviewed_by,
                "admin_note": sr.admin_note,
                "created_at": format_date_time(sr.created_at),
            }
        )

    app_counts: dict[int, int] = {}
    if can_read_shifts:
        for shift_id, cnt in db.execute(
            select(ShiftApplication.shift_id, func.count()).group_by(ShiftApplication.shift_id)
        ).all():
            app_counts[int(shift_id)] = int(cnt)

    def _mask_dob(val: str | None) -> str | None:
        if not val:
            return None
        return val if can_read_pii else (f"{val[:4]}-**-**" if len(val) >= 4 else "Masked")

    def _mask_reg_num(val: str | None) -> str | None:
        if not val:
            return None
        if can_read_pii:
            return val
        return f"XXXX{val[-4:]}" if len(val) > 4 else "Masked"

    all_users_mapped: list[dict[str, Any]] = []
    for u in all_users_rows:
        sub = evaluate_subscription(
            u.role,
            u.subscription_started_at,
            u.subscription_expires_at,
            u.subscription_plan,
        )
        kyc_info = _resolve_user_kyc_summary(u)
        has_proof = has_kyc_photo_proof(u.kyc_photo_proof_file) if u.kyc_photo_proof_file else False
        has_back_proof = (
            has_kyc_photo_proof(getattr(u, "kyc_back_photo_proof_file", None))
            if getattr(u, "kyc_back_photo_proof_file", None)
            else False
        )
        has_biz_proof = (
            has_kyc_photo_proof(getattr(u, "business_proof_file", None))
            if getattr(u, "business_proof_file", None)
            else False
        )
        all_users_mapped.append(
            {
                "id": u.id,
                "role": u.role,
                "name": u.name,
                "business_name": u.business_name,
                "business_reg_type": getattr(u, "business_reg_type", None),
                "business_reg_number": _mask_reg_num(getattr(u, "business_reg_number", None)),
                "dob": _mask_dob(getattr(u, "dob", None)),
                "phone": u.phone if can_read_pii else (mask_phone_hint(u.phone) if u.phone else ""),
                "email": u.email if can_read_pii else (mask_email_hint(u.email) if u.email else None),
                "location": u.location,
                "institution_type": u.institution_type,
                "skills": u.skills,
                "upi_id": (u.upi_id or build_upi_id(u.phone)) if can_read_pii else "Masked",
                "has_password": bool(u.password_hash),
                "terms_accepted": bool(u.terms_accepted),
                "terms_accepted_at": to_iso_z(u.terms_accepted_at),
                "autopay_enabled": bool(u.autopay_enabled),
                "autopay_mandate_id": u.autopay_mandate_id if can_read_pii else None,
                "autopay_upi_id": u.autopay_upi_id if can_read_pii else None,
                "autopay_upi_app": u.autopay_upi_app,
                "autopay_next_charge_at": to_iso_z(u.autopay_next_charge_at),
                "kyc_status": u.kyc_status,
                "kyc_verified": bool(u.kyc_verified and u.kyc_status == "verified"),
                "kyc_selected_doc_type": kyc_info["docType"],
                "kyc_masked_number": kyc_info["maskedNumber"],
                "has_photo_proof": has_proof,
                "photo_proof_url": f"/api/admin/kyc/{u.id}/proof-image" if (has_proof and can_view_kyc_docs) else None,
                "has_back_photo_proof": has_back_proof,
                "back_photo_proof_url": f"/api/admin/kyc/{u.id}/back-proof-image" if (has_back_proof and can_view_kyc_docs) else None,
                "has_business_proof": has_biz_proof,
                "business_proof_url": f"/api/admin/kyc/{u.id}/business-proof-image" if (has_biz_proof and can_view_kyc_docs) else None,
                "photo_proof_uploaded_at": to_iso_z(u.kyc_photo_proof_uploaded_at),
                "kyc_provider_ref": u.kyc_provider_ref,
                "kyc_submitted_at": to_iso_z(u.kyc_submitted_at),
                "kyc_reviewed_by": u.kyc_reviewed_by,
                "kyc_review_note": u.kyc_review_note,
                "subscription_plan": (
                    "admin_free_annual"
                    if u.subscription_waived_by_admin
                    else sub["subscription_plan"]
                ),
                "subscription_status": sub["subscription_status"],
                "subscription_days_remaining": sub["subscription_days_remaining"],
                "subscription_waived_by_admin": bool(u.subscription_waived_by_admin),
                "wallet_balance": round(float(u.wallet_balance or 0.0), 2),
                "upi_outgoing_volume": round(float(u.upi_outgoing_volume or 0.0), 2),
                "upi_outgoing_monthly_volume": round(
                    float(u.upi_outgoing_monthly_volume or 0.0), 2
                ),
                "account_suspended": bool(u.account_suspended),
                "permanently_banned": bool(u.permanently_banned),
                "last_login_at": to_iso_z(getattr(u, "last_login_at", None)),
                "kyc_history_count": len(load_user_kyc_history(u)),
                "deleted_at": to_iso_z(u.deleted_at),
                "created_at": format_date_time(u.created_at),
                "created_at_iso": to_iso_z(u.created_at),
            }
        )

    users = [u for u in all_users_mapped if u["id"] in users_in_range_ids]

    def _kyc_rank(status: str) -> int:
        if status == "pending":
            return 0
        if status == "resubmission_requested":
            return 1
        if status == "rejected":
            return 2
        return 3

    kyc_candidates = [
        u
        for u in all_users_mapped
        if not (u["kyc_status"] == "not_submitted" and not u["kyc_selected_doc_type"])
        and is_iso_date_in_range(u["kyc_submitted_at"] or u["created_at"], from_date, to_date)
    ]
    kyc_candidates.sort(key=lambda u: (_kyc_rank(u["kyc_status"]), -u["id"]))
    kyc_queue = [
        {
            "user_id": u["id"],
            "user_name": u["name"],
            "business_name": u["business_name"],
            "business_reg_type": u["business_reg_type"],
            "business_reg_number": u["business_reg_number"],
            "dob": u["dob"],
            "role": u["role"],
            "phone": u["phone"],
            "email": u["email"],
            "doc_type": u["kyc_selected_doc_type"] or "aadhaar",
            "masked_number": u["kyc_masked_number"] or "N/A",
            "has_photo_proof": u["has_photo_proof"],
            "photo_proof_url": u["photo_proof_url"],
            "has_back_photo_proof": u["has_back_photo_proof"],
            "back_photo_proof_url": u["back_photo_proof_url"],
            "has_business_proof": u["has_business_proof"],
            "business_proof_url": u["business_proof_url"],
            "photo_proof_uploaded_at": u["photo_proof_uploaded_at"],
            "provider_ref": u["kyc_provider_ref"],
            "status": u["kyc_status"],
            "submitted_at": u["kyc_submitted_at"],
            "reviewed_by": u["kyc_reviewed_by"],
            "review_note": u["kyc_review_note"],
        }
        for u in kyc_candidates
    ]

    money_transfers = []
    for t in txs_rows:
        owner = user_by_id.get(t.user_id)
        money_transfers.append(
            {
                "id": t.id,
                "tx_ref": t.tx_ref,
                "user_id": t.user_id,
                "user_name": (
                    (owner.business_name or owner.name) if owner else f"User #{t.user_id}"
                ),
                "role": owner.role if owner else "student",
                "tx_type": "credit" if t.tx_type == "credit" else "debit",
                "title": t.title,
                "amount": round(float(t.amount or 0.0), 2),
                "upi_handle": t.upi_handle,
                "utr_number": t.utr_number,
                "gateway_order_id": t.gateway_order_id,
                "status": t.status,
                "created_at": format_date_time(t.created_at),
            }
        )

    shifts = []
    for s in shifts_rows:
        merchant = user_by_id.get(s.merchant_id)
        student = user_by_id.get(s.assigned_student_id) if s.assigned_student_id else None
        shifts.append(
            {
                "id": s.id,
                "shopkeeper_id": s.merchant_id,
                "merchant_name": (
                    (merchant.business_name or merchant.name)
                    if merchant
                    else f"Merchant #{s.merchant_id}"
                ),
                "title": s.title,
                "job_mode": s.job_mode,
                "location": s.location,
                "shift_date": s.shift_date or "Flexible",
                "shift_time": s.timing,
                "pay_amount": s.pay_amount,
                "status": s.status,
                "applicant_count": app_counts.get(s.id, 0),
                "assigned_student_id": s.assigned_student_id,
                "assigned_student_name": student.name if student else None,
                "created_at": format_date_time(s.created_at),
            }
        )

    work_reports = []
    for r in reports_rows:
        shift = all_shifts_by_id.get(r.shift_id)
        student = user_by_id.get(r.student_id)
        merchant = user_by_id.get(r.merchant_id)
        work_reports.append(
            {
                "id": r.id,
                "shift_id": r.shift_id,
                "shift_title": shift.title if shift else f"Shift #{r.shift_id}",
                "student_id": r.student_id,
                "student_name": student.name if student else f"Student #{r.student_id}",
                "shopkeeper_id": r.merchant_id,
                "merchant_name": (
                    (merchant.business_name or merchant.name)
                    if merchant
                    else f"Merchant #{r.merchant_id}"
                ),
                "milestone_title": r.milestone_title,
                "progress_percent": int(r.progress_percent or 0),
                "hours_logged": float(r.hours_logged or 0.0),
                "status": r.status,
                "created_at": format_date_time(r.created_at),
            }
        )

    free_passes = [
        _serialize_free_pass(fp)
        for fp in db.scalars(
            select(FreeRegistrationPass).order_by(desc(FreeRegistrationPass.id))
        ).all()
        if is_iso_date_in_range(fp.created_at, from_date, to_date)
    ]

    settings = get_or_init_admin_settings(db)
    team_rows = db.scalars(select(AdminTeamMember).order_by(AdminTeamMember.id)).all()
    team_members = [_serialize_team_member(m) for m in team_rows]

    snapshots_rows = db.scalars(
        select(AdminSnapshotArchive).order_by(desc(AdminSnapshotArchive.saved_at)).limit(100)
    ).all()
    saved_snapshots = []
    for snap in snapshots_rows:
        try:
            files = json.loads(snap.files_json or "[]")
        except Exception:
            files = []
        saved_snapshots.append(
            {
                "id": snap.id,
                "label": snap.label,
                "from_date": snap.from_date,
                "to_date": snap.to_date,
                "saved_by": snap.saved_by,
                "saved_at": snap.saved_at,
                "total_rows": int(snap.total_rows or 0),
                "files": files,
            }
        )

    latest_snapshot_meta: dict[str, Any] | None = None
    meta_path = _spreadsheets_dir() / "latest_snapshot.json"
    if meta_path.exists():
        try:
            latest_snapshot_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            latest_snapshot_meta = None

    total_students = sum(1 for u in users if u["role"] == "student")
    total_merchants = sum(1 for u in users if u["role"] == "shopkeeper")
    pending_kyc = sum(1 for u in all_users_mapped if u["kyc_status"] == "pending")
    verified_kyc = sum(1 for u in all_users_mapped if u["kyc_verified"])
    total_money_vol = round(sum(float(tx["amount"] or 0.0) for tx in money_transfers), 2)
    free_admin_passes = sum(1 for u in users if u["subscription_waived_by_admin"])
    open_safety_count = sum(1 for sr in safety_reports if sr["status"] == "open")

    _ov_totp_secret, _ov_totp_enabled, _ov_totp_decrypt_failed = _resolve_owner_totp_state(settings)
    return {
        "date_filter": {"from": from_date, "to": to_date},
        "manual_payment_mode": is_manual_payment_mode(),
        "owner_totp_enabled": bool(_ov_totp_enabled),
        "owner_totp_decrypt_error": bool(_ov_totp_decrypt_failed),
        "summary": {
            "total_users": len(users),
            "total_students": total_students,
            "total_merchants": total_merchants,
            "pending_kyc_count": pending_kyc,
            "verified_kyc_count": verified_kyc,
            "pending_payments_count": len(pending_payments),
            "open_safety_reports_count": open_safety_count,
            "total_shifts": len(shifts),
            "total_work_reports": len(work_reports),
            "total_transactions": len(money_transfers),
            "total_money_volume_inr": total_money_vol,
            "free_admin_passes": free_admin_passes,
            "active_free_voucher_passes": sum(
                1 for p in free_passes if p["active"] and p["used_count"] < p["max_uses"]
            ),
            "team_members_count": sum(1 for m in team_members if m["active"]),
        },
        "test_mode": {
            "free_registration_test_mode": (not is_production()) and bool(settings.free_registration_test_mode),
            "free_test_auto_kyc": False,
            "disabled_in_production": is_production(),
        },
        "latest_spreadsheet_snapshot": latest_snapshot_meta,
        "saved_snapshots": saved_snapshots,
        "team_members": team_members if can_manage_team else [],
        "pending_payments": pending_payments,
        "safety_reports": safety_reports,
        "users": users,
        "kyc_queue": kyc_queue,
        "money_transfers": money_transfers if can_read_payments else [],
        "shifts": shifts,
        "work_reports": work_reports,
        "free_passes": free_passes if can_manage_free_passes else [],
    }


def _build_spreadsheet_csv_section(
    overview: dict[str, Any], sheet: str, include_heading: bool
) -> dict[str, Any]:
    lines: list[str] = []

    def push_row(cells: list[Any]) -> None:
        lines.append(",".join(escape_csv_cell(c) for c in cells))

    if sheet == "users":
        heading = "SHEET 1: ALL REGISTERED USERS (STUDENTS & MERCHANTS)"
        if include_heading:
            push_row([f"=== {heading} ==="])
        push_row(
            [
                "User ID",
                "Role",
                "Name",
                "Business Name",
                "Phone",
                "Email",
                "Location",
                "College / Institution",
                "Skills",
                "UPI ID",
                "KYC Doc Type",
                "KYC Masked Ref",
                "KYC Photo Proof",
                "KYC Status",
                "Terms Accepted",
                "Auto-Pay Mandate",
                "Plan",
                "Plan Status",
                "Days Left",
                "Admin Free Pass",
                "Wallet Balance (INR)",
                "Monthly UPI Vol (INR)",
                "Total UPI Vol (INR)",
                "Suspended",
                "Created At (UTC)",
            ]
        )
        for u in overview["users"]:
            push_row(
                [
                    u["id"],
                    u["role"],
                    u["name"],
                    u["business_name"] or "",
                    u["phone"],
                    u["email"] or "",
                    u["location"],
                    u["institution_type"] or "",
                    u["skills"] or "",
                    u["upi_id"],
                    u["kyc_selected_doc_type"] or "",
                    u["kyc_masked_number"] or "",
                    "UPLOADED" if u["has_photo_proof"] else "NONE",
                    u["kyc_status"],
                    u["terms_accepted_at"] or ("YES" if u["terms_accepted"] else "NO"),
                    (
                        f"{u['autopay_mandate_id'] or 'ACTIVE'} ({u['autopay_upi_id'] or ''})"
                        if u["autopay_enabled"]
                        else "OFF"
                    ),
                    u["subscription_plan"],
                    u["subscription_status"],
                    u["subscription_days_remaining"],
                    "YES" if u["subscription_waived_by_admin"] else "NO",
                    u["wallet_balance"],
                    u["upi_outgoing_monthly_volume"],
                    u["upi_outgoing_volume"],
                    "YES" if u["account_suspended"] else "NO",
                    u["created_at"],
                ]
            )
        return {"heading": heading, "lines": lines, "rowCount": len(overview["users"])}

    if sheet == "kyc":
        heading = "SHEET 2: KYC VERIFICATION SUBMISSIONS & PHOTO PROOFS (MASKED ONLY)"
        if include_heading:
            push_row([f"=== {heading} ==="])
        push_row(
            [
                "User ID",
                "Name",
                "Role",
                "Phone",
                "Chosen Document",
                "Masked Number (Last 4 Only)",
                "Photo Proof Uploaded",
                "Provider Ref",
                "KYC Status",
                "Reviewed By",
                "Review Note",
                "Submitted At",
            ]
        )
        for k in overview["kyc_queue"]:
            push_row(
                [
                    k["user_id"],
                    k["user_name"],
                    k["role"],
                    k["phone"],
                    k["doc_type"],
                    k["masked_number"],
                    "YES" if k["has_photo_proof"] else "NO",
                    k["provider_ref"] or "",
                    k["status"],
                    k["reviewed_by"] or "",
                    k["review_note"] or "",
                    k["submitted_at"] or "",
                ]
            )
        return {"heading": heading, "lines": lines, "rowCount": len(overview["kyc_queue"])}

    if sheet == "money":
        heading = "SHEET 3: MONEY TRANSFERS, SUBSCRIPTIONS & UPI LEDGER"
        if include_heading:
            push_row([f"=== {heading} ==="])
        push_row(
            [
                "Tx ID",
                "Tx Ref",
                "User ID",
                "User / Business",
                "Role",
                "Type",
                "Description",
                "Amount (INR)",
                "UPI Handle",
                "12-Digit UTR",
                "Gateway Order ID",
                "Status",
                "Timestamp (UTC)",
            ]
        )
        for tx in overview["money_transfers"]:
            push_row(
                [
                    tx["id"],
                    tx["tx_ref"],
                    tx["user_id"],
                    tx["user_name"],
                    tx["role"],
                    tx["tx_type"],
                    tx["title"],
                    tx["amount"],
                    tx["upi_handle"] or "",
                    tx["utr_number"] or "",
                    tx["gateway_order_id"] or "",
                    tx["status"],
                    tx["created_at"],
                ]
            )
        return {"heading": heading, "lines": lines, "rowCount": len(overview["money_transfers"])}

    if sheet == "shifts":
        heading = "SHEET 4: POSTED SHIFTS & VACANCIES"
        if include_heading:
            push_row([f"=== {heading} ==="])
        push_row(
            [
                "Shift ID",
                "Merchant",
                "Title",
                "Mode",
                "Location",
                "Date",
                "Timing",
                "Pay (INR)",
                "Status",
                "Applicants",
                "Assigned Student",
                "Created At (UTC)",
            ]
        )
        for s in overview["shifts"]:
            push_row(
                [
                    s["id"],
                    s["merchant_name"],
                    s["title"],
                    s["job_mode"],
                    s["location"],
                    s["shift_date"],
                    s["shift_time"],
                    s["pay_amount"],
                    s["status"],
                    s["applicant_count"],
                    s["assigned_student_name"] or "",
                    s["created_at"],
                ]
            )
        return {"heading": heading, "lines": lines, "rowCount": len(overview["shifts"])}

    if sheet == "reports":
        heading = "SHEET 5: WORK PROGRESS REPORTS"
        if include_heading:
            push_row([f"=== {heading} ==="])
        push_row(
            [
                "Report ID",
                "Shift",
                "Student",
                "Merchant",
                "Milestone",
                "Progress %",
                "Hours Logged",
                "Status",
                "Submitted At (UTC)",
            ]
        )
        for r in overview["work_reports"]:
            push_row(
                [
                    r["id"],
                    r["shift_title"],
                    r["student_name"],
                    r["merchant_name"],
                    r["milestone_title"],
                    r["progress_percent"],
                    r["hours_logged"],
                    r["status"],
                    r["created_at"],
                ]
            )
        return {"heading": heading, "lines": lines, "rowCount": len(overview["work_reports"])}

    heading = "SHEET 6: ADMIN FREE REGISTRATION PASSES"
    if include_heading:
        push_row([f"=== {heading} ==="])
    push_row(
        [
            "Pass ID",
            "Code",
            "Allowed Role",
            "Target Phone Allowlist",
            "Target Email Allowlist",
            "Uses",
            "Max Uses",
            "Auto-Approve KYC",
            "Active",
            "Note",
            "Created By",
            "Created At (UTC)",
        ]
    )
    for fp in overview["free_passes"]:
        push_row(
            [
                fp["id"],
                fp["code"],
                fp["role"],
                fp["target_phone"] or "",
                fp["target_email"] or "",
                fp["used_count"],
                fp["max_uses"],
                "NO",
                "ACTIVE" if fp["active"] else "REVOKED",
                fp["note"] or "",
                fp["created_by"],
                fp["created_at"],
            ]
        )
    return {"heading": heading, "lines": lines, "rowCount": len(overview["free_passes"])}


# ---------------------------------------------------------------------------
# Public Admin Auth Endpoints
# ---------------------------------------------------------------------------


@router.get("/auth-status")
def admin_auth_status(db: Session = Depends(get_db)) -> dict[str, Any]:
    settings = get_or_init_admin_settings(db)
    owner_email = resolve_configured_owner_email()
    env_passcode_set = bool((os.environ.get("ADMIN_PASSCODE") or "").strip())
    claimed = bool(settings.passcode_hash)
    owner_phone = _resolve_configured_owner_phone(settings)
    totp_secret, totp_enabled, totp_decrypt_failed = _resolve_owner_totp_state(settings)
    strict_mode = is_admin_strict_mode()
    active_team_count = (
        db.scalar(
            select(func.count())
            .select_from(AdminTeamMember)
            .where(AdminTeamMember.active.is_(True))
        )
        or 0
    )
    return {
        "owner_hint": mask_email_hint(owner_email) if owner_email else "Not configured",
        "owner_phone_configured": bool(owner_phone),
        "owner_phone_hint": mask_phone_hint(owner_phone) if owner_phone else None,
        "requires_second_factor": True,
        "owner_totp_configured": bool(totp_secret or totp_enabled),
        "owner_totp_required": bool(totp_secret or totp_enabled or strict_mode),
        "owner_totp_decrypt_error": bool(totp_decrypt_failed),
        "admin_strict_mode": strict_mode,
        "firebase_google_enabled": True,
        "passcode_configured": env_passcode_set or (not strict_mode and claimed),
        "can_claim_first_run_passcode": (not strict_mode) and (not env_passcode_set) and (not claimed),
        "team_members_count": int(active_team_count),
        "token_lifetime_hours": ADMIN_JWT_EXPIRE_SECONDS // 3600,
    }


@router.post("/firebase-login")
async def admin_firebase_login(
    request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Second-factor verified Google/Firebase Sign-In + Vault Passcode."""
    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    body = await read_json_body(request)
    ip = client_ip(request)

    id_token = str(body.get("id_token") or "").strip()
    phone = normalize_admin_phone(str(body.get("owner_phone") or ""))
    passcode = str(body.get("passcode") or "")
    if not id_token or not phone or not passcode:
        raise HTTPException(
            status_code=403,
            detail="Admin Panel access requires verified Google Sign-In, Admin Phone Number, and Admin Password.",
        )

    verified = verify_firebase_id_token_via_rest(id_token)
    if not verified.get("ok") or not verified.get("email"):
        raise HTTPException(
            status_code=403, detail=str(verified.get("error") or "Unauthorized admin account.")
        )
    if verified.get("email_verified") is not True:
        raise HTTPException(
            status_code=403,
            detail="Email verification is strictly required for Google/Firebase admin sign-in.",
        )

    email = str(verified["email"]).strip().lower()
    _check_admin_lockout(db, email)

    owner_email = resolve_configured_owner_email()
    settings = get_or_init_admin_settings(db)

    strict_mode = is_admin_strict_mode()
    if owner_email and hmac.compare_digest(email.encode("utf-8"), owner_email.encode("utf-8")):
        pass_check = _verify_owner_passcode(settings, passcode)
        configured_phone = _resolve_configured_owner_phone(settings)
        phone_ok = bool(configured_phone) and hmac.compare_digest(
            phone.encode("utf-8"), configured_phone.encode("utf-8")
        )
        if not pass_check["ok"] or (configured_phone and not phone_ok):
            _record_admin_login_failure(db, email, ip)
            raise HTTPException(
                status_code=403, detail="Invalid Admin Email, Phone Number, or Password."
            )
        if not configured_phone:
            if strict_mode:
                _record_admin_login_failure(db, email, ip)
                raise HTTPException(
                    status_code=403,
                    detail="Owner Admin Phone Number is not configured. Set ADMIN_OWNER_PHONE in environment variables.",
                )
            settings.owner_phone = phone
            db.commit()
        _clear_admin_login_lockout(db, email)
        log_admin_audit(db, owner_email, "owner", "admin_login", ip_address=ip, details="firebase_google_2fa")
        db.commit()
        token = _create_admin_token(
            owner_email,
            "owner",
            token_version=int(getattr(settings, "owner_token_version", 1) or 1),
        )
        return {
            "admin_token": token,
            "owner_email": owner_email,
            "admin_role": "owner",
            "permissions": ["*"],
            "auth_mode": "google_firebase_2fa_verified",
        }

    member = db.scalar(
        select(AdminTeamMember).where(
            func.lower(AdminTeamMember.email) == email, AdminTeamMember.active.is_(True)
        )
    )
    if (
        not member
        or not member.phone
        or normalize_admin_phone(member.phone) != phone
        or not member.passcode_hash
        or not verify_password(passcode, member.passcode_hash)
    ):
        _record_admin_login_failure(db, email, ip)
        raise HTTPException(
            status_code=403, detail="Invalid Admin Team Email, Phone Number, or Password."
        )

    _clear_admin_login_lockout(db, email)
    identity = resolve_admin_identity(db, email)
    admin_role = identity["role"] if identity else normalize_admin_role(member.role)
    member_sv = int(getattr(member, "token_version", 1) or 1)
    log_admin_audit(db, email, admin_role, "admin_login", ip_address=ip, details="team_firebase_2fa")
    db.commit()
    token = _create_admin_token(email, admin_role, token_version=member_sv)
    return {
        "admin_token": token,
        "owner_email": email,
        "admin_role": admin_role,
        "permissions": _parse_member_permissions(getattr(member, "permissions_json", None)),
        "auth_mode": "google_firebase_2fa_verified",
    }


@router.post("/claim-passcode")
async def admin_claim_passcode(
    request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Removed in production. In local dev only, allows setting an initial local passcode."""
    if is_admin_strict_mode():
        raise HTTPException(
            status_code=404,
            detail="First-run passcode claim is permanently disabled in production. Set ADMIN_PASSCODE and ADMIN_OWNER_EMAIL in environment variables.",
        )

    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    settings = get_or_init_admin_settings(db)
    env_pass = (os.environ.get("ADMIN_PASSCODE") or "").strip()
    if env_pass or settings.passcode_hash:
        raise HTTPException(
            status_code=409,
            detail="Owner Vault credentials are already configured.",
        )

    body = await read_json_body(request)
    email = str(body.get("owner_email") or "").strip().lower()
    phone = normalize_admin_phone(str(body.get("owner_phone") or ""))
    passcode = str(body.get("passcode") or "")
    owner_email = resolve_configured_owner_email()

    if not owner_email or email != owner_email:
        raise HTTPException(
            status_code=403, detail="Admin email does not match the authorized application owner."
        )
    if not phone:
        raise HTTPException(status_code=400, detail="Enter a valid 10-digit Admin Phone Number.")
    if len(passcode) < 12 or not re.search(r"[A-Za-z]", passcode) or not re.search(r"\d", passcode):
        raise HTTPException(
            status_code=400,
            detail="Admin Password must be at least 12 characters with letters and numbers.",
        )

    settings.owner_email = owner_email
    settings.owner_phone = phone
    settings.passcode_hash = hash_password(passcode)
    settings.claimed_at = datetime.now(timezone.utc)
    db.commit()

    token = _create_admin_token(
        owner_email,
        "owner",
        token_version=int(getattr(settings, "owner_token_version", 1) or 1),
    )
    return {
        "admin_token": token,
        "owner_email": owner_email,
        "admin_role": "owner",
        "auth_mode": "dev_local_claimed",
        "message": "Local development admin passcode saved.",
    }


@router.post("/passcode-login")
async def admin_passcode_login(
    request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    body = await read_json_body(request)
    ip = client_ip(request)

    email = str(body.get("owner_email") or "").strip().lower()
    phone = normalize_admin_phone(str(body.get("owner_phone") or ""))
    passcode = str(body.get("passcode") or "")
    totp_code = str(body.get("totp_code") or "").strip()

    if not email or not phone or not passcode:
        raise HTTPException(
            status_code=403,
            detail="Enter your authorized Admin Email, 10-digit Admin Phone Number, and Password.",
        )

    _check_admin_lockout(db, email)

    owner_email = resolve_configured_owner_email()
    settings = get_or_init_admin_settings(db)

    strict_mode = is_admin_strict_mode()
    if owner_email and hmac.compare_digest(email.encode("utf-8"), owner_email.encode("utf-8")):
        pass_check = _verify_owner_passcode(settings, passcode)
        if pass_check.get("notConfigured"):
            raise HTTPException(
                status_code=400,
                detail="Admin Vault is not configured. Set ADMIN_PASSCODE in your environment variables.",
            )
        if not pass_check["ok"]:
            _record_admin_login_failure(db, email, ip)
            raise HTTPException(
                status_code=403, detail="Invalid Admin Email, Phone Number, or Password."
            )

        configured_phone = _resolve_configured_owner_phone(settings)
        if configured_phone:
            if not hmac.compare_digest(phone.encode("utf-8"), configured_phone.encode("utf-8")):
                _record_admin_login_failure(db, email, ip)
                raise HTTPException(
                    status_code=403, detail="Invalid Admin Email, Phone Number, or Password."
                )
        elif strict_mode:
            _record_admin_login_failure(db, email, ip)
            raise HTTPException(
                status_code=403,
                detail="Owner Admin Phone Number is not configured. Set ADMIN_OWNER_PHONE in environment variables.",
            )
        else:
            settings.owner_phone = phone
            db.commit()

        # Real second factor (TOTP) required for owner password login in production / Vercel
        # (or whenever TOTP is enabled in any environment). Always fails closed on decrypt error.
        totp_secret, _totp_enabled, totp_decrypt_failed = _resolve_owner_totp_state(settings)
        if totp_decrypt_failed:
            _record_admin_login_failure(db, email, ip)
            raise HTTPException(
                status_code=403,
                detail=(
                    "Owner 2FA is enabled, but the stored Authenticator secret cannot be decrypted. "
                    "Restore the original ENCRYPTION_KEY or set ADMIN_OWNER_TOTP_SECRET in environment variables."
                ),
            )
        if totp_secret:
            if not totp_code or not re.fullmatch(r"\d{6}", totp_code) or not verify_totp_code(totp_secret, totp_code):
                _record_admin_login_failure(db, email, ip)
                raise HTTPException(
                    status_code=403,
                    detail="Invalid or missing 6-digit Authenticator (TOTP) code.",
                )
        elif strict_mode:
            _record_admin_login_failure(db, email, ip)
            raise HTTPException(
                status_code=403,
                detail=(
                    "Owner password login strictly requires a 6-digit Authenticator (2FA) code. "
                    "Set ADMIN_OWNER_TOTP_SECRET in environment variables and enter your 6-digit code, "
                    "or sign in with verified Google Sign-In (/firebase-login)."
                ),
            )

        _clear_admin_login_lockout(db, email)
        log_admin_audit(
            db,
            owner_email,
            "owner",
            "admin_login",
            ip_address=ip,
            details="totp_2fa" if totp_secret else "dev_passcode",
        )
        db.commit()
        token = _create_admin_token(
            owner_email,
            "owner",
            token_version=int(getattr(settings, "owner_token_version", 1) or 1),
        )
        return {
            "admin_token": token,
            "owner_email": owner_email,
            "admin_role": "owner",
            "permissions": ["*"],
            "auth_mode": "owner_totp_2fa_verified" if totp_secret else "dev_passcode_verified",
            "message": "Admin Panel unlocked (2-hour session).",
        }

    member = db.scalar(
        select(AdminTeamMember).where(
            func.lower(AdminTeamMember.email) == email, AdminTeamMember.active.is_(True)
        )
    )
    member_phone_norm = normalize_admin_phone(member.phone) if (member and member.phone) else ""
    if (
        not member
        or not member_phone_norm
        or not hmac.compare_digest(phone.encode("utf-8"), member_phone_norm.encode("utf-8"))
        or not member.passcode_hash
        or not verify_password(passcode, member.passcode_hash)
    ):
        _record_admin_login_failure(db, email, ip)
        raise HTTPException(
            status_code=403,
            detail="Access denied. Invalid Admin Email, Phone Number, or Password.",
        )

    _clear_admin_login_lockout(db, email)
    admin_role = normalize_admin_role(member.role)
    if admin_role == "owner":
        admin_role = "admin"
    member_sv = int(getattr(member, "token_version", 1) or 1)
    log_admin_audit(db, member.email.lower(), admin_role, "admin_login", ip_address=ip, details="team_passcode")
    db.commit()
    token = _create_admin_token(member.email.lower(), admin_role, token_version=member_sv)
    return {
        "admin_token": token,
        "owner_email": member.email.lower(),
        "admin_role": admin_role,
        "permissions": _parse_member_permissions(getattr(member, "permissions_json", None)),
        "auth_mode": "team_verified",
    }


# ---------------------------------------------------------------------------
# Owner 2FA (TOTP) Setup & Audit Logs (Owner-Only)
# ---------------------------------------------------------------------------


@router.post("/2fa/setup")
async def admin_2fa_setup(
    request: Request,
    admin: dict[str, Any] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    _verify_owner_reauth(db, admin, body, client_ip(request))
    secret = generate_totp_secret()
    uri = build_totp_uri(secret, admin["email"], "PocketShift Admin")
    settings = get_or_init_admin_settings(db)
    settings.owner_totp_secret_enc = encrypt_sensitive_value(secret)
    settings.owner_totp_enabled = False
    log_admin_audit(db, admin["email"], "owner", "setup_owner_totp_initiated", ip_address=client_ip(request))
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": uri,
        "qr_data_url": make_qr_data_url(uri, "#0F172A"),
        "message": "Scan this QR code in Google Authenticator / Authy, then confirm with a 6-digit code.",
    }


@router.post("/2fa/enable")
async def admin_2fa_enable(
    request: Request,
    admin: dict[str, Any] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(admin_login_rate_limiter, request, "2FA verification")
    body = await read_json_body(request)
    code = str(body.get("totp_code") or "").strip()
    settings = get_or_init_admin_settings(db)
    if bool(settings.owner_totp_enabled):
        _verify_owner_reauth(db, admin, body, client_ip(request))
    secret = decrypt_sensitive_value(settings.owner_totp_secret_enc) if settings.owner_totp_secret_enc else None
    if not secret:
        raise HTTPException(status_code=400, detail="Run 2FA setup first to generate a secret.")
    if not verify_totp_code(secret, code):
        raise HTTPException(status_code=400, detail="Invalid 6-digit Authenticator code. Please try again.")
    settings.owner_totp_enabled = True
    # Rotate owner token_version so any older sessions must re-authenticate with 2FA.
    settings.owner_token_version = int(getattr(settings, "owner_token_version", 1) or 1) + 1
    log_admin_audit(db, admin["email"], "owner", "enable_owner_totp", ip_address=client_ip(request))
    db.commit()
    fresh_token = _create_admin_token(admin["email"], "owner", token_version=settings.owner_token_version)
    return {
        "enabled": True,
        "admin_token": fresh_token,
        "message": "Owner Authenticator (TOTP) 2FA is now enabled! Other older owner sessions were revoked.",
    }


def _format_audit_details(raw_json: str | None) -> str:
    if not raw_json:
        return ""
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, dict):
            if "summary" in parsed and len(parsed) == 1:
                return str(parsed["summary"])
            return ", ".join(f"{k}={v}" for k, v in parsed.items() if v not in (None, ""))
        return str(parsed)
    except Exception:
        return str(raw_json)


@router.get("/audit-logs")
def admin_audit_logs(
    _admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(select(AdminAuditLog).order_by(desc(AdminAuditLog.id)).limit(150)).all()
    return {
        "logs": [
            {
                "id": r.id,
                "actor_email": r.actor_email,
                "admin_email": r.actor_email,
                "actor_role": r.actor_role,
                "admin_role": r.actor_role,
                "action": r.action,
                "target_user_id": r.target_user_id,
                "target_label": r.target_label,
                "ip_address": r.ip_address,
                "details": _format_audit_details(r.details_json),
                "created_at": format_date_time(r.created_at),
            }
            for r in rows
        ]
    }


# ---------------------------------------------------------------------------
# Manual Payment Review Queue (Admin Approval for UTR Payments)
# ---------------------------------------------------------------------------


@router.get("/payments/pending")
def admin_list_pending_payments(
    admin: dict[str, Any] = Depends(require_admin_permission("payments:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    orders = db.scalars(
        select(PaymentOrder)
        .where(PaymentOrder.status == "pending_review")
        .order_by(desc(PaymentOrder.created_at))
    ).all()
    can_read_pii = admin_has_perm(admin, "customers:read_pii")
    items = [_serialize_pending_payment(o, db.get(User, o.user_id)) for o in orders]
    if not can_read_pii:
        for pp in items:
            pp["phone"] = mask_phone_hint(pp.get("phone") or "") if pp.get("phone") else ""
            pp["user_phone"] = pp["phone"]
            pp["sender_upi_id"] = "Masked" if pp.get("sender_upi_id") else ""
    return {"pending_payments": items, "orders": items}


@router.post("/payments/{order_id}/approve")
async def admin_approve_payment(
    order_id: str,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("payments:approve")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = db.scalars(
        select(PaymentOrder).where(PaymentOrder.order_id == order_id).with_for_update()
    ).first()
    if not order:
        raise HTTPException(status_code=404, detail="Payment order not found.")
    if order.status != "pending_review":
        raise HTTPException(
            status_code=409,
            detail=f"Order cannot be approved because its status is '{order.status}'.",
        )

    user = db.scalars(select(User).where(User.id == order.user_id).with_for_update()).first()
    if not user:
        raise HTTPException(status_code=404, detail="User for this payment order was not found.")

    body = await read_json_body(request)
    admin_note = str(body.get("note") or "").strip()[:300]

    upi_app = "UPI"
    sender_upi_id = ""
    enable_autopay = False
    if order.review_note:
        try:
            meta = json.loads(order.review_note)
            if isinstance(meta, dict):
                upi_app = str(meta.get("upi_app") or "UPI")
                sender_upi_id = str(meta.get("sender_upi_id") or "")
                enable_autopay = bool(meta.get("enable_autopay"))
        except Exception:
            pass

    order.reviewed_by = admin["email"]
    order.reviewed_at = datetime.now(timezone.utc)
    order.review_note = admin_note or "Approved by Admin after bank UTR verification."

    msg = _settle_order_for_user(
        db=db,
        user=user,
        order=order,
        utr_or_payment_ref=order.utr_number or order.order_id,
        upi_app=upi_app,
        sender_upi_id=sender_upi_id,
        enable_autopay=enable_autopay,
        commit_tx=False,
    )
    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "approve_payment",
        target_user_id=user.id,
        target_label=f"{user.name} ({order.order_id})",
        ip_address=client_ip(request),
        details=f"UTR={order.utr_number or ''} amount={order.amount}",
    )
    db.commit()
    db.refresh(user)

    return {
        "status": "approved",
        "order_id": order.order_id,
        "message": f"Payment approved for {user.name}! {msg}",
        "user": serialize_user(user),
    }


@router.post("/payments/{order_id}/reject")
async def admin_reject_payment(
    order_id: str,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("payments:reject")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = db.scalars(
        select(PaymentOrder).where(PaymentOrder.order_id == order_id).with_for_update()
    ).first()
    if not order:
        raise HTTPException(status_code=404, detail="Payment order not found.")
    if order.status != "pending_review":
        raise HTTPException(
            status_code=409,
            detail=f"Order cannot be rejected because its status is '{order.status}'.",
        )

    body = await read_json_body(request)
    reason = str(body.get("note") or body.get("reason") or "UTR not matched in bank statement.").strip()[:300]

    order.status = "rejected"
    order.reviewed_by = admin["email"]
    order.reviewed_at = datetime.now(timezone.utc)
    order.review_note = reason

    user = db.get(User, order.user_id)
    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "reject_payment",
        target_user_id=order.user_id,
        target_label=f"{user.name if user else order.user_id} ({order.order_id})",
        ip_address=client_ip(request),
        details=f"UTR={order.utr_number or ''} reason={reason}",
    )
    db.commit()

    return {
        "status": "rejected",
        "order_id": order.order_id,
        "message": f"Payment order {order.order_id} rejected ({reason}).",
    }


@router.post("/payments/{order_id}/refund")
async def admin_refund_payment(
    order_id: str,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("payments:refund")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Record a manually verified duplicate-charge refund in the audit trail (bank refund executed externally)."""
    order = db.scalars(
        select(PaymentOrder).where(PaymentOrder.order_id == order_id).with_for_update()
    ).first()
    if not order:
        raise HTTPException(status_code=404, detail="Payment order not found.")
    if order.status not in ("paid", "pending_review"):
        raise HTTPException(
            status_code=409,
            detail=f"Order cannot be marked refunded because its status is '{order.status}'.",
        )
    body = await read_json_body(request)
    reason = str(body.get("reason") or body.get("note") or "Manual refund issued after bank verification.").strip()[:300]
    order.status = "refunded"
    order.reviewed_by = admin["email"]
    order.reviewed_at = datetime.now(timezone.utc)
    order.review_note = reason
    user = db.get(User, order.user_id)
    if user:
        record_transaction(
            db,
            user.id,
            "credit",
            f"Admin Refund Logged ({order.order_id}): {reason[:120]}",
            float(order.amount or 0.0),
            user.bank_upi_id or user.upi_id or "bank-refund",
            order.order_id,
            order.utr_number,
            status="REFUNDED",
        )
    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "refund_payment",
        target_user_id=order.user_id,
        target_label=f"{user.name if user else order.user_id} ({order.order_id})",
        ip_address=client_ip(request),
        details=f"amount={order.amount} reason={reason}",
    )
    db.commit()
    return {
        "status": "refunded",
        "order_id": order.order_id,
        "message": f"Order {order.order_id} marked refunded in ledger. Ensure bank/UPI refund transfer is executed separately.",
    }


@router.post("/shifts/{shift_id}/close")
async def admin_close_shift(
    shift_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("shifts:manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Close/remove a fake, misleading, or unsafe job listing with audit logging."""
    shift = db.get(Shift, shift_id)
    if not shift:
        raise HTTPException(status_code=404, detail="Shift listing not found.")
    body = await read_json_body(request)
    reason = str(body.get("reason") or "Closed by Admin moderation.").strip()[:300]
    shift.status = "expired"
    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "close_shift",
        target_user_id=shift.merchant_id,
        target_label=f"Shift #{shift.id}: {shift.title[:80]}",
        ip_address=client_ip(request),
        details=reason,
    )
    db.commit()
    return {"status": "expired", "shift_id": shift.id, "message": f'Shift "{shift.title}" closed by Admin.'}


# ---------------------------------------------------------------------------
# Safety & Wage-Not-Received Moderation + User Suspend
# ---------------------------------------------------------------------------


@router.get("/safety-reports")
def admin_list_safety_reports(
    admin: dict[str, Any] = Depends(require_admin_permission("safety:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    can_read_pii = admin_has_perm(admin, "customers:read_pii")
    rows = db.scalars(select(SafetyReport).order_by(desc(SafetyReport.id)).limit(150)).all()
    items = []
    for sr in rows:
        rep = db.get(User, sr.reporter_user_id)
        tgt = db.get(User, sr.target_user_id)
        sh = db.get(Shift, sr.shift_id) if sr.shift_id else None
        items.append(
            {
                "id": sr.id,
                "category": sr.category,
                "reporter_user_id": sr.reporter_user_id,
                "reporter_name": rep.name if rep else f"User #{sr.reporter_user_id}",
                "reporter_phone": (rep.phone if can_read_pii else mask_phone_hint(rep.phone)) if (rep and rep.phone) else "",
                "target_user_id": sr.target_user_id,
                "target_name": (tgt.business_name or tgt.name) if tgt else f"User #{sr.target_user_id}",
                "target_phone": (tgt.phone if can_read_pii else mask_phone_hint(tgt.phone)) if (tgt and tgt.phone) else "",
                "target_role": tgt.role if tgt else "unknown",
                "target_suspended": bool(tgt and tgt.account_suspended),
                "shift_id": sr.shift_id,
                "shift_title": sh.title if sh else None,
                "description": sr.description,
                "status": sr.status,
                "reviewed_by": sr.reviewed_by,
                "admin_note": sr.admin_note,
                "created_at": format_date_time(sr.created_at),
            }
        )
    return {"safety_reports": items, "reports": items}


@router.post("/safety-reports/{report_id}/resolve")
async def admin_resolve_safety_report(
    report_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("safety:resolve")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    sr = db.get(SafetyReport, report_id)
    if not sr:
        raise HTTPException(status_code=404, detail="Safety report not found.")
    body = await read_json_body(request)
    status_val = str(body.get("status") or "resolved").strip().lower()
    if status_val not in ("resolved", "dismissed", "open"):
        raise HTTPException(status_code=400, detail="Status must be resolved, dismissed, or open.")
    note = str(body.get("admin_note") or body.get("note") or "").strip()[:500]

    sr.status = status_val
    sr.reviewed_by = admin["email"]
    sr.admin_note = note or sr.admin_note
    sr.resolved_at = datetime.now(timezone.utc) if status_val != "open" else None

    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "resolve_safety_report",
        target_user_id=sr.target_user_id,
        target_label=f"Report #{sr.id} ({sr.category})",
        ip_address=client_ip(request),
        details=f"status={status_val} note={note}",
    )
    db.commit()
    return {"message": f"Safety report #{sr.id} marked as {status_val}."}


@router.post("/users/{user_id}/suspend")
async def admin_suspend_user(
    user_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("customers:suspend")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User account not found.")
    body = await read_json_body(request)
    suspended = bool(body.get("suspended", True))
    reason = str(body.get("reason") or "").strip()[:300]

    user.account_suspended = suspended
    if suspended:
        user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
        user.suspension_public_notice = reason or "Account suspended by PocketShift Admin for safety review."
        if user.role == "shopkeeper":
            open_shifts = db.scalars(
                select(Shift).where(Shift.merchant_id == user.id, Shift.status == "open")
            ).all()
            for s in open_shifts:
                s.status = "expired"
    else:
        user.permanently_banned = False
        user.vacancy_suspended_until = None
        user.suspension_public_notice = None

    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "suspend_user" if suspended else "unsuspend_user",
        target_user_id=user.id,
        target_label=user.business_name or user.name,
        ip_address=client_ip(request),
        details=reason or ("Suspended" if suspended else "Reactivated"),
    )
    db.commit()
    db.refresh(user)
    return {
        "message": (
            f"Suspended account for {user.business_name or user.name}."
            if suspended
            else f"Reactivated account for {user.business_name or user.name}."
        ),
        "user": serialize_user(user),
    }


# ---------------------------------------------------------------------------
# Authenticated Admin Overview, Impersonation (Owner-Only + Audit Logged), Team, KYC
# ---------------------------------------------------------------------------


@router.get("/overview")
def admin_overview(
    from_date: str | None = Query(default=None, alias="from"),
    to_date: str | None = Query(default=None, alias="to"),
    admin: dict[str, Any] = Depends(require_admin_permission("dashboard:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    payload = _build_admin_overview_payload(db, from_date, to_date, admin=admin)
    return {
        "admin_email": admin["email"],
        "admin_role": admin["role"],
        "admin_permissions": admin.get("extra_permissions") or [],
        **payload,
    }


def _verify_owner_reauth(
    db: Session,
    admin: dict[str, str],
    body: dict[str, Any],
    ip: str,
) -> None:
    """Require Primary Owner password re-authentication (plus TOTP if enabled) before sensitive support sessions."""
    admin_password = str(body.get("admin_password") or body.get("passcode") or "")
    totp_code = str(body.get("totp_code") or "").strip()
    if not admin_password:
        raise HTTPException(
            status_code=403,
            detail="Administrator password re-authentication is required before entering a customer account.",
        )
    _check_admin_lockout(db, admin["email"])
    settings = get_or_init_admin_settings(db)
    pass_check = _verify_owner_passcode(settings, admin_password)
    if not pass_check.get("ok"):
        _record_admin_login_failure(db, admin["email"], ip)
        raise HTTPException(status_code=403, detail="Invalid administrator password. Support session denied.")
    totp_secret, _totp_enabled, totp_decrypt_failed = _resolve_owner_totp_state(settings)
    if totp_decrypt_failed:
        _record_admin_login_failure(db, admin["email"], ip)
        raise HTTPException(
            status_code=403,
            detail="Owner 2FA secret cannot be decrypted. Restore ENCRYPTION_KEY or set ADMIN_OWNER_TOTP_SECRET.",
        )
    if totp_secret:
        if not verify_totp_code(totp_secret, totp_code):
            _record_admin_login_failure(db, admin["email"], ip)
            raise HTTPException(
                status_code=403,
                detail="Valid 6-digit authenticator (2FA) code is required to start a support session.",
            )
    _clear_admin_login_lockout(db, admin["email"])


def _start_read_only_support_session(
    request: Request,
    admin: dict[str, str],
    body: dict[str, Any],
    db: Session,
) -> Any:
    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    ip = client_ip(request)
    _verify_owner_reauth(db, admin, body, ip)

    role_raw = str(body.get("role") or "any").strip().lower()
    role_filter: str | None = (
        "student"
        if role_raw == "student"
        else ("shopkeeper" if role_raw in ("shopkeeper", "merchant") else None)
    )

    target_user: User | None = None
    raw_uid = body.get("user_id")
    if raw_uid is not None and str(raw_uid).strip() != "":
        try:
            uid = int(str(raw_uid))
        except (TypeError, ValueError):
            uid = -1
        found = db.get(User, uid) if uid >= 0 else None
        if found and found.deleted_at is None and (not role_filter or found.role == role_filter):
            target_user = found
        if not target_user:
            raise HTTPException(
                status_code=404, detail="Requested Student or Merchant account was not found."
            )
    else:
        query = str(body.get("query") or "").strip()
        if not query or len(query) < 2:
            raise HTTPException(
                status_code=400,
                detail="Enter a Student Name or Merchant Shop Name (at least 2 characters).",
            )

        q_lower = query.lower()
        stmt = select(User).where(User.deleted_at.is_(None))
        if role_filter:
            stmt = stmt.where(User.role == role_filter)
        candidates = db.scalars(stmt).all()

        exact_matches = [
            u
            for u in candidates
            if str(u.name or "").strip().lower() == q_lower
            or (u.business_name and str(u.business_name).strip().lower() == q_lower)
        ]
        matches = exact_matches or [
            u
            for u in candidates
            if q_lower in str(u.name or "").strip().lower()
            or (u.business_name and q_lower in str(u.business_name).strip().lower())
        ]

        if not matches:
            role_txt = (
                "Merchant"
                if role_filter == "shopkeeper"
                else ("Student" if role_filter == "student" else "Student or Merchant")
            )
            raise HTTPException(
                status_code=404, detail=f'No {role_txt} found matching "{query}".'
            )

        if len(matches) > 1:
            return JSONResponse(
                status_code=409,
                content={
                    "detail": f'Found {len(matches)} accounts matching "{query}". Pick the exact account below.',
                    "matches": [
                        {
                            "id": u.id,
                            "role": u.role,
                            "name": u.name,
                            "business_name": u.business_name,
                            "phone": u.phone,
                            "location": u.location,
                        }
                        for u in matches[:12]
                    ],
                },
            )

        target_user = matches[0]

    reason = str(body.get("reason") or "Authorized support troubleshooting").strip()[:300]
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(seconds=SUPPORT_SESSION_TTL_SECONDS)
    session_id = f"sup_{secrets.token_hex(16)}"

    sess = AdminSupportSession(
        id=session_id,
        target_user_id=target_user.id,
        target_role=target_user.role,
        admin_email=admin["email"],
        admin_role=admin["role"],
        reason=reason,
        read_only=True,
        started_at=now_dt,
        expires_at=exp_dt,
        is_active=True,
        ip_address=ip[:80],
    )
    db.add(sess)

    handoff_code = create_persistent_handoff_token(
        db=db,
        user_id=target_user.id,
        role=target_user.role,
        admin_email=admin["email"],
        admin_role=admin["role"],
        ttl_seconds=60,
        support_session_id=session_id,
        read_only=True,
        created_ip=ip,
    )
    portal_path = "/shopkeeper/" if target_user.role == "shopkeeper" else "/student/"
    display_label = (
        (target_user.business_name or target_user.name)
        if target_user.role == "shopkeeper"
        else target_user.name
    )

    log_admin_audit(
        db=db,
        actor_email=admin["email"],
        actor_role=admin["role"],
        action="support_session_start",
        target_user_id=target_user.id,
        target_label=f"{target_user.role}:{display_label}",
        ip_address=ip,
        details={"session_id": session_id, "read_only": True, "reason": reason, "expires_at": to_iso_z(exp_dt)},
    )
    db.commit()

    return {
        "message": (
            f"Read-only support session started for "
            f"{'Merchant' if target_user.role == 'shopkeeper' else 'Student'} "
            f'"{display_label}" (expires in 20 min, audited).'
        ),
        "handoff_code": handoff_code,
        "portal_url": f"{portal_path}?support_code={quote(handoff_code, safe='')}",
        "role": target_user.role,
        "read_only": True,
        "support_session": {
            "id": session_id,
            "target_user_id": target_user.id,
            "target_role": target_user.role,
            "target_name": display_label,
            "admin_email": admin["email"],
            "reason": reason,
            "read_only": True,
            "started_at": to_iso_z(now_dt),
            "expires_at": to_iso_z(exp_dt),
        },
        "user": serialize_user(target_user),
    }


@router.post("/support-sessions/start")
async def admin_start_support_session(
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> Any:
    """Start a temporary, read-only, re-authenticated, audited 'View as Customer' support session."""
    body = await read_json_body(request)
    return _start_read_only_support_session(request, admin, body, db)


@router.get("/support-sessions")
def admin_list_support_sessions(
    _admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(
        select(AdminSupportSession).order_by(desc(AdminSupportSession.started_at)).limit(50)
    ).all()
    items = []
    for s in rows:
        u = db.get(User, s.target_user_id)
        items.append(
            {
                "id": s.id,
                "target_user_id": s.target_user_id,
                "target_name": (u.business_name or u.name) if u else f"User #{s.target_user_id}",
                "target_role": s.target_role,
                "admin_email": s.admin_email,
                "reason": s.reason,
                "read_only": bool(s.read_only),
                "is_active": bool(s.is_active),
                "started_at": format_date_time(s.started_at),
                "expires_at": format_date_time(s.expires_at),
                "ended_at": format_date_time(s.ended_at) if s.ended_at else None,
                "ip_address": s.ip_address,
            }
        )
    return {"sessions": items}


@router.post("/impersonate")
async def admin_impersonate(
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> Any:
    """Legacy route hardened to require re-authentication and launch a read-only support session."""
    body = await read_json_body(request)
    return _start_read_only_support_session(request, admin, body, db)


@router.get("/customers")
def admin_list_customers(
    q: str = Query(default=""),
    role: str = Query(default="all"),
    kyc_status: str = Query(default="all"),
    verified: str = Query(default="all"),
    suspended: str = Query(default="all"),
    admin: dict[str, Any] = Depends(require_admin_permission("customers:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Filterable Customer Management directory with last_login_at and KYC status."""
    can_read_pii = admin_has_perm(admin, "customers:read_pii")
    stmt = select(User).where(User.deleted_at.is_(None)).order_by(desc(User.id))
    role_clean = role.strip().lower()
    if role_clean in ("student", "shopkeeper"):
        stmt = stmt.where(User.role == role_clean)
    kyc_clean = kyc_status.strip().lower()
    if kyc_clean in ("pending", "verified", "rejected", "resubmission_requested", "not_submitted"):
        stmt = stmt.where(User.kyc_status == kyc_clean)
    if verified.strip().lower() in ("true", "1", "yes"):
        stmt = stmt.where(User.kyc_verified.is_(True), User.kyc_status == "verified")
    if suspended.strip().lower() in ("true", "1", "yes"):
        stmt = stmt.where(User.account_suspended.is_(True))
    elif suspended.strip().lower() in ("false", "0", "no"):
        stmt = stmt.where(User.account_suspended.is_(False))

    rows = db.scalars(stmt).all()
    q_low = q.strip().lower()
    items = []
    for u in rows:
        if q_low and not (
            q_low in str(u.id)
            or q_low in str(u.name or "").lower()
            or q_low in str(u.business_name or "").lower()
            or (can_read_pii and q_low in str(u.email or "").lower())
            or (can_read_pii and q_low in str(u.phone or "").lower())
            or q_low in str(u.location or "").lower()
        ):
            continue
        sub = evaluate_subscription(
            u.role, u.subscription_started_at, u.subscription_expires_at, u.subscription_plan
        )
        items.append(
            {
                "id": u.id,
                "role": u.role,
                "name": u.name,
                "business_name": u.business_name,
                "email": u.email if can_read_pii else (mask_email_hint(u.email) if u.email else None),
                "phone": u.phone if can_read_pii else (mask_phone_hint(u.phone) if u.phone else ""),
                "location": u.location,
                "kyc_status": u.kyc_status,
                "kyc_verified": bool(u.kyc_verified and u.kyc_status == "verified"),
                "account_suspended": bool(u.account_suspended),
                "permanently_banned": bool(u.permanently_banned),
                "wallet_balance": round(float(u.wallet_balance or 0.0), 2),
                "subscription_status": sub["subscription_status"],
                "subscription_waived_by_admin": bool(u.subscription_waived_by_admin),
                "created_at": format_date_time(u.created_at),
                "last_login_at": format_date_time(getattr(u, "last_login_at", None))
                if getattr(u, "last_login_at", None)
                else None,
            }
        )
    return {"customers": items, "count": len(items)}


@router.post("/team/add")
async def admin_team_add(
    request: Request,
    admin: dict[str, Any] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    name = str(body.get("name") or "").strip()[:100]
    email = str(body.get("email") or "").strip().lower()[:160]
    phone = normalize_admin_phone(str(body.get("phone") or ""))
    passcode = str(body.get("passcode") or "").strip()
    raw_role = str(body.get("role") or "kyc_reviewer").strip().lower()
    if raw_role == "owner" or raw_role not in VALID_ADMIN_TEAM_ROLES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid admin role. Choose one of: {', '.join(sorted(VALID_ADMIN_TEAM_ROLES))}.",
        )

    raw_perms = body.get("permissions")
    extra_perms: list[str] = []
    if isinstance(raw_perms, list):
        extra_perms = sorted(
            {str(p).strip() for p in raw_perms if str(p).strip() in GRANTABLE_EXTRA_PERMISSIONS}
        )
    if bool(body.get("can_view_kyc_docs")):
        for p in ("kyc:view_docs", "kyc:download_docs"):
            if p not in extra_perms:
                extra_perms.append(p)
        extra_perms.sort()

    if not name or len(name) < 2:
        raise HTTPException(status_code=400, detail="Enter the team member's full name.")
    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="Enter a valid team member email address.")
    if not phone:
        raise HTTPException(
            status_code=400, detail="Enter a valid 10-digit mobile number for the team member."
        )
    if email == resolve_configured_owner_email():
        raise HTTPException(
            status_code=400, detail="Primary owner already has permanent full access."
        )
    if not passcode:
        raise HTTPException(
            status_code=400, detail="Set a team password (min 8 chars with letters & numbers)."
        )
    pwd_valid, pwd_err = validate_password_strength(passcode)
    if not pwd_valid:
        raise HTTPException(status_code=400, detail=pwd_err or "Invalid password.")

    perms_json = json.dumps(extra_perms)
    existing = db.scalar(select(AdminTeamMember).where(func.lower(AdminTeamMember.email) == email))
    if existing:
        existing.name = name
        existing.phone = phone
        existing.role = raw_role
        existing.permissions_json = perms_json
        existing.passcode_hash = hash_password(passcode)
        existing.token_version = int(getattr(existing, "token_version", 1) or 1) + 1
        existing.active = True
        existing.added_by = admin["email"]
        existing.added_at = datetime.now(timezone.utc)
    else:
        db.add(
            AdminTeamMember(
                email=email,
                phone=phone,
                name=name,
                role=raw_role,
                permissions_json=perms_json,
                token_version=1,
                passcode_hash=hash_password(passcode),
                active=True,
                added_by=admin["email"],
            )
        )
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "team_add",
        target_label=email,
        ip_address=client_ip(request),
        details={"role": raw_role, "permissions": extra_perms},
    )
    db.commit()

    all_members = db.scalars(select(AdminTeamMember).order_by(AdminTeamMember.id)).all()
    return {
        "message": f"Authorized {raw_role} access granted to {name} ({email} · {mask_phone_hint(phone)}).",
        "team_members": [_serialize_team_member(m) for m in all_members],
    }


@router.delete("/team/{email:path}")
def admin_team_delete(
    email: str,
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    clean = unquote(str(email or "")).strip().lower()
    member = db.scalar(select(AdminTeamMember).where(func.lower(AdminTeamMember.email) == clean))
    if not member:
        raise HTTPException(status_code=404, detail="Team member not found.")
    db.delete(member)
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "team_remove",
        target_label=clean,
        ip_address=client_ip(request),
    )
    db.commit()
    return {"message": f"Revoked Admin Panel access for {clean}."}


def _resolve_kyc_doc_actor(
    request: Request,
    db: Session,
    user_id: int,
    doc_kind: str,
    sig: str | None,
    download: bool,
) -> dict[str, str]:
    """Authorize private KYC document access via Bearer admin JWT OR short-lived HMAC signed URL.
    Enforces separate kyc:view_docs vs kyc:download_docs permissions (independent of kyc:review)."""
    required_perm = "kyc:download_docs" if download else "kyc:view_docs"
    if sig:
        payload = verify_signed_doc_token(sig, user_id, doc_kind, require_download=download)
        if not payload:
            raise HTTPException(
                status_code=403,
                detail="Signed document link is invalid, expired, or not authorized for this action.",
            )
        adm_email = str(payload.get("adm") or "").strip().lower()
        identity = resolve_admin_identity(db, adm_email)
        if not identity:
            raise HTTPException(status_code=403, detail="Signer is no longer an authorized administrator.")
        if not has_admin_permission(identity["role"], required_perm, identity.get("extra_permissions")):
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: Signer lacks '{required_perm}' permission for KYC identity documents.",
            )
        return {"email": adm_email, "role": identity["role"], "via": "signed_link"}

    auth_hdr = request.headers.get("authorization", "")
    if not auth_hdr.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Admin authentication or valid signed link required.")
    payload = decode_jwt_token(auth_hdr[7:].strip())
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired Admin Panel session.")
    email = str(payload.get("sub") or "").strip().lower()
    identity = resolve_admin_identity(db, email)
    if payload.get("scope") != "owner_admin_vault" or not identity:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: KYC identity documents are restricted to authorized administrators.",
        )
    try:
        token_sv = int(payload.get("sv") if payload.get("sv") is not None else 1)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired Admin Panel session.")
    if token_sv != int(identity.get("token_version", 1) or 1):
        raise HTTPException(status_code=401, detail="Admin session has been revoked. Please sign in again.")
    if not has_admin_permission(identity["role"], required_perm, identity.get("extra_permissions")):
        raise HTTPException(
            status_code=403,
            detail=f"Forbidden: Your admin role ({identity['role']}) lacks '{required_perm}' permission.",
        )
    return {"email": email, "role": identity["role"], "via": "bearer"}


def _serve_audited_kyc_document(
    request: Request,
    db: Session,
    user_id: int,
    doc_kind: str,
    sig: str | None,
    download: bool,
) -> Response:
    actor = _resolve_kyc_doc_actor(request, db, user_id, doc_kind, sig, download)
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=404, detail="User account not found.")

    if doc_kind == "front":
        fname = user.kyc_photo_proof_file
        mime = user.kyc_photo_proof_mime or "image/jpeg"
        not_found = "KYC photo proof not found for this user."
    elif doc_kind == "back":
        fname = getattr(user, "kyc_back_photo_proof_file", None)
        mime = getattr(user, "kyc_back_photo_proof_mime", None) or "image/jpeg"
        not_found = "Back-side KYC photo proof not found for this user."
    else:
        fname = getattr(user, "business_proof_file", None)
        mime = getattr(user, "business_proof_mime", None) or "image/jpeg"
        not_found = "Business proof document not found for this merchant."

    if not fname:
        raise HTTPException(status_code=404, detail=not_found)
    loaded = read_kyc_photo_proof(fname, mime)
    if not loaded:
        raise HTTPException(status_code=404, detail="KYC document file is unavailable.")
    raw_bytes, proof_mime = loaded
    ext = "png" if "png" in (proof_mime or mime) else ("webp" if "webp" in (proof_mime or mime) else "jpg")
    dl_name = f"pocketshift_kyc_u{user.id}_{doc_kind}.{ext}"

    log_admin_audit(
        db,
        actor_email=actor["email"],
        actor_role=actor["role"],
        action="kyc_doc_download" if download else "kyc_doc_view",
        target_user_id=user.id,
        target_label=f"{user.role}:{user.business_name or user.name} ({doc_kind})",
        ip_address=client_ip(request),
        details={"doc_kind": doc_kind, "download": bool(download), "via": actor["via"]},
    )
    db.commit()

    disposition = f'attachment; filename="{dl_name}"' if download else f'inline; filename="{dl_name}"'
    return Response(
        content=raw_bytes,
        media_type=proof_mime or mime,
        headers={
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Disposition": disposition,
        },
    )


def _build_signed_doc_urls(user_id: int, doc_kind: str, admin_email: str) -> dict[str, str]:
    route_map = {
        "front": f"/api/admin/kyc/{user_id}/proof-image",
        "back": f"/api/admin/kyc/{user_id}/back-proof-image",
        "business": f"/api/admin/kyc/{user_id}/business-proof-image",
    }
    base = route_map[doc_kind]
    view_tok = create_signed_doc_token(user_id, doc_kind, admin_email, KYC_SIGNED_LINK_TTL_SECONDS, download=False)
    dl_tok = create_signed_doc_token(user_id, doc_kind, admin_email, KYC_SIGNED_LINK_TTL_SECONDS, download=True)
    return {
        "view_url": f"{base}?sig={quote(view_tok, safe='')}",
        "download_url": f"{base}?download=1&sig={quote(dl_tok, safe='')}",
    }


@router.get("/kyc/records")
def admin_kyc_records(
    q: str = Query(default=""),
    role: str = Query(default="all"),
    status: str = Query(default="all"),
    admin: dict[str, Any] = Depends(require_admin_permission("kyc:read_records")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Search and filter KYC records across students and merchants."""
    can_read_pii = admin_has_perm(admin, "customers:read_pii")
    stmt = select(User).where(User.deleted_at.is_(None))
    role_clean = role.strip().lower()
    if role_clean in ("student", "shopkeeper"):
        stmt = stmt.where(User.role == role_clean)
    status_clean = status.strip().lower()
    if status_clean in ("pending", "verified", "rejected", "resubmission_requested"):
        stmt = stmt.where(User.kyc_status == status_clean)
    rows = db.scalars(stmt).all()
    q_low = q.strip().lower()
    rank = {"pending": 0, "resubmission_requested": 1, "rejected": 2, "verified": 3}
    items = []
    for u in rows:
        if u.kyc_status == "not_submitted" and not u.kyc_selected_doc_type:
            continue
        if q_low and not (
            q_low in str(u.id)
            or q_low in str(u.name or "").lower()
            or q_low in str(u.business_name or "").lower()
            or (can_read_pii and q_low in str(u.phone or "").lower())
            or (can_read_pii and q_low in str(u.email or "").lower())
            or q_low in str(u.kyc_masked_number or "").lower()
        ):
            continue
        kyc_info = _resolve_user_kyc_summary(u)
        raw_dob = getattr(u, "dob", None)
        display_dob = raw_dob if (can_read_pii or not raw_dob) else (f"{raw_dob[:4]}-**-**" if len(raw_dob) >= 4 else "Masked")
        items.append(
            {
                "user_id": u.id,
                "user_name": u.name,
                "business_name": u.business_name,
                "role": u.role,
                "phone": u.phone if can_read_pii else (mask_phone_hint(u.phone) if u.phone else ""),
                "email": u.email if can_read_pii else (mask_email_hint(u.email) if u.email else None),
                "dob": display_dob,
                "location": u.location,
                "doc_type": kyc_info["docType"] or "aadhaar",
                "masked_number": kyc_info["maskedNumber"] or "N/A",
                "has_photo_proof": has_kyc_photo_proof(u.kyc_photo_proof_file),
                "has_back_photo_proof": has_kyc_photo_proof(getattr(u, "kyc_back_photo_proof_file", None)),
                "has_business_proof": has_kyc_photo_proof(getattr(u, "business_proof_file", None)),
                "status": u.kyc_status,
                "submitted_at": to_iso_z(u.kyc_submitted_at),
                "reviewed_by": u.kyc_reviewed_by,
                "review_note": u.kyc_review_note,
                "history_count": len(load_user_kyc_history(u)),
            }
        )
    items.sort(key=lambda r: (rank.get(r["status"], 4), -int(r["user_id"])))
    return {"records": items, "count": len(items)}


@router.get("/kyc/{user_id}/details")
def admin_kyc_details(
    user_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("kyc:read_records")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return complete authorized KYC profile with masked ID by default, short-lived signed doc links (only if kyc:view_docs), and history."""
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=404, detail="User account not found.")

    can_read_pii = admin_has_perm(admin, "customers:read_pii")
    can_view_docs = admin_has_perm(admin, "kyc:view_docs")

    kyc_info = _resolve_user_kyc_summary(user)
    has_front = has_kyc_photo_proof(user.kyc_photo_proof_file)
    has_back = has_kyc_photo_proof(getattr(user, "kyc_back_photo_proof_file", None))
    has_biz = has_kyc_photo_proof(getattr(user, "business_proof_file", None))

    front_links = _build_signed_doc_urls(user.id, "front", admin["email"]) if (has_front and can_view_docs) else None
    back_links = _build_signed_doc_urls(user.id, "back", admin["email"]) if (has_back and can_view_docs) else None
    biz_links = _build_signed_doc_urls(user.id, "business", admin["email"]) if (has_biz and can_view_docs) else None

    history = load_user_kyc_history(user)
    can_reveal = is_encrypted_envelope(user.kyc_original_number_enc)

    log_admin_audit(
        db,
        actor_email=admin["email"],
        actor_role=admin["role"],
        action="kyc_view_details",
        target_user_id=user.id,
        target_label=f"{user.role}:{user.business_name or user.name}",
        ip_address=client_ip(request),
        details={
            "status": user.kyc_status,
            "has_front": has_front,
            "has_back": has_back,
            "has_biz": has_biz,
            "docs_exposed": can_view_docs,
        },
    )
    db.commit()

    return {
        "user_id": user.id,
        "role": user.role,
        "full_name": user.name,
        "business_name": user.business_name,
        "business_reg_type": getattr(user, "business_reg_type", None),
        "business_reg_number": (
            getattr(user, "business_reg_number", None)
            if (can_read_pii or not getattr(user, "business_reg_number", None))
            else (
                f"XXXX{str(getattr(user, 'business_reg_number'))[-4:]}"
                if len(str(getattr(user, "business_reg_number"))) > 4
                else "Masked"
            )
        ),
        "dob": (
            getattr(user, "dob", None)
            if (can_read_pii or not getattr(user, "dob", None))
            else (
                f"{str(getattr(user, 'dob'))[:4]}-**-**"
                if len(str(getattr(user, "dob"))) >= 4
                else "Masked"
            )
        ),
        "email": user.email if can_read_pii else (mask_email_hint(user.email) if user.email else None),
        "phone": user.phone if can_read_pii else (mask_phone_hint(user.phone) if user.phone else ""),
        "address": user.location,
        "doc_type": kyc_info["docType"] or "not_submitted",
        "masked_number": kyc_info["maskedNumber"] or "N/A",
        "can_reveal_full_id": can_reveal and admin_has_perm(admin, "kyc:reveal_id"),
        "can_view_docs": can_view_docs,
        "has_profile_photo": False,
        "has_front_photo": has_front,
        "front_photo": front_links,
        "has_back_photo": has_back,
        "back_photo": back_links,
        "has_business_proof": has_biz,
        "business_proof": biz_links,
        "signed_link_ttl_seconds": KYC_SIGNED_LINK_TTL_SECONDS,
        "status": user.kyc_status,
        "kyc_verified": bool(user.kyc_verified and user.kyc_status == "verified"),
        "provider_ref": user.kyc_provider_ref,
        "submitted_at": to_iso_z(user.kyc_submitted_at),
        "verified_at": to_iso_z(user.kyc_verified_at),
        "reviewed_by": user.kyc_reviewed_by,
        "review_note": user.kyc_review_note,
        "history": list(reversed(history)),
    }


@router.post("/kyc/{user_id}/reveal-id")
async def admin_kyc_reveal_id(
    user_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("kyc:reveal_id")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Audited, re-authenticated reveal of lawfully retained encrypted ID number (owner-only)."""
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=404, detail="User account not found.")
    body = await read_json_body(request)
    _verify_owner_reauth(db, admin, body, client_ip(request))
    reason = str(body.get("reason") or "Compliance verification review").strip()[:240]

    decrypted = decrypt_sensitive_value(user.kyc_original_number_enc) if user.kyc_original_number_enc else None
    log_admin_audit(
        db,
        actor_email=admin["email"],
        actor_role=admin["role"],
        action="kyc_reveal_id",
        target_user_id=user.id,
        target_label=f"{user.role}:{user.business_name or user.name}",
        ip_address=client_ip(request),
        details={"reason": reason, "available": bool(decrypted)},
    )
    db.commit()

    if not decrypted:
        return {
            "available": False,
            "masked_number": user.kyc_masked_number or "N/A",
            "message": "Full ID number is not retained under data-minimization policy; inspect the private ID photo for authorized verification.",
        }
    return {
        "available": True,
        "doc_type": user.kyc_selected_doc_type,
        "full_number": decrypted,
        "masked_number": user.kyc_masked_number,
        "message": "Full ID number revealed and logged to the security audit trail.",
    }


@router.post("/kyc/{user_id}/note")
async def admin_kyc_add_note(
    user_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("kyc:notes")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Add an internal admin review note to a KYC record and its history."""
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=404, detail="User account not found.")
    body = await read_json_body(request)
    note = str(body.get("note") or "").strip()[:300]
    if not note:
        raise HTTPException(status_code=400, detail="Enter an internal review note first.")

    user.kyc_review_note = note
    user.kyc_reviewed_by = admin["email"]
    history = append_user_kyc_history(
        user,
        event="internal_note",
        actor=admin["email"],
        status=user.kyc_status,
        doc_type=user.kyc_selected_doc_type,
        masked_number=user.kyc_masked_number,
        note=note,
    )
    log_admin_audit(
        db,
        actor_email=admin["email"],
        actor_role=admin["role"],
        action="kyc_internal_note",
        target_user_id=user.id,
        target_label=f"{user.role}:{user.business_name or user.name}",
        ip_address=client_ip(request),
        details=note,
    )
    db.commit()
    return {"message": "Internal review note saved.", "history": list(reversed(history))}


@router.get("/kyc/{user_id}/proof-image")
def admin_kyc_proof_image(
    user_id: int,
    request: Request,
    sig: str | None = Query(default=None),
    download: int = Query(default=0),
    db: Session = Depends(get_db),
) -> Response:
    return _serve_audited_kyc_document(request, db, user_id, "front", sig, bool(download))


@router.get("/kyc/{user_id}/back-proof-image")
def admin_kyc_back_proof_image(
    user_id: int,
    request: Request,
    sig: str | None = Query(default=None),
    download: int = Query(default=0),
    db: Session = Depends(get_db),
) -> Response:
    return _serve_audited_kyc_document(request, db, user_id, "back", sig, bool(download))


@router.get("/kyc/{user_id}/business-proof-image")
def admin_kyc_business_proof_image(
    user_id: int,
    request: Request,
    sig: str | None = Query(default=None),
    download: int = Query(default=0),
    db: Session = Depends(get_db),
) -> Response:
    return _serve_audited_kyc_document(request, db, user_id, "business", sig, bool(download))


@router.post("/kyc/{user_id}/decision")
async def admin_kyc_decision(
    user_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("kyc:review")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User account not found.")

    body = await read_json_body(request)
    decision = str(body.get("decision") or "").strip().lower()
    if decision not in ("approved", "rejected", "resubmission_requested"):
        raise HTTPException(
            status_code=400,
            detail="Decision must be 'approved', 'rejected', or 'resubmission_requested'.",
        )

    note = str(body.get("note") or "").strip()[:300]
    apply_admin_kyc_decision(user, decision, admin["email"], note)
    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        f"kyc_{decision}",
        target_user_id=user.id,
        target_label=user.business_name or user.name,
        ip_address=client_ip(request),
        details=note,
    )
    db.commit()
    db.refresh(user)

    msg_map = {
        "approved": f"KYC Approved for {user.name}! Verified Shield Badge is now active.",
        "resubmission_requested": f"Resubmission requested for {user.name}. User will be prompted to upload clearer photos.",
        "rejected": f"KYC Rejected for {user.name}. User has been notified to re-submit.",
    }
    return {
        "message": msg_map[decision],
        "user": serialize_user(user),
        "history": list(reversed(load_user_kyc_history(user))),
    }


@router.post("/kyc/{user_id}/purge-documents")
async def admin_kyc_purge_documents(
    user_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Owner-only audited retention purge for a user's stored KYC identity proof files."""
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User account not found.")
    body = await read_json_body(request)
    reason = str(body.get("reason") or "Data retention / privacy purge").strip()[:240]
    purged = purge_user_kyc_proofs(user)
    user.kyc_photo_proof_file = None
    user.kyc_photo_proof_mime = None
    user.kyc_back_photo_proof_file = None
    user.kyc_back_photo_proof_mime = None
    user.business_proof_file = None
    user.business_proof_mime = None
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "kyc_purge_documents",
        target_user_id=user.id,
        target_label=f"{user.role}:{user.business_name or user.name}",
        ip_address=client_ip(request),
        details={"reason": reason, "purged": purged},
    )
    db.commit()
    return {"message": f"Stored KYC proof documents purged for user #{user.id}.", "purged": purged}


@router.post("/security/migrate-encryption")
async def admin_migrate_encryption(
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("security:migrate")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Owner-only zero-data-loss migration of legacy enc2$ envelopes to AES-256-GCM (enc3$)."""
    migrated = {"admin_totp": 0, "user_kyc_id": 0, "shop_reviews": 0}
    failed = {"admin_totp": 0, "user_kyc_id": 0, "shop_reviews": 0}

    settings = get_or_init_admin_settings(db)
    if settings.owner_totp_secret_enc and needs_encryption_migration(settings.owner_totp_secret_enc):
        try:
            new_val = reencrypt_legacy_value(settings.owner_totp_secret_enc)
            if new_val:
                settings.owner_totp_secret_enc = new_val
                migrated["admin_totp"] += 1
        except Exception:
            failed["admin_totp"] += 1

    for u in db.scalars(select(User).where(User.kyc_original_number_enc.is_not(None))).all():
        if needs_encryption_migration(u.kyc_original_number_enc):
            try:
                new_val = reencrypt_legacy_value(u.kyc_original_number_enc)
                if new_val:
                    u.kyc_original_number_enc = new_val
                    migrated["user_kyc_id"] += 1
            except Exception:
                failed["user_kyc_id"] += 1

    for r in db.scalars(select(ShopReview).where(ShopReview.private_reason_enc.is_not(None))).all():
        if needs_encryption_migration(r.private_reason_enc):
            try:
                new_val = reencrypt_legacy_value(r.private_reason_enc)
                if new_val:
                    r.private_reason_enc = new_val
                    migrated["shop_reviews"] += 1
            except Exception:
                failed["shop_reviews"] += 1

    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "security_migrate_encryption",
        ip_address=client_ip(request),
        details={"migrated": migrated, "failed": failed},
    )
    db.commit()
    return {
        "message": "Encryption migration pass completed (legacy data preserved on any failure).",
        "migrated": migrated,
        "failed": failed,
    }


@router.post("/students/register-free")
async def admin_register_free_student(
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    name = str(body.get("name") or "").strip()[:100]
    phone = str(body.get("phone") or "").strip()[:20]
    email_val = str(body.get("email") or "").strip().lower()[:160] or None
    inst = str(body.get("institution_type") or "").strip()[:140]
    loc = str(body.get("location") or "").strip()[:120]
    skills = str(body.get("skills") or "General").strip()[:260] or "General"
    password = str(body.get("password") or "")
    auto_approve_kyc = bool(body.get("auto_approve_kyc"))

    if not name or len(phone) < 8 or not inst or not loc:
        raise HTTPException(
            status_code=400,
            detail="Full name, valid phone number, college/institution, and city/town are required.",
        )

    pwd_valid, pwd_err = validate_password_strength(password)
    if not pwd_valid:
        raise HTTPException(status_code=400, detail=pwd_err or "Invalid password.")

    if db.scalar(select(User).where(User.phone == phone)):
        raise HTTPException(
            status_code=409, detail="An account with this mobile number already exists."
        )
    if email_val and db.scalar(select(User).where(func.lower(User.email) == email_val)):
        raise HTTPException(
            status_code=409, detail="An account with this email address already exists."
        )

    now_dt = datetime.now(timezone.utc)
    start_dt, exp_dt = compute_annual_expiry(None, now_dt)

    user = User(
        name=name,
        phone=phone,
        email=email_val,
        password_hash=hash_password(password),
        role="student",
        institution_type=inst,
        skills=skills,
        location=loc,
        preferred_lang="en",
        upi_id=build_upi_id(phone),
        registration_completed=True,
        registration_fee_paid=True,
        subscription_plan="admin_free_annual",
        subscription_started_at=start_dt,
        subscription_expires_at=exp_dt,
        subscription_waived_by_admin=True,
        terms_accepted=True,
        terms_accepted_at=now_dt,
        autopay_enabled=False,
        wallet_balance=0.0,
        total_bank_wages_earned=0.0,
        pocket_shift_credits=0.0,
        pocket_goal=3000.0,
        upi_outgoing_volume=0.0,
        upi_outgoing_month=current_year_month(now_dt),
        upi_outgoing_monthly_volume=0.0,
        kyc_verified=auto_approve_kyc,
        kyc_status="verified" if auto_approve_kyc else "not_submitted",
        kyc_verification_mode="admin_verified" if auto_approve_kyc else "not_submitted",
        kyc_provider_message=(
            "Verified directly by Owner Admin during registration."
            if auto_approve_kyc
            else "Submit Aadhaar, PAN, or Driving Licence with photo proof from the KYC flowchart."
        ),
        kyc_submitted_at=now_dt if auto_approve_kyc else None,
        kyc_verified_at=now_dt if auto_approve_kyc else None,
        kyc_reviewed_by=admin["email"] if auto_approve_kyc else None,
        kyc_review_note="Pre-verified by Owner Admin" if auto_approve_kyc else None,
        kyc_documents_json=json.dumps(create_empty_kyc_documents()),
        account_suspended=False,
    )
    db.add(user)
    db.flush()

    user.referral_code = generate_student_referral_code(user.id, phone)
    if auto_approve_kyc:
        user.kyc_provider_ref = f"ADMIN-{user.id}"

    record_transaction(
        db,
        user.id,
        "credit",
        "Admin Free Annual Student Pass (₹0 Payment Waived · 365 Days)",
        0.0,
        "admin@pocketshift",
        f"ADMINFREE{user.id}",
        None,
    )
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "register_free_student",
        target_user_id=user.id,
        target_label=name,
        ip_address=client_ip(request),
    )
    db.commit()
    db.refresh(user)

    return {
        "message": (
            f'Student "{name}" registered with Free 365-Day Active Membership (₹0 paid)! '
            "They can now log in with their phone & password."
        ),
        "user": serialize_user(user),
    }


@router.post("/users/{user_id}/grant-free-pass")
def admin_grant_free_pass(
    user_id: int,
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=404, detail="User account not found.")

    start_dt, exp_dt = compute_annual_expiry(user.subscription_expires_at)
    user.subscription_plan = "admin_free_annual"
    user.subscription_started_at = start_dt
    user.subscription_expires_at = exp_dt
    user.registration_fee_paid = True
    user.subscription_waived_by_admin = True

    role_label = "Merchant" if user.role == "shopkeeper" else "Student"
    record_transaction(
        db,
        user.id,
        "credit",
        f"Admin Free Annual {role_label} Pass Grant (₹0 Waived · +365 Days)",
        0.0,
        "admin@pocketshift",
        f"ADMINPASS{user.id}",
        None,
    )
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "grant_free_pass",
        target_user_id=user.id,
        target_label=user.name,
        ip_address=client_ip(request),
    )
    db.commit()
    db.refresh(user)
    return {
        "message": f"Granted free 365-day annual {role_label.lower()} pass to {user.name}.",
        "user": serialize_user(user),
    }


@router.post("/users/{user_id}/toggle-status")
def admin_toggle_user_status(
    user_id: int,
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("customers:suspend")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=404, detail="User account not found.")
    user.account_suspended = not bool(user.account_suspended)
    if not user.account_suspended:
        user.permanently_banned = False
        user.vacancy_suspended_until = None
        user.suspension_public_notice = None
    else:
        user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
        if user.role == "shopkeeper":
            open_shifts = db.scalars(
                select(Shift).where(Shift.merchant_id == user.id, Shift.status == "open")
            ).all()
            for s in open_shifts:
                s.status = "expired"
    log_admin_audit(
        db,
        admin["email"],
        admin["role"],
        "suspend_user" if user.account_suspended else "unsuspend_user",
        target_user_id=user.id,
        target_label=user.name,
        ip_address=client_ip(request),
    )
    db.commit()
    db.refresh(user)
    return {
        "message": (
            f"Account suspended for {user.name}."
            if user.account_suspended
            else f"Account reactivated for {user.name}."
        ),
        "user": serialize_user(user),
    }


@router.get("/free-passes")
def admin_list_free_passes(
    _admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_or_init_admin_settings(db)
    passes = db.scalars(
        select(FreeRegistrationPass).order_by(desc(FreeRegistrationPass.id))
    ).all()
    return {
        "free_passes": [_serialize_free_pass(fp) for fp in passes],
        "test_mode": {
            "free_registration_test_mode": (not is_production()) and bool(settings.free_registration_test_mode),
            "free_test_auto_kyc": False,
            "disabled_in_production": is_production(),
        },
    }


@router.post("/free-passes/test-mode")
async def admin_free_passes_test_mode(
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if is_production():
        raise HTTPException(
            status_code=403,
            detail="Free Registration Test Mode is permanently disabled in production.",
        )
    body = await read_json_body(request)
    settings = get_or_init_admin_settings(db)
    if isinstance(body.get("free_registration_test_mode"), bool):
        settings.free_registration_test_mode = body["free_registration_test_mode"]
    settings.free_test_auto_kyc = False
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "toggle_free_test_mode",
        ip_address=client_ip(request),
        details=f"enabled={settings.free_registration_test_mode}",
    )
    db.commit()
    return {
        "message": (
            "Free Registration Test Mode ENABLED (development only)."
            if settings.free_registration_test_mode
            else "Free Registration Test Mode DISABLED — standard ₹100/month student checkout restored."
        ),
        "test_mode": {
            "free_registration_test_mode": bool(settings.free_registration_test_mode),
            "free_test_auto_kyc": False,
        },
    }


@router.post("/free-passes/create")
async def admin_free_passes_create(
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    target_phone = str(body.get("target_phone") or "").strip() or None
    target_email = str(body.get("target_email") or "").strip().lower() or None
    if not target_phone and not target_email:
        raise HTTPException(
            status_code=400,
            detail="Enter at least a Student/Merchant phone number or email address to allowlist for ₹0 registration.",
        )

    raw_code = re.sub(r"[^A-Z0-9_-]", "", str(body.get("code") or "").strip().upper())
    code = raw_code[:24] if len(raw_code) >= 4 else f"ALLOW-{secrets.token_hex(3).upper()}"

    existing = db.scalar(
        select(FreeRegistrationPass).where(func.upper(FreeRegistrationPass.code) == code)
    )
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f'Allowlist reference "{code}" already exists. Choose a different label.',
        )

    role_raw = str(body.get("role") or "student").lower()
    role = role_raw if role_raw in ("shopkeeper", "both") else "student"
    try:
        max_uses = max(1, min(500, int(body.get("max_uses") or 1)))
    except (TypeError, ValueError):
        max_uses = 1
    note = str(body.get("note") or "").strip()[:140]

    record = FreeRegistrationPass(
        code=code,
        role=role,
        target_phone=target_phone,
        target_email=target_email,
        max_uses=max_uses,
        used_count=0,
        auto_approve_kyc=False,
        note=note,
        active=True,
        created_by=admin["email"],
        redeemed_by_json="[]",
    )
    db.add(record)
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "create_free_pass",
        target_label=code,
        ip_address=client_ip(request),
    )
    db.commit()
    db.refresh(record)

    return {
        "message": (
            f'Free Registration Allowlist "{code}" saved! When {target_phone or target_email} '
            "registers normally, ₹100 is waived automatically from the server."
        ),
        "pass": _serialize_free_pass(record),
    }


@router.post("/free-passes/{pass_id}/revoke")
def admin_free_passes_revoke(
    pass_id: int,
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    fp = db.get(FreeRegistrationPass, pass_id)
    if not fp:
        raise HTTPException(status_code=404, detail="Free registration pass not found.")
    fp.active = not bool(fp.active)
    log_admin_audit(
        db,
        admin["email"],
        "owner",
        "toggle_free_pass",
        target_label=fp.code,
        ip_address=client_ip(request),
        details=f"active={fp.active}",
    )
    db.commit()
    db.refresh(fp)
    return {
        "message": (
            f'Pass "{fp.code}" re-activated.' if fp.active else f'Pass "{fp.code}" revoked.'
        ),
        "pass": _serialize_free_pass(fp),
    }


@router.post("/spreadsheet/save-snapshot")
async def admin_save_spreadsheet_snapshot(
    request: Request,
    admin: dict[str, Any] = Depends(require_admin_permission("money:export")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    from_date = _normalize_date_param(body.get("from_date"))
    to_date = _normalize_date_param(body.get("to_date"))
    if admin.get("role") != "owner" and not admin_has_perm(admin, "customers:read_pii"):
        raise HTTPException(
            status_code=403,
            detail="Saving full multi-sheet snapshots requires owner or PII-export authorization.",
        )
    overview = _build_admin_overview_payload(db, from_date, to_date, admin=admin)

    sheets_dir = _spreadsheets_dir()
    archives_dir = _archives_dir()

    now_dt = datetime.now(timezone.utc)
    saved_at = to_iso_z(now_dt) or now_dt.isoformat()
    stamp_slug = saved_at[:19].replace(":", "-").replace(".", "-")
    snapshot_id = f"snap_{stamp_slug}_{secrets.token_hex(2)}"
    archive_folder = resolve_safe_path(archives_dir, snapshot_id)
    if archive_folder is None:
        raise HTTPException(status_code=500, detail="Could not allocate archive folder.")
    archive_folder.mkdir(parents=True, exist_ok=True)

    specs = [
        ("users", "01_all_registered_users.csv"),
        ("kyc", "02_kyc_submissions_and_proofs.csv"),
        ("money", "03_money_transfers_and_upi_ledger.csv"),
        ("shifts", "04_posted_shifts_and_vacancies.csv"),
        ("reports", "05_work_progress_reports.csv"),
        ("free_passes", "06_free_registration_allowlist.csv"),
    ]

    saved_files: list[dict[str, Any]] = []
    combined_lines: list[str] = []
    if from_date or to_date:
        combined_lines.append(
            escape_csv_cell(
                f"=== DATE RANGE FILTER: {from_date or 'ALL'} TO {to_date or 'TODAY'} ==="
            )
        )
        combined_lines.append("")

    for key, filename in specs:
        built = _build_spreadsheet_csv_section(overview, key, True)
        content = "\ufeff" + "\r\n".join(built["lines"]) + "\r\n"
        (sheets_dir / filename).write_text(content, encoding="utf-8")
        (archive_folder / filename).write_text(content, encoding="utf-8")
        saved_files.append(
            {
                "key": key,
                "heading": built["heading"],
                "filename": filename,
                "rows": built["rowCount"],
            }
        )
        combined_lines.extend(built["lines"])
        combined_lines.append("")

    master_content = "\ufeff" + "\r\n".join(combined_lines) + "\r\n"
    (sheets_dir / "00_master_workbook_all_sheets.csv").write_text(master_content, encoding="utf-8")
    (archive_folder / "00_master_workbook_all_sheets.csv").write_text(
        master_content, encoding="utf-8"
    )

    label = str(body.get("label") or "").strip()[:80] or (
        f"Archive ({from_date or 'Start'} to {to_date or 'Today'})"
        if (from_date or to_date)
        else f"Full Vault Archive ({saved_at[:10]})"
    )
    total_rows = sum(f["rows"] for f in saved_files)

    archive_row = AdminSnapshotArchive(
        id=snapshot_id,
        label=label,
        from_date=from_date,
        to_date=to_date,
        saved_by=admin["email"],
        saved_at=saved_at,
        total_rows=total_rows,
        files_json=json.dumps(saved_files, ensure_ascii=False),
    )
    db.add(archive_row)
    log_admin_audit(
        db,
        actor_email=admin["email"],
        actor_role=admin["role"],
        action="spreadsheet_snapshot_save",
        target_label=f"{snapshot_id}:{label}",
        ip_address=client_ip(request),
        details={"from_date": from_date, "to_date": to_date, "total_rows": total_rows},
    )
    db.commit()

    meta = {
        "saved_at": saved_at,
        "snapshot_id": snapshot_id,
        "from_date": from_date,
        "to_date": to_date,
        "files": saved_files,
    }
    (sheets_dir / "latest_snapshot.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    archive_record = {
        "id": snapshot_id,
        "label": label,
        "from_date": from_date,
        "to_date": to_date,
        "saved_by": admin["email"],
        "saved_at": saved_at,
        "total_rows": total_rows,
        "files": saved_files,
    }
    return {
        "message": f'Saved permanent archive "{label}" ({total_rows} total rows across 6 sheets). You can re-download it anytime.',
        "snapshot": archive_record,
        "saved_at": saved_at,
        "files": saved_files,
    }


_SHEET_REQUIRED_PERMS: dict[str, tuple[str, ...]] = {
    "users": ("customers:read",),
    "kyc": ("kyc:read_records",),
    "money": ("payments:read",),
    "shifts": ("shifts:read",),
    "reports": ("shifts:read",),
    "free_passes": ("free_pass:manage",),
}


def _check_sheet_export_permissions(admin: dict[str, Any], sheet_key: str) -> None:
    keys = list(_SHEET_REQUIRED_PERMS.keys()) if sheet_key == "all" else [sheet_key]
    for k in keys:
        for perm in _SHEET_REQUIRED_PERMS.get(k, ()):
            if not admin_has_perm(admin, perm):
                raise HTTPException(
                    status_code=403,
                    detail=f"Forbidden: Exporting '{k}' requires '{perm}' permission.",
                )


@router.get("/spreadsheet/snapshots/{snapshot_id}/download")
def admin_download_spreadsheet_snapshot(
    snapshot_id: str,
    request: Request,
    sheet: str = Query(default="all"),
    admin: dict[str, Any] = Depends(require_admin_permission("money:export")),
    db: Session = Depends(get_db),
) -> FileResponse:
    clean_id = str(snapshot_id or "").strip()
    if not re.fullmatch(r"snap_[a-zA-Z0-9_-]+", clean_id):
        raise HTTPException(status_code=400, detail="Invalid archive snapshot ID.")

    file_map = {
        "all": "00_master_workbook_all_sheets.csv",
        "users": "01_all_registered_users.csv",
        "kyc": "02_kyc_submissions_and_proofs.csv",
        "money": "03_money_transfers_and_upi_ledger.csv",
        "shifts": "04_posted_shifts_and_vacancies.csv",
        "reports": "05_work_progress_reports.csv",
        "free_passes": "06_free_registration_allowlist.csv",
    }
    sheet_key = sheet.lower()
    filename = file_map.get(sheet_key)
    if not filename:
        raise HTTPException(status_code=400, detail="Invalid spreadsheet name requested.")
    _check_sheet_export_permissions(admin, sheet_key)

    resolved = resolve_safe_path(_archives_dir(), clean_id, filename)
    if resolved is None or not resolved.exists():
        raise HTTPException(
            status_code=404, detail="Saved snapshot file not found on archive storage."
        )

    log_admin_audit(
        db,
        actor_email=admin["email"],
        actor_role=admin["role"],
        action="spreadsheet_snapshot_download",
        target_label=f"{clean_id}:{sheet_key}",
        ip_address=client_ip(request),
        details={"snapshot_id": clean_id, "sheet": sheet_key},
    )
    db.commit()

    return FileResponse(
        path=str(resolved),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="pocketshift_{clean_id}_{filename}"',
            "Cache-Control": "no-store, private",
        },
    )


@router.get("/spreadsheet/export")
def admin_export_spreadsheet(
    request: Request,
    sheet: str = Query(default="all"),
    from_date: str | None = Query(default=None, alias="from"),
    to_date: str | None = Query(default=None, alias="to"),
    admin: dict[str, Any] = Depends(require_admin_permission("money:export")),
    db: Session = Depends(get_db),
) -> Response:
    sheet_key = sheet.lower()
    all_keys = ["users", "kyc", "money", "shifts", "reports", "free_passes"]
    if sheet_key != "all" and sheet_key not in all_keys:
        raise HTTPException(status_code=400, detail="Invalid spreadsheet name requested.")
    _check_sheet_export_permissions(admin, sheet_key)
    overview = _build_admin_overview_payload(db, from_date, to_date, admin=admin)
    log_admin_audit(
        db,
        actor_email=admin["email"],
        actor_role=admin["role"],
        action="spreadsheet_export",
        target_label=sheet_key,
        ip_address=client_ip(request),
        details={"sheet": sheet_key, "from_date": from_date, "to_date": to_date},
    )
    db.commit()
    lines: list[str] = []

    if overview["date_filter"]["from"] or overview["date_filter"]["to"]:
        lines.append(
            escape_csv_cell(
                f"=== DATE RANGE FILTER: {overview['date_filter']['from'] or 'ALL'} "
                f"TO {overview['date_filter']['to'] or 'TODAY'} ==="
            )
        )
        lines.append("")

    if sheet_key == "all":
        for key in all_keys:
            sec = _build_spreadsheet_csv_section(overview, key, True)
            lines.extend(sec["lines"])
            lines.append("")
    else:
        sec = _build_spreadsheet_csv_section(overview, sheet_key, True)
        lines.extend(sec["lines"])

    date_stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if overview["date_filter"]["from"] or overview["date_filter"]["to"]:
        range_tag = (
            f"_{overview['date_filter']['from'] or 'start'}"
            f"_to_{overview['date_filter']['to'] or date_stamp}"
        )
    else:
        range_tag = f"_{date_stamp}"

    csv_body = "\ufeff" + "\r\n".join(lines) + "\r\n"
    return Response(
        content=csv_body.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="pocketshift_{sheet_key}_spreadsheet{range_tag}.csv"'
        },
    )
