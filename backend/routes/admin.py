"""Private Owner & Authorized Team Admin Panel routes (/api/admin/*).

1:1 port of src/routes/admin.ts backed by SQLAlchemy models + permanent CSV snapshot archives.
Enforces Security Rule #9 (student/merchant JWT -> 403 Forbidden), path traversal confinement,
3-factor admin authentication (Email + Phone + Password), passwordless Admin portal impersonation,
KYC verification with encrypted original document decryption, and live/archived CSV spreadsheets.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from backend.config import (
    get_data_dir,
    mask_email as mask_email_hint,
    mask_phone as mask_phone_hint,
    normalize_admin_phone,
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
    admin_rate_limiter,
    build_upi_id,
    enforce_rate_limit,
    format_date_time,
    get_current_admin,
    get_or_init_admin_settings,
    read_json_body,
    record_transaction,
    require_primary_owner,
    resolve_admin_role,
    serialize_user,
    to_iso_z,
)
from backend.kyc import (
    apply_admin_kyc_decision,
    create_empty_kyc_documents,
    mask_aadhaar,
    mask_driving_license,
    mask_pan,
    resolve_safe_kyc_proof_path,
)
from backend.models import (
    AdminSettings,
    AdminSnapshotArchive,
    AdminTeamMember,
    FreeRegistrationPass,
    Shift,
    ShiftApplication,
    User,
    WalletTransaction,
    WorkProgressReport,
)
from backend.security import (
    create_admin_handoff_code,
    create_jwt_token,
    decrypt_sensitive_value,
    hash_password,
    resolve_safe_path,
    validate_password_strength,
    verify_firebase_id_token_via_rest,
    verify_password,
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


def _resolve_configured_owner_phone(settings: AdminSettings) -> str:
    env_phone = normalize_admin_phone(os.environ.get("ADMIN_OWNER_PHONE") or "")
    if env_phone:
        return env_phone
    return normalize_admin_phone(settings.owner_phone or "")


def _verify_owner_passcode(settings: AdminSettings, passcode: str) -> dict[str, Any]:
    env_pass = (os.environ.get("ADMIN_PASSCODE") or "").strip()
    if env_pass:
        return {"ok": hmac.compare_digest(passcode.encode("utf-8"), env_pass.encode("utf-8"))}
    if settings.passcode_hash:
        return {"ok": verify_password(passcode, settings.passcode_hash)}
    return {"ok": False, "notConfigured": True}


def _create_admin_token(email: str, admin_role: str) -> str:
    return create_jwt_token(
        {"sub": email.strip().lower(), "scope": "owner_admin_vault", "admin_role": admin_role},
        expires_seconds=60 * 60 * 8,
    )


def _resolve_user_kyc_summary(u: User) -> dict[str, str | None]:
    doc_type = u.kyc_selected_doc_type
    if not doc_type:
        if u.aadhaar_number:
            doc_type = "aadhaar"
        elif u.pan_number:
            doc_type = "pan"
        elif u.driving_license:
            doc_type = "driving_license"

    masked_number: str | None = None
    original_number = decrypt_sensitive_value(u.kyc_original_number_enc)
    if doc_type == "aadhaar":
        masked_number = mask_aadhaar(u.aadhaar_number)
        if not original_number:
            original_number = u.aadhaar_number
    elif doc_type == "pan":
        masked_number = mask_pan(u.pan_number)
        if not original_number:
            original_number = u.pan_number
    elif doc_type == "driving_license":
        masked_number = mask_driving_license(u.driving_license)
        if not original_number:
            original_number = u.driving_license

    return {
        "docType": doc_type,
        "maskedNumber": masked_number,
        "originalNumber": original_number,
    }


def _serialize_team_member(m: AdminTeamMember) -> dict[str, Any]:
    return {
        "email": m.email,
        "phone": mask_phone_hint(m.phone) if m.phone else "Not Set",
        "name": m.name,
        "role": m.role,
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


def _build_admin_overview_payload(
    db: Session,
    from_date_raw: str | None = None,
    to_date_raw: str | None = None,
) -> dict[str, Any]:
    from_date = _normalize_date_param(from_date_raw)
    to_date = _normalize_date_param(to_date_raw)

    all_users_rows = db.scalars(select(User).order_by(desc(User.id))).all()
    user_by_id = {u.id: u for u in all_users_rows}

    users_in_range_ids = {
        u.id for u in all_users_rows if is_iso_date_in_range(u.created_at, from_date, to_date)
    }

    txs_rows = [
        t
        for t in db.scalars(select(WalletTransaction).order_by(desc(WalletTransaction.id))).all()
        if is_iso_date_in_range(t.created_at, from_date, to_date)
    ]
    shifts_rows = [
        s
        for s in db.scalars(select(Shift).order_by(desc(Shift.id))).all()
        if is_iso_date_in_range(s.created_at, from_date, to_date)
    ]
    all_shifts_by_id = {s.id: s for s in db.scalars(select(Shift)).all()}
    reports_rows = [
        r
        for r in db.scalars(select(WorkProgressReport).order_by(desc(WorkProgressReport.id))).all()
        if is_iso_date_in_range(r.created_at, from_date, to_date)
    ]

    app_counts: dict[int, int] = {}
    for shift_id, cnt in db.execute(
        select(ShiftApplication.shift_id, func.count()).group_by(ShiftApplication.shift_id)
    ).all():
        app_counts[int(shift_id)] = int(cnt)

    all_users_mapped: list[dict[str, Any]] = []
    for u in all_users_rows:
        sub = evaluate_subscription(
            u.role,
            u.subscription_started_at,
            u.subscription_expires_at,
            u.subscription_plan,
        )
        kyc_info = _resolve_user_kyc_summary(u)
        proof_path = resolve_safe_kyc_proof_path(u.kyc_photo_proof_file)
        has_proof = bool(proof_path and proof_path.exists())
        all_users_mapped.append(
            {
                "id": u.id,
                "role": u.role,
                "name": u.name,
                "business_name": u.business_name,
                "phone": u.phone,
                "email": u.email,
                "location": u.location,
                "institution_type": u.institution_type,
                "skills": u.skills,
                "upi_id": u.upi_id or build_upi_id(u.phone),
                "has_password": bool(u.password_hash),
                "terms_accepted": bool(u.terms_accepted),
                "terms_accepted_at": to_iso_z(u.terms_accepted_at),
                "autopay_enabled": bool(u.autopay_enabled),
                "autopay_mandate_id": u.autopay_mandate_id,
                "autopay_upi_id": u.autopay_upi_id,
                "autopay_upi_app": u.autopay_upi_app,
                "autopay_next_charge_at": to_iso_z(u.autopay_next_charge_at),
                "kyc_status": u.kyc_status,
                "kyc_verified": bool(u.kyc_verified and u.kyc_status == "verified"),
                "kyc_selected_doc_type": kyc_info["docType"],
                "kyc_masked_number": kyc_info["maskedNumber"],
                "kyc_original_number": kyc_info["originalNumber"],
                "has_photo_proof": has_proof,
                "photo_proof_url": f"/api/admin/kyc/{u.id}/proof-image" if has_proof else None,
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
                "created_at": format_date_time(u.created_at),
            }
        )

    users = [u for u in all_users_mapped if u["id"] in users_in_range_ids]

    def _kyc_rank(status: str) -> int:
        if status == "pending":
            return 0
        if status == "rejected":
            return 1
        return 2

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
            "role": u["role"],
            "phone": u["phone"],
            "email": u["email"],
            "doc_type": u["kyc_selected_doc_type"] or "aadhaar",
            "masked_number": u["kyc_masked_number"] or "N/A",
            "original_number": u["kyc_original_number"] or "N/A",
            "has_photo_proof": u["has_photo_proof"],
            "photo_proof_url": u["photo_proof_url"],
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

    return {
        "date_filter": {"from": from_date, "to": to_date},
        "summary": {
            "total_users": len(users),
            "total_students": total_students,
            "total_merchants": total_merchants,
            "pending_kyc_count": pending_kyc,
            "verified_kyc_count": verified_kyc,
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
            "free_registration_test_mode": bool(settings.free_registration_test_mode),
            "free_test_auto_kyc": False,
        },
        "latest_spreadsheet_snapshot": latest_snapshot_meta,
        "saved_snapshots": saved_snapshots,
        "team_members": team_members,
        "users": users,
        "kyc_queue": kyc_queue,
        "money_transfers": money_transfers,
        "shifts": shifts,
        "work_reports": work_reports,
        "free_passes": free_passes,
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
        heading = "SHEET 2: KYC VERIFICATION SUBMISSIONS & PHOTO PROOFS"
        if include_heading:
            push_row([f"=== {heading} ==="])
        push_row(
            [
                "User ID",
                "Name",
                "Role",
                "Phone",
                "Chosen Document",
                "Original Number",
                "Masked Number",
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
                    k["original_number"],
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

    heading = "SHEET 6: ADMIN FREE REGISTRATION PASSES & TEST OVERRIDES"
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
                "YES" if fp["auto_approve_kyc"] else "NO",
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
    active_team_count = (
        db.scalar(
            select(func.count())
            .select_from(AdminTeamMember)
            .where(AdminTeamMember.active.is_(True))
        )
        or 0
    )
    return {
        "owner_hint": mask_email_hint(owner_email),
        "owner_phone_configured": bool(owner_phone),
        "owner_phone_hint": mask_phone_hint(owner_phone) if owner_phone else None,
        "requires_three_factor": True,
        "firebase_google_enabled": True,
        "passcode_configured": env_passcode_set or claimed,
        "can_claim_first_run_passcode": not env_passcode_set and not claimed,
        "team_members_count": int(active_team_count),
    }


@router.post("/firebase-login")
async def admin_firebase_login(
    request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    body = await read_json_body(request)

    id_token = str(body.get("id_token") or "").strip()
    phone = normalize_admin_phone(str(body.get("owner_phone") or ""))
    passcode = str(body.get("passcode") or "")
    if not id_token or not phone or not passcode:
        raise HTTPException(
            status_code=403,
            detail="Admin Panel access strictly requires Admin Email, 10-digit Admin Phone Number, and Admin Password.",
        )

    verified = verify_firebase_id_token_via_rest(id_token)
    if not verified.get("ok") or not verified.get("email"):
        raise HTTPException(
            status_code=403, detail=str(verified.get("error") or "Unauthorized admin account.")
        )

    email = str(verified["email"]).strip().lower()
    owner_email = resolve_configured_owner_email()
    settings = get_or_init_admin_settings(db)

    if email == owner_email:
        pass_check = _verify_owner_passcode(settings, passcode)
        configured_phone = _resolve_configured_owner_phone(settings)
        if not pass_check["ok"] or (configured_phone and configured_phone != phone):
            raise HTTPException(
                status_code=403, detail="Invalid Admin Email, Phone Number, or Password."
            )
        if not configured_phone:
            settings.owner_phone = phone
            db.commit()
        token = _create_admin_token(owner_email, "owner")
        return {
            "admin_token": token,
            "owner_email": owner_email,
            "admin_role": "owner",
            "auth_mode": "firebase_three_factor_verified",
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
        raise HTTPException(
            status_code=403, detail="Invalid Admin Team Email, Phone Number, or Password."
        )

    admin_role = resolve_admin_role(db, email) or "team"
    token = _create_admin_token(email, admin_role)
    return {
        "admin_token": token,
        "owner_email": email,
        "admin_role": admin_role,
        "auth_mode": "firebase_three_factor_verified",
    }


@router.post("/claim-passcode")
async def admin_claim_passcode(
    request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    settings = get_or_init_admin_settings(db)
    env_pass = (os.environ.get("ADMIN_PASSCODE") or "").strip()
    if env_pass or settings.passcode_hash:
        raise HTTPException(
            status_code=409,
            detail="Owner Vault credentials are already configured. Sign in with your Admin Email, Phone Number, and Password.",
        )

    body = await read_json_body(request)
    email = str(body.get("owner_email") or "").strip().lower()
    phone = normalize_admin_phone(str(body.get("owner_phone") or ""))
    passcode = str(body.get("passcode") or "")
    owner_email = resolve_configured_owner_email()

    if email != owner_email:
        raise HTTPException(
            status_code=403, detail="Admin email does not match the authorized application owner."
        )
    if not phone:
        raise HTTPException(status_code=400, detail="Enter a valid 10-digit Admin Phone Number.")
    env_phone = normalize_admin_phone(os.environ.get("ADMIN_OWNER_PHONE") or "")
    if env_phone and env_phone != phone:
        raise HTTPException(
            status_code=403, detail="Admin phone number does not match the configured owner phone."
        )
    if len(passcode) < 10 or not re.search(r"[A-Za-z]", passcode) or not re.search(r"\d", passcode):
        raise HTTPException(
            status_code=400,
            detail="Admin Password must be at least 10 characters with letters and numbers.",
        )

    settings.owner_email = owner_email
    settings.owner_phone = env_phone or phone
    settings.passcode_hash = hash_password(passcode)
    settings.claimed_at = datetime.now(timezone.utc)
    db.commit()

    token = _create_admin_token(owner_email, "owner")
    return {
        "admin_token": token,
        "owner_email": owner_email,
        "admin_role": "owner",
        "auth_mode": "owner_three_factor_claimed",
        "message": "Admin Email, Phone Number, and Password locked and activated.",
    }


@router.post("/passcode-login")
async def admin_passcode_login(
    request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    body = await read_json_body(request)

    email = str(body.get("owner_email") or "").strip().lower()
    phone = normalize_admin_phone(str(body.get("owner_phone") or ""))
    passcode = str(body.get("passcode") or "")
    if not email or not phone or not passcode:
        raise HTTPException(
            status_code=403,
            detail="Enter your authorized Admin Email, 10-digit Admin Phone Number, and Password.",
        )

    owner_email = resolve_configured_owner_email()
    settings = get_or_init_admin_settings(db)

    if email == owner_email:
        pass_check = _verify_owner_passcode(settings, passcode)
        if pass_check.get("notConfigured"):
            raise HTTPException(
                status_code=400,
                detail="Admin Vault is not initialized yet. Complete first-run Admin Email, Phone & Password setup.",
            )
        if not pass_check["ok"]:
            raise HTTPException(
                status_code=403, detail="Invalid Admin Email, Phone Number, or Password."
            )

        configured_phone = _resolve_configured_owner_phone(settings)
        if configured_phone:
            if not hmac.compare_digest(phone.encode("utf-8"), configured_phone.encode("utf-8")):
                raise HTTPException(
                    status_code=403, detail="Invalid Admin Email, Phone Number, or Password."
                )
        else:
            settings.owner_phone = phone
            db.commit()

        token = _create_admin_token(owner_email, "owner")
        return {
            "admin_token": token,
            "owner_email": owner_email,
            "admin_role": "owner",
            "auth_mode": "owner_three_factor_verified",
            "message": (
                "Admin Panel unlocked."
                if configured_phone
                else "Admin Phone Number bound and locked for future sign-ins. Welcome!"
            ),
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
        raise HTTPException(
            status_code=403,
            detail="Access denied. Invalid Admin Email, Phone Number, or Password.",
        )

    token = _create_admin_token(member.email.lower(), "team")
    return {
        "admin_token": token,
        "owner_email": member.email.lower(),
        "admin_role": "team",
        "auth_mode": "team_three_factor_verified",
    }


# ---------------------------------------------------------------------------
# Authenticated Admin Endpoints (Security Rule #9: Non-Admin JWT -> 403)
# ---------------------------------------------------------------------------


@router.get("/overview")
def admin_overview(
    from_date: str | None = Query(default=None, alias="from"),
    to_date: str | None = Query(default=None, alias="to"),
    admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    payload = _build_admin_overview_payload(db, from_date, to_date)
    return {
        "admin_email": admin["email"],
        "admin_role": admin["role"],
        **payload,
    }


@router.post("/impersonate")
async def admin_impersonate(
    request: Request,
    admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Any:
    enforce_rate_limit(admin_rate_limiter, request, "admin vault authentication")
    body = await read_json_body(request)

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
        if found and (not role_filter or found.role == role_filter):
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
        stmt = select(User)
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
            from fastapi.responses import JSONResponse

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

    handoff_code = create_admin_handoff_code(
        user_id=target_user.id,
        role=target_user.role,
        admin_email=admin["email"],
    )
    portal_path = "/shopkeeper/" if target_user.role == "shopkeeper" else "/student/"
    display_label = (
        (target_user.business_name or target_user.name)
        if target_user.role == "shopkeeper"
        else target_user.name
    )

    return {
        "message": (
            f"Admin access ready for "
            f"{'Merchant' if target_user.role == 'shopkeeper' else 'Student'} "
            f'"{display_label}" (no user password required).'
        ),
        "handoff_code": handoff_code,
        "portal_url": f"{portal_path}?admin_entry={quote(handoff_code, safe='')}",
        "role": target_user.role,
        "user": serialize_user(target_user),
    }


@router.post("/team/add")
async def admin_team_add(
    request: Request,
    admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    name = str(body.get("name") or "").strip()
    email = str(body.get("email") or "").strip().lower()
    phone = normalize_admin_phone(str(body.get("phone") or ""))
    passcode = str(body.get("passcode") or "").strip()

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

    existing = db.scalar(select(AdminTeamMember).where(func.lower(AdminTeamMember.email) == email))
    if existing:
        existing.name = name
        existing.phone = phone
        existing.role = "team"
        existing.passcode_hash = hash_password(passcode)
        existing.active = True
        existing.added_by = admin["email"]
        existing.added_at = datetime.now(timezone.utc)
    else:
        db.add(
            AdminTeamMember(
                email=email,
                phone=phone,
                name=name,
                role="team",
                passcode_hash=hash_password(passcode),
                active=True,
                added_by=admin["email"],
            )
        )
    db.commit()

    all_members = db.scalars(select(AdminTeamMember).order_by(AdminTeamMember.id)).all()
    return {
        "message": f"Authorized Admin Team access granted to {name} ({email} · {mask_phone_hint(phone)}).",
        "team_members": [_serialize_team_member(m) for m in all_members],
    }


@router.delete("/team/{email:path}")
def admin_team_delete(
    email: str,
    _admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    clean = unquote(str(email or "")).strip().lower()
    member = db.scalar(select(AdminTeamMember).where(func.lower(AdminTeamMember.email) == clean))
    if not member:
        raise HTTPException(status_code=404, detail="Team member not found.")
    db.delete(member)
    db.commit()
    return {"message": f"Revoked Admin Panel access for {clean}."}


@router.get("/kyc/{user_id}/proof-image")
def admin_kyc_proof_image(
    user_id: int,
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> FileResponse:
    user = db.get(User, user_id)
    if not user or not user.kyc_photo_proof_file:
        raise HTTPException(status_code=404, detail="KYC photo proof not found for this user.")
    safe_path = resolve_safe_kyc_proof_path(user.kyc_photo_proof_file)
    if not safe_path or not safe_path.exists():
        raise HTTPException(status_code=404, detail="KYC photo proof file is unavailable.")
    return FileResponse(
        path=str(safe_path),
        media_type=user.kyc_photo_proof_mime or "image/jpeg",
        headers={
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/kyc/{user_id}/decision")
async def admin_kyc_decision(
    user_id: int,
    request: Request,
    admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User account not found.")

    body = await read_json_body(request)
    decision = str(body.get("decision") or "").strip().lower()
    if decision not in ("approved", "rejected"):
        raise HTTPException(status_code=400, detail="Decision must be 'approved' or 'rejected'.")

    apply_admin_kyc_decision(user, decision, admin["email"], str(body.get("note") or "").strip())
    db.commit()
    db.refresh(user)

    return {
        "message": (
            f"KYC Approved for {user.name}! Verified Shield Badge is now active."
            if decision == "approved"
            else f"KYC Rejected for {user.name}. User has been notified to re-submit."
        ),
        "user": serialize_user(user),
    }


@router.post("/students/register-free")
async def admin_register_free_student(
    request: Request,
    admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    name = str(body.get("name") or "").strip()
    phone = str(body.get("phone") or "").strip()
    email_val = str(body.get("email") or "").strip().lower() or None
    inst = str(body.get("institution_type") or "").strip()
    loc = str(body.get("location") or "").strip()
    skills = str(body.get("skills") or "General").strip() or "General"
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
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user:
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
    db.commit()
    db.refresh(user)
    return {
        "message": f"Granted free 365-day annual {role_label.lower()} pass to {user.name}.",
        "user": serialize_user(user),
    }


@router.post("/users/{user_id}/toggle-status")
def admin_toggle_user_status(
    user_id: int,
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User account not found.")
    user.account_suspended = not bool(user.account_suspended)
    if not user.account_suspended:
        user.permanently_banned = False
        user.vacancy_suspended_until = None
        user.suspension_public_notice = None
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
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_or_init_admin_settings(db)
    passes = db.scalars(
        select(FreeRegistrationPass).order_by(desc(FreeRegistrationPass.id))
    ).all()
    return {
        "free_passes": [_serialize_free_pass(fp) for fp in passes],
        "test_mode": {
            "free_registration_test_mode": bool(settings.free_registration_test_mode),
            "free_test_auto_kyc": False,
        },
    }


@router.post("/free-passes/test-mode")
async def admin_free_passes_test_mode(
    request: Request,
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    settings = get_or_init_admin_settings(db)
    if isinstance(body.get("free_registration_test_mode"), bool):
        settings.free_registration_test_mode = body["free_registration_test_mode"]
    settings.free_test_auto_kyc = False
    db.commit()
    return {
        "message": (
            "Free Registration Test Mode ENABLED — normal Student/Merchant sign-ups now receive a ₹0 365-day pass automatically (KYC still requires Admin Panel approval)."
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
    admin: dict[str, str] = Depends(get_current_admin),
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
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    fp = db.get(FreeRegistrationPass, pass_id)
    if not fp:
        raise HTTPException(status_code=404, detail="Free registration pass not found.")
    fp.active = not bool(fp.active)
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
    admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    from_date = _normalize_date_param(body.get("from_date"))
    to_date = _normalize_date_param(body.get("to_date"))
    overview = _build_admin_overview_payload(db, from_date, to_date)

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


@router.get("/spreadsheet/snapshots/{snapshot_id}/download")
def admin_download_spreadsheet_snapshot(
    snapshot_id: str,
    sheet: str = Query(default="all"),
    _admin: dict[str, str] = Depends(get_current_admin),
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
    filename = file_map.get(sheet.lower())
    if not filename:
        raise HTTPException(status_code=400, detail="Invalid spreadsheet name requested.")

    resolved = resolve_safe_path(_archives_dir(), clean_id, filename)
    if resolved is None or not resolved.exists():
        raise HTTPException(
            status_code=404, detail="Saved snapshot file not found on archive storage."
        )

    return FileResponse(
        path=str(resolved),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="pocketshift_{clean_id}_{filename}"'
        },
    )


@router.get("/spreadsheet/export")
def admin_export_spreadsheet(
    sheet: str = Query(default="all"),
    from_date: str | None = Query(default=None, alias="from"),
    to_date: str | None = Query(default=None, alias="to"),
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    sheet_key = sheet.lower()
    overview = _build_admin_overview_payload(db, from_date, to_date)
    lines: list[str] = []

    if overview["date_filter"]["from"] or overview["date_filter"]["to"]:
        lines.append(
            escape_csv_cell(
                f"=== DATE RANGE FILTER: {overview['date_filter']['from'] or 'ALL'} "
                f"TO {overview['date_filter']['to'] or 'TODAY'} ==="
            )
        )
        lines.append("")

    all_keys = ["users", "kyc", "money", "shifts", "reports", "free_passes"]
    if sheet_key == "all":
        for key in all_keys:
            sec = _build_spreadsheet_csv_section(overview, key, True)
            lines.extend(sec["lines"])
            lines.append("")
    elif sheet_key in all_keys:
        sec = _build_spreadsheet_csv_section(overview, sheet_key, True)
        lines.extend(sec["lines"])
    else:
        raise HTTPException(status_code=400, detail="Invalid spreadsheet name requested.")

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
