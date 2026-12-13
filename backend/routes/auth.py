"""Authentication, registration, profile editing, admin handoff, and KYC routes (/api/auth/*).

1:1 port of src/routes/auth.ts backed by SQLAlchemy models.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.domain import (
    calculate_student_referral_reward,
    compute_annual_expiry,
    current_year_month,
    generate_student_referral_code,
    match_free_registration_pass,
)
from backend.helpers import (
    auth_rate_limiter,
    build_upi_id,
    enforce_rate_limit,
    get_current_user,
    get_or_init_admin_settings,
    process_due_student_monthly_renewal,
    read_json_body,
    record_transaction,
    serialize_user,
)
from backend.kyc import (
    check_or_confirm_kyc_provider_status,
    create_empty_kyc_documents,
    load_user_kyc_documents,
    submit_kyc_verification,
)
from backend.models import FreeRegistrationPass, ReferralReward, User
from backend.security import (
    consume_admin_handoff_code,
    create_jwt_token,
    hash_password,
    validate_password_strength,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _find_user_by_phone(db: Session, phone: str) -> User | None:
    clean = str(phone or "").strip()
    if not clean:
        return None
    return db.scalar(select(User).where(User.phone == clean))


def _find_user_by_email(db: Session, email: str) -> User | None:
    clean = str(email or "").strip().lower()
    if not clean:
        return None
    return db.scalar(select(User).where(func.lower(User.email) == clean))


def _find_student_by_referral_code(db: Session, code: str) -> User | None:
    clean = str(code or "").strip().upper()
    if not clean:
        return None
    user = db.scalar(
        select(User).where(User.role == "student", func.upper(User.referral_code) == clean)
    )
    if user:
        return user
    # Fallback for legacy accounts whose referral_code column was not yet backfilled
    students = db.scalars(select(User).where(User.role == "student")).all()
    for s in students:
        generated = generate_student_referral_code(s.id, s.phone).upper()
        if generated == clean:
            return s
    return None


def _serialize_free_passes_for_matcher(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(FreeRegistrationPass)).all()
    return [
        {
            "id": p.id,
            "code": p.code,
            "role": p.role,
            "target_phone": p.target_phone,
            "target_email": p.target_email,
            "max_uses": p.max_uses,
            "used_count": p.used_count,
            "auto_approve_kyc": p.auto_approve_kyc,
            "active": p.active,
        }
        for p in rows
    ]


@router.get("/google-config")
def google_config() -> dict[str, Any]:
    cid = (os.environ.get("GOOGLE_CLIENT_ID") or "").strip()
    return {
        "google_client_id": cid,
        "mode": "google_id_token_verified" if cid else "google_email_lookup",
        "existing_accounts_only": True,
        "auto_create_disabled": True,
    }


@router.post("/google-signin")
async def google_signin(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    role = str(body.get("role") or "").strip().lower()
    if role not in ("student", "shopkeeper"):
        raise HTTPException(
            status_code=400, detail="Account role must be either student or merchant (shopkeeper)."
        )

    email = str(body.get("email") or "").strip().lower()
    google_sub = str(body.get("google_sub")).strip() if body.get("google_sub") else None
    id_token = str(body.get("id_token")).strip() if body.get("id_token") else None
    preferred_lang = str(body.get("preferred_lang") or "en").strip() or "en"

    cid = (os.environ.get("GOOGLE_CLIENT_ID") or "").strip()
    if cid and id_token:
        try:
            url = f"https://oauth2.googleapis.com/tokeninfo?id_token={urllib.parse.quote(id_token, safe='')}"
            with urllib.request.urlopen(url, timeout=10) as resp:
                if resp.status != 200:
                    raise HTTPException(status_code=401, detail="Google ID token verification failed.")
                info = json.loads(resp.read().decode("utf-8", errors="replace"))
            if info.get("aud") != cid:
                raise HTTPException(status_code=401, detail="Google Client ID mismatch.")
            if str(info.get("email_verified", "")).lower() == "false":
                raise HTTPException(status_code=401, detail="Google account email is not verified.")
            email = str(info.get("email") or email).strip().lower()
            google_sub = info.get("sub") or google_sub
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=401, detail="Google ID token verification failed.")

    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="Enter a valid registered Google email address.")

    user = _find_user_by_email(db, email)
    role_label = "Merchant" if role == "shopkeeper" else "Student"

    if not user:
        raise HTTPException(
            status_code=404,
            detail=(
                f"No existing {role_label} account found for {email}. Google Sign-In never creates "
                f"new accounts — please register your {role_label} account first."
            ),
        )

    if user.role != role:
        actual_label = "Merchant" if user.role == "shopkeeper" else "Student"
        raise HTTPException(
            status_code=403,
            detail=(
                f"Role verification failed: {email} is registered as a {actual_label} account, "
                f"not a {role_label} account. Switch to the {actual_label} portal to sign in."
            ),
        )

    if user.permanently_banned or user.account_suspended:
        raise HTTPException(
            status_code=403,
            detail=(
                "This account has been permanently blocked and suspended from PocketShift due to repeated verified safety/policy violations."
                if user.permanently_banned
                else "This account is currently suspended by the administrator."
            ),
        )

    if google_sub:
        user.google_sub = google_sub
    if preferred_lang:
        user.preferred_lang = preferred_lang
    if user.role == "student":
        process_due_student_monthly_renewal(db, user)
    db.commit()
    db.refresh(user)

    token = create_jwt_token({"sub": str(user.id), "role": user.role})
    return {
        "access_token": token,
        "token_type": "bearer",
        "auth_provider": "google",
        "role_verified": user.role,
        "user": serialize_user(user),
    }


@router.post("/student-register")
async def student_register(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    name = str(body.get("name") or "").strip()
    phone = str(body.get("phone") or "").strip()
    inst = str(body.get("institution_type") or "").strip()
    skills = str(body.get("skills") or "").strip()
    loc = str(body.get("location") or "").strip()
    password = str(body.get("password") or "")
    confirm_password = (
        str(body["confirm_password"]) if "confirm_password" in body and body["confirm_password"] is not None else password
    )
    preferred_lang = str(body.get("preferred_lang") or "en").strip() or "en"
    terms_accepted = body.get("terms_accepted") is True
    autopay_enabled = bool(body.get("autopay_enabled"))
    autopay_upi_id = str(body.get("autopay_upi_id") or "").strip()
    autopay_upi_app = str(body.get("autopay_upi_app") or "GPay").strip() or "GPay"
    bank_upi_id = str(body.get("bank_upi_id") or autopay_upi_id or "").strip() or None
    referral_code_input = str(body.get("referral_code") or "").strip().upper()

    if not name or len(phone) < 8:
        raise HTTPException(
            status_code=400, detail="Please enter your full name and valid mobile number."
        )
    if not inst or not skills or not loc:
        raise HTTPException(status_code=400, detail="Please fill in all required student details.")
    if bank_upi_id and ("@" not in bank_upi_id or len(bank_upi_id) < 5):
        raise HTTPException(
            status_code=400,
            detail="Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis, yourname@ybl) for instant Direct UPI shift wages.",
        )
    if not terms_accepted:
        raise HTTPException(
            status_code=400,
            detail="You must review and accept the PocketShift Terms & Conditions to register.",
        )
    if autopay_enabled and ("@" not in autopay_upi_id or len(autopay_upi_id) < 5):
        raise HTTPException(
            status_code=400,
            detail="Enter a valid UPI ID (e.g., yourname@okaxis) to enable Auto-Pay for your ₹100/month membership.",
        )
    pwd_valid, pwd_err = validate_password_strength(password)
    if not pwd_valid:
        raise HTTPException(status_code=400, detail=pwd_err or "Invalid password.")
    if password != confirm_password:
        raise HTTPException(status_code=400, detail="Password and Confirm Password do not match.")

    email_val = str(body.get("email") or "").strip().lower() or None
    if email_val and _find_user_by_email(db, email_val):
        raise HTTPException(
            status_code=409, detail="This email is already registered to an existing account."
        )

    existing = _find_user_by_phone(db, phone)
    if existing:
        if existing.role != "student":
            raise HTTPException(
                status_code=403,
                detail="Role isolation block: This phone number belongs to a Merchant account.",
            )
        raise HTTPException(
            status_code=409,
            detail="This mobile number is already registered. Use Returning Student Login.",
        )

    admin_settings = get_or_init_admin_settings(db)
    free_match = match_free_registration_pass(
        role="student",
        phone=phone,
        email=email_val,
        entered_code="",
        test_mode_enabled=bool(admin_settings.free_registration_test_mode),
        test_mode_auto_kyc=False,
        passes=_serialize_free_passes_for_matcher(db),
    )

    referrer: User | None = None
    if referral_code_input:
        referrer = _find_student_by_referral_code(db, referral_code_input)
        if not referrer:
            raise HTTPException(
                status_code=400,
                detail=(
                    f'Referral code "{referral_code_input}" was not found. '
                    "Double-check your friend's student referral code or leave it blank."
                ),
            )

    now_dt = datetime.now(timezone.utc)
    free_start, free_exp = compute_annual_expiry(None, now_dt) if free_match["waived"] else (None, None)

    user = User(
        name=name,
        phone=phone,
        email=email_val,
        google_sub=None,
        password_hash=hash_password(password),
        role="student",
        institution_type=inst,
        skills=skills,
        location=loc,
        preferred_lang=preferred_lang,
        upi_id=build_upi_id(phone),
        bank_upi_id=bank_upi_id,
        registration_completed=True,
        registration_fee_paid=bool(free_match["waived"]),
        subscription_plan="admin_free_annual" if free_match["waived"] else "student_monthly_100",
        subscription_started_at=free_start,
        subscription_expires_at=free_exp,
        subscription_waived_by_admin=bool(free_match["waived"]),
        terms_accepted=True,
        terms_accepted_at=now_dt,
        autopay_enabled=autopay_enabled,
        autopay_upi_id=autopay_upi_id if autopay_enabled else None,
        autopay_upi_app=autopay_upi_app if autopay_enabled else None,
        autopay_next_charge_at=free_exp if (autopay_enabled and free_exp) else None,
        wallet_balance=0.0,
        total_bank_wages_earned=0.0,
        pocket_shift_credits=0.0,
        referred_by_user_id=referrer.id if referrer else None,
        referral_total_count=0,
        referral_cycle_count=0,
        referral_total_earned=0.0,
        pocket_goal=3000.0,
        upi_outgoing_volume=0.0,
        upi_outgoing_month=current_year_month(now_dt),
        upi_outgoing_monthly_volume=0.0,
        kyc_verified=False,
        kyc_status="not_submitted",
        kyc_verification_mode="not_submitted",
        kyc_provider_message="Tap to select Aadhaar, PAN, or Driving Licence and upload photo proof for Admin Panel verification.",
        kyc_documents_json=json.dumps(create_empty_kyc_documents()),
        account_suspended=False,
    )
    db.add(user)
    db.flush()  # allocate user.id

    user.referral_code = generate_student_referral_code(user.id, phone)
    if autopay_enabled:
        user.autopay_mandate_id = f"PS-AUTOPAY-S{user.id}-{secrets.token_hex(3).upper()}"

    referral_summary: dict[str, Any] | None = None
    if referrer and referrer.id != user.id:
        reward = calculate_student_referral_reward(
            global_referrals_before=admin_settings.total_platform_referrals or 0,
            global_cycle_count_before=admin_settings.global_cycle_count or 0,
            global_reset_threshold=admin_settings.global_reset_threshold,
            student_cycle_count_before=referrer.referral_cycle_count or 0,
        )
        admin_settings.total_platform_referrals = reward["global_referral_number"]
        admin_settings.global_cycle_count = reward["next_global_cycle_count"]
        admin_settings.global_reset_threshold = reward["next_global_reset_threshold"]

        referrer.pocket_shift_credits = round(
            float(referrer.pocket_shift_credits or 0.0) + float(reward["reward_amount_inr"]), 2
        )
        referrer.referral_total_count = int(referrer.referral_total_count or 0) + 1
        referrer.referral_cycle_count = int(reward["next_student_cycle_count"])
        referrer.referral_total_earned = round(
            float(referrer.referral_total_earned or 0.0) + float(reward["reward_amount_inr"]), 2
        )

        ref_record = ReferralReward(
            referrer_user_id=referrer.id,
            referred_user_id=user.id,
            referred_user_name=name,
            referral_code_used=referral_code_input,
            reward_amount_inr=float(reward["reward_amount_inr"]),
            tier=reward["tier"],
            global_referral_number=reward["global_referral_number"],
            student_cycle_step=reward["student_cycle_step_completed"],
            restarted_cycle=bool(reward["restarted_cycle"]),
            note=reward["note"],
        )
        db.add(ref_record)
        db.flush()

        tier_label = (
            "₹25 Direct Bonus — Pocket Shift Credits"
            if reward["tier"] == "milestone_25_over_10"
            else "Pocket Shift Credits"
        )
        record_transaction(
            db,
            referrer.id,
            "credit",
            f"Referral Bonus: {name} joined ({tier_label})",
            float(reward["reward_amount_inr"]),
            "credits@pocketshift",
            f"REF{ref_record.id}",
            None,
        )
        referral_summary = {
            "referrer_name": referrer.name,
            "reward_amount_inr": reward["reward_amount_inr"],
            "tier": reward["tier"],
            "restarted_cycle": bool(reward["restarted_cycle"]),
        }

    if free_match["waived"]:
        if free_match.get("passId") is not None:
            pass_obj = db.get(FreeRegistrationPass, int(free_match["passId"]))
            if pass_obj:
                pass_obj.used_count = int(pass_obj.used_count or 0) + 1
                try:
                    redeemed = json.loads(pass_obj.redeemed_by_json or "[]")
                    if not isinstance(redeemed, list):
                        redeemed = []
                except Exception:
                    redeemed = []
                redeemed.append(user.id)
                pass_obj.redeemed_by_json = json.dumps(redeemed)
        reason_label = (
            "Admin Free Test Mode"
            if free_match["reason"] == "owner_test_mode"
            else (
                f"Admin Allowlist ({free_match.get('passCode') or 'VIP'})"
                if free_match["reason"] == "allowlist_contact"
                else f"Admin Free Pass ({free_match.get('passCode') or 'CODE'})"
            )
        )
        record_transaction(
            db,
            user.id,
            "credit",
            f"{reason_label} — Free Student Pass (₹0 Paid)",
            0.0,
            "admin@pocketshift",
            f"FREEREG{user.id}",
            None,
        )

    db.commit()
    db.refresh(user)

    token = create_jwt_token({"sub": str(user.id), "role": "student"})
    return {
        "access_token": token,
        "token_type": "bearer",
        "free_registration_applied": bool(free_match["waived"]),
        "free_registration_reason": free_match["reason"],
        "free_pass_code_used": free_match["passCode"],
        "referral_applied": bool(referral_summary),
        "referral_summary": referral_summary,
        "user": serialize_user(user),
    }


@router.post("/student-login")
async def student_login(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    identifier = str(body.get("identifier") or body.get("phone") or body.get("email") or "").strip()
    password = str(body.get("password") or "")

    if not identifier or not password:
        raise HTTPException(
            status_code=400, detail="Enter your registered mobile number (or email) and password."
        )

    user = (
        _find_user_by_email(db, identifier.lower())
        if "@" in identifier
        else _find_user_by_phone(db, identifier)
    )
    if not user:
        raise HTTPException(status_code=401, detail="Invalid mobile/email or password.")
    if user.role != "student":
        raise HTTPException(
            status_code=403,
            detail="Role isolation block: This account belongs to a Merchant, not a Student.",
        )
    if user.permanently_banned or user.account_suspended:
        raise HTTPException(
            status_code=403, detail="This student account has been suspended by the administrator."
        )
    if not user.password_hash:
        raise HTTPException(
            status_code=403,
            detail="This legacy account does not have a password yet. Sign in with Google or contact admin to set a password.",
        )
    if not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid mobile/email or password.")

    preferred_lang = str(body.get("preferred_lang") or "").strip()
    if preferred_lang:
        user.preferred_lang = preferred_lang
        db.commit()
    process_due_student_monthly_renewal(db, user)
    db.refresh(user)

    token = create_jwt_token({"sub": str(user.id), "role": "student"})
    return {"access_token": token, "token_type": "bearer", "user": serialize_user(user)}


@router.post("/merchant-register")
async def merchant_register(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    name = str(body.get("name") or "").strip()
    phone = str(body.get("phone") or "").strip()
    shop_name = str(body.get("business_name") or "").strip()
    loc = str(body.get("location") or "").strip() or "Kochi"
    password = str(body.get("password") or "")
    confirm_password = (
        str(body["confirm_password"]) if "confirm_password" in body and body["confirm_password"] is not None else password
    )
    preferred_lang = str(body.get("preferred_lang") or "en").strip() or "en"
    terms_accepted = body.get("terms_accepted") is True
    autopay_enabled = bool(body.get("autopay_enabled"))
    autopay_upi_id = str(body.get("autopay_upi_id") or "").strip()
    autopay_upi_app = str(body.get("autopay_upi_app") or "GPay").strip() or "GPay"

    if not shop_name or not name or len(phone) < 8:
        raise HTTPException(
            status_code=400, detail="Business name, owner name, and valid phone are required."
        )
    if not terms_accepted:
        raise HTTPException(
            status_code=400,
            detail="You must review and accept the PocketShift Terms & Conditions to register.",
        )
    if autopay_enabled and ("@" not in autopay_upi_id or len(autopay_upi_id) < 5):
        raise HTTPException(
            status_code=400,
            detail="Enter a valid UPI ID (e.g., business@okicici) to enable Year 2 Auto-Pay renewal.",
        )
    pwd_valid, pwd_err = validate_password_strength(password)
    if not pwd_valid:
        raise HTTPException(status_code=400, detail=pwd_err or "Invalid password.")
    if password != confirm_password:
        raise HTTPException(status_code=400, detail="Password and Confirm Password do not match.")

    existing = _find_user_by_phone(db, phone)
    if existing:
        if existing.role != "shopkeeper":
            raise HTTPException(
                status_code=403,
                detail="Role isolation block: This phone number belongs to a Student account.",
            )
        raise HTTPException(
            status_code=409,
            detail="This business phone is already registered. Use Returning Merchant Login.",
        )

    email_val = str(body.get("email") or "").strip().lower() or None
    if email_val and _find_user_by_email(db, email_val):
        raise HTTPException(
            status_code=409, detail="This email is already registered to another account."
        )

    admin_settings = get_or_init_admin_settings(db)
    free_match = match_free_registration_pass(
        role="shopkeeper",
        phone=phone,
        email=email_val,
        entered_code="",
        test_mode_enabled=bool(admin_settings.free_registration_test_mode),
        test_mode_auto_kyc=False,
        passes=_serialize_free_passes_for_matcher(db),
    )

    now_dt = datetime.now(timezone.utc)
    yr1_start, yr1_exp = compute_annual_expiry(None, now_dt)

    user = User(
        name=name,
        phone=phone,
        email=email_val,
        google_sub=None,
        password_hash=hash_password(password),
        role="shopkeeper",
        business_name=shop_name,
        location=loc,
        preferred_lang=preferred_lang,
        registration_completed=True,
        registration_fee_paid=True,
        subscription_plan="admin_free_annual" if free_match["waived"] else "merchant_year1_free",
        subscription_started_at=yr1_start,
        subscription_expires_at=yr1_exp,
        subscription_waived_by_admin=bool(free_match["waived"]),
        terms_accepted=True,
        terms_accepted_at=now_dt,
        autopay_enabled=autopay_enabled,
        autopay_upi_id=autopay_upi_id if autopay_enabled else None,
        autopay_upi_app=autopay_upi_app if autopay_enabled else None,
        autopay_next_charge_at=yr1_exp if autopay_enabled else None,
        upi_id=build_upi_id(phone),
        wallet_balance=0.0,
        total_bank_wages_earned=0.0,
        pocket_shift_credits=0.0,
        pocket_goal=3000.0,
        upi_outgoing_volume=0.0,
        upi_outgoing_month=current_year_month(now_dt),
        upi_outgoing_monthly_volume=0.0,
        kyc_verified=False,
        kyc_status="not_submitted",
        kyc_verification_mode="not_submitted",
        kyc_provider_message="Tap to select Aadhaar, PAN, or Driving Licence and upload photo proof for Admin Panel verification.",
        kyc_documents_json=json.dumps(create_empty_kyc_documents()),
        account_suspended=False,
    )
    db.add(user)
    db.flush()

    if autopay_enabled:
        user.autopay_mandate_id = f"PS-AUTOPAY-M{user.id}-{secrets.token_hex(3).upper()}"

    if free_match["waived"] and free_match.get("passId") is not None:
        pass_obj = db.get(FreeRegistrationPass, int(free_match["passId"]))
        if pass_obj:
            pass_obj.used_count = int(pass_obj.used_count or 0) + 1
            try:
                redeemed = json.loads(pass_obj.redeemed_by_json or "[]")
                if not isinstance(redeemed, list):
                    redeemed = []
            except Exception:
                redeemed = []
            redeemed.append(user.id)
            pass_obj.redeemed_by_json = json.dumps(redeemed)

    db.commit()
    db.refresh(user)

    token = create_jwt_token({"sub": str(user.id), "role": "shopkeeper"})
    return {
        "access_token": token,
        "token_type": "bearer",
        "free_registration_applied": bool(free_match["waived"]),
        "user": serialize_user(user),
    }


@router.post("/merchant-login")
async def merchant_login(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    identifier = str(body.get("identifier") or body.get("phone") or body.get("email") or "").strip()
    password = str(body.get("password") or "")
    if not identifier or not password:
        raise HTTPException(
            status_code=400, detail="Enter your registered business phone (or email) and password."
        )

    user = (
        _find_user_by_email(db, identifier.lower())
        if "@" in identifier
        else _find_user_by_phone(db, identifier)
    )
    if not user:
        raise HTTPException(status_code=401, detail="Invalid business phone/email or password.")
    if user.role != "shopkeeper":
        raise HTTPException(
            status_code=403,
            detail="Role isolation block: This account belongs to a Student, not a Merchant.",
        )
    if user.permanently_banned or user.account_suspended:
        raise HTTPException(
            status_code=403,
            detail=(
                "This merchant account has been permanently blocked and suspended from PocketShift due to repeated verified safety/policy violations."
                if user.permanently_banned
                else "This merchant account has been suspended by the administrator."
            ),
        )
    if not user.password_hash or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid business phone/email or password.")

    preferred_lang = str(body.get("preferred_lang") or "").strip()
    if preferred_lang:
        user.preferred_lang = preferred_lang
        db.commit()
        db.refresh(user)

    token = create_jwt_token({"sub": str(user.id), "role": "shopkeeper"})
    return {"access_token": token, "token_type": "bearer", "user": serialize_user(user)}


@router.post("/merchant-entry")
async def merchant_entry(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    phone = str(body.get("phone") or "").strip()
    password = str(body.get("password") or "")
    if not password:
        raise HTTPException(
            status_code=400,
            detail="Password is required. Please use Merchant Registration or Login.",
        )
    existing = _find_user_by_phone(db, phone)
    if existing:
        if existing.role != "shopkeeper":
            raise HTTPException(
                status_code=403, detail="Role isolation block: Phone belongs to a Student account."
            )
        if not existing.password_hash or not verify_password(password, existing.password_hash):
            raise HTTPException(status_code=401, detail="Invalid password for this merchant account.")
        token = create_jwt_token({"sub": str(existing.id), "role": "shopkeeper"})
        return {"access_token": token, "token_type": "bearer", "user": serialize_user(existing)}
    raise HTTPException(
        status_code=404, detail="Merchant account not found. Please register with a password first."
    )


@router.post("/set-language")
async def set_language(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    user.preferred_lang = str(body.get("preferred_lang") or "en")
    db.commit()
    db.refresh(user)
    return {"user": serialize_user(user)}


@router.get("/me")
def get_me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    if user.role == "student":
        process_due_student_monthly_renewal(db, user)
        db.refresh(user)
    return {"user": serialize_user(user)}


@router.post("/admin-handoff-exchange")
async def admin_handoff_exchange(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    code = str(body.get("code") or "").strip()
    raw_expected = str(body.get("expected_role") or "").strip().lower()
    expected_role = raw_expected if raw_expected in ("student", "shopkeeper") else None

    if not code or len(code) < 16:
        raise HTTPException(status_code=400, detail="Invalid or missing admin entry handoff code.")

    handoff = consume_admin_handoff_code(code, expected_role)
    if not handoff:
        raise HTTPException(
            status_code=401,
            detail="This admin entry link has expired or has already been used. Launch portal entry again from the Admin Panel.",
        )

    user = db.get(User, int(handoff["user_id"]))
    if not user:
        raise HTTPException(status_code=404, detail="Target account no longer exists.")

    if user.role == "student":
        process_due_student_monthly_renewal(db, user)
        db.refresh(user)

    token = create_jwt_token({"sub": str(user.id), "role": user.role})
    return {
        "access_token": token,
        "token_type": "bearer",
        "admin_entry": True,
        "admin_email": handoff["admin_email"],
        "user": serialize_user(user),
    }


@router.post("/update-profile")
async def update_profile(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    name = str(body.get("name") or "").strip() if "name" in body else user.name
    if not name or len(name) < 2 or len(name) > 100:
        raise HTTPException(
            status_code=400, detail="Please enter a valid full name (2–100 characters)."
        )

    phone = str(body.get("phone") or "").strip() if "phone" in body else user.phone
    if not phone or len(phone) < 8 or len(phone) > 20:
        raise HTTPException(
            status_code=400, detail="Please enter a valid mobile number (at least 8 digits)."
        )
    existing_phone = _find_user_by_phone(db, phone)
    if existing_phone and existing_phone.id != user.id:
        raise HTTPException(
            status_code=409,
            detail="This mobile number is already linked to another PocketShift account.",
        )

    email_val: str | None = user.email
    if "email" in body:
        raw_email = str(body.get("email") or "").strip().lower()
        if raw_email:
            if "@" not in raw_email or len(raw_email) < 5 or re.search(r"\s", raw_email):
                raise HTTPException(status_code=400, detail="Please enter a valid email address.")
            existing_email = _find_user_by_email(db, raw_email)
            if existing_email and existing_email.id != user.id:
                raise HTTPException(
                    status_code=409,
                    detail="This email address is already linked to another PocketShift account.",
                )
            email_val = raw_email
        else:
            email_val = None

    location = str(body.get("location") or "").strip() if "location" in body else user.location
    if not location or len(location) < 2:
        raise HTTPException(status_code=400, detail="Please enter your town or city.")

    if user.role == "student":
        inst = (
            str(body.get("institution_type") or "").strip()
            if "institution_type" in body
            else (user.institution_type or "")
        )
        skills = str(body.get("skills") or "").strip() if "skills" in body else (user.skills or "")
        if not inst or not skills:
            raise HTTPException(
                status_code=400, detail="College/Institution and Key Skills are required."
            )
        if "bank_upi_id" in body:
            bank_upi = str(body.get("bank_upi_id") or "").strip()
            if bank_upi and ("@" not in bank_upi or len(bank_upi) < 5 or re.search(r"\s", bank_upi)):
                raise HTTPException(
                    status_code=400,
                    detail="Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis) or leave it blank.",
                )
            user.bank_upi_id = bank_upi or None
        user.institution_type = inst
        user.skills = skills
    elif user.role == "shopkeeper":
        business_name = (
            str(body.get("business_name") or "").strip()
            if "business_name" in body
            else (user.business_name or "")
        )
        if not business_name or len(business_name) < 2 or len(business_name) > 120:
            raise HTTPException(status_code=400, detail="Please enter a valid Business / Shop Name.")
        if "autopay_upi_id" in body:
            upi = str(body.get("autopay_upi_id") or "").strip()
            if upi and ("@" not in upi or len(upi) < 5 or re.search(r"\s", upi)):
                raise HTTPException(
                    status_code=400,
                    detail="Enter a valid Business UPI ID (e.g., business@okicici) or leave it blank.",
                )
            user.autopay_upi_id = upi or None
        if "autopay_upi_app" in body:
            app = str(body.get("autopay_upi_app") or "").strip()
            if app:
                user.autopay_upi_app = app
        user.business_name = business_name

    user.name = name
    if phone != user.phone:
        user.phone = phone
        user.upi_id = build_upi_id(phone)
    user.email = email_val
    user.location = location

    db.commit()
    db.refresh(user)
    return {
        "message": "Profile updated successfully!",
        "user": serialize_user(user),
    }


@router.get("/kyc-status")
def kyc_status(user: User = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "kyc_status": user.kyc_status,
        "kyc_verified": bool(user.kyc_status == "verified" and user.kyc_verified),
        "kyc_selected_doc_type": user.kyc_selected_doc_type,
        "has_kyc_photo_proof": bool(user.kyc_photo_proof_file),
        "kyc_provider_ref": user.kyc_provider_ref,
        "kyc_provider_message": user.kyc_provider_message,
        "kyc_verification_mode": user.kyc_verification_mode,
        "kyc_review_note": user.kyc_review_note,
        "kyc_documents": load_user_kyc_documents(user),
        "provider_mode": "admin_panel_only",
        "user": serialize_user(user),
    }


@router.post("/kyc-update")
async def kyc_update(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    result = submit_kyc_verification(user, body)
    db.commit()
    db.refresh(user)

    if not result.get("ok"):
        raise HTTPException(
            status_code=int(result.get("httpStatus") or 400),
            detail=result.get("detail") or "KYC submission failed.",
        )

    return {
        "message": result.get("message"),
        "kyc_status": user.kyc_status,
        "kyc_verified": bool(user.kyc_verified),
        "kyc_selected_doc_type": user.kyc_selected_doc_type,
        "has_kyc_photo_proof": bool(user.kyc_photo_proof_file),
        "kyc_provider_ref": user.kyc_provider_ref,
        "user": serialize_user(user),
    }


@router.post("/kyc-check-status")
def kyc_check_status(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    result = check_or_confirm_kyc_provider_status(user)
    db.commit()
    db.refresh(user)

    if not result.get("ok"):
        return JSONResponse(
            status_code=int(result.get("httpStatus") or 400),
            content={"detail": result.get("detail"), "user": serialize_user(user)},
        )

    return {
        "message": result.get("message"),
        "kyc_status": user.kyc_status,
        "kyc_verified": bool(user.kyc_verified),
        "user": serialize_user(user),
    }
