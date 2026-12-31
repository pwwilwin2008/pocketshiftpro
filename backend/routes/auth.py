"""Authentication, registration, profile editing, account deletion, admin handoff, and KYC routes (/api/auth/*)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.config import (
    get_app_public_url,
    get_smtp_config,
    is_production,
    is_smtp_configured,
    is_whatsapp_reverse_otp_required,
)
from backend.database import get_db
from backend.reverse_otp import consume_verified_reverse_otp_challenge, normalize_e164_phone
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
    enforce_account_rate_limit,
    enforce_rate_limit,
    get_current_user,
    get_or_init_admin_settings,
    kyc_upload_rate_limiter,
    log_admin_audit,
    login_backoff,
    password_reset_rate_limiter,
    process_due_student_monthly_renewal,
    read_json_body,
    record_transaction,
    serialize_user,
    to_iso_z,
)
from backend.kyc import (
    check_or_confirm_kyc_provider_status,
    create_empty_kyc_documents,
    delete_kyc_photo_proof,
    delete_student_resume_pdf,
    load_user_kyc_documents,
    read_student_resume_pdf,
    submit_kyc_verification,
    validate_and_save_student_resume_pdf,
)
from backend.models import (
    AdminSupportSession,
    FreeRegistrationPass,
    PasswordResetToken,
    ReferralReward,
    Shift,
    ShiftApplication,
    User,
)
from backend.security import (
    consume_persistent_handoff_token,
    create_jwt_token,
    decode_jwt_token,
    hash_password,
    validate_password_strength,
    verify_firebase_id_token_via_rest,
    verify_google_id_token_via_rest,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _normalize_phone_digits(phone: str) -> str:
    digits = re.sub(r"\D", "", str(phone or ""))
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits


def _find_user_by_phone(db: Session, phone: str) -> User | None:
    clean = str(phone or "").strip()
    if not clean:
        return None
    exact = db.scalar(select(User).where(User.phone == clean))
    if exact:
        return exact
    norm = _normalize_phone_digits(clean)
    if len(norm) == 10:
        for variant in (norm, f"+91{norm}", f"91{norm}", f"0{norm}"):
            match = db.scalar(select(User).where(User.phone == variant))
            if match:
                return match
    return None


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
        "mode": "google_id_token_verified" if cid else "disabled",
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

    id_token = str(body.get("id_token") or "").strip()
    preferred_lang = str(body.get("preferred_lang") or "en").strip() or "en"

    # Always require and cryptographically verify a real Google or Firebase ID token.
    # Raw email-only login without a verified ID token is strictly rejected.
    if not id_token:
        raise HTTPException(
            status_code=401,
            detail="A verified Google Sign-In token is required. Use mobile + password login if Google Sign-In is not configured.",
        )

    cid = (os.environ.get("GOOGLE_CLIENT_ID") or "").strip()
    verified_email = ""
    verified_sub: str | None = None

    if cid:
        g_res = verify_google_id_token_via_rest(id_token, cid)
        if not g_res.get("ok") or not g_res.get("email") or not g_res.get("email_verified"):
            raise HTTPException(
                status_code=401,
                detail=str(g_res.get("error") or "Google ID token verification failed."),
            )
        verified_email = str(g_res["email"]).strip().lower()
        verified_sub = str(g_res.get("sub") or "") or None
    else:
        fb_res = verify_firebase_id_token_via_rest(id_token)
        if not fb_res.get("ok") or not fb_res.get("email"):
            raise HTTPException(
                status_code=401,
                detail=str(fb_res.get("error") or "Google Sign-In verification failed."),
            )
        if not fb_res.get("email_verified"):
            raise HTTPException(
                status_code=403,
                detail="Your Google account email must be verified before signing in.",
            )
        verified_email = str(fb_res["email"]).strip().lower()
        verified_sub = str(fb_res.get("uid") or "") or None

    user = _find_user_by_email(db, verified_email)
    role_label = "Merchant" if role == "shopkeeper" else "Student"

    if not user or user.deleted_at is not None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"No existing {role_label} account found for this verified Google account. Google Sign-In never creates "
                f"new accounts — please register your {role_label} account first."
            ),
        )

    if user.role != role:
        actual_label = "Merchant" if user.role == "shopkeeper" else "Student"
        raise HTTPException(
            status_code=403,
            detail=(
                f"Role verification failed: this Google account is registered as a {actual_label} account, "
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

    # Prevent account takeover / silent rebinding to a different Google or Firebase subject ID.
    if verified_sub:
        if user.google_sub and user.google_sub != verified_sub:
            raise HTTPException(
                status_code=409,
                detail="This PocketShift account is already linked to a different Google account.",
            )
        if getattr(user, "firebase_uid", None) and user.firebase_uid != verified_sub:
            raise HTTPException(
                status_code=409,
                detail="This PocketShift account is already linked to a different Firebase/Google account.",
            )
        existing_sub_owner = db.scalar(
            select(User).where(User.google_sub == verified_sub, User.id != user.id)
        )
        if existing_sub_owner:
            raise HTTPException(
                status_code=409,
                detail="This Google account is already linked to another PocketShift account.",
            )
        if not user.google_sub:
            user.google_sub = verified_sub
    user.email_verified = True
    if preferred_lang:
        user.preferred_lang = preferred_lang
    user.last_login_at = datetime.now(timezone.utc)
    if user.role == "student":
        process_due_student_monthly_renewal(db, user)
    db.commit()
    db.refresh(user)

    token = create_jwt_token(
        {"sub": str(user.id), "role": user.role, "sv": int(getattr(user, "token_version", 1) or 1)}
    )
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

    name = str(body.get("name") or "").strip()[:100]
    phone = str(body.get("phone") or "").strip()[:20]
    inst = str(body.get("institution_type") or "").strip()[:140]
    skills = str(body.get("skills") or "").strip()[:260]
    loc = str(body.get("location") or "").strip()[:120]
    password = str(body.get("password") or "")
    confirm_password = (
        str(body["confirm_password"])
        if "confirm_password" in body and body["confirm_password"] is not None
        else password
    )
    preferred_lang = str(body.get("preferred_lang") or "en").strip()[:10] or "en"
    terms_accepted = body.get("terms_accepted") is True
    autopay_enabled = bool(body.get("autopay_enabled"))
    autopay_upi_id = str(body.get("autopay_upi_id") or "").strip()[:120]
    autopay_upi_app = str(body.get("autopay_upi_app") or "GPay").strip()[:40] or "GPay"
    bank_upi_id = str(body.get("bank_upi_id") or autopay_upi_id or "").strip()[:120] or None
    referral_code_input = str(body.get("referral_code") or "").strip().upper()[:40]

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

    email_val = str(body.get("email") or "").strip().lower()[:160] or None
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

    referrer: User | None = None
    if referral_code_input:
        referrer = _find_student_by_referral_code(db, referral_code_input)
        if not referrer or referrer.deleted_at is not None:
            raise HTTPException(
                status_code=400,
                detail=(
                    f'Referral code "{referral_code_input}" was not found. '
                    "Double-check your friend's student referral code or leave it blank."
                ),
            )

    wa_verify_id = str(body.get("wa_verify_id") or "").strip()[:64]
    wa_claim_token = str(body.get("wa_claim_token") or "").strip()[:128]
    phone_country_code = str(body.get("phone_country_code") or "IN").strip()[:8]
    phone_e164 = normalize_e164_phone(phone, phone_country_code)
    wa_phone_verified = False
    if wa_verify_id or wa_claim_token:
        wa_phone_verified = consume_verified_reverse_otp_challenge(
            db,
            challenge_id=wa_verify_id,
            claim_token=wa_claim_token,
            role="student",
            phone_e164=phone_e164,
        )
        if not wa_phone_verified:
            db.rollback()
            raise HTTPException(
                status_code=403,
                detail="WhatsApp phone verification is invalid, expired, already used, or does not match this mobile number.",
            )
    elif is_whatsapp_reverse_otp_required():
        raise HTTPException(
            status_code=403,
            detail="Please verify your mobile number via WhatsApp before creating your Student account.",
        )

    admin_settings = get_or_init_admin_settings(db)
    # Free-registration test mode is disabled in production.
    test_mode_active = (not is_production()) and bool(admin_settings.free_registration_test_mode)
    free_match = match_free_registration_pass(
        role="student",
        phone=phone,
        email=email_val,
        entered_code="",
        test_mode_enabled=test_mode_active,
        test_mode_auto_kyc=False,
        passes=_serialize_free_passes_for_matcher(db),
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
        phone_verified=wa_phone_verified,
        phone_verified_at=now_dt if wa_phone_verified else None,
        phone_verification_method="whatsapp_reverse_otp" if wa_phone_verified else None,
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
    db.flush()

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

    token = create_jwt_token(
        {"sub": str(user.id), "role": "student", "sv": int(getattr(user, "token_version", 1) or 1)}
    )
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
    body = await read_json_body(request)

    identifier = str(body.get("identifier") or body.get("phone") or body.get("email") or "").strip()
    password = str(body.get("password") or "")
    enforce_account_rate_limit(auth_rate_limiter, request, f"student:{identifier}", "authentication")

    if not identifier or not password:
        raise HTTPException(
            status_code=400, detail="Enter your registered mobile number (or email) and password."
        )

    backoff_key = f"student:{identifier.lower()}"
    ok_bo, wait_sec = login_backoff.check(backoff_key)
    if not ok_bo:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed sign-in attempts. Please wait {wait_sec}s before trying again.",
            headers={"Retry-After": str(wait_sec)},
        )

    user = (
        _find_user_by_email(db, identifier.lower())
        if "@" in identifier
        else _find_user_by_phone(db, identifier)
    )
    if not user or user.deleted_at is not None:
        login_backoff.record_failure(backoff_key)
        raise HTTPException(status_code=401, detail="Invalid mobile/email or password.")
    if user.role != "student":
        login_backoff.record_failure(backoff_key)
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
        delay = login_backoff.record_failure(backoff_key)
        headers = {"Retry-After": str(delay)} if delay else None
        raise HTTPException(status_code=401, detail="Invalid mobile/email or password.", headers=headers)

    login_backoff.clear(backoff_key)
    preferred_lang = str(body.get("preferred_lang") or "").strip()[:10]
    if preferred_lang:
        user.preferred_lang = preferred_lang
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    process_due_student_monthly_renewal(db, user)
    db.refresh(user)

    token = create_jwt_token(
        {"sub": str(user.id), "role": "student", "sv": int(getattr(user, "token_version", 1) or 1)}
    )
    return {"access_token": token, "token_type": "bearer", "user": serialize_user(user)}


@router.post("/merchant-register")
async def merchant_register(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)

    name = str(body.get("name") or "").strip()[:100]
    phone = str(body.get("phone") or "").strip()[:20]
    shop_name = str(body.get("business_name") or "").strip()[:120]
    loc = str(body.get("location") or "").strip()[:120] or "Kochi"
    password = str(body.get("password") or "")
    confirm_password = (
        str(body["confirm_password"])
        if "confirm_password" in body and body["confirm_password"] is not None
        else password
    )
    preferred_lang = str(body.get("preferred_lang") or "en").strip()[:10] or "en"
    terms_accepted = body.get("terms_accepted") is True
    autopay_enabled = bool(body.get("autopay_enabled"))
    autopay_upi_id = str(body.get("autopay_upi_id") or "").strip()[:120]
    autopay_upi_app = str(body.get("autopay_upi_app") or "GPay").strip()[:40] or "GPay"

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

    email_val = str(body.get("email") or "").strip().lower()[:160] or None
    if email_val and _find_user_by_email(db, email_val):
        raise HTTPException(
            status_code=409, detail="This email is already registered to another account."
        )

    wa_verify_id = str(body.get("wa_verify_id") or "").strip()[:64]
    wa_claim_token = str(body.get("wa_claim_token") or "").strip()[:128]
    phone_country_code = str(body.get("phone_country_code") or "IN").strip()[:8]
    phone_e164 = normalize_e164_phone(phone, phone_country_code)
    wa_phone_verified = False
    if wa_verify_id or wa_claim_token:
        wa_phone_verified = consume_verified_reverse_otp_challenge(
            db,
            challenge_id=wa_verify_id,
            claim_token=wa_claim_token,
            role="shopkeeper",
            phone_e164=phone_e164,
        )
        if not wa_phone_verified:
            db.rollback()
            raise HTTPException(
                status_code=403,
                detail="WhatsApp phone verification is invalid, expired, already used, or does not match this business phone.",
            )
    elif is_whatsapp_reverse_otp_required():
        raise HTTPException(
            status_code=403,
            detail="Please verify your business phone via WhatsApp before creating your Merchant account.",
        )

    admin_settings = get_or_init_admin_settings(db)
    test_mode_active = (not is_production()) and bool(admin_settings.free_registration_test_mode)
    free_match = match_free_registration_pass(
        role="shopkeeper",
        phone=phone,
        email=email_val,
        entered_code="",
        test_mode_enabled=test_mode_active,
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
        phone_verified=wa_phone_verified,
        phone_verified_at=now_dt if wa_phone_verified else None,
        phone_verification_method="whatsapp_reverse_otp" if wa_phone_verified else None,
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

    token = create_jwt_token(
        {"sub": str(user.id), "role": "shopkeeper", "sv": int(getattr(user, "token_version", 1) or 1)}
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "free_registration_applied": bool(free_match["waived"]),
        "user": serialize_user(user),
    }


@router.post("/merchant-login")
async def merchant_login(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    body = await read_json_body(request)

    identifier = str(body.get("identifier") or body.get("phone") or body.get("email") or "").strip()
    password = str(body.get("password") or "")
    enforce_account_rate_limit(auth_rate_limiter, request, f"merchant:{identifier}", "authentication")
    if not identifier or not password:
        raise HTTPException(
            status_code=400, detail="Enter your registered business phone (or email) and password."
        )

    backoff_key = f"merchant:{identifier.lower()}"
    ok_bo, wait_sec = login_backoff.check(backoff_key)
    if not ok_bo:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed sign-in attempts. Please wait {wait_sec}s before trying again.",
            headers={"Retry-After": str(wait_sec)},
        )

    user = (
        _find_user_by_email(db, identifier.lower())
        if "@" in identifier
        else _find_user_by_phone(db, identifier)
    )
    if not user or user.deleted_at is not None:
        login_backoff.record_failure(backoff_key)
        raise HTTPException(status_code=401, detail="Invalid business phone/email or password.")
    if user.role != "shopkeeper":
        login_backoff.record_failure(backoff_key)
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
        delay = login_backoff.record_failure(backoff_key)
        headers = {"Retry-After": str(delay)} if delay else None
        raise HTTPException(status_code=401, detail="Invalid business phone/email or password.", headers=headers)

    login_backoff.clear(backoff_key)
    preferred_lang = str(body.get("preferred_lang") or "").strip()[:10]
    if preferred_lang:
        user.preferred_lang = preferred_lang
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    token = create_jwt_token(
        {"sub": str(user.id), "role": "shopkeeper", "sv": int(getattr(user, "token_version", 1) or 1)}
    )
    return {"access_token": token, "token_type": "bearer", "user": serialize_user(user)}


@router.post("/merchant-entry")
async def merchant_entry(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    body = await read_json_body(request)

    phone = str(body.get("phone") or "").strip()
    password = str(body.get("password") or "")
    enforce_account_rate_limit(auth_rate_limiter, request, f"merchant:{phone}", "authentication")
    if not password:
        raise HTTPException(
            status_code=400,
            detail="Password is required. Please use Merchant Registration or Login.",
        )
    backoff_key = f"merchant:{phone.lower()}"
    ok_bo, wait_sec = login_backoff.check(backoff_key)
    if not ok_bo:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed sign-in attempts. Please wait {wait_sec}s before trying again.",
            headers={"Retry-After": str(wait_sec)},
        )
    existing = _find_user_by_phone(db, phone)
    if existing and existing.deleted_at is None:
        if existing.role != "shopkeeper":
            login_backoff.record_failure(backoff_key)
            raise HTTPException(
                status_code=403, detail="Role isolation block: Phone belongs to a Student account."
            )
        if existing.permanently_banned or existing.account_suspended:
            raise HTTPException(
                status_code=403,
                detail=(
                    "This merchant account has been permanently blocked and suspended from PocketShift."
                    if existing.permanently_banned
                    else "This merchant account has been suspended by the administrator."
                ),
            )
        if not existing.password_hash or not verify_password(password, existing.password_hash):
            delay = login_backoff.record_failure(backoff_key)
            headers = {"Retry-After": str(delay)} if delay else None
            raise HTTPException(status_code=401, detail="Invalid password for this merchant account.", headers=headers)
        login_backoff.clear(backoff_key)
        existing.last_login_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(existing)
        token = create_jwt_token(
            {"sub": str(existing.id), "role": "shopkeeper", "sv": int(getattr(existing, "token_version", 1) or 1)}
        )
        return {"access_token": token, "token_type": "bearer", "user": serialize_user(existing)}
    login_backoff.record_failure(backoff_key)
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
    user.preferred_lang = str(body.get("preferred_lang") or "en")[:10]
    db.commit()
    db.refresh(user)
    return {"user": serialize_user(user)}


@router.get("/me")
def get_me(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role == "student" and not getattr(request.state, "is_support_session", False):
        process_due_student_monthly_renewal(db, user)
        db.refresh(user)
    return {"user": serialize_user(user)}


@router.delete("/account")
@router.post("/delete-account")
async def delete_my_account(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Permanently delete personal data and deactivate the user's account."""
    enforce_rate_limit(auth_rate_limiter, request, "account deletion")
    body = await read_json_body(request)

    if user.password_hash:
        password = str(body.get("password") or "")
        if not password or not verify_password(password, user.password_hash):
            raise HTTPException(
                status_code=401,
                detail="Please enter your current password to confirm permanent account deletion.",
            )

    # Remove stored KYC photo proofs (front/back), merchant business proof, and student resume PDF
    if user.kyc_photo_proof_file:
        delete_kyc_photo_proof(user.kyc_photo_proof_file)
    if getattr(user, "kyc_back_photo_proof_file", None):
        delete_kyc_photo_proof(user.kyc_back_photo_proof_file)
    if getattr(user, "business_proof_file", None):
        delete_kyc_photo_proof(user.business_proof_file)
    if getattr(user, "resume_file", None):
        delete_student_resume_pdf(user.resume_file)

    # Close any open merchant shifts
    if user.role == "shopkeeper":
        open_shifts = db.scalars(
            select(Shift).where(Shift.merchant_id == user.id, Shift.status == "open")
        ).all()
        for s in open_shifts:
            s.status = "expired"

    # Scrub all personal identifiers while preserving referential integrity on financial ledger rows
    now_dt = datetime.now(timezone.utc)
    user.name = "Deleted User"
    user.business_name = "Deleted Business" if user.role == "shopkeeper" else None
    user.phone = f"deleted_{user.id}_{secrets.token_hex(3)}"
    user.email = None
    user.google_sub = None
    user.firebase_uid = None
    user.password_hash = None
    user.institution_type = None
    user.skills = None
    user.location = "Deleted"
    user.upi_id = None
    user.bank_upi_id = None
    user.autopay_enabled = False
    user.autopay_upi_id = None
    user.autopay_upi_app = None
    user.autopay_mandate_id = None
    user.aadhaar_number = None
    user.pan_number = None
    user.driving_license = None
    user.dob = None
    user.email_verified = False
    user.kyc_original_number_enc = None
    user.kyc_masked_number = None
    user.kyc_photo_proof_file = None
    user.kyc_photo_proof_mime = None
    user.kyc_back_photo_proof_file = None
    user.kyc_back_photo_proof_mime = None
    user.business_reg_type = None
    user.business_reg_number = None
    user.business_proof_file = None
    user.business_proof_mime = None
    user.kyc_documents_json = json.dumps(create_empty_kyc_documents())
    user.kyc_verified = False
    user.kyc_status = "not_submitted"
    user.resume_file = None
    user.resume_filename = None
    user.resume_uploaded_at = None
    user.account_suspended = True
    user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
    user.deleted_at = now_dt

    db.commit()
    return {
        "deleted": True,
        "message": "Your PocketShift account and personal data (including KYC photo proof and resume PDF) have been permanently deleted.",
    }


def _exchange_support_session_code(
    code: str,
    expected_role: str | None,
    request: Request,
    db: Session,
) -> dict[str, Any]:
    if not code or len(code) < 16:
        raise HTTPException(status_code=400, detail="Invalid or missing admin support session code.")

    handoff = consume_persistent_handoff_token(db, code, expected_role)
    if not handoff:
        raise HTTPException(
            status_code=401,
            detail="This admin support link has expired or has already been used. Launch View as Customer again from the Admin Panel.",
        )

    user = db.get(User, int(handoff["user_id"]))
    if not user or user.deleted_at is not None:
        raise HTTPException(status_code=404, detail="Target customer account no longer exists.")

    sid = handoff.get("support_session_id")
    sess: AdminSupportSession | None = db.get(AdminSupportSession, sid) if sid else None
    now_dt = datetime.now(timezone.utc)
    if not sess or not sess.is_active or sess.ended_at is not None or int(sess.target_user_id) != user.id:
        raise HTTPException(
            status_code=401,
            detail="Admin support session is no longer active. Please start a new session from the Admin Panel.",
        )
    exp_dt = sess.expires_at
    if exp_dt.tzinfo is None:
        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    if exp_dt <= now_dt:
        sess.is_active = False
        sess.ended_at = now_dt
        db.commit()
        raise HTTPException(status_code=401, detail="Admin support session has expired.")

    remaining_seconds = max(1, int((exp_dt - now_dt).total_seconds()))
    token = create_jwt_token(
        {
            "sub": str(user.id),
            "role": user.role,
            "scope": "admin_support_session",
            "sid": sess.id,
            "admin_email": sess.admin_email,
            "read_only": True,
        },
        expires_seconds=remaining_seconds,
    )
    log_admin_audit(
        db,
        actor_email=sess.admin_email,
        actor_role=sess.admin_role,
        action="support_session_opened",
        request=request,
        target_user_id=user.id,
        target_label=f"{user.role}:{user.business_name or user.name}",
        details={"session_id": sess.id, "read_only": True},
    )
    db.commit()

    return {
        "access_token": token,
        "token_type": "bearer",
        "admin_entry": True,
        "admin_support_session": True,
        "read_only": True,
        "admin_email": sess.admin_email,
        "support_session": {
            "id": sess.id,
            "target_user_id": user.id,
            "target_role": user.role,
            "target_name": user.business_name or user.name,
            "admin_email": sess.admin_email,
            "reason": sess.reason,
            "read_only": True,
            "started_at": to_iso_z(sess.started_at),
            "expires_at": to_iso_z(exp_dt),
        },
        "user": serialize_user(user),
    }


@router.post("/admin-handoff-exchange")
async def admin_handoff_exchange(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)
    code = str(body.get("code") or "").strip()
    raw_expected = str(body.get("expected_role") or "").strip().lower()
    expected_role = raw_expected if raw_expected in ("student", "shopkeeper") else None
    return _exchange_support_session_code(code, expected_role, request, db)


@router.post("/support-session/exchange")
async def support_session_exchange(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "authentication")
    body = await read_json_body(request)
    code = str(body.get("code") or "").strip()
    raw_expected = str(body.get("expected_role") or "").strip().lower()
    expected_role = raw_expected if raw_expected in ("student", "shopkeeper") else None
    return _exchange_support_session_code(code, expected_role, request, db)


@router.get("/support-session/status")
def support_session_status(
    request: Request,
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    is_support = bool(getattr(request.state, "is_support_session", False))
    info = getattr(request.state, "support_session", None)
    return {
        "active": is_support,
        "read_only": is_support,
        "support_session": info,
        "target_name": (user.business_name or user.name) if is_support else None,
        "target_role": user.role if is_support else None,
    }


@router.post("/support-session/exit")
def support_session_exit(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    auth_hdr = request.headers.get("authorization", "")
    if not auth_hdr.lower().startswith("bearer "):
        return {"ended": True, "message": "No active support session."}
    payload = decode_jwt_token(auth_hdr[7:].strip())
    if not payload or payload.get("scope") != "admin_support_session":
        return {"ended": True, "message": "Session is not an admin support session."}
    sid = str(payload.get("sid") or "").strip()
    if sid:
        sess = db.get(AdminSupportSession, sid)
        if sess and sess.is_active:
            sess.is_active = False
            sess.ended_at = datetime.now(timezone.utc)
            log_admin_audit(
                db,
                actor_email=sess.admin_email,
                actor_role=sess.admin_role,
                action="support_session_end",
                request=request,
                target_user_id=sess.target_user_id,
                target_label=f"{sess.target_role}:user#{sess.target_user_id}",
                details={"session_id": sess.id},
            )
            db.commit()
    return {"ended": True, "return_url": "/admin-vault/", "message": "Exited customer support view."}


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
        user.institution_type = inst[:140]
        user.skills = skills[:260]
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
                user.autopay_upi_app = app[:40]
        user.business_name = business_name

    user.name = name
    if phone != user.phone:
        user.phone = phone
        user.upi_id = build_upi_id(phone)
    prev_email = str(user.email or "").strip().lower()
    next_email = str(email_val or "").strip().lower()
    if next_email != prev_email:
        user.email_verified = False
    user.email = email_val
    user.location = location[:120]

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
        "kyc_masked_number": user.kyc_masked_number,
        "dob": getattr(user, "dob", None),
        "has_kyc_photo_proof": bool(user.kyc_photo_proof_file),
        "has_kyc_back_photo_proof": bool(getattr(user, "kyc_back_photo_proof_file", None)),
        "business_reg_type": getattr(user, "business_reg_type", None),
        "business_reg_number": getattr(user, "business_reg_number", None),
        "has_business_proof": bool(getattr(user, "business_proof_file", None)),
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
    enforce_account_rate_limit(kyc_upload_rate_limiter, request, f"kyc:{user.id}", "KYC upload")
    body = await read_json_body(request)

    result = submit_kyc_verification(user, body)
    if not result.get("ok"):
        db.rollback()
        raise HTTPException(
            status_code=int(result.get("httpStatus") or 400),
            detail=result.get("detail") or "KYC submission failed.",
        )

    db.commit()
    db.refresh(user)

    return {
        "message": result.get("message"),
        "kyc_status": user.kyc_status,
        "kyc_verified": bool(user.kyc_verified),
        "kyc_selected_doc_type": user.kyc_selected_doc_type,
        "kyc_masked_number": user.kyc_masked_number,
        "has_kyc_photo_proof": bool(user.kyc_photo_proof_file),
        "has_kyc_back_photo_proof": bool(getattr(user, "kyc_back_photo_proof_file", None)),
        "has_business_proof": bool(getattr(user, "business_proof_file", None)),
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


@router.post("/student-resume")
async def upload_student_resume(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Mandatory student PDF resume upload (shown after registration & payment alongside KYC)."""
    enforce_rate_limit(auth_rate_limiter, request, "resume upload")
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Only student accounts can upload a student resume.")
    if not user.registration_completed:
        raise HTTPException(status_code=403, detail="Complete your student registration first.")

    body = await read_json_body(request)
    resume_data_url = str(body.get("resume_data_url") or body.get("pdf_data_url") or "").strip()
    original_filename = str(body.get("file_name") or body.get("filename") or "student_resume.pdf").strip()

    if not resume_data_url:
        raise HTTPException(status_code=400, detail="Please select a valid PDF resume (.pdf) to upload.")

    saved = validate_and_save_student_resume_pdf(user.id, resume_data_url, original_filename)
    if not saved.get("ok"):
        raise HTTPException(status_code=400, detail=saved.get("error") or "Invalid PDF resume file.")

    old_file = user.resume_file
    user.resume_file = str(saved["fileName"])
    user.resume_filename = str(saved.get("displayName") or "student_resume.pdf")[:180]
    user.resume_uploaded_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    if old_file and old_file != user.resume_file:
        delete_student_resume_pdf(old_file)

    return {
        "message": "Mandatory PDF resume uploaded! Merchants will automatically receive your resume whenever you apply for shifts.",
        "has_resume": True,
        "resume_filename": user.resume_filename,
        "user": serialize_user(user),
    }


@router.get("/student-resume/{student_id}")
def get_student_resume(
    student_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Strictly access-controlled PDF resume download for the student themselves or a merchant they applied to."""
    student = db.get(User, student_id)
    if not student or student.role != "student" or student.deleted_at is not None:
        raise HTTPException(status_code=404, detail="Student resume not found.")

    allowed = False
    if user.role == "student" and user.id == student.id:
        allowed = True
    elif user.role == "shopkeeper":
        # Merchant can inspect the resume ONLY if the student applied to or is assigned to one of this merchant's shifts
        has_app = db.scalar(
            select(ShiftApplication.id)
            .join(Shift, Shift.id == ShiftApplication.shift_id)
            .where(
                Shift.merchant_id == user.id,
                ShiftApplication.student_id == student.id,
            )
            .limit(1)
        )
        has_assigned = db.scalar(
            select(Shift.id)
            .where(
                Shift.merchant_id == user.id,
                Shift.assigned_student_id == student.id,
            )
            .limit(1)
        )
        if has_app is not None or has_assigned is not None:
            allowed = True

    if not allowed:
        raise HTTPException(
            status_code=403,
            detail="Access denied: You can only view resumes of students who applied to your posted shifts.",
        )

    if not student.resume_file:
        raise HTTPException(status_code=404, detail="This student has not uploaded a PDF resume yet.")

    loaded = read_student_resume_pdf(student.resume_file)
    if not loaded:
        raise HTTPException(status_code=404, detail="Resume PDF file is unavailable in storage.")

    pdf_bytes, mime = loaded
    dl_name = re.sub(r'[^A-Za-z0-9._ -]+', "_", student.resume_filename or f"student_{student.id}_resume.pdf")
    if not dl_name.lower().endswith(".pdf"):
        dl_name += ".pdf"

    return Response(
        content=pdf_bytes,
        media_type=mime,
        headers={
            "Content-Disposition": f'inline; filename="{dl_name}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


def _send_password_reset_email(to_email: str, reset_link: str) -> None:
    cfg = get_smtp_config()
    if not cfg:
        raise RuntimeError("SMTP is not configured.")
    msg = EmailMessage()
    msg["Subject"] = "Reset your PocketShift password"
    msg["From"] = cfg["from_addr"]
    msg["To"] = to_email
    msg.set_content(
        "Hello,\n\n"
        "We received a request to reset your PocketShift account password.\n"
        f"Use this single-use link (expires in 30 minutes):\n\n{reset_link}\n\n"
        "If you did not request this, you can safely ignore this email."
    )
    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as server:
        if cfg["use_tls"]:
            server.starttls()
        server.login(cfg["user"], cfg["password"])
        server.send_message(msg)


@router.get("/password-reset/status")
def password_reset_status() -> dict[str, Any]:
    return {
        "email_reset_enabled": is_smtp_configured(),
        "message": (
            "Email password reset is enabled."
            if is_smtp_configured()
            else "Automated email password reset is currently unavailable because SMTP is not configured. Please use Google Sign-In if linked, or contact PocketShift Support."
        ),
    }


@router.post("/forgot-password")
async def forgot_password(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    body = await read_json_body(request)
    email = str(body.get("email") or "").strip().lower()
    enforce_account_rate_limit(password_reset_rate_limiter, request, email or "anon", "password reset")
    if not is_smtp_configured():
        raise HTTPException(
            status_code=503,
            detail="Automated email password reset is not enabled yet (SMTP email service is not configured). If your account uses Google Sign-In, sign in with Google, or contact support.",
        )

    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="Enter a valid registered email address.")

    generic_msg = (
        "If an active PocketShift account matches that email, a single-use password reset link "
        "has been sent (valid for 30 minutes)."
    )
    user = db.scalar(
        select(User).where(func.lower(User.email) == email, User.deleted_at.is_(None))
    )
    if not user or user.permanently_banned or user.account_suspended:
        return {"message": generic_msg}

    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now_dt = datetime.now(timezone.utc)
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=now_dt + timedelta(minutes=30),
        )
    )
    db.commit()

    # In production, NEVER fall back to untrusted Host headers (prevents password-reset link poisoning).
    from backend.config import is_production

    fallback_origin = "" if is_production() else str(request.base_url).rstrip("/")
    base_url = get_app_public_url(fallback_origin)
    if not base_url:
        raise HTTPException(
            status_code=503,
            detail="Password reset links require APP_PUBLIC_URL to be configured on the server.",
        )
    portal = "/shopkeeper/" if user.role == "shopkeeper" else "/student/"
    reset_link = f"{base_url}{portal}?reset_token={raw_token}"
    try:
        _send_password_reset_email(email, reset_link)
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Unable to send password reset email right now. Please try again later or contact support.",
        )
    return {"message": generic_msg}


@router.post("/reset-password")
async def reset_password(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    enforce_rate_limit(password_reset_rate_limiter, request, "password reset")
    body = await read_json_body(request)
    raw_token = str(body.get("token") or "").strip()
    new_password = str(body.get("new_password") or "")
    if not raw_token or len(raw_token) < 20:
        raise HTTPException(status_code=400, detail="Invalid or expired password reset link.")

    pwd_ok, pwd_err = validate_password_strength(new_password)
    if not pwd_ok:
        raise HTTPException(status_code=400, detail=pwd_err or "Password is too weak.")

    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now_dt = datetime.now(timezone.utc)
    from sqlalchemy import update as sa_update

    claimed = db.execute(
        sa_update(PasswordResetToken)
        .where(
            PasswordResetToken.token_hash == token_hash,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now_dt,
        )
        .values(used_at=now_dt)
    )
    if not claimed or int(getattr(claimed, "rowcount", 0) or 0) != 1:
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="This password reset link is invalid, expired, or has already been used.",
        )
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash))
    if not row:
        raise HTTPException(status_code=400, detail="Invalid or expired password reset link.")

    user = db.get(User, row.user_id)
    if not user or user.deleted_at is not None or user.permanently_banned:
        db.rollback()
        raise HTTPException(status_code=404, detail="Account is unavailable.")

    user.password_hash = hash_password(new_password)
    # Invalidate all other unused password reset tokens for this user.
    db.execute(
        sa_update(PasswordResetToken)
        .where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        )
        .values(used_at=now_dt)
    )
    # Revoke all existing sessions immediately after a password reset.
    user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
    db.commit()
    return {"message": "Your password has been updated. All previous sessions were signed out for security."}


