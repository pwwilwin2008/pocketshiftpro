"""Payments, Razorpay/UPI gateway, UTR deduplication (409), Manual Admin Review, Auto-Pay, Referral Wallet, and UPI routes (/api/payments/*)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.config import is_manual_payment_mode
from backend.database import get_db
from backend.domain import (
    MERCHANT_ANNUAL_FEE_INR,
    REFERRAL_STUDENT_MILESTONE_TRIGGER,
    STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
    build_upi_payment_uri,
    calculate_auto_renewal_split,
    calculate_credit_subscription_redemption,
    calculate_student_referral_wallet_breakdown,
    compute_annual_expiry,
    compute_monthly_expiry,
    generate_student_referral_code,
    is_valid_utr_number,
    normalize_utr_number,
)
from backend.helpers import (
    build_upi_id,
    enforce_rate_limit,
    format_date_time,
    get_current_user,
    make_qr_data_url,
    payment_rate_limiter,
    process_due_student_monthly_renewal,
    read_json_body,
    record_transaction,
    serialize_user,
    to_iso_z,
)
from backend.models import (
    IdempotencyKey,
    PaymentOrder,
    ReferralReward,
    UsedUtr,
    User,
    WalletTransaction,
    WebhookEvent,
)

router = APIRouter(prefix="/api/payments", tags=["payments"])


def _get_merchant_upi_id() -> str:
    return (os.environ.get("MERCHANT_UPI_ID") or "pocketshift.payments@okaxis").strip()


def _upi_app_links(upi_intent_url: str) -> dict[str, str]:
    return {
        "gpay": re.sub(r"^upi://", "tez://upi/", upi_intent_url),
        "phonepe": re.sub(r"^upi://", "phonepe://", upi_intent_url),
        "paytm": re.sub(r"^upi://", "paytmmp://", upi_intent_url),
        "bhim": upi_intent_url,
    }


def _serialize_order(o: PaymentOrder) -> dict[str, Any]:
    return {
        "order_id": o.order_id,
        "user_id": o.user_id,
        "purpose": o.purpose,
        "amount": round(float(o.amount or 0.0), 2),
        "mode": o.mode,
        "status": o.status,
        "utr_number": o.utr_number,
        "razorpay_payment_id": o.razorpay_payment_id,
        "review_note": o.review_note,
        "reviewed_at": to_iso_z(o.reviewed_at),
        "paid_at": to_iso_z(o.paid_at),
        "created_at": format_date_time(o.created_at),
    }


def _settle_order_for_user(
    db: Session,
    user: User,
    order: PaymentOrder,
    utr_or_payment_ref: str,
    upi_app: str,
    sender_upi_id: str,
    enable_autopay: bool = False,
    commit_tx: bool = True,
) -> str:
    now_dt = datetime.now(timezone.utc)
    order.status = "paid"
    order.paid_at = now_dt

    if order.purpose in ("student_monthly_100", "student_annual_100"):
        start_dt, exp_dt = compute_monthly_expiry(user.subscription_expires_at, now_dt)
        user.subscription_plan = "student_monthly_100"
        user.subscription_started_at = start_dt
        user.subscription_expires_at = exp_dt
        user.registration_fee_paid = True
        if enable_autopay or user.autopay_enabled:
            user.autopay_enabled = True
            if not user.autopay_mandate_id:
                user.autopay_mandate_id = f"PS-AUTOPAY-S{user.id}-{secrets.token_hex(3).upper()}"
            if sender_upi_id and "@" in sender_upi_id:
                user.autopay_upi_id = sender_upi_id
            user.autopay_upi_app = upi_app or user.autopay_upi_app or "UPI"
            user.autopay_next_charge_at = exp_dt
        record_transaction(
            db,
            user.id,
            "debit",
            "₹100/Month Student Membership (30 Days)",
            STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
            sender_upi_id or user.upi_id,
            order.order_id,
            utr_or_payment_ref,
        )
        msg = f"₹100/month Student Membership active for 30 days (UTR/Ref: {utr_or_payment_ref})."
    elif order.purpose == "merchant_annual_100":
        start_dt, exp_dt = compute_annual_expiry(user.subscription_expires_at, now_dt)
        user.subscription_plan = "merchant_annual_100"
        user.subscription_started_at = start_dt
        user.subscription_expires_at = exp_dt
        user.registration_fee_paid = True
        if enable_autopay or user.autopay_enabled:
            user.autopay_enabled = True
            if not user.autopay_mandate_id:
                user.autopay_mandate_id = f"PS-AUTOPAY-M{user.id}-{secrets.token_hex(3).upper()}"
            if sender_upi_id and "@" in sender_upi_id:
                user.autopay_upi_id = sender_upi_id
            user.autopay_upi_app = upi_app or user.autopay_upi_app or "UPI"
            user.autopay_next_charge_at = exp_dt
        record_transaction(
            db,
            user.id,
            "debit",
            "₹100/Year Merchant Annual Membership (365 Days)",
            MERCHANT_ANNUAL_FEE_INR,
            sender_upi_id or user.upi_id,
            order.order_id,
            utr_or_payment_ref,
        )
        msg = f"₹100/year Merchant Annual Membership active for 365 days (UTR/Ref: {utr_or_payment_ref})."
    else:
        credit_amt = float(order.amount)
        user.wallet_balance = round(float(user.wallet_balance or 0.0) + credit_amt, 2)
        handle = sender_upi_id or f"{upi_app or 'UPI'}@upi"
        record_transaction(
            db,
            user.id,
            "credit",
            f"UPI Top-Up via {upi_app or 'UPI'}",
            credit_amt,
            handle,
            order.order_id,
            utr_or_payment_ref,
        )
        msg = f"₹{credit_amt:.0f} verified & credited to your PocketShift UPI Wallet (UTR/Ref: {utr_or_payment_ref})."

    if commit_tx:
        db.commit()
        db.refresh(user)
    else:
        db.flush()
    return msg


def _verify_razorpay_payment_via_api(
    payment_id: str, expected_order_id: str, expected_amount_inr: float
) -> tuple[bool, str]:
    """Optional server-side Razorpay payment status & amount verification against provider API."""
    if os.environ.get("RAZORPAY_VERIFY_PROVIDER_API", "").strip().lower() not in ("1", "true", "yes"):
        return True, ""
    rzp_id = (os.environ.get("RAZORPAY_KEY_ID") or "").strip()
    rzp_secret = (os.environ.get("RAZORPAY_KEY_SECRET") or "").strip()
    if not rzp_id or not rzp_secret:
        return False, "Razorpay credentials missing for provider verification."
    if not re.fullmatch(r"pay_[A-Za-z0-9]{6,40}", payment_id):
        return False, "Invalid Razorpay payment ID format."
    try:
        auth_header = base64.b64encode(f"{rzp_id}:{rzp_secret}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            f"https://api.razorpay.com/v1/payments/{urllib.parse.quote(payment_id, safe='')}",
            headers={"Authorization": f"Basic {auth_header}"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if str(data.get("order_id") or "") != expected_order_id:
            return False, "Payment order ID mismatch with provider."
        status = str(data.get("status") or "").lower()
        if status not in ("captured", "authorized"):
            return False, f"Payment is not captured at provider (status: {status or 'unknown'})."
        expected_paise = int(round(float(expected_amount_inr) * 100))
        if int(data.get("amount") or -1) != expected_paise:
            return False, "Payment amount mismatch with provider."
        if str(data.get("currency") or "").upper() != "INR":
            return False, "Payment currency mismatch with provider."
        return True, ""
    except Exception:
        return False, "Unable to verify payment status with payment provider."


@router.get("/orders")
def list_my_orders(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    orders = db.scalars(
        select(PaymentOrder)
        .where(PaymentOrder.user_id == user.id)
        .order_by(desc(PaymentOrder.created_at))
        .limit(30)
    ).all()
    return {
        "manual_payment_mode": is_manual_payment_mode(),
        "orders": [_serialize_order(o) for o in orders],
    }


@router.get("/orders/{order_id}")
def get_my_order(
    order_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = db.get(PaymentOrder, order_id)
    if not order or order.user_id != user.id:
        raise HTTPException(status_code=404, detail="Payment order not found for your account.")
    return {"order": _serialize_order(order)}


@router.get("/wallet/receive-qr")
def wallet_receive_qr(user: User = Depends(get_current_user)) -> dict[str, Any]:
    upi_id = user.bank_upi_id or user.autopay_upi_id or user.upi_id or build_upi_id(user.phone)
    has_personal_bank_upi = bool(user.bank_upi_id or user.autopay_upi_id)
    display_name = (
        user.business_name if (user.role == "shopkeeper" and user.business_name) else user.name
    )
    upi_uri = build_upi_payment_uri(
        pa=upi_id,
        pn=display_name,
        tn=(
            "PocketShift Direct Merchant UPI"
            if user.role == "shopkeeper"
            else "PocketShift Direct Shift Wage to Student Bank"
        ),
    )
    qr_data_url = make_qr_data_url(upi_uri, "#0F172A")
    return {
        "upi_id": upi_id,
        "has_personal_bank_upi": has_personal_bank_upi,
        "upi_uri": upi_uri,
        "qr_data_url": qr_data_url,
        "settlement_mode": "direct_bank_upi_non_custodial",
    }


@router.post("/wallet/update-bank-upi")
async def wallet_update_bank_upi(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    bank_upi = str(body.get("bank_upi_id") or "").strip()
    if "@" not in bank_upi or len(bank_upi) < 5 or re.search(r"\s", bank_upi):
        raise HTTPException(
            status_code=400,
            detail="Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis, name@ybl, name@paytm).",
        )
    user.bank_upi_id = bank_upi
    db.commit()
    db.refresh(user)
    return {
        "message": (
            f"Personal Bank UPI ID ({bank_upi}) saved! Merchants can now generate a Direct UPI link "
            "to pay shift wages straight to your bank UPI ID."
        ),
        "user": serialize_user(user),
    }


@router.get("/referrals/me")
def referrals_me(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role != "student":
        raise HTTPException(
            status_code=403, detail="Student Referral & Earn program is exclusively for students."
        )
    is_support = bool(getattr(request.state, "is_support_session", False))
    if not is_support:
        process_due_student_monthly_renewal(db, user)
    code = user.referral_code or generate_student_referral_code(user.id, user.phone)
    if not user.referral_code and not is_support:
        user.referral_code = code
        db.commit()
    db.refresh(user)

    my_referrals = db.scalars(
        select(ReferralReward)
        .where(ReferralReward.referrer_user_id == user.id)
        .order_by(desc(ReferralReward.id))
    ).all()

    credits = round(float(user.pocket_shift_credits or 0.0), 2)
    breakdown = calculate_student_referral_wallet_breakdown(
        credits, STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
    )
    next_renewal_split = calculate_auto_renewal_split(
        wallet_balance_inr=credits,
        autopay_enabled=bool(user.autopay_enabled),
        autopay_upi_id=user.autopay_upi_id or user.bank_upi_id,
        subscription_fee_inr=STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
    )
    redemption_preview = calculate_credit_subscription_redemption(
        credits, STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
    )

    return {
        "referral_code": code,
        "share_path": f"/student/?ref={urllib.parse.quote(code, safe='')}",
        "pocket_shift_credits": credits,
        "manual_payment_mode": is_manual_payment_mode(),
        "referral_wallet_breakdown": breakdown,
        "next_renewal_split": next_renewal_split,
        "withdrawable_above_100": (
            0.0 if is_manual_payment_mode() else breakdown["withdrawable_available_inr"]
        ),
        "reserved_for_renewal_inr": breakdown["reserved_for_renewal_inr"],
        "referral_total_count": int(user.referral_total_count or 0),
        "referral_cycle_count": int(user.referral_cycle_count or 0),
        "referral_milestone_target": REFERRAL_STUDENT_MILESTONE_TRIGGER,
        "referrals_remaining_for_25_bonus": max(
            1, REFERRAL_STUDENT_MILESTONE_TRIGGER + 1 - int(user.referral_cycle_count or 0)
        ),
        "referral_total_earned": round(float(user.referral_total_earned or 0.0), 2),
        "redemption_preview": redemption_preview,
        "referrals": [
            {
                "id": r.id,
                "referred_user_name": r.referred_user_name,
                "reward_amount_inr": r.reward_amount_inr,
                "tier": r.tier,
                "global_referral_number": r.global_referral_number,
                "student_cycle_step": r.student_cycle_step,
                "restarted_cycle": bool(r.restarted_cycle),
                "note": r.note,
                "created_at": format_date_time(r.created_at),
            }
            for r in my_referrals
        ],
    }


@router.post("/credits/redeem-subscription")
def credits_redeem_subscription(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    enforce_rate_limit(payment_rate_limiter, request, "credit redemption")
    if user.role != "student":
        raise HTTPException(
            status_code=403, detail="Only students can renew with Referral Wallet & Auto-Pay."
        )
    locked_user = db.scalars(select(User).where(User.id == user.id).with_for_update()).first()
    if not locked_user:
        raise HTTPException(status_code=404, detail="User account not found.")
    user = locked_user
    outcome = process_due_student_monthly_renewal(db, user, force=True)
    if not outcome.get("renewed") or not outcome.get("split"):
        split = outcome.get("split")
        return JSONResponse(
            status_code=400,
            content={
                "detail": (
                    (split or {}).get("summary")
                    or "Add ₹100 in Referral Wallet or enable UPI Auto-Pay to cover the remaining balance automatically."
                ),
                "next_renewal_split": split,
            },
        )
    db.refresh(user)
    split = outcome["split"]
    return {
        "message": f"Monthly ₹100 Plan renewed for 30 days! {split['summary']} Auto-renewal repeats every month.",
        "wallet_deducted_inr": split["wallet_deducted_inr"],
        "autopay_deducted_inr": split["autopay_deducted_inr"],
        "remaining_credits": split["remaining_wallet_after_inr"],
        "split": split,
        "user": serialize_user(user),
    }


@router.post("/wallet/withdraw-referral")
async def wallet_withdraw_referral(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    if is_manual_payment_mode():
        raise HTTPException(
            status_code=403,
            detail="Wallet cash withdrawal is disabled while payments are in manual UPI review mode. Referral credits remain usable for ₹100 monthly renewals.",
        )
    enforce_rate_limit(payment_rate_limiter, request, "referral withdrawal")
    if user.role != "student":
        raise HTTPException(
            status_code=403, detail="Only students can withdraw Referral Wallet balance."
        )
    body = await read_json_body(request)
    breakdown = calculate_student_referral_wallet_breakdown(
        float(user.pocket_shift_credits or 0.0), STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
    )
    if breakdown["withdrawable_available_inr"] <= 0:
        return JSONResponse(
            status_code=400,
            content={
                "detail": (
                    f"First ₹{STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR} in your wallet is reserved for your "
                    f"next month's automatic renewal and cannot be withdrawn. Current balance: "
                    f"₹{breakdown['total_referral_wallet_inr']}. Refer more friends to earn above ₹100!"
                ),
                "referral_wallet_breakdown": breakdown,
            },
        )

    raw_amt = body.get("amount")
    if raw_amt is not None and str(raw_amt).strip() != "":
        try:
            requested = float(raw_amt)
        except (TypeError, ValueError):
            raise HTTPException(
                status_code=400, detail="Enter a valid amount (₹) to withdraw or spend."
            )
    else:
        requested = breakdown["withdrawable_available_inr"]

    clean_amount = round(requested, 2)
    if not math.isfinite(clean_amount) or clean_amount <= 0:
        raise HTTPException(
            status_code=400, detail="Enter a valid amount (₹) to withdraw or spend."
        )
    if clean_amount > breakdown["withdrawable_available_inr"]:
        return JSONResponse(
            status_code=400,
            content={
                "detail": (
                    f"You can withdraw up to ₹{breakdown['withdrawable_available_inr']} right now "
                    f"(the first ₹{STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR} cannot be withdrawn as it "
                    "stays reserved for next month's renewal)."
                ),
                "referral_wallet_breakdown": breakdown,
            },
        )

    purpose_mode = str(body.get("purpose_mode") or "withdraw_to_bank").strip()
    dest_upi = str(
        body.get("recipient_upi_id") or user.bank_upi_id or user.autopay_upi_id or ""
    ).strip()
    if "@" not in dest_upi or len(dest_upi) < 5 or re.search(r"\s", dest_upi):
        raise HTTPException(
            status_code=400,
            detail="Enter or save a valid Bank UPI ID (e.g., yourname@okaxis) to withdraw or pay.",
        )

    purpose_note = str(body.get("note") or "").strip() or (
        "PocketShift Referral Wallet Payment"
        if purpose_mode == "any_purpose_upi"
        else "PocketShift Referral Wallet Withdrawal to Bank"
    )

    locked_user = db.scalars(select(User).where(User.id == user.id).with_for_update()).first()
    if not locked_user:
        raise HTTPException(status_code=404, detail="User account not found.")
    locked_breakdown = calculate_student_referral_wallet_breakdown(
        float(locked_user.pocket_shift_credits or 0.0), STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
    )
    if clean_amount > locked_breakdown["withdrawable_available_inr"]:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Insufficient withdrawable balance (₹{locked_breakdown['withdrawable_available_inr']} available). "
                "Please refresh and try again."
            ),
        )
    locked_user.pocket_shift_credits = max(
        float(STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR),
        round(float(locked_user.pocket_shift_credits or 0.0) - clean_amount, 2),
    )
    user = locked_user

    upi_intent_url = build_upi_payment_uri(
        pa=dest_upi,
        pn=user.name or dest_upi.split("@")[0] or "Student",
        am=clean_amount,
        tn=purpose_note,
    )
    qr_data_url = make_qr_data_url(upi_intent_url, "#0F172A")
    ref_id = f"REFWD{int(time.time() * 1000):X}"

    record_transaction(
        db,
        user.id,
        "debit",
        (
            f"Referral Wallet Spend ({purpose_note})"
            if purpose_mode == "any_purpose_upi"
            else f"Referral Wallet Withdrawal to {dest_upi}"
        ),
        clean_amount,
        dest_upi,
        ref_id,
        None,
    )
    db.commit()
    db.refresh(user)

    updated_breakdown = calculate_student_referral_wallet_breakdown(
        float(user.pocket_shift_credits or 0.0), STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
    )
    amt_str = str(int(clean_amount)) if clean_amount == int(clean_amount) else f"{clean_amount:.2f}"
    res_inr = updated_breakdown["reserved_for_renewal_inr"]
    res_str = str(int(res_inr)) if res_inr == int(res_inr) else f"{res_inr:.2f}"
    return {
        "message": (
            f"₹{amt_str} referral credit request prepared as a UPI link to {dest_upi} — not yet settled by bank (₹{res_str} remains reserved for next month renewal)."
            if purpose_mode == "any_purpose_upi"
            else f"₹{amt_str} UPI payout link prepared for {dest_upi} — manual completion required in your UPI app (₹{res_str} remains reserved for next month renewal)."
        ),
        "amount_withdrawn_inr": clean_amount,
        "recipient_upi_id": dest_upi,
        "purpose_mode": purpose_mode,
        "upi_intent_url": upi_intent_url,
        "qr_data_url": qr_data_url,
        "app_links": _upi_app_links(upi_intent_url),
        "referral_wallet_breakdown": updated_breakdown,
        "user": serialize_user(user),
    }


@router.post("/gateway/create-order")
async def gateway_create_order(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(payment_rate_limiter, request, "payment gateway")
    body = await read_json_body(request)

    raw_idem = (
        request.headers.get("idempotency-key")
        or request.headers.get("x-idempotency-key")
        or body.get("idempotency_key")
        or ""
    ).strip()
    idem_key = raw_idem[:120] if raw_idem and re.fullmatch(r"[A-Za-z0-9_.:-]{8,120}", raw_idem) else None
    if idem_key:
        cached = db.scalar(
            select(IdempotencyKey).where(
                IdempotencyKey.scope == "create_order",
                IdempotencyKey.user_id == user.id,
                IdempotencyKey.idem_key == idem_key,
            )
        )
        if cached:
            try:
                return json.loads(cached.response_json)
            except Exception:
                pass

    raw_purpose = str(body.get("purpose") or "wallet_topup").strip()
    if raw_purpose == "merchant_annual_100":
        purpose = "merchant_annual_100"
    elif raw_purpose in ("student_monthly_100", "student_annual_100", "activation_100"):
        purpose = "student_monthly_100"
    else:
        purpose = "wallet_topup"

    if purpose == "merchant_annual_100" and user.role != "shopkeeper":
        raise HTTPException(
            status_code=403,
            detail="Merchant annual membership orders can only be created by Merchant accounts.",
        )
    if purpose == "student_monthly_100" and user.role != "student":
        raise HTTPException(
            status_code=403,
            detail="Student monthly membership orders can only be created by Student accounts.",
        )

    # Disable wallet top-ups while payments are in manual review mode
    if purpose == "wallet_topup" and is_manual_payment_mode():
        raise HTTPException(
            status_code=403,
            detail="Wallet top-up is disabled while payments are in manual UPI review mode. Only ₹100 membership plans can be paid right now.",
        )

    if purpose == "student_monthly_100":
        amount = float(STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR)
    elif purpose == "merchant_annual_100":
        amount = float(MERCHANT_ANNUAL_FEE_INR)
    else:
        try:
            amount = float(body.get("amount"))
        except (TypeError, ValueError):
            amount = 0.0

    if not math.isfinite(amount) or amount <= 0 or amount > 100000:
        raise HTTPException(status_code=400, detail="Amount must be between ₹1 and ₹1,00,000.")

    merchant_upi_id = _get_merchant_upi_id()
    rzp_id = (os.environ.get("RAZORPAY_KEY_ID") or "").strip()
    rzp_secret = (os.environ.get("RAZORPAY_KEY_SECRET") or "").strip()
    receipt = f"ps_{user.id}_{secrets.token_hex(3)}"
    note = (
        "PocketShift ₹100/Month Student Membership (30 Days)"
        if purpose == "student_monthly_100"
        else (
            "PocketShift ₹100/Year Merchant Annual Membership (365 Days)"
            if purpose == "merchant_annual_100"
            else f"PocketShift UPI Wallet TopUp #{user.id}"
        )
    )

    if rzp_id and rzp_secret:
        try:
            auth_header = base64.b64encode(f"{rzp_id}:{rzp_secret}".encode("utf-8")).decode("ascii")
            payload = json.dumps(
                {
                    "amount": int(round(amount * 100)),
                    "currency": "INR",
                    "receipt": receipt,
                    "notes": {"user_id": str(user.id), "purpose": purpose},
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                "https://api.razorpay.com/v1/orders",
                data=payload,
                headers={
                    "Authorization": f"Basic {auth_header}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status >= 400:
                    raise HTTPException(
                        status_code=502,
                        detail="Razorpay order creation failed. Check gateway credentials.",
                    )
                order_data = json.loads(resp.read().decode("utf-8", errors="replace"))

            rzp_order_id = str(order_data["id"])
            upi_intent_url = build_upi_payment_uri(
                pa=merchant_upi_id,
                pn="PocketShift India",
                am=amount,
                tr=rzp_order_id,
                tn=note,
            )
            record = PaymentOrder(
                order_id=rzp_order_id,
                user_id=user.id,
                purpose=purpose,
                amount=amount,
                mode="live_razorpay",
                merchant_upi_id=merchant_upi_id,
                upi_intent_url=upi_intent_url,
                status="pending",
                idempotency_key=f"u{user.id}:{idem_key}" if idem_key else None,
            )
            db.add(record)
            resp_payload = {
                "mode": "live_razorpay",
                "key_id": rzp_id,
                "order_id": rzp_order_id,
                "amount": amount,
                "amount_paise": int(round(amount * 100)),
                "currency": "INR",
                "purpose": purpose,
                "customer": {
                    "name": user.name,
                    "email": user.email or f"{user.phone}@pocketshift.in",
                    "contact": user.phone,
                },
            }
            if idem_key:
                db.add(
                    IdempotencyKey(
                        scope="create_order",
                        user_id=user.id,
                        idem_key=idem_key,
                        response_json=json.dumps(resp_payload),
                        status_code=200,
                    )
                )
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                if idem_key:
                    cached = db.scalar(
                        select(IdempotencyKey).where(
                            IdempotencyKey.scope == "create_order",
                            IdempotencyKey.user_id == user.id,
                            IdempotencyKey.idem_key == idem_key,
                        )
                    )
                    if cached:
                        return json.loads(cached.response_json)
                raise HTTPException(status_code=409, detail="Duplicate payment order request. Please retry.")

            return resp_payload
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=502, detail="Unable to connect to Razorpay gateway.")

    order_id = f"PSORD{int(time.time() * 1000):X}{secrets.token_hex(2).upper()}"
    upi_intent_url = build_upi_payment_uri(
        pa=merchant_upi_id,
        pn="PocketShift India",
        am=amount,
        tr=order_id,
        tn=note,
    )
    upi_qr_data_url = make_qr_data_url(upi_intent_url, "#0F1E3C")

    record = PaymentOrder(
        order_id=order_id,
        user_id=user.id,
        purpose=purpose,
        amount=amount,
        mode="upi_direct_checkout",
        merchant_upi_id=merchant_upi_id,
        upi_intent_url=upi_intent_url,
        status="pending",
        idempotency_key=f"u{user.id}:{idem_key}" if idem_key else None,
    )
    db.add(record)
    resp_payload = {
        "mode": "upi_direct_checkout",
        "manual_review_required": True,
        "order_id": order_id,
        "amount": amount,
        "currency": "INR",
        "purpose": purpose,
        "merchant_upi_id": merchant_upi_id,
        "upi_intent_url": upi_intent_url,
        "upi_qr_data_url": upi_qr_data_url,
        "app_links": _upi_app_links(upi_intent_url),
    }
    if idem_key:
        db.add(
            IdempotencyKey(
                scope="create_order",
                user_id=user.id,
                idem_key=idem_key,
                response_json=json.dumps(resp_payload),
                status_code=200,
            )
        )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        if idem_key:
            cached = db.scalar(
                select(IdempotencyKey).where(
                    IdempotencyKey.scope == "create_order",
                    IdempotencyKey.user_id == user.id,
                    IdempotencyKey.idem_key == idem_key,
                )
            )
            if cached:
                return json.loads(cached.response_json)
        raise HTTPException(status_code=409, detail="Duplicate payment order request. Please retry.")
    return resp_payload


@router.post("/gateway/verify")
async def gateway_verify(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(payment_rate_limiter, request, "payment verification")
    body = await read_json_body(request)

    order_id = str(body.get("order_id") or "").strip()
    payment_id = str(body.get("payment_id")).strip() if body.get("payment_id") else None
    signature = str(body.get("signature")).strip() if body.get("signature") else None
    raw_utr = str(body.get("utr_number") or "").strip()
    upi_app = str(body.get("upi_app") or "UPI").strip()[:40]
    sender_upi_id = str(body.get("sender_upi_id") or "").strip()[:120]
    enable_autopay = bool(body.get("enable_autopay"))

    if not order_id:
        raise HTTPException(status_code=400, detail="Missing payment order reference.")

    # Atomic row lock prevents concurrent double-settlement / replay races.
    order = db.scalar(
        select(PaymentOrder).where(PaymentOrder.order_id == order_id).with_for_update()
    )
    if not order or order.user_id != user.id:
        raise HTTPException(status_code=404, detail="Payment order not found for your account.")
    if order.status == "paid":
        raise HTTPException(status_code=409, detail="This payment order has already been settled.")
    if order.status == "pending_review":
        raise HTTPException(
            status_code=409,
            detail="Your UTR is already submitted and waiting for admin approval. Please check back shortly.",
        )
    if order.status != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"This payment order is already closed ({order.status}) and cannot be re-verified. Please create a new order.",
        )

    if order.mode == "live_razorpay":
        rzp_secret = (os.environ.get("RAZORPAY_KEY_SECRET") or "").strip()
        if not rzp_secret or not payment_id or not signature:
            raise HTTPException(
                status_code=400, detail="Razorpay payment ID and HMAC signature are required."
            )
        expected = hmac.new(
            rzp_secret.encode("utf-8"), f"{order_id}|{payment_id}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise HTTPException(status_code=400, detail="Invalid Razorpay payment signature.")
        prov_ok, prov_err = _verify_razorpay_payment_via_api(payment_id, order_id, float(order.amount))
        if not prov_ok:
            raise HTTPException(status_code=400, detail=prov_err or "Provider payment verification failed.")
        locked_user = db.scalar(select(User).where(User.id == user.id).with_for_update()) or user
        order.razorpay_payment_id = payment_id
        msg = _settle_order_for_user(
            db, locked_user, order, payment_id, "Razorpay", sender_upi_id, enable_autopay
        )
        return {"status": "success", "message": msg, "user": serialize_user(locked_user)}

    # Manual UPI path: validate 12-digit UTR + reject duplicates atomically,
    # then hold order in "pending_review" until an Admin verifies the bank credit and approves.
    if order.purpose == "wallet_topup" and is_manual_payment_mode():
        raise HTTPException(
            status_code=403,
            detail="Wallet top-up is disabled while payments are in manual UPI review mode.",
        )

    clean_utr = normalize_utr_number(raw_utr)
    if not is_valid_utr_number(clean_utr):
        raise HTTPException(
            status_code=400,
            detail="Enter the valid 12-digit UPI UTR / Reference Number shown in your GPay, PhonePe, Paytm, or BHIM receipt after paying.",
        )

    existing_utr = db.get(UsedUtr, clean_utr)
    if existing_utr is not None:
        raise HTTPException(
            status_code=409,
            detail="Duplicate UTR rejected: This 12-digit UPI Reference Number has already been submitted.",
        )

    try:
        db.add(UsedUtr(utr_number=clean_utr, user_id=user.id, order_id=order.order_id))
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Duplicate UTR rejected: This 12-digit UPI Reference Number has already been submitted.",
        )

    order.utr_number = clean_utr
    order.status = "pending_review"
    order.review_note = json.dumps(
        {
            "upi_app": upi_app,
            "sender_upi_id": sender_upi_id,
            "enable_autopay": enable_autopay,
        }
    )
    if sender_upi_id and "@" in sender_upi_id and not user.bank_upi_id:
        user.bank_upi_id = sender_upi_id

    db.commit()
    db.refresh(user)
    return {
        "status": "pending_review",
        "order_id": order.order_id,
        "utr_number": clean_utr,
        "message": (
            f"UTR {clean_utr} received! Your ₹{order.amount:.0f} payment is waiting for admin approval. "
            "Your plan will activate as soon as the admin verifies the bank credit. "
            "You can continue browsing shifts in the meantime."
        ),
        "user": serialize_user(user),
    }


@router.post("/razorpay/webhook")
async def razorpay_webhook(request: Request, db: Session = Depends(get_db)) -> dict[str, bool]:
    webhook_secret = (os.environ.get("RAZORPAY_WEBHOOK_SECRET") or "").strip()
    signature = str(request.headers.get("x-razorpay-signature") or "").strip()
    if not webhook_secret or not signature:
        raise HTTPException(status_code=400, detail="Webhook secret or signature missing.")

    raw_bytes = await request.body()
    expected_raw = hmac.new(
        webhook_secret.encode("utf-8"), raw_bytes, hashlib.sha256
    ).hexdigest()

    try:
        parsed_body = json.loads(raw_bytes.decode("utf-8")) if raw_bytes else {}
    except Exception:
        parsed_body = {}

    sig_ok = hmac.compare_digest(expected_raw, signature)
    if not sig_ok:
        compact = json.dumps(parsed_body, separators=(",", ":")).encode("utf-8")
        expected_compact = hmac.new(
            webhook_secret.encode("utf-8"), compact, hashlib.sha256
        ).hexdigest()
        sig_ok = hmac.compare_digest(expected_compact, signature)

    if not sig_ok:
        raise HTTPException(status_code=401, detail="Invalid webhook signature.")

    event = str((parsed_body or {}).get("event") or "")
    event_id = str(request.headers.get("x-razorpay-event-id") or "").strip()
    if event == "payment.captured":
        entity = (
            ((parsed_body or {}).get("payload") or {}).get("payment") or {}
        ).get("entity") or {}
        order_id = str(entity.get("order_id") or "").strip()
        payment_id = str(entity.get("id") or "").strip()
        if order_id and payment_id:
            # Replay / duplicate webhook event protection
            dedup_key = f"rzp:{event_id or f'{event}:{order_id}:{payment_id}'}"[:160]
            try:
                db.add(
                    WebhookEvent(
                        event_key=dedup_key,
                        provider="razorpay",
                        event_type=event,
                        order_id=order_id,
                    )
                )
                db.flush()
            except IntegrityError:
                db.rollback()
                return {"received": True}

            order = db.scalar(
                select(PaymentOrder).where(PaymentOrder.order_id == order_id).with_for_update()
            )
            if order and order.status == "pending":
                # Verify captured amount & currency are present and match the server-side order exactly.
                expected_paise = int(round(float(order.amount) * 100))
                paid_paise_raw = entity.get("amount")
                try:
                    paid_paise = int(paid_paise_raw) if paid_paise_raw is not None else None
                except (TypeError, ValueError):
                    paid_paise = None
                currency = str(entity.get("currency") or "").upper()
                if paid_paise is None or paid_paise != expected_paise:
                    db.rollback()
                    raise HTTPException(status_code=400, detail="Webhook payment amount missing or mismatch.")
                if currency != "INR":
                    db.rollback()
                    raise HTTPException(status_code=400, detail="Webhook payment currency mismatch.")

                owner = db.scalar(select(User).where(User.id == order.user_id).with_for_update())
                if owner:
                    order.razorpay_payment_id = payment_id
                    _settle_order_for_user(
                        db,
                        owner,
                        order,
                        payment_id,
                        "Razorpay Webhook",
                        str(entity.get("vpa") or ""),
                        commit_tx=True,
                    )
                else:
                    db.commit()
            else:
                db.commit()

    return {"received": True}


@router.get("/wallet")
def get_wallet(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role == "student" and not getattr(request.state, "is_support_session", False):
        process_due_student_monthly_renewal(db, user)
        db.refresh(user)
    txs = db.scalars(
        select(WalletTransaction)
        .where(WalletTransaction.user_id == user.id)
        .order_by(desc(WalletTransaction.id))
        .limit(35)
    ).all()
    pending_orders = db.scalars(
        select(PaymentOrder)
        .where(PaymentOrder.user_id == user.id, PaymentOrder.status == "pending_review")
        .order_by(desc(PaymentOrder.created_at))
    ).all()

    return {
        "manual_payment_mode": is_manual_payment_mode(),
        "user": serialize_user(user),
        "pending_orders": [_serialize_order(o) for o in pending_orders],
        "transactions": [
            {
                "id": t.id,
                "tx_ref": t.tx_ref,
                "utr_number": t.utr_number,
                "tx_type": t.tx_type,
                "title": t.title,
                "upi_handle": t.upi_handle,
                "amount": round(float(t.amount or 0.0), 2),
                "status": t.status,
                "created_at": format_date_time(t.created_at),
            }
            for t in txs
        ],
    }


@router.post("/autopay/setup")
async def autopay_setup(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    autopay_upi_id = str(body.get("autopay_upi_id") or "").strip()
    upi_app = str(body.get("upi_app") or "GPay").strip() or "GPay"

    if "@" not in autopay_upi_id or len(autopay_upi_id) < 5:
        raise HTTPException(
            status_code=400, detail="Enter a valid UPI ID (e.g., name@okaxis) to activate Auto-Pay."
        )

    prefix = "M" if user.role == "shopkeeper" else "S"
    _, fallback_exp = (
        compute_annual_expiry(None) if user.role == "shopkeeper" else compute_monthly_expiry(None)
    )
    user.autopay_enabled = True
    user.autopay_upi_id = autopay_upi_id
    user.autopay_upi_app = upi_app
    user.autopay_mandate_id = (
        user.autopay_mandate_id or f"PS-AUTOPAY-{prefix}{user.id}-{secrets.token_hex(3).upper()}"
    )
    user.autopay_next_charge_at = user.subscription_expires_at or fallback_exp

    db.commit()
    db.refresh(user)
    return {
        "message": (
            f"UPI Auto-Pay Mandate ({user.autopay_mandate_id}) enabled for ₹100/year starting Year 2."
            if user.role == "shopkeeper"
            else f"UPI Auto-Pay Mandate ({user.autopay_mandate_id}) enabled for ₹100/month automatic renewal."
        ),
        "user": serialize_user(user),
    }


@router.post("/autopay/toggle")
async def autopay_toggle(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    enabled = bool(body.get("enabled"))
    if enabled and not user.autopay_upi_id:
        raise HTTPException(status_code=400, detail="Add a UPI ID first to enable Auto-Pay.")
    user.autopay_enabled = enabled
    if enabled:
        prefix = "M" if user.role == "shopkeeper" else "S"
        _, fallback_exp = (
            compute_annual_expiry(None)
            if user.role == "shopkeeper"
            else compute_monthly_expiry(None)
        )
        user.autopay_mandate_id = (
            user.autopay_mandate_id
            or f"PS-AUTOPAY-{prefix}{user.id}-{secrets.token_hex(3).upper()}"
        )
        user.autopay_next_charge_at = user.subscription_expires_at or fallback_exp
    db.commit()
    db.refresh(user)
    return {
        "message": "Annual Auto-Pay mandate resumed." if enabled else "Annual Auto-Pay mandate paused.",
        "user": serialize_user(user),
    }


@router.post("/wallet/send-upi")
async def wallet_send_upi(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    dest = str(body.get("recipient_upi_id") or "").strip()
    try:
        amount = float(body.get("amount"))
    except (TypeError, ValueError):
        amount = 0.0
    note = str(body.get("note") or "").strip() or (
        "PocketShift Direct Shift Wage"
        if user.role == "shopkeeper"
        else "PocketShift Direct Bank UPI Payment"
    )
    payee_name = str(body.get("payee_name") or "").strip() or (dest.split("@")[0] if "@" in dest else "Recipient")

    if "@" not in dest or len(dest) < 5:
        raise HTTPException(
            status_code=400,
            detail="Enter or scan a valid UPI ID (e.g., student@okaxis or shop@ybl).",
        )
    if not math.isfinite(amount) or amount <= 0:
        raise HTTPException(
            status_code=400, detail="Enter a valid amount (₹) to pay via Direct UPI."
        )

    upi_intent_url = build_upi_payment_uri(pa=dest, pn=payee_name, am=amount, tn=note)
    qr_data_url = make_qr_data_url(upi_intent_url, "#0F172A")

    # Do NOT record a wallet debit before the payment is actually confirmed in the UPI app.
    return {
        "mode": "direct_bank_upi_link",
        "debit_recorded": False,
        "fee_inr": 0,
        "upi_intent_url": upi_intent_url,
        "qr_data_url": qr_data_url,
        "app_links": _upi_app_links(upi_intent_url),
        "message": (
            f"Direct UPI link ready for ₹{amount:.0f} to {dest}. "
            "PocketShift does not hold funds or confirm bank settlement automatically — complete and verify the transfer in your UPI app."
        ),
        "user": serialize_user(user),
    }


@router.post("/wallet/set-goal")
async def wallet_set_goal(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    try:
        goal = float(body.get("pocket_goal"))
    except (TypeError, ValueError):
        goal = 0.0
    if not math.isfinite(goal) or goal < 100:
        raise HTTPException(status_code=400, detail="Goal must be at least ₹100.")
    user.pocket_goal = goal
    db.commit()
    db.refresh(user)
    return {
        "message": f"Savings goal updated to ₹{goal:.0f}!",
        "user": serialize_user(user),
    }
