"""Firebase-authenticated Cloud SQL data routes (/api/cloud/*)."""

from __future__ import annotations

import json
import math
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.helpers import (
    build_upi_id,
    is_account_subscription_active,
    is_merchant_vacancy_suspended,
    read_json_body,
    to_iso_z,
)
from backend.kyc import create_empty_kyc_documents
from backend.models import Shift, User, WalletTransaction
from backend.security import verify_firebase_id_token_via_rest

router = APIRouter(prefix="/api/cloud", tags=["cloud"])


def _require_firebase_user(request: Request) -> dict[str, Any]:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401, detail="Missing Firebase ID token in Authorization header."
        )
    token = auth[7:].strip()
    verified = verify_firebase_id_token_via_rest(token)
    if not verified.get("ok") or not verified.get("uid"):
        raise HTTPException(
            status_code=401,
            detail=str(verified.get("error") or "Invalid or expired Firebase ID token."),
        )
    if not verified.get("email_verified"):
        raise HTTPException(
            status_code=403,
            detail="Your email address must be verified before accessing cloud data.",
        )
    return {
        "uid": str(verified["uid"]),
        "email": str(verified.get("email") or ""),
        "name": str(verified.get("name") or ""),
    }


def _get_or_create_firebase_user(
    db: Session, uid: str, email: str, display_name: str = ""
) -> User:
    clean_email = str(email or "").strip().lower()[:160]
    clean_name = (
        str(display_name or (clean_email.split("@")[0] if "@" in clean_email else "") or "PocketShift User")
        .strip()[:120]
    )

    user = db.scalar(select(User).where(User.firebase_uid == uid))
    if not user and clean_email:
        # Link existing account with the same verified email to prevent duplicate accounts.
        from sqlalchemy import func

        candidates = db.scalars(
            select(User).where(func.lower(User.email) == clean_email, User.deleted_at.is_(None))
        ).all()
        if candidates:
            existing = next((c for c in candidates if c.role == "student"), candidates[0])
            if existing.firebase_uid and existing.firebase_uid != uid:
                raise HTTPException(
                    status_code=409,
                    detail="This email address is already linked to a different Google/Firebase account.",
                )
            existing.firebase_uid = uid
            existing.email_verified = True
            user = existing
            db.commit()
            db.refresh(user)

    if user:
        if user.deleted_at is not None or user.permanently_banned or user.account_suspended:
            raise HTTPException(
                status_code=403, detail="This account has been suspended or deleted."
            )
        if clean_email and not user.email:
            user.email = clean_email
            user.email_verified = True
        if clean_name and not user.name:
            user.name = clean_name
        db.commit()
        db.refresh(user)
        return user

    placeholder_phone = f"fb_{secrets.token_hex(6)}"
    user = User(
        name=clean_name,
        phone=placeholder_phone,
        email=clean_email or None,
        email_verified=bool(clean_email),
        firebase_uid=uid,
        role="student",
        location="Kerala",
        preferred_lang="en",
        upi_id=build_upi_id(placeholder_phone),
        kyc_documents_json=json.dumps(create_empty_kyc_documents()),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _serialize_cloud_user(u: User) -> dict[str, Any]:
    return {
        "id": u.id,
        "uid": u.firebase_uid,
        "email": u.email or "",
        "displayName": u.name,
        "role": u.role,
        "location": u.location,
        "createdAt": to_iso_z(u.created_at),
    }


def _serialize_cloud_shift(s: Shift) -> dict[str, Any]:
    return {
        "id": s.id,
        "merchantUserId": s.merchant_id,
        "assignedStudentId": s.assigned_student_id,
        "title": s.title,
        "jobMode": s.job_mode,
        "category": s.category,
        "description": s.description,
        "location": s.location,
        "shiftTime": s.timing,
        "payAmountInr": int(round(float(s.pay_amount or 0))),
        "status": s.status,
        "createdAt": to_iso_z(s.created_at),
    }


@router.get("/me")
def cloud_me(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    fb_user = _require_firebase_user(request)
    profile = _get_or_create_firebase_user(db, fb_user["uid"], fb_user["email"], fb_user["name"])
    return {"user": _serialize_cloud_user(profile)}


@router.get("/shifts")
def cloud_shifts(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    fb_user = _require_firebase_user(request)
    user = _get_or_create_firebase_user(db, fb_user["uid"], fb_user["email"], fb_user["name"])
    rows = db.scalars(
        select(Shift)
        .where(
            or_(
                Shift.merchant_id == user.id,
                Shift.assigned_student_id == user.id,
                Shift.status == "open",
            )
        )
        .order_by(desc(Shift.created_at))
        .limit(50)
    ).all()
    return {"shifts": [_serialize_cloud_shift(s) for s in rows]}


@router.post("/shifts")
async def cloud_create_shift(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    fb_user = _require_firebase_user(request)
    merchant = _get_or_create_firebase_user(db, fb_user["uid"], fb_user["email"], fb_user["name"])

    if merchant.role != "shopkeeper":
        raise HTTPException(
            status_code=403, detail="Only verified merchants can post shifts."
        )
    if is_merchant_vacancy_suspended(merchant):
        raise HTTPException(
            status_code=403, detail="Your merchant account is suspended from posting vacancies."
        )
    if not is_account_subscription_active(merchant):
        raise HTTPException(
            status_code=402, detail="Active merchant plan required to publish vacancies."
        )
    if not merchant.kyc_verified or merchant.kyc_status != "verified":
        raise HTTPException(
            status_code=403, detail="Mandatory merchant KYC verification required before posting shifts."
        )

    body = await read_json_body(request)

    title = str(body.get("title") or "").strip()
    try:
        pay_amount_inr = float(body.get("payAmountInr"))
    except (TypeError, ValueError):
        pay_amount_inr = -1.0

    if not title or len(title) > 160:
        return JSONResponse(status_code=400, content={"error": "A valid shift title is required."})
    if not math.isfinite(pay_amount_inr) or pay_amount_inr <= 0:
        return JSONResponse(
            status_code=400, content={"error": "A valid shift pay amount is required."}
        )

    shift = Shift(
        merchant_id=merchant.id,
        title=title[:160],
        job_mode="online" if body.get("jobMode") == "online" else "offline",
        category=str(body.get("category") or "General").strip()[:80],
        description=str(body.get("description") or "").strip()[:1000],
        location=str(body.get("location") or "").strip()[:140] or "Remote",
        timing=str(body.get("shiftTime") or "").strip()[:100] or "Flexible",
        pay_amount=float(max(1, round(pay_amount_inr))),
        status="open",
    )
    db.add(shift)
    db.commit()
    db.refresh(shift)
    return JSONResponse(status_code=201, content={"shift": _serialize_cloud_shift(shift)})


@router.get("/ledger")
def cloud_ledger(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    fb_user = _require_firebase_user(request)
    user = _get_or_create_firebase_user(db, fb_user["uid"], fb_user["email"], fb_user["name"])
    txs = db.scalars(
        select(WalletTransaction)
        .where(WalletTransaction.user_id == user.id)
        .order_by(desc(WalletTransaction.created_at))
        .limit(100)
    ).all()
    return {
        "entries": [
            {
                "id": t.id,
                "txRef": t.tx_ref,
                "txType": t.tx_type,
                "title": t.title,
                "amountInr": round(float(t.amount or 0.0), 2),
                "upiHandle": t.upi_handle,
                "utrNumber": t.utr_number,
                "status": t.status,
                "createdAt": to_iso_z(t.created_at),
            }
            for t in txs
        ]
    }
