"""Masked applicant screening call bridge route (/api/rtc/*)."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.helpers import get_blocked_user_ids, get_current_user, mask_phone_6x
from backend.models import RtcSignal, Shift, ShiftApplication, User

router = APIRouter(prefix="/api/rtc", tags=["rtc"])


@router.post("/masked-call/{app_id}")
def masked_call(
    app_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role != "shopkeeper":
        raise HTTPException(
            status_code=403, detail="Only shops can initiate applicant screening calls."
        )
    if not user.kyc_verified or user.kyc_status != "verified":
        raise HTTPException(
            status_code=403,
            detail="KYC Verification Required: Masked screening calls are blocked until merchant KYC succeeds.",
        )

    app = db.get(ShiftApplication, app_id)
    shift = db.get(Shift, app.shift_id) if app else None
    student = db.get(User, app.student_id) if app else None
    if (
        not app
        or not shift
        or not student
        or shift.merchant_id != user.id
        or student.deleted_at is not None
        or student.account_suspended
    ):
        raise HTTPException(
            status_code=403, detail="Access denied: This applicant belongs to another shop or is unavailable."
        )

    if student.id in get_blocked_user_ids(db, user.id):
        raise HTTPException(
            status_code=403, detail="Screening call blocked due to an active safety block."
        )

    bridge_code = f"PS-BRIDGE-{secrets.token_hex(3).upper()}"
    virtual_num = f"+91-80-4719-{1000 + (app.id % 8999)}"

    signal = RtcSignal(
        application_id=app.id,
        caller_id=user.id,
        student_id=app.student_id,
        channel_code=bridge_code,
        virtual_number=virtual_num,
        status="BRIDGE_CONNECTED",
    )
    db.add(signal)
    db.commit()

    masked = mask_phone_6x(student.phone)
    return {
        "status": "connected",
        "bridge_code": bridge_code,
        "virtual_bridge_number": virtual_num,
        "masked_student_phone": masked,
        "student_name": student.name,
        "message": (
            f"Masked Call Bridge ({bridge_code}) connected to {student.name} ({masked}) "
            f"via Virtual Relay {virtual_num}."
        ),
    }
