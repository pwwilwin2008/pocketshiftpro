"""User Safety routes: Report, Wage-Not-Received dispute, and Block (/api/safety/*)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.helpers import (
    auth_rate_limiter,
    enforce_rate_limit,
    format_date_time,
    get_current_user,
    read_json_body,
)
from backend.models import SafetyReport, Shift, User, UserBlock

router = APIRouter(prefix="/api/safety", tags=["safety"])

VALID_REPORT_CATEGORIES = {
    "wage_not_received",
    "harassment",
    "fraud",
    "safety",
    "other",
}


@router.post("/report")
async def create_safety_report(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "safety report")
    body = await read_json_body(request)

    category = str(body.get("category") or "other").strip().lower()
    if category not in VALID_REPORT_CATEGORIES:
        raise HTTPException(
            status_code=400,
            detail="Invalid report category. Use wage_not_received, harassment, fraud, safety, or other.",
        )

    description = str(body.get("description") or "").strip()[:1500]
    if len(description) < 10:
        raise HTTPException(
            status_code=400,
            detail="Please describe what happened in at least 10 characters so our safety team can review it.",
        )

    raw_shift_id = body.get("shift_id")
    shift: Shift | None = None
    if raw_shift_id is not None and str(raw_shift_id).strip() != "":
        try:
            candidate_shift = db.get(Shift, int(str(raw_shift_id)))
        except (TypeError, ValueError):
            candidate_shift = None
        if candidate_shift is not None:
            is_participant = (
                candidate_shift.merchant_id == user.id
                or candidate_shift.assigned_student_id == user.id
            )
            if not is_participant and user.role == "student":
                from backend.models import ShiftApplication

                has_app = db.scalar(
                    select(ShiftApplication.id).where(
                        ShiftApplication.shift_id == candidate_shift.id,
                        ShiftApplication.student_id == user.id,
                    )
                )
                is_participant = has_app is not None
            if not is_participant:
                raise HTTPException(
                    status_code=403,
                    detail="You can only attach shifts linked to your own account.",
                )
            shift = candidate_shift

    raw_target_id = body.get("target_user_id")
    target_user_id: int | None = None
    if raw_target_id is not None and str(raw_target_id).strip() != "":
        try:
            target_user_id = int(str(raw_target_id))
        except (TypeError, ValueError):
            target_user_id = None
    elif shift is not None:
        if user.role == "student":
            target_user_id = shift.merchant_id
        elif user.role == "shopkeeper" and shift.assigned_student_id:
            target_user_id = shift.assigned_student_id

    if target_user_id is None:
        raise HTTPException(
            status_code=400,
            detail="Please specify which user or shift you are reporting.",
        )
    if target_user_id == user.id:
        raise HTTPException(status_code=400, detail="You cannot file a report against yourself.")

    target = db.get(User, target_user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Reported user account not found.")

    report = SafetyReport(
        reporter_user_id=user.id,
        target_user_id=target.id,
        shift_id=shift.id if shift else None,
        category=category,
        description=description,
        status="open",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    label = (
        "Wage Not Received report"
        if category == "wage_not_received"
        else f"Safety report ({category.replace('_', ' ')})"
    )
    return {
        "message": f"{label} #{report.id} submitted to the PocketShift Admin Team for urgent review.",
        "report": {
            "id": report.id,
            "category": report.category,
            "target_user_id": report.target_user_id,
            "target_name": target.business_name or target.name,
            "shift_id": report.shift_id,
            "status": report.status,
            "created_at": format_date_time(report.created_at),
        },
    }


@router.get("/my-reports")
def list_my_reports(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = db.scalars(
        select(SafetyReport)
        .where(SafetyReport.reporter_user_id == user.id)
        .order_by(desc(SafetyReport.id))
        .limit(50)
    ).all()
    out: list[dict[str, Any]] = []
    for r in rows:
        target = db.get(User, r.target_user_id)
        shift = db.get(Shift, r.shift_id) if r.shift_id else None
        out.append(
            {
                "id": r.id,
                "category": r.category,
                "target_user_id": r.target_user_id,
                "target_name": (target.business_name or target.name) if target else f"User #{r.target_user_id}",
                "shift_id": r.shift_id,
                "shift_title": shift.title if shift else None,
                "description": r.description,
                "status": r.status,
                "admin_note": r.admin_note,
                "created_at": format_date_time(r.created_at),
            }
        )
    return {"reports": out}


@router.post("/block")
async def block_user(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(auth_rate_limiter, request, "user block")
    body = await read_json_body(request)

    try:
        target_user_id = int(str(body.get("target_user_id") or ""))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Valid target_user_id is required.")

    if target_user_id == user.id:
        raise HTTPException(status_code=400, detail="You cannot block yourself.")

    target = db.get(User, target_user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    reason = str(body.get("reason") or "").strip()[:300] or None
    existing = db.scalar(
        select(UserBlock).where(
            UserBlock.blocker_user_id == user.id,
            UserBlock.blocked_user_id == target.id,
        )
    )
    if not existing:
        db.add(
            UserBlock(
                blocker_user_id=user.id,
                blocked_user_id=target.id,
                reason=reason,
            )
        )
        db.commit()

    return {
        "message": f"Blocked {target.business_name or target.name}. Their shifts and applications are now hidden from you.",
        "blocked_user_id": target.id,
    }


@router.delete("/block/{target_user_id}")
def unblock_user(
    target_user_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    existing = db.scalar(
        select(UserBlock).where(
            UserBlock.blocker_user_id == user.id,
            UserBlock.blocked_user_id == target_user_id,
        )
    )
    if existing:
        db.delete(existing)
        db.commit()
    return {"message": "User unblocked."}


@router.get("/blocks")
def list_my_blocks(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = db.scalars(
        select(UserBlock)
        .where(UserBlock.blocker_user_id == user.id)
        .order_by(desc(UserBlock.id))
    ).all()
    items = []
    for b in rows:
        target = db.get(User, b.blocked_user_id)
        items.append(
            {
                "blocked_user_id": b.blocked_user_id,
                "name": (target.business_name or target.name) if target else f"User #{b.blocked_user_id}",
                "role": target.role if target else "unknown",
                "reason": b.reason,
                "created_at": format_date_time(b.created_at),
            }
        )
    return {"blocks": items}
