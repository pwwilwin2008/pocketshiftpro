"""Work Progress Reports, AI audit summaries, CSV exports, and Full Audit reports (/api/reports/*).

1:1 port of src/routes/reports.ts backed by SQLAlchemy models.
"""

from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.ai_service import summarize_work_progress_with_ai
from backend.audit import build_full_work_progress_audit_csv
from backend.database import get_db
from backend.domain import (
    build_30day_completion_trend,
    calculate_progress_analytics,
    escape_csv_cell,
)
from backend.helpers import (
    ai_rate_limiter,
    enforce_ai_daily_quota,
    enforce_rate_limit,
    format_date_time,
    get_current_user,
    read_json_body,
    to_iso_z,
)
from backend.models import Shift, User, WorkProgressReport

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _parse_checklist(raw_json: str | None) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(raw_json or "[]")
        if isinstance(parsed, list):
            return [
                {"label": str(c.get("label", "")), "done": bool(c.get("done"))}
                for c in parsed
                if isinstance(c, dict)
            ]
    except Exception:
        pass
    return []


def _serialize_report(db: Session, r: WorkProgressReport) -> dict[str, Any]:
    shift = db.get(Shift, r.shift_id)
    student = db.get(User, r.student_id)
    merchant = db.get(User, r.merchant_id)
    checklist = _parse_checklist(r.checklist_json)
    done_count = sum(1 for c in checklist if c.get("done"))

    return {
        "id": r.id,
        "shift_id": r.shift_id,
        "shift_title": shift.title if shift else f"Shift #{r.shift_id}",
        "shift_mode": shift.job_mode if shift else "offline",
        "shift_status": shift.status if shift else "assigned",
        "shift_pay": shift.pay_amount if shift else 0,
        "student_id": r.student_id,
        "student_name": student.name if student else "Student",
        "student_kyc_verified": bool(
            student and student.kyc_verified and student.kyc_status == "verified"
        ),
        "shopkeeper_id": r.merchant_id,
        "merchant_name": (merchant.business_name or merchant.name) if merchant else "Merchant",
        "milestone_title": r.milestone_title,
        "progress_percent": int(r.progress_percent or 0),
        "hours_logged": float(r.hours_logged or 0.0),
        "status": r.status,
        "work_summary": r.work_summary,
        "deliverables_url": r.deliverable_url,
        "checklist_items": checklist,
        "checklist_done": done_count,
        "checklist_total": len(checklist),
        "merchant_feedback": r.merchant_feedback,
        "ai_summary": r.ai_summary,
        "created_at": format_date_time(r.created_at),
        "updated_at": format_date_time(r.updated_at or r.created_at),
    }


@router.post("/create")
async def create_report(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role != "student":
        raise HTTPException(
            status_code=403, detail="Only assigned students can submit work progress reports."
        )

    body = await read_json_body(request)
    try:
        shift_id = int(str(body.get("shift_id") or ""))
    except (TypeError, ValueError):
        shift_id = -1

    milestone_title = str(body.get("milestone_title") or "").strip()
    try:
        progress_percent = int(round(float(body.get("progress_percent"))))
    except (TypeError, ValueError):
        progress_percent = -1
    try:
        hours_logged = round(float(body.get("hours_logged")), 2)
    except (TypeError, ValueError):
        hours_logged = -1.0
    work_summary = str(body.get("work_summary") or "").strip()
    raw_url = str(body.get("deliverables_url") or "").strip()

    shift = db.get(Shift, shift_id)
    if not shift or shift.assigned_student_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="You can only submit work progress reports for shifts assigned to your account.",
        )
    if not milestone_title or len(milestone_title) < 3:
        raise HTTPException(
            status_code=400, detail="Enter a clear milestone title (at least 3 characters)."
        )
    if progress_percent < 0 or progress_percent > 100:
        raise HTTPException(
            status_code=400, detail="Progress percentage must be between 0% and 100%."
        )
    if not math.isfinite(hours_logged) or hours_logged <= 0 or hours_logged > 200:
        raise HTTPException(
            status_code=400, detail="Hours logged must be greater than 0 and under 200."
        )
    if not work_summary or len(work_summary) < 10:
        raise HTTPException(
            status_code=400,
            detail="Provide a concise work summary (at least 10 characters) describing what was completed.",
        )

    deliverables_url: str | None = None
    if raw_url:
        if not re.match(r"^https?://", raw_url, re.IGNORECASE):
            raise HTTPException(
                status_code=400, detail="Deliverable proof URL must start with http:// or https://."
            )
        deliverables_url = raw_url

    raw_checklist = body.get("checklist_items") if isinstance(body.get("checklist_items"), list) else []
    checklist_items: list[dict[str, Any]] = []
    for item in raw_checklist:
        if isinstance(item, str):
            lbl = item.strip()
            if lbl:
                checklist_items.append({"label": lbl, "done": True})
        elif isinstance(item, dict):
            lbl = str(item.get("label") or "").strip()
            if lbl:
                checklist_items.append({"label": lbl, "done": bool(item.get("done"))})
        if len(checklist_items) >= 12:
            break

    now_dt = datetime.now(timezone.utc)
    report = WorkProgressReport(
        shift_id=shift.id,
        student_id=user.id,
        merchant_id=shift.merchant_id,
        milestone_title=milestone_title,
        progress_percent=progress_percent,
        hours_logged=hours_logged,
        status="milestone_submitted" if progress_percent >= 100 else "in_progress",
        work_summary=work_summary,
        deliverable_url=deliverables_url,
        checklist_json=json.dumps(checklist_items, ensure_ascii=False),
        merchant_feedback=None,
        ai_summary=None,
        created_at=now_dt,
        updated_at=now_dt,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    return {
        "message": f"Work Progress Report #{report.id} submitted ({progress_percent}% complete, {hours_logged} hrs).",
        "report": _serialize_report(db, report),
    }


@router.get("/my-student")
def my_student_reports(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Student access required.")

    my_reports = db.scalars(
        select(WorkProgressReport)
        .where(WorkProgressReport.student_id == user.id)
        .order_by(desc(WorkProgressReport.id))
    ).all()

    eligible_shifts = db.scalars(
        select(Shift)
        .where(
            Shift.assigned_student_id == user.id,
            Shift.status.in_(["assigned", "in_progress", "completed"]),
        )
        .order_by(desc(Shift.id))
    ).all()

    report_dicts = [
        {
            "progress_percent": r.progress_percent,
            "hours_logged": r.hours_logged,
            "status": r.status,
            "created_at": r.created_at,
        }
        for r in my_reports
    ]

    return {
        "analytics": calculate_progress_analytics(report_dicts),
        "completion_trend_30d": build_30day_completion_trend(report_dicts),
        "eligible_shifts": [
            {
                "id": s.id,
                "title": s.title,
                "job_mode": s.job_mode,
                "status": s.status,
                "pay_amount": s.pay_amount,
            }
            for s in eligible_shifts
        ],
        "reports": [_serialize_report(db, r) for r in my_reports],
    }


@router.get("/merchant")
def merchant_reports(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if user.role != "shopkeeper":
        raise HTTPException(status_code=403, detail="Merchant access required.")

    reports = db.scalars(
        select(WorkProgressReport)
        .where(WorkProgressReport.merchant_id == user.id)
        .order_by(desc(WorkProgressReport.id))
    ).all()

    report_dicts = [
        {
            "progress_percent": r.progress_percent,
            "hours_logged": r.hours_logged,
            "status": r.status,
            "created_at": r.created_at,
        }
        for r in reports
    ]
    return {
        "analytics": calculate_progress_analytics(report_dicts),
        "reports": [_serialize_report(db, r) for r in reports],
    }


@router.get("/export/csv")
def export_csv(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> Response:
    stmt = (
        select(WorkProgressReport)
        .where(
            WorkProgressReport.merchant_id == user.id
            if user.role == "shopkeeper"
            else WorkProgressReport.student_id == user.id
        )
        .order_by(desc(WorkProgressReport.id))
    )
    matching = [_serialize_report(db, r) for r in db.scalars(stmt).all()]

    header = [
        "Report ID",
        "Shift Title",
        "Mode",
        "Student",
        "Merchant",
        "Milestone",
        "Progress (%)",
        "Hours Logged",
        "Status",
        "Work Summary",
        "Merchant Feedback",
        "Deliverable URL",
        "Submitted At (UTC)",
    ]
    rows = [
        ",".join(escape_csv_cell(c) for c in header),
        *[
            ",".join(
                escape_csv_cell(c)
                for c in [
                    r["id"],
                    r["shift_title"],
                    r["shift_mode"],
                    r["student_name"],
                    r["merchant_name"],
                    r["milestone_title"],
                    r["progress_percent"],
                    r["hours_logged"],
                    r["status"],
                    r["work_summary"],
                    r["merchant_feedback"] or "",
                    r["deliverables_url"] or "",
                    r["created_at"],
                ]
            )
            for r in matching
        ],
    ]
    csv_body = "\ufeff" + "\r\n".join(rows) + "\r\n"
    return Response(
        content=csv_body.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="pocketshift_work_progress_reports.csv"'
        },
    )


@router.get("/export/full-audit")
def export_full_audit(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> Response:
    is_merchant = user.role == "shopkeeper"
    matching_reports = db.scalars(
        select(WorkProgressReport)
        .where(
            WorkProgressReport.merchant_id == user.id
            if is_merchant
            else WorkProgressReport.student_id == user.id
        )
        .order_by(desc(WorkProgressReport.id))
    ).all()

    report_rows: list[dict[str, Any]] = []
    for r in matching_reports:
        shift = db.get(Shift, r.shift_id)
        student = db.get(User, r.student_id)
        merchant = db.get(User, r.merchant_id)
        report_rows.append(
            {
                "report": r,
                "checklist_items": _parse_checklist(r.checklist_json),
                "shiftTitle": shift.title if shift else f"Shift #{r.shift_id}",
                "shiftMode": shift.job_mode if shift else "offline",
                "shiftPay": shift.pay_amount if shift else 0,
                "shiftStatus": shift.status if shift else "assigned",
                "otpVerifiedAt": to_iso_z(shift.otp_verified_at) if shift else None,
                "completedAt": to_iso_z(shift.completed_at) if shift else None,
                "studentName": student.name if student else "Student",
                "studentKycVerified": bool(
                    student and student.kyc_verified and student.kyc_status == "verified"
                ),
                "merchantName": (
                    (merchant.business_name or merchant.name) if merchant else "Merchant"
                ),
            }
        )

    matching_shifts = db.scalars(
        select(Shift)
        .where(
            Shift.merchant_id == user.id
            if is_merchant
            else Shift.assigned_student_id == user.id
        )
        .order_by(desc(Shift.id))
    ).all()

    shift_rows: list[dict[str, Any]] = []
    for s in matching_shifts:
        reports_for_shift = [r for r in matching_reports if r.shift_id == s.id]
        total_hours = sum(float(r.hours_logged or 0.0) for r in reports_for_shift)
        if is_merchant:
            st = db.get(User, s.assigned_student_id) if s.assigned_student_id else None
            counterparty = st.name if st else "Unassigned"
        else:
            m = db.get(User, s.merchant_id)
            counterparty = (m.business_name or m.name) if m else "Merchant"
        shift_rows.append(
            {
                "shift": s,
                "counterpartyName": counterparty,
                "reportCount": len(reports_for_shift),
                "totalHoursLogged": total_hours,
            }
        )

    now_dt = datetime.now(timezone.utc)
    csv_body = build_full_work_progress_audit_csv(
        viewer=user,
        generated_at=now_dt,
        report_rows=report_rows,
        shift_rows=shift_rows,
    )
    date_stamp = now_dt.strftime("%Y-%m-%d")
    role_slug = "merchant" if is_merchant else "student"
    return Response(
        content=csv_body.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="pocketshift_full_audit_{role_slug}_{date_stamp}.csv"'
        },
    )


@router.post("/{report_id}/review")
async def review_report(
    report_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role != "shopkeeper":
        raise HTTPException(
            status_code=403, detail="Only merchants can review work progress reports."
        )
    report = db.get(WorkProgressReport, report_id)
    if not report or report.merchant_id != user.id:
        raise HTTPException(
            status_code=404, detail="Work progress report not found for your account."
        )

    body = await read_json_body(request)
    decision = str(body.get("decision") or "").strip()
    feedback = str(body.get("merchant_feedback") or "").strip()

    if decision not in ("approved", "revision_requested"):
        raise HTTPException(
            status_code=400, detail="Decision must be 'approved' or 'revision_requested'."
        )
    if decision == "revision_requested" and len(feedback) < 5:
        raise HTTPException(
            status_code=400, detail="Please add brief feedback explaining what needs revision."
        )

    report.status = decision
    report.merchant_feedback = feedback or ("Milestone approved." if decision == "approved" else None)
    report.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(report)

    return {
        "message": (
            "Milestone approved!"
            if decision == "approved"
            else "Revision requested. Student has been notified in their Work Progress dashboard."
        ),
        "report": _serialize_report(db, report),
    }


@router.post("/{report_id}/ai-summary")
def ai_summary_report(
    report_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(ai_rate_limiter, request, "AI report summary")
    enforce_ai_daily_quota(db, user.id, "report_ai_summary")
    report = db.get(WorkProgressReport, report_id)
    if not report or (report.merchant_id != user.id and report.student_id != user.id):
        raise HTTPException(status_code=404, detail="Work progress report not found.")

    shift = db.get(Shift, report.shift_id)
    student = db.get(User, report.student_id)
    checklist = _parse_checklist(report.checklist_json)
    done_count = sum(1 for c in checklist if c.get("done"))

    try:
        summary = summarize_work_progress_with_ai(
            shift_title=shift.title if shift else f"Shift #{report.shift_id}",
            student_name=student.name if student else "Student",
            milestone_title=report.milestone_title,
            progress_percent=int(report.progress_percent or 0),
            hours_logged=float(report.hours_logged or 0.0),
            work_summary=report.work_summary,
            checklist_done=done_count,
            checklist_total=len(checklist),
            language=user.preferred_lang or "en",
        )
        report.ai_summary = summary
        report.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(report)
        return {"ai_summary": summary, "report": _serialize_report(db, report)}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc) or "AI summary failed.")
