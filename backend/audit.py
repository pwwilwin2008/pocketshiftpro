"""UTF-8 BOM Full Work Progress Audit CSV generator — 1:1 port of src/audit.ts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.domain import calculate_progress_analytics, escape_csv_cell, evaluate_subscription


def _fmt_dt(dt: datetime | str | None) -> str:
    if dt is None:
        return ""
    if isinstance(dt, datetime):
        utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        return utc.strftime("%Y-%m-%d %H:%M")
    return str(dt)


def _csv_line(cells: list[Any]) -> str:
    return ",".join(escape_csv_cell(c) for c in cells)


def build_full_work_progress_audit_csv(
    viewer: Any,
    generated_at: datetime,
    report_rows: list[dict[str, Any]],
    shift_rows: list[dict[str, Any]],
) -> str:
    role_title = "Merchant" if viewer.role == "shopkeeper" else "Student"
    sub = evaluate_subscription(
        viewer.role,
        viewer.subscription_started_at,
        viewer.subscription_expires_at,
        viewer.subscription_plan,
        generated_at,
    )

    analytics = calculate_progress_analytics(
        [
            {
                "progress_percent": r["report"].progress_percent,
                "hours_logged": r["report"].hours_logged,
                "status": r["report"].status,
            }
            for r in report_rows
        ]
    )

    completed_shifts_count = sum(1 for s in shift_rows if s["shift"].status == "completed")
    total_completed_pay = sum(
        float(s["shift"].pay_amount or 0) for s in shift_rows if s["shift"].status == "completed"
    )

    lines: list[str] = []

    # Section 1: Executive Audit Summary
    lines.append(_csv_line(["POCKETSHIFT FULL WORK PROGRESS AUDIT REPORT"]))
    lines.append(_csv_line(["Audit Scope", f"{role_title} Work Progress & Shift Attendance Audit"]))
    lines.append(_csv_line(["Generated At (UTC)", _fmt_dt(generated_at)]))
    account_holder = (
        f"{viewer.business_name} ({viewer.name})"
        if viewer.role == "shopkeeper" and viewer.business_name
        else viewer.name
    )
    lines.append(_csv_line(["Account Holder", account_holder]))
    lines.append(_csv_line(["Account Role", role_title]))
    lines.append(_csv_line(["Location", viewer.location or ""]))
    kyc_label = (
        "VERIFIED (Shield Active)"
        if (viewer.kyc_verified and viewer.kyc_status == "verified")
        else str(viewer.kyc_status or "not_submitted").upper()
    )
    lines.append(_csv_line(["KYC Verification Status", kyc_label]))

    if viewer.role == "shopkeeper":
        if sub["subscription_plan"] == "merchant_annual_100":
            plan_label = (
                f"Merchant Annual ₹100/Year ({sub['subscription_status'].upper()}, "
                f"{sub['subscription_days_remaining']} days left)"
            )
        else:
            plan_label = (
                f"Merchant Year 1 Free ({sub['subscription_status'].upper()}, "
                f"{sub['subscription_days_remaining']} days left · ₹100/Year from Year 2)"
            )
    else:
        plan_label = (
            f"Student Monthly ₹100/Month ({sub['subscription_status'].upper()}, "
            f"{sub['subscription_days_remaining']} days left)"
        )
    lines.append(_csv_line(["Membership Plan", plan_label]))
    lines.append("")

    # Section 2: Aggregate KPI Metrics
    lines.append(_csv_line(["AUDIT SUMMARY METRICS"]))
    lines.append(
        _csv_line(
            [
                "Total Shifts",
                "Completed Shifts",
                "Total Work Reports",
                "Approved Milestones",
                "Revision Requested",
                "Pending Review",
                "Total Hours Logged",
                "Average Completion (%)",
                "Completed Shift Payouts (INR)",
            ]
        )
    )
    lines.append(
        _csv_line(
            [
                len(shift_rows),
                completed_shifts_count,
                analytics["total_reports"],
                analytics["approved_count"],
                analytics["revision_count"],
                analytics["pending_review_count"],
                analytics["total_hours"],
                analytics["avg_progress"],
                round(total_completed_pay, 2),
            ]
        )
    )
    lines.append("")

    # Section 3: Detailed Work Progress Reports Ledger
    lines.append(_csv_line(["WORK PROGRESS REPORTS LEDGER"]))
    lines.append(
        _csv_line(
            [
                "Report ID",
                "Shift ID",
                "Shift Title",
                "Job Mode",
                "Shift Pay (INR)",
                "Shift Status",
                "OTP Check-In (UTC)",
                "Shift Completed (UTC)",
                "Student Name",
                "Student KYC Verified",
                "Merchant Name",
                "Milestone Title",
                "Progress (%)",
                "Hours Logged",
                "Checklist Completed",
                "Checklist Details",
                "Review Status",
                "Work Summary",
                "Merchant Feedback",
                "AI Executive Audit",
                "Deliverable Proof URL",
                "Submitted At (UTC)",
                "Last Updated (UTC)",
            ]
        )
    )

    if not report_rows:
        lines.append(_csv_line(["No work progress reports recorded yet."]))
    else:
        for row in report_rows:
            r = row["report"]
            checklist = row.get("checklist_items") or []
            done_count = sum(1 for c in checklist if c.get("done"))
            checklist_summary = f"{done_count}/{len(checklist)}" if checklist else "0/0"
            checklist_details = "; ".join(
                f"{'[x]' if c.get('done') else '[ ]'} {c.get('label', '')}" for c in checklist
            )
            lines.append(
                _csv_line(
                    [
                        r.id,
                        r.shift_id,
                        row["shiftTitle"],
                        row["shiftMode"],
                        row["shiftPay"],
                        row["shiftStatus"],
                        row.get("otpVerifiedAt") or "",
                        row.get("completedAt") or "",
                        row["studentName"],
                        "Yes" if row["studentKycVerified"] else "No",
                        row["merchantName"],
                        r.milestone_title,
                        r.progress_percent,
                        r.hours_logged,
                        checklist_summary,
                        checklist_details,
                        r.status,
                        r.work_summary,
                        r.merchant_feedback or "",
                        r.ai_summary or "",
                        r.deliverable_url or "",
                        _fmt_dt(r.created_at),
                        _fmt_dt(getattr(r, "updated_at", None) or r.created_at),
                    ]
                )
            )
    lines.append("")

    # Section 4: Shift & Attendance Audit Log
    lines.append(_csv_line(["SHIFT & ATTENDANCE AUDIT LOG"]))
    lines.append(
        _csv_line(
            [
                "Shift ID",
                "Shift Title",
                "Job Mode",
                "Location",
                "Shift Date",
                "Shift Timing",
                "Pay (INR)",
                "Shift Status",
                "Assigned Student" if viewer.role == "shopkeeper" else "Merchant / Business",
                "OTP Check-In (UTC)",
                "Completed At (UTC)",
                "Reports Submitted",
                "Total Hours Reported",
            ]
        )
    )

    if not shift_rows:
        lines.append(_csv_line(["No shifts associated with this account yet."]))
    else:
        for s_row in shift_rows:
            s = s_row["shift"]
            lines.append(
                _csv_line(
                    [
                        s.id,
                        s.title,
                        s.job_mode,
                        s.location,
                        s.shift_date or "Flexible",
                        s.timing,
                        s.pay_amount,
                        s.status,
                        s_row["counterpartyName"],
                        _fmt_dt(s.otp_verified_at) if s.otp_verified_at else "",
                        _fmt_dt(s.completed_at) if s.completed_at else "",
                        s_row["reportCount"],
                        round(float(s_row["totalHoursLogged"] or 0.0), 2),
                    ]
                )
            )

    return "\ufeff" + "\r\n".join(lines) + "\r\n"
