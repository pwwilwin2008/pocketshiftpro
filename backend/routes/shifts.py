"""Shifts, applications, Hashed Expiring Arrival OTP, direct UPI payout, and AI Shop Rating routes (/api/shifts/*)."""

from __future__ import annotations

import json
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from backend.ai_service import analyze_shop_complaint_with_ai, sanitize_stored_poster_image
from backend.config import (
    ARRIVAL_OTP_LOCKOUT_MINUTES,
    ARRIVAL_OTP_MAX_ATTEMPTS,
    ARRIVAL_OTP_TTL_MINUTES,
)
from backend.database import get_db
from backend.domain import build_upi_payment_uri, is_valid_utr_number, normalize_utr_number
from backend.helpers import (
    enforce_rate_limit,
    format_date_time,
    get_blocked_user_ids,
    get_current_user,
    get_optional_current_user,
    is_account_subscription_active,
    is_merchant_vacancy_suspended,
    make_qr_data_url,
    mask_phone_6x,
    otp_rate_limiter,
    read_json_body,
    record_transaction,
    to_iso_z,
)
from backend.models import Shift, ShiftApplication, ShopReview, User
from backend.security import (
    encrypt_sensitive_value,
    hash_arrival_otp,
    verify_arrival_otp_hash,
)

router = APIRouter(prefix="/api/shifts", tags=["shifts"])


def _today_iso_date() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _expire_past_shifts(db: Session) -> None:
    today_str = _today_iso_date()
    candidates = db.scalars(
        select(Shift).where(
            Shift.job_mode == "offline",
            Shift.status.in_(["open", "assigned"]),
            Shift.shift_date.is_not(None),
            Shift.shift_date < today_str,
        )
    ).all()
    if candidates:
        for s in candidates:
            s.status = "expired"
        db.commit()


def _serialize_shift(
    db: Session,
    s: Shift,
    include_arrival_otp_meta: bool = False,
    include_merchant_phone: bool = False,
) -> dict[str, Any]:
    shopkeeper = db.get(User, s.merchant_id)
    assigned_student = db.get(User, s.assigned_student_id) if s.assigned_student_id else None
    app_count = (
        db.scalar(select(func.count()).select_from(ShiftApplication).where(ShiftApplication.shift_id == s.id))
        or 0
    )

    base: dict[str, Any] = {
        "id": s.id,
        "job_mode": s.job_mode or "offline",
        "shopkeeper_id": s.merchant_id,
        "shopkeeper_name": (
            (shopkeeper.business_name or shopkeeper.name) if shopkeeper else "Merchant"
        ),
        "shopkeeper_kyc_verified": bool(
            shopkeeper and shopkeeper.kyc_verified and shopkeeper.kyc_status == "verified"
        ),
        "shopkeeper_rating_average": (
            round(float(shopkeeper.rating_average), 1)
            if shopkeeper and shopkeeper.rating_average is not None
            else 5.0
        ),
        "shopkeeper_rating_count": max(0, int(shopkeeper.rating_count or 0)) if shopkeeper else 0,
        "shopkeeper_phone": shopkeeper.phone if (include_merchant_phone and shopkeeper) else "",
        "title": s.title,
        "category": s.category,
        "description": s.description,
        "location": s.location,
        "shift_date": s.shift_date or "Flexible / No Date",
        "shift_time": s.timing,
        "pay_amount": s.pay_amount,
        "poster_image": s.poster_image,
        "is_urgent_sos": bool(s.is_urgent_sos),
        "required_skills": getattr(s, "required_skills", None) or "",
        "vacancies_count": max(1, int(getattr(s, "vacancies_count", 1) or 1)),
        "status": s.status,
        "applicant_count": int(app_count),
        "assigned_student_id": s.assigned_student_id,
        "assigned_student_name": assigned_student.name if assigned_student else None,
        "otp_verified_at": to_iso_z(s.otp_verified_at),
        "completed_at": to_iso_z(s.completed_at),
    }
    if include_arrival_otp_meta:
        # OTP is stored hashed only; merchant receives plaintext once on accept or regenerate.
        base["has_arrival_otp"] = bool(s.arrival_otp_hash)
        base["arrival_otp_expires_at"] = to_iso_z(s.arrival_otp_expires_at)
        base["arrival_otp_attempts"] = int(s.arrival_otp_attempts or 0)
        base["arrival_otp_locked_until"] = to_iso_z(s.arrival_otp_locked_until)
    return base


@router.get("/live-feed")
def live_feed(db: Session = Depends(get_db)) -> dict[str, Any]:
    _expire_past_shifts(db)
    rows = db.scalars(select(Shift).where(Shift.status == "open").order_by(desc(Shift.id))).all()
    open_shifts: list[Shift] = []
    for s in rows:
        merchant = db.get(User, s.merchant_id)
        if not merchant or (
            not merchant.account_suspended
            and not merchant.permanently_banned
            and not is_merchant_vacancy_suspended(merchant)
        ):
            open_shifts.append(s)
    latest = open_shifts[0] if open_shifts else None
    return {
        "open_count": len(open_shifts),
        "latest_shift_id": latest.id if latest else 0,
        "latest_shift_title": latest.title if latest else None,
    }


@router.post("/create")
async def create_shift(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role != "shopkeeper":
        raise HTTPException(status_code=403, detail="Only merchants/employers can post vacancies.")
    if user.permanently_banned or user.account_suspended:
        raise HTTPException(
            status_code=403,
            detail="Permanent Account Suspension: Your merchant account has been blocked and suspended from PocketShift.",
        )
    if is_merchant_vacancy_suspended(user):
        until_iso = to_iso_z(user.vacancy_suspended_until) or ""
        until_date = until_iso.split("T")[0] if until_iso else "1 Year"
        raise HTTPException(
            status_code=403,
            detail=(
                f"1-Year Vacancy Posting Suspension: Your merchant account is suspended from posting "
                f"any vacancy in this app or website for 1 year (until {until_date}) due to a verified "
                "student complaint. A repeat violation will permanently ban your account."
            ),
        )
    if not is_account_subscription_active(user):
        raise HTTPException(
            status_code=402,
            detail="Your Year 1 Free merchant access has expired. Renew your ₹100/year Merchant Annual Plan to publish vacancies.",
        )
    if not user.kyc_verified or user.kyc_status != "verified":
        raise HTTPException(
            status_code=403,
            detail=(
                "KYC Verification Pending: Publishing vacancies is blocked until your KYC verification is approved."
                if user.kyc_status == "pending"
                else "Mandatory KYC Required: Verify your Aadhaar, PAN, or Driving Licence before publishing vacancies."
            ),
        )

    body = await read_json_body(request)
    mode = str(body.get("job_mode") or "offline").strip().lower()
    if mode not in ("offline", "online"):
        raise HTTPException(status_code=400, detail="Job mode must be offline or online.")

    title = str(body.get("title") or "").strip()[:160]
    category = str(body.get("category") or "").strip()[:80]
    description = str(body.get("description") or "").strip()[:2000]
    try:
        pay_amount = float(body.get("pay_amount"))
    except (TypeError, ValueError):
        pay_amount = 0.0
    is_urgent_sos = bool(body.get("is_urgent_sos"))
    required_skills = str(body.get("required_skills") or "").strip()[:300] or None
    try:
        vacancies_count = max(1, min(50, int(body.get("vacancies_count") or 1)))
    except (TypeError, ValueError):
        vacancies_count = 1

    if not title or not math.isfinite(pay_amount) or pay_amount <= 0:
        raise HTTPException(status_code=400, detail="Job title and valid pay amount are required.")

    today_str = _today_iso_date()
    shift_date_val: str | None = None
    if mode == "offline":
        raw_date = str(body.get("shift_date") or "").strip()
        if not raw_date:
            raise HTTPException(
                status_code=400, detail="Shift date is required for offline vacancies."
            )
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw_date):
            raise HTTPException(
                status_code=400, detail="Shift date must be in YYYY-MM-DD format."
            )
        try:
            datetime.strptime(raw_date, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(
                status_code=400, detail="Enter a valid calendar date for the shift."
            )
        if raw_date < today_str:
            raise HTTPException(
                status_code=400, detail="Offline shift date cannot be in the past."
            )
        shift_date_val = raw_date
        loc_val = str(body.get("location") or user.location or "Kochi").strip()[:140]
        time_val = str(body.get("shift_time") or "9:00 AM - 5:00 PM").strip()[:120]
    else:
        shift_date_val = None
        loc_val = str(body.get("location") or "Remote / Online").strip()[:140]
        time_val = str(body.get("shift_time") or "Flexible Multi-Day").strip()[:120]

    poster_image = sanitize_stored_poster_image(body.get("poster_image"))
    shift = Shift(
        merchant_id=user.id,
        job_mode=mode,
        title=title,
        category=category or title,
        description=description or "Shift work.",
        location=loc_val,
        shift_date=shift_date_val,
        timing=time_val,
        pay_amount=pay_amount,
        poster_image=poster_image,
        is_urgent_sos=is_urgent_sos,
        required_skills=required_skills,
        vacancies_count=vacancies_count,
        status="open",
        assigned_student_id=None,
        arrival_otp=None,
        arrival_otp_hash=None,
        arrival_verified=False,
    )
    db.add(shift)
    db.commit()
    db.refresh(shift)

    return {
        "message": (
            f"{'Online' if mode == 'online' else 'Offline'} vacancy published! "
            "Multiple students can apply until you approve a candidate."
        ),
        "shift": _serialize_shift(
            db, shift, include_arrival_otp_meta=True, include_merchant_phone=True
        ),
    }


@router.get("/open")
def open_shifts(
    job_mode: str = Query(default=""),
    q_location: str = Query(default=""),
    q_needed: str = Query(default=""),
    viewer: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Free browsing for guests and logged-in students (with or without a paid plan).
    Filters out suspended merchants and any users blocked by/blocking the viewer."""
    _expire_past_shifts(db)
    loc_term = q_location.strip().lower()
    need_term = q_needed.strip().lower()
    blocked_ids = get_blocked_user_ids(db, viewer.id) if viewer else set()

    stmt = select(Shift).where(Shift.status == "open")
    if job_mode in ("offline", "online"):
        stmt = stmt.where(Shift.job_mode == job_mode)
    rows = db.scalars(stmt).all()

    visible = []
    for s in rows:
        if s.merchant_id in blocked_ids:
            continue
        merchant = db.get(User, s.merchant_id)
        if not merchant:
            continue
        if (
            merchant.account_suspended
            or merchant.permanently_banned
            or merchant.deleted_at is not None
            or is_merchant_vacancy_suspended(merchant)
        ):
            continue
        visible.append(s)

    visible.sort(key=lambda s: (0 if s.is_urgent_sos else 1, -s.id))

    needed_matches: list[dict[str, Any]] = []
    other_shifts: list[dict[str, Any]] = []

    for s in visible:
        serialized = _serialize_shift(
            db, s, include_arrival_otp_meta=False, include_merchant_phone=False
        )
        loc_match = not loc_term or loc_term in (s.location or "").lower()
        need_match = (
            not need_term
            or need_term in (s.title or "").lower()
            or need_term in (s.category or "").lower()
            or need_term in (s.description or "").lower()
        )
        if (loc_term or need_term) and loc_match and need_match:
            needed_matches.append(serialized)
        else:
            other_shifts.append(serialized)

    return {
        "needed_shifts": needed_matches,
        "other_shifts": other_shifts,
        "shifts": [*needed_matches, *other_shifts],
    }


@router.get("/my-posted")
def my_posted(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if user.role != "shopkeeper":
        raise HTTPException(status_code=403, detail="Only shops can view their posted vacancies.")
    _expire_past_shifts(db)
    blocked_ids = get_blocked_user_ids(db, user.id)

    shifts = db.scalars(
        select(Shift).where(Shift.merchant_id == user.id).order_by(desc(Shift.id))
    ).all()

    result: list[dict[str, Any]] = []
    for s in shifts:
        item = _serialize_shift(db, s, include_arrival_otp_meta=True, include_merchant_phone=True)
        apps = db.scalars(select(ShiftApplication).where(ShiftApplication.shift_id == s.id)).all()
        applicants: list[dict[str, Any]] = []
        for a in apps:
            if a.student_id in blocked_ids:
                continue
            student = db.get(User, a.student_id)
            if not student or student.deleted_at is not None:
                continue
            applicants.append(
                {
                    "application_id": a.id,
                    "student_id": student.id,
                    "student_name": student.name,
                    "student_phone": student.phone,
                    "masked_phone": mask_phone_6x(student.phone),
                    "institution_type": student.institution_type or "Student",
                    "skills": student.skills or "General Work",
                    "kyc_verified": bool(student.kyc_verified and student.kyc_status == "verified"),
                    "has_resume": bool(student.resume_file),
                    "resume_filename": student.resume_filename or ("student_resume.pdf" if student.resume_file else None),
                    "resume_uploaded_at": to_iso_z(student.resume_uploaded_at),
                    "resume_url": f"/api/auth/student-resume/{student.id}" if student.resume_file else None,
                    "note": a.note,
                    "screening_note": a.screening_note or "",
                    "status": a.status,
                }
            )
        item["applicants"] = applicants
        result.append(item)

    return {"shifts": result}


@router.get("/my-student-shifts")
def my_student_shifts(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Only students can view their applications.")
    _expire_past_shifts(db)

    apps = db.scalars(
        select(ShiftApplication)
        .where(ShiftApplication.student_id == user.id)
        .order_by(desc(ShiftApplication.id))
    ).all()

    result: list[dict[str, Any]] = []
    for a in apps:
        shift = db.get(Shift, a.shift_id)
        if not shift:
            continue
        s_data = _serialize_shift(
            db,
            shift,
            include_arrival_otp_meta=False,
            include_merchant_phone=(a.status == "accepted"),
        )
        s_data["application_status"] = a.status
        s_data["screening_note"] = a.screening_note
        s_data["otp_required"] = bool(a.status == "accepted" and shift.status == "assigned")
        result.append(s_data)

    return {"my_shifts": result}


@router.get("/my-reviews")
def my_reviews(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Only students can access shop ratings.")

    my_apps = db.scalars(
        select(ShiftApplication)
        .where(ShiftApplication.student_id == user.id)
        .order_by(desc(ShiftApplication.id))
    ).all()

    eligible_shops_map: dict[str, dict[str, Any]] = {}
    for app in my_apps:
        shift = db.get(Shift, app.shift_id)
        if not shift:
            continue
        merchant = db.get(User, shift.merchant_id)
        if not merchant or merchant.deleted_at is not None:
            continue
        key = f"shift_{shift.id}"
        eligible_shops_map[key] = {
            "shift_id": shift.id,
            "shift_title": shift.title,
            "shopkeeper_id": merchant.id,
            "shopkeeper_name": merchant.business_name or merchant.name,
            "location": shift.location or merchant.location or "Kerala",
            "relationship": (
                f"Assigned / Worked ({shift.status})"
                if shift.assigned_student_id == user.id
                else f"Applied ({app.status})"
            ),
            "shop_rating_average": (
                round(float(merchant.rating_average), 1)
                if merchant.rating_average is not None
                else 5.0
            ),
            "shop_rating_count": max(0, int(merchant.rating_count or 0)),
        }

    reviews = db.scalars(
        select(ShopReview)
        .where(ShopReview.student_id == user.id)
        .order_by(desc(ShopReview.id))
    ).all()

    serialized_reviews: list[dict[str, Any]] = []
    for r in reviews:
        merchant = db.get(User, r.shopkeeper_id)
        shift = db.get(Shift, r.shift_id) if r.shift_id else None
        try:
            cats = json.loads(r.ai_detected_categories_json or "[]")
            if not isinstance(cats, list):
                cats = []
        except Exception:
            cats = []
        serialized_reviews.append(
            {
                "id": r.id,
                "shift_id": r.shift_id,
                "shift_title": shift.title if shift else "Shop Visit",
                "shopkeeper_id": r.shopkeeper_id,
                "shopkeeper_name": (
                    (merchant.business_name or merchant.name)
                    if merchant
                    else f"Shop #{r.shopkeeper_id}"
                ),
                "stars": r.stars,
                "problem_from_merchant_side": bool(r.problem_from_merchant_side),
                "is_big_problem": bool(r.is_big_problem),
                "reason_privacy_shield": (
                    "Encrypted & 100% Private (Visible to nobody — analyzed by AI only)"
                    if r.private_reason_enc
                    else "No complaint reason required (Happy Rating)"
                ),
                "ai_credible": bool(r.ai_credible),
                "ai_credibility_score": int(r.ai_credibility_score or 0),
                "ai_severity": r.ai_severity,
                "ai_detected_categories": cats,
                "ai_action_taken": r.ai_action_taken,
                "ai_public_verdict": r.ai_public_verdict,
                "created_at": format_date_time(r.created_at),
            }
        )

    return {
        "eligible_shops": list(eligible_shops_map.values()),
        "my_reviews": serialized_reviews,
    }


@router.post("/rate-shop")
async def rate_shop(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if user.role != "student":
        raise HTTPException(
            status_code=403, detail="Only students can submit shop ratings and safety reports."
        )

    body = await read_json_body(request)
    raw_shift_id = body.get("shift_id")
    shift: Shift | None = None
    if raw_shift_id is not None and str(raw_shift_id).strip() != "":
        try:
            shift = db.get(Shift, int(str(raw_shift_id)))
        except (TypeError, ValueError):
            shift = None

    raw_shopkeeper_id = body.get("shopkeeper_id")
    merchant_id: int | None = None
    if raw_shopkeeper_id is not None and str(raw_shopkeeper_id).strip() != "":
        try:
            merchant_id = int(str(raw_shopkeeper_id))
        except (TypeError, ValueError):
            merchant_id = None
    elif shift is not None:
        merchant_id = shift.merchant_id

    merchant = db.get(User, merchant_id) if merchant_id is not None else None
    if not merchant or merchant.role != "shopkeeper":
        raise HTTPException(status_code=404, detail="Please select a valid shop/merchant to rate.")

    # Require a verified shift application/assignment with this merchant to prevent review bombing
    has_shift_rel = False
    student_apps = db.scalars(
        select(ShiftApplication).where(ShiftApplication.student_id == user.id)
    ).all()
    for a in student_apps:
        s_obj = db.get(Shift, a.shift_id)
        if s_obj and s_obj.merchant_id == merchant.id:
            if shift is None or s_obj.id == shift.id:
                has_shift_rel = True
                break
    if not has_shift_rel:
        raise HTTPException(
            status_code=403,
            detail="You can only rate a merchant after applying to or working one of their shifts. Use Safety Reports to report suspicious listings.",
        )

    # Prevent duplicate review spam for the same shift or merchant
    dup_stmt = select(ShopReview).where(
        ShopReview.student_id == user.id,
        ShopReview.shopkeeper_id == merchant.id,
    )
    if shift is not None:
        dup_stmt = dup_stmt.where(ShopReview.shift_id == shift.id)
    if db.scalar(dup_stmt):
        raise HTTPException(
            status_code=409,
            detail="You have already submitted a rating for this shift/merchant.",
        )

    try:
        raw_stars = float(body.get("stars"))
    except (TypeError, ValueError):
        raw_stars = -1.0
    if not math.isfinite(raw_stars) or raw_stars < 0 or raw_stars > 5:
        raise HTTPException(
            status_code=400, detail="Star rating must be between 0 Stars and 5 Stars."
        )

    stars = int(round(raw_stars))
    problem_from_merchant = (
        body.get("problem_from_merchant_side") is not False if stars == 0 else False
    )
    is_big_problem = bool(body.get("is_big_problem")) if stars == 0 else False
    private_reason = str(body.get("private_reason") or body.get("reason") or "").strip()[:1500]

    if stars == 0 and problem_from_merchant and not private_reason:
        raise HTTPException(
            status_code=400,
            detail=(
                "Please enter the reason for your 0-Star rating. Your reason is 100% private — "
                "no one can see it, and our AI will automatically analyze the problem and take "
                "action if the merchant is misusing this opportunity."
            ),
        )

    prior_strikes = max(0, int(merchant.violation_strike_count or 0))
    evaluation = analyze_shop_complaint_with_ai(
        stars=stars,
        problem_from_merchant_side=problem_from_merchant,
        is_big_problem=is_big_problem,
        private_reason=private_reason,
        has_shift_relationship=has_shift_rel,
        prior_major_strikes=prior_strikes,
        shop_name=merchant.business_name or merchant.name,
        shift_title=shift.title if shift else "Shop Visit",
    )

    if evaluation["is_credible"]:
        prev_count = max(0, int(merchant.rating_count or 0))
        prev_avg = float(merchant.rating_average if merchant.rating_average is not None else 5.0)
        new_count = prev_count + 1
        new_avg = (prev_avg * prev_count + stars) / new_count
        merchant.rating_count = new_count
        merchant.rating_average = round(new_avg, 2)

    closed_vacancies = 0
    action_taken = evaluation["action_taken"]
    susp_iso = evaluation.get("vacancy_suspended_until")
    susp_dt: datetime | None = None
    if susp_iso:
        try:
            susp_dt = datetime.fromisoformat(susp_iso.replace("Z", "+00:00"))
        except ValueError:
            susp_dt = None

    if action_taken in ("suspended_1_year", "banned_permanently"):
        merchant.violation_strike_count = int(evaluation["new_strike_count"])
        merchant.vacancy_suspended_until = susp_dt
        merchant.suspension_public_notice = evaluation.get("merchant_policy_notice")
        if action_taken == "banned_permanently":
            merchant.permanently_banned = True
            merchant.account_suspended = True
        open_merchant_shifts = db.scalars(
            select(Shift).where(Shift.merchant_id == merchant.id, Shift.status == "open")
        ).all()
        for s_item in open_merchant_shifts:
            s_item.status = "expired"
            closed_vacancies += 1
    elif action_taken == "minor_warning_logged":
        merchant.suspension_public_notice = evaluation.get("merchant_policy_notice")

    encrypted_reason = (
        encrypt_sensitive_value(private_reason) if (stars == 0 and private_reason) else None
    )

    review = ShopReview(
        shift_id=shift.id if shift else None,
        shopkeeper_id=merchant.id,
        student_id=user.id,
        stars=stars,
        problem_from_merchant_side=problem_from_merchant,
        is_big_problem=is_big_problem,
        private_reason_enc=encrypted_reason,
        ai_credible=bool(evaluation["is_credible"]),
        ai_credibility_score=int(evaluation["credibility_score"]),
        ai_severity=str(evaluation["severity"]),
        ai_detected_categories_json=json.dumps(evaluation["detected_categories"]),
        ai_action_taken=action_taken,
        ai_public_verdict=str(evaluation["ai_public_verdict"]),
    )
    db.add(review)
    db.commit()
    db.refresh(review)

    return {
        "message": evaluation["ai_public_verdict"],
        "privacy_guaranteed": True,
        "privacy_notice": (
            "Your complaint reason is encrypted and 100% private. Neither the merchant nor any "
            "other user can see the reason you provided."
        ),
        "evaluation": {
            "review_id": review.id,
            "stars": evaluation["stars"],
            "is_credible": evaluation["is_credible"],
            "credibility_score": evaluation["credibility_score"],
            "severity": evaluation["severity"],
            "detected_categories": evaluation["detected_categories"],
            "action_taken": action_taken,
            "merchant_strike_count": int(merchant.violation_strike_count or 0),
            "vacancy_suspended_until": to_iso_z(merchant.vacancy_suspended_until),
            "permanently_banned": bool(merchant.permanently_banned),
            "closed_open_vacancies": closed_vacancies,
            "shop_rating_average": (
                round(float(merchant.rating_average), 1)
                if merchant.rating_average is not None
                else 5.0
            ),
            "shop_rating_count": int(merchant.rating_count or 0),
            "ai_public_verdict": evaluation["ai_public_verdict"],
        },
    }


@router.post("/applications/{app_id}/screening-note")
async def save_screening_note(
    app_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    app = db.get(ShiftApplication, app_id)
    shift = db.get(Shift, app.shift_id) if app else None
    if not app or not shift or shift.merchant_id != user.id:
        raise HTTPException(
            status_code=403, detail="Access denied: This applicant belongs to another shop."
        )
    body = await read_json_body(request)
    app.screening_note = str(body.get("screening_note") or "").strip()[:500]
    db.commit()
    return {"message": "Screening remark saved!"}


@router.post("/applications/{app_id}/accept")
def accept_application(
    app_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    app = db.scalar(
        select(ShiftApplication).where(ShiftApplication.id == app_id).with_for_update()
    )
    shift = (
        db.scalar(select(Shift).where(Shift.id == app.shift_id).with_for_update())
        if app
        else None
    )
    if not app or not shift or shift.merchant_id != user.id:
        raise HTTPException(
            status_code=403, detail="Access denied: This shift belongs to another shop."
        )
    if not user.kyc_verified or user.kyc_status != "verified":
        raise HTTPException(
            status_code=403,
            detail="KYC Verification Required: Approving applicants is blocked until merchant KYC succeeds.",
        )
    if shift.status != "open":
        raise HTTPException(
            status_code=400, detail="Another candidate was already approved for this vacancy."
        )
    if app.student_id in get_blocked_user_ids(db, user.id):
        raise HTTPException(
            status_code=403, detail="Cannot approve this applicant because one party has blocked the other."
        )

    now_dt = datetime.now(timezone.utc)
    otp_code = f"{secrets.randbelow(9000) + 1000}"
    expires_at = now_dt + timedelta(minutes=ARRIVAL_OTP_TTL_MINUTES)

    app.status = "accepted"
    shift.status = "assigned"
    shift.assigned_student_id = app.student_id
    shift.arrival_otp = None  # Never store plaintext OTP
    shift.arrival_otp_hash = hash_arrival_otp(otp_code)
    shift.arrival_otp_expires_at = expires_at
    shift.arrival_otp_attempts = 0
    shift.arrival_otp_locked_until = None

    others = db.scalars(
        select(ShiftApplication).where(
            ShiftApplication.shift_id == app.shift_id, ShiftApplication.id != app.id
        )
    ).all()
    for other in others:
        other.status = "rejected"

    db.commit()
    return {
        "message": (
            f"Candidate approved! Share this 4-digit Arrival OTP ({otp_code}) when the student arrives on site. "
            f"Valid for {ARRIVAL_OTP_TTL_MINUTES} minutes. You can regenerate a fresh OTP anytime."
        ),
        "start_otp": otp_code,
        "otp_expires_at": to_iso_z(expires_at),
    }


@router.post("/{shift_id}/regenerate-arrival-otp")
def regenerate_arrival_otp(
    shift_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    shift = db.get(Shift, shift_id)
    if not shift or shift.merchant_id != user.id:
        raise HTTPException(
            status_code=403, detail="Access denied: Only the owning shop can regenerate Arrival OTP."
        )
    if shift.status != "assigned" or shift.assigned_student_id is None:
        raise HTTPException(
            status_code=400, detail="Arrival OTP can only be regenerated for an assigned shift awaiting arrival."
        )

    now_dt = datetime.now(timezone.utc)
    otp_code = f"{secrets.randbelow(9000) + 1000}"
    expires_at = now_dt + timedelta(minutes=ARRIVAL_OTP_TTL_MINUTES)

    shift.arrival_otp = None
    shift.arrival_otp_hash = hash_arrival_otp(otp_code)
    shift.arrival_otp_expires_at = expires_at
    shift.arrival_otp_attempts = 0
    shift.arrival_otp_locked_until = None
    db.commit()

    return {
        "message": (
            f"New 4-digit Arrival OTP generated ({otp_code}). Valid for {ARRIVAL_OTP_TTL_MINUTES} minutes."
        ),
        "start_otp": otp_code,
        "otp_expires_at": to_iso_z(expires_at),
    }


@router.post("/{shift_id}/apply")
async def apply_shift(
    shift_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _expire_past_shifts(db)
    if user.role != "student":
        raise HTTPException(status_code=403, detail="Only registered students can apply.")
    if not user.registration_completed:
        raise HTTPException(status_code=403, detail="Registration is mandatory first.")
    if not is_account_subscription_active(user):
        raise HTTPException(
            status_code=402,
            detail="Activate ₹100 plan to apply. Your ₹100/month student pass is required to apply for shifts.",
        )
    if not user.kyc_verified or user.kyc_status != "verified":
        raise HTTPException(
            status_code=403,
            detail=(
                "KYC Verification Pending: Applying to vacancies is blocked until your KYC verification is approved."
                if user.kyc_status == "pending"
                else "Mandatory KYC Required: Verify your Aadhaar, PAN, or Driving Licence before applying."
            ),
        )
    if not getattr(user, "resume_file", None):
        raise HTTPException(
            status_code=403,
            detail="Mandatory Resume Required: Upload your PDF resume in the KYC & Resume section before applying so merchants can review your resume.",
        )

    shift = db.get(Shift, shift_id)
    if not shift or shift.status != "open":
        raise HTTPException(
            status_code=404, detail="This vacancy has already been filled or closed."
        )

    if shift.merchant_id in get_blocked_user_ids(db, user.id):
        raise HTTPException(
            status_code=403, detail="You cannot apply to this merchant because a safety block is active."
        )

    existing = db.scalar(
        select(ShiftApplication).where(
            ShiftApplication.shift_id == shift_id, ShiftApplication.student_id == user.id
        )
    )
    if existing:
        raise HTTPException(status_code=400, detail="You have already applied for this vacancy.")

    body = await read_json_body(request)
    note = str(body.get("note") or "Available and ready.").strip()[:500] or "Available and ready."
    app = ShiftApplication(
        shift_id=shift_id,
        student_id=user.id,
        note=note,
        screening_note=None,
        status="pending",
    )
    db.add(app)
    db.commit()

    total_apps = (
        db.scalar(
            select(func.count())
            .select_from(ShiftApplication)
            .where(ShiftApplication.shift_id == shift_id)
        )
        or 1
    )
    return {
        "message": (
            f"Application sent! ({total_apps} student(s) applied). "
            "Vacancy stays open until merchant approves a candidate."
        )
    }


@router.post("/{shift_id}/verify-arrival-otp")
async def verify_arrival_otp(
    shift_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    enforce_rate_limit(otp_rate_limiter, request, "arrival OTP verification")

    shift = db.scalar(select(Shift).where(Shift.id == shift_id).with_for_update())
    if not shift:
        raise HTTPException(status_code=404, detail="Shift not found.")
    if shift.assigned_student_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="Data isolation block: Only the assigned student can verify OTP.",
        )
    if shift.status != "assigned":
        raise HTTPException(
            status_code=400,
            detail="Arrival OTP is only needed for an assigned shift before work starts.",
        )

    now_dt = datetime.now(timezone.utc)
    locked_until = _as_utc(shift.arrival_otp_locked_until)
    if locked_until and locked_until > now_dt:
        remaining_min = max(1, int((locked_until - now_dt).total_seconds() // 60) + 1)
        raise HTTPException(
            status_code=429,
            detail=(
                f"Arrival OTP locked after {ARRIVAL_OTP_MAX_ATTEMPTS} wrong attempts. "
                f"Ask the shop owner to regenerate a fresh OTP or wait {remaining_min} minute(s)."
            ),
        )

    expires_at = _as_utc(shift.arrival_otp_expires_at)
    if not shift.arrival_otp_hash or (expires_at and expires_at <= now_dt):
        raise HTTPException(
            status_code=400,
            detail="Arrival OTP has expired. Ask the shop owner to tap 'Regenerate Arrival OTP' for a fresh 4-digit code.",
        )

    body = await read_json_body(request)
    otp = str(body.get("otp") or "").strip()
    if not verify_arrival_otp_hash(otp, shift.arrival_otp_hash):
        attempts = int(shift.arrival_otp_attempts or 0) + 1
        shift.arrival_otp_attempts = attempts
        if attempts >= ARRIVAL_OTP_MAX_ATTEMPTS:
            shift.arrival_otp_locked_until = now_dt + timedelta(minutes=ARRIVAL_OTP_LOCKOUT_MINUTES)
            db.commit()
            raise HTTPException(
                status_code=429,
                detail=(
                    f"Too many wrong OTP attempts ({ARRIVAL_OTP_MAX_ATTEMPTS}). "
                    f"Locked for {ARRIVAL_OTP_LOCKOUT_MINUTES} minutes. Ask the merchant to generate a fresh OTP."
                ),
            )
        db.commit()
        left = ARRIVAL_OTP_MAX_ATTEMPTS - attempts
        raise HTTPException(
            status_code=400,
            detail=f"Invalid 4-digit OTP ({left} attempt(s) remaining). Ask the shop owner for the exact Arrival OTP.",
        )

    shift.status = "in_progress"
    shift.arrival_verified = True
    shift.arrival_otp = None
    shift.arrival_otp_hash = None
    shift.arrival_otp_attempts = 0
    shift.arrival_otp_locked_until = None
    shift.otp_verified_at = now_dt
    db.commit()
    return {"message": "Arrival OTP verified! Shift attendance logged and work is now active."}


@router.get("/{shift_id}/direct-upi-payout")
def direct_upi_payout(
    shift_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    shift = db.get(Shift, shift_id)
    if not shift or shift.merchant_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="Access denied: Only the owning shop can generate direct wage UPI links.",
        )
    if shift.assigned_student_id is None:
        raise HTTPException(status_code=400, detail="No student is assigned to this shift yet.")

    student = db.get(User, shift.assigned_student_id)
    if not student:
        raise HTTPException(status_code=404, detail="Assigned student account not found.")

    student_bank_upi = student.bank_upi_id or student.autopay_upi_id or student.upi_id or ""
    has_personal_bank_upi = bool(student.bank_upi_id or student.autopay_upi_id)
    upi_intent_url = build_upi_payment_uri(
        pa=student_bank_upi,
        pn=student.name,
        am=shift.pay_amount,
        tr=f"PSSHIFT{shift.id}",
        tn=f"PocketShift Wage: {shift.title}"[:48],
    )
    qr_data_url = make_qr_data_url(upi_intent_url, "#0F172A")

    return {
        "shift_id": shift.id,
        "shift_title": shift.title,
        "pay_amount": shift.pay_amount,
        "student_id": student.id,
        "student_name": student.name,
        "student_bank_upi_id": student_bank_upi,
        "has_personal_bank_upi": has_personal_bank_upi,
        "upi_intent_url": upi_intent_url,
        "qr_data_url": qr_data_url,
        "app_links": {
            "gpay": re.sub(r"^upi://", "tez://upi/", upi_intent_url),
            "phonepe": re.sub(r"^upi://", "phonepe://", upi_intent_url),
            "paytm": re.sub(r"^upi://", "paytmmp://", upi_intent_url),
            "bhim": upi_intent_url,
        },
        "direct_upi_notice": (
            "Direct bank-to-bank UPI link: PocketShift does not hold shift wages. "
            "Open your UPI app to pay the student's UPI ID directly (bank/UPI app rules apply)."
        ),
    }


@router.post("/{shift_id}/complete")
async def complete_shift(
    shift_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    shift = db.scalar(select(Shift).where(Shift.id == shift_id).with_for_update())
    if not shift or shift.merchant_id != user.id:
        raise HTTPException(
            status_code=403, detail="Access denied: Only the owning shop can complete this shift."
        )
    if shift.status == "completed":
        raise HTTPException(
            status_code=409,
            detail="This shift has already been marked completed and cannot be settled twice.",
        )
    if shift.status not in ("assigned", "in_progress") or shift.assigned_student_id is None:
        raise HTTPException(
            status_code=400,
            detail="Only an assigned or in-progress shift with a student can be marked completed.",
        )

    body = await read_json_body(request)
    raw_utr = str(body.get("utr_number") or "").strip()
    clean_utr = normalize_utr_number(raw_utr) if raw_utr else None
    if clean_utr and not is_valid_utr_number(clean_utr):
        raise HTTPException(
            status_code=400,
            detail="Optional UTR number must be a valid 12-digit NPCI UPI reference number.",
        )

    shift.status = "completed"
    shift.completed_at = datetime.now(timezone.utc)
    student_bank_upi: str | None = None

    assigned_student = db.scalar(
        select(User).where(User.id == shift.assigned_student_id).with_for_update()
    )
    if assigned_student:
        student_bank_upi = (
            assigned_student.bank_upi_id
            or assigned_student.autopay_upi_id
            or assigned_student.upi_id
        )
        assigned_student.total_bank_wages_earned = round(
            float(assigned_student.total_bank_wages_earned or 0.0) + float(shift.pay_amount), 2
        )
        record_transaction(
            db,
            assigned_student.id,
            "credit",
            f"Direct Bank UPI Wage: {shift.title} (Instant Bank Account · ₹0 Fee)",
            float(shift.pay_amount),
            student_bank_upi,
            f"SHIFT{shift.id}",
            clean_utr,
        )
        record_transaction(
            db,
            user.id,
            "debit",
            f"Direct Bank UPI Shift Wage Paid: {shift.title} ({assigned_student.name})",
            float(shift.pay_amount),
            student_bank_upi,
            f"SHIFT{shift.id}",
            clean_utr,
        )

    db.commit()
    return {
        "message": (
            f"Shift completed! ₹{shift.pay_amount} Direct Bank UPI wage logged on the student's "
            "Earnings Dashboard (₹0 payout fee)."
        ),
        "student_bank_upi_id": student_bank_upi,
    }
