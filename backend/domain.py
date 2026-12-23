"""Pure PocketShift business logic — 1:1 port of src/domain.ts.

Covers:
- Student monthly subscription (₹100/month, 30-day cycle) & Merchant Year 1 Free / ₹100/year
- Referral rewards (subscription-only credits, randomized 30–45 global cycle reset, ₹25 on >10 restart)
- Referral wallet split (first ₹100 locked for renewal; balance above ₹100 withdrawable)
- Auto-renewal split (wallet_full_100, wallet_plus_autopay_split, autopay_full_100, needs_autopay_for_balance)
- Credit subscription redemption
- Monthly UPI processing fee calculation
- 30-day completion trend & work progress analytics
- UPI QR URI builder / parser, UTR validation, CSV escaping, ISO date filtering
- Free registration pass / allowlist matcher
- Shop 0★/5★ rating & AI complaint truth verification + 2-strike merchant enforcement
"""

from __future__ import annotations

import math
import random
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlencode

STUDENT_ANNUAL_FEE_INR = 100
STUDENT_ANNUAL_CYCLE_DAYS = 365
MERCHANT_FREE_YEAR_DAYS = 365
MERCHANT_ANNUAL_FEE_INR = 100

STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR = 100
STUDENT_MONTHLY_CYCLE_DAYS = 30
REFERRAL_GLOBAL_UNLOCK_20_MIN = 30
REFERRAL_GLOBAL_UNLOCK_20_MAX = 45
REFERRAL_GLOBAL_UNLOCK_20_THRESHOLD = REFERRAL_GLOBAL_UNLOCK_20_MIN
REFERRAL_STUDENT_MILESTONE_TRIGGER = 10  # 11th referral awards ₹25 once, then restarts from 1st

MONTHLY_UPI_FREE_THRESHOLD_INR = 10_000
STUDENT_UPI_FREE_THRESHOLD_INR = MONTHLY_UPI_FREE_THRESHOLD_INR
STUDENT_UPI_MICRO_FEE_RATE = 0.002
STUDENT_UPI_MICRO_FEE_MIN_INR = 1.0
STUDENT_UPI_MICRO_FEE_MAX_INR = 5.0
MERCHANT_UPI_MICRO_FEE_RATE = 0.004
MERCHANT_UPI_MICRO_FEE_MIN_INR = 2.0
MERCHANT_UPI_MICRO_FEE_MAX_INR = 10.0

MONTH_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _round2(value: float) -> float:
    return round(float(value) + 1e-12, 2)


def _to_utc_datetime(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    raw = str(value).strip()
    if not raw:
        return None
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _to_iso_z(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def current_year_month(now: datetime | None = None) -> str:
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref.astimezone(timezone.utc).strftime("%Y-%m")


def evaluate_subscription(
    role: str,
    started_at: datetime | str | None,
    expires_at: datetime | str | None,
    plan_hint: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    start_dt = _to_utc_datetime(started_at)
    exp_dt = _to_utc_datetime(expires_at)

    if role == "shopkeeper":
        if plan_hint == "merchant_annual_100":
            resolved_plan = "merchant_annual_100"
        elif plan_hint == "admin_free_annual":
            resolved_plan = "admin_free_annual"
        else:
            resolved_plan = "merchant_year1_free"

        effective_exp = exp_dt
        if effective_exp is None:
            base = start_dt or ref_now
            effective_exp = base + timedelta(days=MERCHANT_FREE_YEAR_DAYS)

        diff_sec = (effective_exp - ref_now).total_seconds()
        if diff_sec <= 0:
            return {
                "subscription_plan": resolved_plan,
                "subscription_status": "expired",
                "subscription_started_at": _to_iso_z(start_dt),
                "subscription_expires_at": _to_iso_z(effective_exp),
                "subscription_days_remaining": 0,
                "is_active": False,
            }
        days_rem = max(1, int(math.ceil(diff_sec / 86400.0)))
        return {
            "subscription_plan": resolved_plan,
            "subscription_status": "active",
            "subscription_started_at": _to_iso_z(start_dt),
            "subscription_expires_at": _to_iso_z(effective_exp),
            "subscription_days_remaining": days_rem,
            "is_active": True,
        }

    student_plan = "admin_free_annual" if plan_hint == "admin_free_annual" else "student_monthly_100"
    if exp_dt is None:
        return {
            "subscription_plan": student_plan,
            "subscription_status": "inactive",
            "subscription_started_at": _to_iso_z(start_dt),
            "subscription_expires_at": None,
            "subscription_days_remaining": 0,
            "is_active": False,
        }

    diff_sec = (exp_dt - ref_now).total_seconds()
    if diff_sec <= 0:
        return {
            "subscription_plan": student_plan,
            "subscription_status": "expired",
            "subscription_started_at": _to_iso_z(start_dt),
            "subscription_expires_at": _to_iso_z(exp_dt),
            "subscription_days_remaining": 0,
            "is_active": False,
        }

    days_rem = max(1, int(math.ceil(diff_sec / 86400.0)))
    return {
        "subscription_plan": student_plan,
        "subscription_status": "active",
        "subscription_started_at": _to_iso_z(start_dt),
        "subscription_expires_at": _to_iso_z(exp_dt),
        "subscription_days_remaining": days_rem,
        "is_active": True,
    }


def compute_annual_expiry(
    current_expires_at: datetime | str | None,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    existing = _to_utc_datetime(current_expires_at)
    base = existing if (existing is not None and existing > ref_now) else ref_now
    return ref_now, base + timedelta(days=STUDENT_ANNUAL_CYCLE_DAYS)


def compute_monthly_expiry(
    current_expires_at: datetime | str | None,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    existing = _to_utc_datetime(current_expires_at)
    base = existing if (existing is not None and existing > ref_now) else ref_now
    return ref_now, base + timedelta(days=STUDENT_MONTHLY_CYCLE_DAYS)


def compute_annual_expiry_iso(
    current_expires_at: datetime | str | None,
    now: datetime | None = None,
) -> dict[str, str]:
    start, exp = compute_annual_expiry(current_expires_at, now)
    return {"startedAt": _to_iso_z(start) or "", "expiresAt": _to_iso_z(exp) or ""}


def compute_monthly_expiry_iso(
    current_expires_at: datetime | str | None,
    now: datetime | None = None,
) -> dict[str, str]:
    start, exp = compute_monthly_expiry(current_expires_at, now)
    return {"startedAt": _to_iso_z(start) or "", "expiresAt": _to_iso_z(exp) or ""}


def calculate_monthly_upi_fee(
    role: str,
    monthly_outgoing_before: float,
    transfer_amount: float,
) -> dict[str, Any]:
    clean_before = max(0.0, float(monthly_outgoing_before or 0.0))
    clean_amt = max(0.0, float(transfer_amount or 0.0))

    if clean_amt <= 0:
        free_rem = max(0.0, MONTHLY_UPI_FREE_THRESHOLD_INR - clean_before)
        return {
            "amount": 0.0,
            "fee_amount": 0.0,
            "total_debited": 0.0,
            "taxable_amount": 0.0,
            "cumulative_before": clean_before,
            "cumulative_after": clean_before,
            "free_threshold": MONTHLY_UPI_FREE_THRESHOLD_INR,
            "free_remaining_before": _round2(free_rem),
            "free_remaining_after": _round2(free_rem),
            "fee_applied": False,
            "fee_note": "No transfer amount.",
        }

    free_rem_before = max(0.0, MONTHLY_UPI_FREE_THRESHOLD_INR - clean_before)
    cumulative_after = clean_before + clean_amt
    free_rem_after = max(0.0, MONTHLY_UPI_FREE_THRESHOLD_INR - cumulative_after)
    taxable_amount = max(0.0, clean_amt - free_rem_before)

    if taxable_amount <= 0:
        return {
            "amount": clean_amt,
            "fee_amount": 0.0,
            "total_debited": clean_amt,
            "taxable_amount": 0.0,
            "cumulative_before": clean_before,
            "cumulative_after": _round2(cumulative_after),
            "free_threshold": MONTHLY_UPI_FREE_THRESHOLD_INR,
            "free_remaining_before": _round2(free_rem_before),
            "free_remaining_after": _round2(free_rem_after),
            "fee_applied": False,
            "fee_note": "Standard UPI transfer settled.",
        }

    is_merchant = role == "shopkeeper"
    rate = MERCHANT_UPI_MICRO_FEE_RATE if is_merchant else STUDENT_UPI_MICRO_FEE_RATE
    min_fee = MERCHANT_UPI_MICRO_FEE_MIN_INR if is_merchant else STUDENT_UPI_MICRO_FEE_MIN_INR
    max_fee = MERCHANT_UPI_MICRO_FEE_MAX_INR if is_merchant else STUDENT_UPI_MICRO_FEE_MAX_INR

    raw_fee = _round2(taxable_amount * rate)
    clamped_fee = min(max_fee, max(min_fee, raw_fee))
    total_debited = _round2(clean_amt + clamped_fee)

    return {
        "amount": clean_amt,
        "fee_amount": clamped_fee,
        "total_debited": total_debited,
        "taxable_amount": _round2(taxable_amount),
        "cumulative_before": clean_before,
        "cumulative_after": _round2(cumulative_after),
        "free_threshold": MONTHLY_UPI_FREE_THRESHOLD_INR,
        "free_remaining_before": _round2(free_rem_before),
        "free_remaining_after": 0.0,
        "fee_applied": True,
        "fee_note": "UPI platform processing fee applied.",
    }


def build_30day_completion_trend(
    reports: list[dict[str, Any]],
    now_date: datetime | None = None,
) -> list[dict[str, Any]]:
    buckets: dict[str, list[float]] = {}
    for r in reports:
        dt = _to_utc_datetime(r.get("created_at"))
        if dt is None:
            continue
        key = dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
        clamped = max(0.0, min(100.0, float(r.get("progress_percent") or 0)))
        buckets.setdefault(key, []).append(clamped)

    ref = now_date or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    end_day = ref.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)

    points: list[dict[str, Any]] = []
    running_sum = 0.0
    running_count = 0

    for offset in range(29, -1, -1):
        day_dt = end_day - timedelta(days=offset)
        iso = day_dt.strftime("%Y-%m-%d")
        label = f"{MONTH_SHORT[day_dt.month - 1]} {day_dt.day}"
        vals = buckets.get(iso)
        if vals:
            s = sum(vals)
            c = len(vals)
            running_sum += s
            running_count += c
            points.append(
                {
                    "date": iso,
                    "label": label,
                    "daily_avg": round(s / c, 1),
                    "rolling_avg": round(running_sum / running_count, 1),
                    "report_count": c,
                }
            )
        else:
            points.append(
                {
                    "date": iso,
                    "label": label,
                    "daily_avg": None,
                    "rolling_avg": round(running_sum / running_count, 1) if running_count > 0 else None,
                    "report_count": 0,
                }
            )

    return points


def normalize_utr_number(raw: Any) -> str:
    return re.sub(r"[\s-]", "", str(raw or "").strip())


def is_valid_utr_number(raw: Any) -> bool:
    clean = normalize_utr_number(raw)
    return bool(re.fullmatch(r"\d{12}", clean))


def build_upi_payment_uri(
    pa: str,
    pn: str,
    am: float | None = None,
    tr: str | None = None,
    tn: str | None = None,
) -> str:
    params: list[tuple[str, str]] = [
        ("pa", str(pa or "").strip()),
        ("pn", str(pn or "").strip() or "PocketShift"),
    ]
    if am is not None and math.isfinite(float(am)) and float(am) > 0:
        params.append(("am", f"{float(am):.2f}"))
    params.append(("cu", "INR"))
    if tr:
        params.append(("tr", str(tr).strip()))
    if tn:
        params.append(("tn", str(tn).strip()))
    return f"upi://pay?{urlencode(params)}"


def parse_upi_qr_payload(raw: Any) -> dict[str, Any]:
    text = str(raw or "").strip()
    if not text:
        return {"upiId": None, "payeeName": None, "amount": None, "note": None}

    if text.lower().startswith("upi://"):
        try:
            query_part = text.split("?", 1)[1] if "?" in text else ""
            params = parse_qs(query_part, keep_blank_values=False)
            pa = (params.get("pa", [""])[0] or "").strip()
            pn = (params.get("pn", [""])[0] or "").strip() or None
            am_raw = (params.get("am", [""])[0] or "").strip()
            am: float | None = None
            if am_raw:
                try:
                    parsed_am = float(am_raw)
                    if math.isfinite(parsed_am) and parsed_am > 0:
                        am = parsed_am
                except ValueError:
                    am = None
            tn = (params.get("tn", [""])[0] or "").strip() or None
            return {
                "upiId": pa if "@" in pa else None,
                "payeeName": pn,
                "amount": am,
                "note": tn,
            }
        except Exception:
            return {"upiId": None, "payeeName": None, "amount": None, "note": None}

    match = re.search(r"[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}", text)
    if match:
        return {"upiId": match.group(0), "payeeName": None, "amount": None, "note": None}

    return {"upiId": None, "payeeName": None, "amount": None, "note": None}


def calculate_progress_analytics(reports: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(reports)
    if total == 0:
        return {
            "total_reports": 0,
            "total_hours": 0,
            "avg_progress": 0,
            "approved_count": 0,
            "revision_count": 0,
            "pending_review_count": 0,
        }

    total_hours = 0.0
    total_progress = 0.0
    approved = 0
    revision = 0
    pending = 0
    for r in reports:
        total_hours += float(r.get("hours_logged") or 0.0)
        total_progress += max(0.0, min(100.0, float(r.get("progress_percent") or 0.0)))
        status = str(r.get("status") or "")
        if status == "approved":
            approved += 1
        elif status == "revision_requested":
            revision += 1
        else:
            pending += 1

    return {
        "total_reports": total,
        "total_hours": _round2(total_hours),
        "avg_progress": int(round(total_progress / total)),
        "approved_count": approved,
        "revision_count": revision,
        "pending_review_count": pending,
    }


def is_iso_date_in_range(
    timestamp_input: datetime | str | None,
    from_date: str | None = None,
    to_date: str | None = None,
) -> bool:
    clean_from = str(from_date or "").strip()
    clean_to = str(to_date or "").strip()
    if not clean_from and not clean_to:
        return True
    if not timestamp_input:
        return False

    if isinstance(timestamp_input, datetime):
        utc = (
            timestamp_input.astimezone(timezone.utc)
            if timestamp_input.tzinfo
            else timestamp_input.replace(tzinfo=timezone.utc)
        )
        day_str = utc.strftime("%Y-%m-%d")
    else:
        raw = str(timestamp_input).strip()
        m = re.match(r"^(\d{4}-\d{2}-\d{2})", raw)
        if m:
            day_str = m.group(1)
        else:
            parsed = _to_utc_datetime(raw)
            if parsed is None:
                return False
            day_str = parsed.astimezone(timezone.utc).strftime("%Y-%m-%d")

    if clean_from and day_str < clean_from:
        return False
    if clean_to and day_str > clean_to:
        return False
    return True


def escape_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    if re.search(r'[",\r\n]', text):
        return '"' + text.replace('"', '""') + '"'
    return text


def _normalize_phone_digits(phone: str | None) -> str:
    digits = re.sub(r"\D", "", str(phone or ""))
    return digits[-10:] if len(digits) > 10 else digits


def match_free_registration_pass(
    role: str,
    phone: str,
    email: str | None,
    entered_code: str | None,
    test_mode_enabled: bool,
    test_mode_auto_kyc: bool,
    passes: list[dict[str, Any]],
) -> dict[str, Any]:
    clean_code = str(entered_code or "").strip().upper()
    clean_phone = _normalize_phone_digits(phone)
    clean_email = str(email or "").strip().lower()

    if clean_code:
        matched = next((p for p in passes if str(p.get("code", "")).strip().upper() == clean_code), None)
        if not matched:
            return {
                "waived": False,
                "reason": None,
                "passId": None,
                "passCode": None,
                "autoApproveKyc": False,
                "invalidCodeError": "Invalid Free Registration Code. Check the code or leave it blank.",
            }
        if not matched.get("active"):
            return {
                "waived": False,
                "reason": None,
                "passId": None,
                "passCode": None,
                "autoApproveKyc": False,
                "invalidCodeError": "This Free Registration Code has been revoked by the admin.",
            }
        if matched.get("role") != "both" and matched.get("role") != role:
            expected = "Merchant" if matched.get("role") == "shopkeeper" else "Student"
            return {
                "waived": False,
                "reason": None,
                "passId": None,
                "passCode": None,
                "autoApproveKyc": False,
                "invalidCodeError": f"This Free Registration Code is only valid for {expected} accounts.",
            }
        if int(matched.get("used_count") or 0) >= int(matched.get("max_uses") or 1):
            return {
                "waived": False,
                "reason": None,
                "passId": None,
                "passCode": None,
                "autoApproveKyc": False,
                "invalidCodeError": "This Free Registration Code has reached its maximum redemptions.",
            }
        if matched.get("target_phone") and _normalize_phone_digits(matched["target_phone"]) != clean_phone:
            return {
                "waived": False,
                "reason": None,
                "passId": None,
                "passCode": None,
                "autoApproveKyc": False,
                "invalidCodeError": "This Free Registration Code is reserved for a different mobile number.",
            }
        if matched.get("target_email") and str(matched["target_email"]).strip().lower() != clean_email:
            return {
                "waived": False,
                "reason": None,
                "passId": None,
                "passCode": None,
                "autoApproveKyc": False,
                "invalidCodeError": "This Free Registration Code is reserved for a different email address.",
            }
        return {
            "waived": True,
            "reason": "pass_code",
            "passId": matched.get("id"),
            "passCode": matched.get("code"),
            "autoApproveKyc": bool(matched.get("auto_approve_kyc")),
        }

    for p in passes:
        if not p.get("active") or int(p.get("used_count") or 0) >= int(p.get("max_uses") or 1):
            continue
        if p.get("role") != "both" and p.get("role") != role:
            continue
        phone_match = bool(
            p.get("target_phone")
            and clean_phone
            and _normalize_phone_digits(p.get("target_phone")) == clean_phone
        )
        email_match = bool(
            p.get("target_email")
            and clean_email
            and str(p.get("target_email")).strip().lower() == clean_email
        )
        if phone_match or email_match:
            return {
                "waived": True,
                "reason": "allowlist_contact",
                "passId": p.get("id"),
                "passCode": p.get("code"),
                "autoApproveKyc": bool(p.get("auto_approve_kyc")),
            }

    if test_mode_enabled:
        return {
            "waived": True,
            "reason": "owner_test_mode",
            "passId": None,
            "passCode": None,
            "autoApproveKyc": bool(test_mode_auto_kyc),
        }

    return {
        "waived": False,
        "reason": None,
        "passId": None,
        "passCode": None,
        "autoApproveKyc": False,
    }


MAJOR_MISCONDUCT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Unpaid Wages / Payment Refusal",
        re.compile(
            r"\b(not\s+paid|no\s+pay|refused\s+to\s+pay|unpaid|cheated|scam|fraud|stole|withheld\s+pay|less\s+money|salary|payment\s+issue|did\s+not\s+pay|didn't\s+pay|money\s+not\s+given|fake\s+pay|asking\s+money|asked\s+for\s+deposit|registration\s+fee)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Harassment / Abusive Conduct",
        re.compile(
            r"\b(harass|harassed|harassment|abuse|abused|abusive|threat|threatened|shouted|yelled|insult|misbehav|unsafe|danger|dangerous|assault|stalking|inappropriate|bad\s+touch|violence|intimidat|bully|forced)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Labor Misuse / Illegal Conditions",
        re.compile(
            r"\b(misuse|misusing|illegal|overtime\s+without|12\s+hours|14\s+hours|locked|confiscated|took\s+my\s+id|fake\s+shop|fake\s+job|wrong\s+work|exploitat|child\s+labour|unlawful|blackmail|extort)\b",
            re.IGNORECASE,
        ),
    ),
]

SPAM_OR_GIBBERISH_REGEX = re.compile(
    r"^(test|testing|abc|asdf|qwerty|123+|none|nil|na|n/a|ok|good|bad|nothing|idk|\.+|-+)$",
    re.IGNORECASE,
)


def has_repeated_char_gibberish(text: str) -> bool:
    clean = re.sub(r"\s+", "", str(text or "")).lower()
    if len(clean) < 6:
        return True
    if re.search(r"(.)\1{4,}", clean):
        return True
    return len(set(clean)) <= 3


def evaluate_shop_rating_and_complaint(
    stars: int,
    problem_from_merchant_side: bool,
    is_big_problem: bool,
    private_reason: str,
    has_shift_relationship: bool,
    prior_major_strikes: int,
    now: datetime | None = None,
) -> dict[str, Any]:
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    clamped_stars = max(0, min(5, int(round(float(stars or 0)))))
    clean_reason = str(private_reason or "").strip()
    prior_strikes = max(0, int(prior_major_strikes or 0))

    if clamped_stars >= 1:
        return {
            "stars": clamped_stars,
            "is_zero_star": False,
            "is_five_star": clamped_stars == 5,
            "is_credible": True,
            "credibility_score": 95,
            "severity": "none",
            "detected_categories": [],
            "action_taken": "none",
            "new_strike_count": prior_strikes,
            "vacancy_suspended_until": None,
            "permanently_banned": False,
            "account_suspended": False,
            "ai_public_verdict": (
                "5★ Happy Shop Rating recorded! Thank you for supporting trusted student employers."
                if clamped_stars == 5
                else f"{clamped_stars}★ Shop Rating recorded."
            ),
            "merchant_policy_notice": None,
        }

    word_count = len([w for w in clean_reason.split() if w])
    is_spam = (
        len(clean_reason) < 15
        or word_count < 4
        or bool(SPAM_OR_GIBBERISH_REGEX.match(clean_reason))
        or has_repeated_char_gibberish(clean_reason)
    )

    matched_categories = [
        category for category, pattern in MAJOR_MISCONDUCT_PATTERNS if pattern.search(clean_reason)
    ]

    credibility_score = 0
    if not is_spam:
        credibility_score += 45
        if has_shift_relationship:
            credibility_score += 25
        if len(clean_reason) >= 35 and word_count >= 7:
            credibility_score += 15
        if matched_categories:
            credibility_score += 15
    credibility_score = min(100, credibility_score)

    if not problem_from_merchant_side or is_spam or credibility_score < 60:
        return {
            "stars": 0,
            "is_zero_star": True,
            "is_five_star": False,
            "is_credible": False,
            "credibility_score": credibility_score,
            "severity": "unverified",
            "detected_categories": matched_categories,
            "action_taken": "unverified_no_penalty",
            "new_strike_count": prior_strikes,
            "vacancy_suspended_until": None,
            "permanently_banned": False,
            "account_suspended": False,
            "ai_public_verdict": (
                "0★ feedback logged privately. Because you indicated the issue was not from the merchant's side, no suspension penalty was applied to the shop."
                if not problem_from_merchant_side
                else "0★ report saved privately, but our AI Truth Verification could not confirm sufficient factual detail to suspend the merchant. Please provide specific incident details (minimum 4 words / 15 characters) if the merchant misused PocketShift."
            ),
            "merchant_policy_notice": None,
        }

    is_major = bool(is_big_problem or matched_categories)
    if not is_major:
        return {
            "stars": 0,
            "is_zero_star": True,
            "is_five_star": False,
            "is_credible": True,
            "credibility_score": credibility_score,
            "severity": "minor",
            "detected_categories": matched_categories or ["Minor Workplace Issue"],
            "action_taken": "minor_warning_logged",
            "new_strike_count": prior_strikes,
            "vacancy_suspended_until": None,
            "permanently_banned": False,
            "account_suspended": False,
            "ai_public_verdict": "AI Safety Analysis verified a minor shop issue. Your reason remains 100% private and a compliance warning has been logged on the merchant's internal record.",
            "merchant_policy_notice": "PocketShift AI Safety Notice: A compliance warning was logged on your merchant account. Please maintain fair, respectful working conditions for students.",
        }

    new_strikes = prior_strikes + 1
    suspended_until_dt = ref_now + timedelta(days=365)
    suspended_until_iso = _to_iso_z(suspended_until_dt)
    suspended_date_label = suspended_until_dt.strftime("%Y-%m-%d")

    if prior_strikes == 0:
        return {
            "stars": 0,
            "is_zero_star": True,
            "is_five_star": False,
            "is_credible": True,
            "credibility_score": credibility_score,
            "severity": "major",
            "detected_categories": matched_categories or ["Serious Merchant Misconduct"],
            "action_taken": "suspended_1_year",
            "new_strike_count": new_strikes,
            "vacancy_suspended_until": suspended_until_iso,
            "permanently_banned": False,
            "account_suspended": False,
            "ai_public_verdict": (
                f"AI Safety Engine verified a serious problem from the merchant's side (Strike 1 of 2). "
                f"Your private reason is strictly hidden from the merchant. The merchant has been automatically "
                f"suspended from posting any vacancy on PocketShift for 1 Year (until {suspended_date_label})."
            ),
            "merchant_policy_notice": (
                f"1-Year Vacancy Posting Suspension (Strike 1 of 2): Due to a verified student safety/policy violation "
                f"analyzed by PocketShift AI, your account is suspended from posting any vacancies until {suspended_date_label}. "
                f"A repeat violation will result in permanent account termination."
            ),
        }

    return {
        "stars": 0,
        "is_zero_star": True,
        "is_five_star": False,
        "is_credible": True,
        "credibility_score": credibility_score,
        "severity": "major",
        "detected_categories": matched_categories or ["Repeat Serious Merchant Misconduct"],
        "action_taken": "banned_permanently",
        "new_strike_count": new_strikes,
        "vacancy_suspended_until": suspended_until_iso,
        "permanently_banned": True,
        "account_suspended": True,
        "ai_public_verdict": (
            "AI Safety Engine verified a repeat serious problem from this merchant (Strike 2 of 2). "
            "Your private reason remains 100% confidential. Because this merchant committed a repeat violation "
            "after a prior suspension, their account has been permanently blocked and suspended from PocketShift."
        ),
        "merchant_policy_notice": (
            "Permanent Account Suspension (Strike 2 of 2): Your merchant account has been permanently blocked "
            "and suspended from the PocketShift website and app due to a repeat verified student safety/policy violation."
        ),
    }


def generate_student_referral_code(user_id: int, phone: str) -> str:
    digits = re.sub(r"\D", "", str(phone or ""))
    suffix = digits[-4:] if len(digits) >= 4 else str(1000 + (int(user_id) % 9000))
    return f"PSREF{user_id}{suffix}"


def pick_next_global_referral_reset_threshold(random_roll: float | None = None) -> int:
    if random_roll is not None and math.isfinite(float(random_roll)):
        roll = max(0.0, min(0.999999, float(random_roll)))
    else:
        roll = random.random()
    span = REFERRAL_GLOBAL_UNLOCK_20_MAX - REFERRAL_GLOBAL_UNLOCK_20_MIN + 1
    return REFERRAL_GLOBAL_UNLOCK_20_MIN + int(math.floor(roll * span))


def calculate_student_referral_reward(
    global_referrals_before: int,
    student_cycle_count_before: int,
    global_cycle_count_before: int | None = None,
    global_reset_threshold: int | None = None,
    random_roll: float | None = None,
    next_threshold_roll: float | None = None,
) -> dict[str, Any]:
    global_before = max(0, int(global_referrals_before or 0))
    global_cycle_before = max(
        0,
        int(global_cycle_count_before if global_cycle_count_before is not None else global_before),
    )
    raw_threshold = (
        int(global_reset_threshold)
        if global_reset_threshold is not None
        else REFERRAL_GLOBAL_UNLOCK_20_MIN
    )
    active_threshold = max(
        REFERRAL_GLOBAL_UNLOCK_20_MIN,
        min(REFERRAL_GLOBAL_UNLOCK_20_MAX, raw_threshold),
    )

    cycle_before = max(0, int(student_cycle_count_before or 0))
    global_number = global_before + 1
    global_cycle_step = global_cycle_before + 1
    step_completed = cycle_before + 1
    reached_global_reset = global_cycle_step >= active_threshold
    next_global_threshold = (
        pick_next_global_referral_reset_threshold(next_threshold_roll)
        if reached_global_reset
        else active_threshold
    )
    next_global_cycle_count = 0 if reached_global_reset else global_cycle_step

    if random_roll is not None and math.isfinite(float(random_roll)):
        roll = max(0.0, min(0.999999, float(random_roll)))
    else:
        roll = ((global_number * 37 + step_completed * 17) % 100) / 100.0

    # Rule 1: Same student refers MORE than 10 students (11th referral in cycle) -> ₹25 once, then restart
    if step_completed > REFERRAL_STUDENT_MILESTONE_TRIGGER:
        return {
            "reward_amount_inr": 25,
            "tier": "milestone_25_over_10",
            "global_referral_number": global_number,
            "global_cycle_step_completed": global_cycle_step,
            "next_global_cycle_count": next_global_cycle_count,
            "current_global_reset_threshold": active_threshold,
            "next_global_reset_threshold": next_global_threshold,
            "global_cycle_reset": reached_global_reset,
            "student_cycle_step_completed": step_completed,
            "next_student_cycle_count": 0,
            "restarted_cycle": True,
            "unlocked_20_tier_active": reached_global_reset,
            "credit_type": "pocket_shift_credits_subscription_only",
            "withdrawable_as_cash": False,
            "note": "₹25 Direct Bonus earned! Credited automatically to your Pocket Shift Credits.",
        }

    # Rule 2: Platform referral cycle reached randomized 30–45 threshold -> ₹20 + reset cycle
    if reached_global_reset:
        return {
            "reward_amount_inr": 20,
            "tier": "unlocked_20_after_30_global",
            "global_referral_number": global_number,
            "global_cycle_step_completed": global_cycle_step,
            "next_global_cycle_count": 0,
            "current_global_reset_threshold": active_threshold,
            "next_global_reset_threshold": next_global_threshold,
            "global_cycle_reset": True,
            "student_cycle_step_completed": step_completed,
            "next_student_cycle_count": step_completed,
            "restarted_cycle": False,
            "unlocked_20_tier_active": True,
            "credit_type": "pocket_shift_credits_subscription_only",
            "withdrawable_as_cash": False,
            "note": "Earned ₹20 Referral Bonus! Credited automatically to your Pocket Shift Credits.",
        }

    # Rule 3: Standard reward — strictly ₹5 to ₹15
    scaled = int(math.floor(roll * 11))
    amount_5_to_15 = max(5, min(15, 5 + scaled))
    return {
        "reward_amount_inr": amount_5_to_15,
        "tier": "standard_5_to_15",
        "global_referral_number": global_number,
        "global_cycle_step_completed": global_cycle_step,
        "next_global_cycle_count": global_cycle_step,
        "current_global_reset_threshold": active_threshold,
        "next_global_reset_threshold": active_threshold,
        "global_cycle_reset": False,
        "student_cycle_step_completed": step_completed,
        "next_student_cycle_count": step_completed,
        "restarted_cycle": False,
        "unlocked_20_tier_active": False,
        "credit_type": "pocket_shift_credits_subscription_only",
        "withdrawable_as_cash": False,
        "note": f"Earned ₹{amount_5_to_15} Referral Bonus! Credited automatically to your Pocket Shift Credits.",
    }


def calculate_credit_subscription_redemption(
    credits_available: float,
    subscription_fee_inr: int = STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
) -> dict[str, Any]:
    clean_credits = max(0, int(math.floor(float(credits_available or 0))))
    fee = max(1, int(math.floor(float(subscription_fee_inr or STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR))))
    applied = min(clean_credits, fee)
    remaining_payable = max(0, fee - applied)
    remaining_credits = max(0, clean_credits - applied)
    return {
        "subscription_price_inr": fee,
        "credits_available": clean_credits,
        "credits_applied": applied,
        "remaining_upi_payable": remaining_payable,
        "remaining_credits_after": remaining_credits,
        "fully_covered_by_credits": remaining_payable == 0,
    }


def calculate_student_referral_wallet_breakdown(
    wallet_balance_inr: float,
    renewal_fee_inr: float = STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
) -> dict[str, float]:
    total = max(0.0, _round2(float(wallet_balance_inr or 0.0)))
    cap = max(1.0, _round2(float(renewal_fee_inr or STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR)))
    reserved = min(total, cap)
    withdrawable = max(0.0, _round2(total - cap))
    shortfall = max(0.0, _round2(cap - reserved))
    return {
        "total_referral_wallet_inr": total,
        "renewal_reserve_cap_inr": cap,
        "reserved_for_renewal_inr": reserved,
        "withdrawable_available_inr": withdrawable,
        "shortfall_for_next_renewal_inr": shortfall,
    }


def calculate_auto_renewal_split(
    wallet_balance_inr: float,
    autopay_enabled: bool,
    autopay_upi_id: str | None,
    subscription_fee_inr: float = STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
) -> dict[str, Any]:
    fee = max(1.0, _round2(float(subscription_fee_inr or STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR)))
    wallet = max(0.0, _round2(float(wallet_balance_inr or 0.0)))
    upi_id = str(autopay_upi_id or "").strip() or None
    has_valid_autopay = bool(autopay_enabled and upi_id and "@" in upi_id)

    def _fmt(num: float) -> str:
        return str(int(num)) if num == int(num) else f"{num:.2f}"

    if wallet >= fee:
        remaining_wallet = max(0.0, _round2(wallet - fee))
        return {
            "can_auto_renew": True,
            "mode": "wallet_full_100",
            "subscription_fee_inr": fee,
            "wallet_deducted_inr": fee,
            "autopay_deducted_inr": 0.0,
            "remaining_wallet_after_inr": remaining_wallet,
            "autopay_upi_id": upi_id,
            "summary": f"₹{_fmt(fee)} automatically deducted from your referral wallet (₹0 charged to UPI Auto-Pay).",
        }

    wallet_part = min(wallet, fee)
    autopay_part = max(0.0, _round2(fee - wallet_part))

    if has_valid_autopay:
        mode = "wallet_plus_autopay_split" if wallet_part > 0 else "autopay_full_100"
        summary = (
            f"₹{_fmt(wallet_part)} deducted from your referral wallet + remaining ₹{_fmt(autopay_part)} charged via UPI Auto-Pay ({upi_id})."
            if wallet_part > 0
            else f"₹{_fmt(autopay_part)} automatically charged via UPI Auto-Pay ({upi_id})."
        )
        return {
            "can_auto_renew": True,
            "mode": mode,
            "subscription_fee_inr": fee,
            "wallet_deducted_inr": wallet_part,
            "autopay_deducted_inr": autopay_part,
            "remaining_wallet_after_inr": 0.0,
            "autopay_upi_id": upi_id,
            "summary": summary,
        }

    summary = (
        f"Wallet covers ₹{_fmt(wallet_part)}; link UPI Auto-Pay to auto-pay the remaining ₹{_fmt(autopay_part)} on renewal."
        if wallet_part > 0
        else f"Link UPI Auto-Pay to auto-pay ₹{_fmt(fee)} on monthly renewal (or earn ₹100 in referral wallet)."
    )
    return {
        "can_auto_renew": False,
        "mode": "needs_autopay_for_balance",
        "subscription_fee_inr": fee,
        "wallet_deducted_inr": wallet_part,
        "autopay_deducted_inr": autopay_part,
        "remaining_wallet_after_inr": 0.0,
        "autopay_upi_id": upi_id,
        "summary": summary,
    }
