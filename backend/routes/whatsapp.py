"""FastAPI routes for Meta WhatsApp Cloud API webhook, weekly reminders, and AI auto-replies."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.config import (
    get_whatsapp_app_secret,
    get_whatsapp_chat_url,
    get_whatsapp_phone_number_id,
    get_whatsapp_reminder_template,
    get_whatsapp_sender_number,
    get_whatsapp_verify_token,
    get_whatsapp_waba_id,
    get_whatsapp_weekly_interval_days,
    is_whatsapp_configured,
    is_whatsapp_reverse_otp_configured,
    is_whatsapp_reverse_otp_required,
)
from backend.database import get_db
from backend.helpers import (
    client_ip as get_client_ip,
    get_current_admin,
    get_current_user,
    read_json_body,
    require_primary_owner,
)
from backend.models import User, WhatsAppMessageLog
from backend.reverse_otp import (
    COUNTRY_OPTIONS,
    MAX_WEBHOOK_BODY_BYTES,
    create_reverse_otp_challenge,
    get_reverse_otp_status,
    is_reverse_otp_command,
    normalize_e164_phone,
    process_reverse_otp_webhook_payload,
)
from backend.security import SlidingWindowRateLimiter
from backend.whatsapp_service import (
    extract_inbound_messages,
    find_users_by_whatsapp_phone,
    generate_whatsapp_ai_reply,
    is_opt_in_command,
    is_opt_out_command,
    is_user_due_for_weekly_reminder,
    process_weekly_whatsapp_reminders,
    send_whatsapp_text,
    verify_webhook_challenge,
    verify_webhook_signature,
)

router = APIRouter(prefix="/api/whatsapp", tags=["whatsapp"])
public_webhook_router = APIRouter(tags=["whatsapp-webhook"])

_wa_sender_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=15, namespace="whatsapp")
_wa_otp_ip_limiter = SlidingWindowRateLimiter(window_seconds=3600, max_requests=20, namespace="wa_otp_ip")
_wa_otp_phone_limiter = SlidingWindowRateLimiter(window_seconds=3600, max_requests=5, namespace="wa_otp_phone")
_wa_otp_poll_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=60, namespace="wa_otp_poll")


@router.get("/webhook")
def whatsapp_webhook_verify(request: Request) -> PlainTextResponse:
    """Meta WhatsApp Cloud API webhook verification handshake."""
    expected = get_whatsapp_verify_token()
    if not expected:
        raise HTTPException(status_code=503, detail="WHATSAPP_VERIFY_TOKEN is not configured.")
    challenge = verify_webhook_challenge(
        mode=request.query_params.get("hub.mode"),
        verify_token=request.query_params.get("hub.verify_token"),
        challenge=request.query_params.get("hub.challenge"),
        expected_token=expected,
    )
    if challenge is None:
        raise HTTPException(status_code=403, detail="Invalid WhatsApp webhook verification token.")
    return PlainTextResponse(content=challenge, status_code=200)


@router.post("/webhook")
async def whatsapp_webhook_receive(
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Receive inbound WhatsApp messages, handle STOP/START opt-outs, and auto-reply with Gemini AI."""
    app_secret = get_whatsapp_app_secret()
    if not app_secret:
        raise HTTPException(
            status_code=503,
            detail="WHATSAPP_APP_SECRET is not configured on the server.",
        )
    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Webhook payload too large.")
    sig_header = request.headers.get("x-hub-signature-256")
    if not verify_webhook_signature(raw_body, sig_header, app_secret):
        raise HTTPException(status_code=403, detail="Invalid WhatsApp webhook signature.")

    try:
        import json

        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")

    # Process inbound-only Reverse OTP challenges strictly without sending any outbound message/reply.
    otp_stats = {"verified": 0}
    expected_pid = get_whatsapp_phone_number_id()
    if expected_pid:
        otp_stats = process_reverse_otp_webhook_payload(
            db,
            payload,
            expected_phone_number_id=expected_pid,
            expected_waba_id=get_whatsapp_waba_id(),
        )

    inbound = extract_inbound_messages(payload)
    processed = 0
    skipped_duplicates = 0
    rate_limited = 0

    for msg in inbound:
        msg_id = msg["message_id"]
        sender = msg["from_phone"]
        text = msg["text"]

        # Never forward Reverse OTP VERIFY commands to AI auto-reply or send outbound confirmation.
        if is_reverse_otp_command(text):
            continue

        if msg_id:
            existing = db.scalar(
                select(WhatsAppMessageLog.id).where(WhatsAppMessageLog.meta_message_id == msg_id)
            )
            if existing is not None:
                skipped_duplicates += 1
                continue

        allowed, _ = _wa_sender_limiter.allow(f"wa_inbound:{sender}")
        if not allowed:
            rate_limited += 1
            continue

        matched_users = find_users_by_whatsapp_phone(db, sender)
        matched_user = matched_users[0] if matched_users else None
        db.add(
            WhatsAppMessageLog(
                user_id=matched_user.id if matched_user else None,
                phone=sender,
                direction="inbound",
                message_type=msg["type"],
                body_preview=text[:480],
                meta_message_id=msg_id or None,
                status="received",
            )
        )
        db.commit()

        # Respect opt-out / opt-in commands immediately across all accounts for this phone number
        if is_opt_out_command(text):
            now_dt = datetime.now(timezone.utc)
            for u in matched_users:
                u.whatsapp_opt_in = False
                u.whatsapp_opted_out_at = now_dt
            if matched_users:
                db.commit()
            reply_text = (
                "You're unsubscribed from weekly PocketShift Pro reminders. "
                "Reply START anytime to turn them back on."
            )
            send_res = send_whatsapp_text(sender, reply_text)
            db.add(
                WhatsAppMessageLog(
                    user_id=matched_user.id if matched_user else None,
                    phone=sender,
                    direction="opt_event",
                    message_type="text",
                    body_preview=reply_text[:480],
                    meta_message_id=send_res.get("meta_message_id") or None,
                    status="sent" if send_res.get("ok") else "failed",
                )
            )
            db.commit()
            processed += 1
            continue

        if is_opt_in_command(text):
            for u in matched_users:
                u.whatsapp_opt_in = True
                u.whatsapp_opted_out_at = None
            if matched_users:
                db.commit()
            reply_text = (
                "Weekly PocketShift Pro reminders are back on! "
                "Ask me anything here anytime and PocketShift AI will reply."
            )
            send_res = send_whatsapp_text(sender, reply_text)
            db.add(
                WhatsAppMessageLog(
                    user_id=matched_user.id if matched_user else None,
                    phone=sender,
                    direction="opt_event",
                    message_type="text",
                    body_preview=reply_text[:480],
                    meta_message_id=send_res.get("meta_message_id") or None,
                    status="sent" if send_res.get("ok") else "failed",
                )
            )
            db.commit()
            processed += 1
            continue

        ai_reply = generate_whatsapp_ai_reply(
            user_text=text,
            user_name=matched_user.name if matched_user else None,
            user_role=matched_user.role if matched_user else None,
        )
        send_res = send_whatsapp_text(sender, ai_reply)
        db.add(
            WhatsAppMessageLog(
                user_id=matched_user.id if matched_user else None,
                phone=sender,
                direction="outbound_ai",
                message_type="text",
                body_preview=ai_reply[:480],
                meta_message_id=send_res.get("meta_message_id") or None,
                status="sent" if send_res.get("ok") else "failed",
            )
        )
        db.commit()
        processed += 1

    return {
        "ok": True,
        "processed": processed,
        "reverse_otp_verified": otp_stats.get("verified", 0),
        "skipped_duplicates": skipped_duplicates,
        "rate_limited": rate_limited,
    }


@router.get("/preferences")
def get_whatsapp_preferences(user: User = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "whatsapp_opt_in": bool(getattr(user, "whatsapp_opt_in", True)),
        "whatsapp_last_reminder_at": (
            user.whatsapp_last_reminder_at.isoformat() if user.whatsapp_last_reminder_at else None
        ),
        "weekly_interval_days": get_whatsapp_weekly_interval_days(),
        "whatsapp_connected": is_whatsapp_configured(),
        "sender_number": get_whatsapp_sender_number(),
        "whatsapp_chat_url": get_whatsapp_chat_url(),
    }


@router.post("/preferences")
async def update_whatsapp_preferences(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    opt_in = bool(body.get("whatsapp_opt_in", True))
    user.whatsapp_opt_in = opt_in
    user.whatsapp_opted_out_at = None if opt_in else datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    return {
        "message": (
            "Weekly WhatsApp reminders and AI chat updates enabled."
            if opt_in
            else "Weekly WhatsApp reminders paused. You can re-enable them anytime."
        ),
        "whatsapp_opt_in": bool(user.whatsapp_opt_in),
    }


@router.get("/admin/status")
def whatsapp_admin_status(
    _admin: dict[str, str] = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    opted_in_count = int(
        db.scalar(
            select(func.count(User.id)).where(
                User.deleted_at.is_(None),
                User.registration_completed.is_(True),
                User.whatsapp_opt_in.is_(True),
            )
        )
        or 0
    )
    users = db.scalars(
        select(User).where(
            User.deleted_at.is_(None),
            User.registration_completed.is_(True),
            User.role.in_(("student", "shopkeeper")),
        )
    ).all()
    interval_days = get_whatsapp_weekly_interval_days()
    due_count = sum(1 for u in users if is_user_due_for_weekly_reminder(u, interval_days=interval_days))

    recent_logs = db.scalars(
        select(WhatsAppMessageLog).order_by(WhatsAppMessageLog.created_at.desc()).limit(25)
    ).all()

    return {
        "configured": is_whatsapp_configured(),
        "sender_number": get_whatsapp_sender_number(),
        "whatsapp_chat_url": get_whatsapp_chat_url(),
        "has_phone_number_id": bool(get_whatsapp_phone_number_id()),
        "has_verify_token": bool(get_whatsapp_verify_token()),
        "has_app_secret": bool(get_whatsapp_app_secret()),
        "reminder_template": get_whatsapp_reminder_template() or None,
        "weekly_interval_days": interval_days,
        "opted_in_users": opted_in_count,
        "due_for_reminder": due_count,
        "recent_logs": [
            {
                "id": log.id,
                "user_id": log.user_id,
                "direction": log.direction,
                "message_type": log.message_type,
                "status": log.status,
                "body_preview": log.body_preview,
                "created_at": log.created_at.isoformat() if log.created_at else None,
            }
            for log in recent_logs
        ],
    }


@router.post("/admin/send-weekly-now")
async def whatsapp_admin_send_weekly_now(
    request: Request,
    _admin: dict[str, str] = Depends(require_primary_owner),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    body = await read_json_body(request)
    dry_run = bool(body.get("dry_run", False))
    return process_weekly_whatsapp_reminders(db, dry_run=dry_run)


@router.post("/admin/test-ai-reply")
async def whatsapp_admin_test_ai_reply(
    request: Request,
    _admin: dict[str, str] = Depends(get_current_admin),
) -> dict[str, Any]:
    from backend.helpers import ai_rate_limiter, enforce_rate_limit

    enforce_rate_limit(ai_rate_limiter, request, "WhatsApp AI test")
    body = await read_json_body(request)
    question = str(body.get("message") or "").strip()[:1500]
    role = str(body.get("role") or "student").strip().lower()
    if role not in ("student", "shopkeeper"):
        role = "student"
    if not question:
        raise HTTPException(status_code=400, detail="Enter a sample WhatsApp question to test.")
    reply = generate_whatsapp_ai_reply(question, user_name="Test User", user_role=role)
    return {"reply": reply, "role": role}


# ---------------------------------------------------------------------------
# Inbound-Only Reverse OTP (Official Meta Cloud API, zero outbound OTP)
# ---------------------------------------------------------------------------


@router.get("/reverse-otp/config")
def reverse_otp_config() -> JSONResponse:
    return JSONResponse(
        content={
            "configured": is_whatsapp_reverse_otp_configured(),
            "required": is_whatsapp_reverse_otp_required(),
            "default_country": "IN",
            "countries": COUNTRY_OPTIONS,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/reverse-otp/start")
async def reverse_otp_start(
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    body = await read_json_body(request)
    role = str(body.get("role") or "").strip().lower()
    if role not in ("student", "shopkeeper"):
        raise HTTPException(status_code=400, detail="Select Student or Merchant role to verify.")

    phone_e164 = normalize_e164_phone(body.get("phone"), body.get("country_code"))
    if not phone_e164:
        raise HTTPException(
            status_code=400,
            detail="Enter a valid phone number with the correct country code.",
        )

    client_ip = get_client_ip(request)
    ip_ok, _ = _wa_otp_ip_limiter.allow(f"ip:{client_ip}")
    if not ip_ok:
        raise HTTPException(status_code=429, detail="Too many verification attempts. Try again later.")

    import hashlib

    phone_key = hashlib.sha256(f"{role}:{phone_e164}".encode("utf-8")).hexdigest()[:32]
    phone_ok, _ = _wa_otp_phone_limiter.allow(f"ph:{phone_key}")
    if not phone_ok:
        raise HTTPException(
            status_code=429,
            detail="Too many verification links requested for this number. Please try again later.",
        )

    if not is_whatsapp_reverse_otp_configured():
        raise HTTPException(
            status_code=503,
            detail=(
                "WhatsApp Reverse OTP is awaiting live Meta Cloud API webhook credentials. "
                "You can continue signup with your phone number for now."
            ),
        )

    challenge = create_reverse_otp_challenge(
        db,
        role=role,
        phone_e164=phone_e164,
        client_ip=client_ip,
        business_number=get_whatsapp_sender_number(),
    )
    return JSONResponse(
        content={
            "id": challenge["id"],
            "poll_token": challenge["poll_token"],
            "claim_token": challenge["claim_token"],
            "url": challenge["url"],
            "expires_in": challenge["expires_in"],
            "phone_masked": challenge["phone_masked"],
            "required": is_whatsapp_reverse_otp_required(),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/reverse-otp/status/{challenge_id}")
def reverse_otp_status(
    challenge_id: str,
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    client_ip = get_client_ip(request)
    poll_ok, _ = _wa_otp_poll_limiter.allow(f"poll:{client_ip}:{challenge_id[:32]}")
    if not poll_ok:
        raise HTTPException(status_code=429, detail="Polling too frequently. Slow down.")

    auth_hdr = request.headers.get("authorization", "")
    if not auth_hdr.startswith("Bearer "):
        raise HTTPException(status_code=404, detail="Not found.")
    poll_token = auth_hdr[7:].strip()

    status_obj = get_reverse_otp_status(
        db,
        challenge_id=challenge_id,
        poll_token=poll_token,
    )
    if not status_obj:
        raise HTTPException(status_code=404, detail="Not found.")
    return JSONResponse(content=status_obj, headers={"Cache-Control": "no-store"})


@public_webhook_router.get("/webhook/whatsapp")
def public_whatsapp_webhook_verify(request: Request) -> PlainTextResponse:
    """Official Meta callback handshake endpoint at GET /webhook/whatsapp."""
    expected = get_whatsapp_verify_token()
    if not expected:
        raise HTTPException(status_code=503, detail="WHATSAPP_VERIFY_TOKEN is not configured.")
    challenge = verify_webhook_challenge(
        mode=request.query_params.get("hub.mode"),
        verify_token=request.query_params.get("hub.verify_token"),
        challenge=request.query_params.get("hub.challenge"),
        expected_token=expected,
    )
    if challenge is None:
        raise HTTPException(status_code=403, detail="Invalid WhatsApp webhook verification token.")
    return PlainTextResponse(content=challenge, status_code=200)


@public_webhook_router.post("/webhook/whatsapp")
async def public_whatsapp_webhook_receive(
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Inbound-only Meta WhatsApp Cloud API webhook at POST /webhook/whatsapp.

    Verifies X-Hub-Signature-256 over raw bytes BEFORE JSON parsing.
    Commits atomically before returning HTTP 200. Sends ZERO outbound messages.
    """
    app_secret = get_whatsapp_app_secret()
    expected_pid = get_whatsapp_phone_number_id()
    if not app_secret or not expected_pid:
        raise HTTPException(
            status_code=503,
            detail="WHATSAPP_APP_SECRET and WHATSAPP_PHONE_NUMBER_ID must be configured.",
        )

    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Webhook payload too large.")

    sig_header = request.headers.get("x-hub-signature-256")
    if not verify_webhook_signature(raw_body, sig_header, app_secret):
        raise HTTPException(status_code=403, detail="Invalid WhatsApp webhook signature.")

    try:
        import json

        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")

    process_reverse_otp_webhook_payload(
        db,
        payload,
        expected_phone_number_id=expected_pid,
        expected_waba_id=get_whatsapp_waba_id(),
    )
    return {"ok": True}

