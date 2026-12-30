"""FastAPI routes for Meta WhatsApp Cloud API webhook, weekly reminders, and AI auto-replies."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.config import (
    get_whatsapp_app_secret,
    get_whatsapp_chat_url,
    get_whatsapp_phone_number_id,
    get_whatsapp_reminder_template,
    get_whatsapp_sender_number,
    get_whatsapp_verify_token,
    get_whatsapp_weekly_interval_days,
    is_whatsapp_configured,
)
from backend.database import get_db
from backend.helpers import (
    get_current_admin,
    get_current_user,
    read_json_body,
    require_primary_owner,
)
from backend.models import User, WhatsAppMessageLog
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

_wa_sender_limiter = SlidingWindowRateLimiter(window_seconds=60, max_requests=15, namespace="whatsapp")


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
    sig_header = request.headers.get("x-hub-signature-256")
    if not verify_webhook_signature(raw_body, sig_header, app_secret):
        raise HTTPException(status_code=401, detail="Invalid WhatsApp webhook signature.")

    try:
        import json

        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")

    inbound = extract_inbound_messages(payload)
    processed = 0
    skipped_duplicates = 0
    rate_limited = 0

    for msg in inbound:
        msg_id = msg["message_id"]
        sender = msg["from_phone"]
        text = msg["text"]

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
