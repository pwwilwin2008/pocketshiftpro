"""Server-side PocketShift AI service using the official google-genai Python SDK."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from typing import Any

from backend.config import SUPPORTED_26_LANGUAGES

MODEL_FAST = "gemini-4-hydrogen"


def resolve_gemini_api_key() -> str:
    for var in ("GEMINI_API_KEY", "gemini_api_key", "GOOGLE_API_KEY", "google_api_key", "API_KEY"):
        val = (os.environ.get(var) or "").strip()
        if val and val != "your_gemini_api_key_here":
            return val
    return ""


def _get_gemini_client() -> Any | None:
    api_key = resolve_gemini_api_key()
    if not api_key:
        return None
    from google import genai
    from google.genai import types

    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(headers={"User-Agent": "aistudio-build"}),
    )


def build_system_prompt(mode: str, lang_name: str) -> str:
    if mode == "student":
        guidance = (
            "You are in Student Helper Mode: help college students with shift applications, "
            "resumes, interview prep, study notes, work progress reports, and pocket money management."
        )
    elif mode == "merchant":
        guidance = (
            "You are in Merchant Helper Mode: help shop owners write shift vacancies, screen "
            "candidates, plan schedules, and audit work progress reports."
        )
    else:
        guidance = (
            "You are in General Assistant Mode: help seamlessly with coding, writing, study, "
            "business, planning, translation, and PocketShift platform questions."
        )

    return (
        f"You are PocketShift AI — a fast, articulate conversational AI assistant built into PocketShift. "
        f"Respond in {lang_name} unless the user writes in another language. "
        f"Format answers cleanly using Markdown. {guidance} "
        f"Accurate PocketShift facts: Student Annual Membership is ₹100/year (365 days, optional UPI Auto-Pay); "
        f"Merchant Console is Year 1 Free (365 days) then ₹100/year from Year 2; KYC supports Aadhaar, PAN, "
        f"or Driving Licence with photo proof; both Student & Merchant apps include UPI QR wallets, Work Progress "
        f"Reports with 30-day D3 charts, Direct Call & WhatsApp, and Arrival OTPs. "
        f"STRICT POLICY: Never mention internal UPI transaction fees, ₹10,000 monthly thresholds, or transfer charges."
    )


def resolve_chat_model(requested: str | None = None) -> str:
    clean = str(requested or "").strip().lower()
    if clean in ("gemini-3.1-flash-lite", "fast", "lite"):
        return "gemini-3.1-flash-lite"
    return MODEL_FAST


def stream_pocketshift_chat(
    messages: list[dict[str, Any]],
    mode: str = "general",
    language: str = "en",
    model: str | None = None,
) -> Iterator[str]:
    client = _get_gemini_client()
    if client is None:
        raise RuntimeError(
            "PocketShift AI requires GEMINI_API_KEY to be configured in your server environment variables."
        )

    from google.genai import types

    safe_mode = mode if mode in ("general", "student", "merchant") else "general"
    selected_model = resolve_chat_model(model)
    lang_name = SUPPORTED_26_LANGUAGES.get(language, "English")

    trimmed = [
        m for m in (messages or []) if isinstance(m, dict) and str(m.get("content", "")).strip()
    ][-20:]
    if not trimmed:
        raise ValueError("Please send at least one message to PocketShift AI.")

    contents = [
        types.Content(
            role="model" if m.get("role") == "assistant" else "user",
            parts=[types.Part.from_text(text=str(m["content"]).strip())],
        )
        for m in trimmed
    ]

    cfg_kwargs: dict[str, Any] = {
        "system_instruction": build_system_prompt(safe_mode, lang_name),
    }
    if selected_model == MODEL_FAST:
        cfg_kwargs["thinking_config"] = types.ThinkingConfig(thinking_level="LOW")

    response_stream = client.models.generate_content_stream(
        model=selected_model,
        contents=contents,
        config=types.GenerateContentConfig(**cfg_kwargs),
    )

    for chunk in response_stream:
        delta = getattr(chunk, "text", None) or ""
        if delta:
            yield delta


def ask_concierge(
    question: str,
    language: str = "en",
    messages: list[dict[str, Any]] | None = None,
    model: str | None = None,
) -> dict[str, str]:
    client = _get_gemini_client()
    if client is None:
        raise RuntimeError(
            "PocketShift AI requires GEMINI_API_KEY to be configured in your server environment variables."
        )

    from google.genai import types

    selected_model = resolve_chat_model(model)
    lang_name = SUPPORTED_26_LANGUAGES.get(language, "English")
    if messages:
        contents: Any = [
            types.Content(
                role="model" if m.get("role") == "assistant" else "user",
                parts=[types.Part.from_text(text=str(m.get("content", "")).strip())],
            )
            for m in messages[-12:]
            if str(m.get("content", "")).strip()
        ]
    else:
        contents = question.strip()

    cfg_kwargs: dict[str, Any] = {
        "system_instruction": build_system_prompt("general", lang_name),
    }
    if selected_model == MODEL_FAST:
        cfg_kwargs["thinking_config"] = types.ThinkingConfig(thinking_level="LOW")

    resp = client.models.generate_content(
        model=selected_model,
        contents=contents,
        config=types.GenerateContentConfig(**cfg_kwargs),
    )
    return {"answer": (getattr(resp, "text", None) or "").strip()}


def draft_vacancy_with_ai(
    job_mode: str,
    title: str,
    location: str = "",
    pay_amount: float | None = None,
    language: str = "en",
) -> dict[str, Any]:
    client = _get_gemini_client()
    clean_title = title.strip()
    is_online = job_mode == "online"
    if client is None:
        return {
            "title": clean_title,
            "description": (
                f"Seeking a verified college student for remote {clean_title}. "
                "Submit milestone progress reports inside PocketShift for prompt UPI settlement."
                if is_online
                else f"Hiring a punctual, KYC-verified student for on-site {clean_title} in "
                f"{location or 'our store'}. Verify arrival OTP and log closing progress for instant UPI payout."
            ),
            "suggested_pay": pay_amount if (pay_amount and pay_amount > 0) else (800 if is_online else 500),
            "suggested_timing": "Flexible 48-Hour Delivery" if is_online else "10:00 AM - 5:00 PM",
            "checklist": (
                ["Submit draft milestone", "Share deliverable link", "Final merchant approval"]
                if is_online
                else ["Verify 4-digit arrival OTP", "Complete shift duties", "Log closing progress report"]
            ),
        }

    from google.genai import types

    lang_name = SUPPORTED_26_LANGUAGES.get(language, "English")
    prompt = (
        f"Draft a clear, professional {job_mode} student vacancy for PocketShift.\n"
        f"Role input: {clean_title}\n"
        f"Location: {location or ('Remote / Online' if is_online else 'Kerala, India')}\n"
        f"Current pay (INR): {pay_amount or 'suggest fair student pay'}\n"
        f"Output language: {lang_name}\n"
        'Return strictly JSON with keys: "title", "description", "suggested_pay", "suggested_timing", "checklist" (array of strings).'
    )
    resp = client.models.generate_content(
        model=MODEL_FAST,
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            thinking_config=types.ThinkingConfig(thinking_level="LOW"),
        ),
    )
    return json.loads((getattr(resp, "text", None) or "{}").strip())


def translate_batch_with_ai(texts: list[str], target_lang: str) -> dict[str, Any]:
    unique = list(dict.fromkeys(str(t or "").strip() for t in (texts or []) if str(t or "").strip()))[:200]
    lang_name = SUPPORTED_26_LANGUAGES.get(target_lang, "English")
    if target_lang == "en" or target_lang not in SUPPORTED_26_LANGUAGES or not unique:
        return {
            "target_lang": target_lang,
            "language_name": lang_name,
            "translations": {t: t for t in unique},
            "ai_powered": True,
            "engine": "identity",
        }

    client = _get_gemini_client()
    if client is None:
        return {
            "target_lang": target_lang,
            "language_name": lang_name,
            "translations": {t: t for t in unique},
            "ai_powered": False,
            "engine": "identity",
        }

    from google.genai import types

    indexed = [{"id": idx, "text": txt} for idx, txt in enumerate(unique)]
    resp = client.models.generate_content(
        model=MODEL_FAST,
        contents=json.dumps(indexed, ensure_ascii=False),
        config=types.GenerateContentConfig(
            system_instruction=(
                f"Translate every item's 'text' into natural {lang_name}. "
                'Keep brand & financial tokens intact: "PocketShift", "UPI", "QR", "KYC", "PAN", "Aadhaar", "OTP", "UTR". '
                'Return strictly a JSON array of {"id": int, "translated": string}.'
            ),
            response_mime_type="application/json",
            thinking_config=types.ThinkingConfig(thinking_level="LOW"),
        ),
    )
    parsed = json.loads((getattr(resp, "text", None) or "[]").strip())
    mapping = {t: t for t in unique}
    for item in parsed:
        idx = item.get("id")
        translated = str(item.get("translated", "")).strip()
        if isinstance(idx, int) and 0 <= idx < len(unique) and translated:
            mapping[unique[idx]] = translated
    return {
        "target_lang": target_lang,
        "language_name": lang_name,
        "translations": mapping,
        "ai_powered": True,
        "engine": "gemini_ai",
    }
