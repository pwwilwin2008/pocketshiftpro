"""Server-side PocketShift AI service using the official google-genai Python SDK + live neural translation."""

from __future__ import annotations

import html
import json
import os
import re
import threading
import urllib.parse
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from backend.config import SUPPORTED_26_LANGUAGES

MODEL_FAST = "gemini-4-hydrogen"

GOOGLE_TRANSLATE_CODE_MAP: dict[str, str] = {
    "zh": "zh-CN",
}

NATIVE_CACHE_PACKS: dict[str, dict[str, str]] = {
    "ml": {
        "Platform": "പ്ലാറ്റ്‌ഫോം",
        "Pricing": "നിരക്കുകൾ",
        "Work Reports": "വർക്ക് റിപ്പോർട്ടുകൾ",
        "KYC & Safety": "KYC & സുരക്ഷ",
        "Student Portal": "സ്റ്റുഡന്റ് പോർട്ടൽ",
        "Merchant Console": "മർച്ചന്റ് കൺസോൾ",
        "Offline Vacancies": "ഓഫ്‌ലൈൻ വേക്കൻസികൾ",
        "Online Vacancies": "ഓൺലൈൻ വേക്കൻസികൾ",
        "Pocket UPI Wallet": "പോക്കറ്റ് UPI വാലറ്റ്",
        "Work Progress": "വർക്ക് പ്രോഗ്രസ്",
        "My Applications": "എന്റെ അപേക്ഷകൾ",
        "KYC Verification": "KYC പരിശോധന",
        "Logout": "ലോഗൗട്ട്",
    },
    "hi": {
        "Platform": "प्लेटफ़ॉर्म",
        "Pricing": "मूल्य निर्धारण",
        "Work Reports": "कार्य रिपोर्ट",
        "KYC & Safety": "KYC और सुरक्षा",
        "Student Portal": "छात्र पोर्टल",
        "Merchant Console": "व्यापारी कंसोल",
        "Offline Vacancies": "ऑफ़लाइन रिक्तियां",
        "Online Vacancies": "ऑनलाइन रिक्तियां",
        "Pocket UPI Wallet": "पॉकेट UPI वॉलेट",
        "Work Progress": "कार्य प्रगति",
        "My Applications": "मेरे आवेदन",
        "KYC Verification": "KYC सत्यापन",
        "Logout": "लॉग आउट",
    },
    "ta": {
        "Platform": "தளம்",
        "Pricing": "விலை விவரம்",
        "Work Reports": "பணி அறிக்கைகள்",
        "KYC & Safety": "KYC மற்றும் பாதுகாப்பு",
        "Student Portal": "மாணவர் தளம்",
        "Merchant Console": "வணிகர் தளம்",
        "Offline Vacancies": "ஆஃப்லைன் பணியிடங்கள்",
        "Online Vacancies": "ஆன்லைன் பணியிடங்கள்",
        "Work Progress": "பணி முன்னேற்றம்",
        "KYC Verification": "KYC சரிபார்ப்பு",
        "Logout": "வெளியேறு",
    },
}

_CACHE_LOCK = threading.Lock()
_TRANSLATION_CACHE: dict[str, dict[str, str]] = {}


def _normalize_lookup(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _get_lang_cache(lang: str) -> dict[str, str]:
    with _CACHE_LOCK:
        cache = _TRANSLATION_CACHE.get(lang)
        if cache is None:
            cache = dict(NATIVE_CACHE_PACKS.get(lang, {}))
            _TRANSLATION_CACHE[lang] = cache
        return cache


def _strip_json_fences(raw: str) -> str:
    clean = (raw or "").strip()
    if clean.startswith("```"):
        clean = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", clean)
        clean = re.sub(r"\s*```$", "", clean)
    return clean.strip()


def _fetch_google_gtx_translation(query_text: str, tl: str) -> str | None:
    try:
        q = urllib.parse.quote(query_text, safe="")
        tl_enc = urllib.parse.quote(tl, safe="")
        url = f"https://translate.googleapis.com/translate_a/single?client=gtx&sl=en&tl={tl_enc}&dt=t&q={q}"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (PocketShift/26.0)"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        segments = data[0] if isinstance(data, list) and data and isinstance(data[0], list) else []
        full = "".join(str(seg[0] or "") for seg in segments if isinstance(seg, list) and seg).strip()
        return html.unescape(full) if full else None
    except Exception:
        return None


def _fetch_mymemory_translation(query_text: str, tl: str) -> str | None:
    try:
        q = urllib.parse.quote(query_text, safe="")
        tl_enc = urllib.parse.quote(tl, safe="")
        url = f"https://api.mymemory.translated.net/get?q={q}&langpair=en|{tl_enc}"
        req = urllib.request.Request(url, headers={"User-Agent": "PocketShift/26.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        status_num = int(data.get("responseStatus", 200) or 200)
        translated = html.unescape(str((data.get("responseData") or {}).get("translatedText") or "")).strip()
        if status_num != 200 or not translated or "MYMEMORY WARNING" in translated.upper():
            return None
        return translated
    except Exception:
        return None


def _translate_chunk_via_cloud(batch: list[str], target_lang: str) -> dict[str, str]:
    tl = GOOGLE_TRANSLATE_CODE_MAP.get(target_lang, target_lang)
    output: dict[str, str] = {}

    groups: list[list[str]] = []
    current_group: list[str] = []
    current_chars = 0
    for item in batch:
        clean = _normalize_lookup(item)
        if not clean:
            continue
        if len(clean) > 360:
            if current_group:
                groups.append(current_group)
                current_group = []
                current_chars = 0
            groups.append([clean[:480]])
            continue
        if len(current_group) >= 8 or (current_group and current_chars + len(clean) + 1 > 420):
            groups.append(current_group)
            current_group = []
            current_chars = 0
        current_group.append(clean)
        current_chars += len(clean) + 1
    if current_group:
        groups.append(current_group)

    def translate_single(text: str) -> tuple[str, str | None]:
        translated = _fetch_google_gtx_translation(text, tl)
        if not translated or translated == text:
            mm = _fetch_mymemory_translation(text, tl)
            if mm:
                translated = mm
        return text, translated

    def process_group(group: list[str]) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        if len(group) > 1:
            joined = "\n".join(group)
            batch_res = _fetch_google_gtx_translation(joined, tl)
            if batch_res:
                lines = [ln.strip() for ln in batch_res.splitlines() if ln.strip()]
                if len(lines) == len(group):
                    return list(zip(group, lines))
        for item in group:
            _, tr = translate_single(item)
            if tr:
                pairs.append((item, tr))
        return pairs

    max_workers = min(6, max(1, len(groups)))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for group_pairs in pool.map(process_group, groups):
            for orig, tr in group_pairs:
                output[orig] = tr

    return output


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
    fallback = {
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
    if client is None:
        return fallback

    try:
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
        return json.loads(_strip_json_fences(getattr(resp, "text", None) or "{}"))
    except Exception:
        return fallback


def translate_batch_with_ai(texts: list[str], target_lang: str) -> dict[str, Any]:
    unique = list(dict.fromkeys(_normalize_lookup(t) for t in (texts or []) if _normalize_lookup(t)))[:240]
    lang_name = SUPPORTED_26_LANGUAGES.get(target_lang, "English")
    if target_lang == "en" or target_lang not in SUPPORTED_26_LANGUAGES or not unique:
        return {
            "target_lang": target_lang,
            "language_name": lang_name,
            "translations": {t: t for t in unique},
            "ai_powered": True,
            "engine": "identity",
        }

    lang_cache = _get_lang_cache(target_lang)
    result: dict[str, str] = {}
    missing: list[str] = []

    with _CACHE_LOCK:
        for txt in unique:
            hit = lang_cache.get(txt)
            if hit:
                result[txt] = hit
            else:
                missing.append(txt)

    if not missing:
        return {
            "target_lang": target_lang,
            "language_name": lang_name,
            "translations": result,
            "ai_powered": True,
            "engine": "cache",
        }

    client = _get_gemini_client()
    used_gemini = False

    if client is not None:
        try:
            from google.genai import types

            chunk_size = 30
            for start in range(0, len(missing), chunk_size):
                batch = missing[start : start + chunk_size]
                indexed = [{"id": idx, "text": txt} for idx, txt in enumerate(batch)]
                resp = client.models.generate_content(
                    model=MODEL_FAST,
                    contents=json.dumps(indexed, ensure_ascii=False),
                    config=types.GenerateContentConfig(
                        system_instruction=(
                            f"Translate every item's 'text' into natural, idiomatic {lang_name}. "
                            'Keep brand & financial tokens intact: "PocketShift", "UPI", "QR", "KYC", "PAN", "Aadhaar", "OTP", "UTR", "₹100", "₹0". '
                            'Return strictly a JSON array of {"id": int, "translated": string}.'
                        ),
                        response_mime_type="application/json",
                        thinking_config=types.ThinkingConfig(thinking_level="LOW"),
                    ),
                )
                parsed = json.loads(_strip_json_fences(getattr(resp, "text", None) or "[]"))
                if isinstance(parsed, list):
                    with _CACHE_LOCK:
                        for item in parsed:
                            if not isinstance(item, dict):
                                continue
                            idx = item.get("id")
                            translated = str(item.get("translated", "")).strip()
                            if isinstance(idx, int) and 0 <= idx < len(batch) and translated:
                                orig = batch[idx]
                                result[orig] = translated
                                lang_cache[orig] = translated
                    used_gemini = True
        except Exception:
            # Seamlessly fall through to live cloud neural translation for any untranslated strings
            pass

    still_missing = [txt for txt in missing if txt not in result]
    if still_missing:
        cloud_map = _translate_chunk_via_cloud(still_missing, target_lang)
        with _CACHE_LOCK:
            for orig in still_missing:
                translated = cloud_map.get(orig)
                if translated and translated != orig:
                    result[orig] = translated
                    lang_cache[orig] = translated
                else:
                    result[orig] = orig

    translated_count = sum(1 for txt in missing if result.get(txt) and result[txt] != txt)
    return {
        "target_lang": target_lang,
        "language_name": lang_name,
        "translations": result,
        "ai_powered": translated_count > 0 or used_gemini,
        "engine": "gemini_ai" if (used_gemini and not still_missing) else "cloud_neural_translate",
    }
