"""Privacy-first KYC validation, masked-only ID storage, persistent photo proof storage (Cloudflare R2 or DATA_DIR volume), and Admin approval flow."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import time
import urllib.parse
import urllib.request
import uuid
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import allow_local_kyc_storage_in_prod, get_data_dir, is_production
from backend.security import (
    decrypt_bytes_if_encrypted,
    encrypt_bytes_if_available,
    resolve_safe_path,
)

MAX_KYC_PROOF_BYTES = 1_572_864  # 1.5 MB decoded image cap
MIN_KYC_IMAGE_DIM = 32
MAX_KYC_IMAGE_DIM = 6000
MAX_KYC_IMAGE_PIXELS = 24_000_000  # decompression-bomb cap

VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

INDIAN_STATE_RTO_CODES = frozenset(
    {
        "AN", "AP", "AR", "AS", "BR", "CG", "CH", "DD", "DL", "DN",
        "GA", "GJ", "HP", "HR", "JH", "JK", "KA", "KL", "LA", "LD",
        "MH", "ML", "MN", "MP", "MZ", "NL", "OD", "OR", "PB", "PY",
        "RJ", "SK", "TN", "TR", "TS", "UK", "UP", "WB",
    }
)

PAN_ENTITY_LABELS: dict[str, str] = {
    "P": "Individual",
    "C": "Company",
    "H": "HUF",
    "F": "Partnership Firm",
    "A": "AOP",
    "T": "Trust",
    "B": "BOI",
    "L": "Local Authority",
    "J": "Artificial Juridical Person",
    "G": "Government",
}


# --- Persistent KYC Proof Storage (Cloudflare R2 S3-compatible SigV4 OR DATA_DIR volume) ---

def _r2_config() -> dict[str, str] | None:
    endpoint = os.environ.get("R2_ENDPOINT_URL", "").strip().rstrip("/")
    account_id = os.environ.get("R2_ACCOUNT_ID", "").strip()
    if not endpoint and account_id and re.fullmatch(r"[a-zA-Z0-9_-]{8,64}", account_id):
        endpoint = f"https://{account_id}.r2.cloudflarestorage.com"
    bucket = os.environ.get("R2_BUCKET", "").strip()
    access_key = os.environ.get("R2_ACCESS_KEY_ID", "").strip()
    secret_key = os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()
    if endpoint and bucket and access_key and secret_key:
        return {
            "endpoint": endpoint,
            "bucket": bucket,
            "access_key": access_key,
            "secret_key": secret_key,
            "region": os.environ.get("R2_REGION", "auto").strip() or "auto",
        }
    return None


def r2_enabled() -> bool:
    return _r2_config() is not None


def _r2_signed_request(
    method: str,
    object_key: str,
    body: bytes = b"",
    content_type: str | None = None,
) -> tuple[int, bytes, str]:
    cfg = _r2_config()
    if not cfg:
        raise RuntimeError("Cloudflare R2 is not configured.")

    clean_key = object_key.lstrip("/")
    url = f"{cfg['endpoint']}/{cfg['bucket']}/{urllib.parse.quote(clean_key, safe='/')}"
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    canonical_uri = parsed.path

    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()

    headers_map: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if content_type:
        headers_map["content-type"] = content_type

    sorted_keys = sorted(headers_map.keys())
    canonical_headers = "".join(f"{k}:{headers_map[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_request = "\n".join(
        [method.upper(), canonical_uri, "", canonical_headers, signed_headers, payload_hash]
    )

    credential_scope = f"{date_stamp}/{cfg['region']}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    def _sign(key_bytes: bytes, msg: str) -> bytes:
        return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(("AWS4" + cfg["secret_key"]).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, cfg["region"])
    k_service = _sign(k_region, "s3")
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={cfg['access_key']}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    req_headers = {
        "Authorization": auth_header,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
    }
    if content_type:
        req_headers["Content-Type"] = content_type

    req = urllib.request.Request(url, data=body if body else None, headers=req_headers, method=method.upper())
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, resp.read(), resp.headers.get("Content-Type", "application/octet-stream")


def get_kyc_proofs_dir() -> Path:
    d = get_data_dir() / "kyc_proofs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def create_empty_kyc_documents() -> dict[str, dict[str, Any]]:
    def _empty() -> dict[str, Any]:
        return {
            "status": "not_submitted",
            "masked_number": None,
            "provider_ref": None,
            "message": None,
            "checked_at": None,
        }

    return {"aadhaar": _empty(), "pan": _empty(), "driving_license": _empty()}


def load_user_kyc_documents(user: Any) -> dict[str, dict[str, Any]]:
    base = create_empty_kyc_documents()
    raw = getattr(user, "kyc_documents_json", None)
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                for key in ("aadhaar", "pan", "driving_license"):
                    if isinstance(parsed.get(key), dict):
                        base[key].update(parsed[key])
        except Exception:
            pass
    return base


def save_user_kyc_documents(user: Any, docs: dict[str, dict[str, Any]]) -> None:
    user.kyc_documents_json = json.dumps(docs, ensure_ascii=False)


_FORBIDDEN_HISTORY_KEYS = frozenset({"password", "password_hash", "otp", "token", "access_token", "secret", "passcode"})


def load_user_kyc_history(user: Any) -> list[dict[str, Any]]:
    raw = getattr(user, "kyc_history_json", None)
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def append_user_kyc_history(
    user: Any,
    event: str,
    actor: str = "user",
    note: str = "",
    status: str | None = None,
    doc_type: str | None = None,
    masked_number: str | None = None,
    at_iso: str | None = None,
) -> list[dict[str, Any]]:
    """Append a sanitized event to the user's KYC verification/resubmission history (max 50 entries)."""
    history = load_user_kyc_history(user)
    clean_note = str(note or "").strip()[:300]
    ts = at_iso or datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    entry: dict[str, Any] = {
        "event": str(event or "updated").strip()[:48],
        "status": str(status or getattr(user, "kyc_status", "") or "").strip()[:32],
        "actor": str(actor or "system").strip()[:160],
        "doc_type": (str(doc_type)[:32] if doc_type else None),
        "masked_number": (str(masked_number)[:64] if masked_number else None),
        "note": clean_note,
        "at": ts,
    }
    sanitized = {k: v for k, v in entry.items() if k.lower() not in _FORBIDDEN_HISTORY_KEYS}
    history.append(sanitized)
    if len(history) > 50:
        history = history[-50:]
    user.kyc_history_json = json.dumps(history, ensure_ascii=False)
    return history


def mask_aadhaar(aadhaar: str | None) -> str | None:
    if not aadhaar:
        return None
    raw = str(aadhaar).strip()
    if raw.startswith("XXXX-XXXX-") and len(raw) == 14:
        return raw
    clean = re.sub(r"\D", "", raw)
    if len(clean) < 4:
        return "XXXX-XXXX-XXXX"
    return f"XXXX-XXXX-{clean[-4:]}"


def mask_pan(pan: str | None) -> str | None:
    if not pan:
        return None
    clean = str(pan).strip().upper()
    if clean.startswith("XXXXXX") and len(clean) == 10:
        return clean
    if len(clean) < 4:
        return "XXXXXXXXXX"
    return f"XXXXXX{clean[-4:]}"


def mask_driving_license(dl: str | None) -> str | None:
    if not dl:
        return None
    clean = re.sub(r"[\s-]", "", str(dl).strip().upper())
    if clean.startswith("XXXXXXXX") and len(clean) >= 12:
        return clean
    if len(clean) < 4:
        return "XXXXXXXXXXXX"
    return f"XXXXXXXX{clean[-4:]}"


def _parse_png_dimensions(buf: bytes) -> tuple[int, int] | None:
    """Parse PNG IHDR dimensions and strictly validate chunk framing + IEND terminator."""
    if len(buf) < 45 or buf[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    if buf[8:16] != b"\x00\x00\x00\rIHDR":
        return None
    w, h = struct.unpack(">II", buf[16:24])
    if w == 0 or h == 0:
        return None
    # Walk PNG chunks to reject truncated, malformed, or missing-IEND files even without Pillow.
    pos = 8
    total = len(buf)
    saw_idat = False
    saw_iend = False
    while pos + 12 <= total:
        chunk_len = struct.unpack(">I", buf[pos : pos + 4])[0]
        chunk_type = buf[pos + 4 : pos + 8]
        chunk_end = pos + 12 + chunk_len
        if chunk_end > total:
            return None
        if not all(65 <= b <= 90 or 97 <= b <= 122 for b in chunk_type):
            return None
        # Verify CRC32 over chunk type + data for structural integrity.
        expected_crc = struct.unpack(">I", buf[chunk_end - 4 : chunk_end])[0]
        actual_crc = zlib.crc32(buf[pos + 4 : chunk_end - 4]) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return None
        if chunk_type == b"IDAT":
            saw_idat = True
        if chunk_type == b"IEND":
            if chunk_len != 0 or chunk_end != total:
                return None
            saw_iend = True
            break
        pos = chunk_end
    if not (saw_idat and saw_iend):
        return None
    return (int(w), int(h))


def _parse_jpeg_dimensions(buf: bytes) -> tuple[int, int] | None:
    if len(buf) < 4 or buf[:2] != b"\xff\xd8":
        return None
    idx = 2
    n = len(buf)
    while idx + 4 < n:
        if buf[idx] != 0xFF:
            idx += 1
            continue
        while idx < n and buf[idx] == 0xFF:
            idx += 1
        if idx >= n:
            break
        marker = buf[idx]
        idx += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if idx + 2 > n:
            break
        seg_len = struct.unpack(">H", buf[idx : idx + 2])[0]
        if seg_len < 2 or idx + seg_len > n:
            break
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            if idx + 7 <= n:
                h, w = struct.unpack(">HH", buf[idx + 3 : idx + 7])
                return (int(w), int(h))
        idx += seg_len
    return None


def _parse_webp_dimensions(buf: bytes) -> tuple[int, int] | None:
    if len(buf) < 30 or buf[:4] != b"RIFF" or buf[8:12] != b"WEBP":
        return None
    chunk = buf[12:16]
    if chunk == b"VP8X" and len(buf) >= 30:
        w = 1 + int.from_bytes(buf[24:27], "little")
        h = 1 + int.from_bytes(buf[27:30], "little")
        return (w, h)
    if chunk == b"VP8L" and len(buf) >= 25 and buf[20] == 0x2F:
        bits = int.from_bytes(buf[21:25], "little")
        w = (bits & 0x3FFF) + 1
        h = ((bits >> 14) & 0x3FFF) + 1
        return (w, h)
    if chunk == b"VP8 " and len(buf) >= 30 and buf[23:26] == b"\x9d\x01\x2a":
        w, h = struct.unpack("<HH", buf[26:30])
        return (w & 0x3FFF, h & 0x3FFF)
    return None


def extract_image_dimensions(buf: bytes, mime: str) -> tuple[int, int] | None:
    """Extract and verify image dimensions using Pillow when available, plus pure-Python header parsers."""
    dims: tuple[int, int] | None = None
    if mime == "image/png":
        dims = _parse_png_dimensions(buf)
    elif mime == "image/jpeg":
        dims = _parse_jpeg_dimensions(buf)
    elif mime == "image/webp":
        dims = _parse_webp_dimensions(buf)

    try:
        import io
        from PIL import Image

        Image.MAX_IMAGE_PIXELS = MAX_KYC_IMAGE_PIXELS
        with Image.open(io.BytesIO(buf)) as im:
            im.verify()
        with Image.open(io.BytesIO(buf)) as im2:
            dims = (int(im2.width), int(im2.height))
    except ImportError:
        pass
    except Exception:
        return None
    return dims


def scan_upload_for_malware(buf: bytes, mime: str) -> dict[str, Any]:
    """Pluggable malware scanning hook (ClamAV TCP daemon or SSRF-validated HTTPS webhook)."""
    # Fast static signature rejection for executables/scripts disguised inside uploads.
    if buf[:2] in (b"MZ", b"#!") or buf[:4] == b"\x7fELF":
        return {"clean": False, "error": "Executable file content detected and rejected."}
    head_lower = buf[:512].lower()
    if any(tok in head_lower for tok in (b"<script", b"<svg", b"<!doctype html", b"<html", b"<?php")):
        return {"clean": False, "error": "Active script or HTML content is not permitted in uploads."}

    fail_closed = os.environ.get("MALWARE_SCAN_FAIL_CLOSED", "").strip().lower() in ("1", "true", "yes")
    clamav_host = os.environ.get("CLAMAV_HOST", "").strip()
    if clamav_host:
        try:
            clamav_port = max(1, min(65535, int(os.environ.get("CLAMAV_PORT", "3310").strip() or "3310")))
            with socket.create_connection((clamav_host, clamav_port), timeout=6) as sock:
                sock.sendall(b"zINSTREAM\x00")
                offset = 0
                while offset < len(buf):
                    chunk = buf[offset : offset + 16384]
                    sock.sendall(struct.pack(">I", len(chunk)) + chunk)
                    offset += len(chunk)
                sock.sendall(struct.pack(">I", 0))
                reply = sock.recv(1024).decode("utf-8", errors="replace").strip()
            if "FOUND" in reply:
                return {"clean": False, "error": "Uploaded file failed malware security screening."}
            if "OK" not in reply and fail_closed:
                return {"clean": False, "error": "Malware scanner returned an unexpected response."}
        except Exception:
            if fail_closed:
                return {"clean": False, "error": "Security malware scanner is temporarily unavailable."}

    webhook_url = os.environ.get("MALWARE_SCAN_WEBHOOK_URL", "").strip()
    if webhook_url:
        safe_url = validate_external_kyc_url(webhook_url)
        if not safe_url:
            if fail_closed:
                return {"clean": False, "error": "Malware scanner endpoint rejected by security policy."}
        else:
            try:
                sha256_hex = hashlib.sha256(buf).hexdigest()
                payload = json.dumps({"sha256": sha256_hex, "mime": mime, "size": len(buf)}).encode("utf-8")
                headers = {"Content-Type": "application/json"}
                token = os.environ.get("MALWARE_SCAN_WEBHOOK_TOKEN", "").strip()
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                req = urllib.request.Request(safe_url, data=payload, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=8) as resp:
                    verdict = json.loads(resp.read().decode("utf-8", errors="replace"))
                if verdict.get("infected") is True or str(verdict.get("status", "")).lower() == "infected":
                    return {"clean": False, "error": "Uploaded file flagged by security scanner."}
            except Exception:
                if fail_closed:
                    return {"clean": False, "error": "Security malware scanner is temporarily unavailable."}

    return {"clean": True}


def validate_kyc_photo_proof_data_url(data_url: str) -> dict[str, Any]:
    raw = str(data_url or "").strip()
    match = re.match(r"^data:image/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=\r\n]+)$", raw)
    if not match:
        return {
            "valid": False,
            "error": "Please upload a valid JPEG, PNG, or WEBP photo proof of your chosen ID card.",
        }
    subtype = match.group(1).lower()
    b64 = re.sub(r"\s+", "", match.group(2))
    try:
        buf = base64.b64decode(b64, validate=True)
    except Exception:
        return {"valid": False, "error": "Corrupt photo proof image data. Please upload again."}

    if len(buf) < 64:
        return {"valid": False, "error": "Uploaded photo proof is empty or unreadable."}
    if len(buf) > MAX_KYC_PROOF_BYTES:
        return {
            "valid": False,
            "error": "Photo proof image is too large (max 1.5 MB). Please choose a clearer compressed photo.",
        }

    is_jpeg = buf[:3] == b"\xff\xd8\xff"
    is_png = buf[:8] == b"\x89PNG\r\n\x1a\n"
    is_webp = len(buf) >= 12 and buf[:4] == b"RIFF" and buf[8:12] == b"WEBP"

    mime = ""
    ext = ""
    if subtype in ("jpeg", "jpg") and is_jpeg:
        mime, ext = "image/jpeg", "jpg"
    elif subtype == "png" and is_png:
        mime, ext = "image/png", "png"
    elif subtype == "webp" and is_webp:
        mime, ext = "image/webp", "webp"
    else:
        return {
            "valid": False,
            "error": "Photo proof file signature does not match JPEG, PNG, or WEBP format.",
        }

    scan = scan_upload_for_malware(buf, mime)
    if not scan.get("clean"):
        return {"valid": False, "error": scan.get("error") or "Uploaded image rejected by security screening."}

    dims = extract_image_dimensions(buf, mime)
    if dims is None:
        return {"valid": False, "error": "Unable to verify image dimensions. Please upload a valid uncorrupted photo."}
    w, h = dims
    if w < MIN_KYC_IMAGE_DIM or h < MIN_KYC_IMAGE_DIM:
        return {
            "valid": False,
            "error": f"Photo proof image is too small ({w}x{h}). Upload a clear photo of at least {MIN_KYC_IMAGE_DIM}x{MIN_KYC_IMAGE_DIM} pixels.",
        }
    if w > MAX_KYC_IMAGE_DIM or h > MAX_KYC_IMAGE_DIM or (w * h) > MAX_KYC_IMAGE_PIXELS:
        return {
            "valid": False,
            "error": f"Photo proof image dimensions ({w}x{h}) exceed the safe limit ({MAX_KYC_IMAGE_DIM}x{MAX_KYC_IMAGE_DIM}).",
        }

    return {"valid": True, "mime": mime, "ext": ext, "buffer": buf, "width": w, "height": h}


def _is_valid_kyc_filename(filename: str | None) -> str | None:
    if not filename:
        return None
    raw = str(filename).strip()
    if "/" in raw or "\\" in raw or ".." in raw or "\x00" in raw:
        return None
    clean = os.path.basename(raw)
    # Support both new opaque UUID object keys and legacy kyc_u... keys for backward compatibility.
    if re.fullmatch(r"(?:kyc|kycb|biz)_[a-f0-9]{32}\.(jpg|png|webp)", clean):
        return clean
    if re.fullmatch(r"(?:kyc|kycb|biz)_u\d+_\d+_[a-f0-9]{6}\.(jpg|png|webp)", clean):
        return clean
    return None


def resolve_safe_kyc_proof_path(filename: str | None) -> Path | None:
    clean = _is_valid_kyc_filename(filename)
    if not clean:
        return None
    return resolve_safe_path(get_kyc_proofs_dir(), clean)


def validate_and_save_kyc_photo_proof(
    user_id: int, data_url: str, prefix: str = "kyc"
) -> dict[str, Any]:
    checked = validate_kyc_photo_proof_data_url(data_url)
    if not checked.get("valid"):
        return {"ok": False, "error": checked.get("error")}
    safe_prefix = prefix if prefix in ("kyc", "kycb", "biz") else "kyc"
    # Opaque random UUID key (does not leak user_id or upload timestamp in object keys)
    safe_name = f"{safe_prefix}_{uuid.uuid4().hex}.{checked['ext']}"

    if r2_enabled():
        try:
            status, _, _ = _r2_signed_request(
                "PUT",
                f"kyc_proofs/{safe_name}",
                body=checked["buffer"],
                content_type=checked["mime"],
            )
            if 200 <= status < 300:
                return {"ok": True, "fileName": safe_name, "mime": checked["mime"], "storage": "r2"}
            return {"ok": False, "error": "Unable to upload KYC photo proof to private object storage."}
        except Exception:
            return {"ok": False, "error": "Unable to upload KYC photo proof to private object storage."}

    # In production, NEVER silently fall back to ephemeral local disk unless explicitly opted in.
    if is_production() and not allow_local_kyc_storage_in_prod():
        return {
            "ok": False,
            "error": "Private Cloudflare R2 KYC storage is not configured on this server. Uploads are disabled until storage is connected.",
        }

    proofs_dir = get_kyc_proofs_dir()
    target = resolve_safe_path(proofs_dir, safe_name)
    if target is None:
        return {"ok": False, "error": "Unable to allocate secure storage path for photo proof."}
    try:
        stored_bytes = encrypt_bytes_if_available(checked["buffer"])
    except RuntimeError as exc:
        return {"ok": False, "error": str(exc)}
    target.write_bytes(stored_bytes)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return {"ok": True, "fileName": safe_name, "mime": checked["mime"], "storage": "data_dir_encrypted"}


def read_kyc_photo_proof(filename: str | None, default_mime: str = "image/jpeg") -> tuple[bytes, str] | None:
    clean = _is_valid_kyc_filename(filename)
    if not clean:
        return None
    if r2_enabled():
        try:
            status, data, ctype = _r2_signed_request("GET", f"kyc_proofs/{clean}")
            if status == 200 and data:
                return data, (ctype or default_mime)
        except Exception:
            pass
    path = resolve_safe_kyc_proof_path(clean)
    if path and path.exists():
        try:
            raw = decrypt_bytes_if_encrypted(path.read_bytes())
            return raw, default_mime
        except RuntimeError:
            return None
    return None


def has_kyc_photo_proof(filename: str | None) -> bool:
    """Return True when a valid KYC proof object actually exists in R2 (via HEAD) or DATA_DIR."""
    clean = _is_valid_kyc_filename(filename)
    if not clean:
        return False
    if r2_enabled():
        try:
            status, _, _ = _r2_signed_request("HEAD", f"kyc_proofs/{clean}")
            return 200 <= status < 300
        except Exception:
            return False
    path = resolve_safe_kyc_proof_path(clean)
    return bool(path and path.exists())


def delete_kyc_photo_proof(filename: str | None) -> bool:
    clean = _is_valid_kyc_filename(filename)
    if not clean:
        return False
    deleted = False
    if r2_enabled():
        try:
            status, _, _ = _r2_signed_request("DELETE", f"kyc_proofs/{clean}")
            if 200 <= status < 300 or status == 404:
                deleted = True
        except Exception:
            pass
    path = resolve_safe_kyc_proof_path(clean)
    if path and path.exists():
        try:
            path.unlink()
            deleted = True
        except OSError:
            pass
    return deleted


def purge_user_kyc_proofs(user: Any) -> dict[str, bool]:
    """Securely delete all stored KYC identity document files for a user (retention / deletion compliance)."""
    results: dict[str, bool] = {}
    for field, mime_field in (
        ("kyc_photo_proof_file", "kyc_photo_proof_mime"),
        ("kyc_back_photo_proof_file", "kyc_back_photo_proof_mime"),
        ("business_proof_file", "business_proof_mime"),
    ):
        fname = getattr(user, field, None)
        if fname:
            results[field] = delete_kyc_photo_proof(fname)
            setattr(user, field, None)
            setattr(user, mime_field, None)
    return results


MAX_STUDENT_RESUME_BYTES = 15 * 1024 * 1024


def get_student_resumes_dir() -> Path:
    d = get_data_dir() / "student_resumes"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _is_valid_resume_filename(filename: str | None) -> str | None:
    if not filename:
        return None
    raw = str(filename).strip()
    if "/" in raw or "\\" in raw or ".." in raw or "\x00" in raw:
        return None
    clean = os.path.basename(raw)
    if re.fullmatch(r"resume_[a-f0-9]{32}\.pdf", clean):
        return clean
    if re.fullmatch(r"resume_u\d+_\d+_[a-f0-9]{6}\.pdf", clean):
        return clean
    return None


def resolve_safe_student_resume_path(filename: str | None) -> Path | None:
    clean = _is_valid_resume_filename(filename)
    if not clean:
        return None
    return resolve_safe_path(get_student_resumes_dir(), clean)


def validate_student_resume_pdf_data_url(
    data_url: str, original_filename: str | None = None
) -> dict[str, Any]:
    raw = str(data_url or "").strip()
    match = re.match(
        r"^data:(?:application/pdf|application/octet-stream|application/x-pdf);base64,([A-Za-z0-9+/=\r\n]+)$",
        raw,
        re.IGNORECASE,
    )
    if not match:
        return {
            "valid": False,
            "error": "Only PDF resumes (.pdf) are accepted. Please upload a valid PDF file.",
        }
    b64 = re.sub(r"\s+", "", match.group(1))
    try:
        buf = base64.b64decode(b64, validate=True)
    except Exception:
        return {"valid": False, "error": "Corrupt PDF resume data. Please upload your PDF again."}

    if len(buf) < 64:
        return {"valid": False, "error": "Uploaded PDF resume is empty or unreadable."}
    if len(buf) > MAX_STUDENT_RESUME_BYTES:
        size_mb = round(len(buf) / (1024 * 1024), 1)
        return {
            "valid": False,
            "error": f"Resume PDF is too large ({size_mb} MB, max 15 MB). Please compress your PDF and try again.",
        }
    if not buf.startswith(b"%PDF-"):
        return {
            "valid": False,
            "error": "Invalid file format: file header is not a genuine PDF (%PDF). Only PDF resumes are allowed.",
        }
    # Reject embedded active scripting / launch actions inside uploaded PDF resumes.
    pdf_lower = buf.lower()
    if any(tok in pdf_lower for tok in (b"/javascript", b"/js ", b"/launch", b"/embeddedfile")):
        return {
            "valid": False,
            "error": "Uploaded PDF contains disallowed active scripts or embedded executables.",
        }
    scan = scan_upload_for_malware(buf, "application/pdf")
    if not scan.get("clean"):
        return {"valid": False, "error": scan.get("error") or "Uploaded PDF rejected by security screening."}

    safe_orig = re.sub(r"[^A-Za-z0-9._ -]+", "_", str(original_filename or "student_resume.pdf")).strip()
    if not safe_orig.lower().endswith(".pdf"):
        safe_orig = f"{safe_orig or 'student_resume'}.pdf"
    safe_orig = safe_orig[:120]
    return {"valid": True, "buffer": buf, "mime": "application/pdf", "display_name": safe_orig}


def validate_and_save_student_resume_pdf(
    user_id: int, data_url: str, original_filename: str | None = None
) -> dict[str, Any]:
    checked = validate_student_resume_pdf_data_url(data_url, original_filename)
    if not checked.get("valid"):
        return {"ok": False, "error": checked.get("error")}
    safe_name = f"resume_{uuid.uuid4().hex}.pdf"

    if r2_enabled():
        try:
            status, _, _ = _r2_signed_request(
                "PUT",
                f"student_resumes/{safe_name}",
                body=checked["buffer"],
                content_type="application/pdf",
            )
            if 200 <= status < 300:
                return {
                    "ok": True,
                    "fileName": safe_name,
                    "displayName": checked["display_name"],
                    "storage": "r2",
                }
        except Exception:
            return {"ok": False, "error": "Unable to save student resume PDF to persistent storage."}

    if is_production() and not allow_local_kyc_storage_in_prod():
        return {
            "ok": False,
            "error": "Private Cloudflare R2 storage is not configured on this server. Resume uploads are disabled until storage is connected.",
        }

    resumes_dir = get_student_resumes_dir()
    target = resolve_safe_path(resumes_dir, safe_name)
    if target is None:
        return {"ok": False, "error": "Unable to allocate secure storage path for student resume."}
    target.write_bytes(checked["buffer"])
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return {
        "ok": True,
        "fileName": safe_name,
        "displayName": checked["display_name"],
        "storage": "data_dir",
    }


def read_student_resume_pdf(filename: str | None) -> tuple[bytes, str] | None:
    clean = _is_valid_resume_filename(filename)
    if not clean:
        return None
    if r2_enabled():
        try:
            status, data, _ = _r2_signed_request("GET", f"student_resumes/{clean}")
            if status == 200 and data:
                return data, "application/pdf"
        except Exception:
            pass
    path = resolve_safe_student_resume_path(clean)
    if path and path.exists():
        return path.read_bytes(), "application/pdf"
    return None


def delete_student_resume_pdf(filename: str | None) -> bool:
    clean = _is_valid_resume_filename(filename)
    if not clean:
        return False
    deleted = False
    if r2_enabled():
        try:
            status, _, _ = _r2_signed_request("DELETE", f"student_resumes/{clean}")
            if 200 <= status < 300 or status == 404:
                deleted = True
        except Exception:
            pass
    path = resolve_safe_student_resume_path(clean)
    if path and path.exists():
        try:
            path.unlink()
            deleted = True
        except OSError:
            pass
    return deleted


def validate_aadhaar(raw: str) -> dict[str, Any]:
    cleaned = re.sub(r"[\s-]", "", str(raw or ""))
    if not re.fullmatch(r"[2-9]\d{11}", cleaned):
        return {
            "valid": False,
            "cleaned": cleaned,
            "error": "Aadhaar must be 12 numeric digits and cannot start with 0 or 1.",
        }
    if re.fullmatch(r"(\d)\1{11}", cleaned):
        return {"valid": False, "cleaned": cleaned, "error": "Invalid Aadhaar number pattern."}

    c = 0
    for idx, ch in enumerate(reversed(cleaned)):
        c = VERHOEFF_D[c][VERHOEFF_P[idx % 8][int(ch)]]
    if c != 0:
        return {
            "valid": False,
            "cleaned": cleaned,
            "error": "Aadhaar failed UIDAI Verhoeff checksum validation. Enter your original 12-digit Aadhaar.",
        }
    return {"valid": True, "cleaned": cleaned}


def validate_pan(raw: str) -> dict[str, Any]:
    cleaned = re.sub(r"\s+", "", str(raw or "").strip().upper())
    if not re.fullmatch(r"[A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z]", cleaned):
        return {
            "valid": False,
            "cleaned": cleaned,
            "error": "PAN must match official 10-character Income Tax format (e.g., ABCPE1234F, 4th letter valid entity code).",
        }
    return {
        "valid": True,
        "cleaned": cleaned,
        "entityType": PAN_ENTITY_LABELS.get(cleaned[3], "Taxpayer"),
    }


def validate_driving_license(raw: str) -> dict[str, Any]:
    cleaned = re.sub(r"[\s-]", "", str(raw or "").strip().upper())
    match = re.fullmatch(r"([A-Z]{2})(\d{2})((?:19|20)\d{2})(\d{7})", cleaned)
    if not match:
        return {
            "valid": False,
            "cleaned": cleaned,
            "error": "Driving Licence must match Indian Parivahan/RTO format: State(2) + RTO(2) + Year(4) + Serial(7), e.g., KL0820220012345.",
        }
    state_code = match.group(1)
    issue_year = int(match.group(3))
    current_year = datetime.now(timezone.utc).year
    if state_code not in INDIAN_STATE_RTO_CODES:
        return {
            "valid": False,
            "cleaned": cleaned,
            "error": f'Unrecognized Indian RTO state code "{state_code}" in Driving Licence.',
        }
    if issue_year > current_year or issue_year < 1960:
        return {
            "valid": False,
            "cleaned": cleaned,
            "error": f"Driving Licence issue year ({issue_year}) is out of valid range.",
        }
    return {"valid": True, "cleaned": cleaned, "stateCode": state_code}


def validate_external_kyc_url(raw_url: str) -> str | None:
    """Validate an external KYC provider URL against SSRF risks.

    Enforces HTTPS, forbids embedded credentials, and rejects loopback, private,
    link-local (including cloud metadata 169.254.169.254), multicast, or reserved IPs.
    """
    clean = str(raw_url or "").strip().rstrip("/")
    if not clean:
        return None
    try:
        parsed = urllib.parse.urlparse(clean)
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    host = parsed.hostname.strip().lower().rstrip(".")
    if host in ("localhost", "ip6-localhost") or host.endswith((".localhost", ".local", ".internal")):
        return None

    def _is_disallowed_ip(ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return True
        return bool(
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )

    try:
        # If hostname is a literal IP, validate directly without DNS lookup.
        ipaddress.ip_address(host)
        if _is_disallowed_ip(host):
            return None
    except ValueError:
        try:
            resolved = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        except OSError:
            return None
        if not resolved:
            return None
        for entry in resolved:
            sockaddr = entry[4]
            if sockaddr and _is_disallowed_ip(str(sockaddr[0])):
                return None

    return clean


def _call_external_kyc_provider(doc_type: str, doc_number: str, holder_name: str) -> dict[str, str]:
    api_url = os.environ.get("KYC_API_URL", "").strip().rstrip("/")
    api_key = os.environ.get("KYC_API_KEY", "").strip()
    ref_prefix = "UIDAI" if doc_type == "aadhaar" else ("NSDL" if doc_type == "pan" else "SARATHI")

    if api_url and api_key:
        safe_url = validate_external_kyc_url(api_url)
        if not safe_url:
            return {
                "status": "pending",
                "provider_ref": f"{ref_prefix}-{secrets.token_hex(4).upper()}",
                "message": "External KYC provider URL rejected by security policy (HTTPS public endpoint required). Queued for admin review.",
                "mode": "admin_and_provider_approval",
            }
        try:
            payload = json.dumps(
                {
                    "document_type": doc_type,
                    "document_number": doc_number,
                    "holder_name": holder_name,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{safe_url}/verify",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {api_key}",
                    "X-API-Key": api_key,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            raw_status = str(data.get("status") or data.get("verification_status") or "").lower()
            if raw_status in ("verified", "success", "approved"):
                normalized = "verified"
            elif raw_status in ("rejected", "failed", "invalid"):
                normalized = "rejected"
            else:
                normalized = "pending"
            return {
                "status": normalized,
                "provider_ref": str(
                    data.get("reference_id")
                    or data.get("request_id")
                    or f"{ref_prefix}-{secrets.token_hex(4).upper()}"
                ),
                "message": str(
                    data.get("message")
                    or (
                        f"Verified by live KYC provider ({ref_prefix})."
                        if normalized == "verified"
                        else (
                            "KYC provider rejected document details."
                            if normalized == "rejected"
                            else "Submitted to KYC provider; awaiting approval."
                        )
                    )
                ),
                "mode": "live_kyc_provider",
            }
        except Exception:
            return {
                "status": "pending",
                "provider_ref": f"{ref_prefix}-{secrets.token_hex(4).upper()}",
                "message": "KYC provider request queued (Pending admin / provider approval).",
                "mode": "live_kyc_provider_queued",
            }

    return {
        "status": "pending",
        "provider_ref": f"{ref_prefix}-{secrets.token_hex(4).upper()}",
        "message": f"{doc_type.replace('_', ' ').upper()} format validated ({ref_prefix}); only the masked last 4 characters are stored.",
        "mode": "admin_and_provider_approval",
    }


def submit_kyc_verification(user: Any, body: dict[str, Any]) -> dict[str, Any]:
    raw_aadhaar = str(body.get("aadhaar_number") or "").strip()
    raw_pan = str(body.get("pan_number") or "").strip()
    raw_dl = str(body.get("driving_license") or "").strip()

    chosen_type = str(body.get("doc_type") or "").strip().lower()
    chosen_num = str(body.get("doc_number") or "").strip()
    raw_photo = str(body.get("photo_proof_data_url") or "").strip()
    raw_back_photo = str(body.get("back_photo_proof_data_url") or "").strip()
    raw_business_proof = str(body.get("business_proof_data_url") or "").strip()
    raw_dob = str(body.get("dob") or "").strip()
    raw_biz_reg_type = str(body.get("business_reg_type") or "").strip()[:48]
    raw_biz_reg_num = str(body.get("business_reg_number") or "").strip().upper()[:80]

    parsed_dob: str | None = None
    if raw_dob:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw_dob):
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": "Date of birth must be in YYYY-MM-DD format.",
            }
        try:
            dob_date = datetime.strptime(raw_dob, "%Y-%m-%d").date()
        except ValueError:
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": "Enter a valid date of birth.",
            }
        today = datetime.now(timezone.utc).date()
        age = today.year - dob_date.year - ((today.month, today.day) < (dob_date.month, dob_date.day))
        if age < 18 or age > 100:
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": "You must be at least 18 years old to register and complete KYC on PocketShift.",
            }
        parsed_dob = raw_dob

    if chosen_type:
        if chosen_type not in ("aadhaar", "pan", "driving_license"):
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": "Choose Aadhaar, PAN Card, or Driving Licence from the verification flowchart.",
            }
        if not chosen_num:
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": "Enter the number for your selected government ID document.",
            }
        if not raw_photo and not user.kyc_photo_proof_file:
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": "Upload a clear front-side photo proof of your chosen ID document to complete KYC verification.",
            }
        raw_aadhaar = chosen_num if chosen_type == "aadhaar" else ""
        raw_pan = chosen_num if chosen_type == "pan" else ""
        raw_dl = chosen_num if chosen_type == "driving_license" else ""

    if not raw_aadhaar and not raw_pan and not raw_dl:
        return {
            "ok": False,
            "httpStatus": 422,
            "detail": "Select one official ID (Aadhaar, PAN, or Driving Licence) and enter its number.",
        }

    # 1. Validate ALL ID numbers and checksums BEFORE saving any new file or deleting existing proofs.
    submitted_docs: list[dict[str, Any]] = []
    if raw_aadhaar:
        res = validate_aadhaar(raw_aadhaar)
        if not res["valid"]:
            return {"ok": False, "httpStatus": 422, "detail": res["error"]}
        submitted_docs.append({"key": "aadhaar", "cleaned": res["cleaned"], "masked": mask_aadhaar(res["cleaned"])})
    if raw_pan:
        res = validate_pan(raw_pan)
        if not res["valid"]:
            return {"ok": False, "httpStatus": 422, "detail": res["error"]}
        submitted_docs.append({"key": "pan", "cleaned": res["cleaned"], "masked": mask_pan(res["cleaned"])})
    if raw_dl:
        res = validate_driving_license(raw_dl)
        if not res["valid"]:
            return {"ok": False, "httpStatus": 422, "detail": res["error"]}
        submitted_docs.append(
            {"key": "driving_license", "cleaned": res["cleaned"], "masked": mask_driving_license(res["cleaned"])}
        )

    # 2. Pre-validate ALL uploaded images before persisting anything or removing previous valid proofs.
    if raw_photo:
        front_check = validate_kyc_photo_proof_data_url(raw_photo)
        if not front_check.get("valid"):
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": front_check.get("error") or "Invalid KYC photo proof image.",
            }
    if raw_back_photo:
        back_check = validate_kyc_photo_proof_data_url(raw_back_photo)
        if not back_check.get("valid"):
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": back_check.get("error") or "Invalid back-side ID photo proof image.",
            }
    if raw_business_proof and getattr(user, "role", "") == "shopkeeper":
        biz_check = validate_kyc_photo_proof_data_url(raw_business_proof)
        if not biz_check.get("valid"):
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": biz_check.get("error") or "Invalid business proof image.",
            }

    # 3. Persist all validated uploads first, tracking newly created files so partial failures roll back cleanly.
    newly_saved_files: list[str] = []
    old_files_to_delete: list[str] = []

    saved_proof: dict[str, str] | None = None
    if raw_photo:
        proof_res = validate_and_save_kyc_photo_proof(user.id, raw_photo, prefix="kyc")
        if not proof_res.get("ok"):
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": proof_res.get("error") or "Invalid KYC photo proof image.",
            }
        newly_saved_files.append(proof_res["fileName"])
        if user.kyc_photo_proof_file and user.kyc_photo_proof_file != proof_res["fileName"]:
            old_files_to_delete.append(user.kyc_photo_proof_file)
        saved_proof = {"fileName": proof_res["fileName"], "mime": proof_res["mime"]}

    saved_back_proof: dict[str, str] | None = None
    if raw_back_photo:
        back_res = validate_and_save_kyc_photo_proof(user.id, raw_back_photo, prefix="kycb")
        if not back_res.get("ok"):
            for fn in newly_saved_files:
                delete_kyc_photo_proof(fn)
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": back_res.get("error") or "Invalid back-side ID photo proof image.",
            }
        newly_saved_files.append(back_res["fileName"])
        old_back = getattr(user, "kyc_back_photo_proof_file", None)
        if old_back and old_back != back_res["fileName"]:
            old_files_to_delete.append(old_back)
        saved_back_proof = {"fileName": back_res["fileName"], "mime": back_res["mime"]}

    saved_biz_proof: dict[str, str] | None = None
    if raw_business_proof and getattr(user, "role", "") == "shopkeeper":
        biz_res = validate_and_save_kyc_photo_proof(user.id, raw_business_proof, prefix="biz")
        if not biz_res.get("ok"):
            for fn in newly_saved_files:
                delete_kyc_photo_proof(fn)
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": biz_res.get("error") or "Invalid business proof image.",
            }
        newly_saved_files.append(biz_res["fileName"])
        old_biz = getattr(user, "business_proof_file", None)
        if old_biz and old_biz != biz_res["fileName"]:
            old_files_to_delete.append(old_biz)
        saved_biz_proof = {"fileName": biz_res["fileName"], "mime": biz_res["mime"]}

    # Delete previous files only after every new file has been validated and persisted.
    for old_fn in old_files_to_delete:
        delete_kyc_photo_proof(old_fn)

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    kyc_docs = load_user_kyc_documents(user)
    statuses: list[str] = []
    refs: list[str] = []

    for doc in submitted_docs:
        provider_res = _call_external_kyc_provider(doc["key"], doc["cleaned"], user.name)
        statuses.append(provider_res["status"])
        refs.append(provider_res["provider_ref"])

        record = {
            "status": provider_res["status"],
            "masked_number": doc["masked"],
            "provider_ref": provider_res["provider_ref"],
            "message": provider_res["message"],
            "checked_at": now_iso,
        }

        user.kyc_selected_doc_type = doc["key"]
        user.kyc_masked_number = doc["masked"]
        # Privacy minimization: NEVER store full Aadhaar, PAN, or Driving Licence numbers in the database.
        user.kyc_original_number_enc = None
        user.aadhaar_number = None
        user.pan_number = None
        user.driving_license = None
        kyc_docs[doc["key"]] = record

    all_doc_statuses = [kyc_docs[k]["status"] for k in ("aadhaar", "pan", "driving_license")]
    any_verified = "verified" in all_doc_statuses
    any_pending = "pending" in all_doc_statuses
    any_rejected = "rejected" in statuses

    user.kyc_submitted_at = now_dt
    user.kyc_provider_ref = ", ".join(refs)
    user.kyc_verification_mode = "admin_panel_review"
    user.kyc_review_note = None
    if parsed_dob:
        user.dob = parsed_dob
    if saved_proof:
        user.kyc_photo_proof_file = saved_proof["fileName"]
        user.kyc_photo_proof_mime = saved_proof["mime"]
        user.kyc_photo_proof_uploaded_at = now_dt
    if saved_back_proof:
        user.kyc_back_photo_proof_file = saved_back_proof["fileName"]
        user.kyc_back_photo_proof_mime = saved_back_proof["mime"]
        user.kyc_photo_proof_uploaded_at = now_dt
    if getattr(user, "role", "") == "shopkeeper":
        if raw_biz_reg_type:
            user.business_reg_type = raw_biz_reg_type
        if raw_biz_reg_num:
            user.business_reg_number = raw_biz_reg_num
        if saved_biz_proof:
            user.business_proof_file = saved_biz_proof["fileName"]
            user.business_proof_mime = saved_biz_proof["mime"]

    if any_rejected and not any_pending and not any_verified:
        user.kyc_status = "rejected"
        user.kyc_verified = False
        user.kyc_verified_at = None
        user.kyc_provider_message = "Submitted ID format could not be verified. Please re-submit a valid ID."
        save_user_kyc_documents(user, kyc_docs)
        return {
            "ok": False,
            "httpStatus": 400,
            "detail": "Submitted ID details could not be validated. Please check and re-submit.",
        }

    # STRICT POLICY: Every KYC submission stays PENDING until manually approved in Admin Panel.
    for k in ("aadhaar", "pan", "driving_license"):
        if user.kyc_selected_doc_type == k or kyc_docs[k]["status"] == "verified":
            if kyc_docs[k]["masked_number"] or user.kyc_selected_doc_type == k:
                kyc_docs[k]["status"] = "pending"
                kyc_docs[k]["message"] = (
                    "Masked ID & Photo Proof received. Awaiting manual verification by the PocketShift Admin Team."
                )

    save_user_kyc_documents(user, kyc_docs)
    prior_status = str(getattr(user, "kyc_status", "not_submitted") or "not_submitted")
    is_resubmission = prior_status in ("rejected", "resubmission_requested", "pending", "verified")
    append_user_kyc_history(
        user,
        event="resubmitted" if is_resubmission else "submitted",
        actor=getattr(user, "email", None) or getattr(user, "phone", None) or "user",
        status="pending",
        doc_type=user.kyc_selected_doc_type,
        masked_number=user.kyc_masked_number,
        note=(
            f"Resubmitted {str(user.kyc_selected_doc_type or 'ID').upper()} proof "
            f"(front{' + back' if saved_back_proof else ''}{' + business proof' if saved_biz_proof else ''})."
            if is_resubmission
            else f"Submitted {str(user.kyc_selected_doc_type or 'ID').upper()} proof for verification."
        ),
        at_iso=now_iso,
    )
    user.kyc_status = "pending"
    user.kyc_verified = False
    user.kyc_verified_at = None
    user.kyc_provider_message = (
        "KYC Photo Proof & masked ID submitted. Status is PENDING manual approval from the PocketShift Admin Panel."
    )
    return {
        "ok": True,
        "httpStatus": 200,
        "message": "KYC submitted! Only the last 4 characters are stored. Status is PENDING admin review.",
        "challenge_hint": None,
    }


def apply_admin_kyc_decision(user: Any, decision: str, admin_email: str, note: str = "") -> None:
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    clean_note = str(note or "").strip()[:300]
    kyc_docs = load_user_kyc_documents(user)

    if decision == "approved":
        for k in ("aadhaar", "pan", "driving_license"):
            if kyc_docs[k]["status"] in ("pending", "rejected", "resubmission_requested") or user.kyc_selected_doc_type == k:
                if kyc_docs[k]["masked_number"] or user.kyc_selected_doc_type == k:
                    kyc_docs[k]["status"] = "verified"
                    kyc_docs[k]["message"] = clean_note or "Verified & approved by PocketShift Admin."
                    kyc_docs[k]["checked_at"] = now_iso
        user.kyc_status = "verified"
        user.kyc_verified = True
        user.kyc_verified_at = now_dt
        user.kyc_reviewed_by = admin_email
        user.kyc_review_note = clean_note or "Approved by Admin"
        user.kyc_verification_mode = "admin_verified"
        user.kyc_provider_message = (
            clean_note or "KYC Approved & Verified! Your Verified Shield Badge is now active."
        )
        history_event = "approved"
    elif decision == "resubmission_requested":
        for k in ("aadhaar", "pan", "driving_license"):
            if kyc_docs[k]["status"] in ("pending", "rejected", "verified") or user.kyc_selected_doc_type == k:
                if kyc_docs[k]["masked_number"] or user.kyc_selected_doc_type == k:
                    kyc_docs[k]["status"] = "resubmission_requested"
                    kyc_docs[k]["message"] = clean_note or "Please re-upload clearer ID proof photos for verification."
                    kyc_docs[k]["checked_at"] = now_iso
        user.kyc_status = "resubmission_requested"
        user.kyc_verified = False
        user.kyc_verified_at = None
        user.kyc_reviewed_by = admin_email
        user.kyc_review_note = clean_note or "Clearer ID document photo requested by Admin."
        user.kyc_provider_message = (
            f"Resubmission Requested: {user.kyc_review_note}. Please re-upload clear photos of your ID proof."
        )
        history_event = "resubmission_requested"
    else:
        for k in ("aadhaar", "pan", "driving_license"):
            if kyc_docs[k]["status"] in ("pending", "resubmission_requested") or user.kyc_selected_doc_type == k:
                kyc_docs[k]["status"] = "rejected"
                kyc_docs[k]["message"] = clean_note or "Rejected by admin. Re-submit valid document."
                kyc_docs[k]["checked_at"] = now_iso
        user.kyc_status = "rejected"
        user.kyc_verified = False
        user.kyc_verified_at = None
        user.kyc_reviewed_by = admin_email
        user.kyc_review_note = clean_note or "Document details could not be verified."
        user.kyc_provider_message = f"KYC Rejected: {user.kyc_review_note}. Please re-submit a valid ID."
        history_event = "rejected"

    append_user_kyc_history(
        user,
        event=history_event,
        actor=admin_email,
        status=user.kyc_status,
        doc_type=user.kyc_selected_doc_type,
        masked_number=user.kyc_masked_number,
        note=user.kyc_review_note or "",
        at_iso=now_iso,
    )
    save_user_kyc_documents(user, kyc_docs)


def check_or_confirm_kyc_provider_status(user: Any) -> dict[str, Any]:
    if user.kyc_status == "verified" and user.kyc_verified:
        return {
            "ok": True,
            "httpStatus": 200,
            "message": "Your KYC is VERIFIED by the PocketShift Admin Team! All features are unlocked.",
        }
    if user.kyc_status == "resubmission_requested":
        note = user.kyc_review_note
        return {
            "ok": False,
            "httpStatus": 400,
            "detail": (
                f"Resubmission Requested: {note}. Please upload clearer ID proof photos."
                if note
                else "Admin requested KYC resubmission. Please upload clearer ID proof photos."
            ),
        }
    if user.kyc_status == "rejected":
        note = user.kyc_review_note
        return {
            "ok": False,
            "httpStatus": 400,
            "detail": (
                f"KYC Rejected: {note}. Please re-submit a valid ID & photo proof."
                if note
                else "Your KYC was rejected. Please re-submit a valid ID & photo proof."
            ),
        }
    if user.kyc_status != "pending":
        return {
            "ok": False,
            "httpStatus": 400,
            "detail": "Submit Aadhaar, PAN, or Driving Licence with a photo proof first.",
        }
    return {
        "ok": True,
        "httpStatus": 200,
        "message": "Status is PENDING manual verification by the PocketShift Admin Team. Restricted actions unlock automatically once approved.",
    }
