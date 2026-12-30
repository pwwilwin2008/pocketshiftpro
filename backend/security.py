"""Security helpers: scrypt password hashing, authenticated field encryption, JWT, RFC 6238 TOTP, hashed arrival OTP, rate limiting, handoff codes, and Google/Firebase token verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.config import PROJECT_ROOT, get_data_dir, is_production

_KEY_LOCK = threading.Lock()
_CACHED_SECRET: str | None = None

FORBIDDEN_JSON_KEYS = frozenset({"__proto__", "constructor", "prototype"})


def reset_cached_secret() -> None:
    """Clear cached JWT secret (used in automated tests)."""
    global _CACHED_SECRET
    with _KEY_LOCK:
        _CACHED_SECRET = None


def resolve_server_secret() -> str:
    """Resolve JWT signing key from SECRET_KEY env var. In production, refuse missing/<40-char keys and never use key files."""
    global _CACHED_SECRET
    if _CACHED_SECRET:
        return _CACHED_SECRET
    with _KEY_LOCK:
        if _CACHED_SECRET:
            return _CACHED_SECRET
        env_secret = os.environ.get("SECRET_KEY", "").strip()
        if is_production():
            if len(env_secret) < 40:
                raise RuntimeError("SECRET_KEY must be set and at least 40 characters long in production.")
            _CACHED_SECRET = env_secret
            return _CACHED_SECRET

        if len(env_secret) >= 24:
            _CACHED_SECRET = env_secret
            return _CACHED_SECRET

        key_file = get_data_dir() / ".py_server_key"
        try:
            if key_file.exists():
                existing = key_file.read_text(encoding="utf-8").strip()
                if len(existing) >= 32:
                    _CACHED_SECRET = existing
                    return _CACHED_SECRET
            generated = secrets.token_hex(48)
            key_file.write_text(generated, encoding="utf-8")
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
            _CACHED_SECRET = generated
            return _CACHED_SECRET
        except OSError:
            _CACHED_SECRET = secrets.token_hex(48)
            return _CACHED_SECRET


def _derive_encryption_keys() -> tuple[bytes, bytes]:
    master = hashlib.sha256(resolve_server_secret().encode("utf-8")).digest()
    enc_key = hmac.new(master, b"pocketshift-enc-v2", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"pocketshift-mac-v2", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    total = 0
    while total < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        blocks.append(block)
        total += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_sensitive_value(plain: str) -> str:
    """Authenticated Encrypt-then-MAC (HMAC-SHA256 CTR + HMAC-SHA256 tag) for sensitive secrets at rest."""
    enc_key, mac_key = _derive_encryption_keys()
    nonce = secrets.token_bytes(16)
    plain_bytes = str(plain).encode("utf-8")
    stream = _keystream(enc_key, nonce, len(plain_bytes))
    cipher = bytes(a ^ b for a, b in zip(plain_bytes, stream))
    tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    return f"enc2${nonce.hex()}${tag.hex()}${cipher.hex()}"


def decrypt_sensitive_value(cipher_text: str | None) -> str | None:
    if not cipher_text or not cipher_text.startswith("enc2$"):
        return None
    parts = cipher_text.split("$")
    if len(parts) != 4:
        return None
    try:
        nonce = bytes.fromhex(parts[1])
        tag = bytes.fromhex(parts[2])
        cipher = bytes.fromhex(parts[3])
        enc_key, mac_key = _derive_encryption_keys()
        expected_tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        stream = _keystream(enc_key, nonce, len(cipher))
        plain_bytes = bytes(a ^ b for a, b in zip(cipher, stream))
        return plain_bytes.decode("utf-8")
    except Exception:
        return None


def sanitize_json_payload(value: Any, depth: int = 0) -> Any:
    """Strip prototype-pollution keys (__proto__, constructor, prototype) from incoming JSON."""
    if depth > 10:
        return value
    if isinstance(value, list):
        return [sanitize_json_payload(item, depth + 1) for item in value]
    if isinstance(value, dict):
        return {
            k: sanitize_json_payload(v, depth + 1)
            for k, v in value.items()
            if k not in FORBIDDEN_JSON_KEYS
        }
    return value


def validate_password_strength(password: str, min_len: int = 8) -> tuple[bool, str | None]:
    pwd = str(password or "")
    if len(pwd) < min_len:
        return False, f"Password must be at least {min_len} characters long."
    if len(pwd) > 128:
        return False, "Password cannot exceed 128 characters."
    if not re.search(r"[A-Za-z]", pwd) or not re.search(r"\d", pwd):
        return False, "Password must include at least one letter and one number."
    return True, None


def hash_password(plain: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.scrypt(
        plain.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=64,
    ).hex()
    return f"scrypt${salt}${derived}"


def verify_password(plain: str, stored_hash: str | None) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    _, salt, expected_hex = parts
    if not salt or not expected_hex:
        return False
    try:
        derived = hashlib.scrypt(
            plain.encode("utf-8"),
            salt=salt.encode("utf-8"),
            n=16384,
            r=8,
            p=1,
            dklen=64,
        ).hex()
        return hmac.compare_digest(derived, expected_hex)
    except Exception:
        return False


def timing_safe_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


# --- Hashed Arrival OTP (Salted HMAC-SHA256 + hmac.compare_digest) ---

def hash_arrival_otp(otp: str) -> str:
    clean = str(otp or "").strip()
    salt = secrets.token_hex(16)
    key = hashlib.sha256(f"{resolve_server_secret()}:arrival-otp".encode("utf-8")).digest()
    digest = hmac.new(key, f"{salt}:{clean}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"otp1${salt}${digest}"


def verify_arrival_otp_hash(otp: str, stored_hash: str | None) -> bool:
    clean = str(otp or "").strip()
    if not clean or not stored_hash or not stored_hash.startswith("otp1$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    _, salt, expected_digest = parts
    if not salt or not expected_digest:
        return False
    key = hashlib.sha256(f"{resolve_server_secret()}:arrival-otp".encode("utf-8")).digest()
    candidate = hmac.new(key, f"{salt}:{clean}".encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(candidate, expected_digest)


# --- RFC 6238 TOTP (2FA for Admin Owner, pure Python stdlib) ---

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode_base32_secret(secret: str) -> bytes:
    cleaned = re.sub(r"[\s-]", "", str(secret or "").strip().upper())
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    return base64.b32decode(cleaned + padding, casefold=True)


def generate_totp_code(secret: str, for_time: int | None = None, step_seconds: int = 30, digits: int = 6) -> str:
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step_seconds
    key = _decode_base32_secret(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp_code(
    secret: str | None,
    code: str | None,
    for_time: int | None = None,
    window: int = 1,
    step_seconds: int = 30,
) -> bool:
    if not secret or not code:
        return False
    clean_code = re.sub(r"\s+", "", str(code).strip())
    if not re.fullmatch(r"\d{6}", clean_code):
        return False
    ts = int(time.time()) if for_time is None else int(for_time)
    try:
        for delta in range(-window, window + 1):
            expected = generate_totp_code(secret, for_time=ts + delta * step_seconds, step_seconds=step_seconds)
            if hmac.compare_digest(clean_code, expected):
                return True
    except Exception:
        return False
    return False


def build_totp_uri(secret: str, account_email: str, issuer: str = "PocketShift Admin") -> str:
    label = urllib.parse.quote(f"{issuer}:{account_email}")
    params = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{params}"


def create_jwt_token(
    payload: dict[str, Any],
    expires_hours: int = 24,
    expires_seconds: int | None = None,
) -> str:
    import jwt

    now = datetime.now(timezone.utc)
    delta = (
        timedelta(seconds=expires_seconds)
        if expires_seconds is not None
        else timedelta(hours=expires_hours)
    )
    claims = {
        **payload,
        "iat": int(now.timestamp()),
        "exp": int((now + delta).timestamp()),
    }
    return jwt.encode(claims, resolve_server_secret(), algorithm="HS256")


def decode_jwt_token(token: str) -> dict[str, Any] | None:
    import jwt

    try:
        data = jwt.decode(token, resolve_server_secret(), algorithms=["HS256"])
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def resolve_safe_path(base_dir: Path, *parts: str) -> Path | None:
    """Ensure resolved path stays strictly inside base_dir (blocks path traversal)."""
    if not parts:
        return None
    for part in parts:
        if not part or "/" in part or "\\" in part or ".." in part:
            return None
    base_real = os.path.realpath(str(base_dir))
    target_real = os.path.realpath(os.path.join(base_real, *parts))
    if not target_real.startswith(base_real + os.sep):
        return None
    return Path(target_real)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter for auth, OTP, AI & payment endpoints."""

    def __init__(self, window_seconds: int = 60, max_requests: int = 20) -> None:
        self.window_seconds = window_seconds
        self.max_requests = max_requests
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            recent = [ts for ts in self._buckets.get(key, []) if ts > cutoff]
            if len(recent) >= self.max_requests:
                retry_after = max(1, int(recent[0] + self.window_seconds - now) + 1)
                self._buckets[key] = recent
                return False, retry_after
            recent.append(now)
            self._buckets[key] = recent
            if len(self._buckets) > 5000:
                stale = [k for k, vals in self._buckets.items() if not vals or vals[-1] <= cutoff]
                for k in stale:
                    self._buckets.pop(k, None)
            return True, 0


SUPPORT_SESSION_TTL_SECONDS = 20 * 60
KYC_SIGNED_LINK_TTL_SECONDS = 120


def create_signed_doc_token(
    user_id: int,
    doc_kind: str,
    admin_email: str,
    expires_seconds: int = KYC_SIGNED_LINK_TTL_SECONDS,
    download: bool = False,
) -> str:
    """Create a short-lived HMAC-SHA256 signed token for private KYC document viewing/downloading."""
    clean_kind = str(doc_kind or "").strip().lower()
    if clean_kind not in ("front", "back", "business"):
        raise ValueError("Invalid document kind.")
    ttl = max(30, min(600, int(expires_seconds)))
    payload = {
        "uid": int(user_id),
        "kind": clean_kind,
        "adm": str(admin_email or "").strip().lower()[:160],
        "dl": bool(download),
        "exp": int(time.time()) + ttl,
        "n": secrets.token_hex(6),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    key = hashlib.sha256(f"{resolve_server_secret()}:kyc-doc-link-v1".encode("utf-8")).digest()
    sig = hmac.new(key, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_signed_doc_token(
    token: str | None,
    expected_user_id: int,
    expected_doc_kind: str,
    require_download: bool = False,
) -> dict[str, Any] | None:
    """Verify a short-lived signed KYC document token (expiry, HMAC, user ID, doc kind, download scope)."""
    clean = str(token or "").strip()
    if not clean or "." not in clean:
        return None
    parts = clean.split(".", 1)
    if len(parts) != 2:
        return None
    b64, sig = parts
    if not b64 or not sig or not re.fullmatch(r"[a-f0-9]{64}", sig):
        return None
    try:
        key = hashlib.sha256(f"{resolve_server_secret()}:kyc-doc-link-v1".encode("utf-8")).digest()
        expected_sig = hmac.new(key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padding = "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode((b64 + padding).encode("ascii")).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp") or 0) <= int(time.time()):
            return None
        if int(payload.get("uid") or -1) != int(expected_user_id):
            return None
        if str(payload.get("kind") or "").lower() != str(expected_doc_kind or "").lower():
            return None
        if require_download and not bool(payload.get("dl")):
            return None
        if not str(payload.get("adm") or "").strip():
            return None
        return payload
    except Exception:
        return None


# --- Single-use 60-second Admin Handoff & Support Session Codes ---
_HANDOFF_LOCK = threading.Lock()
_ADMIN_HANDOFF_CODES: dict[str, dict[str, Any]] = {}


def create_admin_handoff_code(
    user_id: int,
    role: str,
    admin_email: str,
    ttl_seconds: int = 60,
    support_session_id: str | None = None,
    read_only: bool = True,
) -> str:
    now = time.time()
    code = secrets.token_hex(24)
    with _HANDOFF_LOCK:
        expired = [k for k, v in _ADMIN_HANDOFF_CODES.items() if v["expires_at"] <= now]
        for k in expired:
            _ADMIN_HANDOFF_CODES.pop(k, None)
        _ADMIN_HANDOFF_CODES[code] = {
            "code": code,
            "user_id": int(user_id),
            "role": role,
            "admin_email": admin_email,
            "support_session_id": support_session_id,
            "read_only": bool(read_only),
            "expires_at": now + ttl_seconds,
        }
    return code


def consume_admin_handoff_code(code: str, expected_role: str | None = None) -> dict[str, Any] | None:
    clean = str(code or "").strip()
    if not clean:
        return None
    with _HANDOFF_LOCK:
        rec = _ADMIN_HANDOFF_CODES.pop(clean, None)
    if not rec:
        return None
    if rec["expires_at"] <= time.time():
        return None
    if expected_role and rec["role"] != expected_role:
        return None
    return rec



def load_firebase_web_api_key() -> str | None:
    env_key = os.environ.get("FIREBASE_WEB_API_KEY", "").strip()
    if env_key:
        return env_key
    cfg_path = PROJECT_ROOT / "firebase-applet-config.json"
    if not cfg_path.exists():
        return None
    try:
        parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
        api_key = str(parsed.get("apiKey") or "").strip()
        return api_key or None
    except Exception:
        return None


def verify_google_id_token_via_rest(id_token: str, expected_client_id: str | None = None) -> dict[str, Any]:
    """Verify a Google Sign-In ID token via Google's tokeninfo endpoint."""
    clean_token = str(id_token or "").strip()
    if not clean_token:
        return {"ok": False, "error": "Missing Google ID token."}
    try:
        url = f"https://oauth2.googleapis.com/tokeninfo?id_token={urllib.parse.quote(clean_token, safe='')}"
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status != 200:
                return {"ok": False, "error": "Google ID token verification failed."}
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if expected_client_id and str(data.get("aud") or "") != expected_client_id:
            return {"ok": False, "error": "Google ID token audience mismatch."}
        email = str(data.get("email") or "").strip().lower()
        email_verified = str(data.get("email_verified") or "").lower() in ("true", "1")
        if not email or not email_verified:
            return {"ok": False, "error": "Google account email is not verified."}
        return {
            "ok": True,
            "sub": str(data.get("sub") or ""),
            "email": email,
            "email_verified": True,
            "name": str(data.get("name") or "").strip() or None,
        }
    except Exception:
        return {"ok": False, "error": "Unable to verify Google Sign-In token."}


def verify_firebase_id_token_via_rest(id_token: str) -> dict[str, Any]:
    """Verify a Firebase ID token against Google Identity Toolkit accounts:lookup."""
    api_key = load_firebase_web_api_key()
    if not api_key:
        return {"ok": False, "error": "Firebase project configuration not available on server."}
    try:
        url = f"https://identitytoolkit.googleapis.com/v1/accounts:lookup?key={urllib.parse.quote(api_key, safe='')}"
        payload = json.dumps({"idToken": id_token}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status != 200:
                return {"ok": False, "error": "Firebase ID token verification failed."}
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        users = data.get("users") or []
        if not users:
            return {"ok": False, "error": "Firebase ID token verification failed."}
        fb_user = users[0]
        return {
            "ok": True,
            "uid": str(fb_user.get("localId") or ""),
            "email": str(fb_user.get("email") or "").strip().lower(),
            "email_verified": bool(fb_user.get("emailVerified")),
            "name": str(fb_user.get("displayName") or "").strip() or None,
        }
    except Exception:
        return {"ok": False, "error": "Unable to verify Firebase Google token right now."}
