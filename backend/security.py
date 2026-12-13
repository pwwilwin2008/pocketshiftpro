"""Security helpers: scrypt password hashing, authenticated field encryption, JWT, rate limiting, handoff codes, and Firebase ID token verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.config import PROJECT_ROOT, get_data_dir

_KEY_LOCK = threading.Lock()
_CACHED_SECRET: str | None = None

FORBIDDEN_JSON_KEYS = frozenset({"__proto__", "constructor", "prototype"})


def resolve_server_secret() -> str:
    """Resolve JWT signing key from SECRET_KEY env var or persistent random file (never hardcoded)."""
    global _CACHED_SECRET
    if _CACHED_SECRET:
        return _CACHED_SECRET
    with _KEY_LOCK:
        if _CACHED_SECRET:
            return _CACHED_SECRET
        env_secret = os.environ.get("SECRET_KEY", "").strip()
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
    """Authenticated Encrypt-then-MAC (HMAC-SHA256 CTR + HMAC-SHA256 tag) for sensitive PII at rest."""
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
    """Thread-safe in-memory sliding-window rate limiter for auth & payment endpoints."""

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


# --- Single-use 60-second Admin Handoff Codes (passwordless admin portal entry) ---
_HANDOFF_LOCK = threading.Lock()
_ADMIN_HANDOFF_CODES: dict[str, dict[str, Any]] = {}


def create_admin_handoff_code(user_id: int, role: str, admin_email: str, ttl_seconds: int = 60) -> str:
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
