"""Security helpers: scrypt password hashing, JWT tokens, rate limiting, and safe path confinement."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.config import get_data_dir

_KEY_LOCK = threading.Lock()
_CACHED_SECRET: str | None = None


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


def create_jwt_token(payload: dict[str, Any], expires_hours: int = 24) -> str:
    import jwt

    now = datetime.now(timezone.utc)
    claims = {
        **payload,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=expires_hours)).timestamp()),
    }
    return jwt.encode(claims, resolve_server_secret(), algorithm="HS256")


def decode_jwt_token(token: str) -> dict[str, Any] | None:
    import jwt

    try:
        data = jwt.decode(token, resolve_server_secret(), algorithms=["HS256"])
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def resolve_safe_path(base_dir: Path, filename: str) -> Path | None:
    """Ensure resolved path stays strictly inside base_dir (blocks path traversal)."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        return None
    base_real = os.path.realpath(str(base_dir))
    target_real = os.path.realpath(os.path.join(base_real, filename))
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
