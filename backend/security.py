"""Security helpers: scrypt password hashing, AES-256-GCM authenticated encryption with key rotation & enc2$ migration, JWT with jti/sv, RFC 6238 TOTP, hashed arrival OTP, Redis/SQL-backed rate limiting, persistent DB-backed handoff tokens, PII-redacting log filter, and strict Google/Firebase token verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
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

from backend.config import (
    PROJECT_ROOT,
    _parse_raw_key_material,
    get_data_dir,
    get_firebase_project_id,
    get_google_client_id,
    get_redis_url,
    is_production,
)

_KEY_LOCK = threading.Lock()
_CACHED_SECRET: str | None = None
_CACHED_REDIS_CLIENT: Any = None
_REDIS_INIT_DONE = False

FORBIDDEN_JSON_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_ENC3_AAD = b"pocketshift-enc3-aes256gcm"
_FILE_ENC_MAGIC = b"PSENC3\x00"


def reset_cached_secret() -> None:
    """Clear cached JWT secret and Redis client (used in automated tests)."""
    global _CACHED_SECRET, _CACHED_REDIS_CLIENT, _REDIS_INIT_DONE
    with _KEY_LOCK:
        _CACHED_SECRET = None
        _CACHED_REDIS_CLIENT = None
        _REDIS_INIT_DONE = False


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


# --- Standard Authenticated Encryption (AES-256-GCM) with Safe Key Rotation & Legacy enc2$ Decryption ---

def _key_id(key_bytes: bytes) -> str:
    return hashlib.sha256(key_bytes).hexdigest()[:8]


def _load_encryption_keyring() -> tuple[tuple[str, bytes], dict[str, bytes]]:
    """Return ((primary_kid, primary_key), {kid: key_bytes}) from ENCRYPTION_KEY (+ optional previous keys)."""
    primary_raw = os.environ.get("ENCRYPTION_KEY", "").strip()
    keys_ordered: list[bytes] = []

    if primary_raw:
        parsed = _parse_raw_key_material(primary_raw)
        if parsed is None:
            raise RuntimeError(
                "ENCRYPTION_KEY is invalid. Provide a 32-byte key as 64 hex characters or base64-encoded 32 bytes."
            )
        keys_ordered.append(parsed)
    elif is_production():
        raise RuntimeError("ENCRYPTION_KEY environment variable is required in production.")
    else:
        # Outside production only: derive deterministic dev key from local server secret so dev/tests never lose data.
        dev_key = hashlib.sha256(f"{resolve_server_secret()}:dev-aes256gcm-key".encode("utf-8")).digest()
        keys_ordered.append(dev_key)

    # Optional previous keys for zero-downtime key rotation
    prev_raw = os.environ.get("ENCRYPTION_KEY_PREVIOUS", "").strip()
    ring_raw = os.environ.get("ENCRYPTION_KEYRING", "").strip()
    for candidate_list in (prev_raw, ring_raw):
        if not candidate_list:
            continue
        for item in candidate_list.split(","):
            item_clean = item.strip()
            if not item_clean:
                continue
            parsed_prev = _parse_raw_key_material(item_clean)
            if parsed_prev is None:
                raise RuntimeError("One of ENCRYPTION_KEY_PREVIOUS / ENCRYPTION_KEYRING entries is not a valid 32-byte key.")
            keys_ordered.append(parsed_prev)

    ring: dict[str, bytes] = {}
    for kb in keys_ordered:
        ring[_key_id(kb)] = kb
    primary_key = keys_ordered[0]
    return (_key_id(primary_key), primary_key), ring


def _require_aesgcm_class() -> Any:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "The 'cryptography' package is required for AES-256-GCM authenticated encryption. Install requirements.txt."
        ) from exc


def has_aesgcm_support() -> bool:
    try:
        _require_aesgcm_class()
        return True
    except RuntimeError:
        return False


def encrypt_sensitive_value(plain: str) -> str:
    """Encrypt a sensitive string using AES-256-GCM with a CSPRNG 12-byte nonce and key-ID envelope (enc3$)."""
    AESGCM = _require_aesgcm_class()
    (primary_kid, primary_key), _ = _load_encryption_keyring()
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(primary_key)
    ct_and_tag = aesgcm.encrypt(nonce, str(plain).encode("utf-8"), _ENC3_AAD)
    return f"enc3${primary_kid}${nonce.hex()}${ct_and_tag.hex()}"


def _derive_legacy_enc2_keys() -> tuple[bytes, bytes]:
    master = hashlib.sha256(resolve_server_secret().encode("utf-8")).digest()
    enc_key = hmac.new(master, b"pocketshift-enc-v2", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"pocketshift-mac-v2", hashlib.sha256).digest()
    return enc_key, mac_key


def _legacy_enc2_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    total = 0
    while total < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        blocks.append(block)
        total += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _decrypt_legacy_enc2(cipher_text: str) -> str | None:
    """Read-only backward-compatible decryption for legacy enc2$ values during migration to AES-256-GCM."""
    parts = cipher_text.split("$")
    if len(parts) != 4:
        return None
    try:
        nonce = bytes.fromhex(parts[1])
        tag = bytes.fromhex(parts[2])
        cipher = bytes.fromhex(parts[3])
        enc_key, mac_key = _derive_legacy_enc2_keys()
        expected_tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        stream = _legacy_enc2_keystream(enc_key, nonce, len(cipher))
        return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")
    except Exception:
        return None


def decrypt_sensitive_value(cipher_text: str | None) -> str | None:
    """Decrypt enc3$ (AES-256-GCM with keyring rotation) or legacy enc2$ values without discarding data."""
    if not cipher_text or not isinstance(cipher_text, str):
        return None
    if cipher_text.startswith("enc3$"):
        parts = cipher_text.split("$")
        if len(parts) != 4:
            return None
        _, kid, nonce_hex, ct_hex = parts
        try:
            AESGCM = _require_aesgcm_class()
            _, ring = _load_encryption_keyring()
            key_bytes = ring.get(kid)
            candidates = [key_bytes] if key_bytes else list(ring.values())
            nonce = bytes.fromhex(nonce_hex)
            if len(nonce) != 12:
                return None
            ct_and_tag = bytes.fromhex(ct_hex)
            for kb in candidates:
                try:
                    plain = AESGCM(kb).decrypt(nonce, ct_and_tag, _ENC3_AAD)
                    return plain.decode("utf-8")
                except Exception:
                    continue
            return None
        except Exception:
            return None
    if cipher_text.startswith("enc2$"):
        return _decrypt_legacy_enc2(cipher_text)
    return None


def is_encrypted_envelope(value: str | None) -> bool:
    return bool(value and isinstance(value, str) and (value.startswith("enc3$") or value.startswith("enc2$")))


def needs_encryption_migration(value: str | None) -> bool:
    """True when value is legacy enc2$ or encrypted with a rotated non-primary AES-256-GCM key ID."""
    if not value or not isinstance(value, str):
        return False
    if value.startswith("enc2$"):
        return True
    if value.startswith("enc3$"):
        parts = value.split("$")
        if len(parts) != 4:
            return False
        try:
            (primary_kid, _), _ = _load_encryption_keyring()
            return parts[1] != primary_kid
        except RuntimeError:
            return False
    return False


def reencrypt_legacy_value(cipher_text: str | None) -> str | None:
    """Safely re-encrypt a legacy enc2$ or old-key enc3$ value to the current primary AES-256-GCM key."""
    if not cipher_text or not needs_encryption_migration(cipher_text):
        return None
    plain = decrypt_sensitive_value(cipher_text)
    if plain is None:
        return None
    return encrypt_sensitive_value(plain)


def encrypt_bytes_if_available(data: bytes) -> bytes:
    """Encrypt binary file payloads at rest with AES-256-GCM when cryptography is installed (fails closed in prod)."""
    if not has_aesgcm_support():
        if is_production():
            raise RuntimeError("AES-256-GCM ('cryptography') is required to encrypt stored documents in production.")
        return data
    AESGCM = _require_aesgcm_class()
    (primary_kid, primary_key), _ = _load_encryption_keyring()
    nonce = secrets.token_bytes(12)
    ct = AESGCM(primary_key).encrypt(nonce, data, _ENC3_AAD)
    kid_bytes = primary_kid.encode("ascii")
    return _FILE_ENC_MAGIC + bytes([len(kid_bytes)]) + kid_bytes + nonce + ct


def decrypt_bytes_if_encrypted(data: bytes) -> bytes:
    """Decrypt PSENC3 binary payloads encrypted with AES-256-GCM, transparently returning legacy plaintext bytes."""
    if not data.startswith(_FILE_ENC_MAGIC):
        return data
    try:
        idx = len(_FILE_ENC_MAGIC)
        kid_len = data[idx]
        idx += 1
        kid = data[idx : idx + kid_len].decode("ascii")
        idx += kid_len
        nonce = data[idx : idx + 12]
        ct = data[idx + 12 :]
        AESGCM = _require_aesgcm_class()
        _, ring = _load_encryption_keyring()
        candidates = [ring[kid]] if kid in ring else list(ring.values())
        for kb in candidates:
            try:
                return AESGCM(kb).decrypt(nonce, ct, _ENC3_AAD)
            except Exception:
                continue
        raise RuntimeError("Unable to decrypt stored document with active encryption keyring.")
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError("Corrupt encrypted document envelope.") from exc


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
        "jti": secrets.token_hex(12),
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


# --- Distributed Rate Limiting (Redis primary -> SQL DB fallback -> local memory dev fallback) ---

def get_redis_client() -> Any:
    global _CACHED_REDIS_CLIENT, _REDIS_INIT_DONE
    if _REDIS_INIT_DONE:
        return _CACHED_REDIS_CLIENT
    with _KEY_LOCK:
        if _REDIS_INIT_DONE:
            return _CACHED_REDIS_CLIENT
        _REDIS_INIT_DONE = True
        redis_url = get_redis_url()
        if not redis_url:
            _CACHED_REDIS_CLIENT = None
            return None
        try:
            import redis

            client = redis.Redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
            client.ping()
            _CACHED_REDIS_CLIENT = client
        except Exception:
            _CACHED_REDIS_CLIENT = None
        return _CACHED_REDIS_CLIENT


def check_redis_readiness() -> dict[str, Any]:
    url = get_redis_url()
    if not url:
        return {"configured": False, "connected": False, "mode": "sql_fallback"}
    try:
        import redis

        client = redis.Redis.from_url(url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        ok = bool(client.ping())
        return {"configured": True, "connected": ok, "mode": "redis" if ok else "sql_fallback"}
    except Exception:
        return {"configured": True, "connected": False, "mode": "sql_fallback"}


class SlidingWindowRateLimiter:
    """Multi-instance safe rate limiter: Redis (when REDIS_URL set) -> SQL RateLimitBucket -> in-memory fallback."""

    def __init__(self, window_seconds: int = 60, max_requests: int = 20, namespace: str = "default") -> None:
        self.window_seconds = max(1, int(window_seconds))
        self.max_requests = max(1, int(max_requests))
        self.namespace = re.sub(r"[^a-zA-Z0-9_-]", "", namespace or "default")[:32]
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}
        self._last_sql_cleanup = 0.0

    def _allow_redis(self, namespaced_key: str) -> tuple[bool, int] | None:
        client = get_redis_client()
        if client is None:
            return None
        try:
            now_int = int(time.time())
            bucket_idx = now_int // self.window_seconds
            redis_key = f"ps_rl:{namespaced_key}:{bucket_idx}"
            pipe = client.pipeline()
            pipe.incr(redis_key)
            pipe.expire(redis_key, self.window_seconds + 5)
            count, _ = pipe.execute()
            if int(count) > self.max_requests:
                retry_after = max(1, self.window_seconds - (now_int % self.window_seconds))
                return False, retry_after
            return True, 0
        except Exception:
            return None

    def _allow_sql(self, namespaced_key: str) -> tuple[bool, int] | None:
        try:
            from sqlalchemy import delete
            from backend.database import SessionLocal
            from backend.models import RateLimitBucket
        except Exception:
            return None

        now_int = int(time.time())
        window_start = (now_int // self.window_seconds) * self.window_seconds
        expires_at = window_start + self.window_seconds + 5
        bucket_key = f"{namespaced_key}:{window_start}"[:240]

        try:
            with SessionLocal() as db:
                row = db.get(RateLimitBucket, bucket_key)
                if row is None:
                    db.add(
                        RateLimitBucket(
                            bucket_key=bucket_key,
                            window_start=window_start,
                            request_count=1,
                            expires_at=expires_at,
                        )
                    )
                    db.commit()
                    allowed = True
                    retry_after = 0
                else:
                    row.request_count = int(row.request_count or 0) + 1
                    db.commit()
                    if row.request_count > self.max_requests:
                        allowed = False
                        retry_after = max(1, (window_start + self.window_seconds) - now_int)
                    else:
                        allowed = True
                        retry_after = 0

                if now_int - self._last_sql_cleanup > 300:
                    self._last_sql_cleanup = float(now_int)
                    try:
                        db.execute(delete(RateLimitBucket).where(RateLimitBucket.expires_at < now_int))
                        db.commit()
                    except Exception:
                        db.rollback()
                return allowed, retry_after
        except Exception:
            return None

    def _allow_memory(self, key: str) -> tuple[bool, int]:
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

    def allow(self, key: str) -> tuple[bool, int]:
        hashed_subject = hashlib.sha256(str(key or "anon").encode("utf-8")).hexdigest()[:32]
        namespaced_key = f"{self.namespace}:{hashed_subject}"

        redis_res = self._allow_redis(namespaced_key)
        if redis_res is not None:
            return redis_res

        # Use SQL persistent store whenever DATABASE_URL/SQLAlchemy is active outside pure-memory unit tests
        if os.environ.get("USE_MEMORY_RATE_LIMITER_FOR_TESTS", "").strip() != "1":
            sql_res = self._allow_sql(namespaced_key)
            if sql_res is not None:
                return sql_res

        return self._allow_memory(namespaced_key)


class ProgressiveAuthBackoff:
    """Temporary progressive lockout tracker (max 15 min, never permanent DoS lockout)."""

    def __init__(self, max_free_attempts: int = 5, max_lockout_seconds: int = 900) -> None:
        self.max_free_attempts = max(3, int(max_free_attempts))
        self.max_lockout_seconds = max(60, int(max_lockout_seconds))
        self._lock = threading.Lock()
        self._state: dict[str, tuple[int, float]] = {}

    def check(self, key: str) -> tuple[bool, int]:
        hashed = hashlib.sha256(str(key or "").encode("utf-8")).hexdigest()[:32]
        now = time.time()
        with self._lock:
            entry = self._state.get(hashed)
            if not entry:
                return True, 0
            _, locked_until = entry
            if locked_until > now:
                return False, max(1, int(locked_until - now))
            return True, 0

    def record_failure(self, key: str) -> int:
        hashed = hashlib.sha256(str(key or "").encode("utf-8")).hexdigest()[:32]
        now = time.time()
        with self._lock:
            attempts, _ = self._state.get(hashed, (0, 0.0))
            attempts += 1
            delay = 0
            if attempts >= self.max_free_attempts:
                over = attempts - self.max_free_attempts
                delay = min(self.max_lockout_seconds, 15 * (2**min(over, 6)))
            self._state[hashed] = (attempts, now + delay if delay else 0.0)
            if len(self._state) > 5000:
                self._state = {k: v for k, v in self._state.items() if v[1] > now - 3600}
            return delay

    def clear(self, key: str) -> None:
        hashed = hashlib.sha256(str(key or "").encode("utf-8")).hexdigest()[:32]
        with self._lock:
            self._state.pop(hashed, None)


# --- Short-Lived Signed KYC Document Links ---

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


# --- Persistent DB-Backed Single-Use Admin Handoff Tokens (SHA-256 hashed, replay-proof across workers) ---

def hash_handoff_token(raw_token: str) -> str:
    return hashlib.sha256(str(raw_token or "").strip().encode("utf-8")).hexdigest()


def create_persistent_handoff_token(
    db: Any,
    *,
    user_id: int,
    role: str,
    admin_email: str,
    admin_role: str = "owner",
    ttl_seconds: int = 60,
    support_session_id: str | None = None,
    read_only: bool = True,
    created_ip: str | None = None,
) -> str:
    """Create a cryptographically random handoff token persisted in DB using ONLY its SHA-256 hash."""
    from backend.models import AdminHandoffToken

    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_handoff_token(raw_token)
    now_dt = datetime.now(timezone.utc)
    ttl = max(30, min(180, int(ttl_seconds)))

    row = AdminHandoffToken(
        token_hash=token_hash,
        target_user_id=int(user_id),
        target_role=str(role or "").strip().lower(),
        admin_email=str(admin_email or "").strip().lower()[:160],
        admin_role=str(admin_role or "owner").strip().lower()[:24],
        support_session_id=support_session_id,
        read_only=bool(read_only),
        created_ip=str(created_ip or "")[:80] or None,
        expires_at=now_dt + timedelta(seconds=ttl),
        used_at=None,
    )
    db.add(row)
    db.flush()
    return raw_token


def consume_persistent_handoff_token(
    db: Any,
    raw_token: str,
    expected_role: str | None = None,
) -> dict[str, Any] | None:
    """Atomically claim a single-use persistent handoff token across multiple workers/instances."""
    from sqlalchemy import update
    from backend.models import AdminHandoffToken

    clean = str(raw_token or "").strip()
    if len(clean) < 16:
        return None
    token_hash = hash_handoff_token(clean)
    now_dt = datetime.now(timezone.utc)

    # Atomic conditional UPDATE guarantees exactly one caller can claim the token.
    stmt = (
        update(AdminHandoffToken)
        .where(
            AdminHandoffToken.token_hash == token_hash,
            AdminHandoffToken.used_at.is_(None),
            AdminHandoffToken.expires_at > now_dt,
        )
        .values(used_at=now_dt)
    )
    if expected_role:
        stmt = stmt.where(AdminHandoffToken.target_role == str(expected_role).strip().lower())

    res = db.execute(stmt)
    if not res or int(getattr(res, "rowcount", 0) or 0) != 1:
        db.rollback()
        return None

    row = db.query(AdminHandoffToken).filter(AdminHandoffToken.token_hash == token_hash).first()
    db.commit()
    if not row:
        return None
    return {
        "user_id": int(row.target_user_id),
        "role": row.target_role,
        "admin_email": row.admin_email,
        "admin_role": row.admin_role,
        "support_session_id": row.support_session_id,
        "read_only": bool(row.read_only),
    }


def _decode_jwt_unverified_claims_for_crosscheck(token: str) -> dict[str, Any]:
    """Extract iss/aud/exp claims purely for cross-checking AFTER Google/Firebase REST verification."""
    try:
        parts = str(token or "").split(".")
        if len(parts) != 3:
            return {}
        payload_b64 = parts[1]
        padding = "=" * ((4 - len(payload_b64) % 4) % 4)
        decoded = json.loads(base64.urlsafe_b64decode((payload_b64 + padding).encode("ascii")).decode("utf-8"))
        return decoded if isinstance(decoded, dict) else {}
    except Exception:
        return {}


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


_VALID_GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})


def verify_google_id_token_via_rest(id_token: str, expected_client_id: str | None = None) -> dict[str, Any]:
    """Verify a Google Sign-In ID token via Google's tokeninfo endpoint with strict iss, aud, exp, and email_verified checks."""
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

        iss = str(data.get("iss") or "").strip()
        if iss not in _VALID_GOOGLE_ISSUERS:
            return {"ok": False, "error": "Google ID token issuer is invalid."}

        exp_val = data.get("exp")
        try:
            exp_ts = int(str(exp_val or "0"))
        except ValueError:
            exp_ts = 0
        if exp_ts <= int(time.time()):
            return {"ok": False, "error": "Google ID token has expired."}

        aud_expected = (expected_client_id or get_google_client_id() or "").strip()
        if aud_expected and str(data.get("aud") or "").strip() != aud_expected:
            return {"ok": False, "error": "Google ID token audience mismatch."}
        if not aud_expected and is_production():
            return {"ok": False, "error": "GOOGLE_CLIENT_ID is not configured on the server."}

        sub = str(data.get("sub") or "").strip()
        email = str(data.get("email") or "").strip().lower()
        email_verified = str(data.get("email_verified") or "").lower() in ("true", "1")
        if not sub or not email or not email_verified:
            return {"ok": False, "error": "Google account email is not verified."}
        return {
            "ok": True,
            "sub": sub,
            "email": email,
            "email_verified": True,
            "name": str(data.get("name") or "").strip() or None,
        }
    except Exception:
        return {"ok": False, "error": "Unable to verify Google Sign-In token."}


def verify_firebase_id_token_via_rest(id_token: str) -> dict[str, Any]:
    """Verify a Firebase ID token via Identity Toolkit accounts:lookup with strict iss, aud, exp, and email_verified enforcement."""
    clean_token = str(id_token or "").strip()
    if not clean_token:
        return {"ok": False, "error": "Missing Firebase ID token."}
    api_key = load_firebase_web_api_key()
    if not api_key:
        return {"ok": False, "error": "Firebase project configuration not available on server."}
    try:
        url = f"https://identitytoolkit.googleapis.com/v1/accounts:lookup?key={urllib.parse.quote(api_key, safe='')}"
        payload = json.dumps({"idToken": clean_token}).encode("utf-8")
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

        uid = str(fb_user.get("localId") or "").strip()
        email = str(fb_user.get("email") or "").strip().lower()
        email_verified = bool(fb_user.get("emailVerified") is True)
        if not uid or not email:
            return {"ok": False, "error": "Firebase token missing required identity fields."}
        if not email_verified:
            return {"ok": False, "error": "Your email address must be verified before signing in."}

        # Cross-check JWT iss, aud, and exp against configured Firebase project ID.
        expected_project_id = get_firebase_project_id()
        jwt_claims = _decode_jwt_unverified_claims_for_crosscheck(clean_token)
        if jwt_claims:
            exp_ts = int(jwt_claims.get("exp") or 0)
            if exp_ts <= int(time.time()):
                return {"ok": False, "error": "Firebase ID token has expired."}
            if expected_project_id:
                expected_iss = f"https://securetoken.google.com/{expected_project_id}"
                if str(jwt_claims.get("iss") or "").strip() != expected_iss:
                    return {"ok": False, "error": "Firebase token issuer mismatch."}
                if str(jwt_claims.get("aud") or "").strip() != expected_project_id:
                    return {"ok": False, "error": "Firebase token audience mismatch."}
        elif is_production():
            return {"ok": False, "error": "Invalid Firebase ID token format."}

        return {
            "ok": True,
            "uid": uid,
            "email": email,
            "email_verified": True,
            "name": str(fb_user.get("displayName") or "").strip() or None,
        }
    except Exception:
        return {"ok": False, "error": "Unable to verify Firebase Google token right now."}


# --- PII & Secret Redacting Logging Filter ---

_REDACTION_PATTERNS = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.I), r"\1[REDACTED]"),
    (re.compile(r"((?:password|passcode|id_token|access_token|token|secret|otp|utr_number|api_key|sig|aadhaar)=)[^&\s\"']+", re.I), r"\1[REDACTED]"),
    (re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"), "[REDACTED_ID]"),
    (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "[REDACTED_PAN]"),
    (re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)"), "[REDACTED_PHONE]"),
    (re.compile(r"([a-zA-Z0-9._%+-]{1,2})[a-zA-Z0-9._%+-]*(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})"), r"\1***\2"),
)


def redact_sensitive_text(text: str) -> str:
    result = str(text or "")
    for pat, repl in _REDACTION_PATTERNS:
        result = pat.sub(repl, result)
    return result


class PiiRedactingFilter(logging.Filter):
    """Strip tokens, passwords, OTPs, PAN/Aadhaar patterns, and emails from server logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
            redacted = redact_sensitive_text(msg)
            if redacted != msg:
                record.msg = redacted
                record.args = ()
        except Exception:
            pass
        return True
