"""KYC validation, encrypted original document storage, photo proof verification, and Admin-only approval flow.

1:1 port of src/kyc.ts.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import get_data_dir
from backend.security import encrypt_sensitive_value, resolve_safe_path

MAX_KYC_PROOF_BYTES = 1_572_864  # 1.5 MB decoded image cap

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


def mask_aadhaar(aadhaar: str | None) -> str | None:
    if not aadhaar:
        return None
    clean = re.sub(r"\D", "", str(aadhaar))
    if len(clean) != 12:
        return "XXXX-XXXX-XXXX"
    return f"XXXX-XXXX-{clean[-4:]}"


def mask_pan(pan: str | None) -> str | None:
    if not pan:
        return None
    clean = str(pan).strip().upper()
    if len(clean) != 10:
        return "XXXXX****X"
    return f"{clean[:2]}XXXXX{clean[-3:]}"


def mask_driving_license(dl: str | None) -> str | None:
    if not dl:
        return None
    clean = re.sub(r"[\s-]", "", str(dl).strip().upper())
    if len(clean) < 6:
        return "XXXXXX"
    return f"{clean[:4]}******{clean[-4:]}"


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
    is_png = buf[:4] == b"\x89PNG"
    is_webp = len(buf) >= 12 and buf[:4] == b"RIFF" and buf[8:12] == b"WEBP"

    if subtype in ("jpeg", "jpg") and is_jpeg:
        return {"valid": True, "mime": "image/jpeg", "ext": "jpg", "buffer": buf}
    if subtype == "png" and is_png:
        return {"valid": True, "mime": "image/png", "ext": "png", "buffer": buf}
    if subtype == "webp" and is_webp:
        return {"valid": True, "mime": "image/webp", "ext": "webp", "buffer": buf}

    return {
        "valid": False,
        "error": "Photo proof file signature does not match JPEG, PNG, or WEBP format.",
    }


def resolve_safe_kyc_proof_path(filename: str | None) -> Path | None:
    if not filename:
        return None
    clean = os.path.basename(str(filename).strip())
    if not re.fullmatch(r"kyc_u\d+_\d+_[a-f0-9]{6}\.(jpg|png|webp)", clean):
        return None
    return resolve_safe_path(get_kyc_proofs_dir(), clean)


def validate_and_save_kyc_photo_proof(user_id: int, data_url: str) -> dict[str, Any]:
    checked = validate_kyc_photo_proof_data_url(data_url)
    if not checked.get("valid"):
        return {"ok": False, "error": checked.get("error")}
    proofs_dir = get_kyc_proofs_dir()
    safe_name = f"kyc_u{user_id}_{int(time.time() * 1000)}_{secrets.token_hex(3)}.{checked['ext']}"
    target = resolve_safe_path(proofs_dir, safe_name)
    if target is None:
        return {"ok": False, "error": "Unable to allocate secure storage path for photo proof."}
    target.write_bytes(checked["buffer"])
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return {"ok": True, "fileName": safe_name, "mime": checked["mime"]}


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


def _call_external_kyc_provider(doc_type: str, doc_number: str, holder_name: str) -> dict[str, str]:
    api_url = os.environ.get("KYC_API_URL", "").strip().rstrip("/")
    api_key = os.environ.get("KYC_API_KEY", "").strip()
    ref_prefix = "UIDAI" if doc_type == "aadhaar" else ("NSDL" if doc_type == "pan" else "SARATHI")

    if api_url and api_key:
        try:
            payload = json.dumps(
                {
                    "document_type": doc_type,
                    "document_number": doc_number,
                    "holder_name": holder_name,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{api_url}/verify",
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
        "message": f"Original {doc_type.replace('_', ' ').upper()} number validated ({ref_prefix}) and submitted for verification approval.",
        "mode": "admin_and_provider_approval",
    }


def submit_kyc_verification(user: Any, body: dict[str, Any]) -> dict[str, Any]:
    raw_aadhaar = str(body.get("aadhaar_number") or "").strip()
    raw_pan = str(body.get("pan_number") or "").strip()
    raw_dl = str(body.get("driving_license") or "").strip()

    chosen_type = str(body.get("doc_type") or "").strip().lower()
    chosen_num = str(body.get("doc_number") or "").strip()
    raw_photo = str(body.get("photo_proof_data_url") or "").strip()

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
                "detail": "Enter the original number for your selected government ID document.",
            }
        if not raw_photo and not user.kyc_photo_proof_file:
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": "Upload a clear photo proof of your chosen ID document to complete KYC verification.",
            }
        raw_aadhaar = chosen_num if chosen_type == "aadhaar" else ""
        raw_pan = chosen_num if chosen_type == "pan" else ""
        raw_dl = chosen_num if chosen_type == "driving_license" else ""

    if not raw_aadhaar and not raw_pan and not raw_dl:
        return {
            "ok": False,
            "httpStatus": 422,
            "detail": "Select one official ID (Aadhaar, PAN, or Driving Licence) and enter its original number.",
        }

    saved_proof: dict[str, str] | None = None
    if raw_photo:
        proof_res = validate_and_save_kyc_photo_proof(user.id, raw_photo)
        if not proof_res.get("ok"):
            return {
                "ok": False,
                "httpStatus": 422,
                "detail": proof_res.get("error") or "Invalid KYC photo proof image.",
            }
        saved_proof = {"fileName": proof_res["fileName"], "mime": proof_res["mime"]}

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
        user.kyc_original_number_enc = encrypt_sensitive_value(doc["cleaned"])

        if doc["key"] == "aadhaar":
            user.aadhaar_number = doc["cleaned"]
        elif doc["key"] == "pan":
            user.pan_number = doc["cleaned"]
        else:
            user.driving_license = doc["cleaned"]
        kyc_docs[doc["key"]] = record

    all_doc_statuses = [kyc_docs[k]["status"] for k in ("aadhaar", "pan", "driving_license")]
    any_verified = "verified" in all_doc_statuses
    any_pending = "pending" in all_doc_statuses
    any_rejected = "rejected" in statuses

    user.kyc_submitted_at = now_dt
    user.kyc_provider_ref = ", ".join(refs)
    user.kyc_verification_mode = "admin_panel_review"
    user.kyc_review_note = None
    if saved_proof:
        user.kyc_photo_proof_file = saved_proof["fileName"]
        user.kyc_photo_proof_mime = saved_proof["mime"]
        user.kyc_photo_proof_uploaded_at = now_dt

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
                    "ID & Photo Proof received. Awaiting manual verification by the PocketShift Admin Team."
                )

    save_user_kyc_documents(user, kyc_docs)
    user.kyc_status = "pending"
    user.kyc_verified = False
    user.kyc_verified_at = None
    user.kyc_provider_message = (
        "KYC ID & Photo Proof submitted. Status is PENDING manual approval from the PocketShift Admin Panel."
    )
    return {
        "ok": True,
        "httpStatus": 200,
        "message": "KYC ID & Photo Proof submitted successfully! Status is PENDING until approved by the PocketShift Admin Team.",
        "challenge_hint": None,
    }


def apply_admin_kyc_decision(user: Any, decision: str, admin_email: str, note: str = "") -> None:
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    clean_note = str(note or "").strip()
    kyc_docs = load_user_kyc_documents(user)

    if decision == "approved":
        for k in ("aadhaar", "pan", "driving_license"):
            if kyc_docs[k]["status"] in ("pending", "rejected") or user.kyc_selected_doc_type == k:
                if kyc_docs[k]["masked_number"] or user.kyc_selected_doc_type == k:
                    kyc_docs[k]["status"] = "verified"
                    kyc_docs[k]["message"] = clean_note or "Verified & approved by PocketShift Admin."
                    kyc_docs[k]["checked_at"] = now_iso
        user.kyc_status = "verified"
        user.kyc_verified = True
        user.kyc_verified_at = now_dt
        user.kyc_reviewed_by = admin_email
        user.kyc_review_note = clean_note or "Approved by Owner Admin"
        user.kyc_verification_mode = "admin_verified"
        user.kyc_provider_message = (
            clean_note or "KYC Approved & Verified! Your Verified Shield Badge is now active."
        )
    else:
        for k in ("aadhaar", "pan", "driving_license"):
            if kyc_docs[k]["status"] == "pending" or user.kyc_selected_doc_type == k:
                kyc_docs[k]["status"] = "rejected"
                kyc_docs[k]["message"] = clean_note or "Rejected by admin. Re-submit valid document."
                kyc_docs[k]["checked_at"] = now_iso
        user.kyc_status = "rejected"
        user.kyc_verified = False
        user.kyc_verified_at = None
        user.kyc_reviewed_by = admin_email
        user.kyc_review_note = clean_note or "Document details could not be verified."
        user.kyc_provider_message = f"KYC Rejected: {user.kyc_review_note}. Please re-submit a valid ID."

    save_user_kyc_documents(user, kyc_docs)


def check_or_confirm_kyc_provider_status(user: Any) -> dict[str, Any]:
    if user.kyc_status == "verified" and user.kyc_verified:
        return {
            "ok": True,
            "httpStatus": 200,
            "message": "Your KYC is VERIFIED by the PocketShift Admin Team! All features are unlocked.",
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
