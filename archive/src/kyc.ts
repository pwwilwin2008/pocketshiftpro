import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getDataDir } from "./config.ts";
import { encryptSensitiveValue } from "./security.ts";
import {
  maskAadhaar,
  maskDrivingLicense,
  maskPan,
  type KycDocType,
  type KycDocumentRecord,
  type KycOverallStatus,
  type UserRecord,
} from "./store.ts";

export const KYC_PROOFS_DIR = path.join(getDataDir(), "kyc_proofs");
const MAX_KYC_PROOF_BYTES = 1_572_864; // 1.5 MB decoded image cap

export function validateKycPhotoProofDataUrl(dataUrl: string): {
  valid: boolean;
  mime?: string;
  ext?: string;
  buffer?: Buffer;
  error?: string;
} {
  const raw = String(dataUrl || "").trim();
  const match = /^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=\r\n]+)$/.exec(raw);
  if (!match) {
    return {
      valid: false,
      error: "Please upload a valid JPEG, PNG, or WEBP photo proof of your chosen ID card.",
    };
  }
  const subtype = match[1].toLowerCase();
  const b64 = match[2].replace(/\s+/g, "");
  let buf: Buffer;
  try {
    buf = Buffer.from(b64, "base64");
  } catch {
    return { valid: false, error: "Corrupt photo proof image data. Please upload again." };
  }
  if (buf.length < 64) {
    return { valid: false, error: "Uploaded photo proof is empty or unreadable." };
  }
  if (buf.length > MAX_KYC_PROOF_BYTES) {
    return {
      valid: false,
      error: "Photo proof image is too large (max 1.5 MB). Please choose a clearer compressed photo.",
    };
  }

  const isJpeg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isPng = buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  const isWebp =
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP";

  if ((subtype === "jpeg" || subtype === "jpg") && isJpeg) {
    return { valid: true, mime: "image/jpeg", ext: "jpg", buffer: buf };
  }
  if (subtype === "png" && isPng) {
    return { valid: true, mime: "image/png", ext: "png", buffer: buf };
  }
  if (subtype === "webp" && isWebp) {
    return { valid: true, mime: "image/webp", ext: "webp", buffer: buf };
  }
  return {
    valid: false,
    error: "Photo proof file signature does not match JPEG, PNG, or WEBP format.",
  };
}

export function resolveSafeKycProofPath(fileName: string | null | undefined): string | null {
  if (!fileName) return null;
  const clean = path.basename(String(fileName).trim());
  if (!/^kyc_u\d+_\d+_[a-f0-9]{6}\.(jpg|png|webp)$/.test(clean)) return null;
  const resolved = path.resolve(KYC_PROOFS_DIR, clean);
  if (!resolved.startsWith(`${KYC_PROOFS_DIR}${path.sep}`)) return null;
  return resolved;
}

export function validateAndSaveKycPhotoProof(
  userId: number,
  dataUrl: string
): {
  ok: boolean;
  fileName?: string;
  mime?: string;
  error?: string;
} {
  const checked = validateKycPhotoProofDataUrl(dataUrl);
  if (!checked.valid || !checked.buffer || !checked.ext || !checked.mime) {
    return { ok: false, error: checked.error };
  }
  if (!fs.existsSync(KYC_PROOFS_DIR)) {
    fs.mkdirSync(KYC_PROOFS_DIR, { recursive: true, mode: 0o700 });
  }
  const safeName = `kyc_u${userId}_${Date.now()}_${crypto.randomBytes(3).toString("hex")}.${checked.ext}`;
  const targetPath = resolveSafeKycProofPath(safeName);
  if (!targetPath) {
    return { ok: false, error: "Unable to allocate secure storage path for photo proof." };
  }
  fs.writeFileSync(targetPath, checked.buffer, { mode: 0o600 });
  return { ok: true, fileName: safeName, mime: checked.mime };
}

export const STUDENT_RESUMES_DIR = path.join(getDataDir(), "student_resumes");
export const MAX_STUDENT_RESUME_BYTES = 15 * 1024 * 1024;

export function resolveSafeStudentResumePath(fileName: string | null | undefined): string | null {
  if (!fileName) return null;
  const clean = path.basename(String(fileName).trim());
  if (!/^resume_u\d+_\d+_[a-f0-9]{6}\.pdf$/.test(clean)) return null;
  const resolved = path.resolve(STUDENT_RESUMES_DIR, clean);
  if (!resolved.startsWith(`${STUDENT_RESUMES_DIR}${path.sep}`)) return null;
  return resolved;
}

export function validateStudentResumePdfDataUrl(
  dataUrl: string,
  originalFilename?: string | null
): {
  valid: boolean;
  mime?: string;
  buffer?: Buffer;
  displayName?: string;
  error?: string;
} {
  const raw = String(dataUrl || "").trim();
  const match =
    /^data:(?:application\/pdf|application\/octet-stream|application\/x-pdf);base64,([A-Za-z0-9+/=\r\n]+)$/i.exec(
      raw
    );
  if (!match) {
    return {
      valid: false,
      error: "Only PDF resumes (.pdf) are accepted. Please upload a valid PDF file.",
    };
  }
  const b64 = match[1].replace(/\s+/g, "");
  let buf: Buffer;
  try {
    buf = Buffer.from(b64, "base64");
  } catch {
    return { valid: false, error: "Corrupt PDF resume data. Please upload your PDF again." };
  }
  if (buf.length < 64) {
    return { valid: false, error: "Uploaded PDF resume is empty or unreadable." };
  }
  if (buf.length > MAX_STUDENT_RESUME_BYTES) {
    const sizeMb = (buf.length / (1024 * 1024)).toFixed(1);
    return {
      valid: false,
      error: `Resume PDF is too large (${sizeMb} MB, max 15 MB). Please compress your PDF and try again.`,
    };
  }
  if (buf.subarray(0, 5).toString("ascii") !== "%PDF-") {
    return {
      valid: false,
      error: "Invalid file format: file header is not a genuine PDF (%PDF). Only PDF resumes are allowed.",
    };
  }
  let safeOrig = String(originalFilename || "student_resume.pdf")
    .replace(/[^A-Za-z0-9._ -]+/g, "_")
    .trim();
  if (!safeOrig.toLowerCase().endsWith(".pdf")) {
    safeOrig = `${safeOrig || "student_resume"}.pdf`;
  }
  safeOrig = safeOrig.slice(0, 120);
  return { valid: true, buffer: buf, mime: "application/pdf", displayName: safeOrig };
}

export function validateAndSaveStudentResumePdf(
  userId: number,
  dataUrl: string,
  originalFilename?: string | null
): {
  ok: boolean;
  fileName?: string;
  mime?: string;
  displayName?: string;
  error?: string;
} {
  const checked = validateStudentResumePdfDataUrl(dataUrl, originalFilename);
  if (!checked.valid || !checked.buffer || !checked.mime) {
    return { ok: false, error: checked.error };
  }
  if (!fs.existsSync(STUDENT_RESUMES_DIR)) {
    fs.mkdirSync(STUDENT_RESUMES_DIR, { recursive: true, mode: 0o700 });
  }
  const safeName = `resume_u${userId}_${Date.now()}_${crypto.randomBytes(3).toString("hex")}.pdf`;
  const targetPath = resolveSafeStudentResumePath(safeName);
  if (!targetPath) {
    return { ok: false, error: "Unable to allocate secure storage path for PDF resume." };
  }
  fs.writeFileSync(targetPath, checked.buffer, { mode: 0o600 });
  return {
    ok: true,
    fileName: safeName,
    mime: checked.mime,
    displayName: checked.displayName || "student_resume.pdf",
  };
}

export function readStudentResumePdf(
  fileName: string | null | undefined
): { buffer: Buffer; mime: string } | null {
  const targetPath = resolveSafeStudentResumePath(fileName);
  if (!targetPath || !fs.existsSync(targetPath)) return null;
  try {
    return { buffer: fs.readFileSync(targetPath), mime: "application/pdf" };
  } catch {
    return null;
  }
}

export function deleteStudentResumePdf(fileName: string | null | undefined): boolean {
  const targetPath = resolveSafeStudentResumePath(fileName);
  if (!targetPath || !fs.existsSync(targetPath)) return false;
  try {
    fs.unlinkSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

// Real Verhoeff checksum tables for Indian UIDAI Aadhaar validation
const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const INDIAN_STATE_RTO_CODES = new Set([
  "AN", "AP", "AR", "AS", "BR", "CG", "CH", "DD", "DL", "DN",
  "GA", "GJ", "HP", "HR", "JH", "JK", "KA", "KL", "LA", "LD",
  "MH", "ML", "MN", "MP", "MZ", "NL", "OD", "OR", "PB", "PY",
  "RJ", "SK", "TN", "TR", "TS", "UK", "UP", "WB",
]);

const PAN_ENTITY_LABELS: Record<string, string> = {
  P: "Individual",
  C: "Company",
  H: "HUF",
  F: "Partnership Firm",
  A: "AOP",
  T: "Trust",
  B: "BOI",
  L: "Local Authority",
  J: "Artificial Juridical Person",
  G: "Government",
};

export function validateAadhaar(raw: string): { valid: boolean; cleaned: string; error?: string } {
  const cleaned = raw.replace(/[\s-]/g, "");
  if (!/^[2-9]\d{11}$/.test(cleaned)) {
    return {
      valid: false,
      cleaned,
      error: "Aadhaar must be 12 numeric digits and cannot start with 0 or 1.",
    };
  }
  if (/^(\d)\1{11}$/.test(cleaned)) {
    return { valid: false, cleaned, error: "Invalid Aadhaar number pattern." };
  }

  let c = 0;
  const digits = cleaned.split("").reverse().map(Number);
  for (let i = 0; i < digits.length; i++) {
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digits[i]]];
  }
  if (c !== 0) {
    return {
      valid: false,
      cleaned,
      error: "Aadhaar failed UIDAI Verhoeff checksum validation. Enter your original 12-digit Aadhaar.",
    };
  }
  return { valid: true, cleaned };
}

export function validatePan(raw: string): {
  valid: boolean;
  cleaned: string;
  entityType?: string;
  error?: string;
} {
  const cleaned = raw.trim().toUpperCase().replace(/\s+/g, "");
  if (!/^[A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z]$/.test(cleaned)) {
    return {
      valid: false,
      cleaned,
      error:
        "PAN must match official 10-character Income Tax format (e.g., ABCPE1234F, 4th letter valid entity code).",
    };
  }
  return {
    valid: true,
    cleaned,
    entityType: PAN_ENTITY_LABELS[cleaned[3]] || "Taxpayer",
  };
}

export function validateDrivingLicense(raw: string): {
  valid: boolean;
  cleaned: string;
  stateCode?: string;
  error?: string;
} {
  const cleaned = raw.trim().toUpperCase().replace(/[\s-]/g, "");
  const match = /^([A-Z]{2})(\d{2})((?:19|20)\d{2})(\d{7})$/.exec(cleaned);
  if (!match) {
    return {
      valid: false,
      cleaned,
      error:
        "Driving Licence must match Indian Parivahan/RTO format: State(2) + RTO(2) + Year(4) + Serial(7), e.g., KL0820220012345.",
    };
  }
  const stateCode = match[1];
  const issueYear = Number.parseInt(match[3], 10);
  const currentYear = new Date().getFullYear();

  if (!INDIAN_STATE_RTO_CODES.has(stateCode)) {
    return {
      valid: false,
      cleaned,
      error: `Unrecognized Indian RTO state code "${stateCode}" in Driving Licence.`,
    };
  }
  if (issueYear > currentYear || issueYear < 1960) {
    return {
      valid: false,
      cleaned,
      error: `Driving Licence issue year (${issueYear}) is out of valid range.`,
    };
  }
  return { valid: true, cleaned, stateCode };
}

interface ProviderDocResponse {
  status: KycOverallStatus;
  provider_ref: string;
  message: string;
  mode: string;
}

async function callExternalKycProvider(
  docType: KycDocType,
  docNumber: string,
  holderName: string
): Promise<ProviderDocResponse> {
  const apiUrl = (process.env.KYC_API_URL || "").trim().replace(/\/+$/, "");
  const apiKey = (process.env.KYC_API_KEY || "").trim();
  const refPrefix = docType === "aadhaar" ? "UIDAI" : docType === "pan" ? "NSDL" : "SARATHI";

  if (apiUrl && apiKey) {
    try {
      const resp = await fetch(`${apiUrl}/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
          "X-API-Key": apiKey,
        },
        body: JSON.stringify({
          document_type: docType,
          document_number: docNumber,
          holder_name: holderName,
        }),
        signal: AbortSignal.timeout(12000),
      });

      const data = (await resp.json().catch(() => ({}))) as {
        status?: string;
        verification_status?: string;
        reference_id?: string;
        request_id?: string;
        message?: string;
      };

      const rawStatus = String(data.status || data.verification_status || "").toLowerCase();
      let normalized: KycOverallStatus = "pending";
      if (rawStatus === "verified" || rawStatus === "success" || rawStatus === "approved") {
        normalized = "verified";
      } else if (rawStatus === "rejected" || rawStatus === "failed" || rawStatus === "invalid") {
        normalized = "rejected";
      } else {
        normalized = "pending";
      }

      return {
        status: normalized,
        provider_ref:
          data.reference_id ||
          data.request_id ||
          `${refPrefix}-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
        message:
          data.message ||
          (normalized === "verified"
            ? `Verified by live KYC provider (${refPrefix}).`
            : normalized === "rejected"
              ? "KYC provider rejected document details."
              : "Submitted to KYC provider; awaiting approval."),
        mode: "live_kyc_provider",
      };
    } catch {
      return {
        status: "pending",
        provider_ref: `${refPrefix}-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
        message: "KYC provider request queued (Pending admin / provider approval).",
        mode: "live_kyc_provider_queued",
      };
    }
  }

  return {
    status: "pending",
    provider_ref: `${refPrefix}-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    message: `Original ${docType.replace("_", " ").toUpperCase()} number validated (${refPrefix}) and submitted for verification approval.`,
    mode: "admin_and_provider_approval",
  };
}

export async function submitKycVerification(
  user: UserRecord,
  input: {
    doc_type?: string;
    doc_number?: string;
    photo_proof_data_url?: string;
    aadhaar_number?: string;
    pan_number?: string;
    driving_license?: string;
  }
): Promise<{
  ok: boolean;
  httpStatus: number;
  detail?: string;
  message?: string;
  challenge_hint?: string | null;
}> {
  let rawAadhaar = String(input.aadhaar_number || "").trim();
  let rawPan = String(input.pan_number || "").trim();
  let rawDl = String(input.driving_license || "").trim();

  // Interactive tap-to-open flowchart single-document + photo proof submission
  const chosenType = String(input.doc_type || "").trim().toLowerCase();
  const chosenNum = String(input.doc_number || "").trim();
  const rawPhotoProof = String(input.photo_proof_data_url || "").trim();

  if (chosenType) {
    if (chosenType !== "aadhaar" && chosenType !== "pan" && chosenType !== "driving_license") {
      return {
        ok: false,
        httpStatus: 422,
        detail: "Choose Aadhaar, PAN Card, or Driving Licence from the verification flowchart.",
      };
    }
    if (!chosenNum) {
      return {
        ok: false,
        httpStatus: 422,
        detail: "Enter the original number for your selected government ID document.",
      };
    }
    if (!rawPhotoProof && !user.kyc_photo_proof_file) {
      return {
        ok: false,
        httpStatus: 422,
        detail: "Upload a clear photo proof of your chosen ID document to complete KYC verification.",
      };
    }
    rawAadhaar = chosenType === "aadhaar" ? chosenNum : "";
    rawPan = chosenType === "pan" ? chosenNum : "";
    rawDl = chosenType === "driving_license" ? chosenNum : "";
  }

  if (!rawAadhaar && !rawPan && !rawDl) {
    return {
      ok: false,
      httpStatus: 422,
      detail: "Select one official ID (Aadhaar, PAN, or Driving Licence) and enter its original number.",
    };
  }

  let savedProof: { fileName: string; mime: string } | null = null;
  if (rawPhotoProof) {
    const proofRes = validateAndSaveKycPhotoProof(user.id, rawPhotoProof);
    if (!proofRes.ok || !proofRes.fileName || !proofRes.mime) {
      return {
        ok: false,
        httpStatus: 422,
        detail: proofRes.error || "Invalid KYC photo proof image.",
      };
    }
    savedProof = { fileName: proofRes.fileName, mime: proofRes.mime };
  }

  const submittedDocs: Array<{
    key: KycDocType;
    cleaned: string;
    masked: string | null;
  }> = [];

  if (rawAadhaar) {
    const res = validateAadhaar(rawAadhaar);
    if (!res.valid) return { ok: false, httpStatus: 422, detail: res.error };
    submittedDocs.push({
      key: "aadhaar",
      cleaned: res.cleaned,
      masked: maskAadhaar(res.cleaned),
    });
  }

  if (rawPan) {
    const res = validatePan(rawPan);
    if (!res.valid) return { ok: false, httpStatus: 422, detail: res.error };
    submittedDocs.push({
      key: "pan",
      cleaned: res.cleaned,
      masked: maskPan(res.cleaned),
    });
  }

  if (rawDl) {
    const res = validateDrivingLicense(rawDl);
    if (!res.valid) return { ok: false, httpStatus: 422, detail: res.error };
    submittedDocs.push({
      key: "driving_license",
      cleaned: res.cleaned,
      masked: maskDrivingLicense(res.cleaned),
    });
  }

  const nowIso = new Date().toISOString();
  const statuses: KycOverallStatus[] = [];
  const refs: string[] = [];
  let modeUsed = "admin_and_provider_approval";

  for (const doc of submittedDocs) {
    const providerRes = await callExternalKycProvider(doc.key, doc.cleaned, user.name);
    modeUsed = providerRes.mode;
    statuses.push(providerRes.status);
    refs.push(providerRes.provider_ref);

    const record: KycDocumentRecord = {
      status: providerRes.status,
      masked_number: doc.masked,
      provider_ref: providerRes.provider_ref,
      message: providerRes.message,
      checked_at: nowIso,
    };

    user.kyc_selected_doc_type = doc.key;
    user.kyc_original_number_enc = encryptSensitiveValue(doc.cleaned);

    if (doc.key === "aadhaar") {
      user.aadhaar_number = doc.cleaned;
      user.kyc_documents.aadhaar = record;
    } else if (doc.key === "pan") {
      user.pan_number = doc.cleaned;
      user.kyc_documents.pan = record;
    } else {
      user.driving_license = doc.cleaned;
      user.kyc_documents.driving_license = record;
    }
  }

  const allDocStatuses = [
    user.kyc_documents.aadhaar.status,
    user.kyc_documents.pan.status,
    user.kyc_documents.driving_license.status,
  ];

  const anyVerified = allDocStatuses.includes("verified");
  const anyPending = allDocStatuses.includes("pending");
  const anyRejected = statuses.includes("rejected");

  user.kyc_submitted_at = nowIso;
  user.kyc_provider_ref = refs.join(", ");
  user.kyc_verification_mode = "admin_panel_review";
  user.kyc_review_note = null;
  if (savedProof) {
    user.kyc_photo_proof_file = savedProof.fileName;
    user.kyc_photo_proof_mime = savedProof.mime;
    user.kyc_photo_proof_uploaded_at = nowIso;
  }

  if (anyRejected && !anyPending && !anyVerified) {
    user.kyc_status = "rejected";
    user.kyc_verified = false;
    user.kyc_verified_at = null;
    user.kyc_challenge_code = null;
    user.kyc_provider_message = "Submitted ID format could not be verified. Please re-submit a valid ID.";
    return {
      ok: false,
      httpStatus: 400,
      detail: "Submitted ID details could not be validated. Please check and re-submit.",
    };
  }

  // STRICT POLICY: Every KYC submission stays PENDING until manually approved in the separate Admin Panel.
  for (const k of ["aadhaar", "pan", "driving_license"] as KycDocType[]) {
    if (user.kyc_selected_doc_type === k || user.kyc_documents[k].status === "verified") {
      if (user.kyc_documents[k].masked_number || user.kyc_selected_doc_type === k) {
        user.kyc_documents[k].status = "pending";
        user.kyc_documents[k].message =
          "ID & Photo Proof received. Awaiting manual verification by the PocketShift Admin Team.";
      }
    }
  }
  user.kyc_status = "pending";
  user.kyc_verified = false;
  user.kyc_verified_at = null;
  user.kyc_challenge_code = null;
  user.kyc_provider_message =
    "KYC ID & Photo Proof submitted. Status is PENDING manual approval from the PocketShift Admin Panel.";
  return {
    ok: true,
    httpStatus: 200,
    message:
      "KYC ID & Photo Proof submitted successfully! Status is PENDING until approved by the PocketShift Admin Team.",
    challenge_hint: null,
  };
}

export function applyAdminKycDecision(
  user: UserRecord,
  decision: "approved" | "rejected",
  adminEmail: string,
  note?: string
): void {
  const nowIso = new Date().toISOString();
  const keys: KycDocType[] = ["aadhaar", "pan", "driving_license"];
  const cleanNote = String(note || "").trim();

  if (decision === "approved") {
    for (const k of keys) {
      if (
        user.kyc_documents[k].status === "pending" ||
        user.kyc_documents[k].status === "rejected" ||
        user.kyc_selected_doc_type === k
      ) {
        if (user.kyc_documents[k].masked_number || user.kyc_selected_doc_type === k) {
          user.kyc_documents[k].status = "verified";
          user.kyc_documents[k].message = cleanNote || "Verified & approved by PocketShift Admin.";
          user.kyc_documents[k].checked_at = nowIso;
        }
      }
    }
    user.kyc_status = "verified";
    user.kyc_verified = true;
    user.kyc_verified_at = nowIso;
    user.kyc_reviewed_by = adminEmail;
    user.kyc_review_note = cleanNote || "Approved by Owner Admin";
    user.kyc_verification_mode = "admin_verified";
    user.kyc_challenge_code = null;
    user.kyc_provider_message =
      cleanNote || "KYC Approved & Verified! Your Verified Shield Badge is now active.";
  } else {
    for (const k of keys) {
      if (user.kyc_documents[k].status === "pending" || user.kyc_selected_doc_type === k) {
        user.kyc_documents[k].status = "rejected";
        user.kyc_documents[k].message = cleanNote || "Rejected by admin. Re-submit valid document.";
        user.kyc_documents[k].checked_at = nowIso;
      }
    }
    user.kyc_status = "rejected";
    user.kyc_verified = false;
    user.kyc_verified_at = null;
    user.kyc_reviewed_by = adminEmail;
    user.kyc_review_note = cleanNote || "Document details could not be verified.";
    user.kyc_challenge_code = null;
    user.kyc_provider_message = `KYC Rejected: ${user.kyc_review_note}. Please re-submit a valid ID.`;
  }
}

export async function checkOrConfirmKycProviderStatus(
  user: UserRecord,
  _confirmationCode?: string
): Promise<{
  ok: boolean;
  httpStatus: number;
  detail?: string;
  message?: string;
}> {
  if (user.kyc_status === "verified" && user.kyc_verified) {
    return {
      ok: true,
      httpStatus: 200,
      message: "Your KYC is VERIFIED by the PocketShift Admin Team! All features are unlocked.",
    };
  }

  if (user.kyc_status === "rejected") {
    return {
      ok: false,
      httpStatus: 400,
      detail:
        user.kyc_review_note
          ? `KYC Rejected: ${user.kyc_review_note}. Please re-submit a valid ID & photo proof.`
          : "Your KYC was rejected. Please re-submit a valid ID & photo proof.",
    };
  }

  if (user.kyc_status !== "pending") {
    return {
      ok: false,
      httpStatus: 400,
      detail: "Submit Aadhaar, PAN, or Driving Licence with a photo proof first.",
    };
  }

  return {
    ok: true,
    httpStatus: 200,
    message:
      "Status is PENDING manual verification by the PocketShift Admin Team. Restricted actions unlock automatically once approved.",
  };
}

function markPendingDocsVerified(user: UserRecord, mode: string, msg: string): void {
  const nowIso = new Date().toISOString();
  const keys: KycDocType[] = ["aadhaar", "pan", "driving_license"];
  for (const k of keys) {
    if (user.kyc_documents[k].status === "pending") {
      user.kyc_documents[k].status = "verified";
      user.kyc_documents[k].message = msg;
      user.kyc_documents[k].checked_at = nowIso;
    }
  }
  user.kyc_status = "verified";
  user.kyc_verified = true;
  user.kyc_verification_mode = mode;
  user.kyc_verified_at = nowIso;
  user.kyc_challenge_code = null;
  user.kyc_provider_message = msg;
}
