import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Router, type Request, type Response } from "express";
import { getDataDir, normalizeAdminPhone } from "../config.ts";
import {
  computeAnnualExpiryIso,
  currentYearMonth,
  escapeCsvCell,
  evaluateSubscription,
  isIsoDateInRange,
} from "../domain.ts";
import { applyAdminKycDecision, resolveSafeKycProofPath } from "../kyc.ts";
import {
  ADMIN_OWNER_EMAIL,
  createAdminSessionToken,
  createRateLimiter,
  decryptSensitiveValue,
  hashPassword,
  requireAdminOwner,
  requirePrimaryOwner,
  resolveAdminRole,
  validatePasswordStrength,
  verifyFirebaseOwnerIdToken,
  verifyPassword,
  type AdminAuthenticatedRequest,
} from "../security.ts";
import {
  buildUpiId,
  createAdminHandoffCode,
  createEmptyKycDocuments,
  ensureStoreHydratedFromDb,
  findUserByEmail,
  findUserByPhone,
  formatDateTime,
  maskAadhaar,
  maskDrivingLicense,
  maskPan,
  recordTransaction,
  saveStoreToDisk,
  serializeUser,
  store,
  type AdminSnapshotArchiveRecord,
  type FreeRegistrationPassRecord,
  type KycDocType,
  type UserRecord,
} from "../store.ts";

const SPREADSHEETS_DIR = path.join(getDataDir(), "master_spreadsheets");
const ARCHIVES_DIR = path.join(SPREADSHEETS_DIR, "archives");

export const adminRouter = Router();

const adminAuthRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  max: 15,
  label: "admin vault authentication",
});

function maskEmailHint(email: string): string {
  const [local, domain] = email.split("@");
  if (!local || !domain) return "owner@***";
  return `${local.slice(0, 2)}***@${domain}`;
}

function maskPhone(phone: string): string {
  const digits = normalizeAdminPhone(phone);
  if (!digits) return "******";
  return `${digits.slice(0, 2)}****${digits.slice(-4)}`;
}

function resolveUserKycSummary(u: UserRecord): {
  docType: KycDocType | null;
  maskedNumber: string | null;
  originalNumber: string | null;
} {
  let docType: KycDocType | null = u.kyc_selected_doc_type || null;
  if (!docType) {
    if (u.aadhaar_number) docType = "aadhaar";
    else if (u.pan_number) docType = "pan";
    else if (u.driving_license) docType = "driving_license";
  }

  let maskedNumber: string | null = null;
  let originalNumber: string | null = decryptSensitiveValue(u.kyc_original_number_enc);
  if (docType === "aadhaar") {
    maskedNumber = maskAadhaar(u.aadhaar_number);
    if (!originalNumber) originalNumber = u.aadhaar_number;
  } else if (docType === "pan") {
    maskedNumber = maskPan(u.pan_number);
    if (!originalNumber) originalNumber = u.pan_number;
  } else if (docType === "driving_license") {
    maskedNumber = maskDrivingLicense(u.driving_license);
    if (!originalNumber) originalNumber = u.driving_license;
  }
  return { docType, maskedNumber, originalNumber };
}

function normalizeDateQueryParam(val: unknown): string | null {
  const s = String(val || "").trim();
  return /^\d{4}-\d{2}-\d{2}$/.test(s) ? s : null;
}

function buildAdminOverviewPayload(dateFilter?: { from?: string | null; to?: string | null }) {
  const fromDate = normalizeDateQueryParam(dateFilter?.from);
  const toDate = normalizeDateQueryParam(dateFilter?.to);

  const usersArr = Array.from(store.users.values())
    .filter((u) => isIsoDateInRange(u.created_at, fromDate, toDate))
    .sort((a, b) => b.id - a.id);
  const txsArr = Array.from(store.transactions.values())
    .filter((t) => isIsoDateInRange(t.created_at, fromDate, toDate))
    .sort((a, b) => b.id - a.id);
  const shiftsArr = Array.from(store.shifts.values())
    .filter((s) => isIsoDateInRange(s.created_at, fromDate, toDate))
    .sort((a, b) => b.id - a.id);
  const reportsArr = Array.from(store.workReports.values())
    .filter((r) => isIsoDateInRange(r.created_at, fromDate, toDate))
    .sort((a, b) => b.id - a.id);

  // Full unfiltered user map for KYC queue so pending submissions created in date range show accurately
  const allUsersMapped = Array.from(store.users.values())
    .sort((a, b) => b.id - a.id)
    .map((u) => {
      const sub = evaluateSubscription(
        u.role,
        u.subscription_started_at,
        u.subscription_expires_at,
        Date.now(),
        u.subscription_plan
      );
      const kycInfo = resolveUserKycSummary(u);
      const hasProof = Boolean(u.kyc_photo_proof_file && resolveSafeKycProofPath(u.kyc_photo_proof_file));
      return {
        id: u.id,
        role: u.role,
        name: u.name,
        business_name: u.business_name,
        phone: u.phone,
        email: u.email,
        location: u.location,
        institution_type: u.institution_type,
        skills: u.skills,
        upi_id: u.upi_id || buildUpiId(u.phone),
        has_password: Boolean(u.password_hash),
        terms_accepted: Boolean(u.terms_accepted),
        terms_accepted_at: u.terms_accepted_at || null,
        autopay_enabled: Boolean(u.autopay_enabled),
        autopay_mandate_id: u.autopay_mandate_id || null,
        autopay_upi_id: u.autopay_upi_id || null,
        autopay_upi_app: u.autopay_upi_app || null,
        autopay_next_charge_at: u.autopay_next_charge_at || null,
        kyc_status: u.kyc_status,
        kyc_verified: Boolean(u.kyc_verified && u.kyc_status === "verified"),
        kyc_selected_doc_type: kycInfo.docType,
        kyc_masked_number: kycInfo.maskedNumber,
        kyc_original_number: kycInfo.originalNumber,
        has_photo_proof: hasProof,
        photo_proof_url: hasProof ? `/api/admin/kyc/${u.id}/proof-image` : null,
        photo_proof_uploaded_at: u.kyc_photo_proof_uploaded_at || null,
        kyc_provider_ref: u.kyc_provider_ref,
        kyc_submitted_at: u.kyc_submitted_at,
        kyc_reviewed_by: u.kyc_reviewed_by || null,
        kyc_review_note: u.kyc_review_note || null,
        subscription_plan: u.subscription_waived_by_admin ? "admin_free_annual" : sub.subscription_plan,
        subscription_status: sub.subscription_status,
        subscription_days_remaining: sub.subscription_days_remaining,
        subscription_waived_by_admin: Boolean(u.subscription_waived_by_admin),
        wallet_balance: Math.round((u.wallet_balance || 0) * 100) / 100,
        upi_outgoing_volume: Math.round((u.upi_outgoing_volume || 0) * 100) / 100,
        upi_outgoing_monthly_volume: Math.round((u.upi_outgoing_monthly_volume || 0) * 100) / 100,
        account_suspended: Boolean(u.account_suspended),
        created_at: formatDateTime(u.created_at),
      };
    });

  const userIdsInRange = new Set(usersArr.map((u) => u.id));
  const users = allUsersMapped.filter((u) => userIdsInRange.has(u.id));

  const kyc_queue = allUsersMapped
    .filter((u) => {
      if (u.kyc_status === "not_submitted" && !u.kyc_selected_doc_type) return false;
      const refDate = u.kyc_submitted_at || u.created_at;
      return isIsoDateInRange(refDate, fromDate, toDate);
    })
    .sort((a, b) => {
      const rank = (s: string) => (s === "pending" ? 0 : s === "rejected" ? 1 : 2);
      const diff = rank(a.kyc_status) - rank(b.kyc_status);
      return diff !== 0 ? diff : b.id - a.id;
    })
    .map((u) => ({
      user_id: u.id,
      user_name: u.name,
      business_name: u.business_name,
      role: u.role,
      phone: u.phone,
      email: u.email,
      doc_type: u.kyc_selected_doc_type || "aadhaar",
      masked_number: u.kyc_masked_number || "N/A",
      original_number: u.kyc_original_number || "N/A",
      has_photo_proof: u.has_photo_proof,
      photo_proof_url: u.photo_proof_url,
      photo_proof_uploaded_at: u.photo_proof_uploaded_at,
      provider_ref: u.kyc_provider_ref,
      status: u.kyc_status,
      submitted_at: u.kyc_submitted_at,
      reviewed_by: u.kyc_reviewed_by,
      review_note: u.kyc_review_note,
    }));

  const money_transfers = txsArr.map((t) => {
    const owner = store.users.get(t.user_id);
    return {
      id: t.id,
      tx_ref: t.tx_ref,
      user_id: t.user_id,
      user_name: owner ? owner.business_name || owner.name : `User #${t.user_id}`,
      role: owner ? owner.role : ("student" as const),
      tx_type: t.tx_type === "credit" ? ("credit" as const) : ("debit" as const),
      title: t.title,
      amount: Math.round((Number(t.amount) || 0) * 100) / 100,
      upi_handle: t.upi_handle,
      utr_number: t.utr_number,
      gateway_order_id: t.gateway_order_id,
      status: t.status,
      created_at: formatDateTime(t.created_at),
    };
  });

  const shifts = shiftsArr.map((s) => {
    const merchant = store.users.get(s.shopkeeper_id);
    const student =
      s.assigned_student_id !== null ? store.users.get(s.assigned_student_id) : undefined;
    const appCount = Array.from(store.applications.values()).filter(
      (a) => a.shift_id === s.id
    ).length;
    return {
      id: s.id,
      shopkeeper_id: s.shopkeeper_id,
      merchant_name: merchant ? merchant.business_name || merchant.name : `Merchant #${s.shopkeeper_id}`,
      title: s.title,
      job_mode: s.job_mode,
      location: s.location,
      shift_date: s.shift_date || "Flexible",
      shift_time: s.shift_time,
      pay_amount: s.pay_amount,
      status: s.status,
      applicant_count: appCount,
      assigned_student_id: s.assigned_student_id,
      assigned_student_name: student ? student.name : null,
      created_at: formatDateTime(s.created_at),
    };
  });

  const work_reports = reportsArr.map((r) => {
    const shift = store.shifts.get(r.shift_id);
    const student = store.users.get(r.student_id);
    const merchant = store.users.get(r.shopkeeper_id);
    return {
      id: r.id,
      shift_id: r.shift_id,
      shift_title: shift ? shift.title : `Shift #${r.shift_id}`,
      student_id: r.student_id,
      student_name: student ? student.name : `Student #${r.student_id}`,
      shopkeeper_id: r.shopkeeper_id,
      merchant_name: merchant ? merchant.business_name || merchant.name : `Merchant #${r.shopkeeper_id}`,
      milestone_title: r.milestone_title,
      progress_percent: r.progress_percent,
      hours_logged: r.hours_logged,
      status: r.status,
      created_at: formatDateTime(r.created_at),
    };
  });

  const free_passes = Array.from(store.freePasses.values())
    .filter((fp) => isIsoDateInRange(fp.created_at, fromDate, toDate))
    .sort((a, b) => b.id - a.id)
    .map((fp) => ({
      id: fp.id,
      code: fp.code,
      role: fp.role,
      target_phone: fp.target_phone,
      target_email: fp.target_email,
      max_uses: fp.max_uses,
      used_count: fp.used_count,
      auto_approve_kyc: false,
      note: fp.note,
      active: fp.active,
      created_by: fp.created_by,
      created_at: formatDateTime(fp.created_at),
      redeemed_by_user_ids: fp.redeemed_by_user_ids,
    }));

  const totalStudents = users.filter((u) => u.role === "student").length;
  const totalMerchants = users.filter((u) => u.role === "shopkeeper").length;
  const pendingKycCount = allUsersMapped.filter((u) => u.kyc_status === "pending").length;
  const verifiedKycCount = allUsersMapped.filter((u) => u.kyc_verified).length;
  const totalMoneyVolume =
    Math.round(money_transfers.reduce((sum, tx) => sum + Number(tx.amount || 0), 0) * 100) / 100;
  const freeAdminPasses = users.filter((u) => u.subscription_waived_by_admin).length;

  let latestSnapshotMeta: { saved_at: string; files: Array<{ heading: string; filename: string; rows: number }> } | null = null;
  try {
    const metaPath = path.join(SPREADSHEETS_DIR, "latest_snapshot.json");
    if (fs.existsSync(metaPath)) {
      latestSnapshotMeta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
    }
  } catch {}

  const team_members = (store.adminConfig.team_members || []).map((m) => ({
    email: m.email,
    phone: m.phone ? maskPhone(m.phone) : "Not Set",
    name: m.name,
    role: m.role,
    has_passcode: Boolean(m.passcode_hash),
    active: m.active,
    added_by: m.added_by,
    added_at: m.added_at,
  }));

  return {
    date_filter: {
      from: fromDate,
      to: toDate,
    },
    summary: {
      total_users: users.length,
      total_students: totalStudents,
      total_merchants: totalMerchants,
      pending_kyc_count: pendingKycCount,
      verified_kyc_count: verifiedKycCount,
      total_shifts: shifts.length,
      total_work_reports: work_reports.length,
      total_transactions: money_transfers.length,
      total_money_volume_inr: totalMoneyVolume,
      free_admin_passes: freeAdminPasses,
      active_free_voucher_passes: free_passes.filter((p) => p.active && p.used_count < p.max_uses).length,
      team_members_count: team_members.filter((m) => m.active).length,
    },
    test_mode: {
      free_registration_test_mode: Boolean(store.adminConfig.free_registration_test_mode),
      free_test_auto_kyc: false,
    },
    latest_spreadsheet_snapshot: latestSnapshotMeta,
    saved_snapshots: store.adminConfig.saved_snapshots || [],
    team_members,
    users,
    kyc_queue,
    money_transfers,
    shifts,
    work_reports,
    free_passes,
  };
}

function resolveConfiguredOwnerPhone(): string {
  const envPhone = normalizeAdminPhone(process.env.ADMIN_OWNER_PHONE || "");
  if (envPhone) return envPhone;
  return normalizeAdminPhone(store.adminConfig.owner_phone || "");
}

function verifyOwnerPasscode(passcode: string): { ok: boolean; notConfigured?: boolean } {
  const envPasscode = (process.env.ADMIN_PASSCODE || "").trim();
  if (envPasscode) {
    const a = Buffer.from(passcode);
    const b = Buffer.from(envPasscode);
    return { ok: a.length === b.length && crypto.timingSafeEqual(a, b) };
  }
  if (store.adminConfig.passcode_hash) {
    return { ok: verifyPassword(passcode, store.adminConfig.passcode_hash) };
  }
  return { ok: false, notConfigured: true };
}

// Public non-sensitive vault readiness status (no secrets leaked)
adminRouter.get("/auth-status", (_req: Request, res: Response) => {
  const envPasscodeSet = Boolean((process.env.ADMIN_PASSCODE || "").trim());
  const claimed = Boolean(store.adminConfig.passcode_hash);
  const ownerPhone = resolveConfiguredOwnerPhone();
  res.json({
    owner_hint: maskEmailHint(ADMIN_OWNER_EMAIL),
    owner_phone_configured: Boolean(ownerPhone),
    owner_phone_hint: ownerPhone ? maskPhone(ownerPhone) : null,
    requires_three_factor: true,
    firebase_google_enabled: true,
    passcode_configured: envPasscodeSet || claimed,
    can_claim_first_run_passcode: !envPasscodeSet && !claimed,
    team_members_count: (store.adminConfig.team_members || []).filter((m) => m.active).length,
  });
});

// 1. Firebase Google Verification (strictly requires verified Admin Email + Admin Phone + Admin Password)
adminRouter.post("/firebase-login", adminAuthRateLimit, async (req: Request, res: Response) => {
  const body = (req.body || {}) as {
    id_token?: string;
    owner_phone?: string;
    passcode?: string;
  };
  const idToken = String(body.id_token || "").trim();
  const phone = normalizeAdminPhone(body.owner_phone || "");
  const passcode = String(body.passcode || "");
  if (!idToken || !phone || !passcode) {
    res.status(403).json({
      detail: "Admin Panel access strictly requires Admin Email, 10-digit Admin Phone Number, and Admin Password.",
    });
    return;
  }

  const verified = await verifyFirebaseOwnerIdToken(idToken);
  if (!verified.ok || !verified.email) {
    res.status(403).json({ detail: verified.error || "Unauthorized admin account." });
    return;
  }

  const email = verified.email.trim().toLowerCase();
  if (email === ADMIN_OWNER_EMAIL) {
    const passCheck = verifyOwnerPasscode(passcode);
    const configuredPhone = resolveConfiguredOwnerPhone();
    if (!passCheck.ok || (configuredPhone && configuredPhone !== phone)) {
      res.status(403).json({ detail: "Invalid Admin Email, Phone Number, or Password." });
      return;
    }
    if (!configuredPhone) {
      store.adminConfig.owner_phone = phone;
      saveStoreToDisk();
    }
    const token = createAdminSessionToken(ADMIN_OWNER_EMAIL, "owner");
    res.json({
      admin_token: token,
      owner_email: ADMIN_OWNER_EMAIL,
      admin_role: "owner",
      auth_mode: "firebase_three_factor_verified",
    });
    return;
  }

  const member = (store.adminConfig.team_members || []).find(
    (m) => m.active && m.email.toLowerCase() === email
  );
  if (
    !member ||
    !member.phone ||
    normalizeAdminPhone(member.phone) !== phone ||
    !member.passcode_hash ||
    !verifyPassword(passcode, member.passcode_hash)
  ) {
    res.status(403).json({ detail: "Invalid Admin Team Email, Phone Number, or Password." });
    return;
  }

  const adminRole = resolveAdminRole(email) || "team";
  const token = createAdminSessionToken(email, adminRole);
  res.json({
    admin_token: token,
    owner_email: email,
    admin_role: adminRole,
    auth_mode: "firebase_three_factor_verified",
  });
});

// 2. Atomic First-Run Owner Vault Setup (Locks Owner Email + Owner Phone + Passcode)
adminRouter.post("/claim-passcode", adminAuthRateLimit, (req: Request, res: Response) => {
  const envPasscode = (process.env.ADMIN_PASSCODE || "").trim();
  if (envPasscode || store.adminConfig.passcode_hash) {
    res.status(409).json({
      detail: "Owner Vault credentials are already configured. Sign in with your Admin Email, Phone Number, and Password.",
    });
    return;
  }

  const body = (req.body || {}) as {
    owner_email?: string;
    owner_phone?: string;
    passcode?: string;
  };
  const email = String(body.owner_email || "").trim().toLowerCase();
  const phone = normalizeAdminPhone(body.owner_phone || "");
  const passcode = String(body.passcode || "");

  if (email !== ADMIN_OWNER_EMAIL) {
    res.status(403).json({ detail: "Admin email does not match the authorized application owner." });
    return;
  }
  if (!phone) {
    res.status(400).json({ detail: "Enter a valid 10-digit Admin Phone Number." });
    return;
  }
  const envPhone = normalizeAdminPhone(process.env.ADMIN_OWNER_PHONE || "");
  if (envPhone && envPhone !== phone) {
    res.status(403).json({ detail: "Admin phone number does not match the configured owner phone." });
    return;
  }
  if (passcode.length < 10 || !/[A-Za-z]/.test(passcode) || !/\d/.test(passcode)) {
    res.status(400).json({
      detail: "Admin Password must be at least 10 characters with letters and numbers.",
    });
    return;
  }

  store.adminConfig.owner_phone = envPhone || phone;
  store.adminConfig.passcode_hash = hashPassword(passcode);
  store.adminConfig.claimed_at = new Date().toISOString();
  saveStoreToDisk();

  const token = createAdminSessionToken(ADMIN_OWNER_EMAIL, "owner");
  res.json({
    admin_token: token,
    owner_email: ADMIN_OWNER_EMAIL,
    admin_role: "owner",
    auth_mode: "owner_three_factor_claimed",
    message: "Admin Email, Phone Number, and Password locked and activated.",
  });
});

// 3. Strict 3-Credential Admin Login (Admin Email + Admin Phone Number + Admin Password)
adminRouter.post("/passcode-login", adminAuthRateLimit, (req: Request, res: Response) => {
  const body = (req.body || {}) as {
    owner_email?: string;
    owner_phone?: string;
    passcode?: string;
  };
  const email = String(body.owner_email || "").trim().toLowerCase();
  const phone = normalizeAdminPhone(body.owner_phone || "");
  const passcode = String(body.passcode || "");

  if (!email || !phone || !passcode) {
    res.status(403).json({
      detail: "Enter your authorized Admin Email, 10-digit Admin Phone Number, and Password.",
    });
    return;
  }

  if (email === ADMIN_OWNER_EMAIL) {
    const passCheck = verifyOwnerPasscode(passcode);
    if (passCheck.notConfigured) {
      res.status(400).json({
        detail: "Admin Vault is not initialized yet. Complete first-run Admin Email, Phone & Password setup.",
      });
      return;
    }
    if (!passCheck.ok) {
      res.status(403).json({ detail: "Invalid Admin Email, Phone Number, or Password." });
      return;
    }

    const configuredPhone = resolveConfiguredOwnerPhone();
    if (configuredPhone) {
      const a = Buffer.from(phone);
      const b = Buffer.from(configuredPhone);
      const phoneMatched = a.length === b.length && crypto.timingSafeEqual(a, b);
      if (!phoneMatched) {
        res.status(403).json({ detail: "Invalid Admin Email, Phone Number, or Password." });
        return;
      }
    } else {
      // One-time secure binding of Owner Admin Phone for vaults initialized prior to 3-factor upgrade
      store.adminConfig.owner_phone = phone;
      saveStoreToDisk();
    }

    const token = createAdminSessionToken(ADMIN_OWNER_EMAIL, "owner");
    res.json({
      admin_token: token,
      owner_email: ADMIN_OWNER_EMAIL,
      admin_role: "owner",
      auth_mode: "owner_three_factor_verified",
      message: configuredPhone
        ? "Admin Panel unlocked."
        : "Admin Phone Number bound and locked for future sign-ins. Welcome!",
    });
    return;
  }

  // Check Owner-authorized Admin Team members (requires Email + Phone + Password)
  const member = (store.adminConfig.team_members || []).find(
    (m) => m.active && m.email.toLowerCase() === email
  );
  if (
    !member ||
    !member.phone ||
    normalizeAdminPhone(member.phone) !== phone ||
    !member.passcode_hash ||
    !verifyPassword(passcode, member.passcode_hash)
  ) {
    res.status(403).json({
      detail: "Access denied. Invalid Admin Email, Phone Number, or Password.",
    });
    return;
  }

  const token = createAdminSessionToken(member.email.toLowerCase(), "team");
  res.json({
    admin_token: token,
    owner_email: member.email.toLowerCase(),
    admin_role: "team",
    auth_mode: "team_three_factor_verified",
  });
});

// 4. Full Master Overview & Live Spreadsheet Data (with optional date range ?from=YYYY-MM-DD&to=YYYY-MM-DD)
adminRouter.get("/overview", requireAdminOwner, async (req: AdminAuthenticatedRequest, res: Response) => {
  await ensureStoreHydratedFromDb({ forceCheckNewer: true });
  const from = typeof req.query.from === "string" ? req.query.from : null;
  const to = typeof req.query.to === "string" ? req.query.to : null;
  const payload = buildAdminOverviewPayload({ from, to });
  res.json({
    admin_email: req.adminEmail || ADMIN_OWNER_EMAIL,
    admin_role: req.adminRole || "owner",
    ...payload,
  });
});

// 4z. Admin Passwordless Entry into Student or Merchant Account by Name or Shop Name
adminRouter.post(
  "/impersonate",
  requireAdminOwner,
  adminAuthRateLimit,
  async (req: AdminAuthenticatedRequest, res: Response) => {
    await ensureStoreHydratedFromDb({ forceCheckNewer: true });
    const body = (req.body || {}) as {
      user_id?: number;
      role?: string;
      query?: string;
    };

    const roleRaw = String(body.role || "any").trim().toLowerCase();
    const roleFilter: "student" | "shopkeeper" | null =
      roleRaw === "student"
        ? "student"
        : roleRaw === "shopkeeper" || roleRaw === "merchant"
          ? "shopkeeper"
          : null;

    let targetUser: UserRecord | undefined;

    if (body.user_id !== undefined && body.user_id !== null && String(body.user_id).trim() !== "") {
      const uid = Number.parseInt(String(body.user_id), 10);
      if (Number.isFinite(uid)) {
        const found = store.users.get(uid);
        if (found && (!roleFilter || found.role === roleFilter)) {
          targetUser = found;
        }
      }
      if (!targetUser) {
        res.status(404).json({ detail: "Requested Student or Merchant account was not found." });
        return;
      }
    } else {
      const query = String(body.query || "").trim();
      if (!query || query.length < 2) {
        res.status(400).json({
          detail: "Enter a Student Name or Merchant Shop Name (at least 2 characters).",
        });
        return;
      }

      const qLower = query.toLowerCase();
      const candidates = Array.from(store.users.values()).filter(
        (u) => !roleFilter || u.role === roleFilter
      );

      // Prefer exact case-insensitive match on Student name or Merchant shop/owner name
      const exactMatches = candidates.filter((u) => {
        const nameLower = String(u.name || "").trim().toLowerCase();
        const bizLower = String(u.business_name || "").trim().toLowerCase();
        return nameLower === qLower || (bizLower && bizLower === qLower);
      });

      const matches =
        exactMatches.length > 0
          ? exactMatches
          : candidates.filter((u) => {
              const nameLower = String(u.name || "").trim().toLowerCase();
              const bizLower = String(u.business_name || "").trim().toLowerCase();
              return nameLower.includes(qLower) || (bizLower && bizLower.includes(qLower));
            });

      if (matches.length === 0) {
        res.status(404).json({
          detail: `No ${
            roleFilter === "shopkeeper"
              ? "Merchant"
              : roleFilter === "student"
                ? "Student"
                : "Student or Merchant"
          } found matching "${query}".`,
        });
        return;
      }

      if (matches.length > 1) {
        res.status(409).json({
          detail: `Found ${matches.length} accounts matching "${query}". Pick the exact account below.`,
          matches: matches.slice(0, 12).map((u) => ({
            id: u.id,
            role: u.role,
            name: u.name,
            business_name: u.business_name,
            phone: u.phone,
            location: u.location,
          })),
        });
        return;
      }

      targetUser = matches[0];
    }

    const handoffCode = createAdminHandoffCode({
      userId: targetUser.id,
      role: targetUser.role,
      adminEmail: req.adminEmail || ADMIN_OWNER_EMAIL,
    });
    const portalPath = targetUser.role === "shopkeeper" ? "/shopkeeper/" : "/student/";
    const displayLabel =
      targetUser.role === "shopkeeper"
        ? targetUser.business_name || targetUser.name
        : targetUser.name;

    res.json({
      message: `Admin access ready for ${
        targetUser.role === "shopkeeper" ? "Merchant" : "Student"
      } "${displayLabel}" (no user password required).`,
      handoff_code: handoffCode,
      portal_url: `${portalPath}?admin_entry=${encodeURIComponent(handoffCode)}`,
      role: targetUser.role,
      user: serializeUser(targetUser),
    });
  }
);

// 4a. Primary Owner Only: Add or Remove Authorized Admin Team Members
adminRouter.post(
  "/team/add",
  requireAdminOwner,
  requirePrimaryOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const body = (req.body || {}) as {
      name?: string;
      email?: string;
      phone?: string;
      passcode?: string;
    };
    const name = String(body.name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const phone = normalizeAdminPhone(body.phone || "");
    const passcode = String(body.passcode || "").trim();

    if (!name || name.length < 2) {
      res.status(400).json({ detail: "Enter the team member's full name." });
      return;
    }
    if (!email || !email.includes("@")) {
      res.status(400).json({ detail: "Enter a valid team member email address." });
      return;
    }
    if (!phone) {
      res.status(400).json({ detail: "Enter a valid 10-digit mobile number for the team member." });
      return;
    }
    if (email === ADMIN_OWNER_EMAIL) {
      res.status(400).json({ detail: "Primary owner already has permanent full access." });
      return;
    }
    if (!passcode) {
      res.status(400).json({ detail: "Set a team password (min 8 chars with letters & numbers)." });
      return;
    }
    const pwdCheck = validatePasswordStrength(passcode);
    if (!pwdCheck.valid) {
      res.status(400).json({ detail: pwdCheck.error });
      return;
    }

    const existingIdx = store.adminConfig.team_members.findIndex(
      (m) => m.email.toLowerCase() === email
    );
    const record = {
      email,
      phone,
      name,
      role: "team" as const,
      passcode_hash: hashPassword(passcode),
      active: true,
      added_by: req.adminEmail || ADMIN_OWNER_EMAIL,
      added_at: new Date().toISOString(),
    };
    if (existingIdx >= 0) {
      store.adminConfig.team_members[existingIdx] = record;
    } else {
      store.adminConfig.team_members.push(record);
    }
    saveStoreToDisk();

    res.json({
      message: `Authorized Admin Team access granted to ${name} (${email} · ${maskPhone(phone)}).`,
      team_members: store.adminConfig.team_members.map((m) => ({
        email: m.email,
        phone: m.phone ? maskPhone(m.phone) : "Not Set",
        name: m.name,
        role: m.role,
        has_passcode: Boolean(m.passcode_hash),
        active: m.active,
        added_by: m.added_by,
        added_at: m.added_at,
      })),
    });
  }
);

adminRouter.delete(
  "/team/:email",
  requireAdminOwner,
  requirePrimaryOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const email = decodeURIComponent(String(req.params.email || "")).trim().toLowerCase();
    const before = store.adminConfig.team_members.length;
    store.adminConfig.team_members = store.adminConfig.team_members.filter(
      (m) => m.email.toLowerCase() !== email
    );
    if (store.adminConfig.team_members.length === before) {
      res.status(404).json({ detail: "Team member not found." });
      return;
    }
    saveStoreToDisk();
    res.json({ message: `Revoked Admin Panel access for ${email}.` });
  }
);

// 4b. Stream Private KYC Photo Proof Image (Strictly Owner Admin Authenticated)
adminRouter.get(
  "/kyc/:userId/proof-image",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const userId = Number.parseInt(String(req.params.userId), 10);
    const user = store.users.get(userId);
    if (!user || !user.kyc_photo_proof_file) {
      res.status(404).json({ detail: "KYC photo proof not found for this user." });
      return;
    }
    const safePath = resolveSafeKycProofPath(user.kyc_photo_proof_file);
    if (!safePath || !fs.existsSync(safePath)) {
      res.status(404).json({ detail: "KYC photo proof file is unavailable." });
      return;
    }
    res.setHeader("Content-Type", user.kyc_photo_proof_mime || "image/jpeg");
    res.setHeader("Cache-Control", "no-store, private");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.sendFile(safePath);
  }
);

// 5. Approve or Reject KYC Verification (Students & Merchants)
adminRouter.post(
  "/kyc/:userId/decision",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const userId = Number.parseInt(String(req.params.userId), 10);
    const user = store.users.get(userId);
    if (!user) {
      res.status(404).json({ detail: "User account not found." });
      return;
    }

    const body = (req.body || {}) as { decision?: string; note?: string };
    const decision = String(body.decision || "").trim().toLowerCase();
    if (decision !== "approved" && decision !== "rejected") {
      res.status(400).json({ detail: "Decision must be 'approved' or 'rejected'." });
      return;
    }

    applyAdminKycDecision(
      user,
      decision,
      req.adminEmail || ADMIN_OWNER_EMAIL,
      String(body.note || "").trim()
    );
    saveStoreToDisk();

    res.json({
      message:
        decision === "approved"
          ? `KYC Approved for ${user.name}! Verified Shield Badge is now active.`
          : `KYC Rejected for ${user.name}. User has been notified to re-submit.`,
      user: serializeUser(user),
    });
  }
);

// 6. Register Student WITHOUT Payment (Admin ₹0 Free 365-Day Override)
adminRouter.post(
  "/students/register-free",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const name = String(body.name || "").trim();
    const phone = String(body.phone || "").trim();
    const emailVal = String(body.email || "").trim().toLowerCase() || null;
    const inst = String(body.institution_type || "").trim();
    const loc = String(body.location || "").trim();
    const skills = String(body.skills || "General").trim() || "General";
    const password = String(body.password || "");
    const autoApproveKyc = Boolean(body.auto_approve_kyc);

    if (!name || phone.length < 8 || !inst || !loc) {
      res.status(400).json({
        detail: "Full name, valid phone number, college/institution, and city/town are required.",
      });
      return;
    }

    const pwdCheck = validatePasswordStrength(password);
    if (!pwdCheck.valid) {
      res.status(400).json({ detail: pwdCheck.error });
      return;
    }

    if (findUserByPhone(phone)) {
      res.status(409).json({ detail: "An account with this mobile number already exists." });
      return;
    }
    if (emailVal && findUserByEmail(emailVal)) {
      res.status(409).json({ detail: "An account with this email address already exists." });
      return;
    }

    const cycle = computeAnnualExpiryIso(null);
    const id = store.nextIds.user++;
    const nowIso = new Date().toISOString();

    const user: UserRecord = {
      id,
      name,
      phone,
      email: emailVal,
      google_sub: null,
      password_hash: hashPassword(password),
      role: "student",
      institution_type: inst,
      skills,
      location: loc,
      preferred_lang: "en",
      upi_id: buildUpiId(phone),
      registration_completed: true,
      registration_fee_paid: true,
      subscription_plan: "admin_free_annual",
      subscription_started_at: cycle.startedAt,
      subscription_expires_at: cycle.expiresAt,
      subscription_waived_by_admin: true,
      terms_accepted: true,
      terms_accepted_at: nowIso,
      autopay_enabled: false,
      autopay_mandate_id: null,
      autopay_upi_id: null,
      autopay_upi_app: null,
      autopay_next_charge_at: null,
      wallet_balance: 0.0,
      pocket_goal: 3000.0,
      upi_outgoing_volume: 0.0,
      upi_outgoing_month: currentYearMonth(),
      upi_outgoing_monthly_volume: 0.0,
      business_name: null,
      aadhaar_number: null,
      pan_number: null,
      driving_license: null,
      kyc_selected_doc_type: null,
      kyc_original_number_enc: null,
      kyc_photo_proof_file: null,
      kyc_photo_proof_mime: null,
      kyc_photo_proof_uploaded_at: null,
      kyc_verified: autoApproveKyc,
      kyc_status: autoApproveKyc ? "verified" : "not_submitted",
      kyc_verification_mode: autoApproveKyc ? "admin_verified" : "not_submitted",
      kyc_provider_ref: autoApproveKyc ? `ADMIN-${id}` : null,
      kyc_provider_message: autoApproveKyc
        ? "Verified directly by Owner Admin during registration."
        : "Submit Aadhaar, PAN, or Driving Licence with photo proof from the KYC flowchart.",
      kyc_submitted_at: autoApproveKyc ? nowIso : null,
      kyc_verified_at: autoApproveKyc ? nowIso : null,
      kyc_reviewed_by: autoApproveKyc ? req.adminEmail || ADMIN_OWNER_EMAIL : null,
      kyc_review_note: autoApproveKyc ? "Pre-verified by Owner Admin" : null,
      kyc_challenge_code: null,
      kyc_documents: createEmptyKycDocuments(),
      account_suspended: false,
      created_at: new Date(),
    };

    store.users.set(id, user);
    recordTransaction(
      id,
      "credit",
      "Admin Free Annual Student Pass (₹0 Payment Waived · 365 Days)",
      0,
      "admin@pocketshift",
      `ADMINFREE${id}`,
      null
    );
    saveStoreToDisk();

    res.json({
      message: `Student "${name}" registered with Free 365-Day Active Membership (₹0 paid)! They can now log in with their phone & password.`,
      user: serializeUser(user),
    });
  }
);

// 7. Grant Free Annual Pass to Any Existing Student or Merchant (Waive ₹100)
adminRouter.post(
  "/users/:userId/grant-free-pass",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const userId = Number.parseInt(String(req.params.userId), 10);
    const user = store.users.get(userId);
    if (!user) {
      res.status(404).json({ detail: "User account not found." });
      return;
    }
    const cycle = computeAnnualExpiryIso(user.subscription_expires_at);
    user.subscription_plan = "admin_free_annual";
    user.subscription_started_at = cycle.startedAt;
    user.subscription_expires_at = cycle.expiresAt;
    user.registration_fee_paid = true;
    user.subscription_waived_by_admin = true;
    const roleLabel = user.role === "shopkeeper" ? "Merchant" : "Student";
    recordTransaction(
      user.id,
      "credit",
      `Admin Free Annual ${roleLabel} Pass Grant (₹0 Waived · +365 Days)`,
      0,
      "admin@pocketshift",
      `ADMINPASS${user.id}`,
      null
    );
    saveStoreToDisk();
    res.json({
      message: `Granted free 365-day annual ${roleLabel.toLowerCase()} pass to ${user.name}.`,
      user: serializeUser(user),
    });
  }
);

// 8. Suspend or Re-activate Any Student or Merchant Account
adminRouter.post(
  "/users/:userId/toggle-status",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const userId = Number.parseInt(String(req.params.userId), 10);
    const user = store.users.get(userId);
    if (!user) {
      res.status(404).json({ detail: "User account not found." });
      return;
    }
    user.account_suspended = !user.account_suspended;
    if (!user.account_suspended) {
      user.permanently_banned = false;
      user.vacancy_suspended_until = null;
      user.suspension_public_notice = null;
    }
    saveStoreToDisk();
    res.json({
      message: user.account_suspended
        ? `Account suspended for ${user.name}.`
        : `Account reactivated for ${user.name}.`,
      user: serializeUser(user),
    });
  }
);

// 8b. Toggle Global Free Registration Test Mode (Controlled strictly from Admin Panel)
adminRouter.post(
  "/free-passes/test-mode",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const body = (req.body || {}) as {
      free_registration_test_mode?: boolean;
    };
    if (typeof body.free_registration_test_mode === "boolean") {
      store.adminConfig.free_registration_test_mode = body.free_registration_test_mode;
    }
    // All KYC approvals must always be completed inside the Admin Panel
    store.adminConfig.free_test_auto_kyc = false;
    saveStoreToDisk();
    res.json({
      message: store.adminConfig.free_registration_test_mode
        ? "Free Registration Test Mode ENABLED — normal Student/Merchant sign-ups now receive a ₹0 365-day pass automatically (KYC still requires Admin Panel approval)."
        : "Free Registration Test Mode DISABLED — standard ₹100/month student checkout restored.",
      test_mode: {
        free_registration_test_mode: store.adminConfig.free_registration_test_mode,
        free_test_auto_kyc: false,
      },
    });
  }
);

// 8c. Create Admin Phone/Email Free Registration Allowlist Rule (No Code Box on Student App)
adminRouter.post(
  "/free-passes/create",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const body = (req.body || {}) as {
      code?: string;
      role?: string;
      target_phone?: string;
      target_email?: string;
      max_uses?: number;
      note?: string;
    };

    const targetPhone = String(body.target_phone || "").trim() || null;
    const targetEmail = String(body.target_email || "").trim().toLowerCase() || null;
    if (!targetPhone && !targetEmail) {
      res.status(400).json({
        detail: "Enter at least a Student/Merchant phone number or email address to allowlist for ₹0 registration.",
      });
      return;
    }

    const rawCode = String(body.code || "")
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9_-]/g, "");
    const code =
      rawCode.length >= 4
        ? rawCode.slice(0, 24)
        : `ALLOW-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

    for (const existing of store.freePasses.values()) {
      if (existing.code.toUpperCase() === code) {
        res.status(409).json({ detail: `Allowlist reference "${code}" already exists. Choose a different label.` });
        return;
      }
    }

    const roleRaw = String(body.role || "student").toLowerCase();
    const role: FreeRegistrationPassRecord["role"] =
      roleRaw === "shopkeeper" || roleRaw === "both" ? roleRaw : "student";
    const maxUses = Math.max(1, Math.min(500, Math.floor(Number(body.max_uses) || 1)));
    const note = String(body.note || "").trim().slice(0, 140);

    const id = store.nextIds.freePass++;
    const record: FreeRegistrationPassRecord = {
      id,
      code,
      role,
      target_phone: targetPhone,
      target_email: targetEmail,
      max_uses: maxUses,
      used_count: 0,
      auto_approve_kyc: false,
      note,
      active: true,
      created_by: req.adminEmail || ADMIN_OWNER_EMAIL,
      created_at: new Date(),
      redeemed_by_user_ids: [],
    };
    store.freePasses.set(id, record);
    saveStoreToDisk();

    res.json({
      message: `Free Registration Allowlist "${code}" saved! When ${targetPhone || targetEmail} registers normally, ₹100 is waived automatically from the server.`,
      pass: {
        ...record,
        created_at: formatDateTime(record.created_at),
      },
    });
  }
);

// 8d. Revoke or Re-enable a Free Registration Pass
adminRouter.post(
  "/free-passes/:passId/revoke",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const passId = Number.parseInt(String(req.params.passId), 10);
    const pass = store.freePasses.get(passId);
    if (!pass) {
      res.status(404).json({ detail: "Free registration pass not found." });
      return;
    }
    pass.active = !pass.active;
    saveStoreToDisk();
    res.json({
      message: pass.active
        ? `Pass "${pass.code}" re-activated.`
        : `Pass "${pass.code}" revoked.`,
      pass,
    });
  }
);

function buildSpreadsheetCsvSection(
  overview: ReturnType<typeof buildAdminOverviewPayload>,
  sheet: string,
  includeHeading: boolean
): { heading: string; lines: string[]; rowCount: number } {
  const lines: string[] = [];
  const pushRow = (cells: unknown[]) => {
    lines.push(cells.map(escapeCsvCell).join(","));
  };

  if (sheet === "users") {
    const heading = "SHEET 1: ALL REGISTERED USERS (STUDENTS & MERCHANTS)";
    if (includeHeading) pushRow([`=== ${heading} ===`]);
    pushRow([
      "User ID",
      "Role",
      "Name",
      "Business Name",
      "Phone",
      "Email",
      "Location",
      "College / Institution",
      "Skills",
      "UPI ID",
      "KYC Doc Type",
      "KYC Masked Ref",
      "KYC Photo Proof",
      "KYC Status",
      "Terms Accepted",
      "Auto-Pay Mandate",
      "Plan",
      "Plan Status",
      "Days Left",
      "Admin Free Pass",
      "Wallet Balance (INR)",
      "Monthly UPI Vol (INR)",
      "Total UPI Vol (INR)",
      "Suspended",
      "Created At (UTC)",
    ]);
    for (const u of overview.users) {
      pushRow([
        u.id,
        u.role,
        u.name,
        u.business_name || "",
        u.phone,
        u.email || "",
        u.location,
        u.institution_type || "",
        u.skills || "",
        u.upi_id,
        u.kyc_selected_doc_type || "",
        u.kyc_masked_number || "",
        u.has_photo_proof ? "UPLOADED" : "NONE",
        u.kyc_status,
        u.terms_accepted_at || (u.terms_accepted ? "YES" : "NO"),
        u.autopay_enabled ? `${u.autopay_mandate_id || "ACTIVE"} (${u.autopay_upi_id || ""})` : "OFF",
        u.subscription_plan,
        u.subscription_status,
        u.subscription_days_remaining,
        u.subscription_waived_by_admin ? "YES" : "NO",
        u.wallet_balance,
        u.upi_outgoing_monthly_volume,
        u.upi_outgoing_volume,
        u.account_suspended ? "YES" : "NO",
        u.created_at,
      ]);
    }
    return { heading, lines, rowCount: overview.users.length };
  }

  if (sheet === "kyc") {
    const heading = "SHEET 2: KYC VERIFICATION SUBMISSIONS & PHOTO PROOFS";
    if (includeHeading) pushRow([`=== ${heading} ===`]);
    pushRow([
      "User ID",
      "Name",
      "Role",
      "Phone",
      "Chosen Document",
      "Original Number",
      "Masked Number",
      "Photo Proof Uploaded",
      "Provider Ref",
      "KYC Status",
      "Reviewed By",
      "Review Note",
      "Submitted At",
    ]);
    for (const k of overview.kyc_queue) {
      pushRow([
        k.user_id,
        k.user_name,
        k.role,
        k.phone,
        k.doc_type,
        k.original_number,
        k.masked_number,
        k.has_photo_proof ? "YES" : "NO",
        k.provider_ref || "",
        k.status,
        k.reviewed_by || "",
        k.review_note || "",
        k.submitted_at || "",
      ]);
    }
    return { heading, lines, rowCount: overview.kyc_queue.length };
  }

  if (sheet === "money") {
    const heading = "SHEET 3: MONEY TRANSFERS, SUBSCRIPTIONS & UPI LEDGER";
    if (includeHeading) pushRow([`=== ${heading} ===`]);
    pushRow([
      "Tx ID",
      "Tx Ref",
      "User ID",
      "User / Business",
      "Role",
      "Type",
      "Description",
      "Amount (INR)",
      "UPI Handle",
      "12-Digit UTR",
      "Gateway Order ID",
      "Status",
      "Timestamp (UTC)",
    ]);
    for (const tx of overview.money_transfers) {
      pushRow([
        tx.id,
        tx.tx_ref,
        tx.user_id,
        tx.user_name,
        tx.role,
        tx.tx_type,
        tx.title,
        tx.amount,
        tx.upi_handle || "",
        tx.utr_number || "",
        tx.gateway_order_id || "",
        tx.status,
        tx.created_at,
      ]);
    }
    return { heading, lines, rowCount: overview.money_transfers.length };
  }

  if (sheet === "shifts") {
    const heading = "SHEET 4: POSTED SHIFTS & VACANCIES";
    if (includeHeading) pushRow([`=== ${heading} ===`]);
    pushRow([
      "Shift ID",
      "Merchant",
      "Title",
      "Mode",
      "Location",
      "Date",
      "Timing",
      "Pay (INR)",
      "Status",
      "Applicants",
      "Assigned Student",
      "Created At (UTC)",
    ]);
    for (const s of overview.shifts) {
      pushRow([
        s.id,
        s.merchant_name,
        s.title,
        s.job_mode,
        s.location,
        s.shift_date,
        s.shift_time,
        s.pay_amount,
        s.status,
        s.applicant_count,
        s.assigned_student_name || "",
        s.created_at,
      ]);
    }
    return { heading, lines, rowCount: overview.shifts.length };
  }

  if (sheet === "reports") {
    const heading = "SHEET 5: WORK PROGRESS REPORTS";
    if (includeHeading) pushRow([`=== ${heading} ===`]);
    pushRow([
      "Report ID",
      "Shift",
      "Student",
      "Merchant",
      "Milestone",
      "Progress %",
      "Hours Logged",
      "Status",
      "Submitted At (UTC)",
    ]);
    for (const r of overview.work_reports) {
      pushRow([
        r.id,
        r.shift_title,
        r.student_name,
        r.merchant_name,
        r.milestone_title,
        r.progress_percent,
        r.hours_logged,
        r.status,
        r.created_at,
      ]);
    }
    return { heading, lines, rowCount: overview.work_reports.length };
  }

  // Sheet 6: Free Registration Passes & Test Overrides
  const heading = "SHEET 6: ADMIN FREE REGISTRATION PASSES & TEST OVERRIDES";
  if (includeHeading) pushRow([`=== ${heading} ===`]);
  pushRow([
    "Pass ID",
    "Code",
    "Allowed Role",
    "Target Phone Allowlist",
    "Target Email Allowlist",
    "Uses",
    "Max Uses",
    "Auto-Approve KYC",
    "Active",
    "Note",
    "Created By",
    "Created At (UTC)",
  ]);
  for (const fp of overview.free_passes) {
    pushRow([
      fp.id,
      fp.code,
      fp.role,
      fp.target_phone || "",
      fp.target_email || "",
      fp.used_count,
      fp.max_uses,
      fp.auto_approve_kyc ? "YES" : "NO",
      fp.active ? "ACTIVE" : "REVOKED",
      fp.note || "",
      fp.created_by,
      fp.created_at,
    ]);
  }
  return { heading, lines, rowCount: overview.free_passes.length };
}

// 9. Save Every Individual Data Spreadsheet Permanently (Latest + Timestamped Downloadable Archive)
adminRouter.post(
  "/spreadsheet/save-snapshot",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const body = (req.body || {}) as { label?: string; from_date?: string; to_date?: string };
    const fromDate = normalizeDateQueryParam(body.from_date);
    const toDate = normalizeDateQueryParam(body.to_date);
    const overview = buildAdminOverviewPayload({ from: fromDate, to: toDate });

    if (!fs.existsSync(SPREADSHEETS_DIR)) {
      fs.mkdirSync(SPREADSHEETS_DIR, { recursive: true });
    }
    if (!fs.existsSync(ARCHIVES_DIR)) {
      fs.mkdirSync(ARCHIVES_DIR, { recursive: true });
    }

    const now = new Date();
    const stampSlug = now.toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const snapshotId = `snap_${stampSlug}_${crypto.randomBytes(2).toString("hex")}`;
    const archiveFolder = path.join(ARCHIVES_DIR, snapshotId);
    fs.mkdirSync(archiveFolder, { recursive: true });

    const specs = [
      { key: "users", filename: "01_all_registered_users.csv" },
      { key: "kyc", filename: "02_kyc_submissions_and_proofs.csv" },
      { key: "money", filename: "03_money_transfers_and_upi_ledger.csv" },
      { key: "shifts", filename: "04_posted_shifts_and_vacancies.csv" },
      { key: "reports", filename: "05_work_progress_reports.csv" },
      { key: "free_passes", filename: "06_free_registration_allowlist.csv" },
    ];

    const savedFiles: Array<{ key: string; heading: string; filename: string; rows: number }> = [];
    const combinedLines: string[] = [];

    if (fromDate || toDate) {
      combinedLines.push(
        escapeCsvCell(`=== DATE RANGE FILTER: ${fromDate || "ALL"} TO ${toDate || "TODAY"} ===`),
        ""
      );
    }

    for (const spec of specs) {
      const built = buildSpreadsheetCsvSection(overview, spec.key, true);
      const fileContent = `\uFEFF${built.lines.join("\r\n")}\r\n`;
      fs.writeFileSync(path.join(SPREADSHEETS_DIR, spec.filename), fileContent, {
        encoding: "utf8",
        mode: 0o600,
      });
      fs.writeFileSync(path.join(archiveFolder, spec.filename), fileContent, {
        encoding: "utf8",
        mode: 0o600,
      });
      savedFiles.push({
        key: spec.key,
        heading: built.heading,
        filename: spec.filename,
        rows: built.rowCount,
      });
      combinedLines.push(...built.lines, "");
    }

    const masterContent = `\uFEFF${combinedLines.join("\r\n")}\r\n`;
    fs.writeFileSync(path.join(SPREADSHEETS_DIR, "00_master_workbook_all_sheets.csv"), masterContent, {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.writeFileSync(path.join(archiveFolder, "00_master_workbook_all_sheets.csv"), masterContent, {
      encoding: "utf8",
      mode: 0o600,
    });

    const savedAt = now.toISOString();
    const label =
      String(body.label || "").trim().slice(0, 80) ||
      (fromDate || toDate
        ? `Archive (${fromDate || "Start"} to ${toDate || "Today"})`
        : `Full Vault Archive (${savedAt.slice(0, 10)})`);

    const archiveRecord: AdminSnapshotArchiveRecord = {
      id: snapshotId,
      label,
      from_date: fromDate,
      to_date: toDate,
      saved_by: req.adminEmail || ADMIN_OWNER_EMAIL,
      saved_at: savedAt,
      total_rows: savedFiles.reduce((acc, f) => acc + f.rows, 0),
      files: savedFiles,
    };

    store.adminConfig.saved_snapshots = [
      archiveRecord,
      ...(store.adminConfig.saved_snapshots || []),
    ].slice(0, 100);
    saveStoreToDisk();

    const meta = { saved_at: savedAt, snapshot_id: snapshotId, from_date: fromDate, to_date: toDate, files: savedFiles };
    fs.writeFileSync(
      path.join(SPREADSHEETS_DIR, "latest_snapshot.json"),
      JSON.stringify(meta, null, 2),
      { encoding: "utf8", mode: 0o600 }
    );

    res.json({
      message: `Saved permanent archive "${label}" (${archiveRecord.total_rows} total rows across 6 sheets). You can re-download it anytime.`,
      snapshot: archiveRecord,
      saved_at: savedAt,
      files: savedFiles,
    });
  }
);

// 9b. Download Any Permanently Saved Snapshot Archive Anytime
adminRouter.get(
  "/spreadsheet/snapshots/:snapshotId/download",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const snapshotId = String(req.params.snapshotId || "").trim();
    if (!/^snap_[a-zA-Z0-9_-]+$/.test(snapshotId)) {
      res.status(400).json({ detail: "Invalid archive snapshot ID." });
      return;
    }
    const sheet = String(req.query.sheet || "all").toLowerCase();
    const fileMap: Record<string, string> = {
      all: "00_master_workbook_all_sheets.csv",
      users: "01_all_registered_users.csv",
      kyc: "02_kyc_submissions_and_proofs.csv",
      money: "03_money_transfers_and_upi_ledger.csv",
      shifts: "04_posted_shifts_and_vacancies.csv",
      reports: "05_work_progress_reports.csv",
      free_passes: "06_free_registration_allowlist.csv",
    };
    const filename = fileMap[sheet];
    if (!filename) {
      res.status(400).json({ detail: "Invalid spreadsheet name requested." });
      return;
    }
    const resolved = path.resolve(ARCHIVES_DIR, snapshotId, filename);
    if (!resolved.startsWith(ARCHIVES_DIR) || !fs.existsSync(resolved)) {
      res.status(404).json({ detail: "Saved snapshot file not found on archive storage." });
      return;
    }
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="pocketshift_${snapshotId}_${filename}"`
    );
    res.sendFile(resolved);
  }
);

// 10. Export Live Master Spreadsheet as CSV (supports optional ?from=YYYY-MM-DD&to=YYYY-MM-DD)
adminRouter.get(
  "/spreadsheet/export",
  requireAdminOwner,
  (req: AdminAuthenticatedRequest, res: Response) => {
    const sheet = String(req.query.sheet || "all").toLowerCase();
    const from = typeof req.query.from === "string" ? req.query.from : null;
    const to = typeof req.query.to === "string" ? req.query.to : null;
    const overview = buildAdminOverviewPayload({ from, to });
    const lines: string[] = [];

    if (overview.date_filter.from || overview.date_filter.to) {
      lines.push(
        escapeCsvCell(
          `=== DATE RANGE FILTER: ${overview.date_filter.from || "ALL"} TO ${overview.date_filter.to || "TODAY"} ===`
        ),
        ""
      );
    }

    const allKeys = ["users", "kyc", "money", "shifts", "reports", "free_passes"];
    if (sheet === "all") {
      for (const key of allKeys) {
        const sec = buildSpreadsheetCsvSection(overview, key, true);
        lines.push(...sec.lines, "");
      }
    } else if (allKeys.includes(sheet)) {
      const sec = buildSpreadsheetCsvSection(overview, sheet, true);
      lines.push(...sec.lines);
    } else {
      res.status(400).json({ detail: "Invalid spreadsheet name requested." });
      return;
    }

    const dateStamp = new Date().toISOString().split("T")[0];
    const rangeTag =
      overview.date_filter.from || overview.date_filter.to
        ? `_${overview.date_filter.from || "start"}_to_${overview.date_filter.to || dateStamp}`
        : `_${dateStamp}`;
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="pocketshift_${sheet}_spreadsheet${rangeTag}.csv"`
    );
    res.send(`\uFEFF${lines.join("\r\n")}\r\n`);
  }
);

