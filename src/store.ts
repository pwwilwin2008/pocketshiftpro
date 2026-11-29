import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getDataDir, normalizeAdminPhone } from "./config.ts";
import {
  currentYearMonth,
  evaluateSubscription,
  MERCHANT_FREE_YEAR_DAYS,
  type SubscriptionPlanType,
} from "./domain.ts";
import { ADMIN_OWNER_EMAIL, registerAdminTeamEmailsResolver } from "./security.ts";

export type KycOverallStatus = "not_submitted" | "pending" | "verified" | "rejected";
export type KycDocType = "aadhaar" | "pan" | "driving_license";

export interface KycDocumentRecord {
  status: KycOverallStatus;
  masked_number: string | null;
  provider_ref: string | null;
  message: string | null;
  checked_at: string | null;
}

export interface KycDocumentsBundle {
  aadhaar: KycDocumentRecord;
  pan: KycDocumentRecord;
  driving_license: KycDocumentRecord;
}

export interface UserRecord {
  id: number;
  name: string;
  phone: string;
  email: string | null;
  google_sub: string | null;
  password_hash?: string | null;
  role: "student" | "shopkeeper";
  location: string;
  preferred_lang: string;

  institution_type: string | null;
  skills: string | null;
  registration_completed: boolean;
  registration_fee_paid: boolean;

  subscription_plan: SubscriptionPlanType;
  subscription_started_at: string | null;
  subscription_expires_at: string | null;
  subscription_waived_by_admin?: boolean;

  terms_accepted?: boolean;
  terms_accepted_at?: string | null;

  autopay_enabled?: boolean;
  autopay_mandate_id?: string | null;
  autopay_upi_id?: string | null;
  autopay_upi_app?: string | null;
  autopay_next_charge_at?: string | null;

  upi_id: string | null;
  wallet_balance: number;
  pocket_goal: number;
  upi_outgoing_volume: number;
  upi_outgoing_month?: string;
  upi_outgoing_monthly_volume?: number;

  business_name: string | null;

  aadhaar_number: string | null;
  pan_number: string | null;
  driving_license: string | null;
  kyc_selected_doc_type?: KycDocType | null;
  kyc_original_number_enc?: string | null;
  kyc_photo_proof_file?: string | null;
  kyc_photo_proof_mime?: string | null;
  kyc_photo_proof_uploaded_at?: string | null;
  kyc_verified: boolean;
  kyc_status: KycOverallStatus;
  kyc_verification_mode: string;
  kyc_provider_ref: string | null;
  kyc_provider_message: string | null;
  kyc_submitted_at: string | null;
  kyc_verified_at: string | null;
  kyc_reviewed_by?: string | null;
  kyc_review_note?: string | null;
  kyc_challenge_code: string | null;
  kyc_documents: KycDocumentsBundle;

  account_suspended?: boolean;
  created_at: Date;
}

export interface WalletTransactionRecord {
  id: number;
  user_id: number;
  tx_ref: string;
  gateway_order_id: string | null;
  utr_number: string | null;
  tx_type: string;
  title: string;
  upi_handle: string | null;
  amount: number;
  status: string;
  created_at: Date;
}

export interface PaymentOrderRecord {
  order_id: string;
  user_id: number;
  purpose: "student_annual_100" | "merchant_annual_100" | "wallet_topup";
  amount: number;
  mode: "live_razorpay" | "upi_direct_checkout";
  merchant_upi_id: string;
  upi_intent_url: string;
  status: "pending" | "paid" | "failed";
  utr_number: string | null;
  razorpay_payment_id: string | null;
  created_at: Date;
  paid_at: Date | null;
}

export interface ShiftRecord {
  id: number;
  shopkeeper_id: number;
  job_mode: "offline" | "online";
  title: string;
  category: string;
  description: string;
  location: string;
  shift_date: string | null;
  shift_time: string;
  pay_amount: number;
  is_urgent_sos: boolean;
  status: "open" | "assigned" | "in_progress" | "completed" | "expired";
  assigned_student_id: number | null;
  start_otp: string | null;
  otp_verified_at: string | null;
  completed_at: string | null;
  created_at: Date;
}

export interface ShiftApplicationRecord {
  id: number;
  shift_id: number;
  student_id: number;
  note: string;
  screening_note: string | null;
  status: "pending" | "accepted" | "rejected";
  created_at: Date;
}

export interface MaskedCallLogRecord {
  id: number;
  application_id: number;
  shopkeeper_id: number;
  student_id: number;
  bridge_code: string;
  virtual_number: string;
  status: string;
  created_at: Date;
}

export interface ProgressChecklistItem {
  label: string;
  done: boolean;
}

export type WorkProgressStatus =
  | "in_progress"
  | "milestone_submitted"
  | "approved"
  | "revision_requested";

export interface WorkProgressReportRecord {
  id: number;
  shift_id: number;
  student_id: number;
  shopkeeper_id: number;
  milestone_title: string;
  progress_percent: number;
  hours_logged: number;
  status: WorkProgressStatus;
  work_summary: string;
  deliverables_url: string | null;
  checklist_items: ProgressChecklistItem[];
  merchant_feedback: string | null;
  ai_summary: string | null;
  created_at: Date;
  updated_at: Date;
}

export function createEmptyKycDocuments(): KycDocumentsBundle {
  const empty = (): KycDocumentRecord => ({
    status: "not_submitted",
    masked_number: null,
    provider_ref: null,
    message: null,
    checked_at: null,
  });
  return {
    aadhaar: empty(),
    pan: empty(),
    driving_license: empty(),
  };
}

export interface FreeRegistrationPassRecord {
  id: number;
  code: string;
  role: "student" | "shopkeeper" | "both";
  target_phone: string | null;
  target_email: string | null;
  max_uses: number;
  used_count: number;
  auto_approve_kyc: boolean;
  note: string;
  active: boolean;
  created_by: string;
  created_at: Date;
  redeemed_by_user_ids: number[];
}

export interface AdminTeamMemberRecord {
  email: string;
  phone: string | null;
  name: string;
  role: "team";
  passcode_hash: string | null;
  active: boolean;
  added_by: string;
  added_at: string;
}

export interface AdminSnapshotArchiveRecord {
  id: string;
  label: string;
  from_date: string | null;
  to_date: string | null;
  saved_at: string;
  saved_by: string;
  total_rows: number;
  files: Array<{ key: string; heading: string; filename: string; rows: number }>;
}

export const store = {
  users: new Map<number, UserRecord>(),
  transactions: new Map<number, WalletTransactionRecord>(),
  paymentOrders: new Map<string, PaymentOrderRecord>(),
  usedUtrs: new Set<string>(),
  shifts: new Map<number, ShiftRecord>(),
  applications: new Map<number, ShiftApplicationRecord>(),
  maskedCalls: new Map<number, MaskedCallLogRecord>(),
  workReports: new Map<number, WorkProgressReportRecord>(),
  freePasses: new Map<number, FreeRegistrationPassRecord>(),
  adminConfig: {
    owner_email: ADMIN_OWNER_EMAIL,
    owner_phone: normalizeAdminPhone(process.env.ADMIN_OWNER_PHONE || "") || (null as string | null),
    passcode_hash: null as string | null,
    claimed_at: null as string | null,
    free_registration_test_mode: false,
    free_test_auto_kyc: false,
    team_members: [] as AdminTeamMemberRecord[],
    saved_snapshots: [] as AdminSnapshotArchiveRecord[],
  },
  nextIds: {
    user: 1,
    transaction: 1,
    shift: 1,
    application: 1,
    maskedCall: 1,
    workReport: 1,
    freePass: 1,
  },
};

registerAdminTeamEmailsResolver(() =>
  (store.adminConfig.team_members || [])
    .filter((m) => m.active !== false)
    .map((m) => m.email)
);

const DATA_DIR = getDataDir();
const DB_FILE = path.join(DATA_DIR, "pocketshift_db.json");

export function saveStoreToDisk(): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const payload = {
      nextIds: store.nextIds,
      adminConfig: store.adminConfig,
      users: Array.from(store.users.values()),
      transactions: Array.from(store.transactions.values()),
      paymentOrders: Array.from(store.paymentOrders.values()),
      usedUtrs: Array.from(store.usedUtrs.values()),
      shifts: Array.from(store.shifts.values()),
      applications: Array.from(store.applications.values()),
      maskedCalls: Array.from(store.maskedCalls.values()),
      workReports: Array.from(store.workReports.values()),
      freePasses: Array.from(store.freePasses.values()),
    };
    const tmpFile = `${DB_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(payload, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmpFile, DB_FILE);
  } catch (err) {
    console.warn("PocketShift persistence warning:", err instanceof Error ? err.message : err);
  }
}

export function loadStoreFromDisk(): void {
  try {
    if (!fs.existsSync(DB_FILE)) return;
    const raw = fs.readFileSync(DB_FILE, "utf8");
    if (!raw.trim()) return;
    const parsed = JSON.parse(raw) as {
      nextIds?: Partial<typeof store.nextIds>;
      adminConfig?: {
        owner_email?: string;
        owner_phone?: string | null;
        passcode_hash?: string | null;
        claimed_at?: string | null;
        free_registration_test_mode?: boolean;
        free_test_auto_kyc?: boolean;
        team_members?: AdminTeamMemberRecord[];
        saved_snapshots?: AdminSnapshotArchiveRecord[];
      };
      users?: Array<UserRecord & { created_at: string; subscription_plan?: string }>;
      transactions?: Array<WalletTransactionRecord & { created_at: string }>;
      paymentOrders?: Array<
        PaymentOrderRecord & { created_at: string; paid_at: string | null; purpose?: string }
      >;
      usedUtrs?: string[];
      shifts?: Array<ShiftRecord & { created_at: string }>;
      applications?: Array<ShiftApplicationRecord & { created_at: string }>;
      maskedCalls?: Array<MaskedCallLogRecord & { created_at: string }>;
      workReports?: Array<WorkProgressReportRecord & { created_at: string; updated_at: string }>;
      freePasses?: Array<FreeRegistrationPassRecord & { created_at: string }>;
    };

    store.users.clear();
    store.transactions.clear();
    store.paymentOrders.clear();
    store.usedUtrs.clear();
    store.shifts.clear();
    store.applications.clear();
    store.maskedCalls.clear();
    store.workReports.clear();
    store.freePasses.clear();

    if (parsed.adminConfig) {
      const envPhone = normalizeAdminPhone(process.env.ADMIN_OWNER_PHONE || "");
      const savedPhone = normalizeAdminPhone(parsed.adminConfig.owner_phone || "");
      store.adminConfig = {
        owner_email: ADMIN_OWNER_EMAIL,
        owner_phone: envPhone || savedPhone || null,
        passcode_hash: parsed.adminConfig.passcode_hash ?? null,
        claimed_at: parsed.adminConfig.claimed_at ?? null,
        free_registration_test_mode: Boolean(parsed.adminConfig.free_registration_test_mode),
        free_test_auto_kyc: Boolean(parsed.adminConfig.free_test_auto_kyc),
        team_members: Array.isArray(parsed.adminConfig.team_members)
          ? parsed.adminConfig.team_members.map((m) => ({
              ...m,
              phone: normalizeAdminPhone(m.phone || "") || null,
              active: m.active !== false,
            }))
          : [],
        saved_snapshots: Array.isArray(parsed.adminConfig.saved_snapshots)
          ? parsed.adminConfig.saved_snapshots.map((s) => ({
              ...s,
              total_rows:
                typeof s.total_rows === "number"
                  ? s.total_rows
                  : Array.isArray(s.files)
                    ? s.files.reduce((sum, f) => sum + (Number(f.rows) || 0), 0)
                    : 0,
            }))
          : [],
      };
    }

    if (parsed.nextIds) {
      store.nextIds = {
        user: parsed.nextIds.user || 1,
        transaction: parsed.nextIds.transaction || 1,
        shift: parsed.nextIds.shift || 1,
        application: parsed.nextIds.application || 1,
        maskedCall: parsed.nextIds.maskedCall || 1,
        workReport: parsed.nextIds.workReport || 1,
        freePass: parsed.nextIds.freePass || 1,
      };
    }

    const activeMonth = currentYearMonth();
    for (const u of parsed.users || []) {
      let plan: SubscriptionPlanType;
      if (u.role === "shopkeeper") {
        plan =
          u.subscription_plan === "merchant_annual_100"
            ? "merchant_annual_100"
            : u.subscription_waived_by_admin
              ? "admin_free_annual"
              : "merchant_year1_free";
      } else {
        plan = u.subscription_waived_by_admin ? "admin_free_annual" : "student_annual_100";
      }

      const createdAtDate = new Date(u.created_at || Date.now());
      let subStart = u.subscription_started_at ?? null;
      let subExpires = u.subscription_expires_at ?? null;
      if (u.role === "shopkeeper") {
        if (!subStart) subStart = createdAtDate.toISOString();
        if (!subExpires) {
          const baseMs = Date.parse(subStart) || createdAtDate.getTime();
          subExpires = new Date(
            baseMs + MERCHANT_FREE_YEAR_DAYS * 24 * 60 * 60 * 1000
          ).toISOString();
        }
      }

      const storedMonth = u.upi_outgoing_month || activeMonth;
      const monthlyVol =
        storedMonth === activeMonth
          ? Number(u.upi_outgoing_monthly_volume ?? u.upi_outgoing_volume ?? 0) || 0
          : 0;

      store.users.set(u.id, {
        ...u,
        password_hash: u.password_hash ?? null,
        subscription_plan: plan,
        subscription_started_at: subStart,
        subscription_expires_at: subExpires,
        subscription_waived_by_admin: Boolean(u.subscription_waived_by_admin),
        terms_accepted: u.terms_accepted !== false,
        terms_accepted_at: u.terms_accepted_at ?? createdAtDate.toISOString(),
        autopay_enabled: Boolean(u.autopay_enabled),
        autopay_mandate_id: u.autopay_mandate_id ?? null,
        autopay_upi_id: u.autopay_upi_id ?? null,
        autopay_upi_app: u.autopay_upi_app ?? null,
        autopay_next_charge_at: u.autopay_next_charge_at ?? null,
        upi_outgoing_volume: Number(u.upi_outgoing_volume) || 0,
        upi_outgoing_month: activeMonth,
        upi_outgoing_monthly_volume: monthlyVol,
        kyc_selected_doc_type: u.kyc_selected_doc_type ?? null,
        kyc_original_number_enc: u.kyc_original_number_enc ?? null,
        kyc_photo_proof_file: u.kyc_photo_proof_file ?? null,
        kyc_photo_proof_mime: u.kyc_photo_proof_mime ?? null,
        kyc_photo_proof_uploaded_at: u.kyc_photo_proof_uploaded_at ?? null,
        kyc_reviewed_by: u.kyc_reviewed_by ?? null,
        kyc_review_note: u.kyc_review_note ?? null,
        account_suspended: Boolean(u.account_suspended),
        kyc_documents: u.kyc_documents || createEmptyKycDocuments(),
        created_at: createdAtDate,
      });
    }
    for (const t of parsed.transactions || []) {
      let cleanTitle = String(t.title || "");
      if (/₹100\/Month|Student Membership \(30 Days\)/i.test(cleanTitle)) {
        cleanTitle = "₹100/Year Student Annual Membership (365 Days)";
      }
      store.transactions.set(t.id, {
        ...t,
        title: cleanTitle,
        utr_number: t.utr_number ?? null,
        created_at: new Date(t.created_at || Date.now()),
      });
    }
    for (const o of parsed.paymentOrders || []) {
      const normalizedPurpose: PaymentOrderRecord["purpose"] =
        o.purpose === "wallet_topup"
          ? "wallet_topup"
          : o.purpose === "merchant_annual_100"
            ? "merchant_annual_100"
            : "student_annual_100";
      store.paymentOrders.set(o.order_id, {
        ...o,
        purpose: normalizedPurpose,
        created_at: new Date(o.created_at || Date.now()),
        paid_at: o.paid_at ? new Date(o.paid_at) : null,
      });
    }
    for (const utr of parsed.usedUtrs || []) {
      store.usedUtrs.add(utr);
    }
    for (const s of parsed.shifts || []) {
      store.shifts.set(s.id, {
        ...s,
        otp_verified_at: s.otp_verified_at ?? null,
        completed_at: s.completed_at ?? null,
        created_at: new Date(s.created_at || Date.now()),
      });
    }
    for (const a of parsed.applications || []) {
      store.applications.set(a.id, {
        ...a,
        created_at: new Date(a.created_at || Date.now()),
      });
    }
    for (const m of parsed.maskedCalls || []) {
      store.maskedCalls.set(m.id, {
        ...m,
        created_at: new Date(m.created_at || Date.now()),
      });
    }
    for (const r of parsed.workReports || []) {
      store.workReports.set(r.id, {
        ...r,
        checklist_items: Array.isArray(r.checklist_items) ? r.checklist_items : [],
        created_at: new Date(r.created_at || Date.now()),
        updated_at: new Date(r.updated_at || Date.now()),
      });
    }
    for (const fp of parsed.freePasses || []) {
      store.freePasses.set(fp.id, {
        ...fp,
        role: fp.role === "shopkeeper" || fp.role === "both" ? fp.role : "student",
        target_phone: fp.target_phone ?? null,
        target_email: fp.target_email ?? null,
        max_uses: Math.max(1, Number(fp.max_uses) || 1),
        used_count: Math.max(0, Number(fp.used_count) || 0),
        auto_approve_kyc: Boolean(fp.auto_approve_kyc),
        note: String(fp.note || ""),
        active: fp.active !== false,
        redeemed_by_user_ids: Array.isArray(fp.redeemed_by_user_ids) ? fp.redeemed_by_user_ids : [],
        created_at: new Date(fp.created_at || Date.now()),
      });
    }
  } catch (err) {
    console.warn("PocketShift load warning:", err instanceof Error ? err.message : err);
  }
}

export function buildUpiId(phone: string): string {
  const clean = (phone || "").replace(/\D/g, "") || "user";
  return `${clean}@pocketshift`;
}

export function maskPhone(phone: string): string {
  const digits = (phone || "").replace(/\D/g, "");
  if (digits.length >= 4) {
    return `XXXXXX${digits.slice(-4)}`;
  }
  return "XXXXXXXXXX";
}

export function maskAadhaar(aadhaar: string | null): string | null {
  if (!aadhaar) return null;
  const clean = aadhaar.replace(/\D/g, "");
  if (clean.length !== 12) return "XXXX-XXXX-XXXX";
  return `XXXX-XXXX-${clean.slice(-4)}`;
}

export function maskPan(pan: string | null): string | null {
  if (!pan) return null;
  const clean = pan.trim().toUpperCase();
  if (clean.length !== 10) return "XXXXX****X";
  return `${clean.slice(0, 2)}XXXXX${clean.slice(-3)}`;
}

export function maskDrivingLicense(dl: string | null): string | null {
  if (!dl) return null;
  const clean = dl.trim().toUpperCase().replace(/[\s-]/g, "");
  if (clean.length < 6) return "XXXXXX";
  return `${clean.slice(0, 4)}******${clean.slice(-4)}`;
}

export function formatDateTime(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

export function isAccountSubscriptionActive(user: UserRecord): boolean {
  const sub = evaluateSubscription(
    user.role,
    user.subscription_started_at,
    user.subscription_expires_at,
    Date.now(),
    user.subscription_plan
  );
  return sub.is_active;
}

export function isStudentSubscriptionActive(user: UserRecord): boolean {
  return isAccountSubscriptionActive(user);
}

export function serializeUser(user: UserRecord) {
  const sub = evaluateSubscription(
    user.role,
    user.subscription_started_at,
    user.subscription_expires_at,
    Date.now(),
    user.subscription_plan
  );
  const kycVerified = user.kyc_status === "verified" && user.kyc_verified;
  const outgoingVol = Math.round((user.upi_outgoing_volume || 0) * 100) / 100;

  return {
    id: user.id,
    name: user.name,
    phone: user.phone,
    email: user.email,
    role: user.role,
    has_password: Boolean(user.password_hash),
    location: user.location,
    preferred_lang: user.preferred_lang,
    institution_type: user.institution_type,
    skills: user.skills,
    registration_completed: user.registration_completed,
    registration_fee_paid: sub.is_active,
    subscription_plan: user.subscription_waived_by_admin ? "admin_free_annual" : sub.subscription_plan,
    subscription_waived_by_admin: Boolean(user.subscription_waived_by_admin),
    subscription_status: sub.subscription_status,
    subscription_started_at: sub.subscription_started_at,
    subscription_expires_at: sub.subscription_expires_at,
    subscription_days_remaining: sub.subscription_days_remaining,
    terms_accepted: Boolean(user.terms_accepted),
    terms_accepted_at: user.terms_accepted_at || null,
    autopay_enabled: Boolean(user.autopay_enabled),
    autopay_mandate_id: user.autopay_mandate_id || null,
    autopay_upi_id: user.autopay_upi_id || null,
    autopay_upi_app: user.autopay_upi_app || null,
    autopay_next_charge_at: user.autopay_next_charge_at || null,
    upi_id: user.upi_id || buildUpiId(user.phone),
    wallet_balance: Math.round((user.wallet_balance || 0) * 100) / 100,
    pocket_goal: Math.round((user.pocket_goal || 3000) * 100) / 100,
    upi_outgoing_volume: outgoingVol,
    business_name: user.business_name,
    aadhaar_number: maskAadhaar(user.aadhaar_number),
    pan_number: maskPan(user.pan_number),
    driving_license: maskDrivingLicense(user.driving_license),
    kyc_selected_doc_type: user.kyc_selected_doc_type || null,
    has_kyc_photo_proof: Boolean(user.kyc_photo_proof_file),
    kyc_photo_proof_uploaded_at: user.kyc_photo_proof_uploaded_at || null,
    kyc_verified: kycVerified,
    kyc_status: user.kyc_status,
    kyc_verification_mode: user.kyc_verification_mode,
    kyc_provider_ref: user.kyc_provider_ref,
    kyc_provider_message: user.kyc_provider_message,
    kyc_submitted_at: user.kyc_submitted_at,
    kyc_verified_at: user.kyc_verified_at,
    kyc_review_note: user.kyc_review_note || null,
    kyc_documents: user.kyc_documents,
    account_suspended: Boolean(user.account_suspended),
  };
}

export function recordTransaction(
  userId: number,
  txType: string,
  title: string,
  amount: number,
  upiHandle: string | null = null,
  orderId: string | null = null,
  utrNumber: string | null = null
): WalletTransactionRecord {
  const id = store.nextIds.transaction++;
  const tx: WalletTransactionRecord = {
    id,
    user_id: userId,
    tx_ref: `PSUPI${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    gateway_order_id: orderId,
    utr_number: utrNumber,
    tx_type: txType,
    title,
    upi_handle: upiHandle,
    amount,
    status: "SUCCESS",
    created_at: new Date(),
  };
  store.transactions.set(id, tx);
  saveStoreToDisk();
  return tx;
}

export function findUserByPhone(phone: string): UserRecord | undefined {
  for (const user of store.users.values()) {
    if (user.phone === phone) return user;
  }
  return undefined;
}

export function findUserByEmail(email: string): UserRecord | undefined {
  for (const user of store.users.values()) {
    if (user.email === email) return user;
  }
  return undefined;
}
