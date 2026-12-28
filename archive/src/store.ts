import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { eq } from "drizzle-orm";
import { getDataDir, normalizeAdminPhone } from "./config.ts";
import { db } from "./db/index.ts";
import { appStoreState } from "./db/schema.ts";
import {
  calculateAutoRenewalSplit,
  calculateStudentReferralWalletBreakdown,
  computeMonthlyExpiryIso,
  currentYearMonth,
  evaluateSubscription,
  generateStudentReferralCode,
  MERCHANT_FREE_YEAR_DAYS,
  pickNextGlobalReferralResetThreshold,
  REFERRAL_GLOBAL_UNLOCK_20_MAX,
  REFERRAL_GLOBAL_UNLOCK_20_MIN,
  STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
  type AutoRenewalSplitResult,
  type ComplaintSeverity,
  type MerchantEnforcementAction,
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
  bank_upi_id?: string | null; // Personal bank UPI ID (e.g. name@okaxis) for instant Direct UPI shift wages
  wallet_balance: number;
  total_bank_wages_earned?: number; // Tracks every rupee paid directly to student's bank via Direct upi://pay
  pocket_shift_credits?: number; // Non-withdrawable closed-loop credits strictly for ₹100/month subscription (100% RBI-legal)
  pocket_goal: number;
  upi_outgoing_volume: number;
  upi_outgoing_month?: string;
  upi_outgoing_monthly_volume?: number;

  referral_code?: string | null;
  referred_by_user_id?: number | null;
  referral_total_count?: number;
  referral_cycle_count?: number; // 0..10; resets to 0 right after 11th referral awards ₹25
  referral_total_earned?: number;

  business_name: string | null;

  aadhaar_number: string | null;
  pan_number: string | null;
  driving_license: string | null;
  kyc_selected_doc_type?: KycDocType | null;
  kyc_original_number_enc?: string | null;
  kyc_photo_proof_file?: string | null;
  kyc_photo_proof_mime?: string | null;
  kyc_photo_proof_uploaded_at?: string | null;
  resume_file?: string | null;
  resume_filename?: string | null;
  resume_uploaded_at?: string | null;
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
  permanently_banned?: boolean;
  violation_strike_count?: number;
  vacancy_suspended_until?: string | null;
  suspension_public_notice?: string | null;
  rating_average?: number;
  rating_count?: number;
  whatsapp_opt_in?: boolean;
  whatsapp_last_reminder_at?: string | null;
  whatsapp_opted_out_at?: string | null;
  created_at: Date;
}

export interface WhatsAppMessageLogRecord {
  id: number;
  user_id: number | null;
  phone: string;
  direction: "outbound_reminder" | "inbound" | "outbound_ai" | "opt_event";
  message_type: string;
  body_preview: string;
  meta_message_id: string | null;
  status: string;
  created_at: Date;
}

export interface ShopReviewRecord {
  id: number;
  shift_id: number | null;
  shopkeeper_id: number;
  student_id: number;
  stars: number; // 0 to 5
  problem_from_merchant_side: boolean;
  is_big_problem: boolean;
  private_reason_enc: string | null; // Strictly encrypted at rest — never exposed to merchant or public
  ai_credible: boolean;
  ai_credibility_score: number;
  ai_severity: ComplaintSeverity;
  ai_detected_categories: string[];
  ai_action_taken: MerchantEnforcementAction;
  ai_public_verdict: string;
  created_at: Date;
}

export interface ReferralRecord {
  id: number;
  referrer_user_id: number;
  referred_user_id: number;
  referred_user_name: string;
  referral_code_used: string;
  reward_amount_inr: number;
  tier: "standard_5_to_15" | "unlocked_20_after_30_global" | "milestone_25_over_10";
  global_referral_number: number;
  student_cycle_step: number;
  restarted_cycle: boolean;
  note: string;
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
  purpose: "student_monthly_100" | "student_annual_100" | "merchant_annual_100" | "wallet_topup";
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
  poster_image?: string | null;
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
  shopReviews: new Map<number, ShopReviewRecord>(),
  referrals: new Map<number, ReferralRecord>(),
  whatsappLogs: [] as WhatsAppMessageLogRecord[],
  referralStats: {
    total_platform_referrals: 0,
    global_cycle_count: 0,
    global_reset_threshold: pickNextGlobalReferralResetThreshold(),
  },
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
    shopReview: 1,
    referral: 1,
    whatsappLog: 1,
  },
};

registerAdminTeamEmailsResolver(() =>
  (store.adminConfig.team_members || [])
    .filter((m) => m.active !== false)
    .map((m) => m.email)
);

export interface AdminHandoffCodeRecord {
  code: string;
  userId: number;
  role: "student" | "shopkeeper";
  adminEmail: string;
  expiresAtMs: number;
}

const adminHandoffCodes = new Map<string, AdminHandoffCodeRecord>();

export function createAdminHandoffCode(params: {
  userId: number;
  role: "student" | "shopkeeper";
  adminEmail: string;
}): string {
  const now = Date.now();
  for (const [k, rec] of adminHandoffCodes.entries()) {
    if (rec.expiresAtMs <= now) adminHandoffCodes.delete(k);
  }
  const code = crypto.randomBytes(24).toString("hex");
  adminHandoffCodes.set(code, {
    code,
    userId: params.userId,
    role: params.role,
    adminEmail: params.adminEmail,
    expiresAtMs: now + 60 * 1000,
  });
  return code;
}

export function consumeAdminHandoffCode(
  code: string,
  expectedRole?: "student" | "shopkeeper"
): AdminHandoffCodeRecord | null {
  const clean = String(code || "").trim();
  if (!clean) return null;
  const rec = adminHandoffCodes.get(clean);
  if (!rec) return null;
  adminHandoffCodes.delete(clean);
  if (rec.expiresAtMs <= Date.now()) return null;
  if (expectedRole && rec.role !== expectedRole) return null;
  return rec;
}

const DATA_DIR = getDataDir();
const DB_FILE = path.join(DATA_DIR, "pocketshift_db.json");
const CLOUD_SQL_SNAPSHOT_ID = "primary";

let hasHydratedFromCloudSql = false;
let cloudSqlHydrationPromise: Promise<void> | null = null;
let cloudSqlSaveQueue: Promise<void> = Promise.resolve();
let localLastSavedAtMs = 0;
let lastDiskMtimeMs = 0;

function isCloudSqlConfigured(): boolean {
  return Boolean(
    process.env.SQL_HOST &&
      process.env.SQL_USER &&
      process.env.SQL_DB_NAME &&
      process.env.NODE_ENV !== "test"
  );
}

function serializeStoreSnapshot() {
  return {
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
    shopReviews: Array.from(store.shopReviews.values()),
    referrals: Array.from(store.referrals.values()),
    whatsappLogs: store.whatsappLogs.slice(-500),
    referralStats: store.referralStats,
  };
}

function hydrateStoreFromSnapshot(rawJson: string): boolean {
  if (!rawJson || !rawJson.trim()) return false;
  const parsed = JSON.parse(rawJson) as {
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
    shopReviews?: Array<ShopReviewRecord & { created_at: string }>;
    referrals?: Array<ReferralRecord & { created_at: string }>;
    whatsappLogs?: Array<WhatsAppMessageLogRecord & { created_at: string }>;
    referralStats?: {
      total_platform_referrals?: number;
      global_cycle_count?: number;
      global_reset_threshold?: number;
    };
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
  store.shopReviews.clear();
  store.referrals.clear();
  store.referralStats.total_platform_referrals = Math.max(
    0,
    Number(parsed.referralStats?.total_platform_referrals) || 0
  );
  const savedThreshold = Number(parsed.referralStats?.global_reset_threshold);
  store.referralStats.global_reset_threshold =
    Number.isFinite(savedThreshold) &&
    savedThreshold >= REFERRAL_GLOBAL_UNLOCK_20_MIN &&
    savedThreshold <= REFERRAL_GLOBAL_UNLOCK_20_MAX
      ? Math.floor(savedThreshold)
      : pickNextGlobalReferralResetThreshold();
  store.referralStats.global_cycle_count = Math.max(
    0,
    Math.min(
      store.referralStats.global_reset_threshold - 1,
      Math.floor(Number(parsed.referralStats?.global_cycle_count) || 0)
    )
  );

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
      shopReview: parsed.nextIds.shopReview || 1,
      referral: parsed.nextIds.referral || 1,
      whatsappLog: parsed.nextIds.whatsappLog || 1,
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
      plan = u.subscription_waived_by_admin ? "admin_free_annual" : "student_monthly_100";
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
      bank_upi_id: u.bank_upi_id ?? u.autopay_upi_id ?? null,
      total_bank_wages_earned: Math.max(0, Number(u.total_bank_wages_earned ?? u.wallet_balance ?? 0) || 0),
      pocket_shift_credits: Math.max(0, Number(u.pocket_shift_credits) || 0),
      referral_code:
        u.referral_code ||
        (u.role === "student" ? generateStudentReferralCode(u.id, u.phone) : null),
      referred_by_user_id: u.referred_by_user_id ?? null,
      referral_total_count: Math.max(0, Number(u.referral_total_count) || 0),
      referral_cycle_count: Math.max(0, Number(u.referral_cycle_count) || 0),
      referral_total_earned: Math.max(0, Number(u.referral_total_earned) || 0),
      kyc_selected_doc_type: u.kyc_selected_doc_type ?? null,
      kyc_original_number_enc: u.kyc_original_number_enc ?? null,
      kyc_photo_proof_file: u.kyc_photo_proof_file ?? null,
      kyc_photo_proof_mime: u.kyc_photo_proof_mime ?? null,
      kyc_photo_proof_uploaded_at: u.kyc_photo_proof_uploaded_at ?? null,
      resume_file: u.resume_file ?? null,
      resume_filename: u.resume_filename ?? null,
      resume_uploaded_at: u.resume_uploaded_at ?? null,
      kyc_reviewed_by: u.kyc_reviewed_by ?? null,
      kyc_review_note: u.kyc_review_note ?? null,
      account_suspended: Boolean(u.account_suspended),
      permanently_banned: Boolean(u.permanently_banned),
      violation_strike_count: Math.max(0, Number(u.violation_strike_count) || 0),
      vacancy_suspended_until: u.vacancy_suspended_until ?? null,
      suspension_public_notice: u.suspension_public_notice ?? null,
      rating_average: typeof u.rating_average === "number" ? u.rating_average : 5.0,
      rating_count: Math.max(0, Number(u.rating_count) || 0),
      whatsapp_opt_in: u.whatsapp_opt_in !== false,
      whatsapp_last_reminder_at: u.whatsapp_last_reminder_at ?? null,
      whatsapp_opted_out_at: u.whatsapp_opted_out_at ?? null,
      kyc_documents: u.kyc_documents || createEmptyKycDocuments(),
      created_at: createdAtDate,
    });
  }
  for (const t of parsed.transactions || []) {
    let cleanTitle = String(t.title || "");
    if (/₹100\/Year Student Annual Membership \(365 Days\)/i.test(cleanTitle)) {
      cleanTitle = "₹100/Month Student Membership (30 Days)";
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
          : "student_monthly_100";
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
  store.whatsappLogs = Array.isArray(parsed.whatsappLogs)
    ? parsed.whatsappLogs.slice(-500).map((log) => ({
        ...log,
        user_id: log.user_id ?? null,
        meta_message_id: log.meta_message_id ?? null,
        created_at: new Date(log.created_at || Date.now()),
      }))
    : [];
  for (const sr of parsed.shopReviews || []) {
    store.shopReviews.set(sr.id, {
      ...sr,
      shift_id: sr.shift_id ?? null,
      stars: Math.max(0, Math.min(5, Number(sr.stars) || 0)),
      problem_from_merchant_side: Boolean(sr.problem_from_merchant_side),
      is_big_problem: Boolean(sr.is_big_problem),
      private_reason_enc: sr.private_reason_enc ?? null,
      ai_credible: Boolean(sr.ai_credible),
      ai_credibility_score: Number(sr.ai_credibility_score) || 0,
      ai_severity: sr.ai_severity || "none",
      ai_detected_categories: Array.isArray(sr.ai_detected_categories)
        ? sr.ai_detected_categories
        : [],
      ai_action_taken: sr.ai_action_taken || "none",
      ai_public_verdict: String(sr.ai_public_verdict || ""),
      created_at: new Date(sr.created_at || Date.now()),
    });
  }
  for (const ref of parsed.referrals || []) {
    store.referrals.set(ref.id, {
      ...ref,
      reward_amount_inr: Math.max(0, Number(ref.reward_amount_inr) || 0),
      created_at: new Date(ref.created_at || Date.now()),
    });
  }
  if (store.referrals.size > store.referralStats.total_platform_referrals) {
    store.referralStats.total_platform_referrals = store.referrals.size;
  }
  return true;
}

function queueCloudSqlSave(serializedJson: string, savedAt: Date): void {
  if (!isCloudSqlConfigured()) return;
  cloudSqlSaveQueue = cloudSqlSaveQueue
    .then(async () => {
      await db
        .insert(appStoreState)
        .values({
          id: CLOUD_SQL_SNAPSHOT_ID,
          payload: serializedJson,
          updatedAt: savedAt,
        })
        .onConflictDoUpdate({
          target: appStoreState.id,
          set: {
            payload: serializedJson,
            updatedAt: savedAt,
          },
        });
    })
    .catch((err) => {
      console.warn(
        "PocketShift Cloud SQL sync warning:",
        err instanceof Error ? err.message : err
      );
    });
}

export async function flushStoreToDb(): Promise<void> {
  try {
    await cloudSqlSaveQueue;
  } catch {
    // Already logged inside queue
  }
}

export function saveStoreToDisk(): void {
  const now = new Date();
  localLastSavedAtMs = now.getTime();
  const serializedJson = JSON.stringify(serializeStoreSnapshot(), null, 2);

  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpFile = `${DB_FILE}.tmp`;
    fs.writeFileSync(tmpFile, serializedJson, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmpFile, DB_FILE);
    try {
      lastDiskMtimeMs = fs.statSync(DB_FILE).mtimeMs;
    } catch {}
  } catch (err) {
    console.warn("PocketShift persistence warning:", err instanceof Error ? err.message : err);
  }

  queueCloudSqlSave(serializedJson, now);
}

export function loadStoreFromDisk(): void {
  try {
    if (!fs.existsSync(DB_FILE)) return;
    const stat = fs.statSync(DB_FILE);
    if (lastDiskMtimeMs > 0 && stat.mtimeMs <= lastDiskMtimeMs && store.users.size > 0) {
      return;
    }
    const raw = fs.readFileSync(DB_FILE, "utf8");
    if (hydrateStoreFromSnapshot(raw)) {
      lastDiskMtimeMs = stat.mtimeMs;
      if (stat.mtimeMs > localLastSavedAtMs) {
        localLastSavedAtMs = stat.mtimeMs;
      }
    }
  } catch (err) {
    console.warn("PocketShift load warning:", err instanceof Error ? err.message : err);
  }
}

/**
 * Lazily hydrates the in-memory store from Cloud SQL PostgreSQL (never called at startup).
 * When forceCheckNewer is true (e.g., on Admin Panel overview reads), pulls fresh state from
 * Cloud SQL if another process wrote a newer snapshot.
 */
export async function ensureStoreHydratedFromDb(options?: {
  forceCheckNewer?: boolean;
}): Promise<void> {
  loadStoreFromDisk();
  if (!isCloudSqlConfigured()) {
    hasHydratedFromCloudSql = true;
    return;
  }
  if (hasHydratedFromCloudSql && !options?.forceCheckNewer) {
    return;
  }

  const runHydration = async () => {
    try {
      await cloudSqlSaveQueue;
      const rows = await db
        .select()
        .from(appStoreState)
        .where(eq(appStoreState.id, CLOUD_SQL_SNAPSHOT_ID))
        .limit(1);

      const row = rows[0];
      if (row && row.payload) {
        const dbUpdatedMs = row.updatedAt ? new Date(row.updatedAt).getTime() : 0;
        const shouldHydrate =
          (!hasHydratedFromCloudSql && (store.users.size === 0 || dbUpdatedMs >= localLastSavedAtMs)) ||
          (Boolean(options?.forceCheckNewer) && dbUpdatedMs > localLastSavedAtMs + 50);

        if (shouldHydrate) {
          if (hydrateStoreFromSnapshot(row.payload)) {
            localLastSavedAtMs = Math.max(localLastSavedAtMs, dbUpdatedMs || Date.now());
            try {
              if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
              const tmpFile = `${DB_FILE}.tmp`;
              fs.writeFileSync(tmpFile, row.payload, { encoding: "utf8", mode: 0o600 });
              fs.renameSync(tmpFile, DB_FILE);
              lastDiskMtimeMs = fs.statSync(DB_FILE).mtimeMs;
            } catch {}
          }
        }
      } else if (!hasHydratedFromCloudSql && store.users.size > 0) {
        // First time syncing existing local disk records up to Cloud SQL
        queueCloudSqlSave(JSON.stringify(serializeStoreSnapshot(), null, 2), new Date());
      }
      hasHydratedFromCloudSql = true;
    } catch (err) {
      console.warn(
        "PocketShift Cloud SQL hydrate warning:",
        err instanceof Error ? err.message : err
      );
    }
  };

  if (options?.forceCheckNewer) {
    await runHydration();
    return;
  }

  if (!cloudSqlHydrationPromise) {
    cloudSqlHydrationPromise = runHydration().finally(() => {
      cloudSqlHydrationPromise = null;
    });
  }
  await cloudSqlHydrationPromise;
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

export function isMerchantVacancySuspended(user: UserRecord, nowMs: number = Date.now()): boolean {
  if (user.permanently_banned || user.account_suspended) return true;
  if (!user.vacancy_suspended_until) return false;
  const untilMs = Date.parse(user.vacancy_suspended_until);
  return !Number.isNaN(untilMs) && untilMs > nowMs;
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
  const vacancySuspended = isMerchantVacancySuspended(user);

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
    bank_upi_id: user.bank_upi_id || user.autopay_upi_id || null,
    wallet_balance: Math.round((user.wallet_balance || 0) * 100) / 100,
    total_bank_wages_earned:
      Math.round((user.total_bank_wages_earned ?? user.wallet_balance ?? 0) * 100) / 100,
    pocket_shift_credits: Math.round((user.pocket_shift_credits || 0) * 100) / 100,
    referral_wallet_breakdown:
      user.role === "student"
        ? calculateStudentReferralWalletBreakdown(user.pocket_shift_credits || 0)
        : null,
    next_renewal_split:
      user.role === "student"
        ? calculateAutoRenewalSplit({
            walletBalanceInr: user.pocket_shift_credits || 0,
            autopayEnabled: Boolean(user.autopay_enabled),
            autopayUpiId: user.autopay_upi_id || user.bank_upi_id || null,
          })
        : null,
    referral_code:
      user.referral_code ||
      (user.role === "student" ? generateStudentReferralCode(user.id, user.phone) : null),
    referred_by_user_id: user.referred_by_user_id ?? null,
    referral_total_count: Math.max(0, Number(user.referral_total_count) || 0),
    referral_cycle_count: Math.max(0, Number(user.referral_cycle_count) || 0),
    referral_total_earned: Math.round((user.referral_total_earned || 0) * 100) / 100,
    pocket_goal: Math.round((user.pocket_goal || 3000) * 100) / 100,
    upi_outgoing_volume: outgoingVol,
    business_name: user.business_name,
    aadhaar_number: maskAadhaar(user.aadhaar_number),
    pan_number: maskPan(user.pan_number),
    driving_license: maskDrivingLicense(user.driving_license),
    kyc_selected_doc_type: user.kyc_selected_doc_type || null,
    has_kyc_photo_proof: Boolean(user.kyc_photo_proof_file),
    kyc_photo_proof_uploaded_at: user.kyc_photo_proof_uploaded_at || null,
    has_resume: Boolean(user.resume_file),
    resume_filename: user.resume_filename || null,
    resume_uploaded_at: user.resume_uploaded_at || null,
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
    permanently_banned: Boolean(user.permanently_banned),
    violation_strike_count: Math.max(0, Number(user.violation_strike_count) || 0),
    vacancy_suspended_until: user.vacancy_suspended_until || null,
    is_vacancy_suspended: vacancySuspended,
    suspension_public_notice: user.suspension_public_notice || null,
    rating_average: typeof user.rating_average === "number" ? Math.round(user.rating_average * 10) / 10 : 5.0,
    rating_count: Math.max(0, Number(user.rating_count) || 0),
    whatsapp_opt_in: user.whatsapp_opt_in !== false,
    whatsapp_last_reminder_at: user.whatsapp_last_reminder_at || null,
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

export function findUserByReferralCode(code: string): UserRecord | undefined {
  const clean = String(code || "").trim().toUpperCase();
  if (!clean) return undefined;
  for (const user of store.users.values()) {
    if (user.role !== "student") continue;
    const userCode = (
      user.referral_code || generateStudentReferralCode(user.id, user.phone)
    ).toUpperCase();
    if (userCode === clean) return user;
  }
  return undefined;
}

export interface StudentAutoRenewalOutcome {
  renewed: boolean;
  reason: "not_due" | "waived" | "autopay_required" | "renewed";
  split: AutoRenewalSplitResult | null;
}

/**
 * Automatically processes a student's ₹100/month renewal (either when due/expired or explicitly requested):
 * - Deducts ₹100 from referral wallet if >= ₹100 is available.
 * - If ₹10 or ₹20 (partial) is in wallet, deducts that amount from wallet + remaining balance from UPI Auto-Pay.
 * - If ₹0 is in wallet, deducts full ₹100 via UPI Auto-Pay.
 * - Extends subscription by 30 days and schedules the next automatic cycle (repeating every month).
 */
export function processDueStudentMonthlyRenewal(
  user: UserRecord,
  options: { force?: boolean; nowMs?: number } = {}
): StudentAutoRenewalOutcome {
  if (user.role !== "student") {
    return { renewed: false, reason: "not_due", split: null };
  }
  if (user.subscription_waived_by_admin) {
    return { renewed: false, reason: "waived", split: null };
  }

  const nowMs = options.nowMs ?? Date.now();
  const expiryMs = user.subscription_expires_at ? Date.parse(user.subscription_expires_at) : NaN;
  const isExpired = !Number.isNaN(expiryMs) && expiryMs <= nowMs;
  if (!options.force && !isExpired) {
    return { renewed: false, reason: "not_due", split: null };
  }

  const split = calculateAutoRenewalSplit({
    walletBalanceInr: user.pocket_shift_credits || 0,
    autopayEnabled: Boolean(user.autopay_enabled),
    autopayUpiId: user.autopay_upi_id || user.bank_upi_id || null,
    subscriptionFeeInr: STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
  });

  if (!split.can_auto_renew) {
    return { renewed: false, reason: "autopay_required", split };
  }

  const cycle = computeMonthlyExpiryIso(user.subscription_expires_at, nowMs);
  user.pocket_shift_credits = split.remaining_wallet_after_inr;
  user.subscription_plan = "student_monthly_100";
  user.subscription_started_at = cycle.startedAt;
  user.subscription_expires_at = cycle.expiresAt;
  user.registration_fee_paid = true;
  if (user.autopay_enabled) {
    user.autopay_next_charge_at = cycle.expiresAt;
  }

  const renewalRef = `REN${Date.now().toString(36).toUpperCase()}`;
  if (split.wallet_deducted_inr > 0) {
    recordTransaction(
      user.id,
      "debit",
      split.autopay_deducted_inr > 0
        ? `Auto-Renewal Wallet Deduction (₹${split.wallet_deducted_inr} of ₹100 Plan)`
        : "Auto-Renewal Wallet Deduction — ₹100/Month Plan (30 Days)",
      split.wallet_deducted_inr,
      "wallet@pocketshift",
      renewalRef,
      null
    );
  }
  if (split.autopay_deducted_inr > 0) {
    recordTransaction(
      user.id,
      "debit",
      split.wallet_deducted_inr > 0
        ? `Auto-Renewal UPI Auto-Pay Balance (${split.autopay_upi_id || "UPI"})`
        : `Auto-Renewal UPI Auto-Pay — ₹100/Month Plan (${split.autopay_upi_id || "UPI"})`,
      split.autopay_deducted_inr,
      split.autopay_upi_id || user.upi_id,
      renewalRef,
      null
    );
  }

  saveStoreToDisk();
  return { renewed: true, reason: "renewed", split };
}

export function runScheduledStudentAutoRenewals(nowMs: number = Date.now()): number {
  let count = 0;
  for (const user of store.users.values()) {
    if (user.role !== "student") continue;
    const result = processDueStudentMonthlyRenewal(user, { force: false, nowMs });
    if (result.renewed) count += 1;
  }
  return count;
}
