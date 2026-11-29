export type SubscriptionStatus = "inactive" | "active" | "expired";
export type SubscriptionPlanType =
  | "student_annual_100"
  | "merchant_year1_free"
  | "merchant_annual_100"
  | "admin_free_annual";

export interface SubscriptionSnapshot {
  subscription_plan: SubscriptionPlanType;
  subscription_status: SubscriptionStatus;
  subscription_started_at: string | null;
  subscription_expires_at: string | null;
  subscription_days_remaining: number;
  is_active: boolean;
}

export const STUDENT_ANNUAL_FEE_INR = 100;
export const STUDENT_ANNUAL_CYCLE_DAYS = 365;
export const MERCHANT_FREE_YEAR_DAYS = 365;
export const MERCHANT_ANNUAL_FEE_INR = 100;

// Monthly outgoing UPI threshold (calendar month reset) — internal backend billing policy
export const MONTHLY_UPI_FREE_THRESHOLD_INR = 10000;
export const STUDENT_UPI_FREE_THRESHOLD_INR = MONTHLY_UPI_FREE_THRESHOLD_INR;
export const STUDENT_UPI_MICRO_FEE_RATE = 0.002; // 0.20% micro fee above ₹10,000/month
export const STUDENT_UPI_MICRO_FEE_MIN_INR = 1;
export const STUDENT_UPI_MICRO_FEE_MAX_INR = 5;
export const MERCHANT_UPI_MICRO_FEE_RATE = 0.004; // 0.40% (exact 2x student rate) above ₹10,000/month
export const MERCHANT_UPI_MICRO_FEE_MIN_INR = 2;
export const MERCHANT_UPI_MICRO_FEE_MAX_INR = 10;

export function currentYearMonth(nowMs: number = Date.now()): string {
  const dt = new Date(nowMs);
  const y = dt.getUTCFullYear();
  const m = String(dt.getUTCMonth() + 1).padStart(2, "0");
  return `${y}-${m}`;
}

export function evaluateSubscription(
  role: "student" | "shopkeeper",
  startedAt: string | null,
  expiresAt: string | null,
  nowMs: number = Date.now(),
  planHint?: string | null
): SubscriptionSnapshot {
  if (role === "shopkeeper") {
    const resolvedPlan: SubscriptionPlanType =
      planHint === "merchant_annual_100"
        ? "merchant_annual_100"
        : planHint === "admin_free_annual"
          ? "admin_free_annual"
          : "merchant_year1_free";

    // Merchant Year 1 Free: 365 days from startedAt; after Year 1, ₹100/year renewal applies
    let effectiveExpiresAt = expiresAt;
    if (!effectiveExpiresAt) {
      const startMs = startedAt ? Date.parse(startedAt) : NaN;
      const baseMs = !Number.isNaN(startMs) ? startMs : nowMs;
      effectiveExpiresAt = new Date(
        baseMs + MERCHANT_FREE_YEAR_DAYS * 24 * 60 * 60 * 1000
      ).toISOString();
    }

    const expiryMs = Date.parse(effectiveExpiresAt);
    if (Number.isNaN(expiryMs) || expiryMs <= nowMs) {
      return {
        subscription_plan: resolvedPlan,
        subscription_status: "expired",
        subscription_started_at: startedAt,
        subscription_expires_at: effectiveExpiresAt,
        subscription_days_remaining: 0,
        is_active: false,
      };
    }

    const daysRemaining = Math.max(1, Math.ceil((expiryMs - nowMs) / (1000 * 60 * 60 * 24)));
    return {
      subscription_plan: resolvedPlan,
      subscription_status: "active",
      subscription_started_at: startedAt,
      subscription_expires_at: effectiveExpiresAt,
      subscription_days_remaining: daysRemaining,
      is_active: true,
    };
  }

  const studentPlan: SubscriptionPlanType =
    planHint === "admin_free_annual" ? "admin_free_annual" : "student_annual_100";

  if (!expiresAt) {
    return {
      subscription_plan: studentPlan,
      subscription_status: "inactive",
      subscription_started_at: startedAt,
      subscription_expires_at: null,
      subscription_days_remaining: 0,
      is_active: false,
    };
  }

  const expiryMs = Date.parse(expiresAt);
  if (Number.isNaN(expiryMs) || expiryMs <= nowMs) {
    return {
      subscription_plan: studentPlan,
      subscription_status: "expired",
      subscription_started_at: startedAt,
      subscription_expires_at: expiresAt,
      subscription_days_remaining: 0,
      is_active: false,
    };
  }

  const daysRemaining = Math.max(1, Math.ceil((expiryMs - nowMs) / (1000 * 60 * 60 * 24)));
  return {
    subscription_plan: studentPlan,
    subscription_status: "active",
    subscription_started_at: startedAt,
    subscription_expires_at: expiresAt,
    subscription_days_remaining: daysRemaining,
    is_active: true,
  };
}

export function computeAnnualExpiryIso(
  currentExpiresAt: string | null,
  nowMs: number = Date.now()
): {
  startedAt: string;
  expiresAt: string;
} {
  const nowIso = new Date(nowMs).toISOString();
  const existingMs = currentExpiresAt ? Date.parse(currentExpiresAt) : NaN;
  const baseMs = !Number.isNaN(existingMs) && existingMs > nowMs ? existingMs : nowMs;
  const annualMs = STUDENT_ANNUAL_CYCLE_DAYS * 24 * 60 * 60 * 1000;
  return {
    startedAt: nowIso,
    expiresAt: new Date(baseMs + annualMs).toISOString(),
  };
}

export interface UpiFeeCalculation {
  amount: number;
  fee_amount: number;
  total_debited: number;
  taxable_amount: number;
  cumulative_before: number;
  cumulative_after: number;
  free_threshold: number;
  free_remaining_before: number;
  free_remaining_after: number;
  fee_applied: boolean;
  fee_note: string;
}

/**
 * Internal Monthly UPI Processing Fee Policy (Calendar-Month Reset):
 * - First ₹10,000 outgoing UPI volume per calendar month is ₹0 fee for BOTH Students and Merchants.
 * - Above ₹10,000 in a calendar month:
 *   - Students: 0.20% (min ₹1, max ₹5 per transfer) on the amount exceeding ₹10,000/month.
 *   - Merchants (Shop Owners): 0.40% (exact 2x student rate; min ₹2, max ₹10 per transfer)
 *     on the amount exceeding ₹10,000/month.
 */
export function calculateMonthlyUpiFee(
  role: "student" | "shopkeeper",
  monthlyOutgoingBefore: number,
  transferAmount: number
): UpiFeeCalculation {
  const cleanBefore = Math.max(0, Number(monthlyOutgoingBefore) || 0);
  const cleanAmt = Math.max(0, Number(transferAmount) || 0);

  if (cleanAmt <= 0) {
    const freeRem = Math.max(0, MONTHLY_UPI_FREE_THRESHOLD_INR - cleanBefore);
    return {
      amount: 0,
      fee_amount: 0,
      total_debited: 0,
      taxable_amount: 0,
      cumulative_before: cleanBefore,
      cumulative_after: cleanBefore,
      free_threshold: MONTHLY_UPI_FREE_THRESHOLD_INR,
      free_remaining_before: Math.round(freeRem * 100) / 100,
      free_remaining_after: Math.round(freeRem * 100) / 100,
      fee_applied: false,
      fee_note: "No transfer amount.",
    };
  }

  const freeRemBefore = Math.max(0, MONTHLY_UPI_FREE_THRESHOLD_INR - cleanBefore);
  const cumulativeAfter = cleanBefore + cleanAmt;
  const freeRemAfter = Math.max(0, MONTHLY_UPI_FREE_THRESHOLD_INR - cumulativeAfter);
  const taxableAmount = Math.max(0, cleanAmt - freeRemBefore);

  if (taxableAmount <= 0) {
    return {
      amount: cleanAmt,
      fee_amount: 0,
      total_debited: cleanAmt,
      taxable_amount: 0,
      cumulative_before: cleanBefore,
      cumulative_after: Math.round(cumulativeAfter * 100) / 100,
      free_threshold: MONTHLY_UPI_FREE_THRESHOLD_INR,
      free_remaining_before: Math.round(freeRemBefore * 100) / 100,
      free_remaining_after: Math.round(freeRemAfter * 100) / 100,
      fee_applied: false,
      fee_note: "Standard UPI transfer settled.",
    };
  }

  const isMerchant = role === "shopkeeper";
  const rate = isMerchant ? MERCHANT_UPI_MICRO_FEE_RATE : STUDENT_UPI_MICRO_FEE_RATE;
  const minFee = isMerchant ? MERCHANT_UPI_MICRO_FEE_MIN_INR : STUDENT_UPI_MICRO_FEE_MIN_INR;
  const maxFee = isMerchant ? MERCHANT_UPI_MICRO_FEE_MAX_INR : STUDENT_UPI_MICRO_FEE_MAX_INR;

  const rawFee = taxableAmount * rate;
  const clampedFee = Math.min(maxFee, Math.max(minFee, Math.round(rawFee * 100) / 100));
  const totalDebited = Math.round((cleanAmt + clampedFee) * 100) / 100;

  return {
    amount: cleanAmt,
    fee_amount: clampedFee,
    total_debited: totalDebited,
    taxable_amount: Math.round(taxableAmount * 100) / 100,
    cumulative_before: cleanBefore,
    cumulative_after: Math.round(cumulativeAfter * 100) / 100,
    free_threshold: MONTHLY_UPI_FREE_THRESHOLD_INR,
    free_remaining_before: Math.round(freeRemBefore * 100) / 100,
    free_remaining_after: 0,
    fee_applied: true,
    fee_note: "UPI platform processing fee applied.",
  };
}

export const calculateStudentUpiFee = calculateMonthlyUpiFee;

export interface DailyCompletionTrendPoint {
  date: string; // YYYY-MM-DD
  label: string; // e.g., Nov 28
  daily_avg: number | null;
  rolling_avg: number | null;
  report_count: number;
}

export interface TrendReportInput {
  progress_percent: number;
  created_at: Date | string;
}

const MONTH_SHORT = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

export function build30DayCompletionTrend(
  reports: TrendReportInput[],
  nowDate: Date = new Date()
): DailyCompletionTrendPoint[] {
  const buckets = new Map<string, { sum: number; count: number }>();

  for (const r of reports) {
    const dt = r.created_at instanceof Date ? r.created_at : new Date(r.created_at);
    if (Number.isNaN(dt.getTime())) continue;
    const key = dt.toISOString().split("T")[0];
    const clamped = Math.max(0, Math.min(100, Number(r.progress_percent) || 0));
    const cur = buckets.get(key) || { sum: 0, count: 0 };
    cur.sum += clamped;
    cur.count += 1;
    buckets.set(key, cur);
  }

  // Generate 30 consecutive UTC calendar dates ending on nowDate
  const endUtc = Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), nowDate.getUTCDate());
  const points: DailyCompletionTrendPoint[] = [];
  let runningSum = 0;
  let runningCount = 0;

  for (let offset = 29; offset >= 0; offset--) {
    const dayDate = new Date(endUtc - offset * 24 * 60 * 60 * 1000);
    const iso = dayDate.toISOString().split("T")[0];
    const label = `${MONTH_SHORT[dayDate.getUTCMonth()]} ${dayDate.getUTCDate()}`;
    const b = buckets.get(iso);

    if (b && b.count > 0) {
      runningSum += b.sum;
      runningCount += b.count;
      points.push({
        date: iso,
        label,
        daily_avg: Math.round((b.sum / b.count) * 10) / 10,
        rolling_avg: Math.round((runningSum / runningCount) * 10) / 10,
        report_count: b.count,
      });
    } else {
      points.push({
        date: iso,
        label,
        daily_avg: null,
        rolling_avg: runningCount > 0 ? Math.round((runningSum / runningCount) * 10) / 10 : null,
        report_count: 0,
      });
    }
  }

  return points;
}

export function normalizeUtrNumber(raw: string): string {
  return String(raw || "")
    .trim()
    .replace(/[\s-]/g, "");
}

export function isValidUtrNumber(raw: string): boolean {
  const clean = normalizeUtrNumber(raw);
  return /^\d{12}$/.test(clean);
}

export function buildUpiPaymentUri(params: {
  pa: string;
  pn: string;
  am?: number;
  tr?: string;
  tn?: string;
}): string {
  const q = new URLSearchParams();
  q.set("pa", params.pa.trim());
  q.set("pn", params.pn.trim() || "PocketShift");
  if (typeof params.am === "number" && Number.isFinite(params.am) && params.am > 0) {
    q.set("am", params.am.toFixed(2));
  }
  q.set("cu", "INR");
  if (params.tr) q.set("tr", params.tr.trim());
  if (params.tn) q.set("tn", params.tn.trim());
  return `upi://pay?${q.toString()}`;
}

export interface ParsedUpiPayload {
  upiId: string | null;
  payeeName: string | null;
  amount: number | null;
  note: string | null;
}

export function parseUpiQrPayload(raw: string): ParsedUpiPayload {
  const text = String(raw || "").trim();
  if (!text) return { upiId: null, payeeName: null, amount: null, note: null };

  if (text.toLowerCase().startsWith("upi://")) {
    try {
      const queryPart = text.split("?")[1] || "";
      const params = new URLSearchParams(queryPart);
      const pa = (params.get("pa") || "").trim();
      const pn = (params.get("pn") || "").trim() || null;
      const amRaw = params.get("am");
      const am = amRaw ? Number(amRaw) : null;
      const tn = (params.get("tn") || "").trim() || null;
      return {
        upiId: pa.includes("@") ? pa : null,
        payeeName: pn,
        amount: am !== null && Number.isFinite(am) && am > 0 ? am : null,
        note: tn,
      };
    } catch {
      return { upiId: null, payeeName: null, amount: null, note: null };
    }
  }

  const handleMatch = text.match(/[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}/);
  if (handleMatch) {
    return {
      upiId: handleMatch[0],
      payeeName: null,
      amount: null,
      note: null,
    };
  }

  return { upiId: null, payeeName: null, amount: null, note: null };
}

export interface ProgressAnalyticsInput {
  progress_percent: number;
  hours_logged: number;
  status: string;
}

export function calculateProgressAnalytics(reports: ProgressAnalyticsInput[]) {
  const totalReports = reports.length;
  if (totalReports === 0) {
    return {
      total_reports: 0,
      total_hours: 0,
      avg_progress: 0,
      approved_count: 0,
      revision_count: 0,
      pending_review_count: 0,
    };
  }

  let totalHours = 0;
  let totalProgress = 0;
  let approvedCount = 0;
  let revisionCount = 0;
  let pendingReviewCount = 0;

  for (const r of reports) {
    totalHours += Number(r.hours_logged) || 0;
    totalProgress += Math.max(0, Math.min(100, Number(r.progress_percent) || 0));
    if (r.status === "approved") approvedCount++;
    else if (r.status === "revision_requested") revisionCount++;
    else pendingReviewCount++;
  }

  return {
    total_reports: totalReports,
    total_hours: Math.round(totalHours * 100) / 100,
    avg_progress: Math.round(totalProgress / totalReports),
    approved_count: approvedCount,
    revision_count: revisionCount,
    pending_review_count: pendingReviewCount,
  };
}

export function isIsoDateInRange(
  timestampInput: Date | string | null | undefined,
  fromDate?: string | null,
  toDate?: string | null
): boolean {
  const cleanFrom = String(fromDate || "").trim();
  const cleanTo = String(toDate || "").trim();
  if (!cleanFrom && !cleanTo) return true;
  if (!timestampInput) return false;
  const timestampStr =
    timestampInput instanceof Date
      ? Number.isNaN(timestampInput.getTime())
        ? ""
        : timestampInput.toISOString()
      : String(timestampInput).trim();
  if (!timestampStr) return false;
  const isoDayMatch = timestampStr.match(/^(\d{4}-\d{2}-\d{2})/);
  const dayStr = isoDayMatch
    ? isoDayMatch[1]
    : (() => {
        const parsed = new Date(timestampStr);
        return Number.isNaN(parsed.getTime()) ? "" : parsed.toISOString().slice(0, 10);
      })();
  if (!dayStr) return false;
  if (cleanFrom && dayStr < cleanFrom) return false;
  if (cleanTo && dayStr > cleanTo) return false;
  return true;
}

export function escapeCsvCell(value: unknown): string {
  const str = String(value == null ? "" : value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export interface FreePassCandidate {
  id: number;
  code: string;
  role: "student" | "shopkeeper" | "both";
  target_phone: string | null;
  target_email: string | null;
  max_uses: number;
  used_count: number;
  auto_approve_kyc: boolean;
  active: boolean;
}

export interface FreePassMatchResult {
  waived: boolean;
  reason: "owner_test_mode" | "pass_code" | "allowlist_contact" | null;
  passId: number | null;
  passCode: string | null;
  autoApproveKyc: boolean;
  invalidCodeError?: string;
}

function normalizePhoneDigits(phone: string | null | undefined): string {
  const digits = String(phone || "").replace(/\D/g, "");
  return digits.length > 10 ? digits.slice(-10) : digits;
}

export function matchFreeRegistrationPass(params: {
  role: "student" | "shopkeeper";
  phone: string;
  email: string | null;
  enteredCode?: string | null;
  testModeEnabled: boolean;
  testModeAutoKyc: boolean;
  passes: FreePassCandidate[];
}): FreePassMatchResult {
  const cleanCode = String(params.enteredCode || "").trim().toUpperCase();
  const cleanPhone = normalizePhoneDigits(params.phone);
  const cleanEmail = String(params.email || "").trim().toLowerCase();

  // 1. If user explicitly entered a pass code, validate it directly first
  if (cleanCode) {
    const matched = params.passes.find((p) => p.code.trim().toUpperCase() === cleanCode);
    if (!matched) {
      return {
        waived: false,
        reason: null,
        passId: null,
        passCode: null,
        autoApproveKyc: false,
        invalidCodeError: "Invalid Free Registration Code. Check the code or leave it blank.",
      };
    }
    if (!matched.active) {
      return {
        waived: false,
        reason: null,
        passId: null,
        passCode: null,
        autoApproveKyc: false,
        invalidCodeError: "This Free Registration Code has been revoked by the admin.",
      };
    }
    if (matched.role !== "both" && matched.role !== params.role) {
      const expected = matched.role === "shopkeeper" ? "Merchant" : "Student";
      return {
        waived: false,
        reason: null,
        passId: null,
        passCode: null,
        autoApproveKyc: false,
        invalidCodeError: `This Free Registration Code is only valid for ${expected} accounts.`,
      };
    }
    if (matched.used_count >= matched.max_uses) {
      return {
        waived: false,
        reason: null,
        passId: null,
        passCode: null,
        autoApproveKyc: false,
        invalidCodeError: "This Free Registration Code has reached its maximum redemptions.",
      };
    }
    if (matched.target_phone && normalizePhoneDigits(matched.target_phone) !== cleanPhone) {
      return {
        waived: false,
        reason: null,
        passId: null,
        passCode: null,
        autoApproveKyc: false,
        invalidCodeError: "This Free Registration Code is reserved for a different mobile number.",
      };
    }
    if (matched.target_email && matched.target_email.trim().toLowerCase() !== cleanEmail) {
      return {
        waived: false,
        reason: null,
        passId: null,
        passCode: null,
        autoApproveKyc: false,
        invalidCodeError: "This Free Registration Code is reserved for a different email address.",
      };
    }
    return {
      waived: true,
      reason: "pass_code",
      passId: matched.id,
      passCode: matched.code,
      autoApproveKyc: Boolean(matched.auto_approve_kyc),
    };
  }

  // 2. Check phone/email allowlist passes automatically (no code typing required)
  for (const p of params.passes) {
    if (!p.active || p.used_count >= p.max_uses) continue;
    if (p.role !== "both" && p.role !== params.role) continue;
    const phoneMatch =
      Boolean(p.target_phone) &&
      Boolean(cleanPhone) &&
      normalizePhoneDigits(p.target_phone || "") === cleanPhone;
    const emailMatch =
      Boolean(p.target_email) &&
      Boolean(cleanEmail) &&
      (p.target_email || "").trim().toLowerCase() === cleanEmail;
    if (phoneMatch || emailMatch) {
      return {
        waived: true,
        reason: "allowlist_contact",
        passId: p.id,
        passCode: p.code,
        autoApproveKyc: Boolean(p.auto_approve_kyc),
      };
    }
  }

  // 3. Global Owner Free Registration Test Mode (instant free testing without direct admin entry)
  if (params.testModeEnabled) {
    return {
      waived: true,
      reason: "owner_test_mode",
      passId: null,
      passCode: null,
      autoApproveKyc: Boolean(params.testModeAutoKyc),
    };
  }

  return {
    waived: false,
    reason: null,
    passId: null,
    passCode: null,
    autoApproveKyc: false,
  };
}

