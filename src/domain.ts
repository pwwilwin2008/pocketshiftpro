export type SubscriptionStatus = "inactive" | "active" | "expired";
export type SubscriptionPlanType =
  | "student_monthly_100"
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
    planHint === "admin_free_annual" ? "admin_free_annual" : "student_monthly_100";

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

export type ComplaintSeverity = "none" | "minor" | "major" | "unverified";
export type MerchantEnforcementAction =
  | "none"
  | "unverified_no_penalty"
  | "minor_warning_logged"
  | "suspended_1_year"
  | "banned_permanently";

export interface ShopComplaintEvaluationInput {
  stars: number; // 0 to 5 (0 = problem faced, 5 = happy with shop)
  problemFromMerchantSide: boolean;
  isBigProblem: boolean;
  privateReason: string;
  hasShiftRelationship: boolean; // student applied to or worked on a shift with this merchant
  priorMajorStrikes: number; // 0 = no prior major strike, >= 1 = repeat case from same merchant
  nowMs?: number;
}

export interface ShopComplaintEvaluationResult {
  stars: number;
  is_zero_star: boolean;
  is_five_star: boolean;
  is_credible: boolean;
  credibility_score: number; // 0 to 100
  severity: ComplaintSeverity;
  detected_categories: string[];
  action_taken: MerchantEnforcementAction;
  new_strike_count: number;
  vacancy_suspended_until: string | null;
  permanently_banned: boolean;
  account_suspended: boolean;
  ai_public_verdict: string;
  merchant_policy_notice: string | null;
}

const MAJOR_MISCONDUCT_PATTERNS: Array<{ category: string; regex: RegExp }> = [
  {
    category: "Unpaid Wages / Payment Refusal",
    regex: /\b(not\s+paid|no\s+pay|refused\s+to\s+pay|unpaid|cheated|scam|fraud|stole|withheld\s+pay|less\s+money|salary|payment\s+issue|did\s+not\s+pay|didn't\s+pay|money\s+not\s+given|fake\s+pay|asking\s+money|asked\s+for\s+deposit|registration\s+fee)\b/i,
  },
  {
    category: "Harassment / Abusive Conduct",
    regex: /\b(harass|harassed|harassment|abuse|abused|abusive|threat|threatened|shouted|yelled|insult|misbehav|unsafe|danger|dangerous|assault|stalking|inappropriate|bad\s+touch|violence|intimidat|bully|forced)\b/i,
  },
  {
    category: "Labor Misuse / Illegal Conditions",
    regex: /\b(misuse|misusing|illegal|overtime\s+without|12\s+hours|14\s+hours|locked|confiscated|took\s+my\s+id|fake\s+shop|fake\s+job|wrong\s+work|exploitat|child\s+labour|unlawful|blackmail|extort)\b/i,
  },
];

const SPAM_OR_GIBBERISH_REGEX = /^(test|testing|abc|asdf|qwerty|123+|none|nil|na|n\/a|ok|good|bad|nothing|idk|\.+|-+)$/i;

export function hasRepeatedCharGibberish(text: string): boolean {
  const clean = text.replace(/\s+/g, "").toLowerCase();
  if (clean.length < 6) return true;
  if (/(.)\1{4,}/.test(clean)) return true;
  const uniqueChars = new Set(clean.split("")).size;
  return uniqueChars <= 3;
}

/**
 * Pure deterministic evaluator for Student Shop Ratings (0★ to 5★) and
 * AI Complaint Truth Verification + Progressive 2-Strike Merchant Enforcement:
 * - 5★ (or 1★–4★): Happy / standard review -> updates shop rating, no penalty.
 * - 0★ (Problem faced):
 *   1. Verifies if the complaint is true/credible (must not be spam/gibberish, must describe a real
 *      problem from the merchant's side with factual detail, and checks shift/application context).
 *   2. If credible & big problem from merchant's side:
 *      - 1st violation (priorMajorStrikes === 0): Suspends merchant from posting any vacancy
 *        for 1 Year (365 days).
 *      - 2nd violation / repeat case from the same merchant (priorMajorStrikes >= 1):
 *        Blocks and permanently suspends the merchant from the website and app.
 */
export function evaluateShopRatingAndComplaint(
  input: ShopComplaintEvaluationInput
): ShopComplaintEvaluationResult {
  const nowMs = input.nowMs ?? Date.now();
  const clampedStars = Math.max(0, Math.min(5, Math.round(Number(input.stars) || 0)));
  const cleanReason = String(input.privateReason || "").trim();
  const priorStrikes = Math.max(0, Math.floor(Number(input.priorMajorStrikes) || 0));

  // Case 1: Positive or standard rating (1★ to 5★)
  if (clampedStars >= 1) {
    return {
      stars: clampedStars,
      is_zero_star: false,
      is_five_star: clampedStars === 5,
      is_credible: true,
      credibility_score: 95,
      severity: "none",
      detected_categories: [],
      action_taken: "none",
      new_strike_count: priorStrikes,
      vacancy_suspended_until: null,
      permanently_banned: false,
      account_suspended: false,
      ai_public_verdict:
        clampedStars === 5
          ? "5★ Happy Shop Rating recorded! Thank you for supporting trusted student employers."
          : `${clampedStars}★ Shop Rating recorded.`,
      merchant_policy_notice: null,
    };
  }

  // Case 2: 0★ Review — Student faced a problem
  const wordCount = cleanReason.split(/\s+/).filter(Boolean).length;
  const isSpam =
    cleanReason.length < 15 ||
    wordCount < 4 ||
    SPAM_OR_GIBBERISH_REGEX.test(cleanReason) ||
    hasRepeatedCharGibberish(cleanReason);

  const matchedCategories: string[] = [];
  for (const pat of MAJOR_MISCONDUCT_PATTERNS) {
    if (pat.regex.test(cleanReason)) {
      matchedCategories.push(pat.category);
    }
  }

  // Calculate truth/credibility score
  let credibilityScore = 0;
  if (!isSpam) {
    credibilityScore += 45;
    if (input.hasShiftRelationship) credibilityScore += 25;
    if (cleanReason.length >= 35 && wordCount >= 7) credibilityScore += 15;
    if (matchedCategories.length > 0) credibilityScore += 15;
  }
  credibilityScore = Math.min(100, credibilityScore);

  // If the student says the problem was NOT from the merchant's side, or if the reason is spam/unverified:
  if (!input.problemFromMerchantSide || isSpam || credibilityScore < 60) {
    return {
      stars: 0,
      is_zero_star: true,
      is_five_star: false,
      is_credible: false,
      credibility_score: credibilityScore,
      severity: "unverified",
      detected_categories: matchedCategories,
      action_taken: "unverified_no_penalty",
      new_strike_count: priorStrikes,
      vacancy_suspended_until: null,
      permanently_banned: false,
      account_suspended: false,
      ai_public_verdict: !input.problemFromMerchantSide
        ? "0★ feedback logged privately. Because you indicated the issue was not from the merchant's side, no suspension penalty was applied to the shop."
        : "0★ report saved privately, but our AI Truth Verification could not confirm sufficient factual detail to suspend the merchant. Please provide specific incident details (minimum 4 words / 15 characters) if the merchant misused PocketShift.",
      merchant_policy_notice: null,
    };
  }

  // Determine whether it is a Big/Major problem vs Minor issue
  const isMajorMisconduct = Boolean(input.isBigProblem || matchedCategories.length > 0);

  if (!isMajorMisconduct) {
    return {
      stars: 0,
      is_zero_star: true,
      is_five_star: false,
      is_credible: true,
      credibility_score: credibilityScore,
      severity: "minor",
      detected_categories: matchedCategories.length ? matchedCategories : ["Minor Workplace Issue"],
      action_taken: "minor_warning_logged",
      new_strike_count: priorStrikes,
      vacancy_suspended_until: null,
      permanently_banned: false,
      account_suspended: false,
      ai_public_verdict:
        "AI Safety Analysis verified a minor shop issue. Your reason remains 100% private and a compliance warning has been logged on the merchant's internal record.",
      merchant_policy_notice:
        "PocketShift AI Safety Notice: A compliance warning was logged on your merchant account. Please maintain fair, respectful working conditions for students.",
    };
  }

  // Verified BIG Problem from Merchant's side -> Progressive 2-Strike Enforcement
  const newStrikes = priorStrikes + 1;
  const oneYearMs = 365 * 24 * 60 * 60 * 1000;
  const suspendedUntilIso = new Date(nowMs + oneYearMs).toISOString();
  const suspendedUntilDateLabel = suspendedUntilIso.split("T")[0];

  if (priorStrikes === 0) {
    // 1st Verified Big Problem -> Suspend merchant from posting any vacancy for 1 Year (365 days)
    return {
      stars: 0,
      is_zero_star: true,
      is_five_star: false,
      is_credible: true,
      credibility_score: credibilityScore,
      severity: "major",
      detected_categories: matchedCategories.length
        ? matchedCategories
        : ["Serious Merchant Misconduct"],
      action_taken: "suspended_1_year",
      new_strike_count: newStrikes,
      vacancy_suspended_until: suspendedUntilIso,
      permanently_banned: false,
      account_suspended: false,
      ai_public_verdict: `AI Safety Engine verified a serious problem from the merchant's side (Strike 1 of 2). Your private reason is strictly hidden from the merchant. The merchant has been automatically suspended from posting any vacancy on PocketShift for 1 Year (until ${suspendedUntilDateLabel}).`,
      merchant_policy_notice: `1-Year Vacancy Posting Suspension (Strike 1 of 2): Due to a verified student safety/policy violation analyzed by PocketShift AI, your account is suspended from posting any vacancies until ${suspendedUntilDateLabel}. A repeat violation will result in permanent account termination.`,
    };
  }

  // 2nd Verified Big Problem (Repeat Case from same merchant) -> Block & Permanently Suspend from website and app
  return {
    stars: 0,
    is_zero_star: true,
    is_five_star: false,
    is_credible: true,
    credibility_score: credibilityScore,
    severity: "major",
    detected_categories: matchedCategories.length
      ? matchedCategories
      : ["Repeat Serious Merchant Misconduct"],
    action_taken: "banned_permanently",
    new_strike_count: newStrikes,
    vacancy_suspended_until: suspendedUntilIso,
    permanently_banned: true,
    account_suspended: true,
    ai_public_verdict:
      "AI Safety Engine verified a repeat serious problem from this merchant (Strike 2 of 2). Your private reason remains 100% confidential. Because this merchant committed a repeat violation after a prior suspension, their account has been permanently blocked and suspended from PocketShift.",
    merchant_policy_notice:
      "Permanent Account Suspension (Strike 2 of 2): Your merchant account has been permanently blocked and suspended from the PocketShift website and app due to a repeat verified student safety/policy violation.",
  };
}

export const STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR = 100;
export const STUDENT_MONTHLY_CYCLE_DAYS = 30;
export const REFERRAL_GLOBAL_UNLOCK_20_MIN = 30;
export const REFERRAL_GLOBAL_UNLOCK_20_MAX = 45;
export const REFERRAL_GLOBAL_UNLOCK_20_THRESHOLD = REFERRAL_GLOBAL_UNLOCK_20_MIN;
export const REFERRAL_STUDENT_MILESTONE_TRIGGER = 10; // More than 10 -> 11th referral awards ₹25 once, then restarts from 1st

export function generateStudentReferralCode(userId: number, phone: string): string {
  const digits = String(phone || "").replace(/\D/g, "");
  const suffix = digits.length >= 4 ? digits.slice(-4) : String(1000 + (userId % 9000));
  return `PSREF${userId}${suffix}`;
}

/**
 * Picks the next randomized platform referral reset threshold in [30, 45] inclusive
 * (not fixed at 30 — varies dynamically between 30 and 40–45 referrals per cycle).
 */
export function pickNextGlobalReferralResetThreshold(randomRoll?: number): number {
  const roll =
    typeof randomRoll === "number" && Number.isFinite(randomRoll)
      ? Math.max(0, Math.min(0.999999, randomRoll))
      : Math.random();
  const span = REFERRAL_GLOBAL_UNLOCK_20_MAX - REFERRAL_GLOBAL_UNLOCK_20_MIN + 1; // 16 values: 30..45
  return REFERRAL_GLOBAL_UNLOCK_20_MIN + Math.floor(roll * span);
}

export interface StudentReferralRewardInput {
  globalReferralsBefore: number; // Lifetime total successful referrals across ALL students before this one
  globalCycleCountBefore?: number; // Current platform cycle count toward the randomized 30–45 ₹20 reset threshold
  globalResetThreshold?: number; // Active randomized threshold in [30, 45] for this cycle (defaults to 30 if omitted)
  studentCycleCountBefore: number; // Current cycle count for this referring student (0..10)
  randomRoll?: number; // Optional [0, 1) roll for deterministic ₹5–₹15 selection in tests
  nextThresholdRoll?: number; // Optional [0, 1) roll for deterministic next 30–45 threshold in tests
}

export interface StudentReferralRewardResult {
  reward_amount_inr: number;
  tier: "standard_5_to_15" | "unlocked_20_after_30_global" | "milestone_25_over_10";
  global_referral_number: number;
  global_cycle_step_completed: number;
  next_global_cycle_count: number; // Resets to 0 once the randomized 30–45 threshold is reached
  current_global_reset_threshold: number; // Active threshold in [30, 45]
  next_global_reset_threshold: number; // Fresh random threshold in [30, 45] when cycle resets
  global_cycle_reset: boolean;
  student_cycle_step_completed: number; // 1..11
  next_student_cycle_count: number; // 1..10, or resets to 0 after 11th (₹25) so next referral restarts from 1st
  restarted_cycle: boolean;
  unlocked_20_tier_active: boolean;
  credit_type: "pocket_shift_credits_subscription_only";
  withdrawable_as_cash: false;
  note: string;
}

/**
 * Pure RBI-compliant Student Referral & Earn Reward Calculator:
 * - Credits go automatically to "Pocket Shift Credits" (usable ONLY for ₹100/month subscription,
 *   NEVER withdrawable as cash -> 100% RBI-legal at ₹0 license cost).
 * - Platform ₹20 cycle (resets after every 30 to 45 referrals):
 *   - Each cycle has a randomized target between 30 and 45 referrals (not fixed at 30).
 *   - Before reaching that 30–45 target, normal referrals strictly award ₹5 to ₹15.
 *   - Upon reaching the 30–45 target, awards ₹20 and immediately resets the platform cycle
 *     counter back to 0 with a fresh randomized target in [30, 45] for the next cycle.
 * - Milestone bonus: If the SAME student refers MORE THAN 10 students (step 11 of their cycle):
 *   - Awards ₹25 for 1 time, then restarts their personal cycle from 1st (`next_student_cycle_count = 0`).
 */
export function calculateStudentReferralReward(
  input: StudentReferralRewardInput
): StudentReferralRewardResult {
  const globalBefore = Math.max(0, Math.floor(Number(input.globalReferralsBefore) || 0));
  const globalCycleBefore = Math.max(
    0,
    Math.floor(
      typeof input.globalCycleCountBefore === "number" && Number.isFinite(input.globalCycleCountBefore)
        ? input.globalCycleCountBefore
        : globalBefore
    )
  );
  const rawThreshold =
    typeof input.globalResetThreshold === "number" && Number.isFinite(input.globalResetThreshold)
      ? Math.floor(input.globalResetThreshold)
      : REFERRAL_GLOBAL_UNLOCK_20_MIN;
  const activeThreshold = Math.max(
    REFERRAL_GLOBAL_UNLOCK_20_MIN,
    Math.min(REFERRAL_GLOBAL_UNLOCK_20_MAX, rawThreshold)
  );

  const cycleBefore = Math.max(0, Math.floor(Number(input.studentCycleCountBefore) || 0));
  const globalNumber = globalBefore + 1;
  const globalCycleStep = globalCycleBefore + 1;
  const stepCompleted = cycleBefore + 1;
  const reachedGlobalReset = globalCycleStep >= activeThreshold;
  const nextGlobalThreshold = reachedGlobalReset
    ? pickNextGlobalReferralResetThreshold(input.nextThresholdRoll)
    : activeThreshold;
  const nextGlobalCycleCount = reachedGlobalReset ? 0 : globalCycleStep;

  // Deterministic pseudo-random roll in [0, 1) if not explicitly supplied
  const roll =
    typeof input.randomRoll === "number" && Number.isFinite(input.randomRoll)
      ? Math.max(0, Math.min(0.999999, input.randomRoll))
      : ((globalNumber * 37 + stepCompleted * 17) % 100) / 100;

  // Rule 1: Same student refers MORE than 10 students (11th referral in cycle) -> ₹25 once, then restart from 1st
  if (stepCompleted > REFERRAL_STUDENT_MILESTONE_TRIGGER) {
    return {
      reward_amount_inr: 25,
      tier: "milestone_25_over_10",
      global_referral_number: globalNumber,
      global_cycle_step_completed: globalCycleStep,
      next_global_cycle_count: nextGlobalCycleCount,
      current_global_reset_threshold: activeThreshold,
      next_global_reset_threshold: nextGlobalThreshold,
      global_cycle_reset: reachedGlobalReset,
      student_cycle_step_completed: stepCompleted,
      next_student_cycle_count: 0, // Restart from 1st on next referral
      restarted_cycle: true,
      unlocked_20_tier_active: reachedGlobalReset,
      credit_type: "pocket_shift_credits_subscription_only",
      withdrawable_as_cash: false,
      note: "₹25 Direct Bonus earned! Credited automatically to your Pocket Shift Credits.",
    };
  }

  // Rule 2: Platform referral cycle reached its randomized 30–45 threshold -> award ₹20 and reset cycle to 0
  if (reachedGlobalReset) {
    return {
      reward_amount_inr: 20,
      tier: "unlocked_20_after_30_global",
      global_referral_number: globalNumber,
      global_cycle_step_completed: globalCycleStep,
      next_global_cycle_count: 0,
      current_global_reset_threshold: activeThreshold,
      next_global_reset_threshold: nextGlobalThreshold,
      global_cycle_reset: true,
      student_cycle_step_completed: stepCompleted,
      next_student_cycle_count: stepCompleted,
      restarted_cycle: false,
      unlocked_20_tier_active: true,
      credit_type: "pocket_shift_credits_subscription_only",
      withdrawable_as_cash: false,
      note: "Earned ₹20 Referral Bonus! Credited automatically to your Pocket Shift Credits.",
    };
  }

  // Rule 3: Standard reward — strictly ₹5 to ₹15 while building toward the randomized 30–45 cycle target
  const scaled = Math.floor(roll * 11); // 0..10
  const amount5to15 = Math.max(5, Math.min(15, 5 + scaled));
  return {
    reward_amount_inr: amount5to15,
    tier: "standard_5_to_15",
    global_referral_number: globalNumber,
    global_cycle_step_completed: globalCycleStep,
    next_global_cycle_count: globalCycleStep,
    current_global_reset_threshold: activeThreshold,
    next_global_reset_threshold: activeThreshold,
    global_cycle_reset: false,
    student_cycle_step_completed: stepCompleted,
    next_student_cycle_count: stepCompleted,
    restarted_cycle: false,
    unlocked_20_tier_active: false,
    credit_type: "pocket_shift_credits_subscription_only",
    withdrawable_as_cash: false,
    note: `Earned ₹${amount5to15} Referral Bonus! Credited automatically to your Pocket Shift Credits.`,
  };
}

export interface CreditSubscriptionRedemptionResult {
  subscription_price_inr: number;
  credits_available: number;
  credits_applied: number;
  remaining_upi_payable: number;
  remaining_credits_after: number;
  fully_covered_by_credits: boolean;
}

export function calculateCreditSubscriptionRedemption(
  creditsAvailable: number,
  subscriptionFeeInr: number = STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
): CreditSubscriptionRedemptionResult {
  const cleanCredits = Math.max(0, Math.floor(Number(creditsAvailable) || 0));
  const fee = Math.max(1, Math.floor(Number(subscriptionFeeInr) || STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR));
  const applied = Math.min(cleanCredits, fee);
  const remainingPayable = Math.max(0, fee - applied);
  const remainingCredits = Math.max(0, cleanCredits - applied);

  return {
    subscription_price_inr: fee,
    credits_available: cleanCredits,
    credits_applied: applied,
    remaining_upi_payable: remainingPayable,
    remaining_credits_after: remainingCredits,
    fully_covered_by_credits: remainingPayable === 0,
  };
}

export interface StudentReferralWalletBreakdown {
  total_referral_wallet_inr: number;
  renewal_reserve_cap_inr: number;
  reserved_for_renewal_inr: number; // First ₹100 locked exclusively for next month renewal (cannot be withdrawn)
  withdrawable_available_inr: number; // Anything above ₹100 — can be withdrawn or spent for any purpose
  shortfall_for_next_renewal_inr: number;
}

/**
 * Computes the student's Referral Wallet split:
 * - The first ₹100 cannot be withdrawn and is reserved solely for next month's ₹100/month renewal.
 * - Any amount above ₹100 can be withdrawn to bank UPI or used for any purpose.
 */
export function calculateStudentReferralWalletBreakdown(
  walletBalanceInr: number,
  renewalFeeInr: number = STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
): StudentReferralWalletBreakdown {
  const round2 = (n: number) => Math.round(n * 100) / 100;
  const total = Math.max(0, round2(Number(walletBalanceInr) || 0));
  const cap = Math.max(1, round2(Number(renewalFeeInr) || STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR));
  const reserved = Math.min(total, cap);
  const withdrawable = Math.max(0, round2(total - cap));
  const shortfall = Math.max(0, round2(cap - reserved));

  return {
    total_referral_wallet_inr: total,
    renewal_reserve_cap_inr: cap,
    reserved_for_renewal_inr: reserved,
    withdrawable_available_inr: withdrawable,
    shortfall_for_next_renewal_inr: shortfall,
  };
}

export interface AutoRenewalSplitInput {
  walletBalanceInr: number;
  autopayEnabled: boolean;
  autopayUpiId: string | null;
  subscriptionFeeInr?: number;
}

export type AutoRenewalSplitMode =
  | "wallet_full_100"
  | "wallet_plus_autopay_split"
  | "autopay_full_100"
  | "needs_autopay_for_balance";

export interface AutoRenewalSplitResult {
  can_auto_renew: boolean;
  mode: AutoRenewalSplitMode;
  subscription_fee_inr: number;
  wallet_deducted_inr: number;
  autopay_deducted_inr: number;
  remaining_wallet_after_inr: number;
  autopay_upi_id: string | null;
  summary: string;
}

/**
 * Calculates how a ₹100 monthly subscription renewal is automatically paid:
 * 1. If wallet already has >= ₹100: deduct ₹100 from wallet (₹0 from UPI Auto-Pay).
 * 2. If wallet has ₹10 or ₹20 (0 < wallet < 100): deduct full wallet amount + remaining balance via UPI Auto-Pay.
 * 3. If wallet has ₹0: deduct full ₹100 via UPI Auto-Pay.
 */
export function calculateAutoRenewalSplit(input: AutoRenewalSplitInput): AutoRenewalSplitResult {
  const round2 = (n: number) => Math.round(n * 100) / 100;
  const fee = Math.max(
    1,
    round2(Number(input.subscriptionFeeInr) || STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR)
  );
  const wallet = Math.max(0, round2(Number(input.walletBalanceInr) || 0));
  const upiId = (input.autopayUpiId || "").trim() || null;
  const hasValidAutopay = Boolean(input.autopayEnabled && upiId && upiId.includes("@"));

  if (wallet >= fee) {
    const remainingWallet = Math.max(0, round2(wallet - fee));
    return {
      can_auto_renew: true,
      mode: "wallet_full_100",
      subscription_fee_inr: fee,
      wallet_deducted_inr: fee,
      autopay_deducted_inr: 0,
      remaining_wallet_after_inr: remainingWallet,
      autopay_upi_id: upiId,
      summary: `₹${fee} automatically deducted from your referral wallet (₹0 charged to UPI Auto-Pay).`,
    };
  }

  const walletPart = Math.min(wallet, fee);
  const autopayPart = Math.max(0, round2(fee - walletPart));

  if (hasValidAutopay) {
    const mode: AutoRenewalSplitMode =
      walletPart > 0 ? "wallet_plus_autopay_split" : "autopay_full_100";
    const summary =
      walletPart > 0
        ? `₹${walletPart} deducted from your referral wallet + remaining ₹${autopayPart} charged via UPI Auto-Pay (${upiId}).`
        : `₹${autopayPart} automatically charged via UPI Auto-Pay (${upiId}).`;
    return {
      can_auto_renew: true,
      mode,
      subscription_fee_inr: fee,
      wallet_deducted_inr: walletPart,
      autopay_deducted_inr: autopayPart,
      remaining_wallet_after_inr: 0,
      autopay_upi_id: upiId,
      summary,
    };
  }

  const summary =
    walletPart > 0
      ? `Wallet covers ₹${walletPart}; link UPI Auto-Pay to auto-pay the remaining ₹${autopayPart} on renewal.`
      : `Link UPI Auto-Pay to auto-pay ₹${fee} on monthly renewal (or earn ₹100 in referral wallet).`;
  return {
    can_auto_renew: false,
    mode: "needs_autopay_for_balance",
    subscription_fee_inr: fee,
    wallet_deducted_inr: walletPart,
    autopay_deducted_inr: autopayPart,
    remaining_wallet_after_inr: 0,
    autopay_upi_id: upiId,
    summary,
  };
}

export function computeMonthlyExpiryIso(
  currentExpiresAt: string | null,
  nowMs: number = Date.now()
): {
  startedAt: string;
  expiresAt: string;
} {
  const nowIso = new Date(nowMs).toISOString();
  const existingMs = currentExpiresAt ? Date.parse(currentExpiresAt) : NaN;
  const baseMs = !Number.isNaN(existingMs) && existingMs > nowMs ? existingMs : nowMs;
  const monthMs = STUDENT_MONTHLY_CYCLE_DAYS * 24 * 60 * 60 * 1000;
  return {
    startedAt: nowIso,
    expiresAt: new Date(baseMs + monthMs).toISOString(),
  };
}



