import { Router, type Request, type Response } from "express";
import QRCode from "qrcode";
import { analyzeShopComplaintWithAi } from "../ai.ts";
import { sanitizeStoredPosterImage } from "../anthropic_chat.ts";
import { requireAuth, type AuthenticatedRequest } from "../auth.ts";
import { buildUpiPaymentUri, isValidUtrNumber, normalizeUtrNumber } from "../domain.ts";
import { encryptSensitiveValue } from "../security.ts";
import {
  formatDateTime,
  isAccountSubscriptionActive,
  isMerchantVacancySuspended,
  isStudentSubscriptionActive,
  maskPhone,
  recordTransaction,
  saveStoreToDisk,
  store,
  type ShiftApplicationRecord,
  type ShiftRecord,
  type ShopReviewRecord,
} from "../store.ts";

export const shiftsRouter = Router();

function todayIsoDate(): string {
  return new Date().toISOString().split("T")[0];
}

function expirePastShifts(): void {
  const todayStr = todayIsoDate();
  let changed = false;
  for (const s of store.shifts.values()) {
    if (
      s.job_mode === "offline" &&
      (s.status === "open" || s.status === "assigned") &&
      s.shift_date &&
      s.shift_date < todayStr
    ) {
      s.status = "expired";
      changed = true;
    }
  }
  if (changed) saveStoreToDisk();
}

function getApplicationsForShift(shiftId: number): ShiftApplicationRecord[] {
  const result: ShiftApplicationRecord[] = [];
  for (const app of store.applications.values()) {
    if (app.shift_id === shiftId) result.push(app);
  }
  return result;
}

// CRITICAL PRIVACY RULE:
// includeArrivalOtp MUST ONLY be true for the owning merchant!
// Never expose start_otp to students or public open-shift listings.
function serializeShift(s: ShiftRecord, options?: { includeArrivalOtp?: boolean; includeMerchantPhone?: boolean }) {
  const shopkeeper = store.users.get(s.shopkeeper_id);
  const assignedStudent =
    s.assigned_student_id !== null ? store.users.get(s.assigned_student_id) : undefined;
  const appCount = getApplicationsForShift(s.id).length;

  const base = {
    id: s.id,
    job_mode: s.job_mode || "offline",
    shopkeeper_id: s.shopkeeper_id,
    shopkeeper_name: shopkeeper ? shopkeeper.business_name || shopkeeper.name : "Merchant",
    shopkeeper_kyc_verified: Boolean(
      shopkeeper && shopkeeper.kyc_verified && shopkeeper.kyc_status === "verified"
    ),
    shopkeeper_rating_average:
      shopkeeper && typeof shopkeeper.rating_average === "number"
        ? Math.round(shopkeeper.rating_average * 10) / 10
        : 5.0,
    shopkeeper_rating_count: shopkeeper ? Math.max(0, Number(shopkeeper.rating_count) || 0) : 0,
    shopkeeper_phone: options?.includeMerchantPhone && shopkeeper ? shopkeeper.phone : "",
    title: s.title,
    category: s.category,
    description: s.description,
    location: s.location,
    shift_date: s.shift_date || "Flexible / No Date",
    shift_time: s.shift_time,
    pay_amount: s.pay_amount,
    poster_image: s.poster_image || null,
    is_urgent_sos: s.is_urgent_sos,
    status: s.status,
    applicant_count: appCount,
    assigned_student_id: s.assigned_student_id,
    assigned_student_name: assignedStudent ? assignedStudent.name : null,
    otp_verified_at: s.otp_verified_at,
    completed_at: s.completed_at,
  };

  if (options?.includeArrivalOtp) {
    return { ...base, start_otp: s.start_otp };
  }
  return base;
}

shiftsRouter.get("/live-feed", (_req: Request, res: Response) => {
  expirePastShifts();
  const openShifts = Array.from(store.shifts.values())
    .filter((s) => {
      if (s.status !== "open") return false;
      const merchant = store.users.get(s.shopkeeper_id);
      return !merchant || !isMerchantVacancySuspended(merchant);
    })
    .sort((a, b) => b.id - a.id);

  const latest = openShifts[0];
  res.json({
    open_count: openShifts.length,
    latest_shift_id: latest ? latest.id : 0,
    latest_shift_title: latest ? latest.title : null,
  });
});

shiftsRouter.post("/create", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "shopkeeper") {
    res.status(403).json({ detail: "Only merchants/employers can post vacancies." });
    return;
  }
  if (user.permanently_banned || user.account_suspended) {
    res.status(403).json({
      detail:
        "Permanent Account Suspension: Your merchant account has been permanently blocked and suspended from PocketShift due to repeated verified student safety/policy violations.",
    });
    return;
  }
  if (isMerchantVacancySuspended(user)) {
    const untilDate = (user.vacancy_suspended_until || "").split("T")[0] || "1 Year";
    res.status(403).json({
      detail: `1-Year Vacancy Posting Suspension: Your merchant account is suspended from posting any vacancy in this app or website for 1 year (until ${untilDate}) due to a verified student complaint analyzed by PocketShift AI. A repeat violation will permanently ban your account.`,
    });
    return;
  }
  if (!isAccountSubscriptionActive(user)) {
    res.status(402).json({
      detail:
        "Your Year 1 Free merchant access has expired. Renew your ₹100/year Merchant Annual Plan to publish vacancies.",
    });
    return;
  }
  if (!user.kyc_verified || user.kyc_status !== "verified") {
    res.status(403).json({
      detail:
        user.kyc_status === "pending"
          ? "KYC Verification Pending: Publishing vacancies is blocked until your KYC verification is approved."
          : "Mandatory KYC Required: Verify your Aadhaar, PAN, or Driving Licence before publishing vacancies.",
    });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const mode = String(body.job_mode || "offline").trim().toLowerCase();
  if (mode !== "offline" && mode !== "online") {
    res.status(400).json({ detail: "Job mode must be offline or online." });
    return;
  }

  const title = String(body.title || "").trim();
  const category = String(body.category || "").trim();
  const description = String(body.description || "").trim();
  const payAmount = Number(body.pay_amount);
  const isUrgentSos = Boolean(body.is_urgent_sos);

  if (!title || !Number.isFinite(payAmount) || payAmount <= 0) {
    res.status(400).json({ detail: "Job title and valid pay amount are required." });
    return;
  }

  const todayStr = todayIsoDate();
  let shiftDateVal: string | null = null;
  let locVal: string;
  let timeVal: string;

  if (mode === "offline") {
    const rawDate = String(body.shift_date || "").trim();
    if (!rawDate) {
      res.status(400).json({ detail: "Shift date is required for offline vacancies." });
      return;
    }
    if (rawDate < todayStr) {
      res.status(400).json({ detail: "Offline shift date cannot be in the past." });
      return;
    }
    shiftDateVal = rawDate;
    locVal = String(body.location || user.location || "Kochi").trim();
    timeVal = String(body.shift_time || "9:00 AM - 5:00 PM").trim();
  } else {
    shiftDateVal = null;
    locVal = String(body.location || "Remote / Online").trim();
    timeVal = String(body.shift_time || "Flexible Multi-Day").trim();
  }

  const posterImage = sanitizeStoredPosterImage(body.poster_image);
  const id = store.nextIds.shift++;
  const shift: ShiftRecord = {
    id,
    shopkeeper_id: user.id,
    job_mode: mode,
    title,
    category: category || title,
    description: description || "Shift work.",
    location: locVal,
    shift_date: shiftDateVal,
    shift_time: timeVal,
    pay_amount: payAmount,
    poster_image: posterImage,
    is_urgent_sos: isUrgentSos,
    status: "open",
    assigned_student_id: null,
    start_otp: null,
    otp_verified_at: null,
    completed_at: null,
    created_at: new Date(),
  };
  store.shifts.set(id, shift);
  saveStoreToDisk();

  res.json({
    message: `${mode === "online" ? "Online" : "Offline"} vacancy published! Multiple students can apply until you approve a candidate.`,
    shift: serializeShift(shift, { includeArrivalOtp: true, includeMerchantPhone: true }),
  });
});

shiftsRouter.get("/open", (req: Request, res: Response) => {
  expirePastShifts();
  const jobMode = typeof req.query.job_mode === "string" ? req.query.job_mode : "";
  const locTerm =
    typeof req.query.q_location === "string" ? req.query.q_location.trim().toLowerCase() : "";
  const needTerm =
    typeof req.query.q_needed === "string" ? req.query.q_needed.trim().toLowerCase() : "";

  let shifts = Array.from(store.shifts.values()).filter((s) => {
    if (s.status !== "open") return false;
    const merchant = store.users.get(s.shopkeeper_id);
    return !merchant || !isMerchantVacancySuspended(merchant);
  });
  if (jobMode === "offline" || jobMode === "online") {
    shifts = shifts.filter((s) => s.job_mode === jobMode);
  }

  shifts.sort((a, b) => {
    if (a.is_urgent_sos !== b.is_urgent_sos) {
      return a.is_urgent_sos ? -1 : 1;
    }
    return b.id - a.id;
  });

  const neededMatches: ReturnType<typeof serializeShift>[] = [];
  const otherShifts: ReturnType<typeof serializeShift>[] = [];

  for (const s of shifts) {
    // Public open listing NEVER exposes arrival OTP or merchant phone
    const serialized = serializeShift(s, { includeArrivalOtp: false, includeMerchantPhone: false });
    const locMatch = !locTerm || (s.location || "").toLowerCase().includes(locTerm);
    const needMatch =
      !needTerm ||
      (s.title || "").toLowerCase().includes(needTerm) ||
      (s.category || "").toLowerCase().includes(needTerm) ||
      (s.description || "").toLowerCase().includes(needTerm);

    if ((locTerm || needTerm) && locMatch && needMatch) {
      neededMatches.push(serialized);
    } else {
      otherShifts.push(serialized);
    }
  }

  res.json({
    needed_shifts: neededMatches,
    other_shifts: otherShifts,
    shifts: [...neededMatches, ...otherShifts],
  });
});

shiftsRouter.get("/my-posted", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "shopkeeper") {
    res.status(403).json({ detail: "Only shops can view their posted vacancies." });
    return;
  }

  expirePastShifts();
  const shifts = Array.from(store.shifts.values())
    .filter((s) => s.shopkeeper_id === user.id)
    .sort((a, b) => b.id - a.id);

  const result = shifts.map((s) => {
    // Owning merchant sees arrival OTP so they can share it verbally when the student arrives
    const item = serializeShift(s, { includeArrivalOtp: true, includeMerchantPhone: true });
    const apps = getApplicationsForShift(s.id);
    const applicants = apps
      .map((a) => {
        const student = store.users.get(a.student_id);
        if (!student) return null;
        return {
          application_id: a.id,
          student_id: student.id,
          student_name: student.name,
          student_phone: student.phone,
          masked_phone: maskPhone(student.phone),
          institution_type: student.institution_type || "Student",
          skills: student.skills || "General Work",
          kyc_verified: student.kyc_verified && student.kyc_status === "verified",
          has_resume: Boolean(student.resume_file),
          resume_filename:
            student.resume_filename || (student.resume_file ? "student_resume.pdf" : null),
          resume_uploaded_at: student.resume_uploaded_at || null,
          resume_url: student.resume_file ? `/api/auth/student-resume/${student.id}` : null,
          note: a.note,
          screening_note: a.screening_note || "",
          status: a.status,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    return { ...item, applicants };
  });

  res.json({ shifts: result });
});

shiftsRouter.post(
  "/applications/:app_id/screening-note",
  requireAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const appId = Number.parseInt(String(req.params.app_id), 10);
    const app = store.applications.get(appId);
    const shift = app ? store.shifts.get(app.shift_id) : undefined;

    if (!app || !shift || shift.shopkeeper_id !== user.id) {
      res.status(403).json({ detail: "Access denied: This applicant belongs to another shop." });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    app.screening_note = String(body.screening_note || "").trim();
    saveStoreToDisk();
    res.json({ message: "Screening remark saved!" });
  }
);

shiftsRouter.get("/my-student-shifts", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "student") {
    res.status(403).json({ detail: "Only students can view their applications." });
    return;
  }

  expirePastShifts();
  const apps = Array.from(store.applications.values())
    .filter((a) => a.student_id === user.id)
    .sort((a, b) => b.id - a.id);

  const result = apps
    .map((a) => {
      const shift = store.shifts.get(a.shift_id);
      if (!shift) return null;
      // NEVER expose start_otp to student! Only expose merchant contact phone once accepted so student can Call/WhatsApp!
      const sData = serializeShift(shift, {
        includeArrivalOtp: false,
        includeMerchantPhone: a.status === "accepted",
      });
      return {
        ...sData,
        application_status: a.status,
        screening_note: a.screening_note,
        otp_required: a.status === "accepted" && shift.status === "assigned",
      };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);

  res.json({ my_shifts: result });
});

shiftsRouter.post("/:shift_id/apply", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  expirePastShifts();
  const user = req.currentUser!;

  if (user.role !== "student") {
    res.status(403).json({ detail: "Only registered students can apply." });
    return;
  }
  if (!user.registration_completed) {
    res.status(403).json({ detail: "Registration is mandatory first." });
    return;
  }
  if (!isStudentSubscriptionActive(user)) {
    res.status(402).json({
      detail:
        "Active ₹100/month Student Membership (30 days) required. Activate or renew your monthly plan to apply for shifts.",
    });
    return;
  }
  if (!user.kyc_verified || user.kyc_status !== "verified") {
    res.status(403).json({
      detail:
        user.kyc_status === "pending"
          ? "KYC Verification Pending: Applying to vacancies is blocked until your KYC verification is approved."
          : "Mandatory KYC Required: Verify your Aadhaar, PAN, or Driving Licence before applying.",
    });
    return;
  }
  if (!user.resume_file) {
    res.status(403).json({
      detail:
        "Mandatory Resume Required: Upload your PDF resume in the KYC & Resume section before applying so merchants can review your resume.",
    });
    return;
  }

  const shiftId = Number.parseInt(String(req.params.shift_id), 10);
  const shift = store.shifts.get(shiftId);
  if (!shift || shift.status !== "open") {
    res.status(404).json({ detail: "This vacancy has already been filled or closed." });
    return;
  }

  const existing = getApplicationsForShift(shiftId).find((a) => a.student_id === user.id);
  if (existing) {
    res.status(400).json({ detail: "You have already applied for this vacancy." });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const id = store.nextIds.application++;
  const app: ShiftApplicationRecord = {
    id,
    shift_id: shiftId,
    student_id: user.id,
    note: String(body.note || "Available and ready.").trim() || "Available and ready.",
    screening_note: null,
    status: "pending",
    created_at: new Date(),
  };
  store.applications.set(id, app);
  saveStoreToDisk();

  const totalApps = getApplicationsForShift(shiftId).length;
  res.json({
    message: `Application sent! (${totalApps} student(s) applied). Vacancy stays open until merchant approves a candidate.`,
  });
});

shiftsRouter.post(
  "/applications/:app_id/accept",
  requireAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const appId = Number.parseInt(String(req.params.app_id), 10);
    const app = store.applications.get(appId);
    const shift = app ? store.shifts.get(app.shift_id) : undefined;

    if (!app || !shift || shift.shopkeeper_id !== user.id) {
      res.status(403).json({ detail: "Access denied: This shift belongs to another shop." });
      return;
    }
    if (!user.kyc_verified || user.kyc_status !== "verified") {
      res.status(403).json({
        detail: "KYC Verification Required: Approving applicants is blocked until merchant KYC succeeds.",
      });
      return;
    }
    if (shift.status !== "open") {
      res.status(400).json({ detail: "Another candidate was already approved for this vacancy." });
      return;
    }

    const otpCode = String(Math.floor(1000 + Math.random() * 9000));
    app.status = "accepted";
    shift.status = "assigned";
    shift.assigned_student_id = app.student_id;
    shift.start_otp = otpCode;

    for (const other of getApplicationsForShift(app.shift_id)) {
      if (other.id !== app.id) {
        other.status = "rejected";
      }
    }
    saveStoreToDisk();

    res.json({
      message:
        "Candidate approved! Keep the 4-digit Arrival OTP private and share it with the student when they arrive on site.",
      start_otp: otpCode,
    });
  }
);

shiftsRouter.post(
  "/:shift_id/verify-arrival-otp",
  requireAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const shiftId = Number.parseInt(String(req.params.shift_id), 10);
    const shift = store.shifts.get(shiftId);

    if (!shift) {
      res.status(404).json({ detail: "Shift not found." });
      return;
    }
    if (shift.assigned_student_id !== user.id) {
      res.status(403).json({
        detail: "Data isolation block: Only the assigned student can verify OTP.",
      });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const otp = String(body.otp || "").trim();
    if (!shift.start_otp || shift.start_otp !== otp) {
      res.status(400).json({ detail: "Invalid 4-digit OTP. Ask the shop owner for the exact Arrival OTP." });
      return;
    }

    shift.status = "in_progress";
    shift.otp_verified_at = new Date().toISOString();
    saveStoreToDisk();
    res.json({ message: "Arrival OTP verified! Shift attendance logged and work is now active." });
  }
);

// Free Direct Bank-to-Bank UPI Shift Wage Link (upi://pay) — Straight into Student's Bank Account at ₹0 Fee!
shiftsRouter.get(
  "/:shift_id/direct-upi-payout",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const shiftId = Number.parseInt(String(req.params.shift_id), 10);
    const shift = store.shifts.get(shiftId);

    if (!shift || shift.shopkeeper_id !== user.id) {
      res.status(403).json({ detail: "Access denied: Only the owning shop can generate direct wage UPI links." });
      return;
    }
    if (shift.assigned_student_id === null) {
      res.status(400).json({ detail: "No student is assigned to this shift yet." });
      return;
    }

    const student = store.users.get(shift.assigned_student_id);
    if (!student) {
      res.status(404).json({ detail: "Assigned student account not found." });
      return;
    }

    const studentBankUpi = student.bank_upi_id || student.autopay_upi_id || student.upi_id || "";
    const hasPersonalBankUpi = Boolean(student.bank_upi_id || student.autopay_upi_id);
    const upiIntentUrl = buildUpiPaymentUri({
      pa: studentBankUpi,
      pn: student.name,
      am: shift.pay_amount,
      tr: `PSSHIFT${shift.id}`,
      tn: `PocketShift Wage: ${shift.title}`.slice(0, 48),
    });

    let qrDataUrl = "";
    try {
      qrDataUrl = await QRCode.toDataURL(upiIntentUrl, {
        width: 260,
        margin: 2,
        color: { dark: "#0F172A", light: "#FFFFFF" },
      });
    } catch {}

    res.json({
      shift_id: shift.id,
      shift_title: shift.title,
      pay_amount: shift.pay_amount,
      student_id: student.id,
      student_name: student.name,
      student_bank_upi_id: studentBankUpi,
      has_personal_bank_upi: hasPersonalBankUpi,
      upi_intent_url: upiIntentUrl,
      qr_data_url: qrDataUrl,
      app_links: {
        gpay: upiIntentUrl.replace(/^upi:\/\//, "tez://upi/"),
        phonepe: upiIntentUrl.replace(/^upi:\/\//, "phonepe://"),
        paytm: upiIntentUrl.replace(/^upi:\/\//, "paytmmp://"),
        bhim: upiIntentUrl,
      },
      rbi_notice:
        "100% Direct Bank-to-Bank UPI: Payment goes straight from your UPI app into the student's own bank account instantly with ₹0 payout fees.",
    });
  }
);

shiftsRouter.post("/:shift_id/complete", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const shiftId = Number.parseInt(String(req.params.shift_id), 10);
  const shift = store.shifts.get(shiftId);

  if (!shift || shift.shopkeeper_id !== user.id) {
    res.status(403).json({ detail: "Access denied: Only the owning shop can complete this shift." });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const rawUtr = String(body.utr_number || "").trim();
  const cleanUtr = rawUtr ? normalizeUtrNumber(rawUtr) : null;
  if (cleanUtr && !isValidUtrNumber(cleanUtr)) {
    res.status(400).json({
      detail: "Optional UTR number must be a valid 12-digit NPCI UPI reference number.",
    });
    return;
  }

  shift.status = "completed";
  shift.completed_at = new Date().toISOString();
  let studentBankUpi: string | null = null;
  if (shift.assigned_student_id !== null) {
    const assignedStudent = store.users.get(shift.assigned_student_id);
    if (assignedStudent) {
      studentBankUpi =
        assignedStudent.bank_upi_id || assignedStudent.autopay_upi_id || assignedStudent.upi_id;
      assignedStudent.total_bank_wages_earned =
        Math.round(((assignedStudent.total_bank_wages_earned || 0) + shift.pay_amount) * 100) / 100;
      assignedStudent.wallet_balance =
        Math.round(((assignedStudent.wallet_balance || 0) + shift.pay_amount) * 100) / 100;
      recordTransaction(
        assignedStudent.id,
        "credit",
        `Direct Bank UPI Wage: ${shift.title} (Instant Bank Account · ₹0 Fee)`,
        shift.pay_amount,
        studentBankUpi,
        `SHIFT${shift.id}`,
        cleanUtr
      );
      recordTransaction(
        user.id,
        "debit",
        `Direct Bank UPI Shift Wage Paid: ${shift.title} (${assignedStudent.name})`,
        shift.pay_amount,
        studentBankUpi,
        `SHIFT${shift.id}`,
        cleanUtr
      );
    }
  }
  saveStoreToDisk();

  res.json({
    message: `Shift completed! ₹${shift.pay_amount} Direct Bank UPI wage logged on the student's Earnings Dashboard (₹0 payout fee).`,
    student_bank_upi_id: studentBankUpi,
  });
});

// STUDENT SHOP RATING & CONFIDENTIAL 0-STAR AI SAFETY ENGINE
shiftsRouter.get("/my-reviews", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "student") {
    res.status(403).json({ detail: "Only students can access shop ratings." });
    return;
  }

  // Build list of shops/shifts the student has applied to or worked with (plus any active shops)
  const myApps = Array.from(store.applications.values())
    .filter((a) => a.student_id === user.id)
    .sort((a, b) => b.id - a.id);

  const eligibleShopsMap = new Map<
    string,
    {
      shift_id: number | null;
      shift_title: string;
      shopkeeper_id: number;
      shopkeeper_name: string;
      location: string;
      relationship: string;
      shop_rating_average: number;
      shop_rating_count: number;
    }
  >();

  for (const app of myApps) {
    const shift = store.shifts.get(app.shift_id);
    if (!shift) continue;
    const merchant = store.users.get(shift.shopkeeper_id);
    if (!merchant) continue;
    const key = `shift_${shift.id}`;
    eligibleShopsMap.set(key, {
      shift_id: shift.id,
      shift_title: shift.title,
      shopkeeper_id: merchant.id,
      shopkeeper_name: merchant.business_name || merchant.name,
      location: shift.location || merchant.location || "Kerala",
      relationship:
        shift.assigned_student_id === user.id
          ? `Assigned / Worked (${shift.status})`
          : `Applied (${app.status})`,
      shop_rating_average:
        typeof merchant.rating_average === "number"
          ? Math.round(merchant.rating_average * 10) / 10
          : 5.0,
      shop_rating_count: Math.max(0, Number(merchant.rating_count) || 0),
    });
  }

  // Also include all registered merchants so a student who visited a shop can select it directly
  for (const u of store.users.values()) {
    if (u.role !== "shopkeeper") continue;
    const alreadyHasShift = Array.from(eligibleShopsMap.values()).some(
      (item) => item.shopkeeper_id === u.id
    );
    if (!alreadyHasShift) {
      eligibleShopsMap.set(`shop_${u.id}`, {
        shift_id: null,
        shift_title: "Direct Shop Visit / Shift",
        shopkeeper_id: u.id,
        shopkeeper_name: u.business_name || u.name,
        location: u.location || "Kerala",
        relationship: "Visited Shop",
        shop_rating_average:
          typeof u.rating_average === "number" ? Math.round(u.rating_average * 10) / 10 : 5.0,
        shop_rating_count: Math.max(0, Number(u.rating_count) || 0),
      });
    }
  }

  // Student's submitted reviews (NEVER expose raw private_reason_enc in API responses so privacy is absolute)
  const myReviews = Array.from(store.shopReviews.values())
    .filter((r) => r.student_id === user.id)
    .sort((a, b) => b.id - a.id)
    .map((r) => {
      const merchant = store.users.get(r.shopkeeper_id);
      const shift = r.shift_id ? store.shifts.get(r.shift_id) : undefined;
      return {
        id: r.id,
        shift_id: r.shift_id,
        shift_title: shift ? shift.title : "Shop Visit",
        shopkeeper_id: r.shopkeeper_id,
        shopkeeper_name: merchant ? merchant.business_name || merchant.name : `Shop #${r.shopkeeper_id}`,
        stars: r.stars,
        problem_from_merchant_side: r.problem_from_merchant_side,
        is_big_problem: r.is_big_problem,
        reason_privacy_shield: r.private_reason_enc
          ? "Encrypted & 100% Private (Visible to nobody — analyzed by AI only)"
          : "No complaint reason required (Happy Rating)",
        ai_credible: r.ai_credible,
        ai_credibility_score: r.ai_credibility_score,
        ai_severity: r.ai_severity,
        ai_detected_categories: r.ai_detected_categories,
        ai_action_taken: r.ai_action_taken,
        ai_public_verdict: r.ai_public_verdict,
        created_at: formatDateTime(r.created_at),
      };
    });

  res.json({
    eligible_shops: Array.from(eligibleShopsMap.values()),
    my_reviews: myReviews,
  });
});

shiftsRouter.post("/rate-shop", requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "student") {
    res.status(403).json({ detail: "Only students can submit shop ratings and safety reports." });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const rawShiftId = body.shift_id ? Number.parseInt(String(body.shift_id), 10) : null;
  const shift = rawShiftId && !Number.isNaN(rawShiftId) ? store.shifts.get(rawShiftId) : undefined;
  const rawShopkeeperId = body.shopkeeper_id
    ? Number.parseInt(String(body.shopkeeper_id), 10)
    : shift
      ? shift.shopkeeper_id
      : NaN;

  const merchant = !Number.isNaN(rawShopkeeperId) ? store.users.get(rawShopkeeperId) : undefined;
  if (!merchant || merchant.role !== "shopkeeper") {
    res.status(404).json({ detail: "Please select a valid shop/merchant to rate." });
    return;
  }

  const rawStars = Number(body.stars);
  if (!Number.isFinite(rawStars) || rawStars < 0 || rawStars > 5) {
    res.status(400).json({ detail: "Star rating must be between 0 Stars and 5 Stars." });
    return;
  }
  const stars = Math.round(rawStars);
  const problemFromMerchantSide =
    stars === 0 ? body.problem_from_merchant_side !== false : false;
  const isBigProblem = stars === 0 ? Boolean(body.is_big_problem) : false;
  const privateReason = String(body.private_reason || body.reason || "").trim();

  if (stars === 0 && problemFromMerchantSide && !privateReason) {
    res.status(400).json({
      detail:
        "Please enter the reason for your 0-Star rating. Your reason is 100% private — no one can see it, and our AI will automatically analyze the problem and take action if the merchant is misusing this opportunity.",
    });
    return;
  }

  // Check if student applied to or worked on any shift with this merchant
  const hasShiftRelationship =
    Boolean(shift && shift.shopkeeper_id === merchant.id) ||
    Array.from(store.applications.values()).some((a) => {
      if (a.student_id !== user.id) return false;
      const s = store.shifts.get(a.shift_id);
      return Boolean(s && s.shopkeeper_id === merchant.id);
    });

  const priorStrikes = Math.max(0, Number(merchant.violation_strike_count) || 0);

  const evaluation = await analyzeShopComplaintWithAi({
    stars,
    problemFromMerchantSide,
    isBigProblem,
    privateReason,
    hasShiftRelationship,
    priorMajorStrikes: priorStrikes,
    shopName: merchant.business_name || merchant.name,
    shiftTitle: shift ? shift.title : "Shop Visit",
  });

  // Update merchant's public star average ONLY when the rating/complaint is credible
  if (evaluation.is_credible) {
    const prevCount = Math.max(0, Number(merchant.rating_count) || 0);
    const prevAvg = typeof merchant.rating_average === "number" ? merchant.rating_average : 5.0;
    const newCount = prevCount + 1;
    const newAvg = (prevAvg * prevCount + stars) / newCount;
    merchant.rating_count = newCount;
    merchant.rating_average = Math.round(newAvg * 100) / 100;
  }

  // Enforce 1-Year Vacancy Posting Suspension (1st big problem) or Permanent Ban (2nd big problem)
  let closedVacanciesCount = 0;
  if (evaluation.action_taken === "suspended_1_year") {
    merchant.violation_strike_count = evaluation.new_strike_count;
    merchant.vacancy_suspended_until = evaluation.vacancy_suspended_until;
    merchant.suspension_public_notice = evaluation.merchant_policy_notice;
    for (const s of store.shifts.values()) {
      if (s.shopkeeper_id === merchant.id && s.status === "open") {
        s.status = "expired";
        closedVacanciesCount++;
      }
    }
  } else if (evaluation.action_taken === "banned_permanently") {
    merchant.violation_strike_count = evaluation.new_strike_count;
    merchant.vacancy_suspended_until = evaluation.vacancy_suspended_until;
    merchant.permanently_banned = true;
    merchant.account_suspended = true;
    merchant.suspension_public_notice = evaluation.merchant_policy_notice;
    for (const s of store.shifts.values()) {
      if (s.shopkeeper_id === merchant.id && s.status === "open") {
        s.status = "expired";
        closedVacanciesCount++;
      }
    }
  } else if (evaluation.action_taken === "minor_warning_logged") {
    merchant.suspension_public_notice = evaluation.merchant_policy_notice;
  }

  // Encrypt the student's private reason at rest so neither the merchant nor public API can ever read it
  const encryptedPrivateReason =
    stars === 0 && privateReason ? encryptSensitiveValue(privateReason) : null;

  const reviewId = store.nextIds.shopReview++;
  const reviewRecord: ShopReviewRecord = {
    id: reviewId,
    shift_id: shift ? shift.id : null,
    shopkeeper_id: merchant.id,
    student_id: user.id,
    stars,
    problem_from_merchant_side: problemFromMerchantSide,
    is_big_problem: isBigProblem,
    private_reason_enc: encryptedPrivateReason,
    ai_credible: evaluation.is_credible,
    ai_credibility_score: evaluation.credibility_score,
    ai_severity: evaluation.severity,
    ai_detected_categories: evaluation.detected_categories,
    ai_action_taken: evaluation.action_taken,
    ai_public_verdict: evaluation.ai_public_verdict,
    created_at: new Date(),
  };
  store.shopReviews.set(reviewId, reviewRecord);
  saveStoreToDisk();

  res.json({
    message: evaluation.ai_public_verdict,
    privacy_guaranteed: true,
    privacy_notice:
      "Your complaint reason is encrypted and 100% private. Neither the merchant nor any other user can see the reason you provided.",
    evaluation: {
      review_id: reviewId,
      stars: evaluation.stars,
      is_credible: evaluation.is_credible,
      credibility_score: evaluation.credibility_score,
      severity: evaluation.severity,
      detected_categories: evaluation.detected_categories,
      action_taken: evaluation.action_taken,
      merchant_strike_count: merchant.violation_strike_count || 0,
      vacancy_suspended_until: merchant.vacancy_suspended_until || null,
      permanently_banned: Boolean(merchant.permanently_banned),
      closed_open_vacancies: closedVacanciesCount,
      shop_rating_average:
        typeof merchant.rating_average === "number"
          ? Math.round(merchant.rating_average * 10) / 10
          : 5.0,
      shop_rating_count: merchant.rating_count || 0,
      ai_public_verdict: evaluation.ai_public_verdict,
    },
  });
});

