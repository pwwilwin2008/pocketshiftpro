import { Router, type Request, type Response } from "express";
import { requireAuth, type AuthenticatedRequest } from "../auth.ts";
import {
  isAccountSubscriptionActive,
  isStudentSubscriptionActive,
  maskPhone,
  recordTransaction,
  saveStoreToDisk,
  store,
  type ShiftApplicationRecord,
  type ShiftRecord,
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
    shopkeeper_phone: options?.includeMerchantPhone && shopkeeper ? shopkeeper.phone : "",
    title: s.title,
    category: s.category,
    description: s.description,
    location: s.location,
    shift_date: s.shift_date || "Flexible / No Date",
    shift_time: s.shift_time,
    pay_amount: s.pay_amount,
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
    .filter((s) => s.status === "open")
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

  let shifts = Array.from(store.shifts.values()).filter((s) => s.status === "open");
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
        "Active ₹100/year Annual Student Membership (365 days) required. Activate or renew your annual plan to apply for shifts.",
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

shiftsRouter.post("/:shift_id/complete", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const shiftId = Number.parseInt(String(req.params.shift_id), 10);
  const shift = store.shifts.get(shiftId);

  if (!shift || shift.shopkeeper_id !== user.id) {
    res.status(403).json({ detail: "Access denied: Only the owning shop can complete this shift." });
    return;
  }

  shift.status = "completed";
  shift.completed_at = new Date().toISOString();
  if (shift.assigned_student_id !== null) {
    const assignedStudent = store.users.get(shift.assigned_student_id);
    if (assignedStudent) {
      assignedStudent.wallet_balance = (assignedStudent.wallet_balance || 0) + shift.pay_amount;
      recordTransaction(
        assignedStudent.id,
        "credit",
        `Shift Payout: ${shift.title}`,
        shift.pay_amount,
        "pocketshift@payouts"
      );
    }
  }
  saveStoreToDisk();

  res.json({ message: "Completed! Student's Pocket UPI Wallet has been credited." });
});
