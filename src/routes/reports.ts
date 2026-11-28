import { Router, type Response } from "express";
import { requireAuth, type AuthenticatedRequest } from "../auth.ts";
import { summarizeWorkProgressWithAi } from "../ai.ts";
import { buildFullWorkProgressAuditCsv } from "../audit.ts";
import { build30DayCompletionTrend, calculateProgressAnalytics, escapeCsvCell } from "../domain.ts";
import {
  formatDateTime,
  saveStoreToDisk,
  store,
  type ProgressChecklistItem,
  type WorkProgressReportRecord,
} from "../store.ts";

export const reportsRouter = Router();

function serializeReport(r: WorkProgressReportRecord) {
  const shift = store.shifts.get(r.shift_id);
  const student = store.users.get(r.student_id);
  const merchant = store.users.get(r.shopkeeper_id);
  const doneCount = r.checklist_items.filter((c) => c.done).length;

  return {
    id: r.id,
    shift_id: r.shift_id,
    shift_title: shift ? shift.title : `Shift #${r.shift_id}`,
    shift_mode: shift ? shift.job_mode : "offline",
    shift_status: shift ? shift.status : "assigned",
    shift_pay: shift ? shift.pay_amount : 0,
    student_id: r.student_id,
    student_name: student ? student.name : "Student",
    student_kyc_verified: Boolean(student && student.kyc_verified && student.kyc_status === "verified"),
    shopkeeper_id: r.shopkeeper_id,
    merchant_name: merchant ? merchant.business_name || merchant.name : "Merchant",
    milestone_title: r.milestone_title,
    progress_percent: r.progress_percent,
    hours_logged: r.hours_logged,
    status: r.status,
    work_summary: r.work_summary,
    deliverables_url: r.deliverables_url,
    checklist_items: r.checklist_items,
    checklist_done: doneCount,
    checklist_total: r.checklist_items.length,
    merchant_feedback: r.merchant_feedback,
    ai_summary: r.ai_summary,
    created_at: formatDateTime(r.created_at),
    updated_at: formatDateTime(r.updated_at),
  };
}

reportsRouter.post("/create", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "student") {
    res.status(403).json({ detail: "Only assigned students can submit work progress reports." });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const shiftId = Number.parseInt(String(body.shift_id || ""), 10);
  const milestoneTitle = String(body.milestone_title || "").trim();
  const progressPercent = Math.round(Number(body.progress_percent));
  const hoursLogged = Math.round(Number(body.hours_logged) * 100) / 100;
  const workSummary = String(body.work_summary || "").trim();
  const rawUrl = String(body.deliverables_url || "").trim();

  const shift = store.shifts.get(shiftId);
  if (!shift || shift.assigned_student_id !== user.id) {
    res.status(403).json({
      detail: "You can only submit work progress reports for shifts assigned to your account.",
    });
    return;
  }
  if (!milestoneTitle || milestoneTitle.length < 3) {
    res.status(400).json({ detail: "Enter a clear milestone title (at least 3 characters)." });
    return;
  }
  if (!Number.isFinite(progressPercent) || progressPercent < 0 || progressPercent > 100) {
    res.status(400).json({ detail: "Progress percentage must be between 0% and 100%." });
    return;
  }
  if (!Number.isFinite(hoursLogged) || hoursLogged <= 0 || hoursLogged > 200) {
    res.status(400).json({ detail: "Hours logged must be greater than 0 and under 200." });
    return;
  }
  if (!workSummary || workSummary.length < 10) {
    res.status(400).json({
      detail: "Provide a concise work summary (at least 10 characters) describing what was completed.",
    });
    return;
  }

  let deliverablesUrl: string | null = null;
  if (rawUrl) {
    if (!/^https?:\/\//i.test(rawUrl)) {
      res.status(400).json({ detail: "Deliverable proof URL must start with http:// or https://." });
      return;
    }
    deliverablesUrl = rawUrl;
  }

  const rawChecklist = Array.isArray(body.checklist_items) ? body.checklist_items : [];
  const checklistItems: ProgressChecklistItem[] = rawChecklist
    .map((item) => {
      if (typeof item === "string") {
        const lbl = item.trim();
        return lbl ? { label: lbl, done: true } : null;
      }
      if (item && typeof item === "object") {
        const obj = item as { label?: unknown; done?: unknown };
        const lbl = String(obj.label || "").trim();
        return lbl ? { label: lbl, done: Boolean(obj.done) } : null;
      }
      return null;
    })
    .filter((x): x is ProgressChecklistItem => x !== null)
    .slice(0, 12);

  const now = new Date();
  const id = store.nextIds.workReport++;
  const report: WorkProgressReportRecord = {
    id,
    shift_id: shift.id,
    student_id: user.id,
    shopkeeper_id: shift.shopkeeper_id,
    milestone_title: milestoneTitle,
    progress_percent: progressPercent,
    hours_logged: hoursLogged,
    status: progressPercent >= 100 ? "milestone_submitted" : "in_progress",
    work_summary: workSummary,
    deliverables_url: deliverablesUrl,
    checklist_items: checklistItems,
    merchant_feedback: null,
    ai_summary: null,
    created_at: now,
    updated_at: now,
  };
  store.workReports.set(id, report);
  saveStoreToDisk();

  res.json({
    message: `Work Progress Report #${id} submitted (${progressPercent}% complete, ${hoursLogged} hrs).`,
    report: serializeReport(report),
  });
});

reportsRouter.get("/my-student", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "student") {
    res.status(403).json({ detail: "Student access required." });
    return;
  }

  const myReports = Array.from(store.workReports.values())
    .filter((r) => r.student_id === user.id)
    .sort((a, b) => b.id - a.id);

  const eligibleShifts = Array.from(store.shifts.values())
    .filter(
      (s) =>
        s.assigned_student_id === user.id &&
        (s.status === "assigned" || s.status === "in_progress" || s.status === "completed")
    )
    .sort((a, b) => b.id - a.id)
    .map((s) => ({
      id: s.id,
      title: s.title,
      job_mode: s.job_mode,
      status: s.status,
      pay_amount: s.pay_amount,
    }));

  res.json({
    analytics: calculateProgressAnalytics(myReports),
    completion_trend_30d: build30DayCompletionTrend(myReports),
    eligible_shifts: eligibleShifts,
    reports: myReports.map(serializeReport),
  });
});

reportsRouter.get("/merchant", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "shopkeeper") {
    res.status(403).json({ detail: "Merchant access required." });
    return;
  }

  const merchantReports = Array.from(store.workReports.values())
    .filter((r) => r.shopkeeper_id === user.id)
    .sort((a, b) => b.id - a.id);

  res.json({
    analytics: calculateProgressAnalytics(merchantReports),
    reports: merchantReports.map(serializeReport),
  });
});

reportsRouter.post("/:report_id/review", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "shopkeeper") {
    res.status(403).json({ detail: "Only merchants can review work progress reports." });
    return;
  }

  const reportId = Number.parseInt(String(req.params.report_id), 10);
  const report = store.workReports.get(reportId);
  if (!report || report.shopkeeper_id !== user.id) {
    res.status(404).json({ detail: "Work progress report not found for your account." });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const decision = String(body.decision || "").trim();
  const feedback = String(body.merchant_feedback || "").trim();

  if (decision !== "approved" && decision !== "revision_requested") {
    res.status(400).json({ detail: "Decision must be 'approved' or 'revision_requested'." });
    return;
  }
  if (decision === "revision_requested" && feedback.length < 5) {
    res.status(400).json({ detail: "Please add brief feedback explaining what needs revision." });
    return;
  }

  report.status = decision;
  report.merchant_feedback = feedback || (decision === "approved" ? "Milestone approved." : null);
  report.updated_at = new Date();

  saveStoreToDisk();

  res.json({
    message:
      decision === "approved"
        ? "Milestone approved!"
        : "Revision requested. Student has been notified in their Work Progress dashboard.",
    report: serializeReport(report),
  });
});

reportsRouter.post(
  "/:report_id/ai-summary",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const reportId = Number.parseInt(String(req.params.report_id), 10);
    const report = store.workReports.get(reportId);
    if (!report || (report.shopkeeper_id !== user.id && report.student_id !== user.id)) {
      res.status(404).json({ detail: "Work progress report not found." });
      return;
    }

    const shift = store.shifts.get(report.shift_id);
    const student = store.users.get(report.student_id);
    const doneCount = report.checklist_items.filter((c) => c.done).length;

    try {
      const summary = await summarizeWorkProgressWithAi({
        shiftTitle: shift ? shift.title : `Shift #${report.shift_id}`,
        studentName: student ? student.name : "Student",
        milestoneTitle: report.milestone_title,
        progressPercent: report.progress_percent,
        hoursLogged: report.hours_logged,
        workSummary: report.work_summary,
        checklistDone: doneCount,
        checklistTotal: report.checklist_items.length,
        language: user.preferred_lang || "en",
      });
      report.ai_summary = summary;
      report.updated_at = new Date();
      saveStoreToDisk();
      res.json({ ai_summary: summary, report: serializeReport(report) });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "AI summary failed.";
      res.status(503).json({ detail: msg });
    }
  }
);

reportsRouter.get("/export/csv", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const matching = Array.from(store.workReports.values())
    .filter((r) => (user.role === "shopkeeper" ? r.shopkeeper_id === user.id : r.student_id === user.id))
    .sort((a, b) => b.id - a.id)
    .map(serializeReport);

  const header = [
    "Report ID",
    "Shift Title",
    "Mode",
    "Student",
    "Merchant",
    "Milestone",
    "Progress (%)",
    "Hours Logged",
    "Status",
    "Work Summary",
    "Merchant Feedback",
    "Deliverable URL",
    "Submitted At (UTC)",
  ];

  const rows = [
    header.map(escapeCsvCell).join(","),
    ...matching.map((r) =>
      [
        r.id,
        r.shift_title,
        r.shift_mode,
        r.student_name,
        r.merchant_name,
        r.milestone_title,
        r.progress_percent,
        r.hours_logged,
        r.status,
        r.work_summary,
        r.merchant_feedback ?? "",
        r.deliverables_url ?? "",
        r.created_at,
      ]
        .map(escapeCsvCell)
        .join(",")
    ),
  ];

  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="pocketshift_work_progress_reports.csv"`);
  res.send(`\uFEFF${rows.join("\r\n")}\r\n`);
});

reportsRouter.get("/export/full-audit", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const isMerchant = user.role === "shopkeeper";

  const matchingReports = Array.from(store.workReports.values())
    .filter((r) => (isMerchant ? r.shopkeeper_id === user.id : r.student_id === user.id))
    .sort((a, b) => b.id - a.id);

  const reportRows = matchingReports.map((r) => {
    const shift = store.shifts.get(r.shift_id);
    const student = store.users.get(r.student_id);
    const merchant = store.users.get(r.shopkeeper_id);
    return {
      report: r,
      shiftTitle: shift ? shift.title : `Shift #${r.shift_id}`,
      shiftMode: shift ? shift.job_mode : "offline",
      shiftPay: shift ? shift.pay_amount : 0,
      shiftStatus: shift ? shift.status : "assigned",
      otpVerifiedAt: shift?.otp_verified_at || null,
      completedAt: shift?.completed_at || null,
      studentName: student ? student.name : "Student",
      studentKycVerified: Boolean(
        student && student.kyc_verified && student.kyc_status === "verified"
      ),
      merchantName: merchant ? merchant.business_name || merchant.name : "Merchant",
    };
  });

  const matchingShifts = Array.from(store.shifts.values())
    .filter((s) => (isMerchant ? s.shopkeeper_id === user.id : s.assigned_student_id === user.id))
    .sort((a, b) => b.id - a.id);

  const shiftRows = matchingShifts.map((s) => {
    const reportsForShift = matchingReports.filter((r) => r.shift_id === s.id);
    const totalHoursLogged = reportsForShift.reduce(
      (sum, r) => sum + (Number(r.hours_logged) || 0),
      0
    );
    const counterparty = isMerchant
      ? s.assigned_student_id !== null
        ? store.users.get(s.assigned_student_id)?.name || "Unassigned"
        : "Unassigned"
      : store.users.get(s.shopkeeper_id)?.business_name ||
        store.users.get(s.shopkeeper_id)?.name ||
        "Merchant";
    return {
      shift: s,
      counterpartyName: counterparty,
      reportCount: reportsForShift.length,
      totalHoursLogged,
    };
  });

  const now = new Date();
  const csv = buildFullWorkProgressAuditCsv({
    viewer: user,
    generatedAt: now,
    reportRows,
    shiftRows,
  });

  const dateStamp = now.toISOString().split("T")[0];
  const roleSlug = isMerchant ? "merchant" : "student";
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader(
    "Content-Disposition",
    `attachment; filename="pocketshift_full_audit_${roleSlug}_${dateStamp}.csv"`
  );
  res.send(csv);
});
