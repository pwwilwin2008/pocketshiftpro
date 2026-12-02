import { calculateProgressAnalytics, escapeCsvCell, evaluateSubscription } from "./domain.ts";
import {
  formatDateTime,
  type ShiftRecord,
  type UserRecord,
  type WorkProgressReportRecord,
} from "./store.ts";

export interface AuditReportRowInput {
  report: WorkProgressReportRecord;
  shiftTitle: string;
  shiftMode: string;
  shiftPay: number;
  shiftStatus: string;
  otpVerifiedAt: string | null;
  completedAt: string | null;
  studentName: string;
  studentKycVerified: boolean;
  merchantName: string;
}

export interface AuditShiftRowInput {
  shift: ShiftRecord;
  counterpartyName: string;
  reportCount: number;
  totalHoursLogged: number;
}

export interface FullAuditCsvInput {
  viewer: UserRecord;
  generatedAt: Date;
  reportRows: AuditReportRowInput[];
  shiftRows: AuditShiftRowInput[];
}

function csvLine(cells: unknown[]): string {
  return cells.map(escapeCsvCell).join(",");
}

export function buildFullWorkProgressAuditCsv(input: FullAuditCsvInput): string {
  const { viewer, generatedAt, reportRows, shiftRows } = input;
  const roleTitle = viewer.role === "shopkeeper" ? "Merchant" : "Student";
  const sub = evaluateSubscription(
    viewer.role,
    viewer.subscription_started_at,
    viewer.subscription_expires_at,
    generatedAt.getTime()
  );

  const analytics = calculateProgressAnalytics(
    reportRows.map((r) => ({
      progress_percent: r.report.progress_percent,
      hours_logged: r.report.hours_logged,
      status: r.report.status,
    }))
  );

  const completedShiftsCount = shiftRows.filter((s) => s.shift.status === "completed").length;
  const totalCompletedPay = shiftRows
    .filter((s) => s.shift.status === "completed")
    .reduce((sum, s) => sum + (Number(s.shift.pay_amount) || 0), 0);

  const lines: string[] = [];

  // Section 1: Executive Audit Summary
  lines.push(csvLine(["POCKETSHIFT FULL WORK PROGRESS AUDIT REPORT"]));
  lines.push(csvLine(["Audit Scope", `${roleTitle} Work Progress & Shift Attendance Audit`]));
  lines.push(csvLine(["Generated At (UTC)", formatDateTime(generatedAt)]));
  lines.push(
    csvLine([
      "Account Holder",
      viewer.role === "shopkeeper" && viewer.business_name
        ? `${viewer.business_name} (${viewer.name})`
        : viewer.name,
    ])
  );
  lines.push(csvLine(["Account Role", roleTitle]));
  lines.push(csvLine(["Location", viewer.location || ""]));
  lines.push(
    csvLine([
      "KYC Verification Status",
      viewer.kyc_verified && viewer.kyc_status === "verified"
        ? "VERIFIED (Shield Active)"
        : viewer.kyc_status.toUpperCase(),
    ])
  );
  lines.push(
    csvLine([
      "Membership Plan",
      viewer.role === "shopkeeper"
        ? sub.subscription_plan === "merchant_annual_100"
          ? `Merchant Annual ₹100/Year (${sub.subscription_status.toUpperCase()}, ${sub.subscription_days_remaining} days left)`
          : `Merchant Year 1 Free (${sub.subscription_status.toUpperCase()}, ${sub.subscription_days_remaining} days left · ₹100/Year from Year 2)`
        : `Student Monthly ₹100/Month (${sub.subscription_status.toUpperCase()}, ${sub.subscription_days_remaining} days left)`,
    ])
  );
  lines.push("");

  // Section 2: Aggregate KPI Metrics
  lines.push(csvLine(["AUDIT SUMMARY METRICS"]));
  lines.push(
    csvLine([
      "Total Shifts",
      "Completed Shifts",
      "Total Work Reports",
      "Approved Milestones",
      "Revision Requested",
      "Pending Review",
      "Total Hours Logged",
      "Average Completion (%)",
      "Completed Shift Payouts (INR)",
    ])
  );
  lines.push(
    csvLine([
      shiftRows.length,
      completedShiftsCount,
      analytics.total_reports,
      analytics.approved_count,
      analytics.revision_count,
      analytics.pending_review_count,
      analytics.total_hours,
      analytics.avg_progress,
      Math.round(totalCompletedPay * 100) / 100,
    ])
  );
  lines.push("");

  // Section 3: Detailed Work Progress Reports Ledger
  lines.push(csvLine(["WORK PROGRESS REPORTS LEDGER"]));
  lines.push(
    csvLine([
      "Report ID",
      "Shift ID",
      "Shift Title",
      "Job Mode",
      "Shift Pay (INR)",
      "Shift Status",
      "OTP Check-In (UTC)",
      "Shift Completed (UTC)",
      "Student Name",
      "Student KYC Verified",
      "Merchant Name",
      "Milestone Title",
      "Progress (%)",
      "Hours Logged",
      "Checklist Completed",
      "Checklist Details",
      "Review Status",
      "Work Summary",
      "Merchant Feedback",
      "AI Executive Audit",
      "Deliverable Proof URL",
      "Submitted At (UTC)",
      "Last Updated (UTC)",
    ])
  );

  if (reportRows.length === 0) {
    lines.push(csvLine(["No work progress reports recorded yet."]));
  } else {
    for (const row of reportRows) {
      const r = row.report;
      const doneCount = r.checklist_items.filter((c) => c.done).length;
      const checklistSummary =
        r.checklist_items.length > 0 ? `${doneCount}/${r.checklist_items.length}` : "0/0";
      const checklistDetails = r.checklist_items
        .map((c) => `${c.done ? "[x]" : "[ ]"} ${c.label}`)
        .join("; ");

      lines.push(
        csvLine([
          r.id,
          r.shift_id,
          row.shiftTitle,
          row.shiftMode,
          row.shiftPay,
          row.shiftStatus,
          row.otpVerifiedAt || "",
          row.completedAt || "",
          row.studentName,
          row.studentKycVerified ? "Yes" : "No",
          row.merchantName,
          r.milestone_title,
          r.progress_percent,
          r.hours_logged,
          checklistSummary,
          checklistDetails,
          r.status,
          r.work_summary,
          r.merchant_feedback ?? "",
          r.ai_summary ?? "",
          r.deliverables_url ?? "",
          formatDateTime(r.created_at),
          formatDateTime(r.updated_at),
        ])
      );
    }
  }
  lines.push("");

  // Section 4: Shift & Attendance Audit Log
  lines.push(csvLine(["SHIFT & ATTENDANCE AUDIT LOG"]));
  lines.push(
    csvLine([
      "Shift ID",
      "Shift Title",
      "Job Mode",
      "Location",
      "Shift Date",
      "Shift Timing",
      "Pay (INR)",
      "Shift Status",
      viewer.role === "shopkeeper" ? "Assigned Student" : "Merchant / Business",
      "OTP Check-In (UTC)",
      "Completed At (UTC)",
      "Reports Submitted",
      "Total Hours Reported",
    ])
  );

  if (shiftRows.length === 0) {
    lines.push(csvLine(["No shifts associated with this account yet."]));
  } else {
    for (const sRow of shiftRows) {
      const s = sRow.shift;
      lines.push(
        csvLine([
          s.id,
          s.title,
          s.job_mode,
          s.location,
          s.shift_date || "Flexible",
          s.shift_time,
          s.pay_amount,
          s.status,
          sRow.counterpartyName,
          s.otp_verified_at || "",
          s.completed_at || "",
          sRow.reportCount,
          Math.round(sRow.totalHoursLogged * 100) / 100,
        ])
      );
    }
  }

  // UTF-8 BOM ensures Excel/Google Sheets display ₹ and regional Unicode characters cleanly
  return `\uFEFF${lines.join("\r\n")}\r\n`;
}
