import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getDataDir } from "./config.ts";
import {
  buildWeeklyReminderMessage,
  extractInboundWhatsAppMessages,
  getWhatsAppConfig,
  isOptInCommand,
  isOptOutCommand,
  isUserDueForWeeklyReminder,
  normalizeWhatsAppE164,
  verifyWhatsAppChallenge,
  verifyWhatsAppSignature,
} from "./whatsapp.ts";
import {
  build30DayCompletionTrend,
  buildUpiPaymentUri,
  calculateAutoRenewalSplit,
  calculateCreditSubscriptionRedemption,
  calculateMonthlyUpiFee,
  calculateProgressAnalytics,
  calculateStudentReferralReward,
  calculateStudentReferralWalletBreakdown,
  computeAnnualExpiryIso,
  computeMonthlyExpiryIso,
  escapeCsvCell,
  evaluateShopRatingAndComplaint,
  evaluateSubscription,
  generateStudentReferralCode,
  isIsoDateInRange,
  isValidUtrNumber,
  matchFreeRegistrationPass,
  parseUpiQrPayload,
  pickNextGlobalReferralResetThreshold,
} from "./domain.ts";
import {
  deleteStudentResumePdf,
  readStudentResumePdf,
  resolveSafeStudentResumePath,
  validateAadhaar,
  validateAndSaveStudentResumePdf,
  validateDrivingLicense,
  validateKycPhotoProofDataUrl,
  validatePan,
  validateStudentResumePdfDataUrl,
} from "./kyc.ts";

test("student monthly & merchant annual subscriptions (Student ₹100/mo; Merchant Year 1 Free then ₹100/yr)", () => {
  const now = Date.UTC(2026, 5, 1, 12, 0, 0);

  const inactive = evaluateSubscription("student", null, null, now);
  assert.equal(inactive.subscription_plan, "student_monthly_100");
  assert.equal(inactive.subscription_status, "inactive");
  assert.equal(inactive.is_active, false);
  assert.equal(inactive.subscription_days_remaining, 0);

  const monthlyCycle = computeMonthlyExpiryIso(null, now);
  const active = evaluateSubscription("student", monthlyCycle.startedAt, monthlyCycle.expiresAt, now);
  assert.equal(active.subscription_plan, "student_monthly_100");
  assert.equal(active.subscription_status, "active");
  assert.equal(active.is_active, true);
  assert.equal(active.subscription_days_remaining, 30);

  const expired = evaluateSubscription(
    "student",
    monthlyCycle.startedAt,
    monthlyCycle.expiresAt,
    now + 31 * 24 * 60 * 60 * 1000
  );
  assert.equal(expired.subscription_status, "expired");
  assert.equal(expired.is_active, false);

  const cycle = computeAnnualExpiryIso(null, now);
  // Merchant Year 1 Free (365 days), then expires after Year 1 -> requires ₹100/year renewal
  const merchantYear1 = evaluateSubscription(
    "shopkeeper",
    cycle.startedAt,
    cycle.expiresAt,
    now,
    "merchant_year1_free"
  );
  assert.equal(merchantYear1.subscription_plan, "merchant_year1_free");
  assert.equal(merchantYear1.subscription_status, "active");
  assert.equal(merchantYear1.is_active, true);
  assert.equal(merchantYear1.subscription_days_remaining, 365);

  const merchantExpired = evaluateSubscription(
    "shopkeeper",
    cycle.startedAt,
    cycle.expiresAt,
    now + 366 * 24 * 60 * 60 * 1000,
    "merchant_year1_free"
  );
  assert.equal(merchantExpired.subscription_status, "expired");
  assert.equal(merchantExpired.is_active, false);

  const merchantRenewed = evaluateSubscription(
    "shopkeeper",
    cycle.startedAt,
    cycle.expiresAt,
    now,
    "merchant_annual_100"
  );
  assert.equal(merchantRenewed.subscription_plan, "merchant_annual_100");
  assert.equal(merchantRenewed.is_active, true);
});

test("Monthly UPI fee applies only above ₹10,000/month: Student 0.20% (₹1–₹5), Merchant 2x at 0.40% (₹2–₹10)", () => {
  // Student below ₹10,000/month -> ₹0 fee
  const freeStu = calculateMonthlyUpiFee("student", 4000, 2500);
  assert.equal(freeStu.fee_applied, false);
  assert.equal(freeStu.fee_amount, 0);
  assert.equal(freeStu.total_debited, 2500);
  assert.equal(freeStu.free_remaining_after, 3500);

  // Student crossing ₹10,000 boundary (₹9,500 + ₹1,000 => ₹500 above threshold => 0.20% = ₹1)
  const crossStu = calculateMonthlyUpiFee("student", 9500, 1000);
  assert.equal(crossStu.fee_applied, true);
  assert.equal(crossStu.taxable_amount, 500);
  assert.equal(crossStu.fee_amount, 1);
  assert.equal(crossStu.total_debited, 1001);

  // Student above ₹10,000 on ₹2,000 => 0.20% = ₹4
  const midStu = calculateMonthlyUpiFee("student", 12000, 2000);
  assert.equal(midStu.fee_applied, true);
  assert.equal(midStu.fee_amount, 4);
  assert.equal(midStu.total_debited, 2004);

  // Student capped at ₹5 max
  const capStu = calculateMonthlyUpiFee("student", 15000, 10000);
  assert.equal(capStu.fee_amount, 5);
  assert.equal(capStu.total_debited, 10005);

  // Merchant below ₹10,000/month -> ₹0 fee
  const freeMerch = calculateMonthlyUpiFee("shopkeeper", 6000, 4000);
  assert.equal(freeMerch.fee_applied, false);
  assert.equal(freeMerch.fee_amount, 0);
  assert.equal(freeMerch.total_debited, 4000);

  // Merchant above ₹10,000/month on ₹2,000 => 2x Student rate (0.40%) = ₹8
  const midMerch = calculateMonthlyUpiFee("shopkeeper", 12000, 2000);
  assert.equal(midMerch.fee_applied, true);
  assert.equal(midMerch.fee_amount, 8);
  assert.equal(midMerch.total_debited, 2008);

  // Merchant crossing ₹10,000 boundary with small taxable amount => ₹2 min (2x student ₹1 min)
  const minMerch = calculateMonthlyUpiFee("shopkeeper", 9900, 200);
  assert.equal(minMerch.fee_applied, true);
  assert.equal(minMerch.fee_amount, 2);
  assert.equal(minMerch.total_debited, 202);

  // Merchant capped at ₹10 max (2x student ₹5 cap)
  const capMerch = calculateMonthlyUpiFee("shopkeeper", 20000, 10000);
  assert.equal(capMerch.fee_applied, true);
  assert.equal(capMerch.fee_amount, 10);
  assert.equal(capMerch.total_debited, 10010);
});

test("build30DayCompletionTrend returns 30 daily points with daily and rolling averages", () => {
  const now = new Date("2026-11-28T12:00:00.000Z");
  const trend = build30DayCompletionTrend(
    [
      { progress_percent: 60, created_at: "2026-11-20T09:00:00.000Z" },
      { progress_percent: 80, created_at: "2026-11-20T15:00:00.000Z" },
      { progress_percent: 100, created_at: "2026-11-28T10:00:00.000Z" },
    ],
    now
  );

  assert.equal(trend.length, 30);
  assert.equal(trend[0].date, "2026-10-30");
  assert.equal(trend[29].date, "2026-11-28");

  const nov20 = trend.find((p) => p.date === "2026-11-20");
  assert.equal(nov20?.daily_avg, 70);
  assert.equal(nov20?.rolling_avg, 70);
  assert.equal(nov20?.report_count, 2);

  const nov28 = trend[29];
  assert.equal(nov28.daily_avg, 100);
  assert.equal(nov28.rolling_avg, 80); // (60 + 80 + 100) / 3
  assert.equal(nov28.report_count, 1);
});

test("UTR validator enforces strict 12-digit NPCI reference format", () => {
  assert.equal(isValidUtrNumber("415263748596"), true);
  assert.equal(isValidUtrNumber("4152-6374-8596"), true);
  assert.equal(isValidUtrNumber("12345"), false);
  assert.equal(isValidUtrNumber("ABCD12345678"), false);
  assert.equal(isValidUtrNumber(""), false);
});

test("UPI QR builder and parser round-trip correctly", () => {
  const uri = buildUpiPaymentUri({
    pa: "pocketshift.payments@okaxis",
    pn: "PocketShift India",
    am: 100,
    tr: "PSORD123",
    tn: "Annual Student Membership",
  });
  const parsed = parseUpiQrPayload(uri);
  assert.equal(parsed.upiId, "pocketshift.payments@okaxis");
  assert.equal(parsed.payeeName, "PocketShift India");
  assert.equal(parsed.amount, 100);
  assert.equal(parsed.note, "Annual Student Membership");
});

test("Work Progress Report analytics and CSV escaping (no rating fields)", () => {
  const stats = calculateProgressAnalytics([
    { progress_percent: 60, hours_logged: 3.5, status: "in_progress" },
    { progress_percent: 100, hours_logged: 4.5, status: "approved" },
    { progress_percent: 80, hours_logged: 2, status: "revision_requested" },
  ]);
  assert.equal(stats.total_reports, 3);
  assert.equal(stats.total_hours, 10);
  assert.equal(stats.avg_progress, 80);
  assert.equal(stats.approved_count, 1);
  assert.equal(stats.revision_count, 1);
  assert.equal(stats.pending_review_count, 1);

  assert.equal(escapeCsvCell('Hello, "World"'), '"Hello, ""World"""');
});

test("KYC validators check Aadhaar Verhoeff, PAN entity code, Driving Licence, and Photo Proof magic bytes", () => {
  assert.equal(validateAadhaar("234123412346").valid, true);
  assert.equal(validateAadhaar("234123412345").valid, false);
  assert.equal(validatePan("ABCPE1234F").valid, true);
  assert.equal(validatePan("1234567890").valid, false);
  assert.equal(validateDrivingLicense("KL0820220012345").valid, true);
  assert.equal(validateDrivingLicense("ZZ99").valid, false);

  // Valid 1x1 PNG magic bytes
  const validPng =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=";
  const okProof = validateKycPhotoProofDataUrl(validPng);
  assert.equal(okProof.valid, true);
  if (okProof.valid) {
    assert.equal(okProof.ext, "png");
    assert.equal(okProof.mime, "image/png");
  }

  // Spoofed PNG header (plain text pretending to be PNG) must fail
  const spoofed = "data:image/png;base64," + Buffer.from("<html>not-an-image</html>").toString("base64");
  assert.equal(validateKycPhotoProofDataUrl(spoofed).valid, false);
  assert.equal(validateKycPhotoProofDataUrl("").valid, false);
});

test("buildFullWorkProgressAuditCsv generates formatted UTF-8 BOM CSV with annual plan & ledger", async () => {
  const { buildFullWorkProgressAuditCsv } = await import("./audit.ts");
  const { createEmptyKycDocuments } = await import("./store.ts");

  const now = new Date("2026-11-28T10:00:00.000Z");
  const studentUser = {
    id: 2,
    name: "Aarav Menon",
    phone: "9847001122",
    email: "aarav@student.in",
    google_sub: null,
    password_hash: null,
    role: "student" as const,
    location: "Kochi",
    preferred_lang: "en",
    institution_type: "CET",
    skills: "Billing",
    registration_completed: true,
    registration_fee_paid: true,
    subscription_plan: "student_monthly_100" as const,
    subscription_started_at: now.toISOString(),
    subscription_expires_at: new Date(now.getTime() + 30 * 24 * 3600 * 1000).toISOString(),
    subscription_waived_by_admin: false,
    terms_accepted: true,
    terms_accepted_at: now.toISOString(),
    autopay_enabled: true,
    autopay_mandate_id: "PS-AUTOPAY-S2-ABC123",
    autopay_upi_id: "aarav@okaxis",
    autopay_upi_app: "GPay",
    autopay_next_charge_at: new Date(now.getTime() + 30 * 24 * 3600 * 1000).toISOString(),
    upi_id: "9847001122@pocketshift",
    wallet_balance: 500,
    pocket_goal: 3000,
    upi_outgoing_volume: 1200,
    upi_outgoing_month: "2026-11",
    upi_outgoing_monthly_volume: 1200,
    business_name: null,
    aadhaar_number: null,
    pan_number: "ABCPE1234F",
    driving_license: null,
    kyc_selected_doc_type: "pan" as const,
    kyc_original_number_enc: null,
    kyc_photo_proof_file: null,
    kyc_photo_proof_mime: null,
    kyc_photo_proof_uploaded_at: null,
    kyc_verified: true,
    kyc_status: "verified" as const,
    kyc_verification_mode: "verified",
    kyc_provider_ref: "KYC-2",
    kyc_provider_message: "Verified",
    kyc_submitted_at: now.toISOString(),
    kyc_verified_at: now.toISOString(),
    kyc_reviewed_by: null,
    kyc_review_note: null,
    kyc_challenge_code: null,
    kyc_documents: createEmptyKycDocuments(),
    account_suspended: false,
    created_at: now,
  };

  const csv = buildFullWorkProgressAuditCsv({
    viewer: studentUser,
    generatedAt: now,
    reportRows: [],
    shiftRows: [],
  });

  assert.equal(csv.startsWith("\uFEFF"), true);
  assert.ok(csv.includes("Student Monthly ₹100/Month (ACTIVE, 30 days left)"));
  assert.ok(csv.includes("VERIFIED (Shield Active)"));
});

test("Password hashing (scrypt) and strength validation work securely", async () => {
  const { hashPassword, verifyPassword, validatePasswordStrength } = await import("./security.ts");

  assert.equal(validatePasswordStrength("short1").valid, false);
  assert.equal(validatePasswordStrength("onlyletters").valid, false);
  assert.equal(validatePasswordStrength("12345678").valid, false);
  assert.equal(validatePasswordStrength("CampusPass2026").valid, true);

  const h1 = hashPassword("CampusPass2026");
  const h2 = hashPassword("CampusPass2026");
  assert.notEqual(h1, h2); // unique per-password random salt
  assert.equal(verifyPassword("CampusPass2026", h1), true);
  assert.equal(verifyPassword("WrongPass2026", h1), false);
});

test("AES-256-GCM field encryption protects sensitive KYC original numbers", async () => {
  const { encryptSensitiveValue, decryptSensitiveValue } = await import("./security.ts");

  const cipher = encryptSensitiveValue("234123412346");
  assert.ok(cipher.startsWith("gcm$"));
  assert.equal(cipher.includes("234123412346"), false);
  assert.equal(decryptSensitiveValue(cipher), "234123412346");
  assert.equal(decryptSensitiveValue("tampered"), null);
});

test("applyAdminKycDecision approves and rejects pending flowchart KYC cleanly", async () => {
  const { applyAdminKycDecision } = await import("./kyc.ts");
  const { createEmptyKycDocuments } = await import("./store.ts");

  const docs = createEmptyKycDocuments();
  docs.aadhaar.status = "pending";
  docs.aadhaar.masked_number = "XXXX-XXXX-2346";

  const mockUser: any = {
    id: 99,
    kyc_status: "pending",
    kyc_verified: false,
    kyc_selected_doc_type: "aadhaar",
    kyc_documents: docs,
  };

  applyAdminKycDecision(mockUser, "approved", "wilwin2008pw@gmail.com", "Original verified");
  assert.equal(mockUser.kyc_verified, true);
  assert.equal(mockUser.kyc_status, "verified");
  assert.equal(mockUser.kyc_documents.aadhaar.status, "verified");
  assert.equal(mockUser.kyc_reviewed_by, "wilwin2008pw@gmail.com");

  applyAdminKycDecision(mockUser, "rejected", "wilwin2008pw@gmail.com", "Mismatch");
  assert.equal(mockUser.kyc_verified, false);
  assert.equal(mockUser.kyc_status, "rejected");
  assert.equal(mockUser.kyc_documents.aadhaar.status, "rejected");
});

test("matchFreeRegistrationPass supports voucher codes, phone/email allowlist, and owner test mode", () => {
  const passes = [
    {
      id: 1,
      code: "PS-FREE-TEST01",
      role: "student" as const,
      target_phone: null,
      target_email: null,
      max_uses: 2,
      used_count: 1,
      auto_approve_kyc: true,
      active: true,
    },
    {
      id: 2,
      code: "PS-VIP-PHONE",
      role: "both" as const,
      target_phone: "9847112233",
      target_email: null,
      max_uses: 1,
      used_count: 0,
      auto_approve_kyc: false,
      active: true,
    },
    {
      id: 3,
      code: "PS-EXHAUSTED",
      role: "student" as const,
      target_phone: null,
      target_email: "vip@college.edu",
      max_uses: 1,
      used_count: 1,
      auto_approve_kyc: false,
      active: true,
    },
  ];

  // 1. Explicit voucher code match (case-insensitive)
  const byCode = matchFreeRegistrationPass({
    role: "student",
    phone: "9999888877",
    email: null,
    enteredCode: "ps-free-test01",
    passes,
    testModeEnabled: false,
    testModeAutoKyc: false,
  });
  assert.equal(byCode.waived, true);
  assert.equal(byCode.reason, "pass_code");
  assert.equal(byCode.passId, 1);
  assert.equal(byCode.autoApproveKyc, true);

  // 2. Wrong role for code is rejected with a clear error message
  const wrongRole = matchFreeRegistrationPass({
    role: "shopkeeper",
    phone: "9999888877",
    email: null,
    enteredCode: "PS-FREE-TEST01",
    passes,
    testModeEnabled: false,
    testModeAutoKyc: false,
  });
  assert.equal(wrongRole.waived, false);
  assert.ok(wrongRole.invalidCodeError);

  // 3. Phone allowlist auto-applies without entering any code
  const byPhone = matchFreeRegistrationPass({
    role: "student",
    phone: "+91 98471-12233",
    email: null,
    enteredCode: "",
    passes,
    testModeEnabled: false,
    testModeAutoKyc: false,
  });
  assert.equal(byPhone.waived, true);
  assert.equal(byPhone.reason, "allowlist_contact");
  assert.equal(byPhone.passId, 2);

  // 4. Exhausted pass does not match
  const exhausted = matchFreeRegistrationPass({
    role: "student",
    phone: "9000011111",
    email: "vip@college.edu",
    enteredCode: "PS-EXHAUSTED",
    passes,
    testModeEnabled: false,
    testModeAutoKyc: false,
  });
  assert.equal(exhausted.waived, false);
  assert.ok(exhausted.invalidCodeError);

  // 5. Global owner test mode grants free pass automatically without direct registration
  const byTestMode = matchFreeRegistrationPass({
    role: "student",
    phone: "9000099999",
    email: "tester@gmail.com",
    enteredCode: "",
    passes,
    testModeEnabled: true,
    testModeAutoKyc: true,
  });
  assert.equal(byTestMode.waived, true);
  assert.equal(byTestMode.reason, "owner_test_mode");
  assert.equal(byTestMode.autoApproveKyc, true);
});

test("isIsoDateInRange filters YYYY-MM-DD bounds inclusively for Admin Panel spreadsheets", () => {
  assert.equal(isIsoDateInRange("2026-11-20 14:30", "2026-11-15", "2026-11-25"), true);
  assert.equal(isIsoDateInRange("2026-11-15T00:00:00.000Z", "2026-11-15", "2026-11-25"), true);
  assert.equal(isIsoDateInRange("2026-11-25 23:59", "2026-11-15", "2026-11-25"), true);
  assert.equal(isIsoDateInRange("2026-11-14 23:59", "2026-11-15", "2026-11-25"), false);
  assert.equal(isIsoDateInRange("2026-11-26 00:01", "2026-11-15", "2026-11-25"), false);
  assert.equal(isIsoDateInRange("2026-11-20 14:30", null, null), true);
  assert.equal(isIsoDateInRange(null, "2026-11-15", null), false);
});

test("KYC submission strictly requires Admin Panel approval and cannot self-verify", async () => {
  const { checkOrConfirmKycProviderStatus, submitKycVerification } = await import("./kyc.ts");
  const { createEmptyKycDocuments } = await import("./store.ts");

  const validPng =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=";
  const mockUser: any = {
    id: 501,
    name: "Test Student",
    phone: "9847998877",
    role: "student",
    kyc_status: "not_submitted",
    kyc_verified: false,
    kyc_documents: createEmptyKycDocuments(),
  };

  const submitted = await submitKycVerification(mockUser, {
    doc_type: "pan",
    doc_number: "ABCPE1234F",
    photo_proof_data_url: validPng,
  });
  assert.equal(submitted.ok, true);
  assert.equal(mockUser.kyc_status, "pending");
  assert.equal(mockUser.kyc_verified, false);
  assert.equal(mockUser.kyc_challenge_code, null);

  // Calling status check must remain strictly pending (never self-approves)
  const checked = await checkOrConfirmKycProviderStatus(mockUser);
  assert.equal(checked.ok, true);
  assert.equal(mockUser.kyc_status, "pending");
  assert.equal(mockUser.kyc_verified, false);
});

test("normalizeAdminPhone normalizes 10-digit, 0-prefixed, and +91 Indian numbers and rejects invalid inputs", async () => {
  const { normalizeAdminPhone } = await import("./config.ts");

  assert.equal(normalizeAdminPhone("9847011223"), "9847011223");
  assert.equal(normalizeAdminPhone("+91 98470-11223"), "9847011223");
  assert.equal(normalizeAdminPhone("919847011223"), "9847011223");
  assert.equal(normalizeAdminPhone("09847011223"), "9847011223");
  assert.equal(normalizeAdminPhone("12345"), "");
  assert.equal(normalizeAdminPhone("1234567890123"), "");
  assert.equal(normalizeAdminPhone(""), "");
  assert.equal(normalizeAdminPhone(null), "");
});

test("isOriginAllowed permits trusted origins and custom ALLOWED_ORIGINS while blocking untrusted domains", async () => {
  const { isOriginAllowed } = await import("./config.ts");

  // Same-origin / server-to-server requests without Origin header
  assert.equal(isOriginAllowed(undefined, ""), true);
  // Local dev & mobile Capacitor origins
  assert.equal(isOriginAllowed("http://localhost:3000", ""), true);
  assert.equal(isOriginAllowed("http://127.0.0.1:4000", ""), true);
  assert.equal(isOriginAllowed("capacitor://localhost", ""), true);
  // Hosted cloud platforms
  assert.equal(isOriginAllowed("https://pocketshift-prod.run.app", ""), true);
  assert.equal(isOriginAllowed("https://pocketshift.onrender.com", ""), true);
  // Explicit custom domains via ALLOWED_ORIGINS
  assert.equal(
    isOriginAllowed("https://pocketshift.in", "https://pocketshift.in, https://admin.pocketshift.in/"),
    true
  );
  assert.equal(
    isOriginAllowed("https://admin.pocketshift.in", "https://pocketshift.in, https://admin.pocketshift.in/"),
    true
  );
  // Untrusted third-party domains must be rejected
  assert.equal(isOriginAllowed("https://evil.example.com", "https://pocketshift.in"), false);
  assert.equal(isOriginAllowed("https://pocketshift.in.evil.com", "https://pocketshift.in"), false);
});

test("resolveConfiguredOwnerEmail defaults to wilwin2008pw@gmail.com and ignores malformed env typos", async () => {
  const { resolveConfiguredOwnerEmail } = await import("./security.ts");

  assert.equal(resolveConfiguredOwnerEmail(undefined), "wilwin2008pw@gmail.com");
  assert.equal(resolveConfiguredOwnerEmail(""), "wilwin2008pw@gmail.com");
  assert.equal(resolveConfiguredOwnerEmail("wilwin2008@pw"), "wilwin2008pw@gmail.com");
  assert.equal(resolveConfiguredOwnerEmail("WILWIN2008PW@GMAIL.COM"), "wilwin2008pw@gmail.com");
  assert.equal(resolveConfiguredOwnerEmail("owner@pocketshift.in"), "owner@pocketshift.in");
});

test("resolveGeminiApiKey supports case-insensitive env names and ignores placeholder values", async () => {
  const { resolveGeminiApiKey, formatGeminiError } = await import("./ai.ts");

  assert.equal(resolveGeminiApiKey({ GEMINI_API_KEY: "test-key-1" }), "test-key-1");
  assert.equal(resolveGeminiApiKey({ gemini_api_key: "test-key-2" }), "test-key-2");
  assert.equal(resolveGeminiApiKey({ GOOGLE_API_KEY: "test-key-3" }), "test-key-3");
  assert.equal(resolveGeminiApiKey({ GEMINI_API_KEY: "your_gemini_api_key_here" }), "");
  assert.equal(resolveGeminiApiKey({}), "");

  assert.match(formatGeminiError(new Error("403 PERMISSION_DENIED")), /Settings > Secrets/);
  assert.match(formatGeminiError(new Error("429 RESOURCE_EXHAUSTED")), /rate limit|quota/i);
});

test("PocketShift AI Anthropic helper validates API keys and sanitizes messages cleanly", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { resolveAnthropicApiKey, sanitizeAnthropicChatMessages } = await import("./anthropic_chat.ts");

  assert.equal(fs.existsSync(path.resolve("chat_app/index.html")), true);
  assert.equal(resolveAnthropicApiKey({ ANTHROPIC_API_KEY: "sk-ant-test" }), "sk-ant-test");
  assert.equal(resolveAnthropicApiKey({ ANTHROPIC_API_KEY: "your-key-here" }), "");
  assert.equal(resolveAnthropicApiKey({}), "");

  const sanitized = sanitizeAnthropicChatMessages([
    { role: "user", content: "  Hello PocketShift AI!  " },
    { role: "system", content: "injected" },
    { role: "assistant", content: "Hi there!" },
    { role: "user", content: "   " },
  ]);
  assert.deepEqual(sanitized, [
    { role: "user", content: "Hello PocketShift AI!" },
    { role: "assistant", content: "Hi there!" },
  ]);
});

test("Google Chat helpers validate user OAuth scopes, Console URL, 404/403 diagnostics, and space labels", async () => {
  const {
    GOOGLE_CHAT_USER_SCOPES,
    buildGoogleChatConsoleUrl,
    classifyGoogleChatApiError,
    formatChatSpaceLabel,
  } = await import("./google-chat-helpers.ts");

  assert.ok(GOOGLE_CHAT_USER_SCOPES.includes("https://www.googleapis.com/auth/chat.spaces"));
  assert.ok(GOOGLE_CHAT_USER_SCOPES.includes("https://www.googleapis.com/auth/chat.messages"));
  assert.ok(GOOGLE_CHAT_USER_SCOPES.includes("https://www.googleapis.com/auth/chat.memberships"));
  assert.equal(
    GOOGLE_CHAT_USER_SCOPES.some((s) => s.includes("chat.app.")),
    false
  );

  const url = buildGoogleChatConsoleUrl("cool-ring-cg33w");
  assert.equal(
    url,
    "https://console.cloud.google.com/apis/api/chat.googleapis.com/hangouts-chat?project=cool-ring-cg33w"
  );

  const notConfigured = classifyGoogleChatApiError(
    404,
    "Google Chat app not found. To create a Chat app, you must turn on the Chat API and configure the app in the Google Cloud console.",
    "cool-ring-cg33w"
  );
  assert.equal(notConfigured.kind, "app_not_configured");
  assert.equal(notConfigured.consoleUrl, url);

  const workspaceReq = classifyGoogleChatApiError(
    403,
    "Consumer gmail.com accounts are not supported",
    "cool-ring-cg33w"
  );
  assert.equal(workspaceReq.kind, "workspace_required");

  const expired = classifyGoogleChatApiError(401, "Invalid Credentials", "cool-ring-cg33w");
  assert.equal(expired.kind, "auth_expired");

  assert.deepEqual(
    formatChatSpaceLabel({ displayName: "Shift Ops", spaceType: "SPACE", name: "spaces/AAAA1234" }),
    { title: "Shift Ops", badge: "Space" }
  );
  assert.deepEqual(
    formatChatSpaceLabel({ spaceType: "DIRECT_MESSAGE", name: "spaces/DM987654321" }),
    { title: "Direct Message (DM987654)", badge: "DM" }
  );
});

test("evaluateShopRatingAndComplaint verifies 0★ truth, hides private reason, suspends 1 year on Strike 1, and permanently bans on Strike 2", () => {
  const fixedNow = Date.UTC(2026, 11, 1, 10, 0, 0);

  // 1. Happy 5★ review -> no penalty
  const happy = evaluateShopRatingAndComplaint({
    stars: 5,
    problemFromMerchantSide: false,
    isBigProblem: false,
    privateReason: "",
    hasShiftRelationship: true,
    priorMajorStrikes: 0,
    nowMs: fixedNow,
  });
  assert.equal(happy.stars, 5);
  assert.equal(happy.is_five_star, true);
  assert.equal(happy.action_taken, "none");
  assert.equal(happy.new_strike_count, 0);

  // 2. 0★ spam / vague complaint -> rejected by AI truth check, no suspension
  const spam = evaluateShopRatingAndComplaint({
    stars: 0,
    problemFromMerchantSide: true,
    isBigProblem: true,
    privateReason: "asdfasdf",
    hasShiftRelationship: true,
    priorMajorStrikes: 0,
    nowMs: fixedNow,
  });
  assert.equal(spam.is_credible, false);
  assert.equal(spam.action_taken, "unverified_no_penalty");
  assert.equal(spam.vacancy_suspended_until, null);

  // 3. 0★ issue NOT from merchant side -> no penalty
  const notMerchant = evaluateShopRatingAndComplaint({
    stars: 0,
    problemFromMerchantSide: false,
    isBigProblem: true,
    privateReason: "Heavy rain delayed my bus and I reached the shop very late today.",
    hasShiftRelationship: true,
    priorMajorStrikes: 0,
    nowMs: fixedNow,
  });
  assert.equal(notMerchant.action_taken, "unverified_no_penalty");

  // 4. 1st credible BIG problem from merchant side -> 1-Year (365-day) Vacancy Suspension; private reason NEVER leaked
  const secretReason =
    "The shop owner refused to pay my ₹700 shift wage after I worked 8 hours and threatened me when I asked.";
  const strike1 = evaluateShopRatingAndComplaint({
    stars: 0,
    problemFromMerchantSide: true,
    isBigProblem: true,
    privateReason: secretReason,
    hasShiftRelationship: true,
    priorMajorStrikes: 0,
    nowMs: fixedNow,
  });
  assert.equal(strike1.is_credible, true);
  assert.equal(strike1.severity, "major");
  assert.equal(strike1.action_taken, "suspended_1_year");
  assert.equal(strike1.new_strike_count, 1);
  assert.equal(strike1.permanently_banned, false);
  assert.equal(strike1.account_suspended, false);
  assert.ok(strike1.vacancy_suspended_until);
  assert.equal(
    Math.round((Date.parse(strike1.vacancy_suspended_until!) - fixedNow) / (24 * 3600 * 1000)),
    365
  );
  assert.equal(strike1.merchant_policy_notice?.includes("₹700"), false);
  assert.equal(strike1.merchant_policy_notice?.includes("threatened"), false);

  // 5. 2nd credible BIG problem from same merchant -> Permanent Block & Suspension
  const strike2 = evaluateShopRatingAndComplaint({
    stars: 0,
    problemFromMerchantSide: true,
    isBigProblem: true,
    privateReason: "Merchant asked for illegal deposit fee and harassed another student worker during shift.",
    hasShiftRelationship: true,
    priorMajorStrikes: 1,
    nowMs: fixedNow,
  });
  assert.equal(strike2.is_credible, true);
  assert.equal(strike2.action_taken, "banned_permanently");
  assert.equal(strike2.new_strike_count, 2);
  assert.equal(strike2.permanently_banned, true);
  assert.equal(strike2.account_suspended, true);
});

test("calculateStudentReferralReward enforces RBI-legal subscription-only credits with randomized 30–45 reset cycle and ₹25 on >10 then restart from 1st", () => {
  assert.equal(generateStudentReferralCode(12, "9847004321"), "PSREF124321");

  // Randomized threshold picker always stays within [30, 45] inclusive
  assert.equal(pickNextGlobalReferralResetThreshold(0), 30);
  assert.equal(pickNextGlobalReferralResetThreshold(0.5), 38);
  assert.equal(pickNextGlobalReferralResetThreshold(0.999999), 45);
  for (let i = 0; i < 40; i++) {
    const picked = pickNextGlobalReferralResetThreshold();
    assert.ok(picked >= 30 && picked <= 45, `Expected 30..45, got ${picked}`);
  }

  // Cycle 1 with randomized threshold = 38: referrals 1..37 MUST strictly award ₹5–₹15 (never ₹20)
  for (let step = 0; step < 37; step++) {
    const r = calculateStudentReferralReward({
      globalReferralsBefore: step,
      globalCycleCountBefore: step,
      globalResetThreshold: 38,
      studentCycleCountBefore: step % 10,
      randomRoll: 0.99,
    });
    assert.equal(r.withdrawable_as_cash, false);
    assert.equal(r.credit_type, "pocket_shift_credits_subscription_only");
    assert.equal(r.unlocked_20_tier_active, false);
    assert.equal(r.global_cycle_reset, false);
    assert.equal(r.next_global_cycle_count, step + 1);
    assert.equal(r.next_global_reset_threshold, 38);
    assert.ok(r.reward_amount_inr >= 5 && r.reward_amount_inr <= 15);
    assert.notEqual(r.reward_amount_inr, 20);
  }

  // Referral #38 hits the 38 threshold -> awards ₹20, resets global cycle to 0, and picks a fresh 30..45 threshold (e.g. 43)
  const hitCycle1 = calculateStudentReferralReward({
    globalReferralsBefore: 37,
    globalCycleCountBefore: 37,
    globalResetThreshold: 38,
    studentCycleCountBefore: 2,
    randomRoll: 0.1,
    nextThresholdRoll: 0.85, // 30 + floor(0.85 * 16) = 43
  });
  assert.equal(hitCycle1.tier, "unlocked_20_after_30_global");
  assert.equal(hitCycle1.reward_amount_inr, 20);
  assert.equal(hitCycle1.unlocked_20_tier_active, true);
  assert.equal(hitCycle1.global_cycle_reset, true);
  assert.equal(hitCycle1.next_global_cycle_count, 0);
  assert.equal(hitCycle1.next_global_reset_threshold, 43);

  // Referral #39 (step 1 of Cycle 2 with threshold 43) -> back to ₹5–₹15 after reset!
  const cycle2First = calculateStudentReferralReward({
    globalReferralsBefore: hitCycle1.global_referral_number,
    globalCycleCountBefore: hitCycle1.next_global_cycle_count,
    globalResetThreshold: hitCycle1.next_global_reset_threshold,
    studentCycleCountBefore: 0,
    randomRoll: 0.95,
  });
  assert.equal(cycle2First.global_cycle_step_completed, 1);
  assert.equal(cycle2First.next_global_cycle_count, 1);
  assert.equal(cycle2First.global_cycle_reset, false);
  assert.equal(cycle2First.tier, "standard_5_to_15");
  assert.ok(cycle2First.reward_amount_inr >= 5 && cycle2First.reward_amount_inr <= 15);

  // Referral #81 (step 43 of Cycle 2) -> awards ₹20 and resets again with a new 30..45 threshold (e.g. 30)
  const hitCycle2 = calculateStudentReferralReward({
    globalReferralsBefore: 80,
    globalCycleCountBefore: 42,
    globalResetThreshold: 43,
    studentCycleCountBefore: 4,
    nextThresholdRoll: 0.0, // 30
  });
  assert.equal(hitCycle2.reward_amount_inr, 20);
  assert.equal(hitCycle2.global_cycle_reset, true);
  assert.equal(hitCycle2.next_global_cycle_count, 0);
  assert.equal(hitCycle2.next_global_reset_threshold, 30);

  // Same student refers MORE than 10 students (11th referral in cycle) -> ₹25 for 1 time, then restarts from 1st
  const milestone11 = calculateStudentReferralReward({
    globalReferralsBefore: 10,
    globalCycleCountBefore: 10,
    globalResetThreshold: 35,
    studentCycleCountBefore: 10,
    randomRoll: 0.2,
  });
  assert.equal(milestone11.tier, "milestone_25_over_10");
  assert.equal(milestone11.reward_amount_inr, 25);
  assert.equal(milestone11.student_cycle_step_completed, 11);
  assert.equal(milestone11.next_student_cycle_count, 0);
  assert.equal(milestone11.restarted_cycle, true);
  assert.equal(milestone11.global_cycle_reset, false);
  assert.equal(milestone11.next_global_cycle_count, 11);

  // Next referral (12th overall) restarts student's personal counter from 1st in the new cycle
  const restartFirst = calculateStudentReferralReward({
    globalReferralsBefore: 11,
    globalCycleCountBefore: milestone11.next_global_cycle_count,
    globalResetThreshold: milestone11.next_global_reset_threshold,
    studentCycleCountBefore: milestone11.next_student_cycle_count,
    randomRoll: 0.5,
  });
  assert.equal(restartFirst.student_cycle_step_completed, 1);
  assert.equal(restartFirst.next_student_cycle_count, 1);
  assert.equal(restartFirst.restarted_cycle, false);
  assert.ok(restartFirst.reward_amount_inr >= 5 && restartFirst.reward_amount_inr <= 15);
});

test("calculateCreditSubscriptionRedemption & computeMonthlyExpiryIso apply credits strictly toward ₹100/month plan", () => {
  const partial = calculateCreditSubscriptionRedemption(65, 100);
  assert.equal(partial.credits_applied, 65);
  assert.equal(partial.remaining_upi_payable, 35);
  assert.equal(partial.remaining_credits_after, 0);
  assert.equal(partial.fully_covered_by_credits, false);

  const full = calculateCreditSubscriptionRedemption(125, 100);
  assert.equal(full.credits_applied, 100);
  assert.equal(full.remaining_upi_payable, 0);
  assert.equal(full.remaining_credits_after, 25);
  assert.equal(full.fully_covered_by_credits, true);

  const now = Date.UTC(2026, 11, 1, 12, 0, 0);
  const monthCycle = computeMonthlyExpiryIso(null, now);
  assert.equal(
    Math.round((Date.parse(monthCycle.expiresAt) - now) / (24 * 3600 * 1000)),
    30
  );
});

test("calculateStudentReferralWalletBreakdown locks first ₹100 for next renewal and makes anything above ₹100 withdrawable for any purpose", () => {
  const zero = calculateStudentReferralWalletBreakdown(0);
  assert.equal(zero.reserved_for_renewal_inr, 0);
  assert.equal(zero.withdrawable_available_inr, 0);
  assert.equal(zero.shortfall_for_next_renewal_inr, 100);

  // Under ₹100: cannot withdraw anything (locked for next month renewal)
  const under100 = calculateStudentReferralWalletBreakdown(85);
  assert.equal(under100.reserved_for_renewal_inr, 85);
  assert.equal(under100.withdrawable_available_inr, 0);
  assert.equal(under100.shortfall_for_next_renewal_inr, 15);

  // Exactly ₹100: first ₹100 locked for renewal, ₹0 withdrawable
  const exact100 = calculateStudentReferralWalletBreakdown(100);
  assert.equal(exact100.reserved_for_renewal_inr, 100);
  assert.equal(exact100.withdrawable_available_inr, 0);
  assert.equal(exact100.shortfall_for_next_renewal_inr, 0);

  // Above ₹100 (e.g. ₹145): first ₹100 locked, ₹45 withdrawable or usable for any purpose
  const over100 = calculateStudentReferralWalletBreakdown(145);
  assert.equal(over100.reserved_for_renewal_inr, 100);
  assert.equal(over100.withdrawable_available_inr, 45);
  assert.equal(over100.shortfall_for_next_renewal_inr, 0);
});

test("calculateAutoRenewalSplit deducts ₹100 from wallet first, splits ₹10/₹20 wallet + Auto-Pay balance, or full ₹100 via Auto-Pay", () => {
  // 1. Wallet already has >= ₹100 -> deduct ₹100 from wallet even if Auto-Pay is off
  const fullWallet = calculateAutoRenewalSplit({
    walletBalanceInr: 135,
    autopayEnabled: false,
    autopayUpiId: null,
  });
  assert.equal(fullWallet.can_auto_renew, true);
  assert.equal(fullWallet.mode, "wallet_full_100");
  assert.equal(fullWallet.wallet_deducted_inr, 100);
  assert.equal(fullWallet.autopay_deducted_inr, 0);
  assert.equal(fullWallet.remaining_wallet_after_inr, 35);

  // 2. Wallet has ₹20 + Auto-Pay enabled -> deduct ₹20 from wallet + ₹80 balance from Auto-Pay UPI
  const partial20 = calculateAutoRenewalSplit({
    walletBalanceInr: 20,
    autopayEnabled: true,
    autopayUpiId: "diya@okaxis",
  });
  assert.equal(partial20.can_auto_renew, true);
  assert.equal(partial20.mode, "wallet_plus_autopay_split");
  assert.equal(partial20.wallet_deducted_inr, 20);
  assert.equal(partial20.autopay_deducted_inr, 80);
  assert.equal(partial20.remaining_wallet_after_inr, 0);

  // 3. Wallet has ₹10 + Auto-Pay enabled -> deduct ₹10 from wallet + ₹90 balance from Auto-Pay UPI
  const partial10 = calculateAutoRenewalSplit({
    walletBalanceInr: 10,
    autopayEnabled: true,
    autopayUpiId: "diya@okaxis",
  });
  assert.equal(partial10.can_auto_renew, true);
  assert.equal(partial10.mode, "wallet_plus_autopay_split");
  assert.equal(partial10.wallet_deducted_inr, 10);
  assert.equal(partial10.autopay_deducted_inr, 90);
  assert.equal(partial10.remaining_wallet_after_inr, 0);

  // 4. Wallet has ₹0 + Auto-Pay enabled -> deduct full ₹100 from Auto-Pay UPI
  const emptyWallet = calculateAutoRenewalSplit({
    walletBalanceInr: 0,
    autopayEnabled: true,
    autopayUpiId: "diya@okaxis",
  });
  assert.equal(emptyWallet.can_auto_renew, true);
  assert.equal(emptyWallet.mode, "autopay_full_100");
  assert.equal(emptyWallet.wallet_deducted_inr, 0);
  assert.equal(emptyWallet.autopay_deducted_inr, 100);
  assert.equal(emptyWallet.remaining_wallet_after_inr, 0);

  // 5. Wallet < ₹100 and Auto-Pay not configured -> flags balance needed via Auto-Pay
  const needsAutopay = calculateAutoRenewalSplit({
    walletBalanceInr: 20,
    autopayEnabled: false,
    autopayUpiId: null,
  });
  assert.equal(needsAutopay.can_auto_renew, false);
  assert.equal(needsAutopay.mode, "needs_autopay_for_balance");
  assert.equal(needsAutopay.wallet_deducted_inr, 20);
  assert.equal(needsAutopay.autopay_deducted_inr, 80);
});

test("Admin passwordless handoff codes are single-use and role-checked", async () => {
  const { createAdminHandoffCode, consumeAdminHandoffCode } = await import("./store.ts");

  const code1 = createAdminHandoffCode({
    userId: 42,
    role: "student",
    adminEmail: "wilwin2008pw@gmail.com",
  });
  assert.ok(code1.length >= 24);

  // Correct role succeeds once
  const valid = consumeAdminHandoffCode(code1, "student");
  assert.ok(valid);
  assert.equal(valid.userId, 42);
  assert.equal(valid.role, "student");
  assert.equal(valid.adminEmail, "wilwin2008pw@gmail.com");

  // Reusing the same code must fail (single-use)
  assert.equal(consumeAdminHandoffCode(code1, "student"), null);

  // Wrong role fails and consumes the code to prevent probing
  const code2 = createAdminHandoffCode({
    userId: 77,
    role: "shopkeeper",
    adminEmail: "wilwin2008pw@gmail.com",
  });
  assert.equal(consumeAdminHandoffCode(code2, "student"), null);
  assert.equal(consumeAdminHandoffCode(code2, "shopkeeper"), null);
  assert.equal(consumeAdminHandoffCode("", "student"), null);
});

test("Merchant poster validation checks magic bytes and vacancy normalizer parses INR and clamps dates", async () => {
  const {
    validateAndParsePosterDataUrl,
    sanitizeStoredPosterImage,
    normalizeExtractedPosterVacancy,
  } = await import("./anthropic_chat.ts");

  const validPng =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=";
  const parsed = validateAndParsePosterDataUrl(validPng);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.mimeType, "image/png");
  assert.ok(sanitizeStoredPosterImage(validPng)?.startsWith("data:image/png;base64,"));

  const spoofedSvg =
    "data:image/png;base64," + Buffer.from("<svg><script>alert(1)</script></svg>").toString("base64");
  assert.equal(validateAndParsePosterDataUrl(spoofedSvg).valid, false);
  assert.equal(sanitizeStoredPosterImage(spoofedSvg), null);

  const normalized = normalizeExtractedPosterVacancy(
    {
      job_mode: "offline",
      title: "Cafe Helper & Billing Staff",
      description: "Assist customers at counter.",
      location: "Thrissur Round",
      pay_amount: "₹650/day",
      shift_date: "2020-01-01",
      shift_time: "9:00 AM - 5:00 PM",
      is_urgent_sos: true,
    },
    { todayIso: "2026-12-13", defaultLocation: "Kochi" }
  );
  assert.equal(normalized.pay_amount, 650);
  assert.equal(normalized.shift_date, "2026-12-13");
  assert.equal(normalized.is_urgent_sos, true);
  assert.equal(normalized.location, "Thrissur Round");
});

test("Student resume upload strictly enforces PDF format (%PDF) and normalizes required registration fields", async () => {
  const {
    validateAndParseResumeUpload,
    normalizeExtractedStudentResume,
  } = await import("./anthropic_chat.ts");

  const validPdfDataUrl =
    "data:application/pdf;base64," +
    Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF").toString("base64");
  const okPdf = validateAndParseResumeUpload(validPdfDataUrl, "muhsin_resume.pdf");
  assert.equal(okPdf.valid, true);
  assert.equal(okPdf.mimeType, "application/pdf");

  // Non-PDF formats (PNG, DOCX, plain text, spoofed PDF) must be rejected
  const pngDataUrl =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=";
  assert.equal(validateAndParseResumeUpload(pngDataUrl, "resume.png").valid, false);
  const txtDataUrl =
    "data:text/plain;base64," + Buffer.from("Muhammed Muhsin A 8590160800").toString("base64");
  assert.equal(validateAndParseResumeUpload(txtDataUrl, "resume.txt").valid, false);
  const spoofedPdf =
    "data:application/pdf;base64," + Buffer.from("NOT_A_REAL_PDF_FILE_CONTENT").toString("base64");
  assert.equal(validateAndParseResumeUpload(spoofedPdf, "fake.pdf").valid, false);

  // Full standard student resume normalization
  const fullProfile = normalizeExtractedStudentResume({
    name: "Muhammed Muhsin A",
    phone: "+91 85901-60800",
    email: "Muhsiii@gmail.com",
    institution_type: "Royal College of Engineering and Technology",
    location: "Malappuram",
    skills: ["Html", "Java", "Python", "Css", "C++", "C", "JavaScript"],
  });
  assert.equal(fullProfile.name, "Muhammed Muhsin A");
  assert.equal(fullProfile.phone, "8590160800");
  assert.equal(fullProfile.email, "muhsiii@gmail.com");
  assert.equal(fullProfile.institution_type, "Royal College of Engineering and Technology");
  assert.equal(fullProfile.location, "Malappuram");
  assert.equal(fullProfile.skills, "Html, Java, Python, Css, C++, C, JavaScript");
  assert.deepEqual(fullProfile.missing_required_fields, []);

  // Missing phone gets flagged clearly
  const partial = normalizeExtractedStudentResume({
    name: "Ananya Nair",
    phone: "",
    institution_type: "CET",
    location: "Trivandrum",
    skills: "Canva, Excel",
  });
  assert.deepEqual(partial.missing_required_fields, ["phone"]);
});

test("Free automatic student resume parser extracts all fields from digvirtual.com PDF OCR text with zero API keys", async () => {
  const { parseStudentResumeText, parseVacancyPosterText } = await import("./resume_parser.ts");

  const sampleOcr = [
    "| 0 .",
    "| a Muhammed Muhsin A",
    "\\ 4",
    "Ro 8590160800 & muhsiii@gmail.com © Malappuram",
    "| About Me",
    "I am a 1st year engineering student in royal College of engineering and technology and know the base coding language i trying to learn in deep",
    "| Projects",
    "Campus hub",
    "Html, css, docker",
    "| Education",
    "Engineering student",
    "| skins",
    "Html Java Python Css C++ (of JavaScript Badminton",
    "| Languages",
    "English Malayalam",
  ].join("\n");

  const parsed = parseStudentResumeText(sampleOcr, "Muhammed_Muhsin_A_Resume (4).pdf");
  assert.equal(parsed.name, "Muhammed Muhsin A");
  assert.equal(parsed.phone, "8590160800");
  assert.equal(parsed.email, "muhsiii@gmail.com");
  assert.equal(parsed.location, "Malappuram");
  assert.equal(parsed.institution_type, "Royal College of Engineering and Technology");
  assert.match(parsed.skills, /HTML/);
  assert.match(parsed.skills, /JavaScript/);
  assert.match(parsed.skills, /Python/);
  assert.match(parsed.skills, /Docker/);
  assert.deepEqual(parsed.missing_required_fields, []);

  // Also verify free poster text parser
  const vac = parseVacancyPosterText(
    "URGENT HIRING\nCafe Billing Staff\nPay: ₹600/day\nTiming: 10 AM - 6 PM\nLocation: Kochi MG Road",
    { todayIso: "2026-12-13" }
  );
  assert.equal(vac.title, "Cafe Billing Staff");
  assert.equal(vac.pay_amount, 600);
  assert.equal(vac.is_urgent_sos, true);
  assert.equal(vac.location, "Kochi MG Road");
});

test("PocketShift AI links to Gemini API via Interactions API with clean message sanitization", async () => {
  const { sanitizeGeminiChatMessages, runPocketShiftGeminiChat } = await import("./ai.ts");

  const sanitized = sanitizeGeminiChatMessages([
    { role: "system", content: "ignored" },
    { role: "user", content: "  How do student payouts work?  " },
    { role: "assistant", content: "Students receive wages via Direct Bank UPI." },
    { role: "user", content: "   " },
  ]);
  assert.deepEqual(sanitized, [
    { role: "user", content: "How do student payouts work?" },
    { role: "assistant", content: "Students receive wages via Direct Bank UPI." },
  ]);

  const savedKeys = {
    GEMINI_API_KEY: process.env.GEMINI_API_KEY,
    GOOGLE_API_KEY: process.env.GOOGLE_API_KEY,
    VITE_GEMINI_API_KEY: process.env.VITE_GEMINI_API_KEY,
    API_KEY: process.env.API_KEY,
  };
  delete process.env.GEMINI_API_KEY;
  delete process.env.GOOGLE_API_KEY;
  delete process.env.VITE_GEMINI_API_KEY;
  delete process.env.API_KEY;
  try {
    await assert.rejects(
      () => runPocketShiftGeminiChat([{ role: "user", content: "Hello" }]),
      /GEMINI_API_KEY is not configured/
    );
  } finally {
    if (savedKeys.GEMINI_API_KEY !== undefined) process.env.GEMINI_API_KEY = savedKeys.GEMINI_API_KEY;
    if (savedKeys.GOOGLE_API_KEY !== undefined) process.env.GOOGLE_API_KEY = savedKeys.GOOGLE_API_KEY;
    if (savedKeys.VITE_GEMINI_API_KEY !== undefined) process.env.VITE_GEMINI_API_KEY = savedKeys.VITE_GEMINI_API_KEY;
    if (savedKeys.API_KEY !== undefined) process.env.API_KEY = savedKeys.API_KEY;
  }
});

test("student PDF resume endpoint helpers enforce %PDF-, 15 MB limit, and safe storage lifecycle", () => {
  const fake = validateStudentResumePdfDataUrl("data:application/pdf;base64,bm90YXBkZg==", "fake.pdf");
  assert.equal(fake.valid, false);

  assert.equal(resolveSafeStudentResumePath("../secret.pdf"), null);
  assert.equal(resolveSafeStudentResumePath("resume_u1_123_abc.pdf"), null);

  const samplePdf = Buffer.concat([
    Buffer.from("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n", "ascii"),
    Buffer.alloc(80, 0x30),
    Buffer.from("\n%%EOF\n", "ascii"),
  ]);
  const sampleUrl = `data:application/pdf;base64,${samplePdf.toString("base64")}`;
  const saved = validateAndSaveStudentResumePdf(999991, sampleUrl, "My Resume.pdf");
  assert.equal(saved.ok, true);
  assert.ok(saved.fileName);

  try {
    const loaded = readStudentResumePdf(saved.fileName);
    assert.ok(loaded);
    assert.equal(loaded.mime, "application/pdf");
    assert.equal(loaded.buffer.equals(samplePdf), true);
  } finally {
    assert.equal(deleteStudentResumePdf(saved.fileName), true);
    assert.equal(readStudentResumePdf(saved.fileName), null);
  }

  const sixMbPdf = Buffer.concat([
    Buffer.from("%PDF-1.4\n", "ascii"),
    Buffer.alloc(6 * 1024 * 1024, 0x30),
    Buffer.from("\n%%EOF\n", "ascii"),
  ]);
  const sixMbRes = validateStudentResumePdfDataUrl(
    `data:application/pdf;base64,${sixMbPdf.toString("base64")}`,
    "six_mb.pdf"
  );
  assert.equal(sixMbRes.valid, true);

  const sixteenMbPdf = Buffer.concat([
    Buffer.from("%PDF-1.4\n", "ascii"),
    Buffer.alloc(16 * 1024 * 1024, 0x30),
    Buffer.from("\n%%EOF\n", "ascii"),
  ]);
  const sixteenMbRes = validateStudentResumePdfDataUrl(
    `data:application/pdf;base64,${sixteenMbPdf.toString("base64")}`,
    "sixteen_mb.pdf"
  );
  assert.equal(sixteenMbRes.valid, false);
  assert.match(String(sixteenMbRes.error || ""), /15 MB/);
  assert.match(String(sixteenMbRes.error || ""), /16\.0 MB/);
});

test("getDataDir falls back to a writable directory when DATA_DIR is not writable", () => {
  const prev = process.env.DATA_DIR;
  process.env.DATA_DIR = "/app/data";
  try {
    const resolved = getDataDir();
    assert.ok(resolved);
    const probe = path.join(resolved, `.test_probe_${Date.now()}`);
    fs.writeFileSync(probe, "ok");
    fs.unlinkSync(probe);
  } finally {
    if (prev === undefined) delete process.env.DATA_DIR;
    else process.env.DATA_DIR = prev;
  }
});

test("WhatsApp weekly reminder helpers normalize numbers, verify webhook HMAC, handle STOP/START, and check 7-day interval", () => {
  assert.equal(normalizeWhatsAppE164("9847001122"), "919847001122");
  assert.equal(normalizeWhatsAppE164("+91 98470-01122"), "919847001122");
  assert.equal(normalizeWhatsAppE164("09847001122"), "919847001122");
  assert.equal(normalizeWhatsAppE164("12345"), "");

  assert.equal(
    verifyWhatsAppChallenge({
      mode: "subscribe",
      verifyToken: "my-secret-token",
      challenge: "123456",
      expectedToken: "my-secret-token",
    }),
    "123456"
  );
  assert.equal(
    verifyWhatsAppChallenge({
      mode: "subscribe",
      verifyToken: "wrong-token",
      challenge: "123456",
      expectedToken: "my-secret-token",
    }),
    null
  );

  const raw = Buffer.from(JSON.stringify({ object: "whatsapp_business_account" }), "utf8");
  const secret = "test-app-secret-123";
  const goodSig = `sha256=${crypto.createHmac("sha256", secret).update(raw).digest("hex")}`;
  assert.equal(verifyWhatsAppSignature(raw, goodSig, secret), true);
  assert.equal(verifyWhatsAppSignature(raw, "sha256=" + "0".repeat(64), secret), false);
  assert.equal(verifyWhatsAppSignature(raw, goodSig, ""), false);

  assert.equal(isOptOutCommand("STOP"), true);
  assert.equal(isOptOutCommand("unsubscribe!"), true);
  assert.equal(isOptOutCommand("how do I apply"), false);
  assert.equal(isOptInCommand("START"), true);

  const parsed = extractInboundWhatsAppMessages({
    entry: [
      {
        changes: [
          {
            value: {
              messages: [
                {
                  id: "wamid.abc123",
                  from: "919847001122",
                  type: "text",
                  text: { body: "How do I upload my resume?" },
                },
              ],
            },
          },
        ],
      },
    ],
  });
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].from_phone, "919847001122");
  assert.equal(parsed[0].text, "How do I upload my resume?");

  assert.match(buildWeeklyReminderMessage("Aarav Kumar", "student"), /Student Portal/);
  assert.match(buildWeeklyReminderMessage("Meera Nair", "shopkeeper"), /Merchant Console/);

  const now = Date.UTC(2026, 11, 26, 12, 0, 0);
  const baseUser = {
    registration_completed: true,
    account_suspended: false,
    permanently_banned: false,
    whatsapp_opt_in: true,
    phone: "9847001122",
    whatsapp_last_reminder_at: null,
  } as Parameters<typeof isUserDueForWeeklyReminder>[0];
  assert.equal(isUserDueForWeeklyReminder(baseUser, now, 7), true);
  assert.equal(
    isUserDueForWeeklyReminder(
      { ...baseUser, whatsapp_last_reminder_at: new Date(now - 3 * 86400_000).toISOString() },
      now,
      7
    ),
    false
  );
  assert.equal(
    isUserDueForWeeklyReminder(
      { ...baseUser, whatsapp_last_reminder_at: new Date(now - 8 * 86400_000).toISOString() },
      now,
      7
    ),
    true
  );
  assert.equal(isUserDueForWeeklyReminder({ ...baseUser, whatsapp_opt_in: false }, now, 7), false);

  const defaultCfg = getWhatsAppConfig({});
  assert.equal(defaultCfg.senderNumber, "918078836082");
  assert.equal(defaultCfg.chatUrl, "https://wa.me/918078836082");
  const overrideCfg = getWhatsAppConfig({ WHATSAPP_SENDER_NUMBER: "8078836082" });
  assert.equal(overrideCfg.senderNumber, "918078836082");
});







