import test from "node:test";
import assert from "node:assert/strict";
import {
  build30DayCompletionTrend,
  buildUpiPaymentUri,
  calculateMonthlyUpiFee,
  calculateProgressAnalytics,
  computeAnnualExpiryIso,
  escapeCsvCell,
  evaluateSubscription,
  isIsoDateInRange,
  isValidUtrNumber,
  matchFreeRegistrationPass,
  parseUpiQrPayload,
} from "./domain.ts";
import {
  validateAadhaar,
  validateDrivingLicense,
  validateKycPhotoProofDataUrl,
  validatePan,
} from "./kyc.ts";

test("annual student & merchant subscriptions (Student ₹100/yr; Merchant Year 1 Free then ₹100/yr)", () => {
  const now = Date.UTC(2026, 5, 1, 12, 0, 0);

  const inactive = evaluateSubscription("student", null, null, now);
  assert.equal(inactive.subscription_plan, "student_annual_100");
  assert.equal(inactive.subscription_status, "inactive");
  assert.equal(inactive.is_active, false);
  assert.equal(inactive.subscription_days_remaining, 0);

  const cycle = computeAnnualExpiryIso(null, now);
  const active = evaluateSubscription("student", cycle.startedAt, cycle.expiresAt, now);
  assert.equal(active.subscription_status, "active");
  assert.equal(active.is_active, true);
  assert.equal(active.subscription_days_remaining, 365);

  const expired = evaluateSubscription(
    "student",
    cycle.startedAt,
    cycle.expiresAt,
    now + 366 * 24 * 60 * 60 * 1000
  );
  assert.equal(expired.subscription_status, "expired");
  assert.equal(expired.is_active, false);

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
    subscription_plan: "student_annual_100" as const,
    subscription_started_at: now.toISOString(),
    subscription_expires_at: new Date(now.getTime() + 365 * 24 * 3600 * 1000).toISOString(),
    subscription_waived_by_admin: false,
    terms_accepted: true,
    terms_accepted_at: now.toISOString(),
    autopay_enabled: true,
    autopay_mandate_id: "PS-AUTOPAY-S2-ABC123",
    autopay_upi_id: "aarav@okaxis",
    autopay_upi_app: "GPay",
    autopay_next_charge_at: new Date(now.getTime() + 365 * 24 * 3600 * 1000).toISOString(),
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
  assert.ok(csv.includes("Student Annual ₹100/Year (ACTIVE, 365 days left)"));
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

test("resolveChatModel selects gemini-4-hydrogen or gemini-3.1-flash-lite safely", async () => {
  const { resolveChatModel } = await import("./ai.ts");

  assert.equal(resolveChatModel(undefined), "gemini-4-hydrogen");
  assert.equal(resolveChatModel("gemini-4-hydrogen"), "gemini-4-hydrogen");
  assert.equal(resolveChatModel("gemini-3.1-flash-lite"), "gemini-3.1-flash-lite");
  assert.equal(resolveChatModel("fast"), "gemini-3.1-flash-lite");
  assert.equal(resolveChatModel("gemini-1.5-flash"), "gemini-4-hydrogen");
  assert.equal(resolveChatModel("unknown-model"), "gemini-4-hydrogen");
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




