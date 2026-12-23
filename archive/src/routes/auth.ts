import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { createAccessToken, requireAuth, type AuthenticatedRequest } from "../auth.ts";
import {
  calculateStudentReferralReward,
  computeAnnualExpiryIso,
  currentYearMonth,
  generateStudentReferralCode,
  matchFreeRegistrationPass,
} from "../domain.ts";
import {
  checkOrConfirmKycProviderStatus,
  deleteStudentResumePdf,
  readStudentResumePdf,
  submitKycVerification,
  validateAndSaveStudentResumePdf,
} from "../kyc.ts";
import {
  ADMIN_OWNER_EMAIL,
  createRateLimiter,
  hashPassword,
  validatePasswordStrength,
  verifyPassword,
} from "../security.ts";
import {
  buildUpiId,
  consumeAdminHandoffCode,
  createEmptyKycDocuments,
  findUserByEmail,
  findUserByPhone,
  findUserByReferralCode,
  processDueStudentMonthlyRenewal,
  recordTransaction,
  saveStoreToDisk,
  serializeUser,
  store,
  type ReferralRecord,
  type UserRecord,
} from "../store.ts";

export const authRouter = Router();

const authRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  max: 30,
  label: "authentication",
});

authRouter.get("/google-config", (_req: Request, res: Response) => {
  const cid = (process.env.GOOGLE_CLIENT_ID || "").trim();
  res.json({
    google_client_id: cid,
    mode: cid ? "google_id_token_verified" : "google_email_lookup",
    existing_accounts_only: true,
    auto_create_disabled: true,
  });
});

// STRICT GOOGLE SIGN-IN (Existing accounts only + exact role isolation)
authRouter.post("/google-signin", authRateLimit, async (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const role = String(body.role || "").trim().toLowerCase();
  if (role !== "student" && role !== "shopkeeper") {
    res.status(400).json({ detail: "Account role must be either student or merchant (shopkeeper)." });
    return;
  }

  let email = String(body.email || "").trim().toLowerCase();
  let googleSub = body.google_sub ? String(body.google_sub) : null;
  const idToken = body.id_token ? String(body.id_token) : null;
  const preferredLang = body.preferred_lang ? String(body.preferred_lang) : "en";

  const cid = (process.env.GOOGLE_CLIENT_ID || "").trim();
  if (cid && idToken) {
    try {
      const resp = await fetch(
        `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`,
        { signal: AbortSignal.timeout(10000) }
      );
      if (!resp.ok) {
        res.status(401).json({ detail: "Google ID token verification failed." });
        return;
      }
      const info = (await resp.json()) as {
        aud?: string;
        email?: string;
        email_verified?: string;
        sub?: string;
      };
      if (info.aud !== cid) {
        res.status(401).json({ detail: "Google Client ID mismatch." });
        return;
      }
      if (info.email_verified === "false") {
        res.status(401).json({ detail: "Google account email is not verified." });
        return;
      }
      email = String(info.email || email).trim().toLowerCase();
      googleSub = info.sub || googleSub;
    } catch {
      res.status(401).json({ detail: "Google ID token verification failed." });
      return;
    }
  }

  if (!email || !email.includes("@")) {
    res.status(400).json({ detail: "Enter a valid registered Google email address." });
    return;
  }

  const user = findUserByEmail(email);
  const roleLabel = role === "shopkeeper" ? "Merchant" : "Student";

  if (!user) {
    res.status(404).json({
      detail: `No existing ${roleLabel} account found for ${email}. Google Sign-In never creates new accounts — please register your ${roleLabel} account first.`,
    });
    return;
  }

  if (user.role !== role) {
    const actualRoleLabel = user.role === "shopkeeper" ? "Merchant" : "Student";
    res.status(403).json({
      detail: `Role verification failed: ${email} is registered as a ${actualRoleLabel} account, not a ${roleLabel} account. Switch to the ${actualRoleLabel} portal to sign in.`,
    });
    return;
  }

  if (user.permanently_banned || user.account_suspended) {
    res.status(403).json({
      detail: user.permanently_banned
        ? "This account has been permanently blocked and suspended from PocketShift due to repeated verified safety/policy violations."
        : "This account is currently suspended by the administrator.",
    });
    return;
  }

  if (googleSub) user.google_sub = googleSub;
  if (preferredLang) user.preferred_lang = preferredLang;
  if (user.role === "student") {
    processDueStudentMonthlyRenewal(user);
  }
  saveStoreToDisk();

  const token = createAccessToken({ sub: String(user.id), role: user.role });
  res.json({
    access_token: token,
    token_type: "bearer",
    auth_provider: "google",
    role_verified: user.role,
    user: serializeUser(user),
  });
});

// STUDENT REGISTRATION WITH MANDATORY PASSWORD MODEL
authRouter.post("/student-register", authRateLimit, (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const name = String(body.name || "").trim();
  const phone = String(body.phone || "").trim();
  const inst = String(body.institution_type || "").trim();
  const skills = String(body.skills || "").trim();
  const loc = String(body.location || "").trim();
  const password = String(body.password || "");
  const confirmPassword =
    body.confirm_password !== undefined ? String(body.confirm_password) : password;
  const preferredLang = String(body.preferred_lang || "en").trim() || "en";
  const termsAccepted = body.terms_accepted === true;
  const autopayEnabled = Boolean(body.autopay_enabled);
  const autopayUpiId = String(body.autopay_upi_id || "").trim();
  const autopayUpiApp = String(body.autopay_upi_app || "GPay").trim() || "GPay";
  const bankUpiId = String(body.bank_upi_id || autopayUpiId || "").trim() || null;
  const referralCodeInput = String(body.referral_code || "").trim().toUpperCase();

  if (!name || phone.length < 8) {
    res.status(400).json({ detail: "Please enter your full name and valid mobile number." });
    return;
  }
  if (!inst || !skills || !loc) {
    res.status(400).json({ detail: "Please fill in all required student details." });
    return;
  }
  if (bankUpiId && (!bankUpiId.includes("@") || bankUpiId.length < 5)) {
    res.status(400).json({
      detail: "Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis, yourname@ybl) for instant Direct UPI shift wages.",
    });
    return;
  }
  if (!termsAccepted) {
    res.status(400).json({
      detail: "You must review and accept the PocketShift Terms & Conditions to register.",
    });
    return;
  }
  if (autopayEnabled && (!autopayUpiId.includes("@") || autopayUpiId.length < 5)) {
    res.status(400).json({
      detail: "Enter a valid UPI ID (e.g., yourname@okaxis) to enable Auto-Pay for your ₹100/month membership.",
    });
    return;
  }
  const pwdCheck = validatePasswordStrength(password);
  if (!pwdCheck.valid) {
    res.status(400).json({ detail: pwdCheck.error });
    return;
  }
  if (password !== confirmPassword) {
    res.status(400).json({ detail: "Password and Confirm Password do not match." });
    return;
  }

  const emailVal = String(body.email || "").trim().toLowerCase() || null;
  if (emailVal && findUserByEmail(emailVal)) {
    res.status(409).json({ detail: "This email is already registered to an existing account." });
    return;
  }

  const existing = findUserByPhone(phone);
  if (existing) {
    if (existing.role !== "student") {
      res
        .status(403)
        .json({ detail: "Role isolation block: This phone number belongs to a Merchant account." });
      return;
    }
    res
      .status(409)
      .json({ detail: "This mobile number is already registered. Use Returning Student Login." });
    return;
  }

  // Free registration is controlled exclusively from the separate Admin Panel
  // (Global Test Mode or Phone/Email Allowlist — never via a student-side code box).
  const freeMatch = matchFreeRegistrationPass({
    role: "student",
    phone,
    email: emailVal,
    enteredCode: "",
    testModeEnabled: Boolean(store.adminConfig.free_registration_test_mode),
    testModeAutoKyc: false,
    passes: Array.from(store.freePasses.values()),
  });

  let referrer: UserRecord | undefined;
  if (referralCodeInput) {
    referrer = findUserByReferralCode(referralCodeInput);
    if (!referrer) {
      res.status(400).json({
        detail: `Referral code "${referralCodeInput}" was not found. Double-check your friend's student referral code or leave it blank.`,
      });
      return;
    }
  }

  const nowIso = new Date().toISOString();
  const freeCycle = freeMatch.waived ? computeAnnualExpiryIso(null) : null;
  const id = store.nextIds.user++;
  const ownReferralCode = generateStudentReferralCode(id, phone);
  const user: UserRecord = {
    id,
    name,
    phone,
    email: emailVal,
    google_sub: null,
    password_hash: hashPassword(password),
    role: "student",
    institution_type: inst,
    skills,
    location: loc,
    preferred_lang: preferredLang,
    upi_id: buildUpiId(phone),
    bank_upi_id: bankUpiId,
    registration_completed: true,
    registration_fee_paid: freeMatch.waived,
    subscription_plan: freeMatch.waived ? "admin_free_annual" : "student_monthly_100",
    subscription_started_at: freeCycle ? freeCycle.startedAt : null,
    subscription_expires_at: freeCycle ? freeCycle.expiresAt : null,
    subscription_waived_by_admin: freeMatch.waived,
    terms_accepted: true,
    terms_accepted_at: nowIso,
    autopay_enabled: autopayEnabled,
    autopay_mandate_id: autopayEnabled
      ? `PS-AUTOPAY-S${id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`
      : null,
    autopay_upi_id: autopayEnabled ? autopayUpiId : null,
    autopay_upi_app: autopayEnabled ? autopayUpiApp : null,
    autopay_next_charge_at: autopayEnabled && freeCycle ? freeCycle.expiresAt : null,
    wallet_balance: 0.0,
    total_bank_wages_earned: 0.0,
    pocket_shift_credits: 0.0,
    referral_code: ownReferralCode,
    referred_by_user_id: referrer ? referrer.id : null,
    referral_total_count: 0,
    referral_cycle_count: 0,
    referral_total_earned: 0.0,
    pocket_goal: 3000.0,
    upi_outgoing_volume: 0.0,
    upi_outgoing_month: currentYearMonth(),
    upi_outgoing_monthly_volume: 0.0,
    business_name: null,
    aadhaar_number: null,
    pan_number: null,
    driving_license: null,
    kyc_selected_doc_type: null,
    kyc_original_number_enc: null,
    kyc_photo_proof_file: null,
    kyc_photo_proof_mime: null,
    kyc_photo_proof_uploaded_at: null,
    kyc_verified: false,
    kyc_status: "not_submitted",
    kyc_verification_mode: "not_submitted",
    kyc_provider_ref: null,
    kyc_provider_message:
      "Tap to select Aadhaar, PAN, or Driving Licence and upload photo proof for Admin Panel verification.",
    kyc_submitted_at: null,
    kyc_verified_at: null,
    kyc_reviewed_by: null,
    kyc_review_note: null,
    kyc_challenge_code: null,
    kyc_documents: createEmptyKycDocuments(),
    account_suspended: false,
    created_at: new Date(),
  };
  store.users.set(id, user);

  // Automatic Student Referral Reward -> Non-Withdrawable Pocket Shift Credits (Subscription-Only, 100% RBI-Legal)
  let referralSummary: {
    referrer_name: string;
    reward_amount_inr: number;
    tier: string;
    restarted_cycle: boolean;
  } | null = null;
  if (referrer && referrer.id !== id) {
    const reward = calculateStudentReferralReward({
      globalReferralsBefore: store.referralStats.total_platform_referrals,
      globalCycleCountBefore: store.referralStats.global_cycle_count || 0,
      globalResetThreshold: store.referralStats.global_reset_threshold,
      studentCycleCountBefore: referrer.referral_cycle_count || 0,
    });
    store.referralStats.total_platform_referrals = reward.global_referral_number;
    store.referralStats.global_cycle_count = reward.next_global_cycle_count;
    store.referralStats.global_reset_threshold = reward.next_global_reset_threshold;
    referrer.pocket_shift_credits =
      Math.round(((referrer.pocket_shift_credits || 0) + reward.reward_amount_inr) * 100) / 100;
    referrer.referral_total_count = (referrer.referral_total_count || 0) + 1;
    referrer.referral_cycle_count = reward.next_student_cycle_count;
    referrer.referral_total_earned =
      Math.round(((referrer.referral_total_earned || 0) + reward.reward_amount_inr) * 100) / 100;

    const refId = store.nextIds.referral++;
    const refRecord: ReferralRecord = {
      id: refId,
      referrer_user_id: referrer.id,
      referred_user_id: id,
      referred_user_name: name,
      referral_code_used: referralCodeInput,
      reward_amount_inr: reward.reward_amount_inr,
      tier: reward.tier,
      global_referral_number: reward.global_referral_number,
      student_cycle_step: reward.student_cycle_step_completed,
      restarted_cycle: reward.restarted_cycle,
      note: reward.note,
      created_at: new Date(),
    };
    store.referrals.set(refId, refRecord);
    recordTransaction(
      referrer.id,
      "credit",
      `Referral Bonus: ${name} joined (${
        reward.tier === "milestone_25_over_10"
          ? "₹25 Direct Bonus — Pocket Shift Credits"
          : "Pocket Shift Credits"
      })`,
      reward.reward_amount_inr,
      "credits@pocketshift",
      `REF${refId}`,
      null
    );
    referralSummary = {
      referrer_name: referrer.name,
      reward_amount_inr: reward.reward_amount_inr,
      tier: reward.tier,
      restarted_cycle: reward.restarted_cycle,
    };
  }

  if (freeMatch.waived) {
    if (freeMatch.passId !== null) {
      const passObj = store.freePasses.get(freeMatch.passId);
      if (passObj) {
        passObj.used_count += 1;
        passObj.redeemed_by_user_ids.push(id);
      }
    }
    const reasonLabel =
      freeMatch.reason === "owner_test_mode"
        ? "Admin Free Test Mode"
        : freeMatch.reason === "allowlist_contact"
          ? `Admin Allowlist (${freeMatch.passCode || "VIP"})`
          : `Admin Free Pass (${freeMatch.passCode || "CODE"})`;
    recordTransaction(
      id,
      "credit",
      `${reasonLabel} — Free Student Pass (₹0 Paid)`,
      0,
      "admin@pocketshift",
      `FREEREG${id}`,
      null
    );
  }
  saveStoreToDisk();

  const token = createAccessToken({ sub: String(user.id), role: "student" });
  res.json({
    access_token: token,
    token_type: "bearer",
    free_registration_applied: freeMatch.waived,
    free_registration_reason: freeMatch.reason,
    free_pass_code_used: freeMatch.passCode,
    referral_applied: Boolean(referralSummary),
    referral_summary: referralSummary,
    user: serializeUser(user),
  });
});

// STUDENT PASSWORD LOGIN (Phone or Email + Password)
authRouter.post("/student-login", authRateLimit, (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const identifier = String(body.identifier || body.phone || body.email || "").trim();
  const password = String(body.password || "");

  if (!identifier || !password) {
    res.status(400).json({ detail: "Enter your registered mobile number (or email) and password." });
    return;
  }

  const user = identifier.includes("@")
    ? findUserByEmail(identifier.toLowerCase())
    : findUserByPhone(identifier);

  if (!user) {
    res.status(401).json({ detail: "Invalid mobile/email or password." });
    return;
  }
  if (user.role !== "student") {
    res
      .status(403)
      .json({ detail: "Role isolation block: This account belongs to a Merchant, not a Student." });
    return;
  }
  if (user.account_suspended) {
    res.status(403).json({ detail: "This student account has been suspended by the administrator." });
    return;
  }

  // Verify hashed password strictly
  if (!user.password_hash) {
    res.status(403).json({
      detail:
        "This legacy account does not have a password yet. Sign in with Google or contact admin to set a password.",
    });
    return;
  }
  if (!verifyPassword(password, user.password_hash)) {
    res.status(401).json({ detail: "Invalid mobile/email or password." });
    return;
  }

  const preferredLang = String(body.preferred_lang || "").trim();
  if (preferredLang) {
    user.preferred_lang = preferredLang;
    saveStoreToDisk();
  }
  processDueStudentMonthlyRenewal(user);

  const token = createAccessToken({ sub: String(user.id), role: "student" });
  res.json({ access_token: token, token_type: "bearer", user: serializeUser(user) });
});

// MERCHANT REGISTRATION WITH MANDATORY PASSWORD MODEL
authRouter.post("/merchant-register", authRateLimit, (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const name = String(body.name || "").trim();
  const phone = String(body.phone || "").trim();
  const shopName = String(body.business_name || "").trim();
  const loc = String(body.location || "").trim() || "Kochi";
  const password = String(body.password || "");
  const confirmPassword =
    body.confirm_password !== undefined ? String(body.confirm_password) : password;
  const preferredLang = String(body.preferred_lang || "en").trim() || "en";
  const termsAccepted = body.terms_accepted === true;
  const autopayEnabled = Boolean(body.autopay_enabled);
  const autopayUpiId = String(body.autopay_upi_id || "").trim();
  const autopayUpiApp = String(body.autopay_upi_app || "GPay").trim() || "GPay";

  if (!shopName || !name || phone.length < 8) {
    res.status(400).json({ detail: "Business name, owner name, and valid phone are required." });
    return;
  }
  if (!termsAccepted) {
    res.status(400).json({
      detail: "You must review and accept the PocketShift Terms & Conditions to register.",
    });
    return;
  }
  if (autopayEnabled && (!autopayUpiId.includes("@") || autopayUpiId.length < 5)) {
    res.status(400).json({
      detail: "Enter a valid UPI ID (e.g., business@okicici) to enable Year 2 Auto-Pay renewal.",
    });
    return;
  }
  const pwdCheck = validatePasswordStrength(password);
  if (!pwdCheck.valid) {
    res.status(400).json({ detail: pwdCheck.error });
    return;
  }
  if (password !== confirmPassword) {
    res.status(400).json({ detail: "Password and Confirm Password do not match." });
    return;
  }

  const existing = findUserByPhone(phone);
  if (existing) {
    if (existing.role !== "shopkeeper") {
      res
        .status(403)
        .json({ detail: "Role isolation block: This phone number belongs to a Student account." });
      return;
    }
    res
      .status(409)
      .json({ detail: "This business phone is already registered. Use Returning Merchant Login." });
    return;
  }

  const emailVal = String(body.email || "").trim().toLowerCase() || null;
  if (emailVal && findUserByEmail(emailVal)) {
    res.status(409).json({ detail: "This email is already registered to another account." });
    return;
  }

  const freeMatch = matchFreeRegistrationPass({
    role: "shopkeeper",
    phone,
    email: emailVal,
    enteredCode: "",
    testModeEnabled: Boolean(store.adminConfig.free_registration_test_mode),
    testModeAutoKyc: false,
    passes: Array.from(store.freePasses.values()),
  });

  const nowIso = new Date().toISOString();
  const year1Cycle = computeAnnualExpiryIso(null);
  const id = store.nextIds.user++;
  const user: UserRecord = {
    id,
    name,
    phone,
    email: emailVal,
    google_sub: null,
    password_hash: hashPassword(password),
    role: "shopkeeper",
    business_name: shopName,
    location: loc,
    preferred_lang: preferredLang,
    institution_type: null,
    skills: null,
    registration_completed: true,
    registration_fee_paid: true,
    subscription_plan: freeMatch.waived ? "admin_free_annual" : "merchant_year1_free",
    subscription_started_at: year1Cycle.startedAt,
    subscription_expires_at: year1Cycle.expiresAt,
    subscription_waived_by_admin: freeMatch.waived,
    terms_accepted: true,
    terms_accepted_at: nowIso,
    autopay_enabled: autopayEnabled,
    autopay_mandate_id: autopayEnabled
      ? `PS-AUTOPAY-M${id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`
      : null,
    autopay_upi_id: autopayEnabled ? autopayUpiId : null,
    autopay_upi_app: autopayEnabled ? autopayUpiApp : null,
    autopay_next_charge_at: autopayEnabled ? year1Cycle.expiresAt : null,
    upi_id: buildUpiId(phone),
    wallet_balance: 0.0,
    pocket_goal: 3000.0,
    upi_outgoing_volume: 0.0,
    upi_outgoing_month: currentYearMonth(),
    upi_outgoing_monthly_volume: 0.0,
    aadhaar_number: null,
    pan_number: null,
    driving_license: null,
    kyc_selected_doc_type: null,
    kyc_original_number_enc: null,
    kyc_photo_proof_file: null,
    kyc_photo_proof_mime: null,
    kyc_photo_proof_uploaded_at: null,
    kyc_verified: false,
    kyc_status: "not_submitted",
    kyc_verification_mode: "not_submitted",
    kyc_provider_ref: null,
    kyc_provider_message:
      "Tap to select Aadhaar, PAN, or Driving Licence and upload photo proof for Admin Panel verification.",
    kyc_submitted_at: null,
    kyc_verified_at: null,
    kyc_reviewed_by: null,
    kyc_review_note: null,
    kyc_challenge_code: null,
    kyc_documents: createEmptyKycDocuments(),
    account_suspended: false,
    created_at: new Date(),
  };
  store.users.set(id, user);
  if (freeMatch.waived && freeMatch.passId !== null) {
    const passObj = store.freePasses.get(freeMatch.passId);
    if (passObj) {
      passObj.used_count += 1;
      passObj.redeemed_by_user_ids.push(id);
    }
  }
  saveStoreToDisk();

  const token = createAccessToken({ sub: String(user.id), role: "shopkeeper" });
  res.json({
    access_token: token,
    token_type: "bearer",
    free_registration_applied: freeMatch.waived,
    user: serializeUser(user),
  });
});

// MERCHANT PASSWORD LOGIN (Phone or Email + Password)
authRouter.post("/merchant-login", authRateLimit, (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const identifier = String(body.identifier || body.phone || body.email || "").trim();
  const password = String(body.password || "");

  if (!identifier || !password) {
    res.status(400).json({ detail: "Enter your registered business phone (or email) and password." });
    return;
  }

  const user = identifier.includes("@")
    ? findUserByEmail(identifier.toLowerCase())
    : findUserByPhone(identifier);

  if (!user) {
    res.status(401).json({ detail: "Invalid business phone/email or password." });
    return;
  }
  if (user.role !== "shopkeeper") {
    res
      .status(403)
      .json({ detail: "Role isolation block: This account belongs to a Student, not a Merchant." });
    return;
  }
  if (user.permanently_banned || user.account_suspended) {
    res.status(403).json({
      detail: user.permanently_banned
        ? "This merchant account has been permanently blocked and suspended from PocketShift due to repeated verified safety/policy violations."
        : "This merchant account has been suspended by the administrator.",
    });
    return;
  }
  if (!user.password_hash || !verifyPassword(password, user.password_hash)) {
    res.status(401).json({ detail: "Invalid business phone/email or password." });
    return;
  }

  const preferredLang = String(body.preferred_lang || "").trim();
  if (preferredLang) {
    user.preferred_lang = preferredLang;
    saveStoreToDisk();
  }

  const token = createAccessToken({ sub: String(user.id), role: "shopkeeper" });
  res.json({ access_token: token, token_type: "bearer", user: serializeUser(user) });
});

// Legacy alias kept secure: requires password
authRouter.post("/merchant-entry", authRateLimit, (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const phone = String(body.phone || "").trim();
  const password = String(body.password || "");
  if (!password) {
    res.status(400).json({ detail: "Password is required. Please use Merchant Registration or Login." });
    return;
  }
  const existing = findUserByPhone(phone);
  if (existing) {
    if (existing.role !== "shopkeeper") {
      res.status(403).json({ detail: "Role isolation block: Phone belongs to a Student account." });
      return;
    }
    if (!existing.password_hash || !verifyPassword(password, existing.password_hash)) {
      res.status(401).json({ detail: "Invalid password for this merchant account." });
      return;
    }
    const token = createAccessToken({ sub: String(existing.id), role: "shopkeeper" });
    res.json({ access_token: token, token_type: "bearer", user: serializeUser(existing) });
    return;
  }
  res.status(404).json({ detail: "Merchant account not found. Please register with a password first." });
});

authRouter.post("/set-language", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as Record<string, unknown>;
  user.preferred_lang = String(body.preferred_lang || "en");
  saveStoreToDisk();
  res.json({ user: serializeUser(user) });
});

authRouter.get("/me", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role === "student") {
    processDueStudentMonthlyRenewal(user);
  }
  res.json({ user: serializeUser(user) });
});

// ADMIN PASSWORDLESS PORTAL ENTRY — Single-Use 60s Handoff Exchange
authRouter.post("/admin-handoff-exchange", authRateLimit, (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const code = String(body.code || "").trim();
  const rawExpectedRole = String(body.expected_role || "").trim().toLowerCase();
  const expectedRole =
    rawExpectedRole === "student" || rawExpectedRole === "shopkeeper"
      ? rawExpectedRole
      : undefined;

  if (!code || code.length < 16) {
    res.status(400).json({ detail: "Invalid or missing admin entry handoff code." });
    return;
  }

  const handoff = consumeAdminHandoffCode(code, expectedRole);
  if (!handoff) {
    res.status(401).json({
      detail:
        "This admin entry link has expired or has already been used. Launch portal entry again from the Admin Panel.",
    });
    return;
  }

  const user = store.users.get(handoff.userId);
  if (!user) {
    res.status(404).json({ detail: "Target account no longer exists." });
    return;
  }

  if (user.role === "student") {
    processDueStudentMonthlyRenewal(user);
    saveStoreToDisk();
  }

  const token = createAccessToken({ sub: String(user.id), role: user.role });
  res.json({
    access_token: token,
    token_type: "bearer",
    admin_entry: true,
    admin_email: handoff.adminEmail,
    user: serializeUser(user),
  });
});

// AUTHENTICATED SELF-SERVICE PROFILE EDIT (Students & Merchants)
authRouter.post("/update-profile", requireAuth, authRateLimit, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as Record<string, unknown>;

  const name =
    body.name !== undefined ? String(body.name || "").trim() : user.name;
  if (!name || name.length < 2 || name.length > 100) {
    res.status(400).json({ detail: "Please enter a valid full name (2–100 characters)." });
    return;
  }

  const phone =
    body.phone !== undefined ? String(body.phone || "").trim() : user.phone;
  if (!phone || phone.length < 8 || phone.length > 20) {
    res.status(400).json({ detail: "Please enter a valid mobile number (at least 8 digits)." });
    return;
  }
  const existingPhone = findUserByPhone(phone);
  if (existingPhone && existingPhone.id !== user.id) {
    res.status(409).json({
      detail: "This mobile number is already linked to another PocketShift account.",
    });
    return;
  }

  let emailVal: string | null = user.email;
  if (body.email !== undefined) {
    const rawEmail = String(body.email || "").trim().toLowerCase();
    if (rawEmail) {
      if (!rawEmail.includes("@") || rawEmail.length < 5 || /\s/.test(rawEmail)) {
        res.status(400).json({ detail: "Please enter a valid email address." });
        return;
      }
      const existingEmail = findUserByEmail(rawEmail);
      if (existingEmail && existingEmail.id !== user.id) {
        res.status(409).json({
          detail: "This email address is already linked to another PocketShift account.",
        });
        return;
      }
      emailVal = rawEmail;
    } else {
      emailVal = null;
    }
  }

  const location =
    body.location !== undefined ? String(body.location || "").trim() : user.location;
  if (!location || location.length < 2) {
    res.status(400).json({ detail: "Please enter your town or city." });
    return;
  }

  if (user.role === "student") {
    const inst =
      body.institution_type !== undefined
        ? String(body.institution_type || "").trim()
        : user.institution_type || "";
    const skills =
      body.skills !== undefined ? String(body.skills || "").trim() : user.skills || "";
    if (!inst || !skills) {
      res.status(400).json({ detail: "College/Institution and Key Skills are required." });
      return;
    }
    if (body.bank_upi_id !== undefined) {
      const bankUpi = String(body.bank_upi_id || "").trim();
      if (bankUpi && (!bankUpi.includes("@") || bankUpi.length < 5 || /\s/.test(bankUpi))) {
        res.status(400).json({
          detail: "Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis) or leave it blank.",
        });
        return;
      }
      user.bank_upi_id = bankUpi || null;
    }
    user.institution_type = inst;
    user.skills = skills;
  } else if (user.role === "shopkeeper") {
    const businessName =
      body.business_name !== undefined
        ? String(body.business_name || "").trim()
        : user.business_name || "";
    if (!businessName || businessName.length < 2 || businessName.length > 120) {
      res.status(400).json({ detail: "Please enter a valid Business / Shop Name." });
      return;
    }
    if (body.autopay_upi_id !== undefined) {
      const upi = String(body.autopay_upi_id || "").trim();
      if (upi && (!upi.includes("@") || upi.length < 5 || /\s/.test(upi))) {
        res.status(400).json({
          detail: "Enter a valid Business UPI ID (e.g., business@okicici) or leave it blank.",
        });
        return;
      }
      user.autopay_upi_id = upi || null;
    }
    if (body.autopay_upi_app !== undefined) {
      const app = String(body.autopay_upi_app || "").trim();
      if (app) user.autopay_upi_app = app;
    }
    user.business_name = businessName;
  }

  user.name = name;
  if (phone !== user.phone) {
    user.phone = phone;
    user.upi_id = buildUpiId(phone);
  }
  user.email = emailVal;
  user.location = location;

  saveStoreToDisk();
  res.json({
    message: "Profile updated successfully!",
    user: serializeUser(user),
  });
});

authRouter.get("/kyc-status", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  res.json({
    kyc_status: user.kyc_status,
    kyc_verified: user.kyc_status === "verified" && user.kyc_verified,
    kyc_selected_doc_type: user.kyc_selected_doc_type || null,
    has_kyc_photo_proof: Boolean(user.kyc_photo_proof_file),
    kyc_provider_ref: user.kyc_provider_ref,
    kyc_provider_message: user.kyc_provider_message,
    kyc_verification_mode: user.kyc_verification_mode,
    kyc_review_note: user.kyc_review_note || null,
    kyc_documents: user.kyc_documents,
    provider_mode: "admin_panel_only",
    user: serializeUser(user),
  });
});

authRouter.post("/kyc-update", requireAuth, authRateLimit, async (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as {
    doc_type?: string;
    doc_number?: string;
    photo_proof_data_url?: string;
    aadhaar_number?: string;
    pan_number?: string;
    driving_license?: string;
  };

  const result = await submitKycVerification(user, body);
  saveStoreToDisk();
  if (!result.ok) {
    res.status(result.httpStatus).json({ detail: result.detail });
    return;
  }

  res.json({
    message: result.message,
    kyc_status: user.kyc_status,
    kyc_verified: user.kyc_verified,
    kyc_selected_doc_type: user.kyc_selected_doc_type || null,
    has_kyc_photo_proof: Boolean(user.kyc_photo_proof_file),
    kyc_provider_ref: user.kyc_provider_ref,
    user: serializeUser(user),
  });
});

authRouter.post(
  "/kyc-check-status",
  requireAuth,
  authRateLimit,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const result = await checkOrConfirmKycProviderStatus(user);
    saveStoreToDisk();

    if (!result.ok) {
      res.status(result.httpStatus).json({ detail: result.detail, user: serializeUser(user) });
      return;
    }

    res.json({
      message: result.message,
      kyc_status: user.kyc_status,
      kyc_verified: user.kyc_verified,
      user: serializeUser(user),
    });
  }
);

authRouter.post(
  "/student-resume",
  requireAuth,
  authRateLimit,
  (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    if (user.role !== "student") {
      res.status(403).json({ detail: "Only student accounts can upload a student resume." });
      return;
    }
    if (!user.registration_completed) {
      res.status(403).json({ detail: "Complete your student registration first." });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const resumeDataUrl = String(body.resume_data_url || body.pdf_data_url || "").trim();
    const originalFilename = String(
      body.file_name || body.filename || "student_resume.pdf"
    ).trim();

    if (!resumeDataUrl) {
      res.status(400).json({ detail: "Please select a valid PDF resume (.pdf) to upload." });
      return;
    }

    const saved = validateAndSaveStudentResumePdf(user.id, resumeDataUrl, originalFilename);
    if (!saved.ok || !saved.fileName) {
      res.status(400).json({ detail: saved.error || "Invalid PDF resume file." });
      return;
    }

    const oldFile = user.resume_file || null;
    user.resume_file = saved.fileName;
    user.resume_filename = String(saved.displayName || "student_resume.pdf").slice(0, 180);
    user.resume_uploaded_at = new Date().toISOString();
    saveStoreToDisk();

    if (oldFile && oldFile !== user.resume_file) {
      deleteStudentResumePdf(oldFile);
    }

    res.json({
      message:
        "Mandatory PDF resume uploaded! Merchants will automatically receive your resume whenever you apply for shifts.",
      has_resume: true,
      resume_filename: user.resume_filename,
      user: serializeUser(user),
    });
  }
);

authRouter.get(
  "/student-resume/:student_id",
  requireAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const studentId = Number.parseInt(String(req.params.student_id), 10);
    const student = Number.isFinite(studentId) ? store.users.get(studentId) : undefined;
    if (!student || student.role !== "student") {
      res.status(404).json({ detail: "Student resume not found." });
      return;
    }

    let allowed = false;
    if (user.role === "student" && user.id === student.id) {
      allowed = true;
    } else if (user.role === "shopkeeper") {
      for (const shift of store.shifts.values()) {
        if (shift.shopkeeper_id !== user.id) continue;
        if (shift.assigned_student_id === student.id) {
          allowed = true;
          break;
        }
      }
      if (!allowed) {
        for (const app of store.applications.values()) {
          if (app.student_id !== student.id) continue;
          const shift = store.shifts.get(app.shift_id);
          if (shift && shift.shopkeeper_id === user.id) {
            allowed = true;
            break;
          }
        }
      }
    }

    if (!allowed) {
      res.status(403).json({
        detail: "Access denied: You can only view resumes of students who applied to your posted shifts.",
      });
      return;
    }

    if (!student.resume_file) {
      res.status(404).json({ detail: "This student has not uploaded a PDF resume yet." });
      return;
    }

    const loaded = readStudentResumePdf(student.resume_file);
    if (!loaded) {
      res.status(404).json({ detail: "Resume PDF file is unavailable in storage." });
      return;
    }

    let dlName = String(student.resume_filename || `student_${student.id}_resume.pdf`).replace(
      /[^A-Za-z0-9._ -]+/g,
      "_"
    );
    if (!dlName.toLowerCase().endsWith(".pdf")) {
      dlName += ".pdf";
    }

    res.setHeader("Content-Type", loaded.mime);
    res.setHeader("Content-Disposition", `inline; filename="${dlName}"`);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "private, no-store");
    res.send(loaded.buffer);
  }
);
