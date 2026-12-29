import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import QRCode from "qrcode";
import { requireAuth, type AuthenticatedRequest } from "../auth.ts";
import {
  buildUpiPaymentUri,
  calculateAutoRenewalSplit,
  calculateCreditSubscriptionRedemption,
  calculateStudentReferralWalletBreakdown,
  computeAnnualExpiryIso,
  computeMonthlyExpiryIso,
  generateStudentReferralCode,
  isValidUtrNumber,
  MERCHANT_ANNUAL_FEE_INR,
  normalizeUtrNumber,
  REFERRAL_STUDENT_MILESTONE_TRIGGER,
  STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
} from "../domain.ts";
import {
  buildUpiId,
  formatDateTime,
  processDueStudentMonthlyRenewal,
  recordTransaction,
  saveStoreToDisk,
  serializeUser,
  store,
  type PaymentOrderRecord,
  type UserRecord,
} from "../store.ts";

export const paymentsRouter = Router();

function getMerchantUpiId(): string {
  return (process.env.MERCHANT_UPI_ID || "pocketshift.payments@okaxis").trim();
}

function settleOrderForUser(
  user: UserRecord,
  order: PaymentOrderRecord,
  utrOrPaymentRef: string,
  upiApp: string,
  senderUpiId: string,
  enableAutopay = false
): string {
  order.status = "paid";
  order.paid_at = new Date();

  let msg: string;
  if (order.purpose === "student_monthly_100" || order.purpose === "student_annual_100") {
    const cycle = computeMonthlyExpiryIso(user.subscription_expires_at);
    user.subscription_plan = "student_monthly_100";
    user.subscription_started_at = cycle.startedAt;
    user.subscription_expires_at = cycle.expiresAt;
    user.registration_fee_paid = true;
    if (enableAutopay || user.autopay_enabled) {
      user.autopay_enabled = true;
      if (!user.autopay_mandate_id) {
        user.autopay_mandate_id = `PS-AUTOPAY-S${user.id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      }
      if (senderUpiId && senderUpiId.includes("@")) {
        user.autopay_upi_id = senderUpiId;
      }
      user.autopay_upi_app = upiApp || user.autopay_upi_app || "UPI";
      user.autopay_next_charge_at = cycle.expiresAt;
    }
    recordTransaction(
      user.id,
      "debit",
      "₹100/Month Student Membership (30 Days)",
      STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
      senderUpiId || user.upi_id,
      order.order_id,
      utrOrPaymentRef
    );
    msg = `₹100/month Student Membership active for 30 days (UTR/Ref: ${utrOrPaymentRef}).`;
  } else if (order.purpose === "merchant_annual_100") {
    const cycle = computeAnnualExpiryIso(user.subscription_expires_at);
    user.subscription_plan = "merchant_annual_100";
    user.subscription_started_at = cycle.startedAt;
    user.subscription_expires_at = cycle.expiresAt;
    user.registration_fee_paid = true;
    if (enableAutopay || user.autopay_enabled) {
      user.autopay_enabled = true;
      if (!user.autopay_mandate_id) {
        user.autopay_mandate_id = `PS-AUTOPAY-M${user.id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      }
      if (senderUpiId && senderUpiId.includes("@")) {
        user.autopay_upi_id = senderUpiId;
      }
      user.autopay_upi_app = upiApp || user.autopay_upi_app || "UPI";
      user.autopay_next_charge_at = cycle.expiresAt;
    }
    recordTransaction(
      user.id,
      "debit",
      "₹100/Year Merchant Annual Membership (365 Days)",
      MERCHANT_ANNUAL_FEE_INR,
      senderUpiId || user.upi_id,
      order.order_id,
      utrOrPaymentRef
    );
    msg = `₹100/year Merchant Annual Membership active for 365 days (UTR/Ref: ${utrOrPaymentRef}).`;
  } else {
    const creditAmt = order.amount;
    user.wallet_balance = Math.round(((user.wallet_balance || 0) + creditAmt) * 100) / 100;
    const handle = senderUpiId || `${upiApp || "UPI"}@upi`;
    recordTransaction(
      user.id,
      "credit",
      `UPI Top-Up via ${upiApp || "UPI"}`,
      creditAmt,
      handle,
      order.order_id,
      utrOrPaymentRef
    );
    msg = `₹${creditAmt.toFixed(0)} verified & credited to your PocketShift UPI Wallet (UTR/Ref: ${utrOrPaymentRef}).`;
  }

  saveStoreToDisk();
  return msg;
}

// List the signed-in user's own payment orders (mirrors FastAPI GET /api/payments/orders)
paymentsRouter.get("/orders", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const orders = Array.from(store.paymentOrders.values())
    .filter((o) => o.user_id === user.id)
    .sort((a, b) => (b.created_at?.getTime?.() || 0) - (a.created_at?.getTime?.() || 0))
    .slice(0, 30)
    .map((o) => ({
      order_id: o.order_id,
      user_id: o.user_id,
      purpose: o.purpose,
      amount: Math.round(Number(o.amount || 0) * 100) / 100,
      mode: o.mode,
      status: o.status,
      utr_number: o.utr_number || null,
      razorpay_payment_id: o.razorpay_payment_id || null,
      review_note: null,
      reviewed_at: null,
      paid_at: o.paid_at ? o.paid_at.toISOString() : null,
      created_at: formatDateTime(o.created_at),
    }));
  const manualMode = !(
    (process.env.RAZORPAY_KEY_ID || "").trim() && (process.env.RAZORPAY_KEY_SECRET || "").trim()
  );
  res.json({ manual_payment_mode: manualMode, orders });
});

// RBI-Compliant Direct Bank UPI Receive QR (Merchant pays straight into student's own bank account at ₹0 fee)
paymentsRouter.get(
  "/wallet/receive-qr",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const upiId = user.bank_upi_id || user.autopay_upi_id || user.upi_id || buildUpiId(user.phone);
    const hasPersonalBankUpi = Boolean(user.bank_upi_id || user.autopay_upi_id);
    const displayName =
      user.role === "shopkeeper" && user.business_name ? user.business_name : user.name;
    const upiUri = buildUpiPaymentUri({
      pa: upiId,
      pn: displayName,
      tn:
        user.role === "shopkeeper"
          ? "PocketShift Direct Merchant UPI"
          : "PocketShift Direct Shift Wage to Student Bank",
    });

    try {
      const qrDataUrl = await QRCode.toDataURL(upiUri, {
        width: 280,
        margin: 2,
        color: { dark: "#0F172A", light: "#FFFFFF" },
      });
      res.json({
        upi_id: upiId,
        has_personal_bank_upi: hasPersonalBankUpi,
        upi_uri: upiUri,
        qr_data_url: qrDataUrl,
        rbi_mode: "direct_bank_upi_zero_custody",
      });
    } catch {
      res.status(500).json({ detail: "Failed to generate Direct UPI QR code." });
    }
  }
);

// Save Student/Merchant Real Bank UPI ID for instant direct-to-bank upi://pay links (₹0 fees, 100% RBI-legal)
paymentsRouter.post(
  "/wallet/update-bank-upi",
  requireAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const body = (req.body || {}) as Record<string, unknown>;
    const bankUpi = String(body.bank_upi_id || "").trim();
    if (!bankUpi.includes("@") || bankUpi.length < 5 || /\s/.test(bankUpi)) {
      res.status(400).json({
        detail: "Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis, name@ybl, name@paytm).",
      });
      return;
    }
    user.bank_upi_id = bankUpi;
    saveStoreToDisk();
    res.json({
      message: `Personal Bank UPI ID (${bankUpi}) saved! Merchants can now pay shift wages straight into your bank account instantly via Direct UPI with ₹0 fees.`,
      user: serializeUser(user),
    });
  }
);

// Student Referral & Earn Hub:
// - First ₹100 in wallet is reserved exclusively for automatic next-month ₹100 renewal (cannot be withdrawn).
// - Any balance above ₹100 can be withdrawn to bank UPI or spent for any purpose.
paymentsRouter.get("/referrals/me", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "student") {
    res.status(403).json({ detail: "Student Referral & Earn program is exclusively for students." });
    return;
  }
  processDueStudentMonthlyRenewal(user);
  const code = user.referral_code || generateStudentReferralCode(user.id, user.phone);
  if (!user.referral_code) {
    user.referral_code = code;
    saveStoreToDisk();
  }

  const myReferrals = Array.from(store.referrals.values())
    .filter((r) => r.referrer_user_id === user.id)
    .sort((a, b) => b.id - a.id)
    .map((r) => ({
      id: r.id,
      referred_user_name: r.referred_user_name,
      reward_amount_inr: r.reward_amount_inr,
      tier: r.tier,
      global_referral_number: r.global_referral_number,
      student_cycle_step: r.student_cycle_step,
      restarted_cycle: r.restarted_cycle,
      note: r.note,
      created_at: formatDateTime(r.created_at),
    }));

  const credits = Math.round((user.pocket_shift_credits || 0) * 100) / 100;
  const breakdown = calculateStudentReferralWalletBreakdown(
    credits,
    STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
  );
  const nextRenewalSplit = calculateAutoRenewalSplit({
    walletBalanceInr: credits,
    autopayEnabled: Boolean(user.autopay_enabled),
    autopayUpiId: user.autopay_upi_id || user.bank_upi_id || null,
    subscriptionFeeInr: STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
  });
  const redemptionPreview = calculateCreditSubscriptionRedemption(
    credits,
    STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
  );

  res.json({
    referral_code: code,
    share_path: `/student/?ref=${encodeURIComponent(code)}`,
    pocket_shift_credits: credits,
    referral_wallet_breakdown: breakdown,
    next_renewal_split: nextRenewalSplit,
    withdrawable_above_100: breakdown.withdrawable_available_inr,
    reserved_for_renewal_inr: breakdown.reserved_for_renewal_inr,
    referral_total_count: user.referral_total_count || 0,
    referral_cycle_count: user.referral_cycle_count || 0,
    referral_milestone_target: REFERRAL_STUDENT_MILESTONE_TRIGGER,
    referrals_remaining_for_25_bonus: Math.max(
      1,
      REFERRAL_STUDENT_MILESTONE_TRIGGER + 1 - (user.referral_cycle_count || 0)
    ),
    referral_total_earned: Math.round((user.referral_total_earned || 0) * 100) / 100,
    redemption_preview: redemptionPreview,
    referrals: myReferrals,
  });
});

// Renew ₹100/Month Student Subscription using Referral Wallet + Automatic UPI Auto-Pay split:
// - If >= ₹100 in wallet -> deduct ₹100 from wallet
// - If ₹10 or ₹20 in wallet -> deduct that from wallet + remaining ₹90/₹80 via UPI Auto-Pay
// - If ₹0 in wallet -> deduct full ₹100 via UPI Auto-Pay
paymentsRouter.post(
  "/credits/redeem-subscription",
  requireAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    if (user.role !== "student") {
      res.status(403).json({ detail: "Only students can renew with Referral Wallet & Auto-Pay." });
      return;
    }

    const outcome = processDueStudentMonthlyRenewal(user, { force: true });
    if (!outcome.renewed || !outcome.split) {
      const split = outcome.split;
      res.status(400).json({
        detail:
          split?.summary ||
          "Add ₹100 in Referral Wallet or enable UPI Auto-Pay to cover the remaining balance automatically.",
        next_renewal_split: split,
      });
      return;
    }

    const split = outcome.split;
    res.json({
      message: `Monthly ₹100 Plan renewed for 30 days! ${split.summary} Auto-renewal repeats every month.`,
      wallet_deducted_inr: split.wallet_deducted_inr,
      autopay_deducted_inr: split.autopay_deducted_inr,
      remaining_credits: split.remaining_wallet_after_inr,
      split,
      user: serializeUser(user),
    });
  }
);

// Withdraw or spend referral wallet balance ABOVE the first ₹100 renewal reserve
// First ₹100 cannot be withdrawn (reserved strictly for automatic next month ₹100 renewal).
paymentsRouter.post(
  "/wallet/withdraw-referral",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    if (user.role !== "student") {
      res.status(403).json({ detail: "Only students can withdraw Referral Wallet balance." });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const breakdown = calculateStudentReferralWalletBreakdown(
      user.pocket_shift_credits || 0,
      STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
    );

    if (breakdown.withdrawable_available_inr <= 0) {
      res.status(400).json({
        detail: `First ₹${STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR} in your wallet is reserved for your next month's automatic renewal and cannot be withdrawn. Current balance: ₹${breakdown.total_referral_wallet_inr}. Refer more friends to earn above ₹100!`,
        referral_wallet_breakdown: breakdown,
      });
      return;
    }

    const requested =
      body.amount !== undefined && body.amount !== null && String(body.amount).trim() !== ""
        ? Number(body.amount)
        : breakdown.withdrawable_available_inr;
    const cleanAmount = Math.round(requested * 100) / 100;

    if (!Number.isFinite(cleanAmount) || cleanAmount <= 0) {
      res.status(400).json({ detail: "Enter a valid amount (₹) to withdraw or spend." });
      return;
    }

    if (cleanAmount > breakdown.withdrawable_available_inr) {
      res.status(400).json({
        detail: `You can withdraw up to ₹${breakdown.withdrawable_available_inr} right now (the first ₹${STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR} cannot be withdrawn as it stays reserved for next month's renewal).`,
        referral_wallet_breakdown: breakdown,
      });
      return;
    }

    const purposeMode = String(body.purpose_mode || "withdraw_to_bank").trim();
    const destUpi = String(
      body.recipient_upi_id || user.bank_upi_id || user.autopay_upi_id || ""
    ).trim();
    if (!destUpi.includes("@") || destUpi.length < 5 || /\s/.test(destUpi)) {
      res.status(400).json({
        detail: "Enter or save a valid Bank UPI ID (e.g., yourname@okaxis) to withdraw or pay.",
      });
      return;
    }

    const purposeNote =
      String(body.note || "").trim() ||
      (purposeMode === "any_purpose_upi"
        ? "PocketShift Referral Wallet Payment"
        : "PocketShift Referral Wallet Withdrawal to Bank");

    user.pocket_shift_credits = Math.max(
      STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR,
      Math.round(((user.pocket_shift_credits || 0) - cleanAmount) * 100) / 100
    );

    const upiIntentUrl = buildUpiPaymentUri({
      pa: destUpi,
      pn: user.name || destUpi.split("@")[0] || "Student",
      am: cleanAmount,
      tn: purposeNote,
    });

    let qrDataUrl = "";
    try {
      qrDataUrl = await QRCode.toDataURL(upiIntentUrl, {
        width: 220,
        margin: 2,
        color: { dark: "#0F172A", light: "#FFFFFF" },
      });
    } catch {}

    const refId = `REFWD${Date.now().toString(36).toUpperCase()}`;
    recordTransaction(
      user.id,
      "debit",
      purposeMode === "any_purpose_upi"
        ? `Referral Wallet Spend (${purposeNote})`
        : `Referral Wallet Withdrawal to ${destUpi}`,
      cleanAmount,
      destUpi,
      refId,
      null
    );
    saveStoreToDisk();

    const updatedBreakdown = calculateStudentReferralWalletBreakdown(
      user.pocket_shift_credits || 0,
      STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
    );

    res.json({
      message:
        purposeMode === "any_purpose_upi"
          ? `₹${cleanAmount} from your referral wallet ready for ${destUpi} (₹${updatedBreakdown.reserved_for_renewal_inr} remains reserved for next month renewal).`
          : `₹${cleanAmount} withdrawal to ${destUpi} processed! (₹${updatedBreakdown.reserved_for_renewal_inr} remains reserved for next month renewal).`,
      amount_withdrawn_inr: cleanAmount,
      recipient_upi_id: destUpi,
      purpose_mode: purposeMode,
      upi_intent_url: upiIntentUrl,
      qr_data_url: qrDataUrl,
      app_links: {
        gpay: upiIntentUrl.replace(/^upi:\/\//, "tez://upi/"),
        phonepe: upiIntentUrl.replace(/^upi:\/\//, "phonepe://"),
        paytm: upiIntentUrl.replace(/^upi:\/\//, "paytmmp://"),
        bhim: upiIntentUrl,
      },
      referral_wallet_breakdown: updatedBreakdown,
      user: serializeUser(user),
    });
  }
);

paymentsRouter.post(
  "/gateway/create-order",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const body = (req.body || {}) as Record<string, unknown>;
    const rawPurpose = String(body.purpose || "wallet_topup").trim();
    const purpose: "student_monthly_100" | "merchant_annual_100" | "wallet_topup" =
      rawPurpose === "merchant_annual_100"
        ? "merchant_annual_100"
        : rawPurpose === "student_monthly_100" ||
            rawPurpose === "student_annual_100" ||
            rawPurpose === "activation_100"
          ? "student_monthly_100"
          : "wallet_topup";

    const amount =
      purpose === "student_monthly_100"
        ? STUDENT_MONTHLY_SUBSCRIPTION_FEE_INR
        : purpose === "merchant_annual_100"
          ? MERCHANT_ANNUAL_FEE_INR
          : Number(body.amount);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 100000) {
      res.status(400).json({ detail: "Amount must be between ₹1 and ₹1,00,000." });
      return;
    }

    const merchantUpiId = getMerchantUpiId();
    const rzpId = (process.env.RAZORPAY_KEY_ID || "").trim();
    const rzpSecret = (process.env.RAZORPAY_KEY_SECRET || "").trim();
    const receipt = `ps_${user.id}_${crypto.randomBytes(3).toString("hex")}`;
    const note =
      purpose === "student_monthly_100"
        ? "PocketShift ₹100/Month Student Membership (30 Days)"
        : purpose === "merchant_annual_100"
          ? "PocketShift ₹100/Year Merchant Annual Membership (365 Days)"
          : `PocketShift UPI Wallet TopUp #${user.id}`;

    if (rzpId && rzpSecret) {
      try {
        const authHeader = Buffer.from(`${rzpId}:${rzpSecret}`).toString("base64");
        const resp = await fetch("https://api.razorpay.com/v1/orders", {
          method: "POST",
          headers: {
            Authorization: `Basic ${authHeader}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            amount: Math.round(amount * 100),
            currency: "INR",
            receipt,
            notes: {
              user_id: String(user.id),
              purpose,
            },
          }),
          signal: AbortSignal.timeout(15000),
        });
        if (!resp.ok) {
          res.status(502).json({ detail: "Razorpay order creation failed. Check gateway credentials." });
          return;
        }
        const orderData = (await resp.json()) as { id: string };
        const upiIntentUrl = buildUpiPaymentUri({
          pa: merchantUpiId,
          pn: "PocketShift India",
          am: amount,
          tr: orderData.id,
          tn: note,
        });

        const record: PaymentOrderRecord = {
          order_id: orderData.id,
          user_id: user.id,
          purpose,
          amount,
          mode: "live_razorpay",
          merchant_upi_id: merchantUpiId,
          upi_intent_url: upiIntentUrl,
          status: "pending",
          utr_number: null,
          razorpay_payment_id: null,
          created_at: new Date(),
          paid_at: null,
        };
        store.paymentOrders.set(orderData.id, record);
        saveStoreToDisk();

        res.json({
          mode: "live_razorpay",
          key_id: rzpId,
          order_id: orderData.id,
          amount,
          amount_paise: Math.round(amount * 100),
          currency: "INR",
          purpose,
          customer: {
            name: user.name,
            email: user.email || `${user.phone}@pocketshift.in`,
            contact: user.phone,
          },
        });
        return;
      } catch {
        res.status(502).json({ detail: "Unable to connect to Razorpay gateway." });
        return;
      }
    }

    const orderId = `PSORD${Date.now().toString(36).toUpperCase()}${crypto
      .randomBytes(2)
      .toString("hex")
      .toUpperCase()}`;
    const upiIntentUrl = buildUpiPaymentUri({
      pa: merchantUpiId,
      pn: "PocketShift India",
      am: amount,
      tr: orderId,
      tn: note,
    });

    const upiQrDataUrl = await QRCode.toDataURL(upiIntentUrl, {
      width: 280,
      margin: 2,
      color: { dark: "#0F1E3C", light: "#FFFFFF" },
    });

    const record: PaymentOrderRecord = {
      order_id: orderId,
      user_id: user.id,
      purpose,
      amount,
      mode: "upi_direct_checkout",
      merchant_upi_id: merchantUpiId,
      upi_intent_url: upiIntentUrl,
      status: "pending",
      utr_number: null,
      razorpay_payment_id: null,
      created_at: new Date(),
      paid_at: null,
    };
    store.paymentOrders.set(orderId, record);
    saveStoreToDisk();

    res.json({
      mode: "upi_direct_checkout",
      order_id: orderId,
      amount,
      currency: "INR",
      purpose,
      merchant_upi_id: merchantUpiId,
      upi_intent_url: upiIntentUrl,
      upi_qr_data_url: upiQrDataUrl,
      app_links: {
        gpay: upiIntentUrl.replace(/^upi:\/\//, "tez://upi/"),
        phonepe: upiIntentUrl.replace(/^upi:\/\//, "phonepe://"),
        paytm: upiIntentUrl.replace(/^upi:\/\//, "paytmmp://"),
        bhim: upiIntentUrl,
      },
    });
  }
);

paymentsRouter.post("/gateway/verify", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as Record<string, unknown>;

  const orderId = String(body.order_id || "").trim();
  const paymentId = body.payment_id ? String(body.payment_id).trim() : null;
  const signature = body.signature ? String(body.signature).trim() : null;
  const rawUtr = String(body.utr_number || "").trim();
  const upiApp = String(body.upi_app || "UPI").trim();
  const senderUpiId = String(body.sender_upi_id || "").trim();
  const enableAutopay = Boolean(body.enable_autopay);

  if (!orderId) {
    res.status(400).json({ detail: "Missing payment order reference." });
    return;
  }

  const order = store.paymentOrders.get(orderId);
  if (!order || order.user_id !== user.id) {
    res.status(404).json({ detail: "Payment order not found for your account." });
    return;
  }
  if (order.status === "paid") {
    res.status(409).json({ detail: "This payment order has already been settled." });
    return;
  }

  if (order.mode === "live_razorpay") {
    const rzpSecret = (process.env.RAZORPAY_KEY_SECRET || "").trim();
    if (!rzpSecret || !paymentId || !signature) {
      res.status(400).json({ detail: "Razorpay payment ID and HMAC signature are required." });
      return;
    }
    const expected = crypto
      .createHmac("sha256", rzpSecret)
      .update(`${orderId}|${paymentId}`)
      .digest("hex");
    const expectedBuf = Buffer.from(expected);
    const sigBuf = Buffer.from(signature);
    if (expectedBuf.length !== sigBuf.length || !crypto.timingSafeEqual(expectedBuf, sigBuf)) {
      res.status(400).json({ detail: "Invalid Razorpay payment signature." });
      return;
    }
    order.razorpay_payment_id = paymentId;
    const msg = settleOrderForUser(user, order, paymentId, "Razorpay", senderUpiId, enableAutopay);
    res.json({ status: "success", message: msg, user: serializeUser(user) });
    return;
  }

  const cleanUtr = normalizeUtrNumber(rawUtr);
  if (!isValidUtrNumber(cleanUtr)) {
    res.status(400).json({
      detail:
        "Enter the valid 12-digit UPI UTR / Reference Number shown in your GPay, PhonePe, Paytm, or BHIM receipt after paying.",
    });
    return;
  }
  if (store.usedUtrs.has(cleanUtr)) {
    res.status(409).json({
      detail: "Duplicate UTR rejected: This 12-digit UPI Reference Number has already been redeemed.",
    });
    return;
  }

  store.usedUtrs.add(cleanUtr);
  order.utr_number = cleanUtr;
  const msg = settleOrderForUser(user, order, cleanUtr, upiApp, senderUpiId, enableAutopay);
  res.json({ status: "success", message: msg, user: serializeUser(user) });
});

paymentsRouter.post("/razorpay/webhook", (req: Request, res: Response) => {
  const webhookSecret = (process.env.RAZORPAY_WEBHOOK_SECRET || "").trim();
  const signature = String(req.headers["x-razorpay-signature"] || "").trim();
  if (!webhookSecret || !signature) {
    res.status(400).json({ detail: "Webhook secret or signature missing." });
    return;
  }

  const rawBody = JSON.stringify(req.body || {});
  const expected = crypto.createHmac("sha256", webhookSecret).update(rawBody).digest("hex");
  const expectedBuf = Buffer.from(expected);
  const sigBuf = Buffer.from(signature);
  if (expectedBuf.length !== sigBuf.length || !crypto.timingSafeEqual(expectedBuf, sigBuf)) {
    res.status(401).json({ detail: "Invalid webhook signature." });
    return;
  }

  const event = String((req.body as { event?: string })?.event || "");
  if (event === "payment.captured") {
    const paymentEntity = (
      req.body as {
        payload?: { payment?: { entity?: { id?: string; order_id?: string; vpa?: string } } };
      }
    )?.payload?.payment?.entity;
    const orderId = paymentEntity?.order_id;
    const paymentId = paymentEntity?.id;
    if (orderId && paymentId) {
      const order = store.paymentOrders.get(orderId);
      if (order && order.status === "pending") {
        const user = store.users.get(order.user_id);
        if (user) {
          order.razorpay_payment_id = paymentId;
          settleOrderForUser(user, order, paymentId, "Razorpay Webhook", paymentEntity?.vpa || "");
        }
      }
    }
  }

  res.json({ received: true });
});

// Unlocked for BOTH Student and Merchant accounts
paymentsRouter.get("/wallet", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role === "student") {
    processDueStudentMonthlyRenewal(user);
  }
  const txs = Array.from(store.transactions.values())
    .filter((t) => t.user_id === user.id)
    .sort((a, b) => b.id - a.id)
    .slice(0, 35);

  res.json({
    user: serializeUser(user),
    transactions: txs.map((t) => ({
      id: t.id,
      tx_ref: t.tx_ref,
      utr_number: t.utr_number,
      tx_type: t.tx_type,
      title: t.title,
      upi_handle: t.upi_handle,
      amount: Math.round(t.amount * 100) / 100,
      status: t.status,
      created_at: formatDateTime(t.created_at),
    })),
  });
});

// Auto-Pay UPI Mandate Setup (Students: ₹100/Month · Merchants: ₹100/Year starting Year 2)
paymentsRouter.post("/autopay/setup", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as Record<string, unknown>;
  const autopayUpiId = String(body.autopay_upi_id || "").trim();
  const upiApp = String(body.upi_app || "GPay").trim() || "GPay";

  if (!autopayUpiId.includes("@") || autopayUpiId.length < 5) {
    res.status(400).json({ detail: "Enter a valid UPI ID (e.g., name@okaxis) to activate Auto-Pay." });
    return;
  }

  const prefix = user.role === "shopkeeper" ? "M" : "S";
  const fallbackNextExpiry =
    user.role === "shopkeeper"
      ? computeAnnualExpiryIso(null).expiresAt
      : computeMonthlyExpiryIso(null).expiresAt;
  user.autopay_enabled = true;
  user.autopay_upi_id = autopayUpiId;
  user.autopay_upi_app = upiApp;
  user.autopay_mandate_id =
    user.autopay_mandate_id ||
    `PS-AUTOPAY-${prefix}${user.id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  user.autopay_next_charge_at = user.subscription_expires_at || fallbackNextExpiry;

  saveStoreToDisk();
  res.json({
    message:
      user.role === "shopkeeper"
        ? `UPI Auto-Pay Mandate (${user.autopay_mandate_id}) enabled for ₹100/year starting Year 2.`
        : `UPI Auto-Pay Mandate (${user.autopay_mandate_id}) enabled for ₹100/month automatic renewal.`,
    user: serializeUser(user),
  });
});

paymentsRouter.post("/autopay/toggle", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as Record<string, unknown>;
  const enabled = Boolean(body.enabled);
  if (enabled && !user.autopay_upi_id) {
    res.status(400).json({ detail: "Add a UPI ID first to enable Auto-Pay." });
    return;
  }
  user.autopay_enabled = enabled;
  if (enabled) {
    const prefix = user.role === "shopkeeper" ? "M" : "S";
    const fallbackNextExpiry =
      user.role === "shopkeeper"
        ? computeAnnualExpiryIso(null).expiresAt
        : computeMonthlyExpiryIso(null).expiresAt;
    user.autopay_mandate_id =
      user.autopay_mandate_id ||
      `PS-AUTOPAY-${prefix}${user.id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
    user.autopay_next_charge_at = user.subscription_expires_at || fallbackNextExpiry;
  }
  saveStoreToDisk();
  res.json({
    message: enabled ? "Annual Auto-Pay mandate resumed." : "Annual Auto-Pay mandate paused.",
    user: serializeUser(user),
  });
});

// RBI-Compliant Direct Bank-to-Bank UPI Link Generator (Zero Custodial PPI · ₹0 Payout Fees)
// Pocket Shift Credits can NEVER be withdrawn as cash or transferred via UPI.
paymentsRouter.post(
  "/wallet/send-upi",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const body = (req.body || {}) as Record<string, unknown>;
    const dest = String(body.recipient_upi_id || "").trim();
    const amount = Number(body.amount);
    const note =
      String(body.note || "").trim() ||
      (user.role === "shopkeeper"
        ? "PocketShift Direct Shift Wage"
        : "PocketShift Direct Bank UPI Payment");
    const payeeName = String(body.payee_name || "").trim() || dest.split("@")[0] || "Recipient";

    if (!dest.includes("@") || dest.length < 5) {
      res.status(400).json({ detail: "Enter or scan a valid UPI ID (e.g., student@okaxis or shop@ybl)." });
      return;
    }
    if (!Number.isFinite(amount) || amount <= 0) {
      res.status(400).json({ detail: "Enter a valid amount (₹) to pay via Direct UPI." });
      return;
    }

    // Generate free Direct NPCI UPI payment link (upi://pay) — funds move straight bank-to-bank with ₹0 fees
    const upiIntentUrl = buildUpiPaymentUri({
      pa: dest,
      pn: payeeName,
      am: amount,
      tn: note,
    });

    let qrDataUrl = "";
    try {
      qrDataUrl = await QRCode.toDataURL(upiIntentUrl, {
        width: 240,
        margin: 2,
        color: { dark: "#0F172A", light: "#FFFFFF" },
      });
    } catch {}

    // Log direct UPI initiation in the sleek earnings/payments tracker (no custodial balance touched)
    recordTransaction(
      user.id,
      "debit",
      `Direct Bank UPI Link (${note})`,
      amount,
      dest
    );
    saveStoreToDisk();

    res.json({
      mode: "direct_bank_upi_link",
      rbi_compliant: true,
      fee_inr: 0,
      upi_intent_url: upiIntentUrl,
      qr_data_url: qrDataUrl,
      app_links: {
        gpay: upiIntentUrl.replace(/^upi:\/\//, "tez://upi/"),
        phonepe: upiIntentUrl.replace(/^upi:\/\//, "phonepe://"),
        paytm: upiIntentUrl.replace(/^upi:\/\//, "paytmmp://"),
        bhim: upiIntentUrl,
      },
      message: `Free Direct UPI link ready for ₹${amount.toFixed(0)} to ${dest} (goes straight to bank account instantly · ₹0 fee). Pocket Shift Credits remain subscription-only.`,
      user: serializeUser(user),
    });
  }
);

paymentsRouter.post("/wallet/set-goal", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as Record<string, unknown>;
  const goal = Number(body.pocket_goal);
  if (!Number.isFinite(goal) || goal < 100) {
    res.status(400).json({ detail: "Goal must be at least ₹100." });
    return;
  }

  user.pocket_goal = goal;
  saveStoreToDisk();
  res.json({
    message: `Savings goal updated to ₹${goal.toFixed(0)}!`,
    user: serializeUser(user),
  });
});
