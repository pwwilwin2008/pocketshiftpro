import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import QRCode from "qrcode";
import { requireAuth, type AuthenticatedRequest } from "../auth.ts";
import {
  buildUpiPaymentUri,
  calculateMonthlyUpiFee,
  computeAnnualExpiryIso,
  currentYearMonth,
  isValidUtrNumber,
  MERCHANT_ANNUAL_FEE_INR,
  normalizeUtrNumber,
  STUDENT_ANNUAL_FEE_INR,
} from "../domain.ts";
import {
  buildUpiId,
  formatDateTime,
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
  if (order.purpose === "student_annual_100") {
    const cycle = computeAnnualExpiryIso(user.subscription_expires_at);
    user.subscription_plan = "student_annual_100";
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
      "₹100/Year Student Annual Membership (365 Days)",
      STUDENT_ANNUAL_FEE_INR,
      senderUpiId || user.upi_id,
      order.order_id,
      utrOrPaymentRef
    );
    msg = `₹100/year Student Annual Membership active for 365 days (UTR/Ref: ${utrOrPaymentRef}).`;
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

// Unlocked for BOTH Student and Merchant accounts
paymentsRouter.get(
  "/wallet/receive-qr",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const upiId = user.upi_id || buildUpiId(user.phone);
    const displayName =
      user.role === "shopkeeper" && user.business_name ? user.business_name : user.name;
    const upiUri = buildUpiPaymentUri({
      pa: upiId,
      pn: displayName,
      tn:
        user.role === "shopkeeper"
          ? "PocketShift Merchant UPI Receive"
          : "PocketShift Student Wallet Receive",
    });

    try {
      const qrDataUrl = await QRCode.toDataURL(upiUri, {
        width: 280,
        margin: 2,
        color: { dark: "#0F172A", light: "#FFFFFF" },
      });
      res.json({
        upi_id: upiId,
        upi_uri: upiUri,
        qr_data_url: qrDataUrl,
      });
    } catch {
      res.status(500).json({ detail: "Failed to generate UPI receive QR code." });
    }
  }
);

paymentsRouter.post(
  "/gateway/create-order",
  requireAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    const body = (req.body || {}) as Record<string, unknown>;
    const rawPurpose = String(body.purpose || "wallet_topup").trim();
    const purpose: "student_annual_100" | "merchant_annual_100" | "wallet_topup" =
      rawPurpose === "merchant_annual_100"
        ? "merchant_annual_100"
        : rawPurpose === "student_annual_100" ||
            rawPurpose === "student_monthly_100" ||
            rawPurpose === "activation_100"
          ? "student_annual_100"
          : "wallet_topup";

    const amount =
      purpose === "student_annual_100"
        ? STUDENT_ANNUAL_FEE_INR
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
      purpose === "student_annual_100"
        ? "PocketShift ₹100/Year Student Annual Membership (365 Days)"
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

// Auto-Pay UPI Mandate Setup for Annual ₹100/Year Membership (Students & Merchants)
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
  user.autopay_enabled = true;
  user.autopay_upi_id = autopayUpiId;
  user.autopay_upi_app = upiApp;
  user.autopay_mandate_id =
    user.autopay_mandate_id ||
    `PS-AUTOPAY-${prefix}${user.id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  user.autopay_next_charge_at =
    user.subscription_expires_at || computeAnnualExpiryIso(null).expiresAt;

  saveStoreToDisk();
  res.json({
    message:
      user.role === "shopkeeper"
        ? `UPI Auto-Pay Mandate (${user.autopay_mandate_id}) enabled for ₹100/year starting Year 2.`
        : `UPI Auto-Pay Mandate (${user.autopay_mandate_id}) enabled for ₹100/year annual renewal.`,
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
    user.autopay_mandate_id =
      user.autopay_mandate_id ||
      `PS-AUTOPAY-${prefix}${user.id}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
    user.autopay_next_charge_at =
      user.subscription_expires_at || computeAnnualExpiryIso(null).expiresAt;
  }
  saveStoreToDisk();
  res.json({
    message: enabled ? "Annual Auto-Pay mandate resumed." : "Annual Auto-Pay mandate paused.",
    user: serializeUser(user),
  });
});

// Unlocked for BOTH Student and Merchant accounts (internal calendar-month billing enforced silently)
paymentsRouter.post("/wallet/send-upi", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (!user.kyc_verified || user.kyc_status !== "verified") {
    res.status(403).json({
      detail:
        user.kyc_status === "pending"
          ? "KYC Verification Pending: Outgoing UPI/QR payments are blocked until verification succeeds."
          : "Mandatory KYC Required: Verify your Aadhaar, PAN, or Driving Licence before making UPI/QR payments.",
    });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const dest = String(body.recipient_upi_id || "").trim();
  const amount = Number(body.amount);
  const note =
    String(body.note || "").trim() ||
    (user.role === "shopkeeper" ? "Merchant UPI Payout / Payment" : "UPI / QR Payment");

  if (!dest.includes("@") || dest.length < 5) {
    res.status(400).json({ detail: "Enter or scan a valid UPI ID (e.g., merchant@okicici)." });
    return;
  }
  if (!Number.isFinite(amount) || amount <= 0) {
    res.status(400).json({ detail: "Enter a valid amount to pay." });
    return;
  }

  // Reset outgoing monthly volume automatically on calendar-month rollover
  const thisMonth = currentYearMonth();
  if (user.upi_outgoing_month !== thisMonth) {
    user.upi_outgoing_month = thisMonth;
    user.upi_outgoing_monthly_volume = 0;
  }

  const feeCalc = calculateMonthlyUpiFee(
    user.role,
    user.upi_outgoing_monthly_volume || 0,
    amount
  );

  if ((user.wallet_balance || 0) < feeCalc.total_debited) {
    res.status(400).json({
      detail: "Insufficient PocketShift UPI Wallet balance. Top up via UPI QR or Razorpay first.",
    });
    return;
  }

  user.wallet_balance =
    Math.round(((user.wallet_balance || 0) - feeCalc.total_debited) * 100) / 100;
  user.upi_outgoing_monthly_volume = Math.round(feeCalc.cumulative_after * 100) / 100;
  user.upi_outgoing_volume = Math.round(((user.upi_outgoing_volume || 0) + amount) * 100) / 100;

  recordTransaction(user.id, "debit", note, amount, dest);
  if (feeCalc.fee_applied && feeCalc.fee_amount > 0) {
    recordTransaction(
      user.id,
      "debit",
      "UPI Platform Processing Fee",
      feeCalc.fee_amount,
      "pocketshift@fees"
    );
  }

  // If destination matches an internal PocketShift student/merchant UPI handle, credit recipient immediately!
  const destLower = dest.toLowerCase();
  for (const candidate of store.users.values()) {
    const candidateUpi = (candidate.upi_id || buildUpiId(candidate.phone)).toLowerCase();
    if (candidate.id !== user.id && candidateUpi === destLower) {
      candidate.wallet_balance =
        Math.round(((candidate.wallet_balance || 0) + amount) * 100) / 100;
      recordTransaction(
        candidate.id,
        "credit",
        `UPI Received from ${user.role === "shopkeeper" ? user.business_name || user.name : user.name}`,
        amount,
        user.upi_id || buildUpiId(user.phone)
      );
      break;
    }
  }
  saveStoreToDisk();

  res.json({
    message: `Paid ₹${amount.toFixed(0)} to ${dest} from PocketShift UPI Wallet.`,
    user: serializeUser(user),
  });
});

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
