import { Router, type Request, type Response } from "express";
import { requireAuth, type AuthenticatedRequest } from "../auth.ts";
import {
  createRateLimiter,
  requireAdminOwner,
  requirePrimaryOwner,
  type AdminAuthenticatedRequest,
} from "../security.ts";
import { saveStoreToDisk, store } from "../store.ts";
import {
  extractInboundWhatsAppMessages,
  findUsersByWhatsAppPhone,
  generateWhatsAppAiReply,
  getWhatsAppConfig,
  isOptInCommand,
  isOptOutCommand,
  isUserDueForWeeklyReminder,
  processWeeklyWhatsAppReminders,
  recordWhatsAppLog,
  sendWhatsAppText,
  verifyWhatsAppChallenge,
  verifyWhatsAppSignature,
} from "../whatsapp.ts";

export const whatsappRouter = Router();

const waSenderBuckets = new Map<string, number[]>();
function allowSenderReply(senderPhone: string): boolean {
  const now = Date.now();
  const windowStart = now - 60_000;
  const recent = (waSenderBuckets.get(senderPhone) || []).filter((ts) => ts > windowStart);
  if (recent.length >= 15) return false;
  recent.push(now);
  waSenderBuckets.set(senderPhone, recent);
  return true;
}

const adminWaRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  max: 20,
  label: "WhatsApp admin",
});

whatsappRouter.get("/webhook", (req: Request, res: Response) => {
  const cfg = getWhatsAppConfig();
  if (!cfg.verifyToken) {
    res.status(503).json({ detail: "WHATSAPP_VERIFY_TOKEN is not configured." });
    return;
  }
  const challenge = verifyWhatsAppChallenge({
    mode: typeof req.query["hub.mode"] === "string" ? req.query["hub.mode"] : undefined,
    verifyToken:
      typeof req.query["hub.verify_token"] === "string" ? req.query["hub.verify_token"] : undefined,
    challenge:
      typeof req.query["hub.challenge"] === "string" ? req.query["hub.challenge"] : undefined,
    expectedToken: cfg.verifyToken,
  });
  if (challenge === null) {
    res.status(403).json({ detail: "Invalid WhatsApp webhook verification token." });
    return;
  }
  res.status(200).type("text/plain").send(challenge);
});

whatsappRouter.post("/webhook", async (req: Request, res: Response) => {
  const cfg = getWhatsAppConfig();
  if (!cfg.appSecret) {
    res.status(503).json({ detail: "WHATSAPP_APP_SECRET is not configured on the server." });
    return;
  }
  const rawBody = (req as Request & { rawBody?: Buffer }).rawBody;
  const sigHeader = req.header("x-hub-signature-256");
  if (!rawBody || !verifyWhatsAppSignature(rawBody, sigHeader, cfg.appSecret)) {
    res.status(401).json({ detail: "Invalid WhatsApp webhook signature." });
    return;
  }

  const inbound = extractInboundWhatsAppMessages(req.body);
  let processed = 0;
  let skippedDuplicates = 0;
  let rateLimited = 0;

  for (const msg of inbound) {
    if (
      msg.message_id &&
      store.whatsappLogs.some((log) => log.meta_message_id === msg.message_id)
    ) {
      skippedDuplicates++;
      continue;
    }
    if (!allowSenderReply(msg.from_phone)) {
      rateLimited++;
      continue;
    }

    const matchedUsers = findUsersByWhatsAppPhone(msg.from_phone);
    const matchedUser = matchedUsers[0];
    recordWhatsAppLog({
      user_id: matchedUser ? matchedUser.id : null,
      phone: msg.from_phone,
      direction: "inbound",
      message_type: msg.type,
      body_preview: msg.text,
      meta_message_id: msg.message_id || null,
      status: "received",
    });

    if (isOptOutCommand(msg.text)) {
      const nowIso = new Date().toISOString();
      for (const u of matchedUsers) {
        u.whatsapp_opt_in = false;
        u.whatsapp_opted_out_at = nowIso;
      }
      const replyText =
        "You're unsubscribed from weekly PocketShift Pro reminders. Reply START anytime to turn them back on.";
      const sendRes = await sendWhatsAppText(msg.from_phone, replyText);
      recordWhatsAppLog({
        user_id: matchedUser ? matchedUser.id : null,
        phone: msg.from_phone,
        direction: "opt_event",
        message_type: "text",
        body_preview: replyText,
        meta_message_id: sendRes.meta_message_id || null,
        status: sendRes.ok ? "sent" : "failed",
      });
      saveStoreToDisk();
      processed++;
      continue;
    }

    if (isOptInCommand(msg.text)) {
      for (const u of matchedUsers) {
        u.whatsapp_opt_in = true;
        u.whatsapp_opted_out_at = null;
      }
      const replyText =
        "Weekly PocketShift Pro reminders are back on! Ask me anything here anytime and PocketShift AI will reply.";
      const sendRes = await sendWhatsAppText(msg.from_phone, replyText);
      recordWhatsAppLog({
        user_id: matchedUser ? matchedUser.id : null,
        phone: msg.from_phone,
        direction: "opt_event",
        message_type: "text",
        body_preview: replyText,
        meta_message_id: sendRes.meta_message_id || null,
        status: sendRes.ok ? "sent" : "failed",
      });
      saveStoreToDisk();
      processed++;
      continue;
    }

    const aiReply = await generateWhatsAppAiReply(
      msg.text,
      matchedUser?.name || null,
      matchedUser?.role || null
    );
    const sendRes = await sendWhatsAppText(msg.from_phone, aiReply);
    recordWhatsAppLog({
      user_id: matchedUser ? matchedUser.id : null,
      phone: msg.from_phone,
      direction: "outbound_ai",
      message_type: "text",
      body_preview: aiReply,
      meta_message_id: sendRes.meta_message_id || null,
      status: sendRes.ok ? "sent" : "failed",
    });
    saveStoreToDisk();
    processed++;
  }

  res.json({
    ok: true,
    processed,
    skipped_duplicates: skippedDuplicates,
    rate_limited: rateLimited,
  });
});

whatsappRouter.get("/preferences", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const cfg = getWhatsAppConfig();
  res.json({
    whatsapp_opt_in: user.whatsapp_opt_in !== false,
    whatsapp_last_reminder_at: user.whatsapp_last_reminder_at || null,
    weekly_interval_days: cfg.weeklyIntervalDays,
    whatsapp_connected: cfg.configured,
    sender_number: cfg.senderNumber,
    whatsapp_chat_url: cfg.chatUrl,
  });
});

whatsappRouter.post("/preferences", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  const body = (req.body || {}) as Record<string, unknown>;
  const optIn = body.whatsapp_opt_in !== false;
  user.whatsapp_opt_in = optIn;
  user.whatsapp_opted_out_at = optIn ? null : new Date().toISOString();
  saveStoreToDisk();
  res.json({
    message: optIn
      ? "Weekly WhatsApp reminders and AI chat updates enabled."
      : "Weekly WhatsApp reminders paused. You can re-enable them anytime.",
    whatsapp_opt_in: optIn,
  });
});

whatsappRouter.get(
  "/admin/status",
  requireAdminOwner,
  (_req: AdminAuthenticatedRequest, res: Response) => {
    const cfg = getWhatsAppConfig();
    const nowMs = Date.now();
    let optedInCount = 0;
    let dueCount = 0;
    for (const u of store.users.values()) {
      if (u.registration_completed && u.whatsapp_opt_in !== false) {
        optedInCount++;
      }
      if (isUserDueForWeeklyReminder(u, nowMs, cfg.weeklyIntervalDays)) {
        dueCount++;
      }
    }
    res.json({
      configured: cfg.configured,
      sender_number: cfg.senderNumber,
      whatsapp_chat_url: cfg.chatUrl,
      has_phone_number_id: Boolean(cfg.phoneNumberId),
      has_verify_token: Boolean(cfg.verifyToken),
      has_app_secret: Boolean(cfg.appSecret),
      reminder_template: cfg.reminderTemplate || null,
      weekly_interval_days: cfg.weeklyIntervalDays,
      opted_in_users: optedInCount,
      due_for_reminder: dueCount,
      recent_logs: store.whatsappLogs
        .slice(-25)
        .reverse()
        .map((log) => ({
          id: log.id,
          user_id: log.user_id,
          direction: log.direction,
          message_type: log.message_type,
          status: log.status,
          body_preview: log.body_preview,
          created_at: log.created_at.toISOString(),
        })),
    });
  }
);

whatsappRouter.post(
  "/admin/send-weekly-now",
  requirePrimaryOwner,
  adminWaRateLimit,
  async (req: AdminAuthenticatedRequest, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const dryRun = Boolean(body.dry_run);
    const result = await processWeeklyWhatsAppReminders(dryRun);
    res.json(result);
  }
);

whatsappRouter.post(
  "/admin/test-ai-reply",
  requireAdminOwner,
  adminWaRateLimit,
  async (req: AdminAuthenticatedRequest, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const question = String(body.message || "").trim().slice(0, 1500);
    const role = body.role === "shopkeeper" ? "shopkeeper" : "student";
    if (!question) {
      res.status(400).json({ detail: "Enter a sample WhatsApp question to test." });
      return;
    }
    const reply = await generateWhatsAppAiReply(question, "Test User", role);
    res.json({ reply, role });
  }
);
