import crypto from "node:crypto";
import { runPocketShiftGeminiChat } from "./ai.ts";
import { saveStoreToDisk, store, type UserRecord } from "./store.ts";

const OPT_OUT_WORDS = new Set(["stop", "unsubscribe", "optout", "opt out", "cancel", "stop all"]);
const OPT_IN_WORDS = new Set(["start", "subscribe", "optin", "opt in", "join", "resume"]);

export const MAX_WA_INBOUND_CHARS = 1500;
export const MAX_WA_OUTBOUND_CHARS = 3500;

export function getWhatsAppConfig(env: Record<string, string | undefined> = process.env) {
  const accessToken = String(env.WHATSAPP_ACCESS_TOKEN || "").trim();
  const rawPhoneId = String(env.WHATSAPP_PHONE_NUMBER_ID || "").trim();
  const phoneNumberId = /^\d{5,30}$/.test(rawPhoneId) ? rawPhoneId : "";
  const verifyToken = String(env.WHATSAPP_VERIFY_TOKEN || "").trim();
  const appSecret = String(env.WHATSAPP_APP_SECRET || "").trim();
  const rawVersion = String(env.WHATSAPP_API_VERSION || "v21.0").trim();
  const apiVersion = /^v\d+\.\d+$/.test(rawVersion) ? rawVersion : "v21.0";
  const rawTemplate = String(env.WHATSAPP_REMINDER_TEMPLATE || "").trim();
  const reminderTemplate = /^[a-z0-9_]{2,128}$/.test(rawTemplate) ? rawTemplate : "";
  const parsedDays = Number.parseInt(String(env.WHATSAPP_WEEKLY_INTERVAL_DAYS || "7"), 10);
  const weeklyIntervalDays =
    Number.isFinite(parsedDays) ? Math.max(1, Math.min(30, parsedDays)) : 7;

  const senderNumber = normalizeWhatsAppE164(env.WHATSAPP_SENDER_NUMBER || "918078836082") || "918078836082";
  const chatUrl = `https://wa.me/${senderNumber}`;

  return {
    accessToken,
    phoneNumberId,
    verifyToken,
    appSecret,
    apiVersion,
    reminderTemplate,
    weeklyIntervalDays,
    senderNumber,
    chatUrl,
    configured: Boolean(accessToken && phoneNumberId),
  };
}

export function normalizeWhatsAppE164(raw: unknown): string {
  const digits = String(raw || "").replace(/\D/g, "");
  if (!digits) return "";
  if (digits.length === 10 && /^[6-9]\d{9}$/.test(digits)) {
    return `91${digits}`;
  }
  if (digits.length === 11 && digits.startsWith("0") && /^[6-9]\d{9}$/.test(digits.slice(1))) {
    return `91${digits.slice(1)}`;
  }
  if (digits.length >= 11 && digits.length <= 15) {
    return digits;
  }
  return "";
}

export function verifyWhatsAppChallenge(params: {
  mode: string | undefined;
  verifyToken: string | undefined;
  challenge: string | undefined;
  expectedToken: string;
}): string | null {
  if (!params.expectedToken || !params.challenge || params.mode !== "subscribe") {
    return null;
  }
  const providedBuf = Buffer.from(String(params.verifyToken || "").trim(), "utf8");
  const expectedBuf = Buffer.from(params.expectedToken, "utf8");
  if (providedBuf.length !== expectedBuf.length) {
    return null;
  }
  if (!crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return null;
  }
  return String(params.challenge);
}

export function verifyWhatsAppSignature(
  rawBody: Buffer,
  signatureHeader: string | undefined,
  appSecret: string
): boolean {
  if (!appSecret || !signatureHeader) return false;
  const sig = String(signatureHeader).trim();
  if (!sig.startsWith("sha256=")) return false;
  const providedHex = sig.slice(7).trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex)) return false;
  const expectedHex = crypto.createHmac("sha256", appSecret).update(rawBody).digest("hex");
  const a = Buffer.from(providedHex, "hex");
  const b = Buffer.from(expectedHex, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function isOptOutCommand(text: string): boolean {
  const cleaned = String(text || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z ]+/g, "")
    .trim();
  return OPT_OUT_WORDS.has(cleaned);
}

export function isOptInCommand(text: string): boolean {
  const cleaned = String(text || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z ]+/g, "")
    .trim();
  return OPT_IN_WORDS.has(cleaned);
}

export interface InboundWhatsAppMessage {
  message_id: string;
  from_phone: string;
  text: string;
  type: string;
}

export function extractInboundWhatsAppMessages(payload: unknown): InboundWhatsAppMessage[] {
  if (!payload || typeof payload !== "object") return [];
  const root = payload as { entry?: unknown[] };
  if (!Array.isArray(root.entry)) return [];

  const result: InboundWhatsAppMessage[] = [];
  for (const entry of root.entry) {
    if (!entry || typeof entry !== "object") continue;
    const changes = (entry as { changes?: unknown[] }).changes;
    if (!Array.isArray(changes)) continue;
    for (const change of changes) {
      if (!change || typeof change !== "object") continue;
      const value = (change as { value?: { messages?: unknown[] } }).value;
      if (!value || !Array.isArray(value.messages)) continue;
      for (const raw of value.messages) {
        if (!raw || typeof raw !== "object") continue;
        const m = raw as Record<string, unknown>;
        const msgId = String(m.id || "").trim().slice(0, 160);
        const sender = normalizeWhatsAppE164(m.from);
        const msgType = String(m.type || "text").trim().toLowerCase();
        let textBody = "";
        if (msgType === "text" && m.text && typeof m.text === "object") {
          textBody = String((m.text as Record<string, unknown>).body || "").trim();
        } else if (msgType === "button" && m.button && typeof m.button === "object") {
          textBody = String((m.button as Record<string, unknown>).text || "").trim();
        } else if (msgType === "interactive" && m.interactive && typeof m.interactive === "object") {
          const inter = m.interactive as Record<string, unknown>;
          const replyObj = (inter.button_reply || inter.list_reply) as Record<string, unknown> | undefined;
          if (replyObj) textBody = String(replyObj.title || "").trim();
        }
        if (sender && textBody) {
          result.push({
            message_id: msgId,
            from_phone: sender,
            text: textBody.slice(0, MAX_WA_INBOUND_CHARS),
            type: msgType || "text",
          });
        }
      }
    }
  }
  return result;
}

export function buildWeeklyReminderMessage(name: string, role: string): string {
  const firstName = (String(name || "").trim().split(/\s+/)[0] || "there").slice(0, 40);
  if (role === "shopkeeper") {
    return (
      `Hi ${firstName}! Weekly check-in from PocketShift Pro.\n\n` +
      "Need part-time student helpers this week? Open your Merchant Console to post a new shift " +
      "or review student resumes waiting on your listings.\n\n" +
      "Have a question about posting shifts, KYC, or plans? Just reply right here and PocketShift AI " +
      "will answer automatically!\n\n" +
      "Reply STOP anytime to pause weekly reminders."
    );
  }
  return (
    `Hi ${firstName}! Weekly check-in from PocketShift Pro.\n\n` +
    "New part-time shifts are posted by verified merchants this week. Open the Student Portal to browse " +
    "shifts, keep your PDF resume updated, and apply!\n\n" +
    "Have a question about shifts, your ₹100/month pass, KYC, or your resume? Just reply right here and " +
    "PocketShift AI will answer automatically!\n\n" +
    "Reply STOP anytime to pause weekly reminders."
  );
}

export function buildWhatsAppAiSystemPrompt(userName?: string | null, userRole?: string | null): string {
  const roleLabel =
    userRole === "shopkeeper" ? "merchant (shopkeeper)" : userRole === "student" ? "student" : "visitor";
  const whoLine = userName
    ? `You are speaking with ${userName.slice(0, 60)} (role: ${roleLabel}).`
    : `You are speaking with a PocketShift ${roleLabel}.`;
  return (
    "You are PocketShift AI replying automatically inside a WhatsApp chat for PocketShift Pro, " +
    "an Indian student part-time-shift marketplace.\n" +
    `${whoLine}\n` +
    "Key facts about PocketShift Pro:\n" +
    "- Students pay ₹100/month to apply for shifts (browsing is free).\n" +
    "- Merchants get Year 1 free, then ₹100/year.\n" +
    "- Students complete KYC (Aadhaar/PAN/Driving Licence) and upload a mandatory PDF resume (max 15 MB) " +
    "after registration & payment; merchants automatically receive applicants' resumes.\n" +
    "- While Razorpay setup is pending, manual UPI UTR payments go into pending review for admin approval.\n" +
    "- Users can pause weekly WhatsApp reminders by replying STOP, and resume with START.\n" +
    "Style rules:\n" +
    "- Answer whatever the user asks clearly, helpfully, and accurately in the same language they wrote in.\n" +
    "- Keep replies short and WhatsApp-friendly (under 180 words, plain text, no markdown tables).\n" +
    "- Never invent payment approvals, account balances, or private user data."
  );
}

export async function generateWhatsAppAiReply(
  userText: string,
  userName?: string | null,
  userRole?: string | null
): Promise<string> {
  const clean = String(userText || "").trim().slice(0, MAX_WA_INBOUND_CHARS);
  if (!clean) {
    return "Hi! Ask me anything about PocketShift Pro shifts, plans, KYC, or your resume.";
  }
  try {
    const res = await runPocketShiftGeminiChat(
      [{ role: "user", content: clean }],
      buildWhatsAppAiSystemPrompt(userName, userRole)
    );
    const reply = String(res.text || "").trim();
    if (reply) return reply.slice(0, MAX_WA_OUTBOUND_CHARS);
  } catch {
    // Graceful fallback when API key is missing or quota is briefly hit
  }
  return (
    "Thanks for messaging PocketShift Pro! Our AI assistant is temporarily busy right now. " +
    "Please try asking again in a minute, or open the PocketShift app for live help."
  );
}

async function postMetaWhatsAppPayload(payload: Record<string, unknown>): Promise<{
  ok: boolean;
  skipped?: boolean;
  meta_message_id?: string;
  error?: string;
}> {
  const cfg = getWhatsAppConfig();
  if (!cfg.configured) {
    return {
      ok: false,
      skipped: true,
      error: "WhatsApp Cloud API credentials are not configured.",
    };
  }
  const url = `https://graph.facebook.com/${cfg.apiVersion}/${cfg.phoneNumberId}/messages`;
  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(12000),
    });
    const data = (await resp.json().catch(() => ({}))) as {
      messages?: Array<{ id?: string }>;
    };
    if (!resp.ok) {
      return { ok: false, error: `Meta WhatsApp API returned HTTP ${resp.status}.` };
    }
    const metaId = data.messages?.[0]?.id ? String(data.messages[0].id) : undefined;
    return { ok: true, meta_message_id: metaId };
  } catch {
    return { ok: false, error: "Could not reach Meta WhatsApp API." };
  }
}

export async function sendWhatsAppText(toPhone: string, body: string) {
  const e164 = normalizeWhatsAppE164(toPhone);
  if (!e164) return { ok: false, error: "Invalid recipient phone number." };
  return postMetaWhatsAppPayload({
    messaging_product: "whatsapp",
    recipient_type: "individual",
    to: e164,
    type: "text",
    text: {
      preview_url: false,
      body: String(body || "").trim().slice(0, MAX_WA_OUTBOUND_CHARS),
    },
  });
}

export async function sendWhatsAppTemplate(
  toPhone: string,
  templateName: string,
  bodyParams: string[] = [],
  languageCode = "en"
) {
  const e164 = normalizeWhatsAppE164(toPhone);
  if (!e164) return { ok: false, error: "Invalid recipient phone number." };
  const templateObj: Record<string, unknown> = {
    name: templateName,
    language: { code: languageCode || "en" },
  };
  if (bodyParams.length > 0) {
    templateObj.components = [
      {
        type: "body",
        parameters: bodyParams.map((p) => ({ type: "text", text: String(p).slice(0, 200) })),
      },
    ];
  }
  return postMetaWhatsAppPayload({
    messaging_product: "whatsapp",
    to: e164,
    type: "template",
    template: templateObj,
  });
}

export function isUserDueForWeeklyReminder(
  user: UserRecord,
  nowMs = Date.now(),
  intervalDays = 7
): boolean {
  if (!user.registration_completed) return false;
  if (user.account_suspended || user.permanently_banned) return false;
  if (user.whatsapp_opt_in === false) return false;
  if (!normalizeWhatsAppE164(user.phone)) return false;
  if (!user.whatsapp_last_reminder_at) return true;
  const lastMs = Date.parse(user.whatsapp_last_reminder_at);
  if (!Number.isFinite(lastMs)) return true;
  return nowMs - lastMs >= Math.max(1, intervalDays) * 24 * 60 * 60 * 1000;
}

export function findUsersByWhatsAppPhone(e164Phone: string): UserRecord[] {
  const normalized = normalizeWhatsAppE164(e164Phone);
  if (!normalized) return [];
  const matches: UserRecord[] = [];
  for (const u of store.users.values()) {
    if (normalizeWhatsAppE164(u.phone) === normalized) matches.push(u);
  }
  return matches;
}

export function findUserByWhatsAppPhone(e164Phone: string): UserRecord | undefined {
  return findUsersByWhatsAppPhone(e164Phone)[0];
}

export function recordWhatsAppLog(entry: {
  user_id: number | null;
  phone: string;
  direction: "outbound_reminder" | "inbound" | "outbound_ai" | "opt_event";
  message_type: string;
  body_preview: string;
  meta_message_id: string | null;
  status: string;
}): void {
  store.whatsappLogs.push({
    id: store.nextIds.whatsappLog++,
    ...entry,
    body_preview: entry.body_preview.slice(0, 480),
    created_at: new Date(),
  });
  if (store.whatsappLogs.length > 500) {
    store.whatsappLogs = store.whatsappLogs.slice(-500);
  }
}

export async function processWeeklyWhatsAppReminders(dryRun = false) {
  const cfg = getWhatsAppConfig();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const dueUsers: UserRecord[] = [];
  for (const u of store.users.values()) {
    if (isUserDueForWeeklyReminder(u, nowMs, cfg.weeklyIntervalDays)) {
      dueUsers.push(u);
    }
  }

  if (dryRun || !cfg.configured) {
    return {
      configured: cfg.configured,
      dry_run: dryRun,
      interval_days: cfg.weeklyIntervalDays,
      due_count: dueUsers.length,
      sent_count: 0,
      failed_count: 0,
      note: dryRun
        ? "Dry run completed."
        : "Set WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID to start sending live weekly reminders.",
    };
  }

  let sentCount = 0;
  let failedCount = 0;
  for (const u of dueUsers) {
    const e164 = normalizeWhatsAppE164(u.phone);
    const reminderText = buildWeeklyReminderMessage(u.name, u.role);
    const res = cfg.reminderTemplate
      ? await sendWhatsAppTemplate(e164, cfg.reminderTemplate, [
          (String(u.name || "").trim().split(/\s+/)[0] || "there").slice(0, 40),
        ])
      : await sendWhatsAppText(e164, reminderText);

    if (res.ok) {
      u.whatsapp_last_reminder_at = nowIso;
      sentCount++;
    } else {
      failedCount++;
    }

    recordWhatsAppLog({
      user_id: u.id,
      phone: e164,
      direction: "outbound_reminder",
      message_type: cfg.reminderTemplate ? "template" : "text",
      body_preview: reminderText,
      meta_message_id: res.meta_message_id || null,
      status: res.ok ? "sent" : "failed",
    });
  }
  saveStoreToDisk();

  return {
    configured: true,
    dry_run: false,
    interval_days: cfg.weeklyIntervalDays,
    due_count: dueUsers.length,
    sent_count: sentCount,
    failed_count: failedCount,
  };
}
