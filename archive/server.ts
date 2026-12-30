import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import {
  draftVacancyWithAi,
  matchShiftsWithAi,
  resolveGeminiApiKey,
  runPocketShiftGeminiChat,
  SUPPORTED_26_LANGUAGES,
  translateBatchWithAi,
} from "./src/ai.ts";
import {
  extractStudentRegistrationFromResume,
  extractVacancyFromPoster,
  resolveAnthropicApiKey,
} from "./src/anthropic_chat.ts";
import { requireAuth, type AuthenticatedRequest } from "./src/auth.ts";
import { getDataDir, getPublicPort, isOriginAllowed, isProduction } from "./src/config.ts";
import { createRateLimiter, securityHeadersMiddleware } from "./src/security.ts";
import {
  ensureStoreHydratedFromDb,
  flushStoreToDb,
  loadStoreFromDisk,
  runScheduledStudentAutoRenewals,
  saveStoreToDisk,
  store,
} from "./src/store.ts";
import { authRouter } from "./src/routes/auth.ts";
import { paymentsRouter } from "./src/routes/payments.ts";
import { shiftsRouter } from "./src/routes/shifts.ts";
import { rtcRouter } from "./src/routes/rtc.ts";
import { reportsRouter } from "./src/routes/reports.ts";
import { adminRouter } from "./src/routes/admin.ts";
import { cloudRouter } from "./src/routes/cloud.ts";
import { whatsappRouter } from "./src/routes/whatsapp.ts";
import { processWeeklyWhatsAppReminders } from "./src/whatsapp.ts";

dotenv.config();
loadStoreFromDisk();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BASE_DIR = path.resolve(__dirname, "..");

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(
  cors({
    origin: (origin, cb) => {
      if (isOriginAllowed(origin)) {
        return cb(null, true);
      }
      return cb(null, false);
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "X-Requested-With"],
  })
);
app.use("/api/auth/kyc-update", express.json({ limit: "2.5mb" }));
app.use("/api/ai/extract-vacancy-poster", express.json({ limit: "6mb" }));
app.use("/api/ai/extract-student-resume", express.json({ limit: "22mb" }));
app.use("/api/auth/student-resume", express.json({ limit: "22mb" }));
app.use("/api/shifts/create", express.json({ limit: "1.5mb" }));
app.use(
  "/api/whatsapp/webhook",
  express.json({
    limit: "1mb",
    verify: (req, _res, buf) => {
      (req as Request & { rawBody?: Buffer }).rawBody = Buffer.from(buf);
    },
  })
);
app.use(express.json({ limit: "256kb" }));
app.use(securityHeadersMiddleware);

const paymentVerifyRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  max: 20,
  label: "payment verification",
});
app.use("/api/payments/gateway/verify", paymentVerifyRateLimit);

// Lazily hydrate store from Cloud SQL on first API request (never blocks server startup)
app.use("/api", async (req: Request, _res: Response, next: NextFunction) => {
  if (req.path === "/health") {
    next();
    return;
  }
  await ensureStoreHydratedFromDb();
  next();
});

// Core API Routers
app.use("/api/auth", authRouter);
app.use("/api/payments", paymentsRouter);
app.use("/api/shifts", shiftsRouter);
app.use("/api/rtc", rtcRouter);
app.use("/api/reports", reportsRouter);
app.use("/api/admin", adminRouter);
app.use("/api/cloud", cloudRouter);
app.use("/api/whatsapp", whatsappRouter);

app.get("/api/health", (_req: Request, res: Response) => {
  res.json({
    status: "ok",
    version: "26.0.0",
    env: isProduction() ? "production" : "development",
    uptime_seconds: Math.round(process.uptime()),
    data_dir_ready: fs.existsSync(getDataDir()) || true,
    ai_enabled: Boolean(resolveAnthropicApiKey() || resolveGeminiApiKey()),
    translation_ready: true,
    firebase_configured: fs.existsSync(path.join(BASE_DIR, "firebase-applet-config.json")),
    razorpay_live: Boolean(
      (process.env.RAZORPAY_KEY_ID || "").trim() && (process.env.RAZORPAY_KEY_SECRET || "").trim()
    ),
  });
});

function resolveSafeOrigin(req: Request): string {
  const proto = req.headers["x-forwarded-proto"] === "https" || req.secure ? "https" : "http";
  const rawHost = String(req.headers["x-forwarded-host"] || req.headers.host || "localhost:3000")
    .split(",")[0]
    .trim();
  const safeHost = /^[a-zA-Z0-9.-]+(:\d+)?$/.test(rawHost) ? rawHost : "localhost:3000";
  return `${proto}://${safeHost}`;
}

function escapeHtml(raw: string): string {
  return String(raw)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function getAppPublicUrl(fallbackOrigin: string): string {
  const raw = (process.env.APP_PUBLIC_URL || "").trim().replace(/\/+$/, "");
  if (raw && /^https?:\/\/[a-zA-Z0-9.-]+(:\d+)?$/.test(raw)) {
    return raw;
  }
  return fallbackOrigin.replace(/\/+$/, "");
}

function getLegalSiteConfig() {
  const readEnv = (key: string, fallback: string): [string, boolean] => {
    const val = (process.env[key] || "").trim();
    return val ? [val, true] : [fallback, false];
  };
  const [business_name, hasBiz] = readEnv("LEGAL_BUSINESS_NAME", "PocketShift (operator details pending)");
  const [launch_date, hasDate] = readEnv("LEGAL_LAUNCH_DATE", "Pending launch date");
  const [support_email, hasEmail] = readEnv("LEGAL_SUPPORT_EMAIL", "Not configured yet");
  const [support_phone, hasPhone] = readEnv("LEGAL_SUPPORT_PHONE", "Not configured yet");
  const [postal_address, hasAddr] = readEnv("LEGAL_POSTAL_ADDRESS", "Pending business address");
  const [city_state, hasCity] = readEnv("LEGAL_CITY_STATE", "India (jurisdiction pending)");
  const [grievance_officer, hasGo] = readEnv("LEGAL_GRIEVANCE_OFFICER", "Pending designation");
  const [grievance_email] = readEnv("LEGAL_GRIEVANCE_EMAIL", support_email);
  const [grievance_hours] = readEnv(
    "LEGAL_GRIEVANCE_HOURS",
    "Monday – Saturday, 10:00 AM – 6:00 PM IST (pending confirmation)"
  );
  const waDigits = (process.env.WHATSAPP_SENDER_NUMBER || "918078836082").replace(/\D/g, "") || "918078836082";
  const missing_fields = [
    ["LEGAL_BUSINESS_NAME", hasBiz],
    ["LEGAL_LAUNCH_DATE", hasDate],
    ["LEGAL_SUPPORT_EMAIL", hasEmail],
    ["LEGAL_SUPPORT_PHONE", hasPhone],
    ["LEGAL_POSTAL_ADDRESS", hasAddr],
    ["LEGAL_CITY_STATE", hasCity],
    ["LEGAL_GRIEVANCE_OFFICER", hasGo],
  ]
    .filter(([, ok]) => !ok)
    .map(([k]) => k as string);
  return {
    business_name,
    launch_date,
    support_email,
    support_phone,
    postal_address,
    city_state,
    grievance_officer,
    grievance_email,
    grievance_hours,
    configured: missing_fields.length === 0,
    missing_fields,
    whatsapp_sender_display: `+${waDigits}`,
  };
}

app.get("/api/public/site-config", (req: Request, res: Response) => {
  const origin = getAppPublicUrl(resolveSafeOrigin(req));
  res.json({
    app_public_url: origin,
    manual_payment_mode: !(
      (process.env.RAZORPAY_KEY_ID || "").trim() && (process.env.RAZORPAY_KEY_SECRET || "").trim()
    ),
    legal: getLegalSiteConfig(),
  });
});

const ALLOWED_LEGAL_PAGES = new Set([
  "terms.html",
  "privacy.html",
  "cookies.html",
  "refund.html",
  "contact.html",
]);

app.get("/legal/:pageName", (req: Request, res: Response) => {
  const pageName = String(req.params.pageName || "");
  if (!ALLOWED_LEGAL_PAGES.has(pageName)) {
    res.status(404).type("text/plain").send("Legal page not found.");
    return;
  }
  const filePath = path.join(BASE_DIR, "web_landing", "legal", pageName);
  if (!fs.existsSync(filePath)) {
    res.status(404).type("text/plain").send("Legal page not found.");
    return;
  }
  const cfg = getLegalSiteConfig();
  const origin = getAppPublicUrl(resolveSafeOrigin(req));
  const canonical = `${origin}/legal/${pageName}`;
  const replacements: Record<string, string> = {
    __PS_LEGAL_BUSINESS_NAME__: escapeHtml(cfg.business_name),
    __PS_LEGAL_LAUNCH_DATE__: escapeHtml(cfg.launch_date),
    __PS_LEGAL_SUPPORT_EMAIL__: escapeHtml(cfg.support_email),
    __PS_LEGAL_SUPPORT_PHONE__: escapeHtml(cfg.support_phone),
    __PS_LEGAL_POSTAL_ADDRESS__: escapeHtml(cfg.postal_address),
    __PS_LEGAL_CITY_STATE__: escapeHtml(cfg.city_state),
    __PS_LEGAL_GRIEVANCE_OFFICER__: escapeHtml(cfg.grievance_officer),
    __PS_LEGAL_GRIEVANCE_EMAIL__: escapeHtml(cfg.grievance_email),
    __PS_LEGAL_GRIEVANCE_HOURS__: escapeHtml(cfg.grievance_hours),
    __PS_LEGAL_WHATSAPP__: escapeHtml(cfg.whatsapp_sender_display),
    __PS_CANONICAL_URL__: escapeHtml(canonical),
  };
  let html = fs.readFileSync(filePath, "utf8");
  for (const [token, val] of Object.entries(replacements)) {
    html = html.replaceAll(token, val);
  }
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
  res.send(html);
});

app.get("/robots.txt", (req: Request, res: Response) => {
  const origin = getAppPublicUrl(resolveSafeOrigin(req));
  res
    .type("text/plain")
    .send(
      `User-agent: *\nAllow: /\nDisallow: /admin-vault/\nDisallow: /api/\nSitemap: ${origin}/sitemap.xml\n`
    );
});

app.get("/sitemap.xml", (req: Request, res: Response) => {
  const origin = getAppPublicUrl(resolveSafeOrigin(req));
  const publicRoutes = [
    "/",
    "/student/",
    "/shopkeeper/",
    "/chat/",
    "/legal/terms.html",
    "/legal/privacy.html",
    "/legal/cookies.html",
    "/legal/refund.html",
    "/legal/contact.html",
  ];
  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...publicRoutes.map(
      (route) =>
        `  <url><loc>${escapeHtml(origin + route)}</loc><changefreq>weekly</changefreq><priority>${
          route === "/" ? "1.0" : "0.8"
        }</priority></url>`
    ),
    "</urlset>",
  ].join("\n");
  res.type("application/xml").send(xml);
});

app.get("/api/languages", (_req: Request, res: Response) => {
  res.json({ languages: SUPPORTED_26_LANGUAGES });
});

app.post("/api/translate", async (req: Request, res: Response) => {
  const body = (req.body || {}) as { target_lang?: string; texts?: string[] };
  const targetLang = String(body.target_lang || "en");
  const texts = Array.isArray(body.texts) ? body.texts : [];
  const result = await translateBatchWithAi(texts, targetLang);
  res.json(result);
});

// PocketShift AI Chat (Gemini API) & Shift Helpers (server-side only)
const aiChatRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  max: 35,
  label: "PocketShift AI chat",
});

app.post("/api/chat", aiChatRateLimit, async (req: Request, res: Response) => {
  try {
    const result = await runPocketShiftGeminiChat(req.body?.messages);
    res.json(result);
  } catch (e) {
    const err = e as Error & { statusCode?: number };
    const status = typeof err.statusCode === "number" ? err.statusCode : 500;
    const message =
      status === 400 || status === 429 || status === 502 || status === 503
        ? err.message
        : "PocketShift AI request failed.";
    res.status(status).json({ error: message });
  }
});

app.post(
  "/api/ai/extract-vacancy-poster",
  requireAuth,
  aiChatRateLimit,
  async (req: AuthenticatedRequest, res: Response) => {
    const user = req.currentUser!;
    if (user.role !== "shopkeeper") {
      res.status(403).json({ detail: "Only merchants can scan job posters with AI." });
      return;
    }
    const body = (req.body || {}) as {
      image_data_url?: string;
      preferred_mode?: string;
      default_location?: string;
      language?: string;
    };
    const imageDataUrl = String(body.image_data_url || "").trim();
    if (!imageDataUrl) {
      res.status(400).json({ detail: "Please upload a job poster or photo first." });
      return;
    }
    try {
      const result = await extractVacancyFromPoster({
        imageDataUrl,
        preferredMode: body.preferred_mode === "online" ? "online" : "offline",
        defaultLocation: String(body.default_location || user.location || ""),
        language: String(body.language || "en"),
      });
      res.json(result);
    } catch (e) {
      const err = e as Error & { statusCode?: number };
      const status = typeof err.statusCode === "number" ? err.statusCode : 502;
      res.status(status).json({ detail: err.message || "AI poster scan failed." });
    }
  }
);

app.post(
  "/api/ai/extract-student-resume",
  aiChatRateLimit,
  async (req: Request, res: Response) => {
    const body = (req.body || {}) as {
      file_data_url?: string;
      file_name?: string;
      language?: string;
      extracted_text?: string;
    };
    const fileDataUrl = String(body.file_data_url || "").trim();
    if (!fileDataUrl) {
      res.status(400).json({ detail: "Please upload your resume in PDF format (.pdf)." });
      return;
    }
    try {
      const result = await extractStudentRegistrationFromResume({
        fileDataUrl,
        fileName: String(body.file_name || ""),
        language: String(body.language || "en"),
        extractedText: String(body.extracted_text || ""),
      });
      res.json(result);
    } catch (e) {
      const err = e as Error & { statusCode?: number };
      const status = typeof err.statusCode === "number" ? err.statusCode : 502;
      res.status(status).json({ detail: err.message || "Automatic resume scan failed." });
    }
  }
);

app.post("/api/ai/draft-vacancy", requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "shopkeeper") {
    res.status(403).json({ detail: "Only merchants can use the AI vacancy writer." });
    return;
  }
  const body = (req.body || {}) as {
    job_mode?: string;
    title?: string;
    location?: string;
    pay_amount?: number;
    language?: string;
  };
  const title = String(body.title || "").trim();
  if (!title) {
    res.status(400).json({ detail: "Enter a role title or tap a preset first so AI can draft it." });
    return;
  }
  try {
    const draft = await draftVacancyWithAi({
      jobMode: body.job_mode === "online" ? "online" : "offline",
      title,
      location: body.location,
      payAmount: body.pay_amount,
      language: body.language || user.preferred_lang || "en",
    });
    res.json(draft);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "AI draft generation failed.";
    res.status(503).json({ detail: msg });
  }
});

app.post("/api/ai/match-shifts", requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "student") {
    res.status(403).json({ detail: "Only students can run AI shift matching." });
    return;
  }
  const body = (req.body || {}) as { language?: string };
  const openShifts = Array.from(store.shifts.values())
    .filter((s) => s.status === "open")
    .map((s) => ({
      id: s.id,
      title: s.title,
      job_mode: s.job_mode,
      location: s.location,
      pay_amount: s.pay_amount,
      description: s.description,
    }));

  try {
    const match = await matchShiftsWithAi({
      studentName: user.name,
      skills: user.skills || "General",
      location: user.location,
      institution: user.institution_type || "Student",
      language: body.language || user.preferred_lang || "en",
      openShifts,
    });
    res.json(match);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "AI shift matching failed.";
    res.status(503).json({ detail: msg });
  }
});

// Serve jsQR & D3.js libraries directly to frontend (and Capacitor iOS/Android bundles)
const jsQrFile = fs.existsSync(path.join(BASE_DIR, "shared", "vendor", "jsQR.js"))
  ? path.join(BASE_DIR, "shared", "vendor", "jsQR.js")
  : path.join(BASE_DIR, "node_modules", "jsqr", "dist", "jsQR.js");
app.get("/vendor/jsQR.js", (_req: Request, res: Response) => {
  if (fs.existsSync(jsQrFile)) {
    res.sendFile(jsQrFile);
  } else {
    res.status(404).send("// jsQR not found");
  }
});

const d3File = fs.existsSync(path.join(BASE_DIR, "shared", "vendor", "d3.min.js"))
  ? path.join(BASE_DIR, "shared", "vendor", "d3.min.js")
  : path.join(BASE_DIR, "node_modules", "d3", "dist", "d3.min.js");
app.get("/vendor/d3.min.js", (_req: Request, res: Response) => {
  if (fs.existsSync(d3File)) {
    res.sendFile(d3File);
  } else {
    res.status(404).send("// d3 not found");
  }
});

app.get("/api/mobile-config", (_req: Request, res: Response) => {
  res.json({
    platforms: ["ios", "android"],
    student_app_id: "com.pocketshift.student",
    merchant_app_id: "com.pocketshift.merchant",
    monthly_student_fee_inr: 100,
    student_cycle_days: 30,
    merchant_first_year_free: true,
    annual_merchant_renewal_fee_inr: 100,
    annual_cycle_days: 365,
    autopay_supported: true,
    merchant_upi_enabled: true,
  });
});

const faviconFile = path.join(BASE_DIR, "favicon.ico");
app.get("/favicon.ico", (_req: Request, res: Response) => {
  if (fs.existsSync(faviconFile)) {
    res.setHeader("Content-Type", "image/jpeg");
    res.sendFile(faviconFile);
  } else {
    res.status(404).end();
  }
});

// Static mounts: generated editorial images, shared JS/CSS, public portals, and hidden private Admin Vault
const assetsDir = path.join(BASE_DIR, "assets");
const sharedDir = path.join(BASE_DIR, "shared");
const studentDir = path.join(BASE_DIR, "student_app");
const shopkeeperDir = path.join(BASE_DIR, "shopkeeper_app");
const chatDir = path.join(BASE_DIR, "chat_app");
const adminDir = path.join(BASE_DIR, "admin_app");
const landingDir = path.join(BASE_DIR, "web_landing");

// Explicit PWA Service Worker, Manifest, Install Script & HTML no-cache headers
// Ensures mobile browsers always load the latest zero-redirect direct install script & real PocketShift logo
app.get("/sw.js", (_req: Request, res: Response) => {
  const swPath = path.join(landingDir, "sw.js");
  if (fs.existsSync(swPath)) {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.setHeader("Service-Worker-Allowed", "/");
    res.sendFile(swPath);
  } else {
    res.status(404).end();
  }
});
app.get("/manifest.json", (_req: Request, res: Response) => {
  const manifestPath = path.join(landingDir, "manifest.json");
  if (fs.existsSync(manifestPath)) {
    res.setHeader("Content-Type", "application/manifest+json; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(manifestPath);
  } else {
    res.status(404).end();
  }
});
app.get("/shared/pwa_install.js", (_req: Request, res: Response) => {
  const pwaScriptPath = path.join(sharedDir, "pwa_install.js");
  if (fs.existsSync(pwaScriptPath)) {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(pwaScriptPath);
  } else {
    res.status(404).end();
  }
});
app.get("/student/sw.js", (_req: Request, res: Response) => {
  const swPath = path.join(studentDir, "sw.js");
  if (fs.existsSync(swPath)) {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.setHeader("Service-Worker-Allowed", "/student/");
    res.sendFile(swPath);
  } else {
    res.status(404).end();
  }
});
app.get("/student/manifest.json", (_req: Request, res: Response) => {
  const manifestPath = path.join(studentDir, "manifest.json");
  if (fs.existsSync(manifestPath)) {
    res.setHeader("Content-Type", "application/manifest+json; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(manifestPath);
  } else {
    res.status(404).end();
  }
});
app.get("/shopkeeper/sw.js", (_req: Request, res: Response) => {
  const swPath = path.join(shopkeeperDir, "sw.js");
  if (fs.existsSync(swPath)) {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.setHeader("Service-Worker-Allowed", "/shopkeeper/");
    res.sendFile(swPath);
  } else {
    res.status(404).end();
  }
});
app.get("/shopkeeper/manifest.json", (_req: Request, res: Response) => {
  const manifestPath = path.join(shopkeeperDir, "manifest.json");
  if (fs.existsSync(manifestPath)) {
    res.setHeader("Content-Type", "application/manifest+json; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(manifestPath);
  } else {
    res.status(404).end();
  }
});
app.get("/admin-vault/sw.js", (_req: Request, res: Response) => {
  const swPath = path.join(adminDir, "sw.js");
  if (fs.existsSync(swPath)) {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.setHeader("Service-Worker-Allowed", "/admin-vault/");
    res.sendFile(swPath);
  } else {
    res.status(404).end();
  }
});
app.get("/admin-vault/manifest.json", (_req: Request, res: Response) => {
  const manifestPath = path.join(adminDir, "manifest.json");
  if (fs.existsSync(manifestPath)) {
    res.setHeader("Content-Type", "application/manifest+json; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(manifestPath);
  } else {
    res.status(404).end();
  }
});

// Prevent mobile browsers from caching HTML shells with stale PWA install buttons
const noCacheHtmlHeaders = (res: Response, filePath: string) => {
  if (filePath.endsWith(".html")) {
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
  }
};

if (fs.existsSync(assetsDir)) {
  app.use("/assets", express.static(assetsDir, { maxAge: "1d" }));
}
if (fs.existsSync(sharedDir)) {
  app.use(
    "/shared/icons",
    express.static(path.join(sharedDir, "icons"), {
      maxAge: 0,
      setHeaders: (res) => {
        res.setHeader("Cache-Control", "no-cache, must-revalidate");
      },
    })
  );
  app.use("/shared", express.static(sharedDir, { maxAge: "5m" }));
}
// Shared landing page renderer supporting independent, non-overlapping Student (/student/install) and Merchant (/shopkeeper/install) PWA scopes
// This allows a dual-role user (both Student & Merchant) to install BOTH apps simultaneously on the same phone with zero scope conflict.
function sendLandingPageHtml(
  res: Response,
  manifestRole: "none" | "student" | "merchant",
  req?: Request
): void {
  const landingHtmlPath = path.join(landingDir, "index.html");
  if (!fs.existsSync(landingHtmlPath)) {
    res.status(404).end();
    return;
  }

  let manifestTag = "";
  let appleTitle = "PocketShift";
  let standaloneRedirect = "";

  if (manifestRole === "student") {
    manifestTag = '<link id="psManifestLink" rel="manifest" href="/student/manifest.json?v=8" />';
    appleTitle = "PS Student";
    standaloneRedirect = "/student/?source=pwa";
  } else if (manifestRole === "merchant") {
    manifestTag = '<link id="psManifestLink" rel="manifest" href="/shopkeeper/manifest.json?v=8" />';
    appleTitle = "PS Merchant";
    standaloneRedirect = "/shopkeeper/?source=pwa";
  }

  const origin = getAppPublicUrl(req ? resolveSafeOrigin(req) : "https://pocketshift.onrender.com");
  const canonical = `${origin}/`;
  const ogImage = `${origin}/shared/icons/pocketshift-512.png?v=6`;

  let html = fs.readFileSync(landingHtmlPath, "utf8");
  html = html
    .replace("__PS_MANIFEST_TAG__", manifestTag)
    .replace("__PS_APPLE_TITLE__", appleTitle)
    .replace("__PS_MANIFEST_ROLE__", manifestRole)
    .replace("__PS_STANDALONE_REDIRECT__", standaloneRedirect)
    .replaceAll("__PS_CANONICAL_URL__", escapeHtml(canonical))
    .replaceAll("__PS_OG_IMAGE_URL__", escapeHtml(ogImage));

  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
  res.send(html);
}

// Non-overlapping in-scope install landing pages (same landing UI — NO registration form required before installing)
app.get(["/student/install", "/student/install/"], (req: Request, res: Response) => {
  sendLandingPageHtml(res, "student", req);
});
app.get(["/shopkeeper/install", "/shopkeeper/install/"], (req: Request, res: Response) => {
  sendLandingPageHtml(res, "merchant", req);
});

if (fs.existsSync(studentDir)) {
  app.use("/student", express.static(studentDir, { index: "index.html", setHeaders: noCacheHtmlHeaders }));
}
if (fs.existsSync(shopkeeperDir)) {
  app.use("/shopkeeper", express.static(shopkeeperDir, { index: "index.html", setHeaders: noCacheHtmlHeaders }));
}
if (fs.existsSync(chatDir)) {
  app.use("/chat", express.static(chatDir, { index: "index.html", setHeaders: noCacheHtmlHeaders }));
  app.use("/ai", express.static(chatDir, { index: "index.html", setHeaders: noCacheHtmlHeaders }));
}
if (fs.existsSync(adminDir)) {
  // Private Owner Admin Vault — intentionally never linked from any public page
  app.use("/admin-vault", (_req, res, next) => {
    res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
    res.setHeader("Cache-Control", "no-store");
    next();
  });
  app.use("/admin-vault", express.static(adminDir, { index: "index.html", setHeaders: noCacheHtmlHeaders }));
}
// Google Play Store (TWA / Android App Links) & Apple iOS Universal Links verification
app.get("/.well-known/assetlinks.json", (_req: Request, res: Response) => {
  const studentFp = (process.env.ANDROID_STUDENT_SHA256 || "").trim();
  const merchantFp = (process.env.ANDROID_MERCHANT_SHA256 || "").trim();
  const links: Array<Record<string, unknown>> = [
    {
      relation: ["delegate_permission/common.handle_all_urls"],
      target: {
        namespace: "android_app",
        package_name: "com.pocketshift.student",
        sha256_cert_fingerprints: studentFp ? [studentFp] : [],
      },
    },
    {
      relation: ["delegate_permission/common.handle_all_urls"],
      target: {
        namespace: "android_app",
        package_name: "com.pocketshift.merchant",
        sha256_cert_fingerprints: merchantFp ? [merchantFp] : [],
      },
    },
  ];
  res.setHeader("Cache-Control", "no-cache");
  res.json(links);
});

app.get("/.well-known/apple-app-site-association", (_req: Request, res: Response) => {
  const teamId = (process.env.APPLE_TEAM_ID || "TEAMID").trim();
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache");
  res.json({
    applinks: {
      apps: [],
      details: [
        { appID: `${teamId}.com.pocketshift.student`, paths: ["/student/*"] },
        { appID: `${teamId}.com.pocketshift.merchant`, paths: ["/shopkeeper/*"] },
      ],
    },
  });
});

if (fs.existsSync(landingDir)) {
  // Main landing page carries NO root "/" manifest so installing Student or Merchant never hijacks the other app's scope.
  app.get(["/", "/index.html"], (req: Request, res: Response) => {
    const appParam = String(req.query.app || "").toLowerCase();
    if (appParam === "merchant" || appParam === "shopkeeper") {
      res.redirect(302, "/shopkeeper/install");
      return;
    }
    if (appParam === "student") {
      res.redirect(302, "/student/install");
      return;
    }
    sendLandingPageHtml(res, "none", req);
  });
  app.use("/", express.static(landingDir, { index: false, setHeaders: noCacheHtmlHeaders }));
}

// Structured JSON 404 for unknown API routes
app.use("/api", (_req: Request, res: Response) => {
  res.status(404).json({ detail: "API endpoint not found." });
});

// Branded HTML 404 fallback for unknown public page routes
app.use((_req: Request, res: Response) => {
  res.status(404).type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Page Not Found — PocketShift</title>
  <link rel="icon" href="/favicon.ico" />
  <link rel="stylesheet" href="/shared/theme.css" />
</head>
<body class="landing-royal" style="min-height:100vh; display:grid; place-items:center; padding:24px;">
  <main style="max-width:520px; text-align:center; background:rgba(13,35,105,0.82); border:1px solid rgba(147,197,253,0.35); border-radius:20px; padding:36px 28px; color:#f8fafc;">
    <div style="font-size:0.85rem; font-weight:700; letter-spacing:0.12em; text-transform:uppercase; color:#67e8f9; margin-bottom:10px;">404 · Page Not Found</div>
    <h1 style="font-size:1.85rem; font-weight:800; margin:0 0 12px;">We couldn't find that PocketShift page.</h1>
    <p style="color:#dbeafe; margin:0 0 24px; line-height:1.55;">Use one of the portals below to get back to verified student shifts, merchant hiring, or PocketShift AI.</p>
    <div style="display:flex; flex-wrap:wrap; justify-content:center; gap:10px;">
      <a href="/" class="btn btn-primary">Home Page</a>
      <a href="/student/" class="btn btn-ghost" style="color:#fff; border-color:rgba(255,255,255,0.3);">Student Portal</a>
      <a href="/shopkeeper/" class="btn btn-ghost" style="color:#fff; border-color:rgba(255,255,255,0.3);">Merchant Console</a>
      <a href="/chat/" class="btn btn-ghost" style="color:#fff; border-color:rgba(255,255,255,0.3);">PocketShift AI</a>
    </div>
  </main>
</body>
</html>`);
});

// Safe global error handler (never leaks stack traces in production)
app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  console.error("PocketShift server error:", err.message);
  if (!res.headersSent) {
    res.status(500).json({
      detail: isProduction() ? "Internal server error." : err.message || "Internal server error.",
    });
  }
});

const PORT = getPublicPort();
const HOST = "0.0.0.0";

const httpServer = app.listen(PORT, HOST, () => {
  console.log(`PocketShift Node.js server listening on http://${HOST}:${PORT}`);
  runScheduledStudentAutoRenewals();
  setInterval(() => {
    runScheduledStudentAutoRenewals();
    void processWeeklyWhatsAppReminders().catch(() => {});
  }, 60 * 60 * 1000).unref();
});

function gracefulShutdown(signal: string): void {
  console.log(`Received ${signal}. Flushing store to disk and Cloud SQL before shutdown...`);
  saveStoreToDisk();
  void flushStoreToDb().finally(() => {
    httpServer.close(() => {
      process.exit(0);
    });
  });
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulShutdown("SIGINT"));
