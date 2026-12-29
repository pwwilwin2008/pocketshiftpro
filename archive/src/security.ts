import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { getDataDir } from "./config.ts";

function resolveServerSecret(): string {
  const envSecret = (process.env.SECRET_KEY || "").trim();
  if (envSecret && envSecret.length >= 24) return envSecret;
  // Derive deterministic local secret persisted only in data/.server_key (never hardcoded)
  const dataDir = getDataDir();
  const keyFile = path.join(dataDir, ".server_key");
  try {
    if (fs.existsSync(keyFile)) {
      const existing = fs.readFileSync(keyFile, "utf8").trim();
      if (existing.length >= 32) return existing;
    }
    fs.mkdirSync(dataDir, { recursive: true });
    const generated = crypto.randomBytes(48).toString("hex");
    fs.writeFileSync(keyFile, generated, { mode: 0o600, encoding: "utf8" });
    return generated;
  } catch {
    return crypto.randomBytes(48).toString("hex");
  }
}

export const SERVER_SIGNING_KEY = resolveServerSecret();
const AES_KEY = crypto.createHash("sha256").update(SERVER_SIGNING_KEY).digest();

export const DEFAULT_ADMIN_OWNER_EMAIL = "wilwin2008pw@gmail.com";

export function resolveConfiguredOwnerEmail(envValue: string | undefined): string {
  const clean = String(envValue || "").trim().toLowerCase();
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) {
    return clean;
  }
  return DEFAULT_ADMIN_OWNER_EMAIL;
}

export const ADMIN_OWNER_EMAIL = resolveConfiguredOwnerEmail(process.env.ADMIN_OWNER_EMAIL);

// --- PASSWORD HASHING (Per-User Random Salt + scrypt + Constant-Time Compare) ---
export function validatePasswordStrength(password: string): { valid: boolean; error?: string } {
  const pwd = String(password || "");
  if (pwd.length < 8) {
    return { valid: false, error: "Password must be at least 8 characters long." };
  }
  if (pwd.length > 128) {
    return { valid: false, error: "Password cannot exceed 128 characters." };
  }
  if (!/[A-Za-z]/.test(pwd) || !/\d/.test(pwd)) {
    return {
      valid: false,
      error: "Password must include at least one letter and one number.",
    };
  }
  return { valid: true };
}

export function hashPassword(plain: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(plain, salt, 64).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(plain: string, storedHash: string | null | undefined): boolean {
  if (!storedHash || !storedHash.startsWith("scrypt$")) return false;
  const parts = storedHash.split("$");
  if (parts.length !== 3) return false;
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derivedBuf = crypto.scryptSync(plain, salt, 64);
    const expectedBuf = Buffer.from(expectedHex, "hex");
    if (derivedBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  } catch {
    return false;
  }
}

// --- AES-256-GCM FIELD ENCRYPTION (For original KYC numbers at rest) ---
export function encryptSensitiveValue(plain: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", AES_KEY, iv);
  const enc = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `gcm$${iv.toString("hex")}$${tag.toString("hex")}$${enc.toString("hex")}`;
}

export function decryptSensitiveValue(cipherText: string | null | undefined): string | null {
  if (!cipherText || !cipherText.startsWith("gcm$")) return null;
  const parts = cipherText.split("$");
  if (parts.length !== 4) return null;
  try {
    const iv = Buffer.from(parts[1], "hex");
    const tag = Buffer.from(parts[2], "hex");
    const data = Buffer.from(parts[3], "hex");
    const decipher = crypto.createDecipheriv("aes-256-gcm", AES_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}

// --- SECURITY HEADERS & PROTOTYPE POLLUTION SANITIZER ---
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function sanitizeObjectInPlace(obj: unknown, depth = 0): void {
  if (!obj || typeof obj !== "object" || depth > 10) return;
  if (Array.isArray(obj)) {
    for (const item of obj) sanitizeObjectInPlace(item, depth + 1);
    return;
  }
  const rec = obj as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (FORBIDDEN_KEYS.has(key)) {
      delete rec[key];
    } else {
      sanitizeObjectInPlace(rec[key], depth + 1);
    }
  }
}

function buildContentSecurityPolicy(): string {
  const directives = [
    "default-src 'self'",
    "script-src 'self' https://accounts.google.com https://checkout.razorpay.com https://apis.google.com https://www.gstatic.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https://*.googleusercontent.com https://*.razorpay.com https://www.gstatic.com",
    "connect-src 'self' https://accounts.google.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://firebase.googleapis.com https://firebaseinstallations.googleapis.com https://api.razorpay.com https://lumberjack.razorpay.com https://translate.googleapis.com https://api.mymemory.translated.net",
    "frame-src 'self' https://accounts.google.com https://api.razorpay.com https://checkout.razorpay.com https://*.firebaseapp.com blob: data:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self' https://api.razorpay.com",
  ];
  if (process.env.NODE_ENV === "production") {
    directives.push("frame-ancestors 'self'");
    directives.push("upgrade-insecure-requests");
  }
  return directives.join("; ");
}

const CONTENT_SECURITY_POLICY = buildContentSecurityPolicy();

export function securityHeadersMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  if (process.env.NODE_ENV === "production") {
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(self), microphone=(self), geolocation=()");
  res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
  res.setHeader("Content-Security-Policy", CONTENT_SECURITY_POLICY);
  res.removeHeader("X-Powered-By");

  if (req.body && typeof req.body === "object") {
    sanitizeObjectInPlace(req.body);
  }
  next();
}

// --- SLIDING-WINDOW RATE LIMITER (Brute-Force & Abuse Shield) ---
export function createRateLimiter(options: {
  windowMs: number;
  max: number;
  label: string;
}) {
  const hits = new Map<string, number[]>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const ip =
      (req.headers["x-forwarded-for"] as string | undefined)?.split(",")[0]?.trim() ||
      req.socket.remoteAddress ||
      "local";
    const bucketKey = `${options.label}:${ip}`;
    const now = Date.now();
    const windowStart = now - options.windowMs;
    const recent = (hits.get(bucketKey) || []).filter((ts) => ts > windowStart);

    if (recent.length >= options.max) {
      const retrySec = Math.max(1, Math.ceil((recent[0] + options.windowMs - now) / 1000));
      res.setHeader("Retry-After", String(retrySec));
      res.status(429).json({
        detail: `Too many requests on ${options.label}. Please wait ${retrySec}s before trying again.`,
      });
      return;
    }

    recent.push(now);
    hits.set(bucketKey, recent);
    if (hits.size > 5000) {
      // Periodic prune to keep memory bounded
      for (const [k, list] of hits.entries()) {
        if (!list.length || list[list.length - 1] <= windowStart) {
          hits.delete(k);
        }
      }
    }
    next();
  };
}

// --- OWNER & AUTHORIZED TEAM ADMIN SESSION TOKENS + FIREBASE ID TOKEN VERIFICATION ---
export interface AdminAuthenticatedRequest extends Request {
  adminEmail?: string;
  adminRole?: "owner" | "team";
}

let teamEmailsResolver: () => string[] = () => [];

export function registerAdminTeamEmailsResolver(fn: () => string[]): void {
  teamEmailsResolver = fn;
}

export function getAuthorizedAdminEmails(): string[] {
  const extra = teamEmailsResolver()
    .map((e) => String(e || "").trim().toLowerCase())
    .filter(Boolean);
  return Array.from(new Set([ADMIN_OWNER_EMAIL, ...extra]));
}

export function resolveAdminRole(email: string): "owner" | "team" | null {
  const clean = String(email || "").trim().toLowerCase();
  if (!clean) return null;
  if (clean === ADMIN_OWNER_EMAIL) return "owner";
  if (getAuthorizedAdminEmails().includes(clean)) return "team";
  return null;
}

export function createAdminSessionToken(email: string, role: "owner" | "team" = "owner"): string {
  return jwt.sign(
    {
      sub: email.toLowerCase(),
      role,
      scope: "owner_admin_vault",
    },
    SERVER_SIGNING_KEY,
    {
      algorithm: "HS256",
      expiresIn: "8h",
    }
  );
}

export function requireAdminOwner(
  req: AdminAuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const authHeader = req.headers.authorization || "";
  if (!authHeader.startsWith("Bearer ")) {
    res.status(401).json({ detail: "Admin Panel authentication required." });
    return;
  }

  const token = authHeader.slice(7).trim();
  try {
    const decoded = jwt.verify(token, SERVER_SIGNING_KEY, { algorithms: ["HS256"] }) as {
      sub?: string;
      scope?: string;
    };
    const email = String(decoded.sub || "").toLowerCase();
    const adminRole = resolveAdminRole(email);
    if (decoded.scope !== "owner_admin_vault" || !adminRole) {
      res.status(403).json({ detail: "Forbidden: Private Admin Panel restricted to Owner & authorized Admin Team." });
      return;
    }
    req.adminEmail = email;
    req.adminRole = adminRole;
    next();
  } catch {
    res.status(401).json({ detail: "Invalid or expired Admin Panel session." });
  }
}

export function requirePrimaryOwner(
  req: AdminAuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  if (req.adminRole !== "owner") {
    res.status(403).json({ detail: "Only the Primary Owner can manage Admin Team access." });
    return;
  }
  next();
}

function loadFirebaseWebApiKey(): string | null {
  try {
    const cfgPath = path.resolve(__dirname, "..", "firebase-applet-config.json");
    if (!fs.existsSync(cfgPath)) return null;
    const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as { apiKey?: string };
    return parsed.apiKey ? String(parsed.apiKey).trim() : null;
  } catch {
    return null;
  }
}

export async function verifyFirebaseOwnerIdToken(idToken: string): Promise<{
  ok: boolean;
  email?: string;
  adminRole?: "owner" | "team";
  error?: string;
}> {
  const apiKey = loadFirebaseWebApiKey();
  if (!apiKey) {
    return { ok: false, error: "Firebase project configuration not available on server." };
  }
  try {
    const resp = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken }),
        signal: AbortSignal.timeout(10000),
      }
    );
    if (!resp.ok) {
      return { ok: false, error: "Firebase ID token verification failed." };
    }
    const data = (await resp.json()) as {
      users?: Array<{ email?: string; emailVerified?: boolean }>;
    };
    const fbUser = data.users?.[0];
    const email = String(fbUser?.email || "").trim().toLowerCase();
    if (!email || !fbUser?.emailVerified) {
      return { ok: false, error: "Verified Google account email is required." };
    }
    const adminRole = resolveAdminRole(email);
    if (!adminRole) {
      return {
        ok: false,
        error: "Access denied: This separate Admin Panel is restricted strictly to the Owner and authorized Admin Team.",
      };
    }
    return { ok: true, email, adminRole };
  } catch {
    return { ok: false, error: "Unable to verify Firebase Google token right now." };
  }
}
