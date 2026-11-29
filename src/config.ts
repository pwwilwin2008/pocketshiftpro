import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const PROJECT_ROOT = path.resolve(__dirname, "..");

/**
 * Resolves the persistent data directory for live hosting.
 * Uses process.env.DATA_DIR (e.g., /var/data on Render or /app/data in Docker)
 * when configured, otherwise defaults to <project_root>/data.
 */
export function getDataDir(): string {
  const envDir = (process.env.DATA_DIR || "").trim();
  if (envDir) {
    return path.resolve(envDir);
  }
  return path.resolve(PROJECT_ROOT, "data");
}

export function isProduction(): boolean {
  return (process.env.NODE_ENV || "").trim().toLowerCase() === "production";
}

export function getPublicPort(): number {
  const parsed = Number.parseInt(process.env.PORT || "3000", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 3000;
}

export function getAdminPort(): number {
  const parsed = Number.parseInt(process.env.ADMIN_PORT || "4000", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 4000;
}

/**
 * Normalizes a 10-digit Indian/mobile phone number for strict admin credential checks.
 * Returns a clean 10-digit string, or "" if invalid.
 */
export function normalizeAdminPhone(raw: string | null | undefined): string {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length === 10) return digits;
  if (digits.length === 12 && digits.startsWith("91")) return digits.slice(2);
  if (digits.length === 11 && digits.startsWith("0")) return digits.slice(1);
  return "";
}

/**
 * Strict CORS allowlist for live production hosting and Capacitor iOS/Android apps.
 * Add custom live domains via ALLOWED_ORIGINS="https://yourdomain.com,https://admin.yourdomain.com".
 */
export function isOriginAllowed(
  origin: string | undefined,
  extraAllowedCsv: string = process.env.ALLOWED_ORIGINS || ""
): boolean {
  if (!origin) return true;
  const clean = origin.trim();
  if (!clean) return true;

  if (
    /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(clean) ||
    clean === "capacitor://localhost" ||
    clean === "ionic://localhost" ||
    clean.startsWith("capacitor://") ||
    clean.startsWith("ionic://")
  ) {
    return true;
  }

  let hostname = "";
  try {
    const parsed = new URL(clean);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return false;
    }
    hostname = parsed.hostname.toLowerCase();
  } catch {
    return false;
  }

  const trustedHostSuffixes = [
    ".run.app",
    ".googleusercontent.com",
    ".web.app",
    ".firebaseapp.com",
    ".onrender.com",
    ".up.railway.app",
  ];
  if (trustedHostSuffixes.some((suffix) => hostname.endsWith(suffix))) {
    return true;
  }

  const customOrigins = extraAllowedCsv
    .split(",")
    .map((item) => item.trim().toLowerCase().replace(/\/+$/, ""))
    .filter(Boolean);
  if (customOrigins.includes(clean.toLowerCase().replace(/\/+$/, ""))) {
    return true;
  }

  return false;
}
