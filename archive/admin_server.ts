import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import { getAdminPort, isOriginAllowed, isProduction } from "./src/config.ts";
import { securityHeadersMiddleware } from "./src/security.ts";
import {
  ensureStoreHydratedFromDb,
  flushStoreToDb,
  loadStoreFromDisk,
  saveStoreToDisk,
} from "./src/store.ts";
import { adminRouter } from "./src/routes/admin.ts";

dotenv.config();
loadStoreFromDisk();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BASE_DIR = path.resolve(__dirname, "..");

const adminApp = express();
adminApp.disable("x-powered-by");
adminApp.set("trust proxy", 1);

adminApp.use(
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
adminApp.use(express.json({ limit: "256kb" }));
adminApp.use(securityHeadersMiddleware);

// Enforce non-indexable, non-cacheable headers across the entire standalone Admin Panel
adminApp.use((_req, res, next) => {
  res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
  res.setHeader("Cache-Control", "no-store");
  next();
});

// Reload shared disk & Cloud SQL store on requests so standalone Admin Panel stays in sync with Student/Merchant server
adminApp.use("/api/admin", async (_req, _res, next) => {
  await ensureStoreHydratedFromDb({ forceCheckNewer: true });
  next();
});

adminApp.use("/api/admin", adminRouter);

adminApp.get("/api/health", (_req: Request, res: Response) => {
  res.json({
    status: "ok",
    service: "pocketshift-admin-standalone",
    firebase_configured: fs.existsSync(path.join(BASE_DIR, "firebase-applet-config.json")),
  });
});

adminApp.get("/robots.txt", (_req: Request, res: Response) => {
  res.type("text/plain").send("User-agent: *\nDisallow: /\n");
});

const faviconFile = path.join(BASE_DIR, "favicon.ico");
adminApp.get("/favicon.ico", (_req: Request, res: Response) => {
  if (fs.existsSync(faviconFile)) {
    res.setHeader("Content-Type", "image/jpeg");
    res.sendFile(faviconFile);
  } else {
    res.status(404).end();
  }
});

const assetsDir = path.join(BASE_DIR, "assets");
const sharedDir = path.join(BASE_DIR, "shared");
const adminDir = path.join(BASE_DIR, "admin_app");

if (fs.existsSync(assetsDir)) {
  adminApp.use("/assets", express.static(assetsDir));
}
if (fs.existsSync(sharedDir)) {
  adminApp.use("/shared", express.static(sharedDir));
}
if (fs.existsSync(adminDir)) {
  adminApp.use("/", express.static(adminDir, { index: "index.html" }));
}

adminApp.use("/api", (_req: Request, res: Response) => {
  res.status(404).json({ detail: "Admin API endpoint not found." });
});

adminApp.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  console.error("PocketShift Admin server error:", err.message);
  if (!res.headersSent) {
    res.status(500).json({
      detail: isProduction() ? "Internal server error." : err.message || "Internal server error.",
    });
  }
});

const ADMIN_PORT = getAdminPort();
const HOST = "0.0.0.0";

const adminHttpServer = adminApp.listen(ADMIN_PORT, HOST, () => {
  console.log(`PocketShift Private Admin Panel server listening on http://${HOST}:${ADMIN_PORT}`);
});

function gracefulAdminShutdown(signal: string): void {
  console.log(`Admin server received ${signal}. Flushing store and shutting down...`);
  saveStoreToDisk();
  void flushStoreToDb().finally(() => {
    adminHttpServer.close(() => process.exit(0));
  });
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on("SIGTERM", () => gracefulAdminShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulAdminShutdown("SIGINT"));
