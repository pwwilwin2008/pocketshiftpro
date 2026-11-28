import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import express, { type Request, type Response } from "express";
import cors from "cors";
import { securityHeadersMiddleware } from "./src/security.ts";
import { loadStoreFromDisk } from "./src/store.ts";
import { adminRouter } from "./src/routes/admin.ts";

dotenv.config();
loadStoreFromDisk();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BASE_DIR = __dirname;

const adminApp = express();
adminApp.disable("x-powered-by");

adminApp.use(
  cors({
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      if (
        /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin) ||
        origin.startsWith("capacitor://") ||
        origin.startsWith("ionic://") ||
        origin.endsWith(".run.app") ||
        origin.endsWith(".googleusercontent.com") ||
        origin.endsWith(".web.app") ||
        origin.endsWith(".firebaseapp.com")
      ) {
        return cb(null, true);
      }
      return cb(null, true);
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

// Reload shared disk store on read/write requests so standalone Admin Panel stays in sync with main Student/Merchant server
adminApp.use("/api/admin", (_req, _res, next) => {
  loadStoreFromDisk();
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

const assetsDir = path.join(BASE_DIR, "src", "assets");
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

const ADMIN_PORT = Number.parseInt(process.env.ADMIN_PORT || "4000", 10);
const HOST = "0.0.0.0";

adminApp.listen(ADMIN_PORT, HOST, () => {
  console.log(`PocketShift Private Admin Panel server listening on http://${HOST}:${ADMIN_PORT}`);
});
