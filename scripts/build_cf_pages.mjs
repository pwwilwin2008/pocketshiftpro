/**
 * Pure Node.js static bundle builder for Cloudflare Pages (`cf_pages_dist/`).
 * Copies all PocketShift Pro static portals and writes strict security `_headers`.
 * Dynamic endpoints (/api/*, /webhook/*, /legal/*, /.well-known/*, /robots.txt, /sitemap.xml)
 * are proxied to Vercel by Cloudflare Pages Functions in `/functions`.
 */

import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const OUT_DIR = path.join(ROOT, "cf_pages_dist");

function ensureCleanDir(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
}

function copyDir(src, dest, { skip = [] } = {}) {
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (skip.includes(entry.name)) continue;
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDir(srcPath, destPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function copyFileIfExists(src, dest) {
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
}

ensureCleanDir(OUT_DIR);

// Root landing page (skip `legal` so /legal/* proxies dynamically to Vercel)
copyDir(path.join(ROOT, "web_landing"), OUT_DIR, { skip: ["legal"] });

// Portal apps
copyDir(path.join(ROOT, "student_app"), path.join(OUT_DIR, "student"));
copyDir(path.join(ROOT, "shopkeeper_app"), path.join(OUT_DIR, "shopkeeper"));
copyDir(path.join(ROOT, "admin_app"), path.join(OUT_DIR, "admin-vault"));
copyDir(path.join(ROOT, "chat_app"), path.join(OUT_DIR, "chat"));
copyDir(path.join(ROOT, "chat_app"), path.join(OUT_DIR, "ai"));

// Shared assets & scripts
copyDir(path.join(ROOT, "shared"), path.join(OUT_DIR, "shared"));
copyDir(
  fs.existsSync(path.join(ROOT, "assets")) ? path.join(ROOT, "assets") : path.join(ROOT, "src", "assets"),
  path.join(OUT_DIR, "assets"),
);
copyFileIfExists(path.join(ROOT, "favicon.ico"), path.join(OUT_DIR, "favicon.ico"));

// Optional vendored frontend libraries served at /vendor/*
copyFileIfExists(
  path.join(ROOT, "shared", "vendor", "jsQR.js"),
  path.join(OUT_DIR, "vendor", "jsQR.js"),
);
copyFileIfExists(
  path.join(ROOT, "node_modules", "jsqr", "dist", "jsQR.js"),
  path.join(OUT_DIR, "vendor", "jsQR.js"),
);
copyFileIfExists(
  path.join(ROOT, "shared", "vendor", "d3.min.js"),
  path.join(OUT_DIR, "vendor", "d3.min.js"),
);
copyFileIfExists(
  path.join(ROOT, "node_modules", "d3", "dist", "d3.min.js"),
  path.join(OUT_DIR, "vendor", "d3.min.js"),
);

// Install landing aliases (copy root index.html so /student/install & /shopkeeper/install resolve cleanly)
copyFileIfExists(path.join(ROOT, "web_landing", "index.html"), path.join(OUT_DIR, "student", "install", "index.html"));
copyFileIfExists(path.join(ROOT, "web_landing", "index.html"), path.join(OUT_DIR, "shopkeeper", "install", "index.html"));

// Strict security headers matching backend/main.py
const csp = [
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
  "frame-ancestors 'self'",
  "upgrade-insecure-requests",
].join("; ");

const headersTxt = `/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(self), microphone=(), geolocation=()
  Cross-Origin-Opener-Policy: same-origin-allow-popups
  Cross-Origin-Resource-Policy: same-origin
  X-Permitted-Cross-Domain-Policies: none
  Content-Security-Policy: ${csp}

/admin-vault/*
  X-Robots-Tag: noindex, nofollow, noarchive
  Cache-Control: no-store

/*.html
  Cache-Control: no-cache, no-store, must-revalidate

/sw.js
  Cache-Control: no-cache, no-store, must-revalidate
  Service-Worker-Allowed: /

/student/sw.js
  Cache-Control: no-cache, no-store, must-revalidate
  Service-Worker-Allowed: /student/

/shopkeeper/sw.js
  Cache-Control: no-cache, no-store, must-revalidate
  Service-Worker-Allowed: /shopkeeper/

/admin-vault/sw.js
  Cache-Control: no-cache, no-store, must-revalidate
  Service-Worker-Allowed: /admin-vault/

/manifest.json
  Cache-Control: no-cache, no-store, must-revalidate

/student/manifest.json
  Cache-Control: no-cache, no-store, must-revalidate

/shopkeeper/manifest.json
  Cache-Control: no-cache, no-store, must-revalidate

/admin-vault/manifest.json
  Cache-Control: no-cache, no-store, must-revalidate
`;

fs.writeFileSync(path.join(OUT_DIR, "_headers"), headersTxt, "utf-8");
console.log("Built Cloudflare Pages bundle at cf_pages_dist/");
