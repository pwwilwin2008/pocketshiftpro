#!/usr/bin/env node
/**
 * Builds self-contained Capacitor iOS & Android web bundles (www/)
 * for both PocketShift Student and PocketShift Merchant mobile apps.
 *
 * Usage:
 *   node mobile_capacitor/sync_mobile_apps.mjs           (builds both)
 *   node mobile_capacitor/sync_mobile_apps.mjs student   (student only)
 *   node mobile_capacitor/sync_mobile_apps.mjs merchant  (merchant only)
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

function copyRecursive(src, dest) {
  if (!fs.existsSync(src)) return;
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      copyRecursive(path.join(src, entry), path.join(dest, entry));
    }
  } else {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
  }
}

function buildBundle(target) {
  const isStudent = target === "student";
  const isAdmin = target === "admin";
  const srcDir = path.join(
    ROOT,
    isAdmin ? "admin_app" : isStudent ? "student_app" : "shopkeeper_app"
  );
  const outDir = path.join(
    __dirname,
    isAdmin ? "admin_app" : isStudent ? "student_app" : "shopkeeper_app",
    "www"
  );

  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  // 1. Copy portal files (HTML, JS, CSS, manifest, sw)
  copyRecursive(srcDir, outDir);

  // 2. Copy shared theme, i18n, UI, FX, and mobile bridge
  //    Keep admin-only firebase bundle strictly inside the private Admin bundle, NEVER in Student/Merchant apps
  copyRecursive(path.join(ROOT, "shared"), path.join(outDir, "shared"));
  if (!isAdmin) {
    const adminFbBundle = path.join(outDir, "shared", "firebase-bundle.js");
    if (fs.existsSync(adminFbBundle)) fs.rmSync(adminFbBundle, { force: true });
  }

  // 3. Copy vendor libs (jsQR + D3) for student/merchant portals
  if (!isAdmin) {
    const vendorOut = path.join(outDir, "vendor");
    fs.mkdirSync(vendorOut, { recursive: true });
    const jsqrSrc = path.join(ROOT, "node_modules", "jsqr", "dist", "jsQR.js");
    const d3Src = path.join(ROOT, "node_modules", "d3", "dist", "d3.min.js");
    if (fs.existsSync(jsqrSrc)) fs.copyFileSync(jsqrSrc, path.join(vendorOut, "jsQR.js"));
    if (fs.existsSync(d3Src)) fs.copyFileSync(d3Src, path.join(vendorOut, "d3.min.js"));
  }

  // 4. Copy visual assets
  copyRecursive(path.join(ROOT, "src", "assets"), path.join(outDir, "assets"));

  // 5. Rewrite root-absolute asset URLs to relative paths for Capacitor iOS/Android WebView
  //    and mark native app mode so neither Student nor Merchant native app ever shows a landing page.
  const indexPath = path.join(outDir, "index.html");
  if (fs.existsSync(indexPath)) {
    let html = fs.readFileSync(indexPath, "utf8");
    html = html
      .replace("<head>", "<head>\n  <script>window.__PS_NATIVE_APP__ = true;</script>")
      .replaceAll('href="/shared/', 'href="./shared/')
      .replaceAll('src="/shared/', 'src="./shared/')
      .replaceAll('src="/vendor/', 'src="./vendor/')
      .replaceAll('href="/assets/', 'href="./assets/')
      .replaceAll('src="/assets/', 'src="./assets/')
      .replaceAll('href="/" class="brand-link"', 'href="#top" class="brand-link"');
    fs.writeFileSync(indexPath, html, "utf8");
  }

  console.log(`[PocketShift Mobile] Built ${target} iOS/Android bundle -> ${path.relative(ROOT, outDir)}`);
}

const arg = (process.argv[2] || "all").toLowerCase();
if (arg === "student") {
  buildBundle("student");
} else if (arg === "merchant" || arg === "shopkeeper") {
  buildBundle("merchant");
} else if (arg === "admin") {
  buildBundle("admin");
} else {
  buildBundle("student");
  buildBundle("merchant");
}
