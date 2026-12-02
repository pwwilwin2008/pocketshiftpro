/* PocketShift — Direct One-Tap PWA Install Helper (Zero Redirect from Landing Page) */
(function () {
  let deferredPrompt = window.__psDeferredInstallPrompt || null;
  let isInstalled = false;

  function checkStandalone() {
    return (
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
      window.navigator.standalone === true
    );
  }

  function detectPlatform() {
    const ua = (navigator.userAgent || "").toLowerCase();
    if (/iphone|ipad|ipod/.test(ua)) return "ios";
    if (/android/.test(ua)) return "android";
    return "desktop";
  }

  function isEmbeddedIframe() {
    try {
      return window.self !== window.top;
    } catch {
      return true;
    }
  }

  isInstalled = checkStandalone();

  function updateInstallButtonsState() {
    document.querySelectorAll("[data-pwa-install-btn]").forEach((btn) => {
      if (isInstalled) {
        if (btn.dataset.pwaKeepVisible === "true") {
          btn.textContent = "Installed on Home Screen ✓";
          btn.disabled = true;
          btn.classList.remove("hidden");
        } else {
          btn.classList.add("hidden");
        }
        return;
      }

      btn.classList.remove("hidden");
      btn.disabled = false;
      if (deferredPrompt && btn.dataset.pwaReadyLabel) {
        btn.textContent = btn.dataset.pwaReadyLabel;
      }
    });

    const statusBadge = document.getElementById("pwaDirectInstallStatus");
    if (statusBadge) {
      if (isInstalled) {
        statusBadge.textContent = "PocketShift is installed on your home screen.";
      } else if (deferredPrompt) {
        statusBadge.textContent = "One-tap direct install ready — tap Install App to add to your home screen now.";
      } else if (detectPlatform() === "ios") {
        statusBadge.textContent = "iPhone / iPad: Tap Install App for 2-tap Safari Home Screen setup.";
      }
    }
  }

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredPrompt = e;
    window.__psDeferredInstallPrompt = e;
    updateInstallButtonsState();
  });

  window.addEventListener("appinstalled", () => {
    isInstalled = true;
    deferredPrompt = null;
    window.__psDeferredInstallPrompt = null;
    updateInstallButtonsState();
    if (typeof window.psToast === "function") {
      window.psToast("PocketShift installed to your Home Screen!", "success");
    }
  });

  // Register Service Worker for the landing page (/) and portal scopes
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      const path = window.location.pathname || "/";
      if (path.startsWith("/student")) {
        navigator.serviceWorker.register("/student/sw.js", { scope: "/student/" }).catch(() => {});
      } else if (path.startsWith("/shopkeeper")) {
        navigator.serviceWorker.register("/shopkeeper/sw.js", { scope: "/shopkeeper/" }).catch(() => {});
      } else {
        navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {});
      }
    });
  }

  // Non-intrusive offline connectivity indicator
  function ensureOfflineBanner() {
    let banner = document.getElementById("psOfflineBanner");
    if (!banner) {
      banner = document.createElement("div");
      banner.id = "psOfflineBanner";
      banner.setAttribute("role", "status");
      banner.style.cssText =
        "position:fixed;bottom:16px;left:16px;z-index:9998;display:none;align-items:center;gap:8px;padding:8px 14px;border-radius:10px;background:#d97706;color:#ffffff;font-size:0.8rem;font-weight:700;box-shadow:0 8px 24px rgba(0,0,0,0.35);";
      banner.innerHTML =
        '<span style="width:8px;height:8px;border-radius:999px;background:#fff;display:inline-block;"></span><span>Offline Mode — Cached app ready</span>';
      document.body.appendChild(banner);
    }
    banner.style.display = navigator.onLine ? "none" : "flex";
  }

  window.addEventListener("online", ensureOfflineBanner);
  window.addEventListener("offline", ensureOfflineBanner);

  function ensureInstallModal() {
    let modal = document.getElementById("psPwaInstallModal");
    if (modal) return modal;

    modal = document.createElement("div");
    modal.id = "psPwaInstallModal";
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    modal.setAttribute("aria-labelledby", "psPwaModalTitle");
    modal.style.cssText =
      "position:fixed;inset:0;z-index:9999;background:rgba(2,6,23,0.78);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;padding:16px;";
    modal.innerHTML = `
      <div style="width:100%;max-width:440px;background:#0f172a;border:1px solid rgba(148,163,184,0.35);border-radius:16px;padding:22px;color:#f8fafc;box-shadow:0 24px 64px rgba(0,0,0,0.55);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px;">
          <h3 id="psPwaModalTitle" style="margin:0;font-size:1.15rem;font-weight:800;color:#ffffff;">Add PocketShift to Home Screen</h3>
          <button id="psPwaModalClose" type="button" aria-label="Close install instructions" style="background:rgba(148,163,184,0.16);border:1px solid rgba(148,163,184,0.3);color:#f8fafc;border-radius:8px;padding:4px 10px;cursor:pointer;">✕</button>
        </div>
        <div id="psPwaModalBody" style="font-size:0.9rem;line-height:1.58;color:#cbd5e1;"></div>
        <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:16px;">
          <button id="psPwaModalDone" type="button" class="btn btn-primary btn-sm">Got It</button>
        </div>
      </div>
    `;
    document.body.appendChild(modal);

    const close = () => {
      modal.style.display = "none";
    };
    modal.querySelector("#psPwaModalClose").addEventListener("click", close);
    modal.querySelector("#psPwaModalDone").addEventListener("click", close);
    modal.addEventListener("click", (ev) => {
      if (ev.target === modal) close();
    });
    return modal;
  }

  // Zero-redirect in-place guide (used ONLY when browser cannot open native one-tap dialog, e.g., iOS Safari or iframe)
  function showInstallGuide(role, targetPlatform) {
    const appTitle =
      role === "merchant" || role === "shopkeeper"
        ? "PocketShift Merchant App"
        : role === "student"
          ? "PocketShift Student App"
          : "PocketShift App";
    const plat = targetPlatform || detectPlatform();
    const inFrame = isEmbeddedIframe();

    const modal = ensureInstallModal();
    const titleEl = modal.querySelector("#psPwaModalTitle");
    const bodyEl = modal.querySelector("#psPwaModalBody");
    titleEl.textContent = `Install ${appTitle}`;

    if (plat === "ios") {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">Add <strong>${appTitle}</strong> straight to your iPhone or iPad Home Screen right from this page:</p>
        <ol style="margin:0;padding-left:20px;display:flex;flex-direction:column;gap:8px;">
          <li>Tap the <strong>Share</strong> button <span style="display:inline-block;padding:1px 6px;border-radius:5px;background:rgba(255,255,255,0.12);">⬆</span> at the bottom of Safari.</li>
          <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
          <li>Tap <strong>Add</strong> — PocketShift appears right on your Home Screen like a native app.</li>
        </ol>
      `;
    } else if (inFrame) {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">You are currently viewing inside an embedded preview frame, where browsers pause the one-tap install popup.</p>
        <p style="margin:0;">Open this website directly in <strong>Google Chrome</strong> (Android/Desktop) or <strong>Safari</strong> (iPhone), then tap <strong>Install App</strong> on this page to add PocketShift straight to your Home Screen.</p>
      `;
    } else {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">Install <strong>${appTitle}</strong> directly to your Home Screen from this page (no Play Store needed):</p>
        <ol style="margin:0;padding-left:20px;display:flex;flex-direction:column;gap:8px;">
          <li>Tap your browser menu <strong>⋮</strong> (top right of Chrome / Edge) or the <strong>Install icon</strong> in the address bar.</li>
          <li>Tap <strong>Install app</strong> or <strong>Add to Home screen</strong>.</li>
          <li>Tap <strong>Install</strong> — PocketShift installs straight onto your phone Home Screen.</li>
        </ol>
      `;
    }

    modal.style.display = "flex";
  }

  async function triggerInstall(role, preferredPlatform) {
    if (isInstalled) {
      if (typeof window.psToast === "function") {
        window.psToast("PocketShift is already installed on your Home Screen.", "success");
      }
      return true;
    }

    // Check global early-captured prompt in case beforeinstallprompt fired before this script loaded
    if (!deferredPrompt && window.__psDeferredInstallPrompt) {
      deferredPrompt = window.__psDeferredInstallPrompt;
    }

    // DIRECT ONE-TAP INSTALL RIGHT ON THE CURRENT PAGE (Landing Page, Student, or Merchant) — ZERO REDIRECT
    if (deferredPrompt && preferredPlatform !== "ios") {
      try {
        const promptEvent = deferredPrompt;
        await promptEvent.prompt();
        const choice = await promptEvent.userChoice;
        if (choice && choice.outcome === "accepted") {
          isInstalled = true;
          deferredPrompt = null;
          window.__psDeferredInstallPrompt = null;
          updateInstallButtonsState();
          if (typeof window.psToast === "function") {
            window.psToast("Installing PocketShift to your Home Screen...", "success");
          }
          return true;
        }
        // User dismissed native dialog — clear consumed prompt
        deferredPrompt = null;
        window.__psDeferredInstallPrompt = null;
        return false;
      } catch {
        // Fall through to in-place guide below (still zero redirect)
      }
    }

    showInstallGuide(role || "app", preferredPlatform);
    return false;
  }

  function wireInstallButtons() {
    ensureOfflineBanner();
    updateInstallButtonsState();

    document.querySelectorAll("[data-pwa-install-btn]").forEach((btn) => {
      if (btn.dataset.pwaWired === "true") return;
      btn.dataset.pwaWired = "true";

      btn.addEventListener("click", (e) => {
        e.preventDefault();
        const role = btn.getAttribute("data-pwa-role") || "app";
        const platform = btn.getAttribute("data-pwa-platform") || "";
        triggerInstall(role, platform);
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wireInstallButtons);
  } else {
    wireInstallButtons();
  }

  window.psPwa = {
    triggerInstall,
    showInstallGuide,
    isInstalled: () => isInstalled,
    canPromptDirectly: () => Boolean(deferredPrompt || window.__psDeferredInstallPrompt),
  };
})();
