/* PocketShift — Independent Dual-App PWA Install Helper (Install BOTH Student & Merchant Side-by-Side) */
(function () {
  let deferredPrompt = window.__psDeferredInstallPrompt || null;
  let isStandalone = false;

  function detectStandaloneMode() {
    const params = new URLSearchParams(window.location.search || "");
    const displayStandalone =
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
      window.navigator.standalone === true;
    const isNativeCap = Boolean(
      window.__PS_NATIVE_APP__ ||
        (window.Capacitor && typeof window.Capacitor.isNativePlatform === "function" && window.Capacitor.isNativePlatform())
    );
    return displayStandalone || isNativeCap || params.get("source") === "pwa";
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

  function getActiveManifestRole() {
    const path = window.location.pathname || "/";
    if (path.startsWith("/shopkeeper")) return "merchant";
    if (path.startsWith("/student")) return "student";
    if (window.__psLandingManifestRole === "merchant") return "merchant";
    if (window.__psLandingManifestRole === "student") return "student";
    return "none";
  }

  function isInstallLandingPath() {
    const path = (window.location.pathname || "/").replace(/\/+$/, "");
    return path === "/student/install" || path === "/shopkeeper/install";
  }

  function getAppMeta(role) {
    const isMerchant = role === "merchant" || role === "shopkeeper";
    return {
      role: isMerchant ? "merchant" : "student",
      name: isMerchant ? "PocketShift Merchant" : "PocketShift Student",
      shortName: isMerchant ? "PS Merchant" : "PS Student",
      subtitle: isMerchant
        ? "Year 1 Free · Independent Merchant App"
        : "₹100/Month · Independent Student App",
      installUrl: isMerchant ? "/shopkeeper/install" : "/student/install",
      startUrl: isMerchant ? "/shopkeeper/?source=pwa" : "/student/?source=pwa",
      manifestUrl: isMerchant ? "/shopkeeper/manifest.json?v=8" : "/student/manifest.json?v=8",
      otherRole: isMerchant ? "student" : "merchant",
      otherName: isMerchant ? "PocketShift Student" : "PocketShift Merchant",
      otherInstallUrl: isMerchant ? "/student/install" : "/shopkeeper/install",
    };
  }

  isStandalone = detectStandaloneMode();

  // Inside installed Student or Merchant apps, NEVER navigate back to the website landing page (/)
  function lockInstalledAppNavigation() {
    if (!isStandalone) return;
    document.documentElement.classList.add("ps-installed-app");
    if (document.body) document.body.classList.add("ps-installed-app");

    const path = window.location.pathname || "/";
    if (path.startsWith("/student") || path.startsWith("/shopkeeper")) {
      document.querySelectorAll('a.brand-link[href="/"], a[data-landing-only="true"]').forEach((link) => {
        if (link.dataset.psLocked === "true") return;
        link.dataset.psLocked = "true";
        link.setAttribute("href", path.startsWith("/shopkeeper") ? "/shopkeeper/?source=pwa" : "/student/?source=pwa");
        link.addEventListener("click", (ev) => {
          ev.preventDefault();
          window.scrollTo({ top: 0, behavior: "smooth" });
        });
      });
    }
  }

  function updateInstallButtonsState() {
    const activeRole = getActiveManifestRole();
    document.querySelectorAll("[data-pwa-install-btn]").forEach((btn) => {
      const btnRole = (btn.getAttribute("data-pwa-role") || activeRole).toLowerCase();
      const meta = getAppMeta(btnRole);

      if (isStandalone) {
        if (btn.dataset.pwaKeepVisible === "true") {
          btn.textContent = "Installed ✓";
          btn.disabled = true;
          btn.classList.remove("hidden");
        } else {
          btn.classList.add("hidden");
        }
        return;
      }

      btn.classList.remove("hidden");
      btn.disabled = false;
      if (deferredPrompt && btnRole === activeRole && btn.dataset.pwaReadyLabel) {
        btn.textContent = btn.dataset.pwaReadyLabel;
      } else if (btn.dataset.pwaDefaultLabel) {
        btn.textContent = btn.dataset.pwaDefaultLabel;
      } else if (!btn.textContent.trim()) {
        btn.textContent = `Install ${meta.name}`;
      }
    });
  }

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredPrompt = e;
    window.__psDeferredInstallPrompt = e;
    updateInstallButtonsState();

    // If the install modal is already open on /student/install or /shopkeeper/install, upgrade it immediately to 1-tap button
    const modal = document.getElementById("psPwaInstallModal");
    if (modal && modal.style.display === "flex") {
      const activeRole = getActiveManifestRole();
      if (activeRole === "student" || activeRole === "merchant") {
        showInstallGuide(activeRole, "", true);
      }
    }
  });

  window.addEventListener("appinstalled", () => {
    const activeRole = getActiveManifestRole();
    const activeMeta = getAppMeta(activeRole);
    deferredPrompt = null;
    window.__psDeferredInstallPrompt = null;
    updateInstallButtonsState();
    if (typeof window.psToast === "function") {
      window.psToast(`${activeMeta.name} installed! You can also install ${activeMeta.otherName} separately.`, "success");
    }
  });

  // Register STRICTLY SEPARATE Service Workers per app scope so Student (/student/) and Merchant (/shopkeeper/) NEVER conflict!
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      const path = window.location.pathname || "/";
      if (path.startsWith("/student")) {
        navigator.serviceWorker
          .register("/student/sw.js", { scope: "/student/" })
          .then((reg) => reg.update().catch(() => {}))
          .catch(() => {});
      } else if (path.startsWith("/shopkeeper")) {
        navigator.serviceWorker
          .register("/shopkeeper/sw.js", { scope: "/shopkeeper/" })
          .then((reg) => reg.update().catch(() => {}))
          .catch(() => {});
      } else {
        // On landing root (/), unregister any legacy root "/" SW so it cannot shadow /student/ or /shopkeeper/ scopes
        navigator.serviceWorker
          .getRegistrations()
          .then((regs) => {
            const rootScope = window.location.origin + "/";
            regs.forEach((reg) => {
              if (reg.scope === rootScope) {
                reg.unregister().catch(() => {});
              }
            });
          })
          .catch(() => {});
      }
    });
  }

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
      "position:fixed;inset:0;z-index:9999;background:rgba(2,6,23,0.82);backdrop-filter:blur(6px);display:none;align-items:center;justify-content:center;padding:16px;";
    modal.innerHTML = `
      <div style="width:100%;max-width:450px;background:#0f172a;border:1px solid rgba(56,189,248,0.35);border-radius:18px;padding:22px;color:#f8fafc;box-shadow:0 24px 64px rgba(0,0,0,0.62);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:14px;">
          <div style="display:flex;align-items:center;gap:12px;">
            <img src="/shared/icons/pocketshift-logo.png?v=6" alt="PocketShift Logo" style="width:48px;height:48px;border-radius:12px;border:1px solid rgba(56,189,248,0.35);flex-shrink:0;" />
            <div>
              <h3 id="psPwaModalTitle" style="margin:0;font-size:1.12rem;font-weight:800;color:#ffffff;">Install PocketShift</h3>
              <div id="psPwaModalSub" style="font-size:0.78rem;color:#38bdf8;font-weight:600;margin-top:2px;">Independent Home Screen App</div>
            </div>
          </div>
          <button id="psPwaModalClose" type="button" aria-label="Close install dialog" style="background:rgba(148,163,184,0.14);border:1px solid rgba(148,163,184,0.3);color:#f8fafc;border-radius:8px;padding:4px 10px;cursor:pointer;">✕</button>
        </div>
        <div id="psPwaModalBody" style="font-size:0.89rem;line-height:1.58;color:#cbd5e1;"></div>
        <div id="psPwaModalActions" style="display:flex;justify-content:flex-end;gap:10px;margin-top:16px;flex-wrap:wrap;">
          <button id="psPwaModalPromptBtn" type="button" class="btn btn-primary btn-sm hidden">Install Now</button>
          <button id="psPwaModalDone" type="button" class="btn btn-ghost btn-sm">Close</button>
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

  function showInstallGuide(role, targetPlatform, readyForDirectTap) {
    const meta = getAppMeta(role || getActiveManifestRole());
    const plat = targetPlatform || detectPlatform();
    const inFrame = isEmbeddedIframe();

    const modal = ensureInstallModal();
    const titleEl = modal.querySelector("#psPwaModalTitle");
    const subEl = modal.querySelector("#psPwaModalSub");
    const bodyEl = modal.querySelector("#psPwaModalBody");
    const promptBtn = modal.querySelector("#psPwaModalPromptBtn");

    titleEl.textContent = `Install ${meta.name}`;
    subEl.textContent = meta.subtitle;

    const hasPrompt = Boolean(deferredPrompt || window.__psDeferredInstallPrompt);
    if (readyForDirectTap && hasPrompt && plat !== "ios") {
      promptBtn.textContent = `Install ${meta.name} Now`;
      promptBtn.classList.remove("hidden");
      promptBtn.onclick = () => {
        modal.style.display = "none";
        triggerInstall(meta.role, "");
      };
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;"><strong>${meta.name}</strong> is ready to install straight to your Home Screen as its own separate app.</p>
        <p style="margin:0;color:#94a3b8;font-size:0.83rem;">You can install both <strong>PocketShift Student</strong> and <strong>PocketShift Merchant</strong> side-by-side on the same phone — each opens straight into its own portal with no landing page inside.</p>
      `;
      modal.style.display = "flex";
      return;
    }

    promptBtn.classList.add("hidden");
    promptBtn.onclick = null;

    if (plat === "ios") {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">Add <strong>${meta.name}</strong> directly to your iPhone or iPad Home Screen right here:</p>
        <ol style="margin:0;padding-left:20px;display:flex;flex-direction:column;gap:8px;">
          <li>Tap the <strong>Share</strong> icon <span style="display:inline-block;padding:1px 6px;border-radius:5px;background:rgba(255,255,255,0.12);">⬆</span> at the bottom of Safari.</li>
          <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
          <li>Tap <strong>Add</strong> — <strong>${meta.name}</strong> installs as its own separate icon and opens straight into ${meta.role === "merchant" ? "Merchant Console" : "Student Portal"}.</li>
        </ol>
      `;
    } else if (inFrame) {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">You are viewing inside an embedded preview frame where browsers pause the one-tap install popup.</p>
        <p style="margin:0;">Open this website directly in <strong>Google Chrome</strong> (Android/Desktop) or <strong>Safari</strong> (iPhone), then tap <strong>Install ${meta.name}</strong> to install it straight to your Home Screen.</p>
      `;
    } else {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">Install <strong>${meta.name}</strong> as an independent app straight to your Home Screen:</p>
        <ol style="margin:0 0 10px;padding-left:20px;display:flex;flex-direction:column;gap:8px;">
          <li>Tap your browser menu <strong>⋮</strong> (top right of Chrome / Edge) or the <strong>Install icon</strong> in the address bar.</li>
          <li>Tap <strong>Install app</strong> or <strong>Add to Home screen</strong>.</li>
          <li>Tap <strong>Install</strong> — <strong>${meta.name}</strong> installs separately alongside ${meta.otherName}.</li>
        </ol>
        <p style="margin:0;padding:8px 10px;border-radius:8px;background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.25);font-size:0.8rem;color:#bae6fd;">
          <strong>Installing both Student &amp; Merchant?</strong> If you previously installed an older PocketShift app and Chrome shows "Open" instead of "Install", uninstall that old icon once and install both fresh — they now use separate scopes and install side-by-side.
        </p>
      `;
    }

    modal.style.display = "flex";
  }

  async function waitForDeferredPrompt(timeoutMs) {
    const deadline = Date.now() + (timeoutMs || 600);
    while (Date.now() < deadline) {
      if (deferredPrompt || window.__psDeferredInstallPrompt) {
        deferredPrompt = deferredPrompt || window.__psDeferredInstallPrompt;
        return deferredPrompt;
      }
      await new Promise((r) => setTimeout(r, 80));
    }
    return deferredPrompt || window.__psDeferredInstallPrompt || null;
  }

  async function triggerInstall(role, preferredPlatform) {
    const targetRole = role === "merchant" || role === "shopkeeper" ? "merchant" : "student";
    const meta = getAppMeta(targetRole);
    const activeRole = getActiveManifestRole();

    if (isStandalone) {
      if (typeof window.psToast === "function") {
        window.psToast(`${meta.name} is already running as an installed app.`, "success");
      }
      return true;
    }

    // Because Student (/student/) and Merchant (/shopkeeper/) have STRICTLY SEPARATE non-overlapping scopes,
    // route cleanly to that app's dedicated landing-style install URL (/student/install or /shopkeeper/install) — NEVER to registration!
    if (targetRole !== activeRole) {
      window.location.assign(meta.installUrl);
      return false;
    }

    const promptEvent = await waitForDeferredPrompt(550);

    // Direct 1-tap native browser install dialog inside this app's independent scope!
    if (promptEvent && preferredPlatform !== "ios") {
      try {
        await promptEvent.prompt();
        const choice = await promptEvent.userChoice;
        deferredPrompt = null;
        window.__psDeferredInstallPrompt = null;
        if (choice && choice.outcome === "accepted") {
          updateInstallButtonsState();
          if (typeof window.psToast === "function") {
            window.psToast(`Installing ${meta.name} to your Home Screen...`, "success");
          }
          return true;
        }
        return false;
      } catch {
        // Fall through to branded in-place install modal
      }
    }

    showInstallGuide(targetRole, preferredPlatform, false);
    return false;
  }

  function wireInstallButtons() {
    lockInstalledAppNavigation();
    ensureOfflineBanner();
    updateInstallButtonsState();

    document.querySelectorAll("[data-pwa-install-btn]").forEach((btn) => {
      if (btn.dataset.pwaWired === "true") return;
      btn.dataset.pwaWired = "true";

      btn.addEventListener("click", (e) => {
        e.preventDefault();
        const role = btn.getAttribute("data-pwa-role") || getActiveManifestRole();
        const platform = btn.getAttribute("data-pwa-platform") || "";
        triggerInstall(role, platform);
      });
    });

    // When landing on /student/install or /shopkeeper/install, auto-open the clean 1-tap install sheet over the landing page
    if (isInstallLandingPath() && !isStandalone) {
      const role = getActiveManifestRole();
      if (role === "student" || role === "merchant") {
        waitForDeferredPrompt(850).then((promptEv) => {
          showInstallGuide(role, "", Boolean(promptEv));
        });
      }
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wireInstallButtons);
  } else {
    wireInstallButtons();
  }

  window.psPwa = {
    triggerInstall,
    showInstallGuide,
    getActiveManifestRole,
    isInstalled: () => isStandalone,
    isStandaloneApp: () => isStandalone,
    canPromptDirectly: () => Boolean(deferredPrompt || window.__psDeferredInstallPrompt),
  };
})();
