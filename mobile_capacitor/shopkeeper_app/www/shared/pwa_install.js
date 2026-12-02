/* PocketShift — Universal Android & iOS Installable App Helper (Student & Merchant PWAs) */
(function () {
  let deferredPrompt = null;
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

  isInstalled = checkStandalone();

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredPrompt = e;
    document.querySelectorAll("[data-pwa-install-btn]").forEach((btn) => {
      if (!isInstalled) btn.classList.remove("hidden");
    });
  });

  window.addEventListener("appinstalled", () => {
    isInstalled = true;
    deferredPrompt = null;
    document.querySelectorAll("[data-pwa-install-btn]").forEach((btn) => {
      btn.textContent = "App Installed ✓";
      btn.disabled = true;
    });
  });

  // Register Service Worker for the current portal scope (/student/ or /shopkeeper/)
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      const path = window.location.pathname || "/";
      if (path.startsWith("/student")) {
        navigator.serviceWorker.register("/student/sw.js", { scope: "/student/" }).catch(() => {});
      } else if (path.startsWith("/shopkeeper")) {
        navigator.serviceWorker.register("/shopkeeper/sw.js", { scope: "/shopkeeper/" }).catch(() => {});
      }
    });
  }

  function ensureInstallModal() {
    let modal = document.getElementById("psPwaInstallModal");
    if (modal) return modal;

    modal = document.createElement("div");
    modal.id = "psPwaInstallModal";
    modal.style.cssText =
      "position:fixed;inset:0;z-index:9999;background:rgba(2,6,23,0.78);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;padding:16px;";
    modal.innerHTML = `
      <div style="width:100%;max-width:460px;background:#0f172a;border:1px solid rgba(148,163,184,0.35);border-radius:16px;padding:22px;color:#f8fafc;box-shadow:0 24px 64px rgba(0,0,0,0.55);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px;">
          <h3 id="psPwaModalTitle" style="margin:0;font-size:1.18rem;font-weight:800;color:#ffffff;">Install PocketShift App</h3>
          <button id="psPwaModalClose" type="button" style="background:rgba(148,163,184,0.16);border:1px solid rgba(148,163,184,0.3);color:#f8fafc;border-radius:8px;padding:4px 10px;cursor:pointer;">✕</button>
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

  function showInstallGuide(role, targetPlatform) {
    const isMerchant = role === "merchant" || role === "shopkeeper";
    const appTitle = isMerchant ? "PocketShift Merchant App" : "PocketShift Student App";
    const appPath = isMerchant ? "/shopkeeper/" : "/student/";
    const onCorrectPortal = window.location.pathname.startsWith(appPath);
    const plat = targetPlatform || detectPlatform();

    const modal = ensureInstallModal();
    const titleEl = modal.querySelector("#psPwaModalTitle");
    const bodyEl = modal.querySelector("#psPwaModalBody");
    titleEl.textContent = `Install ${appTitle}`;

    const portalBtnHtml = !onCorrectPortal
      ? `<div style="margin-top:14px;">
           <a href="${appPath}?install=1" class="btn btn-primary btn-sm" style="width:100%;justify-content:center;text-decoration:none;">
             Open ${appTitle} to Install Now →
           </a>
         </div>`
      : "";

    if (plat === "ios") {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">Install <strong>${appTitle}</strong> on your iPhone or iPad Home Screen:</p>
        <ol style="margin:0;padding-left:20px;display:flex;flex-direction:column;gap:8px;">
          <li>Open <strong>${appTitle}</strong> (<code>${appPath}</code>) in <strong>Safari</strong>.</li>
          <li>Tap the <strong>Share</strong> button <span style="display:inline-block;padding:1px 6px;border-radius:5px;background:rgba(255,255,255,0.12);">⬆</span> at the bottom of Safari.</li>
          <li>Scroll down and tap <strong>Add to Home Screen</strong>, then tap <strong>Add</strong>.</li>
        </ol>
        ${portalBtnHtml}
      `;
    } else {
      bodyEl.innerHTML = `
        <p style="margin:0 0 10px;">Install <strong>${appTitle}</strong> on Android or Desktop:</p>
        <ol style="margin:0;padding-left:20px;display:flex;flex-direction:column;gap:8px;">
          <li>Open <strong>${appTitle}</strong> (<code>${appPath}</code>) in <strong>Google Chrome</strong> or Edge.</li>
          <li>Tap the <strong>Install App</strong> button in the top bar (or open the browser menu <strong>⋮</strong> and tap <strong>Install app / Add to Home screen</strong>).</li>
          <li>Confirm to launch <strong>${appTitle}</strong> as a full-screen standalone app.</li>
        </ol>
        ${portalBtnHtml}
      `;
    }

    modal.style.display = "flex";
  }

  async function triggerInstall(role, preferredPlatform) {
    const isMerchant = role === "merchant" || role === "shopkeeper";
    const appPath = isMerchant ? "/shopkeeper/" : "/student/";
    const onCorrectPortal = window.location.pathname.startsWith(appPath);

    // If native beforeinstallprompt is ready on the current portal and user didn't specifically ask for iOS steps
    if (deferredPrompt && onCorrectPortal && preferredPlatform !== "ios") {
      try {
        await deferredPrompt.prompt();
        const choice = await deferredPrompt.userChoice;
        if (choice && choice.outcome === "accepted") {
          isInstalled = true;
          deferredPrompt = null;
          return true;
        }
      } catch {}
    }

    showInstallGuide(role, preferredPlatform);
    return false;
  }

  function wireInstallButtons() {
    document.querySelectorAll("[data-pwa-install-btn]").forEach((btn) => {
      if (btn.dataset.pwaWired === "true") return;
      btn.dataset.pwaWired = "true";

      if (isInstalled) {
        btn.classList.add("hidden");
        return;
      }

      btn.addEventListener("click", (e) => {
        e.preventDefault();
        const role = btn.getAttribute("data-pwa-role") || "student";
        const platform = btn.getAttribute("data-pwa-platform") || "";
        triggerInstall(role, platform);
      });
    });

    // Auto-open install prompt/guide if navigated with ?install=1
    const params = new URLSearchParams(window.location.search);
    if (params.get("install") === "1" && !isInstalled) {
      const role = window.location.pathname.startsWith("/shopkeeper") ? "merchant" : "student";
      const plat = params.get("platform") || "";
      setTimeout(() => triggerInstall(role, plat), 350);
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
    isInstalled: () => isInstalled,
  };
})();
