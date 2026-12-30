(function () {
  const SUPPORT_TOKEN_KEY = "ps_support_session_token";
  const SUPPORT_META_KEY = "ps_support_session_meta";
  let countdownTimer = null;

  function safeParse(raw) {
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  function getToken() {
    try {
      return sessionStorage.getItem(SUPPORT_TOKEN_KEY) || "";
    } catch {
      return "";
    }
  }

  function getMeta() {
    try {
      return safeParse(sessionStorage.getItem(SUPPORT_META_KEY));
    } catch {
      return null;
    }
  }

  function isActive() {
    const tok = getToken();
    if (!tok) return false;
    const meta = getMeta();
    if (meta && meta.expires_at) {
      const expMs = Date.parse(meta.expires_at);
      if (Number.isFinite(expMs) && expMs <= Date.now()) {
        clear();
        return false;
      }
    }
    return true;
  }

  function save(token, meta) {
    try {
      if (token) sessionStorage.setItem(SUPPORT_TOKEN_KEY, token);
      if (meta) sessionStorage.setItem(SUPPORT_META_KEY, JSON.stringify(meta));
    } catch {}
  }

  function clear() {
    if (countdownTimer) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
    try {
      sessionStorage.removeItem(SUPPORT_TOKEN_KEY);
      sessionStorage.removeItem(SUPPORT_META_KEY);
    } catch {}
    document.getElementById("psSupportSessionBanner")?.remove();
  }

  function formatRemaining(expiresAtIso) {
    const expMs = Date.parse(expiresAtIso || "");
    if (!Number.isFinite(expMs)) return "";
    const secs = Math.max(0, Math.floor((expMs - Date.now()) / 1000));
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}:${String(s).padStart(2, "0")} left`;
  }

  async function exitSession() {
    const token = getToken();
    try {
      if (token) {
        await fetch("/api/auth/support-session/exit", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({}),
        });
      }
    } catch {}
    clear();
    window.location.assign("/admin-vault/");
  }

  function mountBanner(meta) {
    const info = meta || getMeta() || {};
    let banner = document.getElementById("psSupportSessionBanner");
    if (!banner) {
      banner = document.createElement("div");
      banner.id = "psSupportSessionBanner";
      banner.className = "ps-support-banner";
      banner.setAttribute("role", "alert");
      const esc = window.escapeHtml || ((v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])));
      const targetName = info.target_name || info.customer_name || "Customer Account";
      const targetRole = info.target_role === "shopkeeper" ? "Merchant" : "Student";
      const adminEmail = info.admin_email || "Primary Owner";

      banner.innerHTML = `
        <div class="ps-support-banner-main">
          <span class="ps-support-readonly-tag">READ-ONLY</span>
          <span class="ps-support-banner-title">ADMIN SUPPORT SESSION – VIEWING CUSTOMER ACCOUNT</span>
          <span class="ps-support-banner-meta">${esc(targetName)} (${esc(targetRole)}) · Admin: ${esc(adminEmail)} · <span id="psSupportCountdown" class="mono"></span></span>
        </div>
        <div class="ps-support-banner-actions">
          <button type="button" id="psSupportExitBtn" class="ps-support-exit-btn">EXIT CUSTOMER VIEW</button>
        </div>
      `;
      document.body.prepend(banner);
      document.getElementById("psSupportExitBtn")?.addEventListener("click", (e) => {
        e.currentTarget.disabled = true;
        e.currentTarget.textContent = "EXITING...";
        exitSession();
      });
    }

    const tick = () => {
      const cd = document.getElementById("psSupportCountdown");
      if (cd && info.expires_at) {
        cd.textContent = formatRemaining(info.expires_at);
        const expMs = Date.parse(info.expires_at);
        if (Number.isFinite(expMs) && expMs <= Date.now()) {
          exitSession();
        }
      }
    };
    tick();
    if (countdownTimer) clearInterval(countdownTimer);
    countdownTimer = setInterval(tick, 1000);
  }

  function disableMutationsUi() {
    if (!isActive()) return;
    // Mark sensitive mutating submit buttons & forms visually disabled in read-only mode.
    // Server middleware also strictly blocks every mutating /api/* request with HTTP 403.
    const selectors = [
      'form button[type="submit"]',
      "#submitKycBtn",
      "#saveProfileBtn",
      "#postShiftBtn",
      "#createShiftBtn",
      "#addMoneyBtn",
      "#withdrawBtn",
      "#submitUtrBtn",
      "#payMembershipBtn",
      "#changePasswordBtn",
      "#deleteAccountBtn",
      "#saveBankBtn",
      "#saveUpiBtn",
    ];
    selectors.forEach((sel) => {
      document.querySelectorAll(sel).forEach((btn) => {
        btn.disabled = true;
        btn.classList.add("ps-support-disabled-control");
        btn.title = "Blocked in read-only Admin Support Session";
      });
    });
  }

  async function exchangeFromUrl(expectedRole) {
    const params = new URLSearchParams(window.location.search);
    const code = (params.get("support_code") || params.get("admin_entry") || "").trim();
    if (!code) return null;

    // Immediately strip single-use code from the browser URL bar.
    params.delete("support_code");
    params.delete("admin_entry");
    const cleanQs = params.toString();
    const cleanUrl = `${window.location.pathname}${cleanQs ? `?${cleanQs}` : ""}${window.location.hash}`;
    try {
      window.history.replaceState({}, document.title, cleanUrl);
    } catch {}

    const res = await fetch("/api/auth/support-session/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, expected_role: expectedRole || "" }),
    });
    const data = await res.json().catch(() => ({}));
    const exchangedToken = data.access_token || data.token || "";
    if (!res.ok || !exchangedToken) {
      throw new Error(data.detail || "Support session link expired or invalid.");
    }

    const user = data.user || {};
    const ss = data.support_session || {};
    const meta = {
      id: ss.id || "",
      target_user_id: user.id || ss.target_user_id || null,
      target_name: user.business_name ? `${user.business_name} (${user.name || ""})` : user.name || "Customer",
      target_role: user.role || ss.target_role || expectedRole || "",
      admin_email: ss.admin_email || data.admin_email || "Primary Owner",
      started_at: ss.started_at || "",
      expires_at: ss.expires_at || "",
      read_only: true,
    };
    save(exchangedToken, meta);
    return { token: exchangedToken, user, meta };
  }

  window.psSupportSession = {
    getToken,
    getMeta,
    isActive,
    save,
    clear,
    mountBanner,
    disableMutationsUi,
    exchangeFromUrl,
    exitSession,
  };
})();
