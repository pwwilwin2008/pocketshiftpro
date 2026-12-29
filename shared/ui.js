(function () {
  function ensureStack() {
    let stack = document.getElementById("psToastStack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "psToastStack";
      stack.setAttribute("role", "status");
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    return stack;
  }

  window.psToast = function (message, type) {
    const kind = type || "info";
    const stack = ensureStack();
    const el = document.createElement("div");
    el.className = "ps-toast " + kind;

    const text = document.createElement("span");
    text.textContent = String(message || "");

    const closeBtn = document.createElement("button");
    closeBtn.className = "ps-toast-close";
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close notification");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", () => el.remove());

    el.appendChild(text);
    el.appendChild(closeBtn);
    stack.appendChild(el);

    setTimeout(() => {
      if (el.parentNode) el.remove();
    }, 5200);
  };

  window.escapeHtml = function (str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  };

  window.psVerifiedBadgeHtml = function (isVerified, options) {
    if (!isVerified) return "";
    const opts = options || {};
    const label = opts.label || "KYC Verified";
    const variantClass = opts.onDark ? "verified-shield-badge on-dark" : "verified-shield-badge";
    return `<span class="${variantClass}" title="Identity Verified via PocketShift KYC"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg><span>${window.escapeHtml(label)}</span></span>`;
  };

  window.psFormatPhoneLinks = function (phone, contextText) {
    const digits = String(phone || "").replace(/\D/g, "");
    if (digits.length < 8) return null;
    const normalized = digits.length === 10 ? "91" + digits : digits;
    const displayNum = digits.length === 10 ? "+91 " + digits : "+" + normalized;
    const textParam = contextText ? `?text=${encodeURIComponent(String(contextText))}` : "";
    return {
      telHref: `tel:+${normalized}`,
      whatsappHref: `https://wa.me/${normalized}${textParam}`,
      displayNum,
    };
  };

  window.psCallWhatsappButtonsHtml = function (phone, label, contextText) {
    const links = window.psFormatPhoneLinks(phone, contextText);
    if (!links) return "";
    const callLabel = label ? `Call ${label}` : "Call";
    return `<a href="${window.escapeHtml(links.telHref)}" class="btn btn-call btn-sm" data-no-i18n="true" title="Call ${window.escapeHtml(links.displayNum)}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z"/></svg><span>${window.escapeHtml(callLabel)}</span></a><a href="${window.escapeHtml(links.whatsappHref)}" target="_blank" rel="noopener noreferrer" class="btn btn-whatsapp btn-sm" data-no-i18n="true" title="WhatsApp ${window.escapeHtml(links.displayNum)}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"/></svg><span>WhatsApp</span></a>`;
  };

  window.psWirePasswordToggles = function (root) {
    const scope = root || document;
    scope.querySelectorAll(".password-toggle-btn").forEach((btn) => {
      if (btn.dataset.wired === "1") return;
      btn.dataset.wired = "1";
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-target");
        const input = targetId ? document.getElementById(targetId) : btn.previousElementSibling;
        if (!input) return;
        const isPwd = input.type === "password";
        input.type = isPwd ? "text" : "password";
        btn.textContent = isPwd ? "Hide" : "Show";
      });
    });
  };

  window.psCompressImageToDataUrl = function (file, maxDim, quality) {
    const limit = maxDim || 1000;
    const q = quality || 0.78;
    return new Promise((resolve, reject) => {
      if (!file || !/^image\/(jpeg|jpg|png|webp)$/i.test(file.type || "")) {
        reject(new Error("Please upload a JPEG, PNG, or WEBP image of your ID document."));
        return;
      }
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("Could not read selected image file."));
      reader.onload = () => {
        const img = new Image();
        img.onerror = () => reject(new Error("Invalid or corrupt image file."));
        img.onload = () => {
          let w = img.naturalWidth || img.width;
          let h = img.naturalHeight || img.height;
          if (w > limit || h > limit) {
            const scale = Math.min(limit / w, limit / h);
            w = Math.max(1, Math.round(w * scale));
            h = Math.max(1, Math.round(h * scale));
          }
          const canvas = document.createElement("canvas");
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext("2d");
          if (!ctx) {
            resolve(String(reader.result || ""));
            return;
          }
          ctx.fillStyle = "#FFFFFF";
          ctx.fillRect(0, 0, w, h);
          ctx.drawImage(img, 0, 0, w, h);
          const out = canvas.toDataURL("image/jpeg", q);
          resolve(out);
        };
        img.src = String(reader.result || "");
      };
      reader.readAsDataURL(file);
    });
  };

  window.psOpenTermsModal = function (roleLabel) {
    const existing = document.getElementById("psTermsModal");
    if (existing) existing.remove();
    const isMerchant = String(roleLabel || "").toLowerCase().includes("merchant");

    const modal = document.createElement("div");
    modal.id = "psTermsModal";
    modal.className = "modal-backdrop";
    modal.innerHTML = `
      <div class="modal-card" style="max-width:600px;">
        <div class="modal-header">
          <div>
            <span class="eyebrow">Legal &amp; Compliance Agreement</span>
            <h3 style="margin-top:4px;">PocketShift Terms &amp; Conditions</h3>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" id="psCloseTermsTop">Close</button>
        </div>
        <div style="display:flex; flex-direction:column; gap:12px; font-size:0.86rem; color:var(--text-secondary); max-height:60vh; overflow-y:auto; padding-right:6px;">
          <p><strong>1. Account Eligibility &amp; Role Integrity:</strong> Each PocketShift account is strictly bound to either a Student or Merchant role with password protection. Providing false personal or business details may result in immediate account suspension.</p>
          <p><strong>2. Membership &amp; Auto-Pay:</strong> ${
            isMerchant
              ? "Merchant accounts receive Year 1 Free (365 days) from registration. Starting Year 2, continued access renews at ₹100/year (365 days). Enabling UPI Auto-Pay authorizes scheduled annual renewal at ₹100/year, which can be paused or updated anytime from your dashboard."
              : "Student accounts require a monthly ₹100/month membership (30 days) to apply for verified shifts and access full platform tools. Renewal deducts ₹100 automatically from your referral wallet first (with any remaining balance charged via UPI Auto-Pay), and Auto-Pay can be paused or managed anytime from your dashboard."
          }</p>
          <p><strong>3. Mandatory KYC &amp; Photo Proof Verification:</strong> Users must submit one valid Indian government ID (Aadhaar, PAN, or Driving Licence) along with a clear photo proof. All ID numbers are encrypted and photo proofs are stored in restricted private storage accessible solely for compliance verification.</p>
          <p><strong>4. Shift Conduct, Arrival OTP &amp; Work Reports:</strong> On-site attendance is verified using the Merchant's private 4-digit Arrival OTP. Students agree to submit truthful Work Progress Reports, and Merchants agree to fair evaluation and timely UPI settlement upon shift completion.</p>
          <p><strong>5. UPI Wallet &amp; Payment Compliance:</strong> All UPI top-ups require verified Razorpay signatures or unique 12-digit UTR references. PocketShift maintains permanent immutable records of all wallet settlements and transfers for legal and financial audit integrity.</p>
          <p><strong>6. Data Privacy &amp; Security:</strong> Your data is encrypted in transit and protected by role-isolated security rules. By checking the acceptance box during registration, you agree to these Terms &amp; Conditions and our Privacy Policy.</p>
        </div>
        <div style="display:flex; justify-content:flex-end; gap:10px; margin-top:16px;">
          <button type="button" class="btn btn-primary" id="psCloseTermsBottom">I Understand</button>
        </div>
      </div>
    `;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector("#psCloseTermsTop").addEventListener("click", close);
    modal.querySelector("#psCloseTermsBottom").addEventListener("click", close);
    modal.addEventListener("click", (e) => {
      if (e.target === modal) close();
    });
  };

  function mountEssentialStorageNotice() {
    try {
      if (window.location.pathname.startsWith("/admin-vault")) return;
      if (window.localStorage.getItem("ps_storage_notice_ok") === "1") return;
      if (document.getElementById("psStorageNoticeBar")) return;
      const bar = document.createElement("aside");
      bar.id = "psStorageNoticeBar";
      bar.setAttribute("role", "status");
      bar.setAttribute("aria-label", "Essential browser storage notice");
      bar.style.cssText =
        "position:fixed; left:12px; right:12px; bottom:12px; z-index:9990; max-width:720px; margin:0 auto; " +
        "display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; " +
        "background:rgba(15,23,42,0.96); color:#f1f5f9; border:1px solid rgba(148,163,184,0.35); " +
        "border-radius:12px; padding:10px 14px; font-size:0.8rem; line-height:1.4; box-shadow:0 12px 28px rgba(2,6,23,0.45);";

      const text = document.createElement("span");
      text.style.flex = "1 1 260px";
      text.append(
        "PocketShift uses only essential browser storage for sign-in and language preferences (no ad-tracking cookies). "
      );
      const link = document.createElement("a");
      link.href = "/legal/cookies.html";
      link.textContent = "Cookie Policy";
      link.style.cssText = "color:#67e8f9; text-decoration:underline; font-weight:600;";
      text.appendChild(link);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = "Got it";
      btn.style.cssText =
        "background:#10b981; color:#052e16; border:none; border-radius:8px; padding:6px 14px; " +
        "font-weight:700; font-size:0.78rem; cursor:pointer; white-space:nowrap;";
      btn.addEventListener("click", () => {
        try {
          window.localStorage.setItem("ps_storage_notice_ok", "1");
        } catch {}
        bar.remove();
      });

      bar.appendChild(text);
      bar.appendChild(btn);
      document.body.appendChild(bar);
    } catch {}
  }

  const loadedExternalScripts = new Map();
  window.psLoadExternalScript = function (src) {
    if (!src || typeof src !== "string") {
      return Promise.reject(new Error("Invalid script URL"));
    }
    if (loadedExternalScripts.has(src)) {
      return loadedExternalScripts.get(src);
    }
    const existing = document.querySelector(`script[src="${src}"]`);
    if (existing) {
      const resolved = Promise.resolve();
      loadedExternalScripts.set(src, resolved);
      return resolved;
    }
    const promise = new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.defer = true;
      s.referrerPolicy = "no-referrer-when-downgrade";
      s.addEventListener("load", () => resolve());
      s.addEventListener("error", () => {
        loadedExternalScripts.delete(src);
        reject(new Error("Could not load required external script."));
      });
      document.head.appendChild(s);
    });
    loadedExternalScripts.set(src, promise);
    return promise;
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountEssentialStorageNotice);
  } else {
    mountEssentialStorageNotice();
  }
})();

