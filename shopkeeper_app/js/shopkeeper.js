(function () {
  const TOKEN_KEY = "ps_merchant_token";
  let token = localStorage.getItem(TOKEN_KEY) || "";
  let currentUser = null;
  let activeReviewReportId = null;
  let activeMerchantOrder = null;
  let mQrStream = null;
  let mQrRafId = null;
  let selectedKycDocType = "";
  let kycFlowOpen = false;
  let kycPhotoProofDataUrl = "";
  let kycBackPhotoProofDataUrl = "";
  let kycBusinessProofDataUrl = "";
  let activeDirectWageShiftId = null;
  let offlinePosterDataUrl = "";
  let onlinePosterDataUrl = "";

  const SAFE_POSTER_DATA_URL_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=\s]+$/i;
  function isSafePosterDataUrl(val) {
    return typeof val === "string" && SAFE_POSTER_DATA_URL_RE.test(val.trim());
  }

  function openMerchantPosterLightbox(src, title) {
    if (!isSafePosterDataUrl(src)) return;
    const modal = document.getElementById("merchantPosterLightboxModal");
    const img = document.getElementById("merchantPosterLightboxImg");
    const heading = document.getElementById("merchantPosterLightboxTitle");
    if (img) img.src = src;
    if (heading) heading.textContent = title || "Job Poster Preview";
    modal?.classList.remove("hidden");
  }

  function setPosterScanStatus(mode, text, variant = "brand") {
    const el = document.getElementById(mode === "online" ? "onPosterScanStatus" : "offPosterScanStatus");
    if (!el) return;
    el.classList.remove("hidden", "notice-brand", "notice-emerald", "notice-amber");
    el.classList.add(
      variant === "emerald" ? "notice-emerald" : variant === "amber" ? "notice-amber" : "notice-brand"
    );
    el.textContent = text;
  }

  function setPosterPreview(mode, dataUrl, fileName) {
    const isOnline = mode === "online";
    if (isOnline) {
      onlinePosterDataUrl = dataUrl;
    } else {
      offlinePosterDataUrl = dataUrl;
    }
    const box = document.getElementById(isOnline ? "onPosterPreviewBox" : "offPosterPreviewBox");
    const img = document.getElementById(isOnline ? "onPosterPreviewImg" : "offPosterPreviewImg");
    const lbl = document.getElementById(isOnline ? "onPosterFileLabel" : "offPosterFileLabel");
    if (img) img.src = dataUrl;
    if (lbl) {
      lbl.textContent = fileName
        ? `${fileName} — attached & visible to students`
        : "Poster attached — visible to students";
    }
    box?.classList.remove("hidden");
  }

  function clearPosterPreview(mode) {
    const isOnline = mode === "online";
    if (isOnline) {
      onlinePosterDataUrl = "";
    } else {
      offlinePosterDataUrl = "";
    }
    const box = document.getElementById(isOnline ? "onPosterPreviewBox" : "offPosterPreviewBox");
    const img = document.getElementById(isOnline ? "onPosterPreviewImg" : "offPosterPreviewImg");
    const status = document.getElementById(isOnline ? "onPosterScanStatus" : "offPosterScanStatus");
    const input = document.getElementById(isOnline ? "onPosterFileInput" : "offPosterFileInput");
    if (img) img.src = "";
    box?.classList.add("hidden");
    status?.classList.add("hidden");
    if (input) input.value = "";
  }

  function applyExtractedPosterToForm(vacancy, sourceMode, posterDataUrl, fileName) {
    const targetMode = vacancy.job_mode === "online" ? "online" : "offline";
    if (targetMode !== sourceMode) {
      clearPosterPreview(sourceMode);
      setPosterPreview(targetMode, posterDataUrl, fileName);
      switchView(targetMode === "online" ? "viewOnlinePost" : "viewOfflinePost");
    }
    if (targetMode === "online") {
      if (vacancy.title) document.getElementById("onTitle").value = vacancy.title;
      if (vacancy.pay_amount) document.getElementById("onPay").value = String(vacancy.pay_amount);
      if (vacancy.shift_time) document.getElementById("onTime").value = vacancy.shift_time;
      if (vacancy.description) document.getElementById("onDesc").value = vacancy.description;
    } else {
      if (vacancy.title) document.getElementById("offTitle").value = vacancy.title;
      if (vacancy.pay_amount) document.getElementById("offPay").value = String(vacancy.pay_amount);
      if (vacancy.shift_date) document.getElementById("offDate").value = vacancy.shift_date;
      if (vacancy.shift_time) document.getElementById("offTime").value = vacancy.shift_time;
      if (vacancy.location) document.getElementById("offLocation").value = vacancy.location;
      const urgentEl = document.getElementById("offUrgent");
      if (urgentEl) urgentEl.checked = Boolean(vacancy.is_urgent_sos);
      if (vacancy.description) document.getElementById("offDesc").value = vacancy.description;
    }
    const switchedNote =
      targetMode !== sourceMode
        ? ` Switched to ${targetMode === "online" ? "Online" : "Offline"} vacancy form automatically.`
        : "";
    setPosterScanStatus(
      targetMode,
      `✓ ${vacancy.detected_summary || "AI read your poster and auto-filled the vacancy form."}${switchedNote} Review and tap Publish when ready.`,
      "emerald"
    );
    window.psToast("AI detected your poster details and filled the form!", "success");
  }

  async function scanPosterWithAi(mode, dataUrl, fileName) {
    if (!isSafePosterDataUrl(dataUrl)) {
      window.psToast("Upload a valid JPEG, PNG, or WebP poster first.", "warning");
      return;
    }
    setPosterScanStatus(mode, "Scanning your job poster with PocketShift AI and auto-filling fields...", "brand");
    try {
      const resp = await apiFetch("/api/ai/extract-vacancy-poster", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({
          image_data_url: dataUrl,
          preferred_mode: mode,
          default_location: (document.getElementById("offLocation")?.value || currentUser?.location || "").trim(),
          language: window.psI18n.getCurrentLang(),
        }),
      });
      if (resp && resp.vacancy) {
        applyExtractedPosterToForm(resp.vacancy, mode, dataUrl, fileName);
      }
    } catch (err) {
      const msg = err.message || "AI poster scan could not complete.";
      const fullMsg = /attached/i.test(msg)
        ? msg
        : `${msg} Your poster is still attached and will be shown to students.`;
      setPosterScanStatus(mode, fullMsg, "amber");
      window.psToast(msg, "warning");
    }
  }

  async function handlePosterFileSelected(file, mode) {
    if (!file) return;
    try {
      setPosterScanStatus(mode, "Preparing poster image...", "brand");
      const compressed = await window.psCompressImageToDataUrl(file, 1100, 0.8);
      setPosterPreview(mode, compressed, file.name);
      await scanPosterWithAi(mode, compressed, file.name);
    } catch (err) {
      setPosterScanStatus(mode, err.message || "Could not read selected image file.", "amber");
      window.psToast(err.message || "Could not read selected image file.", "error");
    }
  }

  function syncMerchantAdminBackLink() {
    const link = document.getElementById("merchantAdminBackToVaultLink");
    if (!link) return;
    const active = Boolean(window.psSupportSession?.isActive?.()) && Boolean(token && currentUser);
    link.classList.toggle("hidden", !active);
    if (active) {
      window.psSupportSession.mountBanner();
      window.psSupportSession.disableMutationsUi();
    }
  }

  const KYC_DOC_META = {
    aadhaar: {
      title: "Aadhaar Card (UIDAI)",
      label: "Original 12-Digit Aadhaar Number *",
      placeholder: "e.g., 2341 2341 2346",
      hint: "Enter your original 12-digit Aadhaar number (validated with UIDAI Verhoeff checksum and encrypted at rest).",
      maxlength: 14,
    },
    pan: {
      title: "PAN Card (Income Tax Dept.)",
      label: "Original 10-Character PAN Number *",
      placeholder: "e.g., ABCPE1234F",
      hint: "Format: 5 uppercase letters + 4 digits + 1 letter (e.g., ABCPE1234F).",
      maxlength: 10,
    },
    driving_license: {
      title: "Driving Licence (Parivahan RTO)",
      label: "Original Driving Licence Number *",
      placeholder: "e.g., KL0820220012345",
      hint: "Format: 2-letter State code + 2-digit RTO + 4-digit year + 7-digit serial (e.g., KL0820220012345).",
      maxlength: 20,
    },
  };

  function authHeaders() {
    const activeTok = window.psSupportSession?.isActive?.()
      ? window.psSupportSession.getToken()
      : token;
    return {
      "Content-Type": "application/json",
      Authorization: `Bearer ${activeTok}`,
    };
  }

  async function apiFetch(url, options) {
    const res = await fetch(url, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || `Request failed (${res.status})`);
    }
    return data;
  }

  function closeMobileDrawer() {
    document.getElementById("workspaceSidebar")?.classList.remove("open");
    document.getElementById("drawerOverlay")?.classList.remove("open");
  }

  function switchView(viewId) {
    document.querySelectorAll(".merchant-view").forEach((el) => el.classList.add("hidden"));
    const target = document.getElementById(viewId);
    if (target) target.classList.remove("hidden");

    document.querySelectorAll(".sidebar-btn[data-view], .mobile-nav-btn[data-view]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewId);
    });

    closeMobileDrawer();
    if (viewId === "viewApplicants") loadPostedShifts();
    if (viewId === "viewProgress") loadMerchantReports();
    if (viewId === "viewMerchantWallet") loadMerchantWallet();
    if (viewId === "viewKyc") loadKycStatus();
  }

  function renderUserChrome() {
    if (!currentUser) return;
    const isVerified = Boolean(currentUser.kyc_verified && currentUser.kyc_status === "verified");
    const badgeHtml = window.psVerifiedBadgeHtml(isVerified, { label: "KYC Verified" });

    document.getElementById("shopWelcomeName").textContent =
      currentUser.business_name || currentUser.name;
    document.getElementById("profileVerifiedBadge").innerHTML = badgeHtml;

    const headerBadge = document.getElementById("headerVerifiedBadge");
    if (isVerified) {
      headerBadge.innerHTML = window.psVerifiedBadgeHtml(true, { label: "Verified" });
      headerBadge.classList.remove("hidden");
    } else {
      headerBadge.innerHTML = "";
      headerBadge.classList.add("hidden");
    }

    const ratingSnippet =
      Number(currentUser.rating_count || 0) > 0
        ? ` · ★ ${Number(currentUser.rating_average ?? 5).toFixed(1)} (${Number(currentUser.rating_count)} reviews)`
        : "";
    document.getElementById("shopMetaLine").textContent = `Owner: ${currentUser.name} · ${
      currentUser.location || ""
    } · Phone: ${currentUser.phone}${ratingSnippet}`;

    if (!document.getElementById("offLocation").value) {
      document.getElementById("offLocation").value = currentUser.location || "";
    }

    const isManualPay = Boolean(currentUser.manual_payment_mode);
    document.getElementById("openMerchantTopupBtn")?.classList.toggle("hidden", isManualPay);

    const balText = `₹${Number(currentUser.wallet_balance || 0).toFixed(0)}`;
    const kpiBal = document.getElementById("kpiMerchantBalance");
    const sideBal = document.getElementById("sidebarMerchantBalance");
    const kpiUpi = document.getElementById("kpiMerchantUpiHandle");
    if (kpiBal) kpiBal.textContent = balText;
    if (sideBal) sideBal.textContent = balText;
    if (kpiUpi) kpiUpi.textContent = currentUser.upi_id || "Merchant UPI Handle";

    // Merchant Plan KPI (Year 1 Free, then ₹100/yr)
    const planSub = document.getElementById("kpiMerchantPlanSub");
    const isPlanExpired = currentUser.subscription_status === "expired" || currentUser.subscription_status === "inactive";
    if (planSub) {
      if (isPlanExpired) {
        planSub.textContent = "Expired — Renew ₹100/yr";
        planSub.style.color = "var(--danger)";
      } else if (currentUser.subscription_plan === "merchant_year1_free") {
        planSub.textContent = `Year 1 Free (${currentUser.subscription_days_remaining}d left)`;
        planSub.style.color = "var(--brand-primary)";
      } else {
        planSub.textContent = `Annual ₹100/yr (${currentUser.subscription_days_remaining}d left)`;
        planSub.style.color = "var(--brand-primary)";
      }
    }

    const kycEl = document.getElementById("kpiKycStatus");
    const kycSub = document.getElementById("kpiKycSub");
    const sideKyc = document.getElementById("sidebarKycState");
    const banner = document.getElementById("merchantKycBanner");
    const bannerText = document.getElementById("merchantKycBannerText");
    const bannerBtn = document.getElementById("merchantKycBannerBtn");

    if (isVerified) {
      kycEl.textContent = "Verified";
      kycEl.style.color = "var(--emerald)";
      kycSub.textContent = "Shield badge active";
      sideKyc.textContent = "✓";
      sideKyc.style.color = "var(--emerald)";
    } else if (currentUser.kyc_status === "pending") {
      kycEl.textContent = "Pending";
      kycEl.style.color = "var(--amber)";
      kycSub.textContent = "Pending Admin Panel review";
      sideKyc.textContent = "Pending";
      sideKyc.style.color = "var(--amber)";
    } else {
      kycEl.textContent = "Not Submitted";
      kycEl.style.color = "var(--danger)";
      kycSub.textContent = "Required before posting";
      sideKyc.textContent = "Req";
      sideKyc.style.color = "var(--danger)";
    }

    const pubOffBtn = document.getElementById("publishOfflineBtn");
    const pubOnBtn = document.getElementById("publishOnlineBtn");
    const isVacancySuspended = Boolean(currentUser.is_vacancy_suspended);

    if (pubOffBtn) {
      pubOffBtn.disabled = isVacancySuspended;
      pubOffBtn.textContent = isVacancySuspended
        ? "Vacancy Posting Suspended (1 Year)"
        : "Publish Offline Vacancy";
    }
    if (pubOnBtn) {
      pubOnBtn.disabled = isVacancySuspended;
      pubOnBtn.textContent = isVacancySuspended
        ? "Vacancy Posting Suspended (1 Year)"
        : "Publish Online Vacancy";
    }

    if (isVacancySuspended) {
      banner.className = "notice notice-danger";
      banner.classList.remove("hidden");
      bannerText.textContent =
        currentUser.suspension_public_notice ||
        `1-Year Vacancy Posting Suspension active until ${String(
          currentUser.vacancy_suspended_until || ""
        ).slice(0, 10)}. You cannot publish new vacancies during this suspension. A repeat violation will result in permanent account termination.`;
      if (bannerBtn) {
        bannerBtn.classList.add("hidden");
      }
    } else if (isPlanExpired) {
      banner.className = "notice notice-amber";
      banner.classList.remove("hidden");
      bannerText.textContent =
        "Your Merchant Year 1 Free / Annual Plan has expired. Renew your Merchant Console for ₹100/year (365 days) to keep publishing vacancies.";
      if (bannerBtn) {
        bannerBtn.classList.remove("hidden");
        bannerBtn.textContent = "Renew ₹100/yr";
        bannerBtn.onclick = () => openMerchantPaymentModal("merchant_annual_100");
      }
    } else if (!isVerified) {
      banner.className = "notice notice-amber";
      banner.classList.remove("hidden");
      bannerText.textContent =
        currentUser.kyc_status === "pending"
          ? "KYC Verification Pending: Your ID & photo proof are under review by the PocketShift Admin Team. Once approved, your Verified Shield Badge will unlock automatically."
          : "Mandatory KYC Required: Submit Aadhaar, PAN, or Driving Licence with photo proof for Admin Panel verification.";
      if (bannerBtn) {
        bannerBtn.classList.remove("hidden");
        bannerBtn.textContent = "View KYC Status";
        bannerBtn.onclick = () => switchView("viewKyc");
      }
    } else {
      banner.classList.add("hidden");
    }
  }

  function showDashboard() {
    document.getElementById("authSection").classList.add("hidden");
    document.getElementById("dashboardSection").classList.remove("hidden");
    document.getElementById("logoutBtn").classList.remove("hidden");
    document.getElementById("mobileMenuBtn").classList.remove("hidden");
    document.getElementById("merchantMobileNav")?.classList.remove("hidden");
    syncMerchantAdminBackLink();
    renderUserChrome();
    loadPostedShifts();
    loadMerchantReports();
    loadMerchantWallet();
    loadKycStatus();
    if (window.psSupportSession?.isActive?.()) {
      window.psSupportSession.mountBanner();
      setTimeout(() => window.psSupportSession?.disableMutationsUi?.(), 350);
    }
  }

  function showAuth() {
    document.getElementById("authSection").classList.remove("hidden");
    document.getElementById("dashboardSection").classList.add("hidden");
    document.getElementById("logoutBtn").classList.add("hidden");
    document.getElementById("mobileMenuBtn").classList.add("hidden");
    document.getElementById("headerVerifiedBadge").classList.add("hidden");
    document.getElementById("merchantMobileNav")?.classList.add("hidden");
    syncMerchantAdminBackLink();
  }

  async function restoreSession() {
    // Check single-use read-only Admin Support Session code first (isolated in sessionStorage)
    if (window.psSupportSession) {
      try {
        const exchanged = await window.psSupportSession.exchangeFromUrl("shopkeeper");
        if (exchanged && exchanged.token) {
          token = exchanged.token;
          currentUser = exchanged.user;
          showDashboard();
          window.psToast(
            `Read-only Admin Support Session: viewing ${currentUser.business_name || currentUser.name}`,
            "warning"
          );
          return;
        }
      } catch (err) {
        window.psToast(err.message || "Support session link expired. Launch again from Admin Panel.", "error");
      }

      if (window.psSupportSession.isActive()) {
        token = window.psSupportSession.getToken();
        try {
          const data = await apiFetch("/api/auth/me", { headers: authHeaders() });
          if (data.user?.role === "shopkeeper") {
            currentUser = data.user;
            showDashboard();
            return;
          }
        } catch {}
        window.psSupportSession.clear();
        token = localStorage.getItem(TOKEN_KEY) || "";
      }
    }

    if (!token) {
      showAuth();
      return;
    }
    try {
      const data = await apiFetch("/api/auth/me", { headers: authHeaders() });
      if (data.user?.role !== "shopkeeper") {
        localStorage.removeItem(TOKEN_KEY);
        token = "";
        showAuth();
        return;
      }
      currentUser = data.user;
      showDashboard();
    } catch {
      localStorage.removeItem(TOKEN_KEY);
      token = "";
      showAuth();
    }
  }

  // --- POSTED SHIFTS & APPLICANTS ---
  async function loadPostedShifts() {
    try {
      const data = await apiFetch("/api/shifts/my-posted", { headers: authHeaders() });
      const shifts = data.shifts || [];
      document.getElementById("badgePostedCount").textContent = String(shifts.length);
      document.getElementById("kpiShiftCount").textContent = String(shifts.length);

      const container = document.getElementById("postedShiftsList");
      if (!shifts.length) {
        container.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">No vacancies posted yet. Publish an offline or online vacancy from the hiring menu.</p></div>`;
        return;
      }

      container.innerHTML = shifts
        .map((s) => {
          const appsHtml = (s.applicants || []).length
            ? s.applicants
                .map((a) => {
                  const vBadge = window.psVerifiedBadgeHtml(Boolean(a.kyc_verified), {
                    label: "KYC Verified",
                  });
                  const resumeBadge = a.has_resume
                    ? `<span class="status-label approved" style="font-size:0.72rem;">PDF Resume Attached</span>`
                    : `<span class="status-label rejected" style="font-size:0.72rem;">Resume Missing</span>`;
                  return `
                  <div style="border:1px solid var(--border-subtle); border-radius:10px; padding:12px 14px; background:var(--bg-canvas); display:flex; flex-direction:column; gap:8px;">
                    <div class="item-header">
                      <div>
                        <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                          <strong>${window.escapeHtml(a.student_name)}</strong>
                          ${vBadge}
                          ${resumeBadge}
                        </div>
                        <div style="font-size:0.8rem; color:var(--text-secondary);">
                          ${window.escapeHtml(a.institution_type)} · Skills: ${window.escapeHtml(
                    a.skills
                  )} · Phone: <span class="mono">${window.escapeHtml(a.masked_phone)}</span>
                        </div>
                      </div>
                      <span class="status-label ${
                        a.status === "accepted"
                          ? "approved"
                          : a.status === "rejected"
                          ? "rejected"
                          : "pending"
                      }">${window.escapeHtml(a.status)}</span>
                    </div>
                    <p style="font-size:0.84rem; color:var(--text-secondary);">Student Note: "${window.escapeHtml(
                      a.note
                    )}"</p>
                    <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
                      ${
                        a.has_resume && a.student_id
                          ? `<button type="button" class="btn btn-primary btn-sm view-student-resume-btn" data-student-id="${a.student_id}" data-student-name="${window.escapeHtml(a.student_name)}" data-resume-name="${window.escapeHtml(a.resume_filename || "student_resume.pdf")}">View Student Resume (PDF)</button>`
                          : ""
                      }
                      ${
                        a.student_phone
                          ? window.psCallWhatsappButtonsHtml(
                              a.student_phone,
                              "Student",
                              `Hi ${a.student_name || "Student"}, this is ${
                                currentUser?.business_name || currentUser?.name || "Merchant"
                              } regarding your application for "${s.title}" on PocketShift.`
                            )
                          : ""
                      }
                      <button type="button" class="btn btn-outline btn-sm masked-call-btn" data-app-id="${
                        a.application_id
                      }">Masked Call Bridge</button>
                      ${
                        s.status === "open" && a.status === "pending"
                          ? `<button type="button" class="btn btn-emerald btn-sm approve-app-btn" data-app-id="${a.application_id}">Approve Candidate</button>`
                          : ""
                      }
                      ${
                        a.student_id
                          ? `<button type="button" class="btn btn-ghost btn-sm report-student-btn" data-student-id="${a.student_id}" data-shift-id="${s.id}" data-student-name="${window.escapeHtml(a.student_name)}">Report / Block</button>`
                          : ""
                      }
                    </div>
                  </div>`;
                })
                .join("")
            : `<p style="font-size:0.84rem; color:var(--text-muted);">Waiting for verified students to apply...</p>`;

          const completeBtn =
            s.status === "assigned" || s.status === "in_progress"
              ? `<button type="button" class="btn btn-emerald btn-sm complete-shift-btn" data-shift-id="${s.id}">Pay ₹${Number(
                  s.pay_amount
                ).toFixed(0)} via Direct UPI (₹0 Fee)</button>`
              : "";

          const isConnected =
            s.status === "assigned" ||
            s.status === "in_progress" ||
            (s.applicants || []).some((a) => a.status === "accepted");

          const connectedDisclaimer = isConnected
            ? `<div class="notice notice-amber" style="font-size:0.81rem; line-height:1.5;">
                <strong>Platform Responsibility Notice:</strong> You are now directly connected with <strong>${window.escapeHtml(
                  s.assigned_student_name || "the approved student"
                )}</strong>. PocketShift only connects merchants and students and is <strong>not responsible</strong> for workplace incidents, attendance, work quality, or direct payment/work disputes after you connect with each other.
              </div>`
            : "";

          const otpBlock =
            s.status === "assigned"
              ? `<span style="color:var(--brand-primary); font-weight:700;">Arrival OTP (hashed &amp; 30m expiry): <strong id="shiftOtpDisplay_${s.id}" class="mono">${
                  s.start_otp ? window.escapeHtml(s.start_otp) : "Hidden"
                }</strong> <button type="button" class="btn btn-outline btn-sm regen-otp-btn" data-shift-id="${s.id}" style="padding:2px 8px; font-size:0.75rem; margin-left:6px;">Generate New OTP</button></span>`
              : "";

          return `
          <article class="item-card">
            <div class="item-header">
              <div>
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <h4 style="font-size:1.1rem;">${window.escapeHtml(s.title)}</h4>
                  <span class="status-label brand">${window.escapeHtml(s.job_mode)}</span>
                  <span class="status-label ${
                    s.status === "completed"
                      ? "approved"
                      : s.status === "in_progress" || s.status === "assigned"
                      ? "pending"
                      : ""
                  }">${window.escapeHtml(s.status)}</span>
                </div>
                <div class="item-meta-line" style="margin-top:4px;">
                  <span>Pay: <strong class="mono">₹${Number(s.pay_amount).toFixed(0)}</strong></span>
                  <span>Date: ${window.escapeHtml(s.shift_date)}</span>
                  <span>Location: ${window.escapeHtml(s.location)}</span>
                  ${otpBlock}
                </div>
              </div>
              ${completeBtn}
            </div>
            ${
              isSafePosterDataUrl(s.poster_image)
                ? `<div style="margin:10px 0;">
                    <button type="button" class="merchant-shift-poster-trigger" data-shift-title="${window.escapeHtml(s.title)}" style="display:block; padding:0; border:1px solid var(--border-subtle); border-radius:12px; overflow:hidden; background:#f8fafc; cursor:zoom-in; max-width:360px; width:100%;">
                      <img src="${s.poster_image}" alt="Vacancy poster for ${window.escapeHtml(s.title)}" style="display:block; width:100%; max-height:220px; object-fit:contain; background:#f8fafc;" />
                      <div style="font-size:0.74rem; color:var(--text-secondary); padding:6px 10px; text-align:left; background:var(--surface-1); border-top:1px solid var(--border-subtle);">Attached Job Poster · Click to view full size</div>
                    </button>
                  </div>`
                : ""
            }
            ${connectedDisclaimer}
            <div style="display:flex; flex-direction:column; gap:10px;">
              ${appsHtml}
            </div>
          </article>`;
        })
        .join("");

      container.querySelectorAll(".merchant-shift-poster-trigger").forEach((btn) => {
        btn.addEventListener("click", () => {
          const img = btn.querySelector("img");
          if (img?.src) {
            openMerchantPosterLightbox(img.src, btn.dataset.shiftTitle || "Vacancy Poster");
          }
        });
      });

      container.querySelectorAll(".approve-app-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const resp = await apiFetch(`/api/shifts/applications/${btn.dataset.appId}/accept`, {
              method: "POST",
              headers: authHeaders(),
            });
            window.psToast(`${resp.message} Check-in OTP (valid 30 min): ${resp.start_otp}`, "success");
            loadPostedShifts();
          } catch (err) {
            window.psToast(err.message, "error");
          }
        });
      });

      container.querySelectorAll(".regen-otp-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const shiftId = btn.dataset.shiftId;
          try {
            const resp = await apiFetch(`/api/shifts/${shiftId}/regenerate-arrival-otp`, {
              method: "POST",
              headers: authHeaders(),
            });
            const disp = document.getElementById(`shiftOtpDisplay_${shiftId}`);
            if (disp) disp.textContent = resp.start_otp || "Generated";
            window.psToast(`New Arrival OTP (valid 30 min): ${resp.start_otp}`, "success");
          } catch (err) {
            window.psToast(err.message, "error");
          }
        });
      });

      container.querySelectorAll(".view-student-resume-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          window.openMerchantStudentResume(
            Number(btn.dataset.studentId),
            btn.dataset.studentName || "Student",
            btn.dataset.resumeName || "student_resume.pdf"
          );
        });
      });

      container.querySelectorAll(".report-student-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          openMerchantSafetyModal(
            Number(btn.dataset.studentId),
            btn.dataset.studentName || "Student",
            Number(btn.dataset.shiftId || 0) || null
          );
        });
      });

      container.querySelectorAll(".masked-call-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const resp = await apiFetch(`/api/rtc/masked-call/${btn.dataset.appId}`, {
              method: "POST",
              headers: authHeaders(),
            });
            window.psToast(
              `Masked Bridge Ready: Dial ${resp.virtual_number} (Code ${resp.bridge_code})`,
              "info"
            );
          } catch (err) {
            window.psToast(err.message, "error");
          }
        });
      });

      container.querySelectorAll(".complete-shift-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const shiftId = Number(btn.dataset.shiftId);
          try {
            const info = await apiFetch(`/api/shifts/${shiftId}/direct-upi-payout`, {
              headers: authHeaders(),
            });
            activeDirectWageShiftId = shiftId;
            document.getElementById("dwStudentName").textContent = info.student_name || "Assigned Student";
            document.getElementById("dwShiftTitle").textContent = info.shift_title || "Shift";
            document.getElementById("dwWageAmount").textContent = `₹${Number(info.pay_amount || 0).toFixed(0)}`;
            document.getElementById("dwStudentUpi").textContent = info.student_bank_upi_id || "";
            document.getElementById("dwQrImg").src = info.qr_data_url || "";
            document.getElementById("dwLinkGpay").href = info.app_links?.gpay || info.upi_intent_url;
            document.getElementById("dwLinkPhonepe").href = info.app_links?.phonepe || info.upi_intent_url;
            document.getElementById("dwLinkPaytm").href = info.app_links?.paytm || info.upi_intent_url;
            document.getElementById("dwLinkBhim").href = info.app_links?.bhim || info.upi_intent_url;
            document.getElementById("dwOptionalUtrInput").value = "";
            document.getElementById("directWageUpiModal").classList.remove("hidden");
          } catch (err) {
            window.psToast(err.message, "error");
          }
        });
      });

      window.psI18n.translateDynamic(container);
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  // --- WORK PROGRESS REPORTS REVIEW ---
  async function loadMerchantReports() {
    try {
      const data = await apiFetch("/api/reports/merchant", { headers: authHeaders() });
      const stats = data.analytics || {};
      const reports = data.reports || [];

      document.getElementById("badgeMerchantReportsCount").textContent = String(
        stats.total_reports || 0
      );
      document.getElementById("kpiReportCount").textContent = String(stats.total_reports || 0);
      document.getElementById("kpiReportPending").textContent = `${
        stats.pending_review_count || 0
      } pending review`;

      document.getElementById("mRepTotal").textContent = String(stats.total_reports || 0);
      document.getElementById("mRepHours").textContent = `${Number(
        stats.total_hours || 0
      ).toFixed(1)}h`;
      document.getElementById("mRepAvgProg").textContent = `${stats.avg_progress || 0}%`;
      document.getElementById("mRepApproved").textContent = String(stats.approved_count || 0);

      const listEl = document.getElementById("merchantReportsList");
      if (!reports.length) {
        listEl.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">No student work progress reports received yet. Reports appear here as soon as assigned students log milestones.</p></div>`;
        return;
      }

      listEl.innerHTML = reports
        .map((r) => {
          const vBadge = window.psVerifiedBadgeHtml(Boolean(r.student_kyc_verified), {
            label: "Verified Student",
          });
          const checklistHtml =
            r.checklist_items && r.checklist_items.length
              ? `<div style="display:flex; flex-wrap:wrap; gap:8px; font-size:0.8rem;">
                  ${r.checklist_items
                    .map(
                      (c) =>
                        `<span style="background:var(--bg-subtle); border:1px solid var(--border-subtle); padding:3px 8px; border-radius:6px;">✓ ${window.escapeHtml(
                          c.label
                        )}</span>`
                    )
                    .join("")}
                </div>`
              : "";

          return `
          <article class="item-card">
            <div class="item-header">
              <div>
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <strong>${window.escapeHtml(r.student_name)}</strong>
                  ${vBadge}
                  <span style="font-size:0.8rem; color:var(--text-muted);">on ${window.escapeHtml(
                    r.shift_title
                  )}</span>
                </div>
                <h4 style="font-size:1.08rem; margin-top:4px;">${window.escapeHtml(
                  r.milestone_title
                )}</h4>
              </div>
              <span class="status-label ${r.status}">${window.escapeHtml(
            r.status.replace(/_/g, " ")
          )}</span>
            </div>

            <div>
              <div style="display:flex; justify-content:space-between; font-size:0.82rem; margin-bottom:6px;">
                <span>Reported Progress</span>
                <strong class="mono">${r.progress_percent}% · ${r.hours_logged} hrs</strong>
              </div>
              <div class="progress-track">
                <div class="progress-fill" style="width:${r.progress_percent}%;"></div>
              </div>
            </div>

            <p style="font-size:0.88rem; color:var(--text-secondary);">${window.escapeHtml(
              r.work_summary
            )}</p>
            ${checklistHtml}
            ${
              r.deliverables_url
                ? `<a href="${window.escapeHtml(
                    r.deliverables_url
                  )}" target="_blank" rel="noopener noreferrer" style="color:var(--brand-primary); font-size:0.82rem; font-weight:600;">Inspect Deliverable Link ↗</a>`
                : ""
            }
            ${
              r.ai_summary
                ? `<div class="notice notice-brand"><strong>AI Executive Audit:</strong> ${window.escapeHtml(
                    r.ai_summary
                  )}</div>`
                : ""
            }
            ${
              r.merchant_feedback
                ? `<div class="notice ${
                    r.status === "approved" ? "notice-emerald" : "notice-amber"
                  }"><strong>Your Review:</strong> ${window.escapeHtml(r.merchant_feedback)}</div>`
                : ""
            }

            <div style="display:flex; gap:10px; flex-wrap:wrap; border-top:1px solid var(--border-subtle); padding-top:12px;">
              <button type="button" class="btn btn-primary btn-sm open-review-btn" data-report-id="${
                r.id
              }" data-title="${window.escapeHtml(r.milestone_title)}" data-student="${window.escapeHtml(
            r.student_name
          )}">Review / Approve Milestone</button>
              <button type="button" class="btn btn-outline btn-sm ai-summary-btn" data-report-id="${
                r.id
              }">Generate AI Executive Summary</button>
            </div>
          </article>`;
        })
        .join("");

      listEl.querySelectorAll(".open-review-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          activeReviewReportId = Number(btn.dataset.reportId);
          document.getElementById("reviewModalMeta").textContent = `Report #${activeReviewReportId} · ${btn.dataset.student} — ${btn.dataset.title}`;
          document.getElementById("reviewFeedback").value = "";
          document.getElementById("reviewModal").classList.remove("hidden");
        });
      });

      listEl.querySelectorAll(".ai-summary-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          btn.textContent = "Summarizing...";
          try {
            await apiFetch(`/api/reports/${btn.dataset.reportId}/ai-summary`, {
              method: "POST",
              headers: authHeaders(),
            });
            window.psToast("AI executive summary added.", "success");
            loadMerchantReports();
          } catch (err) {
            window.psToast(err.message, "error");
            btn.disabled = false;
            btn.textContent = "Generate AI Executive Summary";
          }
        });
      });

      window.psI18n.translateDynamic(listEl);
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  function renderMerchantPlanCard() {
    if (!currentUser) return;
    const badge = document.getElementById("merchantPlanBadge");
    const summary = document.getElementById("merchantPlanSummary");
    const upiInput = document.getElementById("mWalletAutopayUpi");
    const appSelect = document.getElementById("mWalletAutopayApp");
    const toggleBtn = document.getElementById("toggleMerchantAutopayBtn");
    if (!badge || !summary) return;

    if (upiInput && currentUser.autopay_upi_id && !upiInput.value) {
      upiInput.value = currentUser.autopay_upi_id;
    }
    if (appSelect && currentUser.autopay_upi_app) {
      appSelect.value = currentUser.autopay_upi_app;
    }

    const isExpired = currentUser.subscription_status === "expired" || currentUser.subscription_status === "inactive";
    if (isExpired) {
      badge.textContent = "Expired — Renew ₹100/yr";
      badge.className = "status-label blocked";
    } else if (currentUser.subscription_plan === "merchant_year1_free") {
      badge.textContent = `Year 1 Free · ${currentUser.subscription_days_remaining}d left`;
      badge.className = "status-label verified";
    } else {
      badge.textContent = `Annual ₹100/yr · ${currentUser.subscription_days_remaining}d left`;
      badge.className = "status-label verified";
    }

    const autopayLine = currentUser.autopay_enabled
      ? `UPI Auto-Pay Mandate <strong class="mono">${window.escapeHtml(
          currentUser.autopay_mandate_id || "ACTIVE"
        )}</strong> active on <strong class="mono">${window.escapeHtml(
          currentUser.autopay_upi_id || ""
        )}</strong> (${window.escapeHtml(currentUser.autopay_upi_app || "UPI")}).`
      : currentUser.autopay_upi_id
      ? `UPI Auto-Pay on <strong class="mono">${window.escapeHtml(
          currentUser.autopay_upi_id
        )}</strong> is paused.`
      : "No Auto-Pay mandate set yet. Add a UPI ID for automatic ₹100/year renewal after Year 1.";

    summary.innerHTML = `${
      isExpired
        ? "Renew at ₹100/year (365 days) to unlock vacancy publishing."
        : `Your Merchant Console is active (${currentUser.subscription_days_remaining} days remaining). After Year 1 Free, renewal is ₹100/year.`
    } ${autopayLine}`;

    if (toggleBtn) {
      if (currentUser.autopay_upi_id) {
        toggleBtn.classList.remove("hidden");
        toggleBtn.textContent = currentUser.autopay_enabled ? "Pause Auto-Pay" : "Resume Auto-Pay";
      } else {
        toggleBtn.classList.add("hidden");
      }
    }
  }

  // --- MERCHANT UPI WALLET & UNIVERSAL QR SCANNER ---
  async function loadMerchantWallet() {
    try {
      const [walletData, qrData] = await Promise.all([
        apiFetch("/api/payments/wallet", { headers: authHeaders() }),
        apiFetch("/api/payments/wallet/receive-qr", { headers: authHeaders() }),
      ]);
      currentUser = walletData.user;
      renderUserChrome();
      renderMerchantPlanCard();

      const qrImg = document.getElementById("merchantReceiveQrImg");
      if (qrImg && qrData.qr_data_url) {
        qrImg.src = qrData.qr_data_url;
        qrImg.dataset.downloadHref = qrData.qr_data_url;
      }
      const upiLbl = document.getElementById("merchantReceiveUpiLabel");
      if (upiLbl) upiLbl.textContent = qrData.upi_id || "";

      const txs = walletData.transactions || [];
      const txEl = document.getElementById("merchantWalletTxList");
      if (!txEl) return;
      if (!txs.length) {
        txEl.innerHTML = `<p style="color:var(--text-secondary); font-size:0.88rem;">No Merchant UPI transactions yet. Add funds or scan a student QR code to make an instant payout.</p>`;
        return;
      }

      txEl.innerHTML = txs
        .map((t) => {
          const isCredit = t.tx_type === "credit";
          return `
          <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; padding:12px 14px; border:1px solid var(--border-subtle); border-radius:10px; flex-wrap:wrap;">
            <div>
              <div style="font-weight:600; font-size:0.9rem;">${window.escapeHtml(t.title)}</div>
              <div class="mono" style="font-size:0.75rem; color:var(--text-muted);">
                ${window.escapeHtml(t.tx_ref)}${
            t.utr_number ? ` · UTR: ${window.escapeHtml(t.utr_number)}` : ""
          } · ${window.escapeHtml(t.created_at)}
              </div>
            </div>
            <div class="mono" style="font-weight:800; font-size:1rem; color:${
              isCredit ? "var(--emerald)" : "var(--text-primary)"
            };">
              ${isCredit ? "+" : "-"}₹${Number(t.amount).toFixed(0)}
            </div>
          </div>`;
        })
        .join("");
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  async function openMerchantPaymentModal(purpose) {
    const modal = document.getElementById("merchantPaymentModal");
    const title = document.getElementById("mPayModalTitle");
    const amtWrap = document.getElementById("mTopupAmountWrap");
    const autopayWrap = document.getElementById("mGwAutopayWrap");
    activeMerchantOrder = null;
    document.getElementById("mPayCheckoutBody").classList.add("hidden");
    modal.classList.remove("hidden");

    if (purpose === "merchant_annual_100") {
      if (title) title.textContent = "Merchant Annual Membership — ₹100 / Year (365 Days)";
      amtWrap?.classList.add("hidden");
      autopayWrap?.classList.remove("hidden");
      const senderIn = document.getElementById("mCheckoutSenderUpi");
      if (senderIn && currentUser?.autopay_upi_id) senderIn.value = currentUser.autopay_upi_id;
      await createMerchantOrder("merchant_annual_100", 100);
    } else {
      if (title) title.textContent = "Add Funds to Merchant UPI Wallet";
      amtWrap?.classList.remove("hidden");
      autopayWrap?.classList.add("hidden");
    }
  }

  async function createMerchantOrder(purpose, amount) {
    try {
      const order = await apiFetch("/api/payments/gateway/create-order", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ purpose, amount }),
      });
      activeMerchantOrder = order;

      if (order.mode === "live_razorpay") {
        if (typeof window.Razorpay !== "function" && window.psLoadExternalScript) {
          await window.psLoadExternalScript("https://checkout.razorpay.com/v1/checkout.js");
        }
      }
      if (order.mode === "live_razorpay" && typeof window.Razorpay === "function") {
        const rzp = new window.Razorpay({
          key: order.key_id,
          amount: order.amount_paise,
          currency: order.currency,
          name: "PocketShift Merchant Console",
          description:
            purpose === "merchant_annual_100"
              ? "₹100/Year Merchant Annual Plan (365 Days)"
              : "Merchant UPI Wallet Top-Up",
          order_id: order.order_id,
          prefill: order.customer,
          theme: { color: "#10B981" },
          handler: async function (response) {
            try {
              const verified = await apiFetch("/api/payments/gateway/verify", {
                method: "POST",
                headers: authHeaders(),
                body: JSON.stringify({
                  order_id: response.razorpay_order_id,
                  payment_id: response.razorpay_payment_id,
                  signature: response.razorpay_signature,
                  upi_app: "Razorpay",
                  enable_autopay: Boolean(document.getElementById("mGwEnableAutopayCheck")?.checked),
                }),
              });
              currentUser = verified.user;
              renderUserChrome();
              loadMerchantWallet();
              document.getElementById("merchantPaymentModal").classList.add("hidden");
              window.psToast(verified.message, "success");
            } catch (err) {
              window.psToast(err.message, "error");
            }
          },
        });
        rzp.open();
        return;
      }

      document.getElementById("mCheckoutOrderId").textContent = order.order_id;
      document.getElementById("mCheckoutAmount").textContent = `₹${Number(order.amount).toFixed(0)}`;
      document.getElementById("mCheckoutQrImg").src = order.upi_qr_data_url || "";
      document.getElementById("mCheckoutMerchantUpi").textContent = order.merchant_upi_id || "";
      document.getElementById("mLinkGpay").href = order.app_links?.gpay || order.upi_intent_url;
      document.getElementById("mLinkPhonepe").href = order.app_links?.phonepe || order.upi_intent_url;
      document.getElementById("mLinkPaytm").href = order.app_links?.paytm || order.upi_intent_url;
      document.getElementById("mLinkBhim").href = order.app_links?.bhim || order.upi_intent_url;
      document.getElementById("mCheckoutUtrInput").value = "";
      document.getElementById("mPayCheckoutBody").classList.remove("hidden");
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  function parseMerchantScannedUpi(raw) {
    const text = String(raw || "").trim();
    if (!text) return null;
    if (text.toLowerCase().startsWith("upi://")) {
      try {
        const q = text.split("?")[1] || "";
        const params = new URLSearchParams(q);
        const pa = (params.get("pa") || "").trim();
        const am = params.get("am");
        const tn = (params.get("tn") || "").trim();
        const pn = (params.get("pn") || "").trim();
        if (pa.includes("@")) {
          return {
            upiId: pa,
            amount: am && Number(am) > 0 ? Number(am) : null,
            note: tn || (pn ? `Payout to ${pn}` : "Merchant UPI Payout"),
          };
        }
      } catch {}
    }
    const match = text.match(/[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}/);
    if (match) return { upiId: match[0], amount: null, note: "Merchant UPI Payout" };
    return null;
  }

  function stopMerchantQrCamera() {
    if (mQrRafId) {
      cancelAnimationFrame(mQrRafId);
      mQrRafId = null;
    }
    if (mQrStream) {
      mQrStream.getTracks().forEach((t) => t.stop());
      mQrStream = null;
    }
    const video = document.getElementById("mQrVideo");
    if (video) video.srcObject = null;
  }

  function applyMerchantDecodedQr(rawData) {
    const parsed = parseMerchantScannedUpi(rawData);
    if (!parsed) {
      document.getElementById("mQrScannerStatus").textContent =
        "QR detected, but it does not contain a valid UPI ID (pa=...@...). Try a UPI QR.";
      return false;
    }
    stopMerchantQrCamera();
    document.getElementById("merchantQrScannerModal").classList.add("hidden");
    switchView("viewMerchantWallet");
    document.getElementById("mPayRecipientUpi").value = parsed.upiId;
    if (parsed.amount) document.getElementById("mPayAmount").value = String(parsed.amount);
    if (parsed.note) document.getElementById("mPayNote").value = parsed.note;
    window.psToast(`QR Scanned! Payee UPI: ${parsed.upiId}`, "success");
    return true;
  }

  async function startMerchantQrCamera() {
    stopMerchantQrCamera();
    const statusEl = document.getElementById("mQrScannerStatus");
    const video = document.getElementById("mQrVideo");
    const canvas = document.getElementById("mQrDecodeCanvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });

    if (typeof window.jsQR !== "function") {
      statusEl.textContent = "QR decoder unavailable. Please reload.";
      return;
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      statusEl.textContent = "Camera unavailable. Use 'Upload QR Image from Device' below.";
      return;
    }
    try {
      statusEl.textContent = "Requesting camera access...";
      mQrStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false,
      });
      video.srcObject = mQrStream;
      await video.play();
      statusEl.textContent = "Camera live — align student or bank UPI QR code inside the frame.";

      const tick = () => {
        if (!mQrStream) return;
        if (video.readyState === video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = window.jsQR(imgData.data, imgData.width, imgData.height, {
            inversionAttempts: "attemptBoth",
          });
          if (code && code.data && applyMerchantDecodedQr(code.data)) return;
        }
        mQrRafId = requestAnimationFrame(tick);
      };
      mQrRafId = requestAnimationFrame(tick);
    } catch {
      statusEl.textContent =
        "Camera permission blocked or no camera detected. Use 'Upload QR Image from Device' below.";
    }
  }

  function decodeMerchantQrFromFile(file) {
    if (!file || typeof window.jsQR !== "function") return;
    const statusEl = document.getElementById("mQrScannerStatus");
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.getElementById("mQrDecodeCanvas");
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        const scale = Math.min(1, 900 / Math.max(img.width, img.height));
        canvas.width = Math.max(1, Math.round(img.width * scale));
        canvas.height = Math.max(1, Math.round(img.height * scale));
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = window.jsQR(imgData.data, imgData.width, imgData.height, {
          inversionAttempts: "attemptBoth",
        });
        if (code && code.data) applyMerchantDecodedQr(code.data);
        else {
          statusEl.textContent = "No QR code detected in that image. Upload a clearer UPI QR.";
          window.psToast("No QR code found in the selected image.", "warning");
        }
      };
      img.src = String(reader.result || "");
    };
    reader.readAsDataURL(file);
  }

  // --- INTERACTIVE KYC FLOWCHART ---
  function updateKycFlowSteps() {
    const s1 = document.getElementById("kycStep1Pill");
    const s2 = document.getElementById("kycStep2Pill");
    const s3 = document.getElementById("kycStep3Pill");
    const s4 = document.getElementById("kycStep4Pill");
    const isVerified = Boolean(currentUser?.kyc_verified && currentUser?.kyc_status === "verified");
    const isPending = currentUser?.kyc_status === "pending";

    [s1, s2, s3, s4].forEach((el) => el?.classList.remove("active", "done"));
    if (isVerified) {
      [s1, s2, s3, s4].forEach((el) => el?.classList.add("done"));
      return;
    }
    if (isPending) {
      [s1, s2, s3].forEach((el) => el?.classList.add("done"));
      s4?.classList.add("active");
      return;
    }
    if (selectedKycDocType) {
      s1?.classList.add("done");
      s2?.classList.add("done");
      s3?.classList.add("active");
    } else if (kycFlowOpen) {
      s1?.classList.add("done");
      s2?.classList.add("active");
    } else {
      s1?.classList.add("active");
    }
  }

  function selectKycDocument(docType) {
    const meta = KYC_DOC_META[docType];
    if (!meta) return;
    selectedKycDocType = docType;
    kycFlowOpen = true;

    document.getElementById("kycFlowOptions")?.classList.remove("hidden");
    document.getElementById("kycFlowOpenBtn")?.setAttribute("aria-expanded", "true");
    const chev = document.getElementById("kycFlowChevron");
    if (chev) chev.textContent = "Opened ▴";

    document.querySelectorAll("#kycFlowOptions .kyc-doc-tile").forEach((tile) => {
      tile.classList.toggle("selected", tile.dataset.docType === docType);
    });

    const drawer = document.getElementById("kycFlowInputDrawer");
    drawer?.classList.remove("hidden");
    document.getElementById("kycSelectedBadge").textContent = "Chosen Government ID";
    document.getElementById("kycSelectedTitle").textContent = meta.title;
    document.getElementById("kycOriginalNumberLabel").textContent = meta.label;
    const input = document.getElementById("kycOriginalNumberInput");
    input.placeholder = meta.placeholder;
    input.maxLength = meta.maxlength;
    input.value = "";
    document.getElementById("kycOriginalNumberHint").textContent = meta.hint;
    input.focus();
    updateKycFlowSteps();
  }

  async function loadKycStatus() {
    try {
      const data = await apiFetch("/api/auth/kyc-status", { headers: authHeaders() });
      currentUser = data.user;
      renderUserChrome();

      const isVerified = Boolean(data.kyc_verified && data.kyc_status === "verified");
      document.getElementById("kycHeaderVerifiedBadge").innerHTML = window.psVerifiedBadgeHtml(
        isVerified,
        { label: "Verified Merchant" }
      );

      const pill = document.getElementById("kycStatusPill");
      pill.textContent = data.kyc_status.replace(/_/g, " ");
      pill.className = `status-label ${
        isVerified ? "verified" : data.kyc_status === "pending" ? "pending" : "blocked"
      }`;

      const banner = document.getElementById("kycStatusBanner");
      banner.className = `notice ${
        isVerified ? "notice-emerald" : data.kyc_status === "pending" ? "notice-amber" : "notice-brand"
      }`;
      banner.textContent =
        data.kyc_provider_message ||
        "Tap the flowchart below, choose one government ID (Aadhaar, PAN, or Driving Licence), and enter its original number.";

      const docs = data.kyc_documents || {};
      const tileMap = [
        ["aadhaar", "tileAadhaarStatus", docs.aadhaar],
        ["pan", "tilePanStatus", docs.pan],
        ["driving_license", "tileDlStatus", docs.driving_license],
      ];
      tileMap.forEach(([_key, elId, doc]) => {
        const el = document.getElementById(elId);
        if (!el) return;
        if (doc && doc.status && doc.status !== "not_submitted") {
          el.textContent = `${String(doc.status).toUpperCase()} · ${doc.masked_number || ""}`;
          el.style.color = doc.status === "verified" ? "var(--emerald)" : "var(--amber)";
        } else {
          el.textContent = "Tap to select";
          el.style.color = "var(--text-muted)";
        }
      });

      const linkedBox = document.getElementById("kycLinkedSummary");
      const chosenKey = data.user?.kyc_selected_doc_type;
      const chosenDoc = chosenKey ? docs[chosenKey] : null;
      if (linkedBox) {
        if (chosenDoc && chosenDoc.masked_number) {
          linkedBox.classList.remove("hidden");
          linkedBox.className = `notice ${isVerified ? "notice-emerald" : "notice-brand"}`;
          const proofParts = [];
          if (data.has_kyc_photo_proof) proofParts.push("Front Photo: <strong>Uploaded ✓</strong>");
          if (data.has_kyc_back_photo_proof) proofParts.push("Back Photo: <strong>Uploaded ✓</strong>");
          if (data.has_business_proof) proofParts.push("Business Proof: <strong>Uploaded ✓</strong>");
          const proofText = proofParts.length ? ` · ${proofParts.join(" · ")}` : "";
          const bizText = data.business_reg_number
            ? ` · Reg: <span class="mono">${window.escapeHtml(
                (data.business_reg_type || "REG").toUpperCase()
              )} ${window.escapeHtml(data.business_reg_number)}</span>`
            : "";
          linkedBox.innerHTML = `<strong>Submitted ID:</strong> ${window.escapeHtml(
            KYC_DOC_META[chosenKey]?.title || chosenKey
          )} (<span class="mono">${window.escapeHtml(chosenDoc.masked_number)}</span>)${bizText}${proofText} · Ref: <span class="mono">${window.escapeHtml(
            data.kyc_provider_ref || "N/A"
          )}</span>`;
        } else {
          linkedBox.classList.add("hidden");
        }
      }

      const rejectedBox = document.getElementById("kycRejectedBox");
      if (rejectedBox) {
        if (data.kyc_status === "rejected" || data.kyc_status === "resubmission_requested") {
          rejectedBox.classList.remove("hidden");
          const rHint = document.getElementById("kycRejectedHint");
          if (rHint) {
            const note = chosenDoc?.review_note || data.user?.kyc_review_note || "";
            const prefix = data.kyc_status === "resubmission_requested" ? "Resubmission requested" : "Reason";
            rHint.textContent = note
              ? `${prefix}: ${note}. Please upload a clear, unedited photo of your valid ID above to resubmit.`
              : "Please upload a clear, unedited photo of your valid ID above to resubmit for admin review.";
          }
        } else {
          rejectedBox.classList.add("hidden");
        }
      }

      const pendingBox = document.getElementById("kycPendingBox");
      if (data.kyc_status === "pending") {
        pendingBox.classList.remove("hidden");
        document.getElementById("kycPendingHint").textContent =
          `Your ID & photo proof are queued for manual review in the private PocketShift Admin Panel (Ref: ${data.kyc_provider_ref || ""}). Uploading does not automatically verify your identity.`;
      } else {
        pendingBox.classList.add("hidden");
      }

      updateKycFlowSteps();
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  async function init() {
    await window.psI18n.initLanguageSelector("headerLangSelect", "ps_merchant_lang", async (lang) => {
      if (token) {
        try {
          await apiFetch("/api/auth/set-language", {
            method: "POST",
            headers: authHeaders(),
            body: JSON.stringify({ preferred_lang: lang }),
          });
        } catch {}
      }
    });

    const today = new Date().toISOString().split("T")[0];
    const offDate = document.getElementById("offDate");
    offDate.min = today;
    offDate.value = today;

    // Presets
    document.querySelectorAll("#offRolePresets .preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("offTitle").value = btn.dataset.val || "";
      });
    });
    document.querySelectorAll("#onRolePresets .preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("onTitle").value = btn.dataset.val || "";
      });
    });

    // Auth Tabs & Password Toggles
    window.psWirePasswordToggles();

    document.getElementById("tabMerchantRegisterBtn")?.addEventListener("click", () => {
      document.getElementById("tabMerchantRegisterBtn").classList.add("active");
      document.getElementById("tabMerchantLoginBtn").classList.remove("active");
      document.getElementById("merchantRegisterBox").classList.remove("hidden");
      document.getElementById("merchantLoginBox").classList.add("hidden");
    });

    document.getElementById("tabMerchantLoginBtn")?.addEventListener("click", () => {
      document.getElementById("tabMerchantLoginBtn").classList.add("active");
      document.getElementById("tabMerchantRegisterBtn").classList.remove("active");
      document.getElementById("merchantLoginBox").classList.remove("hidden");
      document.getElementById("merchantRegisterBox").classList.add("hidden");
    });

    // Terms & Conditions modal + Year 2 Auto-Pay toggle
    document.getElementById("openMerchantTermsBtn")?.addEventListener("click", (e) => {
      e.preventDefault();
      window.psOpenTermsModal("Merchant");
    });
    const shopAutopayCheck = document.getElementById("shopAutopayCheck");
    const shopAutopayFields = document.getElementById("shopAutopayFields");
    shopAutopayCheck?.addEventListener("change", () => {
      shopAutopayFields?.classList.toggle("hidden", !shopAutopayCheck.checked);
    });

    // Merchant Registration (Year 1 Free + Mandatory T&C + Optional Year 2 Auto-Pay)
    document.getElementById("merchantRegisterBtn")?.addEventListener("click", async () => {
      const password = document.getElementById("shopPassword").value;
      const confirmPassword = document.getElementById("shopConfirmPassword").value;
      const termsAccepted = Boolean(document.getElementById("shopTermsCheck")?.checked);
      const autopayEnabled = Boolean(document.getElementById("shopAutopayCheck")?.checked);
      const autopayUpiId = (document.getElementById("shopAutopayUpi")?.value || "").trim();
      const autopayUpiApp = document.getElementById("shopAutopayApp")?.value || "GPay";

      if (!termsAccepted) {
        window.psToast("Please read and accept the PocketShift Terms & Conditions before registering.", "warning");
        return;
      }
      if (autopayEnabled && (!autopayUpiId.includes("@") || autopayUpiId.length < 5)) {
        window.psToast("Enter a valid Business Auto-Pay UPI ID (e.g., business@okicici) or uncheck Auto-Pay.", "warning");
        return;
      }
      if (!password || password.length < 8) {
        window.psToast("Please create a password of at least 8 characters with letters and numbers.", "warning");
        return;
      }
      if (password !== confirmPassword) {
        window.psToast("Password and Confirm Password do not match.", "error");
        return;
      }
      const waProof = window.psReverseOtp ? window.psReverseOtp.getProof("merchantReverseOtpBox") : {};
      if (waProof.required && !waProof.verified) {
        window.psToast("Please verify your business phone via WhatsApp before registering.", "warning");
        return;
      }
      try {
        const data = await apiFetch("/api/auth/merchant-register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            business_name: document.getElementById("shopBizName").value,
            name: document.getElementById("shopOwnerName").value,
            phone: document.getElementById("shopPhone").value,
            phone_country_code: waProof.phone_country_code || "IN",
            wa_verify_id: waProof.wa_verify_id || "",
            wa_claim_token: waProof.wa_claim_token || "",
            email: document.getElementById("shopEmail").value,
            location: document.getElementById("shopLocation").value,
            password,
            terms_accepted: true,
            autopay_enabled: autopayEnabled,
            autopay_upi_id: autopayEnabled ? autopayUpiId : "",
            autopay_upi_app: autopayUpiApp,
            preferred_lang: window.psI18n.getCurrentLang(),
          }),
        });
        if (window.psReverseOtp) window.psReverseOtp.reset("merchantReverseOtpBox");
        token = data.access_token;
        localStorage.setItem(TOKEN_KEY, token);
        currentUser = data.user;
        document.getElementById("shopPassword").value = "";
        document.getElementById("shopConfirmPassword").value = "";
        window.psToast(
          "Merchant account created (Year 1 Free · ₹100/year from Year 2)! Complete KYC with photo proof to publish vacancies.",
          "success"
        );
        showDashboard();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    if (window.psReverseOtp) {
      window.psReverseOtp.init({
        containerId: "merchantReverseOtpBox",
        phoneInputId: "shopPhone",
        role: "shopkeeper",
      });
    }

    // Merchant Returning Login (Phone/Email + Password)
    document.getElementById("merchantLoginBtn")?.addEventListener("click", async () => {
      const identifier = (document.getElementById("merchantLoginIdentifier").value || "").trim();
      const password = document.getElementById("merchantLoginPassword").value;
      if (!identifier || !password) {
        window.psToast("Enter your registered business phone/email and password.", "warning");
        return;
      }
      try {
        const data = await apiFetch("/api/auth/merchant-login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            identifier,
            password,
            preferred_lang: window.psI18n.getCurrentLang(),
          }),
        });
        token = data.access_token;
        localStorage.setItem(TOKEN_KEY, token);
        currentUser = data.user;
        document.getElementById("merchantLoginPassword").value = "";
        window.psToast("Welcome back to PocketShift Merchant Console!", "success");
        showDashboard();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Strict Google Sign-In (Requires verified Google Identity token, lazy-loaded when configured)
    document.getElementById("googleMerchantBtn").addEventListener("click", async () => {
      try {
        if (!window.google?.accounts?.id && window.psLoadExternalScript) {
          const gCfg = await apiFetch("/api/auth/google-config");
          if (gCfg?.google_client_id) {
            await window.psLoadExternalScript("https://accounts.google.com/gsi/client");
            if (window.google?.accounts?.id) {
              window.google.accounts.id.initialize({
                client_id: gCfg.google_client_id,
                callback: async (resp) => {
                  try {
                    const data = await apiFetch("/api/auth/google-signin", {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({
                        role: "shopkeeper",
                        id_token: resp.credential,
                        preferred_lang: window.psI18n.getCurrentLang(),
                      }),
                    });
                    token = data.access_token;
                    localStorage.setItem(TOKEN_KEY, token);
                    currentUser = data.user;
                    window.psToast("Google Sign-In verified!", "success");
                    showDashboard();
                  } catch (err) {
                    window.psToast(err.message, "error");
                  }
                },
              });
            }
          }
        }
      } catch {}
      if (window.google?.accounts?.id) {
        window.google.accounts.id.prompt();
        window.psToast("Complete verification in the Google Sign-In popup.", "info");
      } else {
        window.psToast(
          "Google Sign-In requires Google OAuth to be configured. Please sign in with your business phone/email and password.",
          "warning"
        );
      }
    });

    // Navigation & Drawer
    document.getElementById("logoutBtn").addEventListener("click", () => {
      if (window.psSupportSession?.isActive?.()) {
        window.psSupportSession.exitSession();
        return;
      }
      localStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem("ps_admin_entry_active");
      token = "";
      currentUser = null;
      showAuth();
      window.psToast("Logged out.", "info");
    });

    // Merchant Edit Profile Modal Events
    document.getElementById("openMerchantEditProfileBtn")?.addEventListener("click", () => {
      if (!currentUser) return;
      document.getElementById("editShopBizName").value = currentUser.business_name || "";
      document.getElementById("editShopOwnerName").value = currentUser.name || "";
      document.getElementById("editShopPhone").value = currentUser.phone || "";
      document.getElementById("editShopEmail").value = currentUser.email || "";
      document.getElementById("editShopLocation").value = currentUser.location || "";
      document.getElementById("editShopAutopayUpi").value = currentUser.autopay_upi_id || "";
      document.getElementById("editMerchantProfileModal")?.classList.remove("hidden");
    });
    document.getElementById("closeEditMerchantProfileBtn")?.addEventListener("click", () => {
      document.getElementById("editMerchantProfileModal")?.classList.add("hidden");
    });
    document.getElementById("cancelEditMerchantProfileBtn")?.addEventListener("click", () => {
      document.getElementById("editMerchantProfileModal")?.classList.add("hidden");
    });
    document.getElementById("saveMerchantProfileBtn")?.addEventListener("click", async () => {
      const btn = document.getElementById("saveMerchantProfileBtn");
      if (btn) btn.disabled = true;
      try {
        const resp = await apiFetch("/api/auth/update-profile", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            business_name: document.getElementById("editShopBizName").value,
            name: document.getElementById("editShopOwnerName").value,
            phone: document.getElementById("editShopPhone").value,
            email: document.getElementById("editShopEmail").value,
            location: document.getElementById("editShopLocation").value,
            autopay_upi_id: document.getElementById("editShopAutopayUpi").value,
          }),
        });
        currentUser = resp.user;
        renderUserChrome();
        document.getElementById("editMerchantProfileModal")?.classList.add("hidden");
        window.psToast(resp.message || "Merchant profile updated!", "success");
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    document.getElementById("mobileMenuBtn").addEventListener("click", () => {
      document.getElementById("workspaceSidebar").classList.toggle("open");
      document.getElementById("drawerOverlay").classList.toggle("open");
    });
    document.getElementById("drawerOverlay").addEventListener("click", closeMobileDrawer);
    document.querySelectorAll(".sidebar-btn[data-view], .mobile-nav-btn[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.getElementById("quickOfflineBtn").addEventListener("click", () => switchView("viewOfflinePost"));
    document.getElementById("quickMerchantUpiBtn")?.addEventListener("click", () => switchView("viewMerchantWallet"));
    document.getElementById("renewMerchantPlanBtn")?.addEventListener("click", () => openMerchantPaymentModal("merchant_annual_100"));
    document.getElementById("renewMerchantPlanCardBtn")?.addEventListener("click", () => openMerchantPaymentModal("merchant_annual_100"));
    document.getElementById("quickReportsBtn").addEventListener("click", () => switchView("viewProgress"));

    // Merchant Auto-Pay Management Controls
    document.getElementById("saveMerchantAutopayBtn")?.addEventListener("click", async () => {
      const autopay_upi_id = (document.getElementById("mWalletAutopayUpi")?.value || "").trim();
      const upi_app = document.getElementById("mWalletAutopayApp")?.value || "GPay";
      try {
        const resp = await apiFetch("/api/payments/autopay/setup", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ autopay_upi_id, upi_app }),
        });
        currentUser = resp.user;
        renderMerchantPlanCard();
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("toggleMerchantAutopayBtn")?.addEventListener("click", async () => {
      try {
        const resp = await apiFetch("/api/payments/autopay/toggle", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ enabled: !currentUser?.autopay_enabled }),
        });
        currentUser = resp.user;
        renderMerchantPlanCard();
        window.psToast(resp.message, "info");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Merchant UPI Payment Events
    document.getElementById("downloadMerchantQrBtn")?.addEventListener("click", () => {
      const img = document.getElementById("merchantReceiveQrImg");
      if (!img?.dataset.downloadHref) return;
      const a = document.createElement("a");
      a.href = img.dataset.downloadHref;
      a.download = `pocketshift_merchant_qr_${currentUser?.phone || "merchant"}.png`;
      a.click();
    });

    document.getElementById("openMerchantTopupBtn")?.addEventListener("click", () => {
      openMerchantPaymentModal("wallet_topup");
    });

    document.getElementById("closeMerchantPayModalBtn")?.addEventListener("click", () => {
      document.getElementById("merchantPaymentModal").classList.add("hidden");
    });

    document.getElementById("createMerchantTopupBtn")?.addEventListener("click", () => {
      const amt = Number(document.getElementById("mTopupAmountInput").value);
      createMerchantOrder("wallet_topup", amt);
    });

    document.getElementById("verifyMerchantUtrBtn")?.addEventListener("click", async () => {
      if (!activeMerchantOrder) return;
      try {
        const resp = await apiFetch("/api/payments/gateway/verify", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            order_id: activeMerchantOrder.order_id,
            utr_number: document.getElementById("mCheckoutUtrInput").value,
            upi_app: document.getElementById("mCheckoutUpiApp").value,
            sender_upi_id: document.getElementById("mCheckoutSenderUpi").value,
            enable_autopay: Boolean(document.getElementById("mGwEnableAutopayCheck")?.checked),
          }),
        });
        if (resp.user) currentUser = resp.user;
        renderUserChrome();
        loadMerchantWallet();
        const pendBox = document.getElementById("merchantCheckoutPendingBox");
        if (resp.status === "pending_review") {
          if (pendBox) {
            pendBox.classList.remove("hidden");
            pendBox.innerHTML = `<strong>Waiting for Admin Approval:</strong> ${window.escapeHtml(
              resp.message || "Your UTR has been submitted and is waiting for manual admin review."
            )}`;
          }
          window.psToast(resp.message || "UTR submitted for admin approval.", "info");
        } else {
          pendBox?.classList.add("hidden");
          document.getElementById("merchantPaymentModal").classList.add("hidden");
          window.psToast(resp.message, "success");
        }
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Merchant Account Deletion
    document.getElementById("deleteMerchantAccountBtn")?.addEventListener("click", async () => {
      const password = document.getElementById("deleteMerchantAccountPwd")?.value || "";
      if (!password) {
        window.psToast("Enter your account password to confirm deletion.", "warning");
        return;
      }
      try {
        const resp = await apiFetch("/api/auth/delete-account", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ password }),
        });
        localStorage.removeItem(TOKEN_KEY);
        token = "";
        currentUser = null;
        document.getElementById("editMerchantProfileModal")?.classList.add("hidden");
        window.psToast(resp.message || "Your merchant account and personal data have been deleted.", "info");
        showAuth();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Merchant Safety Report / Block Student Modal
    let activeMerchantSafetyTarget = null;
    function openMerchantSafetyModal(targetUserId, targetName, shiftId) {
      activeMerchantSafetyTarget = { targetUserId, targetName, shiftId };
      const meta = document.getElementById("merchantSafetyTargetMeta");
      if (meta) {
        meta.textContent = `Reporting student: ${targetName}${shiftId ? ` (Shift #${shiftId})` : ""}`;
      }
      const desc = document.getElementById("merchantSafetyDesc");
      if (desc) desc.value = "";
      const blk = document.getElementById("merchantSafetyAlsoBlock");
      if (blk) blk.checked = false;
      document.getElementById("merchantSafetyModal")?.classList.remove("hidden");
    }
    const closeMerchantSafetyModal = () => {
      document.getElementById("merchantSafetyModal")?.classList.add("hidden");
      activeMerchantSafetyTarget = null;
    };
    document.getElementById("closeMerchantSafetyModalBtn")?.addEventListener("click", closeMerchantSafetyModal);
    document.getElementById("cancelMerchantSafetyBtn")?.addEventListener("click", closeMerchantSafetyModal);
    document.getElementById("submitMerchantSafetyBtn")?.addEventListener("click", async () => {
      if (!activeMerchantSafetyTarget) return;
      const category = document.getElementById("merchantSafetyCategory")?.value || "other";
      const description = (document.getElementById("merchantSafetyDesc")?.value || "").trim();
      const alsoBlock = Boolean(document.getElementById("merchantSafetyAlsoBlock")?.checked);
      if (description.length < 5) {
        window.psToast("Please describe the issue briefly before submitting.", "warning");
        return;
      }
      try {
        const resp = await apiFetch("/api/safety/report", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            target_user_id: activeMerchantSafetyTarget.targetUserId,
            shift_id: activeMerchantSafetyTarget.shiftId || null,
            category,
            description,
          }),
        });
        if (alsoBlock) {
          await apiFetch("/api/safety/block", {
            method: "POST",
            headers: authHeaders(),
            body: JSON.stringify({
              target_user_id: activeMerchantSafetyTarget.targetUserId,
              reason: description.slice(0, 200),
            }),
          });
        }
        closeMerchantSafetyModal();
        window.psToast(resp.message || "Safety report submitted to Admin Team.", "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("sendMerchantUpiBtn")?.addEventListener("click", async () => {
      try {
        const resp = await apiFetch("/api/payments/wallet/send-upi", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            recipient_upi_id: document.getElementById("mPayRecipientUpi").value,
            amount: Number(document.getElementById("mPayAmount").value),
            note: document.getElementById("mPayNote").value,
          }),
        });
        currentUser = resp.user;
        const box = document.getElementById("merchantDirectPayLinksBox");
        if (box && resp.upi_intent_url) {
          box.classList.remove("hidden");
          box.innerHTML = `
            <div style="font-weight:700; margin-bottom:6px; color:var(--emerald);">✓ Free Direct Bank UPI Link Ready (₹0 Fee · Instant Student Bank Credit)</div>
            <div style="display:flex; gap:12px; align-items:center; flex-wrap:wrap; margin-bottom:8px;">
              ${
                resp.qr_data_url
                  ? `<img src="${resp.qr_data_url}" alt="Direct UPI QR" style="width:110px; height:110px; border-radius:8px; border:1px solid var(--border-subtle); background:#fff; padding:4px;" />`
                  : ""
              }
              <div style="flex:1; min-width:180px;">
                <div style="font-size:0.8rem; margin-bottom:8px;">Open in your UPI app to transfer straight to the student's bank account:</div>
                <div style="display:grid; grid-template-columns:repeat(2,1fr); gap:6px;">
                  <a href="${window.escapeHtml(resp.app_links?.gpay || resp.upi_intent_url)}" class="btn btn-primary btn-sm" data-no-i18n="true">Open GPay</a>
                  <a href="${window.escapeHtml(resp.app_links?.phonepe || resp.upi_intent_url)}" class="btn btn-indigo btn-sm" data-no-i18n="true">Open PhonePe</a>
                  <a href="${window.escapeHtml(resp.app_links?.paytm || resp.upi_intent_url)}" class="btn btn-outline btn-sm" data-no-i18n="true">Open Paytm</a>
                  <a href="${window.escapeHtml(resp.app_links?.bhim || resp.upi_intent_url)}" class="btn btn-outline btn-sm" data-no-i18n="true">BHIM / UPI</a>
                </div>
              </div>
            </div>`;
        }
        document.getElementById("mPayAmount").value = "";
        document.getElementById("mPayNote").value = "";
        loadMerchantWallet();
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Direct Bank UPI Shift Wage Modal Events
    document.getElementById("closeDirectWageModalBtn")?.addEventListener("click", () => {
      document.getElementById("directWageUpiModal")?.classList.add("hidden");
    });

    document.getElementById("confirmDirectWagePaidBtn")?.addEventListener("click", async () => {
      if (!activeDirectWageShiftId) return;
      const utr_number = (document.getElementById("dwOptionalUtrInput")?.value || "").trim();
      try {
        const resp = await apiFetch(`/api/shifts/${activeDirectWageShiftId}/complete`, {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ utr_number }),
        });
        document.getElementById("directWageUpiModal")?.classList.add("hidden");
        activeDirectWageShiftId = null;
        window.psToast(resp.message, "success");
        loadPostedShifts();
        loadMerchantWallet();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("openMerchantQrScannerBtn")?.addEventListener("click", () => {
      document.getElementById("merchantQrScannerModal").classList.remove("hidden");
      startMerchantQrCamera();
    });
    document.getElementById("closeMerchantQrBtn")?.addEventListener("click", () => {
      stopMerchantQrCamera();
      document.getElementById("merchantQrScannerModal").classList.add("hidden");
    });
    document.getElementById("mRetryCameraBtn")?.addEventListener("click", startMerchantQrCamera);
    document.getElementById("mQrFileUpload")?.addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) decodeMerchantQrFromFile(file);
      e.target.value = "";
    });

    // AI Draft Vacancy
    document.getElementById("aiDraftOfflineBtn").addEventListener("click", async () => {
      try {
        const draft = await apiFetch("/api/ai/draft-vacancy", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            job_mode: "offline",
            title: document.getElementById("offTitle").value,
            location: document.getElementById("offLocation").value,
            pay_amount: Number(document.getElementById("offPay").value || 0),
            language: window.psI18n.getCurrentLang(),
          }),
        });
        document.getElementById("offTitle").value = draft.title;
        document.getElementById("offDesc").value = draft.description;
        if (!document.getElementById("offPay").value) {
          document.getElementById("offPay").value = String(draft.suggested_pay);
        }
        document.getElementById("offTime").value = draft.suggested_timing;
        window.psToast("AI vacancy draft ready!", "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("aiDraftOnlineBtn").addEventListener("click", async () => {
      try {
        const draft = await apiFetch("/api/ai/draft-vacancy", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            job_mode: "online",
            title: document.getElementById("onTitle").value,
            pay_amount: Number(document.getElementById("onPay").value || 0),
            language: window.psI18n.getCurrentLang(),
          }),
        });
        document.getElementById("onTitle").value = draft.title;
        document.getElementById("onDesc").value = draft.description;
        if (!document.getElementById("onPay").value) {
          document.getElementById("onPay").value = String(draft.suggested_pay);
        }
        document.getElementById("onTime").value = draft.suggested_timing;
        window.psToast("AI online vacancy draft ready!", "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // AI Poster Upload, Drag-and-Drop, Re-Scan, Remove, and Lightbox
    [
      {
        mode: "offline",
        inputId: "offPosterFileInput",
        zoneId: "offPosterDropZone",
        rescanId: "offPosterRescanBtn",
        removeId: "offPosterRemoveBtn",
        previewImgId: "offPosterPreviewImg",
      },
      {
        mode: "online",
        inputId: "onPosterFileInput",
        zoneId: "onPosterDropZone",
        rescanId: "onPosterRescanBtn",
        removeId: "onPosterRemoveBtn",
        previewImgId: "onPosterPreviewImg",
      },
    ].forEach(({ mode, inputId, zoneId, rescanId, removeId, previewImgId }) => {
      const fileInput = document.getElementById(inputId);
      const dropZone = document.getElementById(zoneId);
      const rescanBtn = document.getElementById(rescanId);
      const removeBtn = document.getElementById(removeId);
      const previewImg = document.getElementById(previewImgId);

      fileInput?.addEventListener("change", (e) => {
        const file = e.target.files && e.target.files[0];
        if (file) handlePosterFileSelected(file, mode);
        e.target.value = "";
      });

      dropZone?.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropZone.style.borderColor = "var(--brand-primary)";
      });
      dropZone?.addEventListener("dragleave", () => {
        dropZone.style.borderColor = "rgba(79,70,229,0.4)";
      });
      dropZone?.addEventListener("drop", (e) => {
        e.preventDefault();
        dropZone.style.borderColor = "rgba(79,70,229,0.4)";
        const file = e.dataTransfer?.files && e.dataTransfer.files[0];
        if (file) handlePosterFileSelected(file, mode);
      });

      rescanBtn?.addEventListener("click", () => {
        const dataUrl = mode === "online" ? onlinePosterDataUrl : offlinePosterDataUrl;
        scanPosterWithAi(mode, dataUrl, "");
      });
      removeBtn?.addEventListener("click", () => {
        clearPosterPreview(mode);
        window.psToast("Poster removed.", "info");
      });
      previewImg?.addEventListener("click", () => {
        const dataUrl = mode === "online" ? onlinePosterDataUrl : offlinePosterDataUrl;
        if (dataUrl) openMerchantPosterLightbox(dataUrl, "Uploaded Job Poster");
      });
    });

    document.getElementById("closeMerchantPosterLightboxBtn")?.addEventListener("click", () => {
      document.getElementById("merchantPosterLightboxModal")?.classList.add("hidden");
    });
    document.getElementById("merchantPosterLightboxModal")?.addEventListener("click", (e) => {
      if (e.target === e.currentTarget) {
        e.currentTarget.classList.add("hidden");
      }
    });

    // Publish Offline & Online Vacancies (with Mandatory Platform Responsibility Disclaimer + Optional Poster Image)
    document.getElementById("publishOfflineBtn").addEventListener("click", async () => {
      const disclaimerChecked = Boolean(document.getElementById("offDisclaimerCheck")?.checked);
      if (!disclaimerChecked) {
        window.psToast(
          "Please read and check the Platform Responsibility Disclaimer box before posting a vacancy.",
          "warning"
        );
        return;
      }
      try {
        const resp = await apiFetch("/api/shifts/create", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            job_mode: "offline",
            title: document.getElementById("offTitle").value,
            pay_amount: Number(document.getElementById("offPay").value),
            shift_date: document.getElementById("offDate").value,
            shift_time: document.getElementById("offTime").value,
            location: document.getElementById("offLocation").value,
            description: document.getElementById("offDesc").value,
            required_skills: (document.getElementById("offSkills")?.value || "").trim(),
            vacancies_count: Math.max(1, Math.min(50, Number(document.getElementById("offVacancies")?.value) || 1)),
            is_urgent_sos: document.getElementById("offUrgent").checked,
            poster_image: offlinePosterDataUrl || null,
            disclaimer_accepted: true,
          }),
        });
        window.psToast(resp.message, "success");
        document.getElementById("offTitle").value = "";
        document.getElementById("offDesc").value = "";
        const offSkillsEl = document.getElementById("offSkills");
        if (offSkillsEl) offSkillsEl.value = "";
        const offVacEl = document.getElementById("offVacancies");
        if (offVacEl) offVacEl.value = "1";
        clearPosterPreview("offline");
        const offDisc = document.getElementById("offDisclaimerCheck");
        if (offDisc) offDisc.checked = false;
        switchView("viewApplicants");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("publishOnlineBtn").addEventListener("click", async () => {
      const disclaimerChecked = Boolean(document.getElementById("onDisclaimerCheck")?.checked);
      if (!disclaimerChecked) {
        window.psToast(
          "Please read and check the Platform Responsibility Disclaimer box before posting an online vacancy.",
          "warning"
        );
        return;
      }
      try {
        const resp = await apiFetch("/api/shifts/create", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            job_mode: "online",
            title: document.getElementById("onTitle").value,
            pay_amount: Number(document.getElementById("onPay").value),
            shift_time: document.getElementById("onTime").value,
            description: document.getElementById("onDesc").value,
            required_skills: (document.getElementById("onSkills")?.value || "").trim(),
            vacancies_count: Math.max(1, Math.min(50, Number(document.getElementById("onVacancies")?.value) || 1)),
            poster_image: onlinePosterDataUrl || null,
            disclaimer_accepted: true,
          }),
        });
        window.psToast(resp.message, "success");
        document.getElementById("onTitle").value = "";
        document.getElementById("onDesc").value = "";
        const onSkillsEl = document.getElementById("onSkills");
        if (onSkillsEl) onSkillsEl.value = "";
        const onVacEl = document.getElementById("onVacancies");
        if (onVacEl) onVacEl.value = "1";
        clearPosterPreview("online");
        const onDisc = document.getElementById("onDisclaimerCheck");
        if (onDisc) onDisc.checked = false;
        switchView("viewApplicants");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Work Progress Review Modal
    document.getElementById("closeReviewModalBtn").addEventListener("click", () => {
      document.getElementById("reviewModal").classList.add("hidden");
    });
    document.getElementById("submitReviewBtn").addEventListener("click", async () => {
      if (!activeReviewReportId) return;
      try {
        const resp = await apiFetch(`/api/reports/${activeReviewReportId}/review`, {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            decision: document.getElementById("reviewDecision").value,
            merchant_feedback: document.getElementById("reviewFeedback").value,
          }),
        });
        window.psToast(resp.message, "success");
        document.getElementById("reviewModal").classList.add("hidden");
        loadMerchantReports();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("downloadMerchantFullAuditBtn").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const labelSpan = btn.querySelector("span");
      const origText = labelSpan ? labelSpan.textContent : "Download Full Audit";
      btn.disabled = true;
      if (labelSpan) labelSpan.textContent = "Generating Audit...";
      try {
        const res = await fetch("/api/reports/export/full-audit", { headers: authHeaders() });
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.detail || "Unable to generate full audit CSV.");
        }
        const blob = await res.blob();
        const disposition = res.headers.get("Content-Disposition") || "";
        const nameMatch = disposition.match(/filename="([^"]+)"/);
        const fileName =
          nameMatch?.[1] ||
          `pocketshift_full_audit_merchant_${new Date().toISOString().split("T")[0]}.csv`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        window.psToast(`Full audit downloaded (${fileName})`, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        btn.disabled = false;
        if (labelSpan) labelSpan.textContent = origText;
      }
    });

    // Interactive KYC Tap-to-Open Flowchart Events
    document.getElementById("kycFlowOpenBtn")?.addEventListener("click", () => {
      kycFlowOpen = !kycFlowOpen;
      const opts = document.getElementById("kycFlowOptions");
      const btn = document.getElementById("kycFlowOpenBtn");
      const chev = document.getElementById("kycFlowChevron");
      if (kycFlowOpen) {
        opts?.classList.remove("hidden");
        btn?.setAttribute("aria-expanded", "true");
        if (chev) chev.textContent = "Opened ▴";
      } else {
        opts?.classList.add("hidden");
        document.getElementById("kycFlowInputDrawer")?.classList.add("hidden");
        btn?.setAttribute("aria-expanded", "false");
        if (chev) chev.textContent = "Open ▾";
      }
      updateKycFlowSteps();
    });

    document.querySelectorAll("#kycFlowOptions .kyc-doc-tile").forEach((tile) => {
      tile.addEventListener("click", () => {
        selectKycDocument(tile.dataset.docType);
      });
    });

    document.getElementById("kycChangeDocBtn")?.addEventListener("click", () => {
      selectedKycDocType = "";
      document.getElementById("kycFlowInputDrawer")?.classList.add("hidden");
      document.querySelectorAll("#kycFlowOptions .kyc-doc-tile").forEach((t) => t.classList.remove("selected"));
      document.getElementById("kycFlowOptions")?.classList.remove("hidden");
      updateKycFlowSteps();
    });

    // Merchant KYC Photo Proof File Upload & Compression
    document.getElementById("kycPhotoProofInput")?.addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) {
        kycPhotoProofDataUrl = "";
        document.getElementById("kycPhotoPreviewWrap")?.classList.add("hidden");
        return;
      }
      try {
        const compressed = await window.psCompressImageToDataUrl(file, 1000, 0.78);
        kycPhotoProofDataUrl = compressed;
        const img = document.getElementById("kycPhotoPreviewImg");
        if (img) img.src = compressed;
        document.getElementById("kycPhotoPreviewWrap")?.classList.remove("hidden");
        const nameEl = document.getElementById("kycPhotoProofName");
        if (nameEl) nameEl.textContent = `Selected photo: ${file.name}`;
      } catch (err) {
        kycPhotoProofDataUrl = "";
        document.getElementById("kycPhotoPreviewWrap")?.classList.add("hidden");
        window.psToast(err.message || "Could not process photo proof image.", "error");
      }
    });

    // Optional Back-Side ID Photo Upload & Compression
    document.getElementById("kycBackPhotoProofInput")?.addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) {
        kycBackPhotoProofDataUrl = "";
        document.getElementById("kycBackPhotoPreviewWrap")?.classList.add("hidden");
        return;
      }
      try {
        const compressed = await window.psCompressImageToDataUrl(file, 1000, 0.78);
        kycBackPhotoProofDataUrl = compressed;
        const img = document.getElementById("kycBackPhotoPreviewImg");
        if (img) img.src = compressed;
        document.getElementById("kycBackPhotoPreviewWrap")?.classList.remove("hidden");
        const nameEl = document.getElementById("kycBackPhotoProofName");
        if (nameEl) nameEl.textContent = `Selected back photo: ${file.name}`;
      } catch (err) {
        kycBackPhotoProofDataUrl = "";
        document.getElementById("kycBackPhotoPreviewWrap")?.classList.add("hidden");
        window.psToast(err.message || "Could not process back photo image.", "error");
      }
    });

    // Optional Business Proof Photo Upload & Compression
    document.getElementById("kycBusinessProofInput")?.addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) {
        kycBusinessProofDataUrl = "";
        document.getElementById("kycBusinessProofPreviewWrap")?.classList.add("hidden");
        return;
      }
      try {
        const compressed = await window.psCompressImageToDataUrl(file, 1000, 0.78);
        kycBusinessProofDataUrl = compressed;
        const img = document.getElementById("kycBusinessProofPreviewImg");
        if (img) img.src = compressed;
        document.getElementById("kycBusinessProofPreviewWrap")?.classList.remove("hidden");
        const nameEl = document.getElementById("kycBusinessProofName");
        if (nameEl) nameEl.textContent = `Selected business proof: ${file.name}`;
      } catch (err) {
        kycBusinessProofDataUrl = "";
        document.getElementById("kycBusinessProofPreviewWrap")?.classList.add("hidden");
        window.psToast(err.message || "Could not process business proof image.", "error");
      }
    });

    document.getElementById("submitKycBtn").addEventListener("click", async () => {
      if (!selectedKycDocType) {
        window.psToast("Please tap the flowchart and choose Aadhaar, PAN, or Driving Licence first.", "warning");
        return;
      }
      const docNumber = (document.getElementById("kycOriginalNumberInput")?.value || "").trim();
      if (!docNumber) {
        window.psToast("Please enter the original number of your selected government ID.", "warning");
        return;
      }
      if (!kycPhotoProofDataUrl) {
        window.psToast("Please upload a clear front-side photo proof of your selected ID document.", "warning");
        return;
      }
      const businessRegType = (document.getElementById("kycBusinessRegType")?.value || "").trim();
      const businessRegNumber = (document.getElementById("kycBusinessRegNumber")?.value || "").trim();
      try {
        const payload = {
          doc_type: selectedKycDocType,
          doc_number: docNumber,
          photo_proof_data_url: kycPhotoProofDataUrl,
        };
        if (kycBackPhotoProofDataUrl) payload.back_photo_proof_data_url = kycBackPhotoProofDataUrl;
        if (businessRegType) payload.business_reg_type = businessRegType;
        if (businessRegNumber) payload.business_reg_number = businessRegNumber;
        if (kycBusinessProofDataUrl) payload.business_proof_data_url = kycBusinessProofDataUrl;
        const resp = await apiFetch("/api/auth/kyc-update", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(payload),
        });
        document.getElementById("kycOriginalNumberInput").value = "";
        const fileIn = document.getElementById("kycPhotoProofInput");
        if (fileIn) fileIn.value = "";
        const backFileIn = document.getElementById("kycBackPhotoProofInput");
        if (backFileIn) backFileIn.value = "";
        const bizFileIn = document.getElementById("kycBusinessProofInput");
        if (bizFileIn) bizFileIn.value = "";
        kycPhotoProofDataUrl = "";
        kycBackPhotoProofDataUrl = "";
        kycBusinessProofDataUrl = "";
        document.getElementById("kycPhotoPreviewWrap")?.classList.add("hidden");
        document.getElementById("kycBackPhotoPreviewWrap")?.classList.add("hidden");
        document.getElementById("kycBusinessProofPreviewWrap")?.classList.add("hidden");
        window.psToast(resp.message, "success");
        loadKycStatus();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("refreshKycStatusBtn")?.addEventListener("click", async () => {
      try {
        const resp = await apiFetch("/api/auth/kyc-check-status", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({}),
        });
        window.psToast(resp.message, resp.kyc_verified ? "success" : "info");
        loadKycStatus();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    let merchantResumeBlobUrl = "";

    function closeMerchantStudentResume() {
      document.getElementById("merchantResumeModal")?.classList.add("hidden");
      const frame = document.getElementById("merchantResumeFrame");
      if (frame) frame.src = "about:blank";
      if (merchantResumeBlobUrl) {
        URL.revokeObjectURL(merchantResumeBlobUrl);
        merchantResumeBlobUrl = "";
      }
    }

    async function openMerchantStudentResume(studentId, studentName, resumeFilename) {
      if (!studentId) return;
      try {
        const res = await fetch(`/api/auth/student-resume/${encodeURIComponent(studentId)}`, {
          headers: authHeaders(),
        });
        if (!res.ok) {
          const errBody = await res.json().catch(() => ({}));
          throw new Error(errBody.detail || "Unable to load student resume PDF.");
        }
        const blob = await res.blob();
        if (merchantResumeBlobUrl) URL.revokeObjectURL(merchantResumeBlobUrl);
        merchantResumeBlobUrl = URL.createObjectURL(blob);
        const frame = document.getElementById("merchantResumeFrame");
        const dl = document.getElementById("merchantResumeDownloadLink");
        const title = document.getElementById("merchantResumeModalTitle");
        if (frame) frame.src = merchantResumeBlobUrl;
        if (dl) {
          dl.href = merchantResumeBlobUrl;
          dl.download = resumeFilename || `${studentName || "student"}_resume.pdf`;
        }
        if (title) title.textContent = `${studentName || "Student"} — Resume (PDF)`;
        document.getElementById("merchantResumeModal")?.classList.remove("hidden");
      } catch (err) {
        window.psToast(err.message || "Could not open student resume PDF.", "error");
      }
    }

    window.openMerchantStudentResume = openMerchantStudentResume;
    document.getElementById("closeMerchantResumeModalBtn")?.addEventListener("click", closeMerchantStudentResume);
    document.getElementById("merchantResumeModal")?.addEventListener("click", (e) => {
      if (e.target === e.currentTarget) closeMerchantStudentResume();
    });

    await restoreSession();
  }

  init();
})();
