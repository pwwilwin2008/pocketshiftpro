(function () {
  const TOKEN_KEY = "ps_student_token";
  let token = localStorage.getItem(TOKEN_KEY) || "";
  let currentUser = null;
  let activeOrder = null;
  let qrStream = null;
  let qrRafId = null;
  let latestTrendPoints = [];
  let selectedKycDocType = "";
  let kycFlowOpen = false;
  let kycPhotoProofDataUrl = "";
  let selectedRatingStars = 5;
  let offlineVacancyCount = 0;
  let onlineVacancyCount = 0;
  let pendingApplyShift = null;
  let pendingResumeProfile = null;

  const SAFE_POSTER_DATA_URL_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=\s]+$/i;
  function isSafePosterDataUrl(val) {
    return typeof val === "string" && SAFE_POSTER_DATA_URL_RE.test(val.trim());
  }

  function openStudentPosterLightbox(src, title) {
    if (!isSafePosterDataUrl(src)) return;
    const modal = document.getElementById("studentPosterLightboxModal");
    const img = document.getElementById("studentPosterLightboxImg");
    const heading = document.getElementById("studentPosterLightboxTitle");
    if (img) img.src = src;
    if (heading) heading.textContent = title || "Job Poster";
    modal?.classList.remove("hidden");
  }

  function setResumeScanStatus(text, variant = "brand") {
    const el = document.getElementById("studentResumeScanStatus");
    if (!el) return;
    el.classList.remove("hidden", "notice-brand", "notice-emerald", "notice-amber");
    el.classList.add(
      variant === "emerald" ? "notice-emerald" : variant === "amber" ? "notice-amber" : "notice-brand"
    );
    el.textContent = text;
  }

  function setResumeFinishError(msg) {
    const el = document.getElementById("resumeFinishError");
    if (!el) return;
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function closeResumeFinishModal() {
    document.getElementById("resumeFinishModal")?.classList.add("hidden");
    setResumeFinishError("");
  }

  const RESUME_REQUIRED_FIELD_META = {
    name: { label: "Full Name *", regId: "regName", type: "text", placeholder: "Enter your full name" },
    phone: { label: "Mobile Number *", regId: "regPhone", type: "tel", placeholder: "10-digit mobile number" },
    institution_type: { label: "College / Institution *", regId: "regInst", type: "text", placeholder: "e.g., Royal College of Engineering" },
    location: { label: "Town / City *", regId: "regLocation", type: "text", placeholder: "e.g., Malappuram, Kochi" },
    skills: { label: "Key Skills *", regId: "regSkills", type: "text", placeholder: "e.g., Python, HTML, Java, Billing" },
  };

  function openResumeFinishModal(profile) {
    pendingResumeProfile = {
      name: (profile.name || document.getElementById("regName")?.value || "").trim(),
      phone: (profile.phone || document.getElementById("regPhone")?.value || "").trim(),
      email: (profile.email || document.getElementById("regEmail")?.value || "").trim(),
      institution_type: (profile.institution_type || document.getElementById("regInst")?.value || "").trim(),
      location: (profile.location || document.getElementById("regLocation")?.value || "").trim(),
      skills: (profile.skills || document.getElementById("regSkills")?.value || "").trim(),
      bank_upi_id: (profile.bank_upi_id || document.getElementById("regBankUpi")?.value || "").trim(),
    };

    const summaryEl = document.getElementById("resumeFinishSummaryBox");
    if (summaryEl) {
      const rows = [
        pendingResumeProfile.name ? `<div><strong>Name:</strong> ${window.escapeHtml(pendingResumeProfile.name)}</div>` : "",
        pendingResumeProfile.phone ? `<div><strong>Mobile:</strong> <span class="mono">${window.escapeHtml(pendingResumeProfile.phone)}</span></div>` : "",
        pendingResumeProfile.email ? `<div><strong>Email:</strong> ${window.escapeHtml(pendingResumeProfile.email)}</div>` : "",
        pendingResumeProfile.institution_type ? `<div><strong>College:</strong> ${window.escapeHtml(pendingResumeProfile.institution_type)}</div>` : "",
        pendingResumeProfile.location ? `<div><strong>City:</strong> ${window.escapeHtml(pendingResumeProfile.location)}</div>` : "",
        pendingResumeProfile.skills ? `<div><strong>Skills:</strong> ${window.escapeHtml(pendingResumeProfile.skills)}</div>` : "",
      ].filter(Boolean);
      summaryEl.innerHTML = rows.length
        ? rows.join("")
        : "<div>Resume uploaded. Fill any missing fields below to finish creating your account.</div>";
    }

    const missingKeys = Object.keys(RESUME_REQUIRED_FIELD_META).filter((k) => !pendingResumeProfile[k]);
    const missingBox = document.getElementById("resumeFinishMissingBox");
    const missingFieldsWrap = document.getElementById("resumeFinishMissingFields");
    if (missingBox && missingFieldsWrap) {
      if (missingKeys.length > 0) {
        missingFieldsWrap.innerHTML = missingKeys
          .map((k) => {
            const meta = RESUME_REQUIRED_FIELD_META[k];
            return `<div class="form-group" style="margin-bottom:0;">
              <label for="resumeMissing_${k}">${window.escapeHtml(meta.label)}</label>
              <input id="resumeMissing_${k}" type="${meta.type}" placeholder="${window.escapeHtml(meta.placeholder)}" />
            </div>`;
          })
          .join("");
        missingBox.classList.remove("hidden");
      } else {
        missingFieldsWrap.innerHTML = "";
        missingBox.classList.add("hidden");
      }
    }

    const refInput = document.getElementById("resumeFinishReferralCode");
    if (refInput) {
      refInput.value = (document.getElementById("regReferralCode")?.value || "").trim().toUpperCase();
    }
    const upiInput = document.getElementById("resumeFinishUpiId");
    if (upiInput) {
      upiInput.value =
        pendingResumeProfile.bank_upi_id ||
        (document.getElementById("regBankUpi")?.value || "").trim() ||
        (document.getElementById("regAutopayUpi")?.value || "").trim();
    }
    const pwdInput = document.getElementById("resumeFinishPassword");
    const confirmInput = document.getElementById("resumeFinishConfirmPassword");
    if (pwdInput) pwdInput.value = "";
    if (confirmInput) confirmInput.value = "";

    const apCheck = document.getElementById("resumeFinishAutopayCheck");
    const apAppWrap = document.getElementById("resumeFinishAutopayAppWrap");
    if (apCheck) {
      apCheck.checked = true;
      apAppWrap?.classList.remove("hidden");
    }
    const termsEl = document.getElementById("resumeFinishTermsCheck");
    if (termsEl) {
      termsEl.checked = Boolean(document.getElementById("regTermsCheck")?.checked);
    }
    setResumeFinishError("");

    const modal = document.getElementById("resumeFinishModal");
    modal?.classList.remove("hidden");
    if (missingKeys.length > 0) {
      document.getElementById(`resumeMissing_${missingKeys[0]}`)?.focus();
    } else {
      pwdInput?.focus();
    }
  }

  async function submitResumeFinishRegistration() {
    const submitBtn = document.getElementById("resumeFinishSubmitBtn");
    setResumeFinishError("");

    const profile = { ...(pendingResumeProfile || {}) };
    Object.keys(RESUME_REQUIRED_FIELD_META).forEach((k) => {
      const missingInput = document.getElementById(`resumeMissing_${k}`);
      if (missingInput) {
        const val = missingInput.value.trim();
        if (val) profile[k] = val;
      }
      if (!profile[k]) {
        const regEl = document.getElementById(RESUME_REQUIRED_FIELD_META[k].regId);
        if (regEl?.value?.trim()) profile[k] = regEl.value.trim();
      }
    });

    const missingLabels = Object.keys(RESUME_REQUIRED_FIELD_META)
      .filter((k) => !profile[k])
      .map((k) => RESUME_REQUIRED_FIELD_META[k].label.replace(/\s*\*$/, ""));
    if (missingLabels.length > 0) {
      const msg = `Please enter required field(s): ${missingLabels.join(", ")}.`;
      setResumeFinishError(msg);
      window.psToast(msg, "warning");
      return;
    }

    const password = document.getElementById("resumeFinishPassword")?.value || "";
    const confirmPassword = document.getElementById("resumeFinishConfirmPassword")?.value || "";
    const referralCode = (document.getElementById("resumeFinishReferralCode")?.value || "").trim().toUpperCase();
    const upiId = (document.getElementById("resumeFinishUpiId")?.value || "").trim();
    const autopayChecked = Boolean(document.getElementById("resumeFinishAutopayCheck")?.checked);
    const autopayApp = document.getElementById("resumeFinishAutopayApp")?.value || "GPay";
    const termsAccepted = Boolean(document.getElementById("resumeFinishTermsCheck")?.checked);

    if (!password || password.length < 8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      const msg = "Please create a password of at least 8 characters with letters and numbers.";
      setResumeFinishError(msg);
      document.getElementById("resumeFinishPassword")?.focus();
      return;
    }
    if (password !== confirmPassword) {
      const msg = "Passwords do not match. Please re-enter both password fields.";
      setResumeFinishError(msg);
      document.getElementById("resumeFinishConfirmPassword")?.focus();
      return;
    }
    if (upiId && (!upiId.includes("@") || upiId.length < 5 || /\s/.test(upiId))) {
      const msg = "Enter a valid UPI ID (e.g., yourname@okaxis) or leave it blank.";
      setResumeFinishError(msg);
      document.getElementById("resumeFinishUpiId")?.focus();
      return;
    }
    if (!termsAccepted) {
      const msg = "Please read and accept the PocketShift Terms & Conditions before continuing.";
      setResumeFinishError(msg);
      return;
    }

    // Sync final values into underlying form inputs for consistency
    if (document.getElementById("regName")) document.getElementById("regName").value = profile.name;
    if (document.getElementById("regPhone")) document.getElementById("regPhone").value = profile.phone;
    if (document.getElementById("regInst")) document.getElementById("regInst").value = profile.institution_type;
    if (document.getElementById("regLocation")) document.getElementById("regLocation").value = profile.location;
    if (document.getElementById("regSkills")) document.getElementById("regSkills").value = profile.skills;
    if (document.getElementById("regReferralCode")) document.getElementById("regReferralCode").value = referralCode;
    if (document.getElementById("regBankUpi")) document.getElementById("regBankUpi").value = upiId;

    const sendAutopay = Boolean(autopayChecked && upiId);
    const prevBtnText = submitBtn?.textContent || "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Creating Student Account...";
    }

    try {
      const regData = await apiFetch("/api/auth/student-register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: profile.name,
          phone: profile.phone,
          email: profile.email || "",
          institution_type: profile.institution_type,
          location: profile.location,
          skills: profile.skills,
          bank_upi_id: upiId,
          referral_code: referralCode,
          password,
          terms_accepted: true,
          autopay_enabled: sendAutopay,
          autopay_upi_id: sendAutopay ? upiId : "",
          autopay_upi_app: autopayApp,
          preferred_lang: window.psI18n.getCurrentLang(),
        }),
      });

      token = regData.access_token;
      localStorage.setItem(TOKEN_KEY, token);
      currentUser = regData.user;
      if (document.getElementById("resumeFinishPassword")) document.getElementById("resumeFinishPassword").value = "";
      if (document.getElementById("resumeFinishConfirmPassword")) document.getElementById("resumeFinishConfirmPassword").value = "";
      if (document.getElementById("regPassword")) document.getElementById("regPassword").value = "";
      if (document.getElementById("regConfirmPassword")) document.getElementById("regConfirmPassword").value = "";

      closeResumeFinishModal();
      showDashboard();

      if (regData.referral_reward_message) {
        window.psToast(regData.referral_reward_message, "success");
      }
      if (regData.free_registration_applied) {
        window.psToast(
          regData.free_registration_message || "Free student pass activated (₹0 paid)!",
          "success"
        );
      } else {
        window.psToast(
          "Student account created from your PDF resume! Complete your ₹100/month pass below.",
          "success"
        );
        openPaymentModal("student_monthly_100");
      }
    } catch (err) {
      setResumeFinishError(err.message || "Could not create student account.");
      window.psToast(err.message || "Could not create student account.", "error");
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = prevBtnText || "Create Student Account & Proceed to ₹100/mo Payment";
      }
    }
  }

  function readPdfFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      if (!file) {
        reject(new Error("Please choose your PDF resume."));
        return;
      }
      const lowerName = String(file.name || "").toLowerCase();
      const mime = String(file.type || "").toLowerCase();
      if (mime !== "application/pdf" && !lowerName.endsWith(".pdf")) {
        reject(new Error("Only PDF resumes (.pdf) are accepted."));
        return;
      }
      if (file.size > 15 * 1024 * 1024) {
        const sizeMb = (file.size / (1024 * 1024)).toFixed(1);
        reject(new Error(`Resume PDF is too large (${sizeMb} MB, max 15 MB). Please compress your PDF and try again.`));
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || "");
        if (!result.startsWith("data:")) {
          reject(new Error("Could not read PDF file."));
          return;
        }
        resolve(result);
      };
      reader.onerror = () => reject(new Error("Could not read PDF resume file."));
      reader.readAsDataURL(file);
    });
  }

  function extractEmbeddedJpegBlobFromPdfDataUrl(fileDataUrl) {
    try {
      const idx = String(fileDataUrl || "").indexOf(",");
      if (idx < 0) return null;
      const bin = atob(fileDataUrl.slice(idx + 1));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      let start = -1;
      for (let i = 0; i < bytes.length - 2; i++) {
        if (bytes[i] === 0xff && bytes[i + 1] === 0xd8 && bytes[i + 2] === 0xff) {
          start = i;
          break;
        }
      }
      if (start < 0) return null;
      let end = -1;
      for (let i = bytes.length - 2; i > start + 16; i--) {
        if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) {
          end = i + 2;
          break;
        }
      }
      if (end <= start + 100) return null;
      return new Blob([bytes.subarray(start, end)], { type: "image/jpeg" });
    } catch {
      return null;
    }
  }

  let browserTesseractLoader = null;
  function loadFreeBrowserTesseract() {
    if (window.Tesseract && typeof window.Tesseract.recognize === "function") {
      return Promise.resolve(window.Tesseract);
    }
    if (!browserTesseractLoader) {
      browserTesseractLoader = new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = "https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js";
        s.async = true;
        s.onload = () => {
          if (window.Tesseract && typeof window.Tesseract.recognize === "function") {
            resolve(window.Tesseract);
          } else {
            browserTesseractLoader = null;
            reject(new Error("Automatic PDF reader could not initialize."));
          }
        };
        s.onerror = () => {
          browserTesseractLoader = null;
          reject(new Error("Could not load free PDF reader module."));
        };
        document.head.appendChild(s);
      });
    }
    return browserTesseractLoader;
  }

  async function runFreeBrowserOcrOnPdfDataUrl(fileDataUrl) {
    const jpegBlob = extractEmbeddedJpegBlobFromPdfDataUrl(fileDataUrl);
    if (!jpegBlob) return "";
    const Tesseract = await loadFreeBrowserTesseract();
    const res = await Tesseract.recognize(jpegBlob, "eng");
    return String(res?.data?.text || "").trim();
  }

  async function handleStudentResumeSelected(file) {
    if (!file) return;
    try {
      setResumeScanStatus("Reading your PDF resume automatically...", "brand");
      const fileDataUrl = await readPdfFileAsDataUrl(file);
      let resp = await apiFetch("/api/ai/extract-student-resume", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file_data_url: fileDataUrl,
          file_name: file.name || "resume.pdf",
          language: window.psI18n.getCurrentLang(),
        }),
      });

      // On lightweight Python deployments (Render), image-based PDFs (e.g., jsPDF from digvirtual.com)
      // run 100% free on-device OCR right in the student's browser and re-parse automatically.
      if (resp?.needs_client_ocr) {
        setResumeScanStatus("Scanning resume PDF image automatically on your device (free)...", "brand");
        const ocrText = await runFreeBrowserOcrOnPdfDataUrl(fileDataUrl);
        if (ocrText) {
          resp = await apiFetch("/api/ai/extract-student-resume", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              file_data_url: fileDataUrl,
              file_name: file.name || "resume.pdf",
              language: window.psI18n.getCurrentLang(),
              extracted_text: ocrText,
            }),
          });
        }
      }

      const profile = resp?.profile || {};
      if (profile.name) document.getElementById("regName").value = profile.name;
      if (profile.phone) document.getElementById("regPhone").value = profile.phone;
      if (profile.email) document.getElementById("regEmail").value = profile.email;
      if (profile.institution_type) document.getElementById("regInst").value = profile.institution_type;
      if (profile.location) document.getElementById("regLocation").value = profile.location;
      if (profile.skills) document.getElementById("regSkills").value = profile.skills;
      if (profile.bank_upi_id) {
        document.getElementById("regBankUpi").value = profile.bank_upi_id;
        const apUpi = document.getElementById("regAutopayUpi");
        if (apUpi && !apUpi.value) apUpi.value = profile.bank_upi_id;
      }

      setResumeScanStatus(
        `✓ ${profile.detected_summary || "Resume read automatically!"} Enter your Password, optional Referral Code, and UPI ID to finish registration.`,
        "emerald"
      );
      openResumeFinishModal(profile);
    } catch (err) {
      setResumeScanStatus(err.message || "Could not read resume PDF.", "amber");
      window.psToast(err.message || "Could not read resume PDF.", "error");
    }
  }

  function syncAdminBackLink() {
    const link = document.getElementById("adminBackToVaultLink");
    if (!link) return;
    const active = sessionStorage.getItem("ps_admin_entry_active") === "1" && !isGuestMode();
    link.classList.toggle("hidden", !active);
  }

  function updateCombinedVacancyBadge() {
    const el = document.getElementById("badgeAllVacanciesCount");
    if (el) el.textContent = String(offlineVacancyCount + onlineVacancyCount);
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
    return {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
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

  function isGuestMode() {
    return !token || !currentUser;
  }

  function setAuthTab(tabName) {
    const isLogin = tabName === "login";
    document.getElementById("tabRegisterBtn")?.classList.toggle("active", !isLogin);
    document.getElementById("tabLoginBtn")?.classList.toggle("active", isLogin);
    document.getElementById("registerFormBox")?.classList.toggle("hidden", isLogin);
    document.getElementById("loginFormBox")?.classList.toggle("hidden", !isLogin);
  }

  function switchView(viewId) {
    if (isGuestMode()) {
      showAuth({
        tab: "register",
        reason:
          "Complete your Student Registration and ₹100/month Payment to unlock all Student Console tabs, apply for shifts, and access your workspace.",
      });
      return;
    }

    document.querySelectorAll(".student-view").forEach((el) => el.classList.add("hidden"));
    const onlineSec = document.getElementById("viewOnline");
    if (viewId === "viewAllVacancies") {
      document.getElementById("viewOffline")?.classList.remove("hidden");
      if (onlineSec) {
        onlineSec.classList.remove("hidden");
        onlineSec.style.marginTop = "22px";
      }
    } else {
      if (onlineSec) onlineSec.style.marginTop = "";
      const target = document.getElementById(viewId);
      if (target) target.classList.remove("hidden");
    }

    document.querySelectorAll(".sidebar-btn[data-view], .mobile-nav-btn[data-view]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewId);
    });

    closeMobileDrawer();
    if (viewId === "viewAllVacancies") {
      loadShifts("offline");
      loadShifts("online");
    }
    if (viewId === "viewOffline") loadShifts("offline");
    if (viewId === "viewOnline") loadShifts("online");
    if (viewId === "viewProgress") loadStudentReports();
    if (viewId === "viewWallet") loadWallet();
    if (viewId === "viewReferrals") loadStudentReferrals();
    if (viewId === "viewApps") loadMyApplications();
    if (viewId === "viewKyc") loadKycStatus();
  }

  function closeMobileDrawer() {
    document.getElementById("workspaceSidebar")?.classList.remove("open");
    document.getElementById("drawerOverlay")?.classList.remove("open");
  }

  function renderUserChrome() {
    if (!currentUser) return;
    const isVerified = Boolean(currentUser.kyc_verified && currentUser.kyc_status === "verified");
    const badgeHtml = window.psVerifiedBadgeHtml(isVerified, { label: "KYC Verified" });

    document.getElementById("studentWelcomeName").textContent = currentUser.name;
    document.getElementById("profileVerifiedBadge").innerHTML = badgeHtml;

    const headerBadge = document.getElementById("headerVerifiedBadge");
    if (isVerified) {
      headerBadge.innerHTML = window.psVerifiedBadgeHtml(true, { label: "Verified" });
      headerBadge.classList.remove("hidden");
    } else {
      headerBadge.innerHTML = "";
      headerBadge.classList.add("hidden");
    }

    document.getElementById("studentMetaLine").textContent = `${
      currentUser.institution_type || "College Student"
    } · ${currentUser.location || ""} · Skills: ${currentUser.skills || "General"}`;

    const bankWages = Number(
      currentUser.total_bank_wages_earned ?? currentUser.wallet_balance ?? 0
    );
    const credits = Number(currentUser.pocket_shift_credits || 0);
    const breakdown = currentUser.referral_wallet_breakdown || {
      reserved_for_renewal_inr: Math.min(credits, 100),
      withdrawable_available_inr: Math.max(0, credits - 100),
    };
    document.getElementById("kpiBalance").textContent = `₹${bankWages.toFixed(0)}`;
    document.getElementById("kpiUpiHandle").textContent =
      currentUser.bank_upi_id || currentUser.autopay_upi_id || currentUser.upi_id || "Set Bank UPI in Wallet";

    const kpiCreditsEl = document.getElementById("kpiCreditsBalance");
    if (kpiCreditsEl) kpiCreditsEl.textContent = `₹${credits.toFixed(0)}`;
    const kpiCreditsSub = document.getElementById("kpiCreditsSub");
    if (kpiCreditsSub) {
      kpiCreditsSub.textContent = "Referral credits & rewards";
    }
    const sideCreditsBadge = document.getElementById("badgeReferralCredits");
    if (sideCreditsBadge) sideCreditsBadge.textContent = `₹${credits.toFixed(0)}`;

    const subStatusEl = document.getElementById("kpiSubStatus");
    const subSubEl = document.getElementById("kpiSubSub");
    const subBtn = document.getElementById("openSubscriptionModalBtn");
    if (currentUser.subscription_status === "active") {
      subStatusEl.textContent = "Active";
      subStatusEl.style.color = "var(--emerald)";
      subSubEl.textContent = `${currentUser.subscription_days_remaining} days left (₹100/mo)`;
      subBtn.textContent = "Renew ₹100/mo (+30d)";
    } else if (currentUser.subscription_status === "expired") {
      subStatusEl.textContent = "Expired";
      subStatusEl.style.color = "var(--danger)";
      subSubEl.textContent = "Renew ₹100/month to apply";
      subBtn.textContent = "Renew ₹100/mo Plan";
    } else {
      subStatusEl.textContent = "Inactive";
      subStatusEl.style.color = "var(--amber)";
      subSubEl.textContent = "₹100 / 30-day month";
      subBtn.textContent = "Activate ₹100/mo Plan";
    }

    const kycEl = document.getElementById("kpiKycStatus");
    const kycSub = document.getElementById("kpiKycSub");
    const sidebarKyc = document.getElementById("sidebarKycState");
    if (isVerified) {
      kycEl.textContent = "Verified";
      kycEl.style.color = "var(--emerald)";
      kycSub.textContent = "Shield badge active";
      sidebarKyc.textContent = "✓";
      sidebarKyc.style.color = "var(--emerald)";
    } else if (currentUser.kyc_status === "pending") {
      kycEl.textContent = "Pending";
      kycEl.style.color = "var(--amber)";
      kycSub.textContent = "Pending Admin Panel review";
      sidebarKyc.textContent = "Pending";
      sidebarKyc.style.color = "var(--amber)";
    } else {
      kycEl.textContent = "Not Submitted";
      kycEl.style.color = "var(--danger)";
      kycSub.textContent = "Required before applying/UPI";
      sidebarKyc.textContent = "Req";
      sidebarKyc.style.color = "var(--danger)";
    }

    // Actionable gating banner
    const banner = document.getElementById("gatingBanner");
    const bannerText = document.getElementById("gatingBannerText");
    const bannerBtn = document.getElementById("gatingBannerAction");
    if (currentUser.subscription_status !== "active") {
      banner.classList.remove("hidden");
      bannerText.textContent =
        "Your ₹100/month Student Membership is inactive. Activate your 30-day pass via Razorpay or NPCI UPI QR to apply for shifts.";
      bannerBtn.textContent = "Activate ₹100/mo Plan";
      bannerBtn.onclick = () => openPaymentModal("student_monthly_100");
    } else if (!isVerified) {
      banner.classList.remove("hidden");
      bannerText.textContent =
        currentUser.kyc_status === "pending"
          ? "KYC Verification Pending: Your ID & photo proof are under review by the PocketShift Admin Team. Once approved, your Verified Shield Badge will unlock automatically."
          : "Mandatory KYC Required: Submit your Aadhaar, PAN, or Driving Licence with photo proof for Admin Panel verification.";
      bannerBtn.textContent = "View KYC Status";
      bannerBtn.onclick = () => switchView("viewKyc");
    } else {
      banner.classList.add("hidden");
    }
  }

  function renderGuestChrome() {
    document.getElementById("studentWelcomeName").textContent = "Student Job Board & Workspace";
    document.getElementById("profileVerifiedBadge").innerHTML = "";
    const headerBadge = document.getElementById("headerVerifiedBadge");
    if (headerBadge) {
      headerBadge.innerHTML = "";
      headerBadge.classList.add("hidden");
    }
    document.getElementById("studentMetaLine").textContent =
      "Browse open local & remote student shifts right here. Tap any job or section to register and activate your ₹100/month student pass.";

    document.getElementById("kpiBalance").textContent = "₹0";
    document.getElementById("kpiUpiHandle").textContent = "Direct UPI · ₹0 Fee";

    const kpiCreditsEl = document.getElementById("kpiCreditsBalance");
    if (kpiCreditsEl) kpiCreditsEl.textContent = "₹0";
    const kpiCreditsSub = document.getElementById("kpiCreditsSub");
    if (kpiCreditsSub) kpiCreditsSub.textContent = "Referral credits & rewards";
    const sideCreditsBadge = document.getElementById("badgeReferralCredits");
    if (sideCreditsBadge) sideCreditsBadge.textContent = "₹0";

    const subStatusEl = document.getElementById("kpiSubStatus");
    const subSubEl = document.getElementById("kpiSubSub");
    const subBtn = document.getElementById("openSubscriptionModalBtn");
    if (subStatusEl) {
      subStatusEl.textContent = "Register";
      subStatusEl.style.color = "var(--brand-primary)";
    }
    if (subSubEl) subSubEl.textContent = "₹100 / 30-day pass";
    if (subBtn) subBtn.textContent = "Register & Pay ₹100/mo";

    const kycEl = document.getElementById("kpiKycStatus");
    const kycSub = document.getElementById("kpiKycSub");
    const sidebarKyc = document.getElementById("sidebarKycState");
    if (kycEl) {
      kycEl.textContent = "Quick KYC";
      kycEl.style.color = "var(--text-primary)";
    }
    if (kycSub) kycSub.textContent = "Aadhaar / PAN / DL";
    if (sidebarKyc) {
      sidebarKyc.textContent = "";
      sidebarKyc.style.color = "";
    }

    const banner = document.getElementById("gatingBanner");
    const bannerText = document.getElementById("gatingBannerText");
    const bannerBtn = document.getElementById("gatingBannerAction");
    if (banner && bannerText && bannerBtn) {
      banner.classList.remove("hidden");
      bannerText.textContent =
        "Explore live student shifts and workspace features below. Click any job or tab to open Student Registration and complete your ₹100/month payment.";
      bannerBtn.textContent = "Register & Pay ₹100/mo";
      bannerBtn.onclick = () =>
        showAuth({
          tab: "register",
          reason:
            "Step 1: Complete Student Registration below. Step 2: Finish your ₹100/month registration payment to apply for shifts.",
        });
    }
  }

  function showGuestPreview() {
    const dash = document.getElementById("dashboardSection");
    if (dash) {
      dash.classList.remove("hidden");
      dash.dataset.guestMode = "true";
    }
    document.getElementById("authSection")?.classList.add("hidden");
    document.getElementById("logoutBtn")?.classList.add("hidden");
    document.getElementById("openEditProfileBtn")?.classList.add("hidden");
    document.getElementById("headerRegisterLoginBtn")?.classList.remove("hidden");
    document.getElementById("mobileMenuBtn")?.classList.remove("hidden");
    document.getElementById("studentMobileNav")?.classList.remove("hidden");
    document.getElementById("headerVerifiedBadge")?.classList.add("hidden");
    syncAdminBackLink();

    // Show BOTH Offline & Online open job lists right away so all jobs are immediately visible
    document.querySelectorAll(".student-view").forEach((el) => el.classList.add("hidden"));
    document.getElementById("viewOffline")?.classList.remove("hidden");
    const onlineSec = document.getElementById("viewOnline");
    if (onlineSec) {
      onlineSec.classList.remove("hidden");
      onlineSec.style.marginTop = "22px";
    }
    document.querySelectorAll(".sidebar-btn[data-view], .mobile-nav-btn[data-view]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === "viewAllVacancies");
    });

    renderGuestChrome();
    loadShifts("offline");
    loadShifts("online");
  }

  function showDashboard() {
    const dash = document.getElementById("dashboardSection");
    if (dash) {
      dash.classList.remove("hidden");
      dash.dataset.guestMode = "false";
    }
    document.getElementById("authSection").classList.add("hidden");
    document.getElementById("logoutBtn").classList.remove("hidden");
    document.getElementById("openEditProfileBtn")?.classList.remove("hidden");
    document.getElementById("headerRegisterLoginBtn")?.classList.add("hidden");
    document.getElementById("mobileMenuBtn").classList.remove("hidden");
    document.getElementById("studentMobileNav")?.classList.remove("hidden");
    syncAdminBackLink();

    // Show BOTH Offline & Online vacancies by default for signed-in students too
    document.querySelectorAll(".student-view").forEach((el) => el.classList.add("hidden"));
    document.getElementById("viewOffline")?.classList.remove("hidden");
    const onlineSec = document.getElementById("viewOnline");
    if (onlineSec) {
      onlineSec.classList.remove("hidden");
      onlineSec.style.marginTop = "22px";
    }
    document.querySelectorAll(".sidebar-btn[data-view], .mobile-nav-btn[data-view]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === "viewAllVacancies");
    });

    renderUserChrome();
    loadShifts("offline");
    loadShifts("online");
    loadStudentReports();
    loadWallet();
    loadStudentReferrals();
    loadKycStatus();
  }

  function showAuth(options = {}) {
    const tab = options.tab === "login" ? "login" : "register";
    const reason =
      typeof options.reason === "string" && options.reason.trim()
        ? options.reason.trim()
        : "Step 1: Complete Student Registration below. Step 2: Finish your ₹100/month payment to apply for shifts and unlock your workspace.";

    closeMobileDrawer();
    setAuthTab(tab);

    const gateBanner = document.getElementById("authGateBanner");
    if (gateBanner) {
      gateBanner.textContent = reason;
      gateBanner.classList.remove("hidden");
    }
    document.getElementById("backToGuestJobsBtn")?.classList.toggle("hidden", !isGuestMode());

    document.getElementById("authSection").classList.remove("hidden");
    document.getElementById("dashboardSection").classList.add("hidden");
    document.getElementById("logoutBtn").classList.add("hidden");
    document.getElementById("openEditProfileBtn")?.classList.add("hidden");
    document.getElementById("headerRegisterLoginBtn")?.classList.add("hidden");
    document.getElementById("mobileMenuBtn").classList.add("hidden");
    document.getElementById("headerVerifiedBadge").classList.add("hidden");
    document.getElementById("studentMobileNav")?.classList.add("hidden");
    syncAdminBackLink();

    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function restoreSession() {
    // Check single-use Admin passwordless portal handoff code first
    try {
      const params = new URLSearchParams(window.location.search);
      const adminEntryCode = (params.get("admin_entry") || "").trim();
      if (adminEntryCode) {
        params.delete("admin_entry");
        const cleanQuery = params.toString();
        const cleanUrl = `${window.location.pathname}${cleanQuery ? `?${cleanQuery}` : ""}${window.location.hash || ""}`;
        window.history.replaceState({}, document.title, cleanUrl);
        try {
          const data = await apiFetch("/api/auth/admin-handoff-exchange", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ code: adminEntryCode, expected_role: "student" }),
          });
          token = data.access_token;
          localStorage.setItem(TOKEN_KEY, token);
          sessionStorage.setItem("ps_admin_entry_active", "1");
          currentUser = data.user;
          showDashboard();
          window.psToast(`Admin entry active: signed in as ${currentUser.name}`, "success");
          return;
        } catch (err) {
          window.psToast(err.message || "Admin entry link expired. Launch again from Admin Panel.", "error");
        }
      }
    } catch {}

    if (!token) {
      showGuestPreview();
      return;
    }
    try {
      const data = await apiFetch("/api/auth/me", { headers: authHeaders() });
      if (data.user?.role !== "student") {
        localStorage.removeItem(TOKEN_KEY);
        token = "";
        currentUser = null;
        showGuestPreview();
        return;
      }
      currentUser = data.user;
      showDashboard();
    } catch {
      localStorage.removeItem(TOKEN_KEY);
      token = "";
      currentUser = null;
      showGuestPreview();
    }
  }

  // --- SHIFTS ---
  async function loadShifts(mode) {
    const loc = encodeURIComponent((document.getElementById("searchLocation")?.value || "").trim());
    const need = encodeURIComponent((document.getElementById("searchNeeded")?.value || "").trim());
    try {
      const data = await apiFetch(
        `/api/shifts/open?job_mode=${mode}&q_location=${loc}&q_needed=${need}`
      );
      const list = data.shifts || [];
      if (mode === "offline") {
        offlineVacancyCount = list.length;
        document.getElementById("badgeOfflineCount").textContent = String(list.length);
        renderShiftCards("offlineShiftsList", list, mode);
      } else {
        onlineVacancyCount = list.length;
        document.getElementById("badgeOnlineCount").textContent = String(list.length);
        renderShiftCards("onlineShiftsList", list, mode);
      }
      updateCombinedVacancyBadge();
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  function renderShiftCards(containerId, shifts, mode) {
    const container = document.getElementById(containerId);
    if (!container) return;
    if (!shifts.length) {
      container.innerHTML = isGuestMode()
        ? `<div class="panel" style="display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap;">
            <p style="color:var(--text-secondary); margin:0;">No open ${mode} vacancies right now. Register now so you can apply instantly as soon as local merchants post new shifts.</p>
            <button type="button" class="btn btn-primary btn-sm guest-gate-trigger">Register &amp; Activate ₹100/mo Pass</button>
          </div>`
        : `<div class="panel"><p style="color:var(--text-secondary);">No open ${mode} vacancies right now. Check back soon or explore the other shift category.</p></div>`;
      return;
    }

    container.innerHTML = shifts
      .map((s) => {
        const merchantBadge = window.psVerifiedBadgeHtml(Boolean(s.shopkeeper_kyc_verified), {
          label: "Verified Merchant",
        });
        const modeBadge =
          mode === "online"
            ? `<span class="status-label verified">Online · Remote</span>`
            : `<span class="status-label brand">Offline · On-Site</span>`;
        return `
        <article class="item-card" data-shift-title="${window.escapeHtml(s.title)}">
          <div class="item-header">
            <div>
              <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                <h4 style="font-size:1.08rem;">${window.escapeHtml(s.title)}</h4>
                ${modeBadge}
                ${s.is_urgent_sos ? `<span class="status-label blocked">Urgent</span>` : ""}
              </div>
              <div style="display:flex; align-items:center; gap:8px; margin-top:4px; flex-wrap:wrap; font-size:0.84rem; color:var(--text-secondary);">
                <span>${window.escapeHtml(s.shopkeeper_name)}</span>
                ${merchantBadge}
                ${
                  Number(s.shopkeeper_rating_count || 0) > 0
                    ? `<span class="mono" style="font-size:0.78rem; font-weight:700; color:var(--amber);">★ ${Number(
                        s.shopkeeper_rating_average ?? 5
                      ).toFixed(1)} (${Number(s.shopkeeper_rating_count)})</span>`
                    : `<span class="mono" style="font-size:0.75rem; color:var(--text-muted);">★ New Shop</span>`
                }
              </div>
            </div>
            <div style="text-align:right;">
              <div class="mono" style="font-size:1.3rem; font-weight:800; color:var(--emerald);">₹${Number(
                s.pay_amount
              ).toFixed(0)}</div>
              <div style="font-size:0.75rem; color:var(--text-muted);">${s.applicant_count} applied</div>
            </div>
          </div>
          ${
            isSafePosterDataUrl(s.poster_image)
              ? `<div style="margin:10px 0 4px;">
                  <button type="button" class="shift-poster-view-trigger" data-shift-title="${window.escapeHtml(s.title)}" style="display:block; width:100%; padding:0; border:1px solid var(--border-subtle); border-radius:12px; overflow:hidden; background:#f8fafc; cursor:zoom-in;">
                    <img src="${s.poster_image}" alt="Job poster for ${window.escapeHtml(s.title)}" style="display:block; width:100%; max-height:260px; object-fit:contain; background:#f8fafc;" />
                    <div style="font-size:0.75rem; font-weight:600; color:var(--text-secondary); padding:7px 12px; text-align:left; background:var(--surface-1); border-top:1px solid var(--border-subtle);">Job Poster · Tap to view full size</div>
                  </button>
                </div>`
              : ""
          }
          <p style="font-size:0.89rem; color:var(--text-secondary);">${window.escapeHtml(
            s.description
          )}</p>
          <div class="item-meta-line">
            <span>Location: <strong>${window.escapeHtml(s.location)}</strong></span>
            <span>Date: <strong>${window.escapeHtml(s.shift_date)}</strong></span>
            <span>Timing: <strong>${window.escapeHtml(s.shift_time)}</strong></span>
          </div>
          <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap; border-top:1px solid var(--border-subtle); padding-top:12px;">
            <input type="text" id="applyNote_${s.id}" placeholder="Short intro note for merchant (optional)" style="flex:1; min-width:200px;" />
            <button type="button" class="btn btn-primary btn-sm apply-shift-btn" data-shift-id="${s.id}" data-shift-title="${window.escapeHtml(s.title)}" data-merchant-name="${window.escapeHtml(s.shopkeeper_name)}" data-mode="${mode}">Apply Now</button>
          </div>
        </article>`;
      })
      .join("");

    container.querySelectorAll(".shift-poster-view-trigger").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const img = btn.querySelector("img");
        if (img?.src) {
          openStudentPosterLightbox(img.src, btn.dataset.shiftTitle || "Job Poster");
        }
      });
    });

    container.querySelectorAll(".apply-shift-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (isGuestMode()) {
          const shiftTitle = btn.dataset.shiftTitle || "this shift";
          showAuth({
            tab: "register",
            reason: `Step 1: Register your Student Account. Step 2: Complete your ₹100/month payment to apply for "${shiftTitle}".`,
          });
          return;
        }
        if (currentUser && currentUser.subscription_status !== "active") {
          window.psToast(
            "Complete your ₹100/month student pass payment to apply for shifts.",
            "warning"
          );
          openPaymentModal("student_monthly_100");
          return;
        }

        const id = btn.dataset.shiftId;
        const note = (document.getElementById(`applyNote_${id}`)?.value || "").trim();
        pendingApplyShift = {
          id,
          title: btn.dataset.shiftTitle || "Shift",
          merchantName: btn.dataset.merchantName || "Merchant",
          mode: btn.dataset.mode || mode,
          note,
        };
        const metaEl = document.getElementById("applyDiscShiftMeta");
        if (metaEl) {
          metaEl.textContent = `Applying to "${pendingApplyShift.title}" at ${pendingApplyShift.merchantName} (${pendingApplyShift.mode === "online" ? "Online / Remote" : "Offline / On-Site"}).`;
        }
        const checkEl = document.getElementById("stuApplyDisclaimerCheck");
        if (checkEl) checkEl.checked = false;
        document.getElementById("applyDisclaimerModal")?.classList.remove("hidden");
      });
    });

    window.psI18n.translateDynamic(container);
  }

  // --- D3.js 30-DAY AVERAGE COMPLETION TREND LINE CHART ---
  function renderCompletionTrendChart(points) {
    latestTrendPoints = Array.isArray(points) ? points : [];
    const container = document.getElementById("studentTrendChartContainer");
    const tooltip = document.getElementById("studentTrendTooltip");
    const wrap = document.getElementById("studentTrendChartWrap");
    if (!container || !window.d3) return;

    const d3 = window.d3;
    container.innerHTML = "";

    const data = latestTrendPoints.map((pt, idx) => ({
      idx,
      date: pt.date,
      label: pt.label,
      daily_avg: pt.daily_avg === null || pt.daily_avg === undefined ? null : Number(pt.daily_avg),
      rolling_avg: Number(pt.rolling_avg || 0),
      report_count: Number(pt.report_count || 0),
    }));

    if (!data.length) {
      container.innerHTML = `<p style="color:var(--text-muted); font-size:0.86rem; padding:24px 0; text-align:center;">Submit your first work progress report to populate the 30-day completion trend.</p>`;
      return;
    }

    const totalWidth = Math.max(320, Math.round(wrap?.clientWidth || container.clientWidth || 680));
    const totalHeight = 240;
    const margin = { top: 16, right: 18, bottom: 32, left: 42 };
    const width = totalWidth - margin.left - margin.right;
    const height = totalHeight - margin.top - margin.bottom;

    const svg = d3
      .select(container)
      .append("svg")
      .attr("class", "d3-chart-svg")
      .attr("viewBox", `0 0 ${totalWidth} ${totalHeight}`)
      .attr("preserveAspectRatio", "xMidYMid meet");

    const defs = svg.append("defs");
    const gradId = "psCompletionAreaGrad";
    const grad = defs
      .append("linearGradient")
      .attr("id", gradId)
      .attr("x1", "0%")
      .attr("y1", "0%")
      .attr("x2", "0%")
      .attr("y2", "100%");
    grad.append("stop").attr("offset", "0%").attr("stop-color", "#10B981").attr("stop-opacity", 0.32);
    grad.append("stop").attr("offset", "100%").attr("stop-color", "#34D399").attr("stop-opacity", 0.02);

    const g = svg.append("g").attr("transform", `translate(${margin.left},${margin.top})`);

    const x = d3
      .scaleLinear()
      .domain([0, Math.max(1, data.length - 1)])
      .range([0, width]);

    const y = d3.scaleLinear().domain([0, 100]).range([height, 0]);

    // Horizontal gridlines (0, 25, 50, 75, 100)
    const yTicks = [0, 25, 50, 75, 100];
    g.selectAll(".grid-line")
      .data(yTicks)
      .enter()
      .append("line")
      .attr("x1", 0)
      .attr("x2", width)
      .attr("y1", (d) => y(d))
      .attr("y2", (d) => y(d))
      .attr("stroke", document.body.classList.contains("portal-bright") ? "rgba(30, 41, 59, 0.14)" : "rgba(148, 163, 184, 0.2)")
      .attr("stroke-dasharray", (d) => (d === 0 ? "none" : "3,4"))
      .attr("stroke-width", 1);

    const axisLabelColor = document.body.classList.contains("portal-bright") ? "#475569" : "#94a3b8";
    const dotStrokeColor = document.body.classList.contains("portal-bright") ? "#ffffff" : "#0b1222";

    // Y axis labels
    g.selectAll(".y-label")
      .data(yTicks)
      .enter()
      .append("text")
      .attr("x", -10)
      .attr("y", (d) => y(d) + 4)
      .attr("text-anchor", "end")
      .attr("fill", axisLabelColor)
      .attr("font-family", "JetBrains Mono, monospace")
      .attr("font-size", "11px")
      .text((d) => `${d}%`);

    // X axis labels (every 5 days + last day)
    const tickIndices = data
      .map((_, i) => i)
      .filter((i) => i === 0 || i === data.length - 1 || i % 5 === 0);
    g.selectAll(".x-label")
      .data(tickIndices)
      .enter()
      .append("text")
      .attr("x", (i) => x(i))
      .attr("y", height + 22)
      .attr("text-anchor", (i) => (i === 0 ? "start" : i === data.length - 1 ? "end" : "middle"))
      .attr("fill", axisLabelColor)
      .attr("font-family", "JetBrains Mono, monospace")
      .attr("font-size", "10.5px")
      .text((i) => data[i].label);

    // Area under Rolling Avg line
    const areaGen = d3
      .area()
      .x((d) => x(d.idx))
      .y0(height)
      .y1((d) => y(d.rolling_avg))
      .curve(d3.curveMonotoneX);

    g.append("path")
      .datum(data)
      .attr("fill", `url(#${gradId})`)
      .attr("d", areaGen);

    // Smooth Rolling Avg Line (Classic Emerald Green)
    const lineGen = d3
      .line()
      .x((d) => x(d.idx))
      .y((d) => y(d.rolling_avg))
      .curve(d3.curveMonotoneX);

    g.append("path")
      .datum(data)
      .attr("fill", "none")
      .attr("stroke", "#059669")
      .attr("stroke-width", 2.8)
      .attr("stroke-linecap", "round")
      .attr("d", lineGen);

    // Warm Amber dots for days that have submitted reports
    const activeDays = data.filter((d) => d.report_count > 0 && d.daily_avg !== null);
    g.selectAll(".daily-dot")
      .data(activeDays)
      .enter()
      .append("circle")
      .attr("cx", (d) => x(d.idx))
      .attr("cy", (d) => y(d.daily_avg))
      .attr("r", 4.6)
      .attr("fill", "#D97706")
      .attr("stroke", dotStrokeColor)
      .attr("stroke-width", 2);

    // Interactive focus crosshair & hover dot
    const focusLine = g
      .append("line")
      .attr("y1", 0)
      .attr("y2", height)
      .attr("stroke", axisLabelColor)
      .attr("stroke-width", 1.2)
      .attr("stroke-dasharray", "3,3")
      .style("opacity", 0);

    const focusDot = g
      .append("circle")
      .attr("r", 5.5)
      .attr("fill", "#10B981")
      .attr("stroke", dotStrokeColor)
      .attr("stroke-width", 2.2)
      .style("opacity", 0);

    const showTipForIndex = (idx) => {
      const pt = data[Math.max(0, Math.min(data.length - 1, idx))];
      if (!pt) return;
      const cx = x(pt.idx);
      const cy = y(pt.rolling_avg);
      focusLine.attr("x1", cx).attr("x2", cx).style("opacity", 0.65);
      focusDot.attr("cx", cx).attr("cy", cy).style("opacity", 1);

      if (tooltip) {
        const dailyText =
          pt.daily_avg !== null ? `${pt.daily_avg}% (${pt.report_count} report${pt.report_count === 1 ? "" : "s"})` : "No new report";
        tooltip.innerHTML = `<div style="font-weight:700; margin-bottom:2px;">${window.escapeHtml(pt.label)} (${window.escapeHtml(pt.date)})</div>
          <div>Rolling Avg: <strong class="mono" style="color:#34D399;">${pt.rolling_avg}%</strong></div>
          <div>Daily Avg: <strong class="mono" style="color:#FBBF24;">${window.escapeHtml(dailyText)}</strong></div>`;
        const leftPx = Math.min(totalWidth - 195, Math.max(8, margin.left + cx - 70));
        const topPx = Math.max(4, margin.top + cy - 72);
        tooltip.style.left = `${leftPx}px`;
        tooltip.style.top = `${topPx}px`;
        tooltip.style.opacity = "1";
      }
    };

    g.append("rect")
      .attr("width", width)
      .attr("height", height)
      .attr("fill", "transparent")
      .style("cursor", "crosshair")
      .on("mousemove touchmove", function (event) {
        const [mx] = d3.pointer(event, this);
        const idx = Math.round(x.invert(mx));
        showTipForIndex(idx);
      })
      .on("mouseleave", function () {
        focusLine.style("opacity", 0);
        focusDot.style("opacity", 0);
        if (tooltip) tooltip.style.opacity = "0";
      });
  }

  // --- WORK PROGRESS REPORTS ---
  async function loadStudentReports() {
    try {
      const data = await apiFetch("/api/reports/my-student", { headers: authHeaders() });
      const stats = data.analytics || {};
      const shifts = data.eligible_shifts || [];
      const reports = data.reports || [];
      const trend = data.completion_trend_30d || [];

      document.getElementById("badgeReportsCount").textContent = String(stats.total_reports || 0);
      document.getElementById("repStatTotal").textContent = String(stats.total_reports || 0);
      document.getElementById("repStatHours").textContent = `${Number(
        stats.total_hours || 0
      ).toFixed(1)}h`;
      document.getElementById("repStatAvgProg").textContent = `${stats.avg_progress || 0}%`;
      document.getElementById("repStatApproved").textContent = String(stats.approved_count || 0);
      const kpiAppEl = document.getElementById("kpiApprovedReports");
      if (kpiAppEl) kpiAppEl.textContent = String(stats.approved_count || 0);

      renderCompletionTrendChart(trend);

      const sel = document.getElementById("repShiftSelect");
      if (!shifts.length) {
        sel.innerHTML = `<option value="">No assigned shifts yet (get approved on a shift first)</option>`;
        document.getElementById("submitProgressReportBtn").disabled = true;
      } else {
        sel.innerHTML = shifts
          .map(
            (s) =>
              `<option value="${s.id}">#${s.id} · ${window.escapeHtml(s.title)} (${s.job_mode} · ${s.status})</option>`
          )
          .join("");
        document.getElementById("submitProgressReportBtn").disabled = false;
      }

      const listEl = document.getElementById("studentReportsList");
      if (!reports.length) {
        listEl.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">No work progress reports submitted yet. Once a merchant approves your shift application, log milestones and hours here.</p></div>`;
        return;
      }

      listEl.innerHTML = reports
        .map((r) => {
          const statusClass = r.status;
          const checklistHtml =
            r.checklist_items && r.checklist_items.length
              ? `<div style="display:flex; flex-wrap:wrap; gap:8px; font-size:0.8rem; color:var(--text-secondary);">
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
          const feedbackHtml = r.merchant_feedback
            ? `<div class="notice ${
                r.status === "approved" ? "notice-emerald" : "notice-amber"
              }" style="margin-top:4px;">
                  <strong>Merchant Review:</strong> ${window.escapeHtml(r.merchant_feedback)}
                </div>`
            : "";
          const proofHtml = r.deliverables_url
            ? `<a href="${window.escapeHtml(
                r.deliverables_url
              )}" target="_blank" rel="noopener noreferrer" style="color:var(--brand-primary); font-size:0.82rem; font-weight:600;">View Deliverable Proof ↗</a>`
            : "";

          return `
          <article class="item-card">
            <div class="item-header">
              <div>
                <div style="font-size:0.78rem; color:var(--text-muted);">${window.escapeHtml(
                  r.shift_title
                )} · ${window.escapeHtml(r.merchant_name)}</div>
                <h4 style="font-size:1.05rem; margin-top:2px;">${window.escapeHtml(
                  r.milestone_title
                )}</h4>
              </div>
              <span class="status-label ${statusClass}">${window.escapeHtml(
            r.status.replace(/_/g, " ")
          )}</span>
            </div>

            <div>
              <div style="display:flex; justify-content:space-between; font-size:0.82rem; margin-bottom:6px;">
                <span>Completion Progress</span>
                <strong class="mono">${r.progress_percent}% · ${r.hours_logged} hrs logged</strong>
              </div>
              <div class="progress-track">
                <div class="progress-fill" style="width:${r.progress_percent}%;"></div>
              </div>
            </div>

            <p style="font-size:0.88rem; color:var(--text-secondary);">${window.escapeHtml(
              r.work_summary
            )}</p>
            ${checklistHtml}
            ${proofHtml}
            ${feedbackHtml}
            <div style="font-size:0.75rem; color:var(--text-muted);">Report #${r.id} · Submitted ${window.escapeHtml(
            r.created_at
          )} UTC</div>
          </article>`;
        })
        .join("");

      window.psI18n.translateDynamic(listEl);
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  function renderStudentAutopayCard() {
    if (!currentUser) return;
    const badge = document.getElementById("studentAutopayBadge");
    const summary = document.getElementById("studentAutopaySummary");
    const upiInput = document.getElementById("walletAutopayUpi");
    const appSelect = document.getElementById("walletAutopayApp");
    const toggleBtn = document.getElementById("toggleStudentAutopayBtn");
    if (!badge || !summary) return;

    if (upiInput && currentUser.autopay_upi_id && !upiInput.value) {
      upiInput.value = currentUser.autopay_upi_id;
    }
    if (appSelect && currentUser.autopay_upi_app) {
      appSelect.value = currentUser.autopay_upi_app;
    }

    if (currentUser.autopay_enabled) {
      badge.textContent = "Auto-Pay Active";
      badge.className = "status-label verified";
      const nextDate = currentUser.autopay_next_charge_at
        ? new Date(currentUser.autopay_next_charge_at).toLocaleDateString()
        : "Next 30-day renewal";
      summary.innerHTML = `Mandate <strong class="mono">${window.escapeHtml(
        currentUser.autopay_mandate_id || "ACTIVE"
      )}</strong> linked to <strong class="mono">${window.escapeHtml(
        currentUser.autopay_upi_id || ""
      )}</strong> (${window.escapeHtml(
        currentUser.autopay_upi_app || "UPI"
      )}) · Next ₹100/month renewal: <strong>${window.escapeHtml(nextDate)}</strong>.`;
      if (toggleBtn) {
        toggleBtn.classList.remove("hidden");
        toggleBtn.textContent = "Pause Auto-Pay";
      }
    } else if (currentUser.autopay_upi_id) {
      badge.textContent = "Paused";
      badge.className = "status-label pending";
      summary.innerHTML = `Auto-Pay mandate on <strong class="mono">${window.escapeHtml(
        currentUser.autopay_upi_id
      )}</strong> is paused. Resume anytime for automatic ₹100/month renewal.`;
      if (toggleBtn) {
        toggleBtn.classList.remove("hidden");
        toggleBtn.textContent = "Resume Auto-Pay";
      }
    } else {
      badge.textContent = "Not Configured";
      badge.className = "status-label";
      summary.textContent =
        "Set up UPI Auto-Pay so your ₹100/month (30-day) student membership renews automatically (using your referral wallet first, then UPI Auto-Pay for any balance).";
      toggleBtn?.classList.add("hidden");
    }
  }

  // --- WALLET & RECEIVE QR ---
  async function loadWallet() {
    try {
      const [walletData, qrData] = await Promise.all([
        apiFetch("/api/payments/wallet", { headers: authHeaders() }),
        apiFetch("/api/payments/wallet/receive-qr", { headers: authHeaders() }),
      ]);
      currentUser = walletData.user;
      renderUserChrome();
      renderStudentAutopayCard();

      const qrImg = document.getElementById("studentReceiveQrImg");
      if (qrImg && qrData.qr_data_url) {
        qrImg.src = qrData.qr_data_url;
        qrImg.dataset.downloadHref = qrData.qr_data_url;
      }
      document.getElementById("studentReceiveUpiLabel").textContent = qrData.upi_id || "";

      const bankUpiIn = document.getElementById("studentBankUpiInput");
      if (bankUpiIn) {
        bankUpiIn.value = currentUser.bank_upi_id || currentUser.autopay_upi_id || "";
      }

      const credits = Number(currentUser.pocket_shift_credits || 0);
      const breakdown = currentUser.referral_wallet_breakdown || {
        reserved_for_renewal_inr: Math.min(credits, 100),
        withdrawable_available_inr: Math.max(0, credits - 100),
      };
      const split = currentUser.next_renewal_split || null;
      const creditsAmtEl = document.getElementById("walletCreditsAmount");
      const reservedEl = document.getElementById("walletReservedAmount");
      const withdrawableEl = document.getElementById("walletWithdrawableAmount");
      const creditsNoteEl = document.getElementById("walletCreditsNote");
      const splitNoteEl = document.getElementById("walletRenewalSplitNote");
      const redeemBtn = document.getElementById("redeemCreditsSubBtn");
      const withdrawUpiEl = document.getElementById("withdrawRefUpi");
      const withdrawAmtEl = document.getElementById("withdrawRefAmount");

      if (creditsAmtEl) creditsAmtEl.textContent = `₹${credits.toFixed(0)}`;
      if (reservedEl) {
        reservedEl.textContent = `₹${Number(breakdown.reserved_for_renewal_inr || 0).toFixed(0)} / ₹100`;
      }
      if (withdrawableEl) {
        withdrawableEl.textContent = `₹${Number(breakdown.withdrawable_available_inr || 0).toFixed(0)}`;
      }
      if (withdrawUpiEl && !withdrawUpiEl.value) {
        withdrawUpiEl.value = currentUser.bank_upi_id || currentUser.autopay_upi_id || "";
      }
      if (withdrawAmtEl) {
        const maxWd = Number(breakdown.withdrawable_available_inr || 0);
        withdrawAmtEl.max = String(maxWd);
        withdrawAmtEl.placeholder = maxWd > 0 ? `Max ₹${maxWd.toFixed(0)}` : "Enter amount";
      }
      if (creditsNoteEl) {
        creditsNoteEl.textContent = "";
      }
      if (splitNoteEl) {
        splitNoteEl.textContent = "";
      }
      if (redeemBtn) {
        const canRenew = split ? Boolean(split.can_auto_renew) : credits >= 100;
        redeemBtn.disabled = !canRenew;
        if (credits >= 100) {
          redeemBtn.textContent = "Renew ₹100/Mo Plan from Wallet (₹0 UPI)";
        } else if (canRenew && split && split.wallet_deducted_inr > 0) {
          redeemBtn.textContent = `Renew ₹100/Mo (₹${split.wallet_deducted_inr} Wallet + ₹${split.autopay_deducted_inr} Auto-Pay)`;
        } else if (canRenew) {
          redeemBtn.textContent = "Renew ₹100/Mo via UPI Auto-Pay";
        } else {
          redeemBtn.textContent = "Link UPI Auto-Pay or Reach ₹100 Wallet";
        }
      }

      const goal = Number(currentUser.pocket_goal || 3000);
      const bal = Number(currentUser.total_bank_wages_earned ?? currentUser.wallet_balance ?? 0);
      const pct = Math.min(100, Math.round((bal / Math.max(1, goal)) * 100));
      document.getElementById("goalInput").value = String(goal);
      document.getElementById("goalProgressFill").style.width = `${pct}%`;
      document.getElementById(
        "goalProgressLabel"
      ).textContent = `₹${bal.toFixed(0)} of ₹${goal.toFixed(0)} (${pct}%)`;

      const txs = walletData.transactions || [];
      const txEl = document.getElementById("walletTxList");
      if (!txs.length) {
        txEl.innerHTML = `<p style="color:var(--text-secondary); font-size:0.88rem;">No wallet transactions yet.</p>`;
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

  // --- STUDENT REFERRAL & EARN (NON-WITHDRAWABLE POCKET SHIFT CREDITS) ---
  async function loadStudentReferrals() {
    try {
      const data = await apiFetch("/api/payments/referrals/me", { headers: authHeaders() });
      const credits = Number(data.pocket_shift_credits || 0);
      const breakdown = data.referral_wallet_breakdown || {
        reserved_for_renewal_inr: Math.min(credits, 100),
        withdrawable_available_inr: Math.max(0, credits - 100),
      };
      const split = data.next_renewal_split || null;
      const totalCount = Number(data.referral_total_count || 0);
      const cycleCount = Number(data.referral_cycle_count || 0);
      const target = Number(data.referral_milestone_target || 10);
      const totalEarned = Number(data.referral_total_earned || 0);

      if (currentUser) {
        currentUser.pocket_shift_credits = credits;
        currentUser.referral_wallet_breakdown = breakdown;
        currentUser.next_renewal_split = split;
        currentUser.referral_code = data.referral_code;
      }

      const sideBadge = document.getElementById("badgeReferralCredits");
      if (sideBadge) sideBadge.textContent = `₹${credits.toFixed(0)}`;
      const kpiCredits = document.getElementById("kpiCreditsBalance");
      if (kpiCredits) kpiCredits.textContent = `₹${credits.toFixed(0)}`;

      const statCredits = document.getElementById("refStatCredits");
      if (statCredits) statCredits.textContent = `₹${credits.toFixed(0)}`;
      const statBreakdownSub = document.getElementById("refStatBreakdownSub");
      if (statBreakdownSub) {
        statBreakdownSub.textContent = "Referral rewards balance";
      }
      const statWithdrawable = document.getElementById("refStatWithdrawable");
      if (statWithdrawable) {
        statWithdrawable.textContent = `₹${Number(breakdown.withdrawable_available_inr || 0).toFixed(0)}`;
      }
      const statTotal = document.getElementById("refStatTotalCount");
      if (statTotal) statTotal.textContent = String(totalCount);
      const statEarned = document.getElementById("refStatTotalEarned");
      if (statEarned) statEarned.textContent = `₹${totalEarned.toFixed(0)} total earned`;
      const statCycle = document.getElementById("refStatCycle");
      if (statCycle) statCycle.textContent = `${cycleCount} / ${target}`;

      const codeEl = document.getElementById("myReferralCodeText");
      if (codeEl) codeEl.textContent = data.referral_code || "PSREF";

      const shareUrl = `${window.location.origin}${data.share_path || `/student/?ref=${encodeURIComponent(data.referral_code || "")}`}`;
      const waBtn = document.getElementById("shareRefWhatsappBtn");
      if (waBtn) {
        const msg = `Join PocketShift for verified local student part-time shifts with instant Direct Bank UPI wages! Use my Referral Code ${data.referral_code} when registering: ${shareUrl}`;
        waBtn.href = `https://wa.me/?text=${encodeURIComponent(msg)}`;
      }

      const pct = Math.min(100, Math.round((cycleCount / Math.max(1, target)) * 100));
      const pctLabel = document.getElementById("refCyclePctLabel");
      if (pctLabel) {
        pctLabel.textContent =
          cycleCount >= target
            ? `10 / 10 complete — ₹25 Direct Bonus ready!`
            : `${cycleCount} / ${target} students referred`;
      }
      const pctFill = document.getElementById("refCycleProgressFill");
      if (pctFill) pctFill.style.width = `${pct}%`;

      const refRedeemBtn = document.getElementById("refRedeemSubBtn");
      if (refRedeemBtn) {
        const canRenew = split ? Boolean(split.can_auto_renew) : credits >= 100;
        refRedeemBtn.disabled = !canRenew;
        if (credits >= 100) {
          refRedeemBtn.textContent = "Renew ₹100/Mo Plan from Wallet";
        } else if (canRenew && split && split.wallet_deducted_inr > 0) {
          refRedeemBtn.textContent = `Renew ₹100/Mo (₹${split.wallet_deducted_inr} Wallet + ₹${split.autopay_deducted_inr} Auto-Pay)`;
        } else if (canRenew) {
          refRedeemBtn.textContent = "Renew ₹100/Mo via Auto-Pay";
        } else {
          refRedeemBtn.textContent = `Renewal Wallet (₹${credits.toFixed(0)} / ₹100)`;
        }
      }

      const listEl = document.getElementById("studentReferralsList");
      if (listEl) {
        const rows = data.referrals || [];
        if (!rows.length) {
          listEl.innerHTML = `<p style="color:var(--text-secondary); font-size:0.88rem;">No referrals yet. Share your Referral Code <strong class="mono">${window.escapeHtml(
            data.referral_code || ""
          )}</strong> with classmates to earn up to ₹20 per friend and get ₹25 directly for every 10 students you refer!</p>`;
        } else {
          listEl.innerHTML = rows
            .map((r) => {
              const tierLabel =
                r.tier === "milestone_25_over_10"
                  ? `<span class="status-label verified">₹25 Direct Bonus</span>`
                  : `<span class="status-label brand">Referral Bonus</span>`;
              return `
              <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; padding:12px 14px; border:1px solid var(--border-subtle); border-radius:10px; flex-wrap:wrap;">
                <div>
                  <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                    <strong style="font-size:0.92rem;">${window.escapeHtml(r.referred_user_name)}</strong>
                    ${tierLabel}
                  </div>
                  <div class="mono" style="font-size:0.75rem; color:var(--text-muted); margin-top:3px;">
                    ${window.escapeHtml(r.created_at)}
                  </div>
                </div>
                <div class="mono" style="font-weight:800; font-size:1.05rem; color:var(--brand-primary);">
                  +₹${Number(r.reward_amount_inr).toFixed(0)} Credits
                </div>
              </div>`;
            })
            .join("");
        }
      }
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  async function redeemCreditsForSubscription() {
    try {
      const resp = await apiFetch("/api/payments/credits/redeem-subscription", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({}),
      });
      currentUser = resp.user;
      renderUserChrome();
      loadWallet();
      loadStudentReferrals();
      window.psToast(resp.message, "success");
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  // --- APPLICATIONS ---
  async function loadMyApplications() {
    try {
      const data = await apiFetch("/api/shifts/my-student-shifts", { headers: authHeaders() });
      const items = data.my_shifts || [];
      const el = document.getElementById("myAppsList");
      if (!items.length) {
        el.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">You haven't applied to any vacancies yet.</p></div>`;
        return;
      }

      el.innerHTML = items
        .map((s) => {
          // Security: NEVER display start_otp in Student UI — only the Merchant holds the Arrival OTP
          const otpSection =
            s.application_status === "accepted" && s.status === "assigned"
              ? `<div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap; border-top:1px solid var(--border-subtle); padding-top:12px;">
                  <span style="font-size:0.82rem; color:var(--text-secondary);">Ask the shop owner for your 4-digit Arrival OTP when you reach the workplace:</span>
                  <input type="text" id="otpInput_${s.id}" maxlength="4" placeholder="Enter 4-digit OTP" style="max-width:160px;" class="mono" />
                  <button type="button" class="btn btn-emerald btn-sm verify-otp-btn" data-shift-id="${s.id}">Verify Check-In</button>
                </div>`
              : "";

          const contactBtns =
            s.application_status === "accepted" && s.shopkeeper_phone
              ? window.psCallWhatsappButtonsHtml(
                  s.shopkeeper_phone,
                  "Merchant",
                  `Hi ${s.shopkeeper_name || "Merchant"}, I am ${
                    currentUser?.name || "your PocketShift student"
                  } assigned to "${s.title}" on PocketShift.`
                )
              : "";

          const progressShortcut =
            s.application_status === "accepted"
              ? `<button type="button" class="btn btn-outline btn-sm goto-progress-btn" data-shift-id="${s.id}">Submit Work Progress Report</button>`
              : "";

          const rateShopBtn = `<button type="button" class="btn btn-indigo btn-sm rate-shop-card-btn" data-shift-id="${s.id}" data-shopkeeper-id="${s.shopkeeper_id}">★ Rate Shop (0★ / 5★)</button>`;

          const connectedDisclaimer =
            s.application_status === "accepted"
              ? `<div class="notice notice-amber" style="font-size:0.81rem; line-height:1.5;">
                  <strong>Platform Responsibility Notice:</strong> You are now directly connected with <strong>${window.escapeHtml(
                    s.shopkeeper_name
                  )}</strong>. PocketShift only facilitates the connection and is <strong>not responsible</strong> for workplace conditions, direct agreements, safety, or payment/work disputes after you connect with each other.
                </div>`
              : "";

          return `
          <article class="item-card">
            <div class="item-header">
              <div>
                <h4 style="font-size:1.05rem;">${window.escapeHtml(s.title)}</h4>
                <div style="font-size:0.84rem; color:var(--text-secondary);">${window.escapeHtml(
                  s.shopkeeper_name
                )} · ${window.escapeHtml(s.location)} · ₹${Number(s.pay_amount).toFixed(0)}</div>
              </div>
              <span class="status-label ${
                s.application_status === "accepted"
                  ? "approved"
                  : s.application_status === "rejected"
                  ? "rejected"
                  : "pending"
              }">${window.escapeHtml(s.application_status)} · ${window.escapeHtml(s.status)}</span>
            </div>
            ${
              s.screening_note
                ? `<div class="notice notice-brand">Merchant Screening Note: ${window.escapeHtml(
                    s.screening_note
                  )}</div>`
                : ""
            }
            ${connectedDisclaimer}
            ${otpSection}
            <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">${contactBtns}${progressShortcut}${rateShopBtn}</div>
          </article>`;
        })
        .join("");

      el.querySelectorAll(".verify-otp-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.dataset.shiftId;
          const otp = (document.getElementById(`otpInput_${id}`)?.value || "").trim();
          try {
            const resp = await apiFetch(`/api/shifts/${id}/verify-arrival-otp`, {
              method: "POST",
              headers: authHeaders(),
              body: JSON.stringify({ otp }),
            });
            window.psToast(resp.message, "success");
            loadMyApplications();
            loadStudentReports();
          } catch (err) {
            window.psToast(err.message, "error");
          }
        });
      });

      el.querySelectorAll(".goto-progress-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          switchView("viewProgress");
        });
      });

      el.querySelectorAll(".rate-shop-card-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          openRateShopModal(btn.dataset.shiftId || "", btn.dataset.shopkeeperId || "");
        });
      });
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  // --- STUDENT SHOP RATING & CONFIDENTIAL 0-STAR AI SAFETY ENGINE ---
  function selectRatingStars(stars) {
    selectedRatingStars = Math.max(0, Math.min(5, Number(stars)));
    const zeroBox = document.getElementById("zeroStarProblemBox");
    const submitBtn = document.getElementById("submitShopRatingBtn");
    const btn5 = document.getElementById("rateBtn5Star");
    const btn0 = document.getElementById("rateBtn0Star");

    document.querySelectorAll("[data-rate-stars]").forEach((b) => {
      const val = Number(b.dataset.rateStars);
      const isSelected = val === selectedRatingStars;
      b.style.outline = isSelected ? "2px solid var(--brand-primary)" : "none";
      b.style.outlineOffset = isSelected ? "2px" : "0";
    });

    if (btn5) {
      btn5.className = selectedRatingStars === 5 ? "btn btn-emerald" : "btn btn-outline";
    }
    if (btn0) {
      btn0.className = selectedRatingStars === 0 ? "btn btn-primary" : "btn btn-outline";
      if (selectedRatingStars === 0) {
        btn0.style.background = "var(--danger)";
        btn0.style.borderColor = "var(--danger)";
        btn0.style.color = "#ffffff";
      } else {
        btn0.style.background = "";
        btn0.style.borderColor = "var(--danger)";
        btn0.style.color = "var(--danger)";
      }
    }

    if (selectedRatingStars === 0) {
      zeroBox?.classList.remove("hidden");
      if (submitBtn) {
        submitBtn.textContent = "Submit 0★ Private Complaint for AI Safety Analysis";
      }
    } else {
      zeroBox?.classList.add("hidden");
      if (submitBtn) {
        submitBtn.textContent =
          selectedRatingStars === 5
            ? "Submit 5★ Happy Shop Rating"
            : `Submit ${selectedRatingStars}★ Shop Rating`;
      }
    }
  }

  async function loadStudentShopReviews(preselectShiftId, preselectShopkeeperId) {
    const sel = document.getElementById("rateShopSelect");
    const listEl = document.getElementById("studentPastReviewsList");
    try {
      const data = await apiFetch("/api/shifts/my-reviews", { headers: authHeaders() });
      const shops = data.eligible_shops || [];
      const reviews = data.my_reviews || [];

      if (sel) {
        if (!shops.length) {
          sel.innerHTML = `<option value="">No registered shops available yet</option>`;
        } else {
          sel.innerHTML = shops
            .map((sh) => {
              const val = `${sh.shopkeeper_id}|${sh.shift_id || ""}`;
              const label = `${sh.shopkeeper_name} — ${sh.shift_title} (${sh.location}) · ★ ${Number(
                sh.shop_rating_average ?? 5
              ).toFixed(1)}`;
              return `<option value="${window.escapeHtml(val)}">${window.escapeHtml(label)}</option>`;
            })
            .join("");

          if (preselectShopkeeperId) {
            const exact = `${preselectShopkeeperId}|${preselectShiftId || ""}`;
            const fallback = shops.find((s) => String(s.shopkeeper_id) === String(preselectShopkeeperId));
            if (Array.from(sel.options).some((o) => o.value === exact)) {
              sel.value = exact;
            } else if (fallback) {
              sel.value = `${fallback.shopkeeper_id}|${fallback.shift_id || ""}`;
            }
          }
        }
      }

      if (listEl) {
        if (!reviews.length) {
          listEl.innerHTML = `<p style="font-size:0.82rem; color:var(--text-muted);">No shop ratings submitted yet. Give 5★ to great shops or 0★ privately if you faced a problem.</p>`;
        } else {
          listEl.innerHTML = reviews
            .map((r) => {
              const isZero = r.stars === 0;
              const actionBadge =
                r.ai_action_taken === "banned_permanently"
                  ? `<span class="status-label blocked">Merchant Permanently Banned (Strike 2)</span>`
                  : r.ai_action_taken === "suspended_1_year"
                  ? `<span class="status-label blocked">Merchant Suspended 1 Year (Strike 1)</span>`
                  : r.ai_action_taken === "minor_warning_logged"
                  ? `<span class="status-label pending">Warning Logged</span>`
                  : r.ai_action_taken === "unverified_no_penalty"
                  ? `<span class="status-label">Unverified — No Penalty</span>`
                  : `<span class="status-label verified">${r.stars}★ Rating Saved</span>`;

              return `
              <div style="border:1px solid var(--border-subtle); border-radius:10px; padding:10px 12px; background:var(--bg-canvas); font-size:0.82rem;">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
                  <strong>${window.escapeHtml(r.shopkeeper_name)} (${r.stars}★)</strong>
                  ${actionBadge}
                </div>
                <div style="color:var(--text-secondary); margin-top:4px;">${window.escapeHtml(
                  r.ai_public_verdict
                )}</div>
                ${
                  isZero
                    ? `<div style="color:var(--brand-primary); font-size:0.75rem; margin-top:4px;">🔒 ${window.escapeHtml(
                        r.reason_privacy_shield
                      )}</div>`
                    : ""
                }
              </div>`;
            })
            .join("");
        }
      }
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  async function openRateShopModal(preselectShiftId = "", preselectShopkeeperId = "") {
    const modal = document.getElementById("rateShopModal");
    const banner = document.getElementById("rateShopVerdictBanner");
    if (banner) {
      banner.classList.add("hidden");
      banner.textContent = "";
    }
    const reasonInput = document.getElementById("ratePrivateReasonInput");
    if (reasonInput) reasonInput.value = "";
    selectRatingStars(5);
    modal?.classList.remove("hidden");
    await loadStudentShopReviews(preselectShiftId, preselectShopkeeperId);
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
        { label: "Verified Identity" }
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
          const proofText = data.has_kyc_photo_proof ? " · Photo Proof: <strong>Uploaded ✓</strong>" : "";
          linkedBox.innerHTML = `<strong>Submitted ID:</strong> ${window.escapeHtml(
            KYC_DOC_META[chosenKey]?.title || chosenKey
          )} (<span class="mono">${window.escapeHtml(chosenDoc.masked_number)}</span>)${proofText} · Ref: <span class="mono">${window.escapeHtml(
            data.kyc_provider_ref || "N/A"
          )}</span>`;
        } else {
          linkedBox.classList.add("hidden");
        }
      }

      const pendingBox = document.getElementById("kycPendingBox");
      if (data.kyc_status === "pending") {
        pendingBox.classList.remove("hidden");
        document.getElementById("kycPendingHint").textContent =
          `Your ID & photo proof are queued for verification in the private PocketShift Admin Panel (Ref: ${data.kyc_provider_ref || ""}). Tap Refresh Verification Status once reviewed.`;
      } else {
        pendingBox.classList.add("hidden");
      }

      updateKycFlowSteps();
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  // --- REAL PRODUCTION PAYMENT CHECKOUT MODAL ---
  async function openPaymentModal(purpose) {
    const modal = document.getElementById("paymentModal");
    const title = document.getElementById("payModalTitle");
    const amtWrap = document.getElementById("payAmountInputWrap");
    const body = document.getElementById("payCheckoutBody");

    modal.classList.remove("hidden");
    body.classList.add("hidden");
    activeOrder = null;

    const gwAutopayWrap = document.getElementById("gwAutopayWrap");
    if (purpose === "student_annual_100" || purpose === "student_monthly_100") {
      title.textContent = "Student Monthly Membership — ₹100 / month";
      amtWrap.classList.add("hidden");
      gwAutopayWrap?.classList.remove("hidden");
      const senderInput = document.getElementById("checkoutSenderUpi");
      if (senderInput && currentUser?.autopay_upi_id) {
        senderInput.value = currentUser.autopay_upi_id;
      }
      await createCheckoutOrder("student_monthly_100", 100);
    } else {
      title.textContent = "Add Money to Pocket UPI Wallet";
      amtWrap.classList.remove("hidden");
      gwAutopayWrap?.classList.add("hidden");
    }
  }

  async function createCheckoutOrder(purpose, amount) {
    try {
      const order = await apiFetch("/api/payments/gateway/create-order", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ purpose, amount }),
      });
      activeOrder = order;

      if (order.mode === "live_razorpay" && typeof window.Razorpay === "function") {
        const rzp = new window.Razorpay({
          key: order.key_id,
          amount: order.amount_paise,
          currency: order.currency,
          name: "PocketShift India",
          description:
            purpose === "student_monthly_100" || purpose === "student_annual_100"
              ? "₹100/Month Student Membership (30 Days)"
              : "Pocket UPI Wallet Top-Up",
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
                }),
              });
              currentUser = verified.user;
              renderUserChrome();
              loadWallet();
              document.getElementById("paymentModal").classList.add("hidden");
              window.psToast(verified.message, "success");
            } catch (err) {
              window.psToast(err.message, "error");
            }
          },
        });
        rzp.open();
        return;
      }

      document.getElementById("checkoutOrderId").textContent = order.order_id;
      document.getElementById("checkoutAmount").textContent = `₹${Number(order.amount).toFixed(0)}`;
      document.getElementById("checkoutQrImg").src = order.upi_qr_data_url || "";
      document.getElementById("checkoutMerchantUpi").textContent = order.merchant_upi_id || "";
      document.getElementById("linkGpay").href = order.app_links?.gpay || order.upi_intent_url;
      document.getElementById("linkPhonepe").href = order.app_links?.phonepe || order.upi_intent_url;
      document.getElementById("linkPaytm").href = order.app_links?.paytm || order.upi_intent_url;
      document.getElementById("linkBhim").href = order.app_links?.bhim || order.upi_intent_url;
      document.getElementById("checkoutUtrInput").value = "";
      document.getElementById("payCheckoutBody").classList.remove("hidden");
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  // --- REAL UNIVERSAL QR SCANNER (jsQR: Camera + Image Upload) ---
  function parseScannedUpi(raw) {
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
            note: tn || (pn ? `UPI to ${pn}` : "QR Payment"),
          };
        }
      } catch {}
    }
    const match = text.match(/[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}/);
    if (match) {
      return { upiId: match[0], amount: null, note: "QR Payment" };
    }
    return null;
  }

  function applyDecodedQr(rawData) {
    const parsed = parseScannedUpi(rawData);
    if (!parsed) {
      document.getElementById("qrScannerStatus").textContent =
        "QR code detected, but it does not contain a valid UPI ID (pa=...@...). Try a UPI QR.";
      return false;
    }
    stopQrCamera();
    document.getElementById("qrScannerModal").classList.add("hidden");
    switchView("viewWallet");
    document.getElementById("payRecipientUpi").value = parsed.upiId;
    if (parsed.amount) document.getElementById("payAmount").value = String(parsed.amount);
    if (parsed.note) document.getElementById("payNote").value = parsed.note;
    window.psToast(`QR Scanned! Recipient UPI: ${parsed.upiId}`, "success");
    return true;
  }

  function stopQrCamera() {
    if (qrRafId) {
      cancelAnimationFrame(qrRafId);
      qrRafId = null;
    }
    if (qrStream) {
      qrStream.getTracks().forEach((t) => t.stop());
      qrStream = null;
    }
    const video = document.getElementById("qrVideo");
    if (video) video.srcObject = null;
  }

  async function startQrCamera() {
    stopQrCamera();
    const statusEl = document.getElementById("qrScannerStatus");
    const video = document.getElementById("qrVideo");
    const canvas = document.getElementById("qrDecodeCanvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });

    if (typeof window.jsQR !== "function") {
      statusEl.textContent = "QR decoding library did not load. Please reload the page.";
      return;
    }

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      statusEl.textContent =
        "Camera access is unavailable in this browser. Use 'Upload QR Image from Device' below.";
      return;
    }

    try {
      statusEl.textContent = "Requesting camera access...";
      qrStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false,
      });
      video.srcObject = qrStream;
      await video.play();
      statusEl.textContent = "Camera live — align any UPI QR code inside the frame.";

      const tickScan = () => {
        if (!qrStream) return;
        if (video.readyState === video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = window.jsQR(imageData.data, imageData.width, imageData.height, {
            inversionAttempts: "attemptBoth",
          });
          if (code && code.data) {
            if (applyDecodedQr(code.data)) return;
          }
        }
        qrRafId = requestAnimationFrame(tickScan);
      };
      qrRafId = requestAnimationFrame(tickScan);
    } catch {
      statusEl.textContent =
        "Camera permission blocked or no camera detected. Use 'Upload QR Image from Device' below to scan any QR screenshot.";
    }
  }

  function decodeQrFromFile(file) {
    if (!file) return;
    const statusEl = document.getElementById("qrScannerStatus");
    if (typeof window.jsQR !== "function") {
      statusEl.textContent = "QR engine unavailable.";
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.getElementById("qrDecodeCanvas");
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        const maxDim = 900;
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
        canvas.width = Math.max(1, Math.round(img.width * scale));
        canvas.height = Math.max(1, Math.round(img.height * scale));
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = window.jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: "attemptBoth",
        });
        if (code && code.data) {
          applyDecodedQr(code.data);
        } else {
          statusEl.textContent =
            "Could not detect a QR code in that image. Upload a clearer UPI QR screenshot.";
          window.psToast("No QR code found in the selected image.", "warning");
        }
      };
      img.src = String(reader.result || "");
    };
    reader.readAsDataURL(file);
  }

  // --- EVENT WIRING ---
  async function init() {
    await window.psI18n.initLanguageSelector("headerLangSelect", "ps_student_lang", async (lang) => {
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

    // Auth Tabs & Guest Back/Header Buttons
    document.getElementById("tabRegisterBtn").addEventListener("click", () => {
      setAuthTab("register");
    });

    document.getElementById("tabLoginBtn").addEventListener("click", () => {
      setAuthTab("login");
    });

    document.getElementById("headerRegisterLoginBtn")?.addEventListener("click", () => {
      showAuth({
        tab: "register",
        reason:
          "Step 1: Register as a new student (with ₹100/month pass) or switch to Returning Student Login below.",
      });
    });

    document.getElementById("backToGuestJobsBtn")?.addEventListener("click", () => {
      if (isGuestMode()) {
        showGuestPreview();
      }
    });

    // Capture-phase click gate for Guest Preview Mode:
    // Guests see the entire Student Console & all open job listings immediately,
    // and clicking any job, tab, card, or control launches the Registration & ₹100/month Payment flow.
    const handleGuestWorkspaceClick = (e) => {
      if (!isGuestMode()) return;
      const target = e.target;
      if (!(target instanceof Element)) return;

      // Always allow direct PWA install buttons, external portal switch links, and inspecting vacancy posters
      if (
        target.closest(
          "[data-pwa-install-btn], a[href='/'], a[href='/chat/'], a[href='/shopkeeper/'], .shift-poster-view-trigger"
        )
      ) {
        return;
      }

      const interactive = target.closest(
        "button, input, select, textarea, .item-card, .kpi-card, .panel, .sidebar-btn[data-view], .mobile-nav-btn[data-view], #gatingBanner, .guest-gate-trigger"
      );
      if (!interactive) return;

      e.preventDefault();
      e.stopPropagation();
      if (document.activeElement instanceof HTMLElement) {
        document.activeElement.blur();
      }

      const shiftCard = target.closest(".item-card");
      const shiftTitle = shiftCard?.getAttribute("data-shift-title") || "";
      const reason = shiftTitle
        ? `Step 1: Complete Student Registration below. Step 2: Finish your ₹100/month payment to apply for "${shiftTitle}".`
        : "Step 1: Complete Student Registration below. Step 2: Finish your ₹100/month payment to apply for shifts and unlock your Student Console.";

      showAuth({ tab: "register", reason });
    };

    document.getElementById("dashboardSection")?.addEventListener("click", handleGuestWorkspaceClick, true);
    document.getElementById("studentMobileNav")?.addEventListener("click", handleGuestWorkspaceClick, true);

    window.psWirePasswordToggles();

    // Auto-fill student referral code from ?ref=CODE link if present
    try {
      const refParam = (new URLSearchParams(window.location.search).get("ref") || "").trim().toUpperCase();
      if (refParam) {
        const refInput = document.getElementById("regReferralCode");
        if (refInput) {
          refInput.value = refParam;
          window.psToast(`Referral code ${refParam} applied!`, "info");
        }
      }
    } catch {}

    // Terms & Conditions modal + Auto-Pay toggle on registration
    document.getElementById("openStudentTermsBtn")?.addEventListener("click", (e) => {
      e.preventDefault();
      window.psOpenTermsModal("Student");
    });

    const regAutopayCheck = document.getElementById("regAutopayCheck");
    const regAutopayFields = document.getElementById("regAutopayFields");
    regAutopayCheck?.addEventListener("change", () => {
      regAutopayFields?.classList.toggle("hidden", !regAutopayCheck.checked);
    });

    // Skip Registration via PDF Resume Upload (AI Auto-Fill & Instant Signup)
    const resumeFileInput = document.getElementById("studentResumeFileInput");
    const resumeDropZone = document.getElementById("resumeSkipDropZone");
    resumeFileInput?.addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) handleStudentResumeSelected(file);
      e.target.value = "";
    });
    resumeDropZone?.addEventListener("dragover", (e) => {
      e.preventDefault();
      resumeDropZone.style.borderColor = "var(--emerald)";
    });
    resumeDropZone?.addEventListener("dragleave", () => {
      resumeDropZone.style.borderColor = "rgba(16,185,129,0.52)";
    });
    resumeDropZone?.addEventListener("drop", (e) => {
      e.preventDefault();
      resumeDropZone.style.borderColor = "rgba(16,185,129,0.52)";
      const file = e.dataTransfer?.files && e.dataTransfer.files[0];
      if (file) handleStudentResumeSelected(file);
    });

    // Resume Quick Finish Modal controls (Password, Referral Code & UPI ID)
    document.getElementById("closeResumeFinishModalBtn")?.addEventListener("click", closeResumeFinishModal);
    document.getElementById("resumeFinishModal")?.addEventListener("click", (e) => {
      if (e.target === e.currentTarget) closeResumeFinishModal();
    });
    document.getElementById("resumeFinishEditFullBtn")?.addEventListener("click", () => {
      const refVal = (document.getElementById("resumeFinishReferralCode")?.value || "").trim().toUpperCase();
      const upiVal = (document.getElementById("resumeFinishUpiId")?.value || "").trim();
      if (refVal && document.getElementById("regReferralCode")) {
        document.getElementById("regReferralCode").value = refVal;
      }
      if (upiVal && document.getElementById("regBankUpi")) {
        document.getElementById("regBankUpi").value = upiVal;
      }
      closeResumeFinishModal();
      document.getElementById("regName")?.focus();
      window.psToast("All extracted fields are filled below. Edit anything you like and submit.", "info");
    });
    document.getElementById("openResumeFinishTermsBtn")?.addEventListener("click", (e) => {
      e.preventDefault();
      window.psOpenTermsModal("Student");
    });
    const resumeFinishAutopayCheck = document.getElementById("resumeFinishAutopayCheck");
    const resumeFinishAutopayAppWrap = document.getElementById("resumeFinishAutopayAppWrap");
    resumeFinishAutopayCheck?.addEventListener("change", () => {
      resumeFinishAutopayAppWrap?.classList.toggle("hidden", !resumeFinishAutopayCheck.checked);
    });
    document.getElementById("resumeFinishSubmitBtn")?.addEventListener("click", submitResumeFinishRegistration);
    document.getElementById("resumeFinishModal")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && e.target && e.target.tagName === "INPUT" && e.target.type !== "checkbox") {
        e.preventDefault();
        submitResumeFinishRegistration();
      }
    });

    document.getElementById("closeStudentPosterLightboxBtn")?.addEventListener("click", () => {
      document.getElementById("studentPosterLightboxModal")?.classList.add("hidden");
    });
    document.getElementById("studentPosterLightboxModal")?.addEventListener("click", (e) => {
      if (e.target === e.currentTarget) {
        e.currentTarget.classList.add("hidden");
      }
    });

    // Student Register (with Password Model + Mandatory T&C + Auto-Pay; Free Passes Controlled Strictly in Admin Panel)
    document.getElementById("studentRegisterBtn").addEventListener("click", async () => {
      const password = document.getElementById("regPassword").value;
      const confirmPassword = document.getElementById("regConfirmPassword").value;
      const termsAccepted = Boolean(document.getElementById("regTermsCheck")?.checked);
      const autopayEnabled = Boolean(document.getElementById("regAutopayCheck")?.checked);
      const autopayUpiId = (document.getElementById("regAutopayUpi")?.value || "").trim();
      const autopayUpiApp = document.getElementById("regAutopayApp")?.value || "GPay";

      if (!termsAccepted) {
        window.psToast("Please read and accept the PocketShift Terms & Conditions before registering.", "warning");
        return;
      }
      if (autopayEnabled && (!autopayUpiId.includes("@") || autopayUpiId.length < 5)) {
        window.psToast("Enter a valid Auto-Pay UPI ID (e.g., yourname@okaxis) or uncheck Auto-Pay.", "warning");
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
      const bankUpiId = (document.getElementById("regBankUpi")?.value || "").trim();
      const referralCode = (document.getElementById("regReferralCode")?.value || "").trim().toUpperCase();
      if (bankUpiId && (!bankUpiId.includes("@") || bankUpiId.length < 5 || /\s/.test(bankUpiId))) {
        window.psToast("Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis) or leave it blank for now.", "warning");
        return;
      }
      const sendAutopay = autopayEnabled && autopayUpiId.includes("@") && autopayUpiId.length >= 5;
      try {
        const data = await apiFetch("/api/auth/student-register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: document.getElementById("regName").value,
            phone: document.getElementById("regPhone").value,
            email: document.getElementById("regEmail").value,
            institution_type: document.getElementById("regInst").value,
            location: document.getElementById("regLocation").value,
            skills: document.getElementById("regSkills").value,
            bank_upi_id: bankUpiId,
            referral_code: referralCode,
            password,
            terms_accepted: true,
            autopay_enabled: sendAutopay,
            autopay_upi_id: sendAutopay ? autopayUpiId : "",
            autopay_upi_app: autopayUpiApp,
            preferred_lang: window.psI18n.getCurrentLang(),
          }),
        });
        token = data.access_token;
        localStorage.setItem(TOKEN_KEY, token);
        currentUser = data.user;
        document.getElementById("regPassword").value = "";
        document.getElementById("regConfirmPassword").value = "";
        showDashboard();
        if (data.referral_reward_message) {
          window.psToast(data.referral_reward_message, "success");
        }
        if (data.free_registration_applied) {
          window.psToast(
            data.free_registration_message ||
              "Free student pass activated (₹0 paid)!",
            "success"
          );
        } else {
          window.psToast(
            "Student account created! Complete your ₹100/month registration payment below.",
            "success"
          );
          // Automatically launch ₹100/month registration fee checkout modal right after signup
          openPaymentModal("student_monthly_100");
        }
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Student Login (Mobile/Email + Password)
    document.getElementById("studentLoginBtn").addEventListener("click", async () => {
      const identifier = (document.getElementById("loginIdentifier").value || "").trim();
      const password = document.getElementById("loginPassword").value;
      if (!identifier || !password) {
        window.psToast("Enter your registered mobile number/email and password.", "warning");
        return;
      }
      try {
        const data = await apiFetch("/api/auth/student-login", {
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
        document.getElementById("loginPassword").value = "";
        window.psToast("Welcome back!", "success");
        showDashboard();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Strict Google Sign-In (Existing Student Accounts Only)
    document.getElementById("googleStudentBtn").addEventListener("click", async () => {
      const email = (document.getElementById("googleEmailInput").value || "").trim();
      if (!email) {
        window.psToast("Enter your registered student Google email first.", "warning");
        return;
      }
      try {
        const data = await apiFetch("/api/auth/google-signin", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            role: "student",
            email,
            preferred_lang: window.psI18n.getCurrentLang(),
          }),
        });
        token = data.access_token;
        localStorage.setItem(TOKEN_KEY, token);
        currentUser = data.user;
        window.psToast("Signed in via Google (Role verified: Student).", "success");
        showDashboard();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Google GSI Button if GOOGLE_CLIENT_ID configured
    try {
      const gCfg = await apiFetch("/api/auth/google-config");
      if (gCfg.google_client_id && window.google?.accounts?.id) {
        window.google.accounts.id.initialize({
          client_id: gCfg.google_client_id,
          callback: async (resp) => {
            try {
              const data = await apiFetch("/api/auth/google-signin", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  role: "student",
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
        window.google.accounts.id.renderButton(document.getElementById("g_id_onload_slot"), {
          theme: "outline",
          size: "large",
          width: 320,
        });
      }
    } catch {}

    // Logout & Mobile Drawer
    document.getElementById("logoutBtn").addEventListener("click", () => {
      localStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem("ps_admin_entry_active");
      token = "";
      currentUser = null;
      showGuestPreview();
      window.psToast("Logged out.", "info");
    });

    // Student Edit Profile Modal Events
    const openEditProfileModal = () => {
      if (isGuestMode() || !currentUser) return;
      document.getElementById("editStuName").value = currentUser.name || "";
      document.getElementById("editStuPhone").value = currentUser.phone || "";
      document.getElementById("editStuEmail").value = currentUser.email || "";
      document.getElementById("editStuInst").value = currentUser.institution_type || "";
      document.getElementById("editStuLocation").value = currentUser.location || "";
      document.getElementById("editStuSkills").value = currentUser.skills || "";
      document.getElementById("editStuBankUpi").value = currentUser.bank_upi_id || "";
      document.getElementById("editStudentProfileModal")?.classList.remove("hidden");
    };

    document.getElementById("openEditProfileBtn")?.addEventListener("click", openEditProfileModal);
    document.getElementById("closeEditStudentProfileBtn")?.addEventListener("click", () => {
      document.getElementById("editStudentProfileModal")?.classList.add("hidden");
    });
    document.getElementById("cancelEditStudentProfileBtn")?.addEventListener("click", () => {
      document.getElementById("editStudentProfileModal")?.classList.add("hidden");
    });

    document.getElementById("saveStudentProfileBtn")?.addEventListener("click", async () => {
      const btn = document.getElementById("saveStudentProfileBtn");
      if (btn) btn.disabled = true;
      try {
        const resp = await apiFetch("/api/auth/update-profile", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            name: document.getElementById("editStuName").value,
            phone: document.getElementById("editStuPhone").value,
            email: document.getElementById("editStuEmail").value,
            institution_type: document.getElementById("editStuInst").value,
            location: document.getElementById("editStuLocation").value,
            skills: document.getElementById("editStuSkills").value,
            bank_upi_id: document.getElementById("editStuBankUpi").value,
          }),
        });
        currentUser = resp.user;
        renderUserChrome();
        document.getElementById("editStudentProfileModal")?.classList.add("hidden");
        window.psToast(resp.message || "Student profile updated!", "success");
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    // Apply Disclaimer Modal Events
    const closeApplyDisclaimerModal = () => {
      document.getElementById("applyDisclaimerModal")?.classList.add("hidden");
      pendingApplyShift = null;
    };
    document.getElementById("closeApplyDisclaimerBtn")?.addEventListener("click", closeApplyDisclaimerModal);
    document.getElementById("cancelApplyDisclaimerBtn")?.addEventListener("click", closeApplyDisclaimerModal);
    document.getElementById("confirmApplyDisclaimerBtn")?.addEventListener("click", async () => {
      if (!pendingApplyShift) return;
      const checked = Boolean(document.getElementById("stuApplyDisclaimerCheck")?.checked);
      if (!checked) {
        window.psToast(
          "Please read and check the Platform Responsibility Disclaimer box before applying.",
          "warning"
        );
        return;
      }
      const btn = document.getElementById("confirmApplyDisclaimerBtn");
      if (btn) btn.disabled = true;
      try {
        const { id, note, mode } = pendingApplyShift;
        const resp = await apiFetch(`/api/shifts/${id}/apply`, {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ note, disclaimer_accepted: true }),
        });
        closeApplyDisclaimerModal();
        window.psToast(resp.message, "success");
        loadShifts(mode);
        loadMyApplications();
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

    window.addEventListener("resize", () => {
      if (latestTrendPoints.length && !document.getElementById("viewProgress")?.classList.contains("hidden")) {
        renderCompletionTrendChart(latestTrendPoints);
      }
    });

    // Filters & AI Match (Searches BOTH Offline & Online Vacancies!)
    document.getElementById("applyFilterBtn").addEventListener("click", () => {
      loadShifts("offline");
      loadShifts("online");
    });
    document.getElementById("runAiMatchBtn").addEventListener("click", async () => {
      const box = document.getElementById("aiMatchOutput");
      box.classList.remove("hidden");
      box.textContent = "Analyzing open shifts against your profile...";
      try {
        const res = await apiFetch("/api/ai/match-shifts", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ language: window.psI18n.getCurrentLang() }),
        });
        const recs = (res.recommendations || [])
          .map((r) => `• Shift #${r.shift_id}: ${r.match_reason} (${r.tip})`)
          .join("\n");
        box.textContent = `${res.summary}${recs ? "\n" + recs : ""}`;
        box.style.whiteSpace = "pre-line";
      } catch (err) {
        box.textContent = err.message;
      }
    });

    // Work Progress Report Slider & Submission
    const slider = document.getElementById("repProgressSlider");
    slider.addEventListener("input", () => {
      document.getElementById("repProgressValue").textContent = `${slider.value}%`;
    });

    document.getElementById("submitProgressReportBtn").addEventListener("click", async () => {
      const shiftId = document.getElementById("repShiftSelect").value;
      const rawChecklist = (document.getElementById("repChecklistInput").value || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((label) => ({ label, done: true }));

      try {
        const resp = await apiFetch("/api/reports/create", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            shift_id: Number(shiftId),
            milestone_title: document.getElementById("repMilestoneTitle").value,
            progress_percent: Number(slider.value),
            hours_logged: Number(document.getElementById("repHoursLogged").value),
            work_summary: document.getElementById("repWorkSummary").value,
            deliverables_url: document.getElementById("repDeliverablesUrl").value,
            checklist_items: rawChecklist,
          }),
        });
        window.psToast(resp.message, "success");
        document.getElementById("repMilestoneTitle").value = "";
        document.getElementById("repWorkSummary").value = "";
        document.getElementById("repDeliverablesUrl").value = "";
        document.getElementById("repChecklistInput").value = "";
        loadStudentReports();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("downloadStudentFullAuditBtn").addEventListener("click", async (e) => {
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
          `pocketshift_full_audit_student_${new Date().toISOString().split("T")[0]}.csv`;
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

    // Payment Modal Events
    document.getElementById("openSubscriptionModalBtn").addEventListener("click", () => {
      openPaymentModal("student_monthly_100");
    });
    document.getElementById("openTopupModalBtn").addEventListener("click", () => {
      openPaymentModal("wallet_topup");
    });
    document.getElementById("closePaymentModalBtn").addEventListener("click", () => {
      document.getElementById("paymentModal").classList.add("hidden");
    });
    document.getElementById("createTopupOrderBtn").addEventListener("click", () => {
      const amt = Number(document.getElementById("topupAmountInput").value);
      createCheckoutOrder("wallet_topup", amt);
    });
    document.getElementById("verifyUtrPaymentBtn").addEventListener("click", async () => {
      if (!activeOrder) return;
      try {
        const resp = await apiFetch("/api/payments/gateway/verify", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            order_id: activeOrder.order_id,
            utr_number: document.getElementById("checkoutUtrInput").value,
            upi_app: document.getElementById("checkoutUpiApp").value,
            sender_upi_id: document.getElementById("checkoutSenderUpi").value,
            enable_autopay: Boolean(document.getElementById("gwEnableAutopayCheck")?.checked),
          }),
        });
        currentUser = resp.user;
        renderUserChrome();
        loadWallet();
        document.getElementById("paymentModal").classList.add("hidden");
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Wallet Auto-Pay Management Controls
    document.getElementById("saveStudentAutopayBtn")?.addEventListener("click", async () => {
      const autopay_upi_id = (document.getElementById("walletAutopayUpi")?.value || "").trim();
      const upi_app = document.getElementById("walletAutopayApp")?.value || "GPay";
      try {
        const resp = await apiFetch("/api/payments/autopay/setup", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ autopay_upi_id, upi_app }),
        });
        currentUser = resp.user;
        renderStudentAutopayCard();
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("toggleStudentAutopayBtn")?.addEventListener("click", async () => {
      try {
        const resp = await apiFetch("/api/payments/autopay/toggle", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ enabled: !currentUser?.autopay_enabled }),
        });
        currentUser = resp.user;
        renderStudentAutopayCard();
        window.psToast(resp.message, "info");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Download Student Receive QR
    document.getElementById("downloadReceiveQrBtn").addEventListener("click", () => {
      const img = document.getElementById("studentReceiveQrImg");
      if (!img?.dataset.downloadHref) return;
      const a = document.createElement("a");
      a.href = img.dataset.downloadHref;
      a.download = `pocketshift_upi_qr_${currentUser?.phone || "student"}.png`;
      a.click();
    });

    // Pocket Goal & Send UPI
    document.getElementById("saveGoalBtn").addEventListener("click", async () => {
      try {
        const resp = await apiFetch("/api/payments/wallet/set-goal", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ pocket_goal: Number(document.getElementById("goalInput").value) }),
        });
        currentUser = resp.user;
        loadWallet();
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Save Personal Bank UPI ID for Instant Direct-to-Bank Shift Wages (₹0 Fees)
    document.getElementById("saveStudentBankUpiBtn")?.addEventListener("click", async () => {
      const bank_upi_id = (document.getElementById("studentBankUpiInput")?.value || "").trim();
      if (!bank_upi_id || !bank_upi_id.includes("@")) {
        window.psToast("Enter a valid Personal Bank UPI ID (e.g., yourname@okaxis, name@ybl).", "warning");
        return;
      }
      try {
        const resp = await apiFetch("/api/payments/wallet/update-bank-upi", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ bank_upi_id }),
        });
        currentUser = resp.user;
        renderUserChrome();
        loadWallet();
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Referral Wallet Renewal & Withdrawal/Spend Above ₹100
    document.getElementById("redeemCreditsSubBtn")?.addEventListener("click", redeemCreditsForSubscription);
    document.getElementById("refRedeemSubBtn")?.addEventListener("click", redeemCreditsForSubscription);
    document.getElementById("openReferralsShortcutBtn")?.addEventListener("click", () => {
      switchView("viewReferrals");
    });

    async function handleReferralWalletWithdrawOrSpend(purposeMode) {
      const amountVal = Number(document.getElementById("withdrawRefAmount")?.value || 0);
      const upiVal = (document.getElementById("withdrawRefUpi")?.value || "").trim();
      const noteVal = (document.getElementById("withdrawRefNote")?.value || "").trim();
      try {
        const resp = await apiFetch("/api/payments/wallet/withdraw-referral", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            amount: amountVal > 0 ? amountVal : undefined,
            recipient_upi_id: upiVal || undefined,
            note: noteVal || undefined,
            purpose_mode: purposeMode,
          }),
        });
        currentUser = resp.user;
        const box = document.getElementById("withdrawRefLinksBox");
        if (box && resp.upi_intent_url) {
          box.classList.remove("hidden");
          box.innerHTML = `
            <div style="font-weight:700; margin-bottom:6px; color:var(--emerald);">✓ ${window.escapeHtml(resp.message)}</div>
            <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
              ${
                resp.qr_data_url
                  ? `<img src="${resp.qr_data_url}" alt="Referral Payout QR" style="width:92px; height:92px; border-radius:8px; border:1px solid var(--border-subtle); background:#fff; padding:4px;" />`
                  : ""
              }
              <div style="display:grid; grid-template-columns:repeat(2,1fr); gap:6px; flex:1; min-width:170px;">
                <a href="${window.escapeHtml(resp.app_links?.gpay || resp.upi_intent_url)}" class="btn btn-primary btn-sm" data-no-i18n="true">GPay</a>
                <a href="${window.escapeHtml(resp.app_links?.phonepe || resp.upi_intent_url)}" class="btn btn-indigo btn-sm" data-no-i18n="true">PhonePe</a>
                <a href="${window.escapeHtml(resp.app_links?.paytm || resp.upi_intent_url)}" class="btn btn-outline btn-sm" data-no-i18n="true">Paytm</a>
                <a href="${window.escapeHtml(resp.app_links?.bhim || resp.upi_intent_url)}" class="btn btn-outline btn-sm" data-no-i18n="true">BHIM / UPI</a>
              </div>
            </div>`;
        }
        const amtInput = document.getElementById("withdrawRefAmount");
        if (amtInput) amtInput.value = "";
        const noteInput = document.getElementById("withdrawRefNote");
        if (noteInput) noteInput.value = "";
        renderUserChrome();
        loadWallet();
        loadStudentReferrals();
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    }

    document
      .getElementById("withdrawRefBankBtn")
      ?.addEventListener("click", () => handleReferralWalletWithdrawOrSpend("withdraw_to_bank"));
    document
      .getElementById("spendRefAnyPurposeBtn")
      ?.addEventListener("click", () => handleReferralWalletWithdrawOrSpend("any_purpose_upi"));

    // Copy Referral Code & Share Link
    const copyTextSafely = async (text, successMsg) => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement("textarea");
          ta.value = text;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
        window.psToast(successMsg, "success");
      } catch {
        window.psToast(`Copy this code: ${text}`, "info");
      }
    };

    document.getElementById("copyRefCodeBtn")?.addEventListener("click", () => {
      const code = (document.getElementById("myReferralCodeText")?.textContent || currentUser?.referral_code || "").trim();
      if (code) copyTextSafely(code, `Referral Code ${code} copied!`);
    });
    document.getElementById("copyRefLinkBtn")?.addEventListener("click", () => {
      const code = (document.getElementById("myReferralCodeText")?.textContent || currentUser?.referral_code || "").trim();
      const url = `${window.location.origin}/student/?ref=${encodeURIComponent(code)}`;
      if (code) copyTextSafely(url, "Referral invite link copied!");
    });

    // Free Direct Bank UPI Link Generator (₹0 Fees, Never Touches Pocket Shift Credits)
    document.getElementById("sendUpiPayBtn").addEventListener("click", async () => {
      try {
        const resp = await apiFetch("/api/payments/wallet/send-upi", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            recipient_upi_id: document.getElementById("payRecipientUpi").value,
            amount: Number(document.getElementById("payAmount").value),
            note: document.getElementById("payNote").value,
          }),
        });
        currentUser = resp.user;
        const box = document.getElementById("studentDirectPayLinksBox");
        if (box && resp.upi_intent_url) {
          box.classList.remove("hidden");
          box.innerHTML = `
            <div style="font-weight:700; margin-bottom:6px; color:var(--emerald);">✓ Free Direct Bank UPI Link Ready (₹0 Fee · Instant Bank Transfer)</div>
            <div style="display:flex; gap:12px; align-items:center; flex-wrap:wrap; margin-bottom:8px;">
              ${
                resp.qr_data_url
                  ? `<img src="${resp.qr_data_url}" alt="Direct UPI QR" style="width:110px; height:110px; border-radius:8px; border:1px solid var(--border-subtle); background:#fff; padding:4px;" />`
                  : ""
              }
              <div style="flex:1; min-width:180px;">
                <div style="font-size:0.8rem; margin-bottom:8px;">Tap your preferred UPI app to pay straight from your bank account:</div>
                <div style="display:grid; grid-template-columns:repeat(2,1fr); gap:6px;">
                  <a href="${window.escapeHtml(resp.app_links?.gpay || resp.upi_intent_url)}" class="btn btn-primary btn-sm" data-no-i18n="true">Open GPay</a>
                  <a href="${window.escapeHtml(resp.app_links?.phonepe || resp.upi_intent_url)}" class="btn btn-indigo btn-sm" data-no-i18n="true">Open PhonePe</a>
                  <a href="${window.escapeHtml(resp.app_links?.paytm || resp.upi_intent_url)}" class="btn btn-outline btn-sm" data-no-i18n="true">Open Paytm</a>
                  <a href="${window.escapeHtml(resp.app_links?.bhim || resp.upi_intent_url)}" class="btn btn-outline btn-sm" data-no-i18n="true">BHIM / UPI</a>
                </div>
              </div>
            </div>`;
        }
        document.getElementById("payAmount").value = "";
        document.getElementById("payNote").value = "";
        loadWallet();
        window.psToast(resp.message, "success");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // QR Scanner Modal Events
    const openScanner = () => {
      document.getElementById("qrScannerModal").classList.remove("hidden");
      startQrCamera();
    };
    document.getElementById("openQrScannerBtn").addEventListener("click", openScanner);
    document.getElementById("quickOpenQrBtn").addEventListener("click", openScanner);
    document.getElementById("retryCameraBtn").addEventListener("click", startQrCamera);
    document.getElementById("closeQrScannerBtn").addEventListener("click", () => {
      stopQrCamera();
      document.getElementById("qrScannerModal").classList.add("hidden");
    });
    document.getElementById("qrFileUpload").addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) decodeQrFromFile(file);
      e.target.value = "";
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

    // KYC Photo Proof File Upload & Client-Side Compression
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
        window.psToast("Please upload a clear photo proof of your selected ID document.", "warning");
        return;
      }
      try {
        const resp = await apiFetch("/api/auth/kyc-update", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            doc_type: selectedKycDocType,
            doc_number: docNumber,
            photo_proof_data_url: kycPhotoProofDataUrl,
          }),
        });
        document.getElementById("kycOriginalNumberInput").value = "";
        const fileIn = document.getElementById("kycPhotoProofInput");
        if (fileIn) fileIn.value = "";
        kycPhotoProofDataUrl = "";
        document.getElementById("kycPhotoPreviewWrap")?.classList.add("hidden");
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

    // Shop Rating & 0-Star AI Safety Modal Events
    document.getElementById("openRateShopModalBtn")?.addEventListener("click", () => {
      openRateShopModal();
    });
    document.getElementById("appsOpenRateShopBtn")?.addEventListener("click", () => {
      openRateShopModal();
    });
    document.getElementById("closeRateShopModalBtn")?.addEventListener("click", () => {
      document.getElementById("rateShopModal")?.classList.add("hidden");
    });
    document.querySelectorAll("[data-rate-stars]").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectRatingStars(Number(btn.dataset.rateStars));
      });
    });

    document.getElementById("submitShopRatingBtn")?.addEventListener("click", async () => {
      const selVal = document.getElementById("rateShopSelect")?.value || "";
      if (!selVal) {
        window.psToast("Please select a shop to rate first.", "warning");
        return;
      }
      const [shopkeeperIdRaw, shiftIdRaw] = selVal.split("|");
      const problemFromMerchantSide =
        selectedRatingStars === 0
          ? document.getElementById("rateMerchantSideSelect")?.value !== "no"
          : false;
      const isBigProblem =
        selectedRatingStars === 0
          ? document.getElementById("rateProblemSeveritySelect")?.value === "big"
          : false;
      const privateReason = (document.getElementById("ratePrivateReasonInput")?.value || "").trim();

      if (selectedRatingStars === 0 && problemFromMerchantSide && !privateReason) {
        window.psToast(
          "Please describe the problem faced. Your reason is 100% private and analyzed only by AI.",
          "warning"
        );
        return;
      }

      const btn = document.getElementById("submitShopRatingBtn");
      if (btn) btn.disabled = true;
      try {
        const resp = await apiFetch("/api/shifts/rate-shop", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            shopkeeper_id: Number(shopkeeperIdRaw),
            shift_id: shiftIdRaw ? Number(shiftIdRaw) : null,
            stars: selectedRatingStars,
            problem_from_merchant_side: problemFromMerchantSide,
            is_big_problem: isBigProblem,
            private_reason: privateReason,
          }),
        });

        const banner = document.getElementById("rateShopVerdictBanner");
        if (banner) {
          const action = resp.evaluation?.action_taken;
          banner.className = `notice ${
            action === "suspended_1_year" || action === "banned_permanently"
              ? "notice-amber"
              : "notice-emerald"
          }`;
          banner.innerHTML = `<strong>${
            selectedRatingStars === 0 ? "AI Safety Analysis Result:" : "Rating Recorded:"
          }</strong> ${window.escapeHtml(resp.message)}<div style="font-size:0.76rem; margin-top:4px;">🔒 ${window.escapeHtml(
            resp.privacy_notice || ""
          )}</div>`;
          banner.classList.remove("hidden");
        }

        const reasonEl = document.getElementById("ratePrivateReasonInput");
        if (reasonEl) reasonEl.value = "";
        window.psToast(resp.message, "success");
        await loadStudentShopReviews(shiftIdRaw || "", shopkeeperIdRaw || "");
        loadShifts("offline");
        loadShifts("online");
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    await restoreSession();
  }

  init();
})();
