/* PocketShift Inbound-Only WhatsApp Reverse OTP Registration Widget (CSP-safe, zero inline handlers) */
(function () {
  "use strict";

  const instances = new Map();
  let configPromise = null;

  function fetchConfig() {
    if (!configPromise) {
      configPromise = fetch("/api/whatsapp/reverse-otp/config", { cache: "no-store" })
        .then((res) => (res.ok ? res.json() : null))
        .catch(() => null);
    }
    return configPromise;
  }

  function makeEl(tag, attrs, text) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "className") el.className = v;
        else if (k === "style") el.setAttribute("style", v);
        else el.setAttribute(k, v);
      }
    }
    if (typeof text === "string") el.textContent = text;
    return el;
  }

  function defaultCountries() {
    return [
      { code: "IN", dial: "91", label: "India (+91)" },
      { code: "AE", dial: "971", label: "UAE (+971)" },
      { code: "SA", dial: "966", label: "Saudi Arabia (+966)" },
      { code: "QA", dial: "974", label: "Qatar (+974)" },
      { code: "OM", dial: "968", label: "Oman (+968)" },
      { code: "KW", dial: "965", label: "Kuwait (+965)" },
      { code: "BH", dial: "973", label: "Bahrain (+973)" },
      { code: "GB", dial: "44", label: "United Kingdom (+44)" },
      { code: "US", dial: "1", label: "US / Canada (+1)" },
      { code: "SG", dial: "65", label: "Singapore (+65)" },
      { code: "MY", dial: "60", label: "Malaysia (+60)" },
      { code: "AU", dial: "61", label: "Australia (+61)" },
    ];
  }

  function initWidget(opts) {
    const container = document.getElementById(opts.containerId);
    const phoneInput = document.getElementById(opts.phoneInputId);
    if (!container || !phoneInput) return null;

    const state = {
      role: opts.role,
      configured: false,
      required: false,
      countryCode: "IN",
      challengeId: "",
      pollToken: "",
      claimToken: "",
      verified: false,
      generation: 0,
      timer: null,
    };

    container.textContent = "";
    container.className = "autopay-card";
    container.setAttribute("style", "margin-bottom:12px;");

    const headerRow = makeEl("div", {
      style: "display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; margin-bottom:6px;",
    });
    const title = makeEl(
      "strong",
      { style: "font-size:0.84rem; color:var(--text-primary);" },
      "WhatsApp Phone Verification (Inbound · No SMS Sent)"
    );
    const badge = makeEl(
      "span",
      {
        style:
          "font-size:0.72rem; font-weight:700; padding:2px 8px; border-radius:999px; background:var(--surface-muted, #eef2ff); color:var(--text-secondary);",
      },
      "Optional"
    );
    headerRow.appendChild(title);
    headerRow.appendChild(badge);

    const desc = makeEl(
      "p",
      { style: "font-size:0.76rem; color:var(--text-secondary); margin:0 0 8px 0; line-height:1.45;" },
      "Verify your number by sending a one-time code from your own WhatsApp to PocketShift. Zero SMS or outbound OTP is sent."
    );

    const controls = makeEl("div", {
      style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;",
    });

    const countrySelect = makeEl("select", {
      className: "input",
      "aria-label": "Country code",
      style: "flex:1 1 150px; min-width:140px; max-width:210px;",
    });
    for (const c of defaultCountries()) {
      countrySelect.appendChild(makeEl("option", { value: c.code }, c.label));
    }

    const startBtn = makeEl(
      "button",
      {
        type: "button",
        className: "btn btn-outline",
        style: "flex:1 1 180px; white-space:nowrap;",
      },
      "Verify via WhatsApp"
    );

    controls.appendChild(countrySelect);
    controls.appendChild(startBtn);

    const waLink = makeEl(
      "a",
      {
        href: "#",
        target: "_blank",
        rel: "noopener noreferrer",
        className: "btn btn-primary hidden",
        style: "width:100%; margin-top:8px; text-align:center; background:#16a34a; border-color:#16a34a;",
      },
      "Open WhatsApp & Press Send"
    );

    const statusText = makeEl("p", {
      role: "status",
      "aria-live": "polite",
      style: "font-size:0.78rem; font-weight:600; color:var(--text-secondary); margin:8px 0 0 0; min-height:18px;",
    });

    const privacyHint = makeEl(
      "p",
      { style: "font-size:0.72rem; color:var(--text-muted); margin:6px 0 0 0; line-height:1.4;" },
      "2026 privacy note: If WhatsApp hides your phone number (username/BSUID) or you don't use WhatsApp, verification stays pending — use an independent verification method when required. Do not share your code."
    );

    container.appendChild(headerRow);
    container.appendChild(desc);
    container.appendChild(controls);
    container.appendChild(waLink);
    container.appendChild(statusText);
    container.appendChild(privacyHint);

    function resetVerification(clearMessage) {
      state.generation += 1;
      if (state.timer) {
        clearTimeout(state.timer);
        state.timer = null;
      }
      state.challengeId = "";
      state.pollToken = "";
      state.claimToken = "";
      state.verified = false;
      waLink.classList.add("hidden");
      waLink.setAttribute("href", "#");
      startBtn.disabled = false;
      if (clearMessage) statusText.textContent = "";
      if (state.configured) {
        badge.textContent = state.required ? "Required" : "Optional";
        badge.style.background = state.required ? "#fef3c7" : "#eef2ff";
        badge.style.color = state.required ? "#92400e" : "var(--text-secondary)";
      }
    }

    function markVerified(masked) {
      state.verified = true;
      if (state.timer) {
        clearTimeout(state.timer);
        state.timer = null;
      }
      waLink.classList.add("hidden");
      badge.textContent = "Verified";
      badge.style.background = "#dcfce7";
      badge.style.color = "#166534";
      statusText.style.color = "#166534";
      statusText.textContent = masked
        ? "WhatsApp number verified (" + masked + ")."
        : "WhatsApp number verified.";
    }

    countrySelect.addEventListener("change", () => {
      state.countryCode = countrySelect.value || "IN";
      resetVerification(true);
    });
    phoneInput.addEventListener("input", () => {
      if (state.challengeId || state.verified) {
        resetVerification(true);
      }
    });

    fetchConfig().then((cfg) => {
      if (!cfg) return;
      state.configured = Boolean(cfg.configured);
      state.required = Boolean(cfg.required);
      if (Array.isArray(cfg.countries) && cfg.countries.length > 0) {
        countrySelect.textContent = "";
        for (const c of cfg.countries) {
          countrySelect.appendChild(makeEl("option", { value: c.code }, c.label));
        }
        countrySelect.value = cfg.default_country || "IN";
        state.countryCode = countrySelect.value;
      }
      if (!state.configured) {
        badge.textContent = "Awaiting Meta Setup";
        badge.style.background = "#f1f5f9";
        badge.style.color = "#475569";
        startBtn.disabled = true;
        statusText.style.color = "var(--text-muted)";
        statusText.textContent =
          "Live WhatsApp webhook setup is pending on the server. You can continue registration normally for now.";
      } else {
        badge.textContent = state.required ? "Required" : "Optional";
        badge.style.background = state.required ? "#fef3c7" : "#eef2ff";
        badge.style.color = state.required ? "#92400e" : "var(--text-secondary)";
      }
    });

    startBtn.addEventListener("click", async () => {
      const phone = (phoneInput.value || "").trim();
      if (!phone || phone.length < 7) {
        statusText.style.color = "#b91c1c";
        statusText.textContent = "Enter your valid mobile number above first.";
        return;
      }
      resetVerification(false);
      const gen = state.generation;
      startBtn.disabled = true;
      statusText.style.color = "var(--text-secondary)";
      statusText.textContent = "Creating secure one-time challenge...";
      try {
        const res = await fetch("/api/whatsapp/reverse-otp/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          cache: "no-store",
          body: JSON.stringify({
            role: state.role,
            phone,
            country_code: state.countryCode,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (gen !== state.generation) return;
        if (!res.ok) {
          throw new Error(data.detail || "Could not create WhatsApp verification link.");
        }
        state.challengeId = data.id;
        state.pollToken = data.poll_token;
        state.claimToken = data.claim_token;
        waLink.setAttribute("href", data.url);
        waLink.classList.remove("hidden");
        statusText.style.color = "var(--text-secondary)";
        statusText.textContent =
          "Tap the green button, press Send inside WhatsApp, then return here. Checking every 3 seconds...";

        const deadlineMs = Date.now() + Number(data.expires_in || 600) * 1000 + 5000;

        async function poll() {
          if (gen !== state.generation || state.verified) return;
          try {
            const sRes = await fetch(
              "/api/whatsapp/reverse-otp/status/" + encodeURIComponent(state.challengeId),
              {
                headers: { Authorization: "Bearer " + state.pollToken },
                cache: "no-store",
              }
            );
            if (gen !== state.generation) return;
            if (sRes.ok) {
              const sData = await sRes.json().catch(() => ({}));
              if (sData.status === "verified") {
                markVerified(sData.phone_masked || data.phone_masked);
                return;
              }
              if (sData.status === "expired") {
                waLink.classList.add("hidden");
                statusText.style.color = "#b45309";
                statusText.textContent = "Code expired. Tap 'Verify via WhatsApp' to generate a new link.";
                startBtn.disabled = false;
                return;
              }
            }
          } catch (_) {
            // Keep polling until deadline on transient network blips
          }
          if (gen !== state.generation) return;
          if (Date.now() > deadlineMs) {
            waLink.classList.add("hidden");
            statusText.style.color = "#b45309";
            statusText.textContent =
              "Verification timed out. Try again, or use an alternative verification channel if your WhatsApp number is hidden.";
            startBtn.disabled = false;
            return;
          }
          state.timer = setTimeout(poll, 3000);
        }

        state.timer = setTimeout(poll, 3000);
      } catch (err) {
        if (gen !== state.generation) return;
        statusText.style.color = "#b91c1c";
        statusText.textContent = err && err.message ? err.message : "Verification error.";
      } finally {
        if (gen === state.generation && !state.verified) {
          startBtn.disabled = !state.configured;
        }
      }
    });

    const api = {
      getProof() {
        return {
          wa_verify_id: state.verified ? state.challengeId : "",
          wa_claim_token: state.verified ? state.claimToken : "",
          phone_country_code: state.countryCode || "IN",
          verified: state.verified,
          required: state.required,
        };
      },
      reset() {
        resetVerification(true);
      },
    };
    instances.set(opts.containerId, api);
    return api;
  }

  window.psReverseOtp = {
    init: initWidget,
    getProof(containerId) {
      const api = instances.get(containerId);
      return api
        ? api.getProof()
        : { wa_verify_id: "", wa_claim_token: "", phone_country_code: "IN", verified: false, required: false };
    },
    reset(containerId) {
      const api = instances.get(containerId);
      if (api) api.reset();
    },
  };
})();
