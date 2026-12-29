(async function () {
  const heroImg = document.querySelector(".hero-visual-panel img");
  if (heroImg) {
    heroImg.addEventListener("error", () => {
      heroImg.style.background = "#1e293b";
    });
  }

  const activeRole = window.__psLandingManifestRole;
  if (activeRole === "merchant") {
    document.getElementById("cardMerchantApp")?.classList.add("is-active");
  } else if (activeRole === "student") {
    document.getElementById("cardStudentApp")?.classList.add("is-active");
  }

  if (window.psI18n && typeof window.psI18n.initLanguageSelector === "function") {
    await window.psI18n.initLanguageSelector("landingLangSelect", "ps_landing_lang");
  }

  async function refreshLiveOpenVacancies() {
    try {
      const feedRes = await fetch("/api/shifts/live-feed?t=" + Date.now(), { cache: "no-store" });
      const feed = await feedRes.json();
      const wrap = document.getElementById("liveOpenWrap");
      const el = document.getElementById("liveOpenCount");
      const count =
        typeof feed.open_count === "number"
          ? feed.open_count
          : Array.isArray(feed.shifts)
          ? feed.shifts.length
          : 0;
      if (wrap && el && count > 0) {
        el.textContent = count + " Open Shifts";
        wrap.hidden = false;
      }
    } catch {}
  }

  await refreshLiveOpenVacancies();

  // Hidden owner-only entry trigger: tap "PocketShift" in footer 5 times within 3 seconds or press Ctrl+Shift+A
  let hiddenTapCount = 0;
  let hiddenTapTimer = null;
  document.getElementById("psFooterBrand")?.addEventListener("click", () => {
    hiddenTapCount += 1;
    if (hiddenTapTimer) clearTimeout(hiddenTapTimer);
    if (hiddenTapCount >= 5) {
      hiddenTapCount = 0;
      window.location.href = "/admin-vault/";
      return;
    }
    hiddenTapTimer = setTimeout(() => {
      hiddenTapCount = 0;
    }, 3000);
  });
  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && String(ev.key || "").toLowerCase() === "a") {
      const tag = (document.activeElement?.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea") return;
      ev.preventDefault();
      window.location.href = "/admin-vault/";
    }
  });
})();
