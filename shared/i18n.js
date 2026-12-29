(function () {
  const CACHE_VERSION = "ps_ai_i18n_v29_";
  let currentLang = "en";
  let runCounter = 0;
  let activeRequests = 0;
  let observerTimer = null;
  let observerStarted = false;
  const originalTextMap = new WeakMap();

  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "SELECT", "OPTION", "CODE", "PRE", "SVG"]);

  function normalizeText(str) {
    return String(str || "").replace(/\s+/g, " ").trim();
  }

  function isElementHidden(el) {
    if (!el) return true;
    if (el.closest(".hidden")) return true;
    return false;
  }

  function shouldSkipNode(node, includeHidden) {
    const parent = node.parentElement;
    if (!parent) return true;
    if (parent.id === "i18nStatusIndicator") return true;
    if (SKIP_TAGS.has(parent.tagName)) return true;
    if (parent.dataset.noI18n === "true" || parent.closest("[data-no-i18n='true']")) return true;
    if (!includeHidden && isElementHidden(parent)) return true;
    return false;
  }

  function isTranslatableString(str) {
    const trimmed = normalizeText(str);
    if (!trimmed || trimmed.length < 2) return false;
    if (/^[\d₹.,:/\-\s%+()★☆✓×✕☰↗•·]+$/.test(trimmed)) return false;
    return true;
  }

  function collectTargets(root, includeHidden) {
    const scope = root || document.body;
    const textNodes = [];

    const walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (shouldSkipNode(node, includeHidden)) return NodeFilter.FILTER_REJECT;
        const orig = originalTextMap.has(node) ? originalTextMap.get(node) : node.nodeValue || "";
        return isTranslatableString(orig) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
      },
    });

    let current = walker.nextNode();
    while (current) {
      textNodes.push(current);
      current = walker.nextNode();
    }

    const placeholders = Array.from(
      scope.querySelectorAll("input[placeholder], textarea[placeholder]")
    ).filter(
      (el) =>
        el.dataset.noI18n !== "true" &&
        !el.closest("[data-no-i18n='true']") &&
        (includeHidden || !isElementHidden(el))
    );

    return { textNodes, placeholders };
  }

  function loadCache(lang) {
    try {
      return JSON.parse(localStorage.getItem(CACHE_VERSION + lang) || "{}");
    } catch {
      return {};
    }
  }

  function saveCache(lang, cache) {
    try {
      localStorage.setItem(CACHE_VERSION + lang, JSON.stringify(cache));
    } catch {}
  }

  function paintNodes(textNodes, placeholders, map) {
    textNodes.forEach((node) => {
      const raw = originalTextMap.get(node) || "";
      const key = normalizeText(raw);
      const translated = map[key];
      if (translated) {
        const leading = raw.match(/^\s*/)?.[0] || "";
        const trailing = raw.match(/\s*$/)?.[0] || "";
        const nextVal = `${leading}${translated}${trailing}`;
        if (node.nodeValue !== nextVal) {
          node.nodeValue = nextVal;
        }
      }
    });
    placeholders.forEach((el) => {
      const key = normalizeText(el.dataset.origPlaceholder || "");
      if (key && map[key] && el.getAttribute("placeholder") !== map[key]) {
        el.setAttribute("placeholder", map[key]);
      }
    });
  }

  function apiBase() {
    return typeof window.PS_API_BASE === "string" ? window.PS_API_BASE : "";
  }

  function getStoredAuthToken() {
    try {
      return localStorage.getItem("ps_student_token") || localStorage.getItem("ps_merchant_token") || "";
    } catch {
      return "";
    }
  }

  async function fetchChunk(chunk, lang) {
    const token = getStoredAuthToken();
    const headers = { "Content-Type": "application/json" };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    let lastErr = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetch(`${apiBase()}/api/translate`, {
          method: "POST",
          headers,
          body: JSON.stringify({ target_lang: lang, texts: chunk }),
        });
        const text = await res.text();
        let data = {};
        try {
          data = JSON.parse(text || "{}");
        } catch {
          throw new Error(`Translation server returned non-JSON status ${res.status}`);
        }
        if (res.status === 401 || res.status === 429) {
          return { translations: {} };
        }
        if (!res.ok || !data.translations) {
          throw new Error(data.detail || "Translation request failed.");
        }
        return data;
      } catch (err) {
        lastErr = err;
        if (attempt === 0) {
          await new Promise((r) => setTimeout(r, 450));
        }
      }
    }
    throw lastErr || new Error("Translation request failed.");
  }

  async function applyLanguage(lang, options) {
    const opts = options || {};
    currentLang = lang || "en";
    const myRunId = opts.root ? runCounter : ++runCounter;

    const statusEl = document.getElementById("i18nStatusIndicator");
    if (statusEl && !opts.root) {
      statusEl.textContent = lang === "en" ? "" : "Translating...";
    }

    // When resetting back to English, restore BOTH visible and hidden nodes
    if (lang === "en") {
      const { textNodes, placeholders } = collectTargets(opts.root, true);
      textNodes.forEach((node) => {
        if (originalTextMap.has(node)) {
          node.nodeValue = originalTextMap.get(node);
        }
      });
      placeholders.forEach((el) => {
        if (el.dataset.origPlaceholder) {
          el.setAttribute("placeholder", el.dataset.origPlaceholder);
        }
      });
      document.documentElement.lang = "en";
      document.documentElement.dir = "ltr";
      if (statusEl) statusEl.textContent = "";
      return;
    }

    // Collect currently visible targets so the screen updates fast (< 1.5s)
    const { textNodes, placeholders } = collectTargets(opts.root, false);
    const originals = [];

    textNodes.forEach((node) => {
      if (!originalTextMap.has(node)) {
        originalTextMap.set(node, node.nodeValue || "");
      }
      const key = normalizeText(originalTextMap.get(node) || "");
      if (key) originals.push(key);
    });

    placeholders.forEach((el) => {
      if (!el.dataset.origPlaceholder) {
        el.dataset.origPlaceholder = el.getAttribute("placeholder") || "";
      }
      const key = normalizeText(el.dataset.origPlaceholder);
      if (key) originals.push(key);
    });

    const cache = loadCache(lang);

    // Paint anything already in localStorage cache immediately (0ms)
    paintNodes(textNodes, placeholders, cache);
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" || lang === "ur" ? "rtl" : "ltr";

    const missing = Array.from(new Set(originals.filter((k) => k && !cache[k])));
    if (missing.length === 0) {
      if (statusEl && !opts.root) statusEl.textContent = "";
      return;
    }

    // Stream visible text in fast progressive batches of 24 strings so hero/header paint almost instantly
    const chunkSize = 24;
    let totalTranslated = 0;
    let lastError = null;
    activeRequests++;

    try {
      for (let i = 0; i < missing.length; i += chunkSize) {
        if (!opts.root && myRunId !== runCounter) return;
        const chunk = missing.slice(i, i + chunkSize);
        try {
          const data = await fetchChunk(chunk, lang);
          if (!opts.root && myRunId !== runCounter) return;

          let changedInChunk = 0;
          for (const [k, v] of Object.entries(data.translations)) {
            const nk = normalizeText(k);
            const nv = typeof v === "string" ? v.trim() : "";
            if (nk && nv && nv !== nk) {
              cache[nk] = nv;
              changedInChunk++;
              totalTranslated++;
            }
          }
          if (changedInChunk > 0) {
            saveCache(lang, cache);
            paintNodes(textNodes, placeholders, cache);
          }
        } catch (err) {
          lastError = err instanceof Error ? err.message : "Unable to reach translation server.";
        }
      }
    } finally {
      activeRequests = Math.max(0, activeRequests - 1);
    }

    if (statusEl && !opts.root && myRunId === runCounter) {
      statusEl.textContent = "";
    }
    if (totalTranslated === 0 && lastError && opts.notifyOnError && window.psToast) {
      window.psToast("Translator: " + lastError, "warning");
    }
  }

  function startDynamicObserver() {
    if (observerStarted || typeof MutationObserver === "undefined") return;
    observerStarted = true;
    const obs = new MutationObserver((mutations) => {
      if (!currentLang || currentLang === "en" || activeRequests > 0) return;
      let shouldTranslate = false;
      for (const m of mutations) {
        if (m.target && m.target.id === "i18nStatusIndicator") continue;
        if (m.type === "attributes" && m.attributeName === "class") {
          const el = m.target;
          if (el instanceof HTMLElement && !el.classList.contains("hidden")) {
            shouldTranslate = true;
            break;
          }
        } else if (m.type === "childList" && m.addedNodes.length > 0) {
          shouldTranslate = true;
          break;
        }
      }
      if (!shouldTranslate) return;
      clearTimeout(observerTimer);
      observerTimer = setTimeout(() => {
        if (currentLang && currentLang !== "en" && activeRequests === 0) {
          applyLanguage(currentLang, { root: document.body, notifyOnError: false });
        }
      }, 240);
    });
    obs.observe(document.body, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ["class"],
    });
  }

  async function initLanguageSelector(selectId, storageKey, onAfterChange) {
    const sel = document.getElementById(selectId);
    if (!sel) return "en";

    const saved = localStorage.getItem(storageKey) || localStorage.getItem("ps_global_lang") || "en";
    currentLang = saved;

    try {
      const res = await fetch(`${apiBase()}/api/languages`);
      const data = await res.json();
      const langs = data.languages || { en: "English" };
      sel.textContent = "";
      Object.entries(langs).forEach(([code, label]) => {
        const opt = document.createElement("option");
        opt.value = String(code);
        opt.textContent = String(label);
        sel.appendChild(opt);
      });
      sel.value = langs[saved] ? saved : "en";
    } catch {
      sel.textContent = "";
      const opt = document.createElement("option");
      opt.value = "en";
      opt.textContent = "English";
      sel.appendChild(opt);
      sel.value = "en";
    }

    startDynamicObserver();

    if (sel.value !== "en") {
      await applyLanguage(sel.value, { notifyOnError: false });
    }

    sel.addEventListener("change", async (e) => {
      const nextLang = e.target.value;
      localStorage.setItem(storageKey, nextLang);
      localStorage.setItem("ps_global_lang", nextLang);
      await applyLanguage(nextLang, { notifyOnError: true });
      if (typeof onAfterChange === "function") {
        onAfterChange(nextLang);
      }
    });

    return sel.value;
  }

  window.psI18n = {
    initLanguageSelector,
    applyLanguage,
    getCurrentLang: () => currentLang,
    translateDynamic: (root) => {
      if (currentLang && currentLang !== "en") {
        applyLanguage(currentLang, { root: root || document.body, notifyOnError: false });
      }
    },
  };
})();
