(function () {
  function isCapacitorNative() {
    if (window.Capacitor && typeof window.Capacitor.isNativePlatform === "function") {
      return Boolean(window.Capacitor.isNativePlatform());
    }
    const proto = String(window.location.protocol || "").toLowerCase();
    return proto === "capacitor:" || proto === "file:";
  }

  function getPlatform() {
    if (window.Capacitor && typeof window.Capacitor.getPlatform === "function") {
      return String(window.Capacitor.getPlatform());
    }
    const ua = navigator.userAgent || "";
    if (/iPad|iPhone|iPod/.test(ua)) return "ios";
    if (/Android/i.test(ua)) return "android";
    return "web";
  }

  function getApiBase() {
    const explicit =
      window.POCKETSHIFT_API_BASE ||
      localStorage.getItem("ps_api_base") ||
      "";
    if (explicit) {
      return String(explicit).replace(/\/+$/, "");
    }
    return "";
  }

  function apiUrl(path) {
    if (/^https?:\/\//i.test(path)) return path;
    const base = getApiBase();
    if (!base) return path;
    return `${base}${path.startsWith("/") ? path : "/" + path}`;
  }

  if (isCapacitorNative()) {
    document.documentElement.classList.add("is-native-mobile");
    document.documentElement.dataset.platform = getPlatform();
  }

  // Intercept relative /api/* fetch calls automatically when running inside Capacitor iOS/Android
  const nativeFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    if (typeof input === "string" && input.startsWith("/api/")) {
      return nativeFetch(apiUrl(input), init);
    }
    return nativeFetch(input, init);
  };

  window.psMobile = {
    isNative: isCapacitorNative,
    platform: getPlatform,
    getApiBase,
    setApiBase(url) {
      const cleaned = String(url || "").trim().replace(/\/+$/, "");
      if (cleaned) localStorage.setItem("ps_api_base", cleaned);
      else localStorage.removeItem("ps_api_base");
    },
    apiUrl,
  };
})();
