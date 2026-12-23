/* PocketShift Root Service Worker — Safe Network-First Cache (Never serves HTML for JS/CSS assets) */
const CACHE_NAME = "pocketshift-pwa-v9";
const PRECACHE_URLS = [
  "/",
  "/manifest.json",
  "/shared/theme.css",
  "/shared/pwa_install.js?v=8",
  "/shared/ui.js",
  "/shared/i18n.js",
  "/shared/ai_fx.js",
  "/shared/mobile.js",
  "/shared/icons/pocketshift-192.png?v=6",
  "/shared/icons/pocketshift-512.png?v=6",
  "/shared/icons/pocketshift-maskable-512.png?v=6",
  "/shared/icons/pocketshift-logo.png?v=6",
  "/shared/icons/apple-touch-icon.png?v=6",
];

self.addEventListener("install", (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_URLS).catch(() => {}))
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith("/api/")) {
    return;
  }

  const isNavigation = req.mode === "navigate";
  const isAssetFile = /\.(js|css|json|png|jpg|jpeg|webp|svg|ico)$/i.test(url.pathname);

  event.respondWith(
    fetch(req)
      .then((networkRes) => {
        if (networkRes && networkRes.status === 200 && networkRes.type === "basic") {
          const ct = (networkRes.headers.get("content-type") || "").toLowerCase();
          // Never cache an HTML fallback page under a JS/CSS/image URL
          if (!(isAssetFile && ct.includes("text/html"))) {
            const copy = networkRes.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, copy).catch(() => {}));
          }
        }
        return networkRes;
      })
      .catch(async () => {
        const cached = await caches.match(req);
        if (cached) return cached;
        if (isNavigation) {
          const homeFallback = await caches.match("/");
          if (homeFallback) return homeFallback;
        }
        return new Response("", { status: 503, statusText: "Service Unavailable" });
      })
  );
});
