/* PocketShift Merchant App Service Worker — Independent Scope (/shopkeeper/) */
const CACHE_NAME = "pocketshift-merchant-v10";
const PRECACHE = [
  "/shopkeeper/",
  "/shopkeeper/manifest.json?v=8",
  "/shared/theme.css",
  "/shared/pwa_install.js?v=8",
  "/shared/ui.js",
  "/shared/i18n.js",
  "/shared/icons/pocketshift-192.png?v=6",
  "/shared/icons/pocketshift-512.png?v=6",
  "/shared/icons/pocketshift-logo.png?v=6",
];

self.addEventListener("install", (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE).catch(() => {}))
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith("pocketshift-merchant-") && k !== CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith("/api/")) return;

  const isNavigation = req.mode === "navigate";
  const isAssetFile = /\.(js|css|json|png|jpg|jpeg|webp|svg|ico)$/i.test(url.pathname);

  event.respondWith(
    fetch(req)
      .then((networkRes) => {
        if (networkRes && networkRes.status === 200 && networkRes.type === "basic") {
          const ct = (networkRes.headers.get("content-type") || "").toLowerCase();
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
          const fallback = await caches.match("/shopkeeper/");
          if (fallback) return fallback;
        }
        return new Response("", { status: 503, statusText: "Service Unavailable" });
      })
  );
});
