const CACHE_NAME = "ps-admin-vault-v3";
const STATIC_ASSETS = ["./", "./index.html", "./js/admin.js?v=5", "./manifest.json"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(STATIC_ASSETS))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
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
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith("/api/")) {
    return;
  }
  const isAssetFile = /\.(js|css|json|png|jpg|jpeg|webp|svg|ico)$/i.test(url.pathname);
  event.respondWith(
    fetch(req)
      .then((response) => {
        if (response && response.status === 200 && response.type === "basic") {
          const ct = (response.headers.get("content-type") || "").toLowerCase();
          if (!(isAssetFile && ct.includes("text/html"))) {
            const clone = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
          }
        }
        return response;
      })
      .catch(() => caches.match(req))
  );
});
