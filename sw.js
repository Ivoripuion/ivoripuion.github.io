/* ==========================================================================
   DASEIN SERVICE WORKER — Offline Reading + Instant Repeat Loads
   GitHub Pages HTTPS & localhost compatible · Zero external dependencies
   ========================================================================== */

const CACHE_STATIC = "dasein-static-v1";
const CACHE_PAGES = "dasein-pages-v1";

const PRECACHE_URLS = [
  "/",
  "/css/dasein.css",
  "/js/dasein.js",
  "/js/search-worker.js",
  "/wasm/dasein_core.wasm"
];

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_STATIC)
      .then(cache => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener("activate", event => {
  const keep = new Set([CACHE_STATIC, CACHE_PAGES]);
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => !keep.has(k)).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", event => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  // Only cache same-origin resources; skip large mp3 streams and analytics
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/music_data/") || url.pathname.endsWith(".mp3")) return;

  const isStatic = /\.(css|js|wasm|webp|png|jpe?g|gif|svg|woff2?|ttf|eot|lrc|json)$/i.test(url.pathname);

  if (isStatic) {
    // Stale-While-Revalidate for CSS/JS/WASM/Images: instant cache hit + background refresh
    event.respondWith(
      caches.open(CACHE_STATIC).then(async cache => {
        const cached = await cache.match(req);
        const netPromise = fetch(req).then(res => {
          if (res && res.ok) cache.put(req, res.clone());
          return res;
        }).catch(() => cached);
        return cached || netPromise;
      })
    );
    return;
  }

  // HTML pages & /search.bin: Network-first with offline cache fallback (fresh content + full offline support)
  if (req.mode === "navigate" || url.pathname === "/search.bin" || url.pathname === "/search.xml") {
    event.respondWith(
      caches.open(CACHE_PAGES).then(async cache => {
        try {
          const res = await fetch(req);
          if (res && res.ok) cache.put(req, res.clone());
          return res;
        } catch (err) {
          const cached = await cache.match(req);
          return cached || cache.match("/");
        }
      })
    );
  }
});
