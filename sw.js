/* ==========================================================================
   DASEIN SERVICE WORKER — Offline Reading + Instant Repeat Loads
   GitHub Pages HTTPS & localhost compatible · Zero external dependencies
   ========================================================================== */

const CACHE_STATIC = "dasein-static-v4";
const CACHE_PAGES = "dasein-pages-v4";

const PRECACHE_URLS = [
  "/",
  "/css/dasein.css?v=2026v3",
  "/js/dasein.js?v=2026v3",
  "/js/search-worker.js?v=2026v3",
  "/wasm/dasein_core.wasm?v=2026v3"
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

  const isMedia = /\.(webp|png|jpe?g|gif|svg|woff2?|ttf|eot|lrc)$/i.test(url.pathname);
  const isCodeOrData = /\.(css|js|wasm|json|bin|xml)$/i.test(url.pathname);

  if (isMedia) {
    // Stale-While-Revalidate for media & fonts: instant cache hit + background refresh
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

  // HTML pages, JS/CSS/WASM, and binary indices: Network-First so updates apply immediately, offline fallback preserved
  if (req.mode === "navigate" || isCodeOrData) {
    event.respondWith(
      caches.open(CACHE_PAGES).then(async cache => {
        try {
          const res = await fetch(req);
          if (res && res.ok) cache.put(req, res.clone());
          return res;
        } catch (err) {
          const cached = await cache.match(req);
          return cached || (req.mode === "navigate" ? cache.match("/") : undefined);
        }
      })
    );
  }
});
