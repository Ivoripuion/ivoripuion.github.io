/* ==========================================================================
   DASEIN SERVICE WORKER — Offline Reading + Instant Repeat Loads
   GitHub Pages HTTPS & localhost compatible · Zero external dependencies
   ========================================================================== */

const CACHE_STATIC = "dasein-static-v13";
const CACHE_PAGES = "dasein-pages-v13";

const PRECACHE_URLS = [
  "/",
  "/css/dasein.css?v=2026v12",
  "/js/dasein.js?v=2026v12",
  "/js/search-worker.js?v=2026v12",
  "/wasm/dasein_core.wasm?v=2026v8"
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
          if (cached) return cached;
          if (req.mode === "navigate") {
            return new Response(
              `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OFFLINE // DASEIN</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#050609;color:#ede9e0;font-family:"JetBrains Mono",monospace;padding:24px;text-align:center}main{max-width:440px;border:1px solid rgba(255,255,255,.16);padding:28px;background:#0d0f16}h1{margin:0 0 10px;font-size:1rem;letter-spacing:.18em;color:#ff3358}p{margin:0 0 18px;font-size:.82rem;line-height:1.7;color:#b8b3a8}a,button{display:inline-block;margin:0 6px;padding:7px 14px;border:1px solid rgba(255,255,255,.22);background:transparent;color:#2ee6d6;text-decoration:none;font:inherit;font-size:.74rem;cursor:pointer}</style></head><body><main><h1>SIGSTOP // OFFLINE</h1><p>当前网络不可达或本地预览服务未启动，且该页面尚未写入离线缓存。</p><button onclick="location.reload()">RETRY ↻</button><a href="/">BACK TO INDEX</a></main></body></html>`,
              { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } }
            );
          }
          return new Response("", { status: 503 });
        }
      })
    );
  }
});
