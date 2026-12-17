/* ==========================================================================
   IVORIPUION // 0xDASEIN — Avant-Garde Interactive Engine
   3D Holographic Hero · Live Bento/Index Switcher · Hover Cover Preview
   Magnetic Dual-Ring Cursor · Signifier Topology Canvas · dasein-sh CLI
   Zero external dependencies · PJAX-safe · 60fps GPU-friendly
   ========================================================================== */

(() => {
  if (window.__DASEIN_INIT__) return;
  window.__DASEIN_INIT__ = true;

  const APHORISMS = [
    { text: "无意识像一种协议那样被结构化。", meta: "Lacan × Protocol // The Symbolic" },
    { text: "存在先于本质，二进制先于语义。", meta: "Sartre × Binary // Dasein" },
    { text: "穿越幻想，审计内核。", meta: "Traverse the Fantasy // Audit the Kernel" },
    { text: "实在界是那个始终拒绝被符号化、却总在溢出时现身的断点。", meta: "The Real // Buffer Overflow" },
    { text: "他者的欲望即人的欲望，根权限的凝视即系统的律法。", meta: "Lacan // Big Other & Root" },
    { text: "向死而在，顺便修几个漏洞。", meta: "Heidegger // Sein-zum-Tode" },
    { text: "人们必须想象西西弗斯在调试段错误时是幸福的。", meta: "Camus // SIGSEGV" },
    { text: "主体 ($) 本身就是一道裂缝，正如每一个未打补丁的边界。", meta: "Split Subject // 0-Day" },
    { text: "地狱即他人，但缓存与无意识永远留在本地。", meta: "Sartre × Local Archive" },
    { text: "我们无法逃离父母的话语，正如用户态无法绕过内核态的裁决。", meta: "Ring 3 → Ring 0 // Symbolic Law" }
  ];

  const HEX_LINES = [
    ["0x7fff00a0", "mov", "$desire, %big_other"],
    ["0x7fff00a8", "cmp", "%ego, $mirror_stage"],
    ["0x7fff00b0", "jne", "<traverse_fantasy>"],
    ["0x7fff00b8", "int", "$0x80  ; syscall: real"],
    ["0x7fff00c0", "xor", "%essence, %existence"],
    ["0x7fff00c8", "jmp", "<audit_ring0_kernel>"],
    ["0x7fff00d0", "lea", "S1(%rip), %signifier"],
    ["0x7fff00d8", "ret", "; SIGSEGV at objet_a"]
  ];

  const GLYPHS = ["$", "◇", "a", "S₁", "S₂", "0x", "λ", "∅", "§", "Ⱥ", "01"];
  const SCRAMBLE_CHARS = "0123456789ABCDEF$◇λ∅§#/_";

  let quoteIdx = Math.floor(Math.random() * APHORISMS.length);
  let hexOffset = 0;
  let originalTitle = document.title;
  let titleRestoreTimer = null;
  let clockTimer = null;
  let hexTimer = null;
  let fieldEnabled = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let cursorEnabled = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  let currentView = localStorage.getItem("dasein_view") || "bento";
  const cmdHistory = [];
  let historyPtr = -1;

  // --------------------------------------------------------------------------
  // 1. Living Atmosphere Layers
  // --------------------------------------------------------------------------
  function ensureAtmosphere() {
    if (!document.getElementById("dasein-aurora")) {
      const el = document.createElement("div");
      el.id = "dasein-aurora";
      document.body.prepend(el);
    }
    if (!document.getElementById("dasein-scanline")) {
      const el = document.createElement("div");
      el.id = "dasein-scanline";
      document.body.appendChild(el);
    }
    if (!document.getElementById("dasein-progress")) {
      const el = document.createElement("div");
      el.id = "dasein-progress";
      document.body.appendChild(el);
    }
    if (!document.getElementById("dasein-hover-preview")) {
      const el = document.createElement("div");
      el.id = "dasein-hover-preview";
      el.innerHTML = `<img alt="preview" />`;
      document.body.appendChild(el);
    }
  }

  // --------------------------------------------------------------------------
  // 2. Magnetic Dual-Ring Cursor (Fine Pointer Desktop)
  // --------------------------------------------------------------------------
  let cursorInitDone = false;
  function initMagneticCursor() {
    if (!cursorEnabled || cursorInitDone) return;
    cursorInitDone = true;

    const dot = document.createElement("div");
    dot.id = "dasein-cursor-dot";
    const ring = document.createElement("div");
    ring.id = "dasein-cursor-ring";
    document.body.append(dot, ring);

    let mx = -100, my = -100;
    let rx = -100, ry = -100;

    window.addEventListener("pointermove", e => {
      if (!cursorEnabled) return;
      mx = e.clientX;
      my = e.clientY;
      dot.style.transform = `translate3d(${mx}px, ${my}px, 0)`;
      if (!document.body.classList.contains("dasein-cursor-active")) {
        document.body.classList.add("dasein-cursor-active");
      }
      const interactive = e.target && e.target.closest("a, button, .recent-post-item, .dasein-manifesto-box, .dasein-holo-card, input");
      document.body.classList.toggle("dasein-cursor-hover", !!interactive);
    }, { passive: true });

    window.addEventListener("pointerleave", () => {
      document.body.classList.remove("dasein-cursor-active");
    });

    function tickRing() {
      rx += (mx - rx) * 0.16;
      ry += (my - ry) * 0.16;
      ring.style.transform = `translate3d(${rx.toFixed(1)}px, ${ry.toFixed(1)}px, 0)`;
      requestAnimationFrame(tickRing);
    }
    tickRing();
  }

  // --------------------------------------------------------------------------
  // 3. Signifier Topology Field Canvas
  // --------------------------------------------------------------------------
  let fieldRunning = false;
  function initSignifierField() {
    if (window.innerWidth < 768) return;
    let canvas = document.getElementById("dasein-field-canvas");
    if (!canvas) {
      canvas = document.createElement("canvas");
      canvas.id = "dasein-field-canvas";
      document.body.prepend(canvas);
    }
    if (fieldRunning) return;
    fieldRunning = true;

    const ctx = canvas.getContext("2d");
    let w = (canvas.width = window.innerWidth);
    let h = (canvas.height = window.innerHeight);
    const mouse = { x: -9999, y: -9999 };
    const NODE_COUNT = Math.min(38, Math.max(20, Math.floor((w * h) / 38000)));

    const nodes = Array.from({ length: NODE_COUNT }, (_, i) => ({
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.36,
      vy: (Math.random() - 0.5) * 0.36,
      glyph: GLYPHS[i % GLYPHS.length],
      accent: i % 3 === 0 ? "real" : i % 3 === 1 ? "symbolic" : "imaginary",
      size: 10 + Math.random() * 4.5
    }));

    window.addEventListener("resize", () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    }, { passive: true });

    window.addEventListener("pointermove", e => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
    }, { passive: true });

    window.addEventListener("pointerleave", () => {
      mouse.x = -9999;
      mouse.y = -9999;
    });

    function draw() {
      requestAnimationFrame(draw);
      if (!fieldEnabled || document.hidden) {
        ctx.clearRect(0, 0, w, h);
        return;
      }

      ctx.clearRect(0, 0, w, h);
      const isDark = document.documentElement.getAttribute("data-theme") !== "light";
      const realRgb = isDark ? "255,59,92" : "168,28,51";
      const symRgb = isDark ? "46,230,214" : "13,110,115";
      const imgRgb = isDark ? "226,177,91" : "150,102,29";

      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < -20) n.x = w + 20;
        if (n.x > w + 20) n.x = -20;
        if (n.y < -20) n.y = h + 20;
        if (n.y > h + 20) n.y = -20;

        const mdist = Math.hypot(mouse.x - n.x, mouse.y - n.y);
        if (mdist < 200) {
          const alpha = (1 - mdist / 200) * (isDark ? 0.38 : 0.25);
          ctx.strokeStyle = `rgba(${n.accent === "real" ? realRgb : symRgb},${alpha.toFixed(3)})`;
          ctx.lineWidth = 0.9;
          ctx.beginPath();
          ctx.moveTo(n.x, n.y);
          ctx.lineTo(mouse.x, mouse.y);
          ctx.stroke();
        }

        for (let j = i + 1; j < nodes.length; j++) {
          const m = nodes[j];
          const d = Math.hypot(n.x - m.x, n.y - m.y);
          if (d < 150) {
            const a = (1 - d / 150) * (isDark ? 0.14 : 0.09);
            ctx.strokeStyle = `rgba(${symRgb},${a.toFixed(3)})`;
            ctx.lineWidth = 0.65;
            ctx.beginPath();
            ctx.moveTo(n.x, n.y);
            ctx.lineTo(m.x, m.y);
            ctx.stroke();
          }
        }

        const rgb = n.accent === "real" ? realRgb : n.accent === "symbolic" ? symRgb : imgRgb;
        const baseAlpha = mdist < 200 ? 0.8 : (isDark ? 0.28 : 0.22);
        ctx.font = `600 ${n.size}px "JetBrains Mono", Consolas, monospace`;
        ctx.fillStyle = `rgba(${rgb},${baseAlpha})`;
        ctx.fillText(n.glyph, n.x - 4, n.y + 4);
      }
    }
    draw();
  }

  // --------------------------------------------------------------------------
  // 4. Progress Bar & Text Scramble Engine
  // --------------------------------------------------------------------------
  let ticking = false;
  function updateProgress() {
    const bar = document.getElementById("dasein-progress");
    if (!bar) { ticking = false; return; }
    const doc = document.documentElement;
    const scrollTop = window.scrollY || doc.scrollTop;
    const maxScroll = doc.scrollHeight - doc.clientHeight;
    const pct = maxScroll > 0 ? Math.min(100, Math.max(0, (scrollTop / maxScroll) * 100)) : 0;
    bar.style.width = pct.toFixed(2) + "%";
    ticking = false;
  }

  window.addEventListener("scroll", () => {
    if (!ticking) {
      ticking = true;
      requestAnimationFrame(updateProgress);
    }
  }, { passive: true });

  function scrambleTo(el, targetText) {
    if (!el) return;
    if (el._scrambleTimer) clearInterval(el._scrambleTimer);
    let iteration = 0;
    const len = targetText.length;
    el._scrambleTimer = setInterval(() => {
      let out = "";
      for (let i = 0; i < len; i++) {
        out += i < iteration ? targetText[i] : SCRAMBLE_CHARS[Math.floor(Math.random() * SCRAMBLE_CHARS.length)];
      }
      el.textContent = out;
      iteration += Math.max(0.7, len / 16);
      if (iteration >= len) {
        clearInterval(el._scrambleTimer);
        el.textContent = targetText;
      }
    }, 24);
  }

  // --------------------------------------------------------------------------
  // 5. Navigation / Search / Theme Helpers
  // --------------------------------------------------------------------------
  function navigateTo(url) {
    if (window.pjax && typeof window.pjax.loadUrl === "function") window.pjax.loadUrl(url);
    else window.location.href = url;
  }

  function openNativeSearch(prefill) {
    const btn = document.querySelector("#search-button > .search") || document.querySelector("#menu-search");
    if (!btn) return false;
    btn.click();
    if (prefill) {
      setTimeout(() => {
        const input = document.querySelector("#local-search-input input");
        if (input) {
          input.value = prefill;
          input.focus();
          input.dispatchEvent(new Event("input", { bubbles: true }));
        }
      }, 220);
    }
    return true;
  }

  function toggleThemeMode() {
    const btn = document.getElementById("darkmode");
    if (btn) { btn.click(); return; }
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", cur);
  }

  // --------------------------------------------------------------------------
  // 6. Full-Viewport 3D Split Hero Stage (#dasein-hero-wrap)
  // --------------------------------------------------------------------------
  function mountHomepageHero() {
    const isHome = !!document.getElementById("recent-posts");
    document.body.classList.toggle("dasein-home", isHome);

    const existing = document.getElementById("dasein-hero-wrap");
    if (!isHome) {
      if (existing) existing.remove();
      if (clockTimer) { clearInterval(clockTimer); clockTimer = null; }
      if (hexTimer) { clearInterval(hexTimer); hexTimer = null; }
      return;
    }
    if (existing) return;

    const contentInner = document.getElementById("content-inner");
    const container = contentInner ? contentInner.parentElement : null;
    if (!contentInner || !container) return;

    const cur = APHORISMS[quoteIdx];
    const wrap = document.createElement("div");
    wrap.id = "dasein-hero-wrap";
    wrap.innerHTML = `
      <section id="dasein-hero" aria-label="Dasein Cyber-Existential Showcase">
        <div class="dasein-hero-split">
          <div class="dasein-hero-left">
            <div class="dasein-coords">
              <span class="dasein-beacon"></span>
              <span>SYS.RING0 // IVORIPUION // BORROMEAN ARCHIVE</span>
            </div>
            <h1 class="dasein-display-title">
              <span class="line-en">SECURITY × LACAN<br/>× EXISTENTIALISM</span>
              <span class="line-zh">
                <span>米惜的思想与二进制档案</span>
                <span class="glitch-sig" data-text="$ ◇ a // 0xDEAD">$ ◇ a // 0xDEAD</span>
              </span>
            </h1>
            <div class="dasein-manifesto-box" id="dasein-manifesto-box" title="点击解密下一条哲思">
              <div class="dasein-hero-quote" id="dasein-hero-quote">「${cur.text}」</div>
              <div class="dasein-hero-meta">
                <span id="dasein-hero-meta">— ${cur.meta}</span>
                <span>[ CLICK TO DECRYPT NEXT ]</span>
              </div>
            </div>
            <div class="dasein-cta-row">
              <button type="button" class="dasein-cta cta-primary" id="dasein-cta-enter">
                <span>ENTER ARCHIVE</span><span>↓</span>
              </button>
              <button type="button" class="dasein-cta cta-ghost" id="dasein-cta-search">
                <span>SEARCH</span><span style="opacity:.6">/</span>
              </button>
              <button type="button" class="dasein-cta cta-ghost" id="dasein-cta-cli">
                <span>&gt;_ DASEIN-SH</span><span style="opacity:.6">\`</span>
              </button>
              <button type="button" class="dasein-cta cta-ghost" id="dasein-cta-about">
                <span>SUBJECT // ABOUT</span>
              </button>
            </div>
            <div class="dasein-stats-grid">
              <div class="dasein-stat">
                <span class="dasein-stat-label">RECORDS</span>
                <span class="dasein-stat-val">149 POSTS</span>
              </div>
              <div class="dasein-stat">
                <span class="dasein-stat-label">VOLUME</span>
                <span class="dasein-stat-val">~2.0M CHARS</span>
              </div>
              <div class="dasein-stat">
                <span class="dasein-stat-label">SPAN</span>
                <span class="dasein-stat-val">2020 — 2026</span>
              </div>
              <div class="dasein-stat">
                <span class="dasein-stat-label">MEM_CLOCK</span>
                <span class="dasein-stat-val" id="dasein-mem-clock">0x00000000</span>
              </div>
            </div>
          </div>

          <div class="dasein-holo-stage">
            <div class="dasein-holo-card" id="dasein-holo-card">
              <div class="dasein-holo-top">
                <span>TOPOLOGY // R·S·I</span>
                <span style="color:var(--dasein-real)">LIVE</span>
              </div>
              <div class="dasein-holo-svg-wrap">
                <svg class="dasein-holo-svg" viewBox="0 0 180 180" role="img" aria-label="Borromean Knot Core">
                  <circle class="holo-ring radar-1" cx="90" cy="90" r="82" />
                  <circle class="holo-ring radar-2" cx="90" cy="90" r="68" />
                  <circle class="holo-ring k-real" data-jump="/tags/漏洞分析/" cx="90" cy="64" r="37" />
                  <circle class="holo-ring k-sym" data-jump="/tags/精神分析/" cx="66" cy="105" r="37" />
                  <circle class="holo-ring k-img" data-jump="/categories/智慧的痛苦/" cx="114" cy="105" r="37" />
                  <text class="holo-tag-text" x="90" y="39">REAL</text>
                  <text class="holo-tag-text" x="45" y="128">SYMBOLIC</text>
                  <text class="holo-tag-text" x="136" y="128">IMAGINARY</text>
                  <text class="holo-core-text" x="90" y="92">$</text>
                </svg>
              </div>
              <div class="dasein-hex-stream" id="dasein-hex-stream"></div>
            </div>
            <div class="dasein-holo-nodes">
              <button type="button" class="dasein-node-chip" data-jump="/tags/漏洞分析/">[R] 漏洞 · 0day</button>
              <button type="button" class="dasein-node-chip" data-jump="/tags/精神分析/">[S] 拉康 · 精神分析</button>
              <button type="button" class="dasein-node-chip" data-jump="/categories/智慧的痛苦/">[I] 存在主义 · 哲学</button>
              <button type="button" class="dasein-node-chip" data-jump="/essay/">[LOG] 闲言碎语</button>
            </div>
          </div>
        </div>
      </section>
    `;

    container.insertBefore(wrap, contentInner);

    // Cipher decryption
    const quoteEl = wrap.querySelector("#dasein-hero-quote");
    const metaEl = wrap.querySelector("#dasein-hero-meta");
    scrambleTo(quoteEl, `「${cur.text}」`);

    wrap.querySelector("#dasein-manifesto-box").addEventListener("click", () => {
      quoteIdx = (quoteIdx + 1) % APHORISMS.length;
      const next = APHORISMS[quoteIdx];
      scrambleTo(quoteEl, `「${next.text}」`);
      metaEl.textContent = `— ${next.meta}`;
    });

    // CTAs
    wrap.querySelector("#dasein-cta-enter").addEventListener("click", () => {
      const target = document.getElementById("dasein-archive-bar") || document.getElementById("recent-posts");
      if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    wrap.querySelector("#dasein-cta-search").addEventListener("click", () => openNativeSearch());
    wrap.querySelector("#dasein-cta-cli").addEventListener("click", () => openCli());
    wrap.querySelector("#dasein-cta-about").addEventListener("click", () => navigateTo("/about/"));

    wrap.querySelectorAll("[data-jump]").forEach(el => {
      el.addEventListener("click", () => navigateTo(el.getAttribute("data-jump")));
    });

    // 3D Mouse-Tilt Holographic Core
    const holoCard = wrap.querySelector("#dasein-holo-card");
    if (holoCard && window.matchMedia("(hover: hover)").matches) {
      holoCard.addEventListener("pointermove", e => {
        const rect = holoCard.getBoundingClientRect();
        const px = (e.clientX - rect.left) / rect.width - 0.5;
        const py = (e.clientY - rect.top) / rect.height - 0.5;
        holoCard.style.transform = `rotateY(${(px * 18).toFixed(2)}deg) rotateX(${(-py * 18).toFixed(2)}deg)`;
      }, { passive: true });
      holoCard.addEventListener("pointerleave", () => {
        holoCard.style.transform = "rotateY(0deg) rotateX(0deg)";
      });
    }

    // Live Hex Memory Clock
    const clkEl = wrap.querySelector("#dasein-mem-clock");
    if (clockTimer) clearInterval(clockTimer);
    const tickClock = () => {
      if (clkEl) clkEl.textContent = "0x" + Math.floor(Date.now() / 1000).toString(16).toUpperCase();
    };
    tickClock();
    clockTimer = setInterval(tickClock, 1000);

    // Live Assembly/Psychoanalysis Micro-Stream
    const streamEl = wrap.querySelector("#dasein-hex-stream");
    const renderStream = () => {
      if (!streamEl) return;
      const lines = [0, 1, 2].map(k => {
        const [addr, op, arg] = HEX_LINES[(hexOffset + k) % HEX_LINES.length];
        return `<div><span class="hex-addr">${addr}</span><span class="hex-op">${op}</span> ${arg}</div>`;
      }).join("");
      streamEl.innerHTML = lines;
      hexOffset = (hexOffset + 1) % HEX_LINES.length;
    };
    renderStream();
    if (hexTimer) clearInterval(hexTimer);
    hexTimer = setInterval(renderStream, 2600);
  }

  // --------------------------------------------------------------------------
  // 7. Archive Filter Bar + Bento / Index Switcher + Card Spotlight & Hover Preview
  // --------------------------------------------------------------------------
  function classifyPost(text) {
    const t = text.toLowerCase();
    if (/漏洞|逆向|pwn|fuzz|kernel|windows|linux|云安全|ebpf|恶意代码|0\s*day|afl|加密与解密|木马|ctf|cve|yara|ssl|tor|xss|sql|java|android|llm|二进制|外壳|内存马|proxifier|caldera|tinyins|ysoserial|安全/.test(t)) {
      return { code: "SEC", cls: "dom-sec" };
    }
    if (/精神分析|拉康|lacan|齐泽克|齐拉黑马|临床|癔症|原乐|创伤|父权|性压抑|sex|oedipus|研讨班|seminar|恋足|暴露狂|共情|心理咨询/.test(t)) {
      return { code: "PSY", cls: "dom-psy" };
    }
    if (/存在主义|存在与时间|存在与虚无|哲学|尼采|海德格尔|萨特|福柯|马克思|意识形态|智慧的痛苦|悲剧的诞生|本雅明|道教|巫术|风水|相学|五术|女性主义|女权|性别/.test(t)) {
      return { code: "PHI", cls: "dom-phi" };
    }
    return { code: "LOG", cls: "dom-log" };
  }

  function enhanceArchiveAndCards() {
    const recentPosts = document.getElementById("recent-posts");
    if (!recentPosts) return;

    // Apply saved view mode (bento / list)
    recentPosts.classList.toggle("dasein-view-list", currentView === "list");

    // Mount bespoke Archive Filter + View Switcher Bar
    if (!document.getElementById("dasein-archive-bar")) {
      const bar = document.createElement("div");
      bar.id = "dasein-archive-bar";
      bar.innerHTML = `
        <div class="dasein-filter-group">
          <span class="dasein-filter-title">INDEX // FILTER</span>
          <button type="button" class="dasein-tab active" data-filter="ALL">ALL</button>
          <button type="button" class="dasein-tab" data-filter="SEC">SEC · 网安</button>
          <button type="button" class="dasein-tab" data-filter="PSY">PSY · 精神分析</button>
          <button type="button" class="dasein-tab" data-filter="PHI">PHI · 哲学</button>
          <button type="button" class="dasein-tab" data-filter="LOG">LOG · 随笔</button>
        </div>
        <div class="dasein-view-toggle" aria-label="View Mode">
          <button type="button" class="dasein-view-btn ${currentView === "bento" ? "active" : ""}" data-view="bento">BENTO</button>
          <button type="button" class="dasein-view-btn ${currentView === "list" ? "active" : ""}" data-view="list">INDEX</button>
        </div>
      `;
      recentPosts.insertBefore(bar, recentPosts.firstChild);

      bar.querySelectorAll(".dasein-tab").forEach(tab => {
        tab.addEventListener("click", () => {
          bar.querySelectorAll(".dasein-tab").forEach(t => t.classList.remove("active"));
          tab.classList.add("active");
          const filter = tab.getAttribute("data-filter");
          recentPosts.querySelectorAll(":scope > .recent-post-item").forEach(card => {
            const match = filter === "ALL" || card.getAttribute("data-domain") === filter;
            card.classList.toggle("dasein-hidden", !match);
          });
        });
      });

      bar.querySelectorAll(".dasein-view-btn").forEach(btn => {
        btn.addEventListener("click", () => {
          currentView = btn.getAttribute("data-view");
          localStorage.setItem("dasein_view", currentView);
          bar.querySelectorAll(".dasein-view-btn").forEach(b => b.classList.remove("active"));
          btn.classList.add("active");
          recentPosts.classList.toggle("dasein-view-list", currentView === "list");
          document.getElementById("dasein-hover-preview")?.classList.remove("show");
        });
      });
    }

    const cards = recentPosts.querySelectorAll(":scope > .recent-post-item");
    const previewBox = document.getElementById("dasein-hover-preview");
    const previewImg = previewBox ? previewBox.querySelector("img") : null;

    const io = "IntersectionObserver" in window ? new IntersectionObserver((entries, obs) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add("dasein-reveal-in");
          entry.target.classList.remove("dasein-reveal-init");
          obs.unobserve(entry.target);
        }
      });
    }, { threshold: 0.06, rootMargin: "0px 0px -20px 0px" }) : null;

    cards.forEach((card, idx) => {
      if (card.dataset.daseinEnhanced === "1") return;
      card.dataset.daseinEnhanced = "1";

      const titleEl = card.querySelector(".article-title");
      const tipsEl = card.querySelector(".recent-post-info-top-tips") || card.querySelector(".recent-post-info-top");
      const fullText = (titleEl?.textContent || "") + " " + (card.querySelector(".article-meta-wrap")?.textContent || "");
      const dom = classifyPost(fullText);
      card.setAttribute("data-domain", dom.code);

      if (titleEl && tipsEl) {
        const hex = "0x" + idx.toString(16).toUpperCase().padStart(2, "0");
        const badgeWrap = document.createElement("span");
        badgeWrap.className = "dasein-card-badges";
        badgeWrap.innerHTML = `<span class="dasein-hex">${hex}</span><span class="dasein-domain ${dom.cls}">[${dom.code}]</span>`;
        if (tipsEl.classList.contains("recent-post-info-top-tips")) {
          tipsEl.insertBefore(badgeWrap, tipsEl.firstChild);
        } else {
          tipsEl.insertBefore(badgeWrap, titleEl);
        }
      }

      // Spotlight tracking + Floating cover preview in INDEX mode
      card.addEventListener("pointermove", e => {
        const rect = card.getBoundingClientRect();
        card.style.setProperty("--mx", (e.clientX - rect.left).toFixed(1) + "px");
        card.style.setProperty("--my", (e.clientY - rect.top).toFixed(1) + "px");

        if (recentPosts.classList.contains("dasein-view-list") && previewBox && previewImg) {
          const img = card.querySelector(".post_cover img");
          const src = img?.getAttribute("data-lazy-src") || img?.getAttribute("src");
          if (src && !src.startsWith("data:")) {
            if (previewImg.src !== src) previewImg.src = src;
            const px = Math.min(window.innerWidth - 280, e.clientX + 26);
            const py = Math.max(76, Math.min(window.innerHeight - 175, e.clientY - 78));
            previewBox.style.transform = `translate3d(${px}px, ${py}px, 0) scale(1)`;
            previewBox.classList.add("show");
          }
        }
      }, { passive: true });

      card.addEventListener("pointerleave", () => {
        previewBox?.classList.remove("show");
      });

      if (io && idx >= 1) {
        card.classList.add("dasein-reveal-init");
        card.style.transitionDelay = ((idx % 3) * 55) + "ms";
        io.observe(card);
        setTimeout(() => { card.style.transitionDelay = "0ms"; }, 900);
      }
    });
  }

  // --------------------------------------------------------------------------
  // 8. Interactive Dasein CLI Overlay
  // --------------------------------------------------------------------------
  function ensureCliDom() {
    if (document.getElementById("dasein-cli-backdrop")) return;

    const backdrop = document.createElement("div");
    backdrop.id = "dasein-cli-backdrop";
    backdrop.innerHTML = `
      <div id="dasein-cli" role="dialog" aria-modal="true" aria-label="Dasein Terminal">
        <div class="dasein-cli-header">
          <div><span class="cli-accent">●</span> dasein-sh — tty0 — ivoripuion.github.io</div>
          <button type="button" class="dasein-cli-close" id="dasein-cli-close">ESC / 关闭</button>
        </div>
        <div class="dasein-cli-output" id="dasein-cli-output"></div>
        <div class="dasein-cli-input-row">
          <span class="dasein-cli-ps1">cars<span>@dasein</span>:~$</span>
          <input type="text" id="dasein-cli-input" autocomplete="off" spellcheck="false" placeholder="输入 help 查看命令，如 search 拉康 / view list / fx off / theme ..." />
        </div>
      </div>
    `;
    document.body.appendChild(backdrop);

    const fab = document.createElement("button");
    fab.id = "dasein-cli-fab";
    fab.type = "button";
    fab.title = "打开 Dasein 终端 (快捷键 `)";
    fab.innerHTML = `<span>&gt;_</span><span>tty0</span>`;
    fab.addEventListener("click", openCli);
    document.body.appendChild(fab);

    const out = backdrop.querySelector("#dasein-cli-output");
    const input = backdrop.querySelector("#dasein-cli-input");
    const closeBtn = backdrop.querySelector("#dasein-cli-close");

    function print(html) {
      const div = document.createElement("div");
      div.className = "cli-line";
      div.innerHTML = html;
      out.appendChild(div);
      out.scrollTop = out.scrollHeight;
    }

    function escapeHtml(s) {
      return s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    }

    print(`<span class="cli-accent">DASEIN ARCHIVE SHELL v4.0</span> <span class="cli-muted">// Ring-0 × Borromean Interface</span>`);
    print(`<span class="cli-muted">输入</span> <span class="cli-cmd">help</span> <span class="cli-muted">查看命令；输入</span> <span class="cli-cmd">search &lt;词&gt;</span> <span class="cli-muted">全文检索 149 篇文章。</span>`);

    function runCommand(raw) {
      const trimmed = raw.trim();
      if (!trimmed) return;
      cmdHistory.push(trimmed);
      historyPtr = cmdHistory.length;

      print(`<span class="cli-accent">cars@dasein:~$</span> ${escapeHtml(trimmed)}`);
      const parts = trimmed.split(/\s+/);
      const cmd = parts[0].toLowerCase();
      const arg = parts.slice(1).join(" ");

      switch (cmd) {
        case "help":
          print([
            `<span class="cli-cmd">whoami</span>             — 主体与档案信息`,
            `<span class="cli-cmd">search &lt;词&gt;</span>        — 唤起本地全文检索并搜索`,
            `<span class="cli-cmd">ls [sec|psy|phi]</span>   — 按网安 / 精神分析 / 哲学浏览`,
            `<span class="cli-cmd">view [bento|list]</span>  — 切换首页 Bento 网格 / Index 列表视图`,
            `<span class="cli-cmd">oracle</span>             — 抽取一条哲学/安全箴言`,
            `<span class="cli-cmd">rsi</span>                — 拉康博罗米三界映射`,
            `<span class="cli-cmd">theme</span>              — 切换 深渊(暗) / 手稿(亮) 模式`,
            `<span class="cli-cmd">fx [on|off]</span>        — 开关背景符号拓扑场与扫描线`,
            `<span class="cli-cmd">cursor [on|off]</span>    — 开关磁吸双环光标`,
            `<span class="cli-cmd">random</span>             — 随机漫游一篇文章`,
            `<span class="cli-cmd">cat /etc/dasein</span>    — 隐藏手稿`,
            `<span class="cli-cmd">clear</span> / <span class="cli-cmd">exit</span>       — 清屏 / 退出`
          ].join("\n"));
          break;

        case "whoami":
          print([
            `<span class="cli-gold">Subject:</span>    cars / Ivoripuion (NKU InfoSec)`,
            `<span class="cli-gold">Role:</span>       Security Engineer · 现代主义游荡者`,
            `<span class="cli-gold">Ideology:</span>   Marxism · Materialism · Lacanism`,
            `<span class="cli-gold">Archive:</span>    149 posts (~2.0M chars, 2020–2026)`
          ].join("\n"));
          break;

        case "ls": {
          const links = {
            sec: [["漏洞分析", "/tags/漏洞分析/"], ["逆向", "/tags/逆向/"], ["云安全", "/tags/云安全/"], ["Fuzz", "/tags/fuzz/"], ["Pwn", "/tags/pwn/"]],
            psy: [["精神分析", "/tags/精神分析/"], ["临床", "/tags/临床/"], ["齐拉黑马", "/categories/齐拉黑马/"], ["闲言碎语", "/essay/"]],
            phi: [["智慧的痛苦", "/categories/智慧的痛苦/"], ["存在主义", "/tags/存在主义/"], ["马克思主义", "/tags/马克思主义/"], ["意识形态", "/tags/意识形态/"]]
          };
          const b = arg.toLowerCase();
          const groups = links[b] ? [[b.toUpperCase(), links[b]]] : [["SEC // 网安", links.sec], ["PSY // 精神分析", links.psy], ["PHI // 哲学", links.phi]];
          groups.forEach(([label, items]) => {
            print(`<span class="cli-gold">[${label}]</span>  ` + items.map(([t, u]) => `<a class="cli-link" href="${u}" data-cli-nav="${u}">${t}</a>`).join("  "));
          });
          break;
        }

        case "view": {
          const target = arg.toLowerCase() === "list" ? "list" : "bento";
          currentView = target;
          localStorage.setItem("dasein_view", target);
          document.getElementById("recent-posts")?.classList.toggle("dasein-view-list", target === "list");
          print(`<span class="cli-cmd">视图已切换</span> → <span class="cli-gold">${target.toUpperCase()}</span>`);
          break;
        }

        case "search":
        case "grep":
          closeCli();
          openNativeSearch(arg);
          break;

        case "oracle":
        case "fortune": {
          const item = APHORISMS[Math.floor(Math.random() * APHORISMS.length)];
          print(`「${escapeHtml(item.text)}」\n<span class="cli-muted">  — ${escapeHtml(item.meta)}</span>`);
          break;
        }

        case "rsi":
          print([
            `       <span class="cli-accent">(  REAL  )</span>   ← 0-Day / 内核崩溃 / 创伤断点`,
            `      /          \\`,
            `<span class="cli-cmd">( SYMBOLIC )</span>—<span class="cli-gold">( IMAGINARY )</span>`,
            `  ↑ 协议 / 能指链 / 律法      ↑ 界面 / 镜像 / 幻想`
          ].join("\n"));
          break;

        case "theme":
          toggleThemeMode();
          print(`<span class="cli-cmd">主题已切换</span> → <span class="cli-gold">${document.documentElement.getAttribute("data-theme") || "dark"}</span>`);
          break;

        case "fx": {
          fieldEnabled = arg === "off" ? false : arg === "on" ? true : !fieldEnabled;
          const scan = document.getElementById("dasein-scanline");
          if (scan) scan.style.display = fieldEnabled ? "" : "none";
          print(`<span class="cli-cmd">动态视觉场</span> → <span class="cli-gold">${fieldEnabled ? "ON" : "OFF"}</span>`);
          break;
        }

        case "cursor": {
          cursorEnabled = arg === "off" ? false : arg === "on" ? true : !cursorEnabled;
          if (!cursorEnabled) document.body.classList.remove("dasein-cursor-active");
          print(`<span class="cli-cmd">磁吸光标</span> → <span class="cli-gold">${cursorEnabled ? "ON" : "OFF"}</span>`);
          break;
        }

        case "random":
          closeCli();
          if (typeof window.toRandomPost === "function") window.toRandomPost();
          break;

        case "cat":
          if (arg === "/etc/dasein" || arg === "dasein") {
            print([
              `<span class="cli-muted"># /etc/dasein — mounted read-only</span>`,
              `0x00000000  我们被抛入一个并非自己编写的操作系统。`,
              `0x00000010  能指在寄存器间流转，欲望在堆栈深处递归。`,
              `0x00000020  反汇编世界并非为了占有真理，而是为了看清幻想的边界。`,
              `0x00000030  EOF — 开心就好。`
            ].join("\n"));
          } else {
            print(`<span class="cli-muted">cat: ${escapeHtml(arg || "(empty)")}: Permission denied (try: cat /etc/dasein)</span>`);
          }
          break;

        case "clear": out.innerHTML = ""; break;
        case "exit": case "quit": case "q": closeCli(); break;
        default: print(`<span class="cli-muted">dasein-sh: command not found: ${escapeHtml(cmd)} (输入 help)</span>`);
      }
    }

    out.addEventListener("click", e => {
      const a = e.target.closest("a[data-cli-nav]");
      if (a) { e.preventDefault(); closeCli(); navigateTo(a.getAttribute("data-cli-nav")); }
    });

    input.addEventListener("keydown", e => {
      if (e.key === "Enter") { runCommand(input.value); input.value = ""; }
      else if (e.key === "ArrowUp") { e.preventDefault(); if (historyPtr > 0) input.value = cmdHistory[--historyPtr] || ""; }
      else if (e.key === "ArrowDown") { e.preventDefault(); input.value = historyPtr < cmdHistory.length - 1 ? (cmdHistory[++historyPtr] || "") : (historyPtr = cmdHistory.length, ""); }
      else if (e.key === "Escape") closeCli();
    });

    closeBtn.addEventListener("click", closeCli);
    backdrop.addEventListener("click", e => { if (e.target === backdrop) closeCli(); });
  }

  function openCli() {
    ensureCliDom();
    document.getElementById("dasein-cli-backdrop").classList.add("open");
    setTimeout(() => document.getElementById("dasein-cli-input")?.focus(), 60);
  }

  function closeCli() {
    document.getElementById("dasein-cli-backdrop")?.classList.remove("open");
  }

  // --------------------------------------------------------------------------
  // 9. Global Shortcuts, Visibility Easter Egg, Click Ripple, Console Banner
  // --------------------------------------------------------------------------
  document.addEventListener("keydown", e => {
    const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
    const inEditable = tag === "input" || tag === "textarea" || (e.target && e.target.isContentEditable);

    if (e.key === "Escape") {
      if (document.getElementById("dasein-cli-backdrop")?.classList.contains("open")) closeCli();
      return;
    }
    if (inEditable || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "/") { e.preventDefault(); openNativeSearch(); }
    else if (e.key === "`") {
      e.preventDefault();
      if (document.getElementById("dasein-cli-backdrop")?.classList.contains("open")) closeCli();
      else openCli();
    }
  });

  document.addEventListener("visibilitychange", () => {
    clearTimeout(titleRestoreTimer);
    if (document.hidden) {
      originalTitle = document.title;
      document.title = "// $ — SIGSTOP: 主体暂离象征界";
    } else {
      document.title = "// SIGCONT: 回到象征界";
      titleRestoreTimer = setTimeout(() => { document.title = originalTitle; }, 1500);
    }
  });

  document.addEventListener("click", e => {
    if (e.button !== 0 || e.target.closest("a, button, input, textarea, #dasein-cli, #local-search")) return;
    const ripple = document.createElement("span");
    ripple.className = "dasein-ripple";
    ripple.style.left = e.clientX + "px";
    ripple.style.top = e.clientY + "px";
    document.body.appendChild(ripple);
    setTimeout(() => ripple.remove(), 580);
  });

  console.log(
    "%c  IVORIPUION // 0xDASEIN  %c  CYBERSECURITY × PSYCHOANALYSIS × EXISTENTIALISM  ",
    "background:#ff3b5c;color:#050609;padding:4px 8px;font-weight:bold;border-radius:2px 0 0 2px;",
    "background:#0c0e14;color:#2ee6d6;padding:4px 8px;border-radius:0 2px 2px 0;"
  );

  // --------------------------------------------------------------------------
  // Bootstrap on Initial Load & PJAX Transitions
  // --------------------------------------------------------------------------
  function onPageReady() {
    document.body.style.overflow = "";
    document.body.style.width = "";
    originalTitle = document.title;
    ensureAtmosphere();
    initMagneticCursor();
    initSignifierField();
    ensureCliDom();
    mountHomepageHero();
    enhanceArchiveAndCards();
    updateProgress();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", onPageReady);
  else onPageReady();

  window.addEventListener("pjax:complete", onPageReady);
})();
