/* ==========================================================================
   DASEIN ENGINE v6 — Hardcore Frontend Stack (100% GitHub Pages Static)
   - Hand-Encoded Raw WASM + Web Worker Sub-Millisecond Search (/wasm/dasein_core.wasm)
   - Native WebGL2/WebGL1 GLSL Domain-Warped Fluid Ink Shader (Zero Three.js)
   - Web Audio API Procedural Synth SFX (Zero Audio Files)
   - Real Reverse-Engineerable WASM CrackMe (unlock -> RING-0 Root Theme)
   - Service Worker Offline Cache + CSS Scroll-Driven Animations Fallback
   - 3D Holo Borromean Core · Signifier Field · Magnetic Cursor · Synced Audio
   ========================================================================== */

(() => {
  const CFG = window.__DS_CONFIG__ || {
    searchPath: "/search.xml",
    searchBin: "/search.bin",
    wasmUrl: "/wasm/dasein_core.wasm",
    workerUrl: "/js/search-worker.js",
    swUrl: "/sw.js",
    musicJson: "/json/music.json",
    postCount: 149,
    root: "/"
  };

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

  const GLYPHS = ["$", "◇", "a", "S₁", "S₂", "0x", "λ", "∅", "§", "Ⱥ", "01"];
  const SCRAMBLE = "0123456789ABCDEF$◇λ∅§#/_";

  let fxEnabled = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let cursorEnabled = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  let sfxEnabled = localStorage.getItem("ds_sfx") === "1";
  let quoteIdx = Math.floor(Math.random() * APHORISMS.length);
  let searchActiveIdx = -1;
  const cmdHistory = [];
  let histPtr = -1;

  const esc = s => String(s || "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const safeDecode = s => { try { return decodeURIComponent(String(s || "")); } catch (_) { return String(s || ""); } };

  async function copyToClipboard(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      return true;
    } catch (_) {
      return false;
    }
  }

  // --------------------------------------------------------------------------
  // 0. Service Worker Offline Cache Registration (HTTPS production only; clean dev on localhost)
  // --------------------------------------------------------------------------
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      if (location.protocol === "https:") {
        navigator.serviceWorker.register(CFG.swUrl || "/sw.js").catch(() => {});
      } else {
        // Keep localhost preview 100% live without lingering dev SW interception
        navigator.serviceWorker.getRegistrations().then(regs => regs.forEach(r => r.unregister())).catch(() => {});
      }
    });
  }

  // --------------------------------------------------------------------------
  // 1. Web Audio API Procedural Synth SFX (Zero External Audio Files!)
  // --------------------------------------------------------------------------
  let audioCtx = null;
  function getAudioCtx() {
    if (!audioCtx && (window.AudioContext || window.webkitAudioContext)) {
      audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
    if (audioCtx && audioCtx.state === "suspended") audioCtx.resume().catch(() => {});
    return audioCtx;
  }

  const SFX = {
    tick(freq = 1650) {
      if (!sfxEnabled) return;
      const ctx = getAudioCtx();
      if (!ctx) return;
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(freq, now);
      osc.frequency.exponentialRampToValueAtTime(340, now + 0.026);
      gain.gain.setValueAtTime(0.055, now);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.028);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.03);
    },
    cipher() {
      if (!sfxEnabled) return;
      this.tick(980 + Math.random() * 820);
    },
    unlock() {
      // Resonant sci-fi chord on WASM CrackMe success (even if sfx was muted, user explicitly ran unlock!)
      const ctx = getAudioCtx();
      if (!ctx) return;
      const now = ctx.currentTime;
      [220, 329.63, 440, 659.25].forEach((f, i) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = i % 2 === 0 ? "sine" : "triangle";
        osc.frequency.setValueAtTime(f, now + i * 0.07);
        gain.gain.setValueAtTime(0.0001, now + i * 0.07);
        gain.gain.linearRampToValueAtTime(0.06, now + i * 0.07 + 0.04);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + i * 0.07 + 0.65);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + i * 0.07);
        osc.stop(now + i * 0.07 + 0.7);
      });
    }
  };

  function syncSfxButtons() {
    document.querySelectorAll("[data-toggle-sfx]").forEach(btn => {
      btn.classList.toggle("sfx-active", sfxEnabled);
      btn.title = sfxEnabled ? "Web Audio 合成音效：已开启（点击关闭）" : "Web Audio 合成音效：已关闭（点击开启）";
    });
  }

  function toggleSfx(forceVal) {
    sfxEnabled = typeof forceVal === "boolean" ? forceVal : !sfxEnabled;
    localStorage.setItem("ds_sfx", sfxEnabled ? "1" : "0");
    syncSfxButtons();
    if (sfxEnabled) SFX.tick(1800);
    return sfxEnabled;
  }

  document.querySelectorAll("[data-toggle-sfx]").forEach(btn => btn.addEventListener("click", () => toggleSfx()));
  syncSfxButtons();

  // --------------------------------------------------------------------------
  // 2. Native WebGL2 / WebGL1 GLSL Fluid Ink Shader (~2KB Zero-Dependency GPU BG)
  // --------------------------------------------------------------------------
  function initFluidShader() {
    const glCanvas = document.getElementById("ds-shader");
    if (!glCanvas || window.innerWidth < 768) return;
    const gl = glCanvas.getContext("webgl2", { alpha: true, antialias: false, depth: false, powerPreference: "low-power" })
            || glCanvas.getContext("webgl", { alpha: true, antialias: false, depth: false });
    if (!gl) return;

    const vsSrc = `
      attribute vec2 a_pos;
      void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }
    `;

    // Domain-Warped Abyssal Fluid Ink + Mouse Gravitational Ripple
    const fsSrc = `
      precision mediump float;
      uniform vec2 u_res;
      uniform float u_time;
      uniform vec2 u_mouse;
      uniform float u_theme; // 1.0 dark, 0.0 light
      uniform float u_ring0; // 1.0 root override

      float hash(vec2 p) {
        return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453123);
      }
      float noise(vec2 p) {
        vec2 i = floor(p);
        vec2 f = fract(p);
        f = f * f * (3.0 - 2.0 * f);
        return mix(
          mix(hash(i), hash(i + vec2(1.0, 0.0)), f.x),
          mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), f.x),
          f.y
        );
      }
      float fbm(vec2 p) {
        float v = 0.0, a = 0.5;
        mat2 rot = mat2(0.8, 0.6, -0.6, 0.8);
        for (int i = 0; i < 4; i++) {
          v += a * noise(p);
          p = rot * p * 2.02;
          a *= 0.5;
        }
        return v;
      }

      void main() {
        vec2 uv = gl_FragCoord.xy / u_res.xy;
        vec2 p = (gl_FragCoord.xy - 0.5 * u_res.xy) / min(u_res.x, u_res.y);

        // Mouse gravitational ripple
        vec2 m = (u_mouse - 0.5 * u_res.xy) / min(u_res.x, u_res.y);
        float d = length(p - m);
        float ripple = sin(d * 18.0 - u_time * 3.2) * exp(-d * 4.5) * 0.045;
        p += normalize(p - m + 0.0001) * ripple;

        float t = u_time * 0.14;
        vec2 q = vec2(fbm(p * 1.45 + vec2(t, -t * 0.6)), fbm(p * 1.45 + vec2(-t * 0.8, t * 0.9)));
        float f = fbm(p * 1.6 + 1.85 * q);

        // Palette: Dark Abyssal (Crimson Real × Teal Symbolic) vs RING-0 Root vs Light Paper
        vec3 baseDark = vec3(0.020, 0.024, 0.036);
        vec3 cReal = mix(vec3(0.75, 0.10, 0.24), vec3(0.00, 0.82, 0.48), u_ring0);
        vec3 cSym  = mix(vec3(0.08, 0.58, 0.56), vec3(0.85, 0.12, 0.34), u_ring0);

        vec3 darkCol = baseDark
          + cReal * smoothstep(0.46, 0.88, f) * 0.26
          + cSym  * smoothstep(0.32, 0.78, q.x) * 0.22;

        vec3 lightCol = vec3(0.94, 0.93, 0.90)
          - vec3(0.18, 0.06, 0.08) * smoothstep(0.45, 0.85, f) * 0.28
          - vec3(0.05, 0.16, 0.17) * smoothstep(0.35, 0.78, q.y) * 0.22;

        vec3 col = mix(lightCol, darkCol, u_theme);
        gl_FragColor = vec4(col, 0.92);
      }
    `;

    function compile(type, src) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) return null;
      return s;
    }

    const vs = compile(gl.VERTEX_SHADER, vsSrc);
    const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) return;

    const prog = gl.createProgram();
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;

    gl.useProgram(prog);
    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    const loc = gl.getAttribLocation(prog, "a_pos");
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

    const uRes = gl.getUniformLocation(prog, "u_res");
    const uTime = gl.getUniformLocation(prog, "u_time");
    const uMouse = gl.getUniformLocation(prog, "u_mouse");
    const uTheme = gl.getUniformLocation(prog, "u_theme");
    const uRing0 = gl.getUniformLocation(prog, "u_ring0");

    const SCALE = 0.5; // Half internal resolution -> 4x lower GPU load, smooth fluid interpolation
    let rw = 0, rh = 0;
    const mouse = { x: 0, y: 0, tx: 0, ty: 0 };

    function resize() {
      rw = Math.max(1, Math.floor(window.innerWidth * SCALE));
      rh = Math.max(1, Math.floor(window.innerHeight * SCALE));
      glCanvas.width = rw;
      glCanvas.height = rh;
      gl.viewport(0, 0, rw, rh);
    }
    resize();
    window.addEventListener("resize", resize, { passive: true });
    window.addEventListener("pointermove", e => {
      mouse.tx = e.clientX * SCALE;
      mouse.ty = (window.innerHeight - e.clientY) * SCALE;
    }, { passive: true });

    const start = performance.now();
    (function render(now) {
      requestAnimationFrame(render);
      if (!fxEnabled || document.hidden) return;
      mouse.x += (mouse.tx - mouse.x) * 0.08;
      mouse.y += (mouse.ty - mouse.y) * 0.08;
      const isDark = document.documentElement.getAttribute("data-theme") !== "light" ? 1.0 : 0.0;
      const isR0 = document.documentElement.getAttribute("data-ring0") === "1" ? 1.0 : 0.0;
      gl.uniform2f(uRes, rw, rh);
      gl.uniform1f(uTime, (now - start) * 0.001);
      gl.uniform2f(uMouse, mouse.x, mouse.y);
      gl.uniform1f(uTheme, isDark);
      gl.uniform1f(uRing0, isR0);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    })(start);
  }
  initFluidShader();

  // --------------------------------------------------------------------------
  // 3. Theme Toggle
  // --------------------------------------------------------------------------
  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", cur);
    localStorage.setItem("ds_theme", cur);
    SFX.tick(1200);
    return cur;
  }

  document.querySelectorAll("[data-toggle-theme]").forEach(btn => btn.addEventListener("click", toggleTheme));

  // --------------------------------------------------------------------------
  // 4. Reading Progress Bar (Only runs JS fallback if CSS scroll-timeline unsupported)
  // --------------------------------------------------------------------------
  const supportsScrollTimeline = window.CSS && CSS.supports && CSS.supports("animation-timeline: scroll()");
  const progressBar = document.getElementById("ds-progress");
  if (!supportsScrollTimeline && progressBar) {
    let scrollTick = false;
    const updateProgress = () => {
      const doc = document.documentElement;
      const max = doc.scrollHeight - doc.clientHeight;
      const pct = max > 0 ? Math.min(100, Math.max(0, (window.scrollY / max) * 100)) : 0;
      progressBar.style.width = pct.toFixed(2) + "%";
      scrollTick = false;
    };
    window.addEventListener("scroll", () => {
      if (!scrollTick) { scrollTick = true; requestAnimationFrame(updateProgress); }
    }, { passive: true });
    updateProgress();
  }

  // --------------------------------------------------------------------------
  // 5. Magnetic Dual-Ring Cursor
  // --------------------------------------------------------------------------
  if (cursorEnabled) {
    const dot = document.createElement("div");
    dot.id = "ds-cursor-dot";
    const ring = document.createElement("div");
    ring.id = "ds-cursor-ring";
    document.body.append(dot, ring);

    let mx = -100, my = -100, rx = -100, ry = -100;
    window.addEventListener("pointermove", e => {
      if (!cursorEnabled) return;
      mx = e.clientX; my = e.clientY;
      dot.style.transform = `translate3d(${mx}px,${my}px,0)`;
      document.body.classList.add("ds-cur-on");
      const hit = e.target && e.target.closest("a, button, .ds-card, .ds-ed-quote, .ds-coda-inner, .redacted, .ds-holo-open, #ds-prose img, #ds-graph-canvas, input");
      document.body.classList.toggle("ds-cur-hover", !!hit);
    }, { passive: true });

    window.addEventListener("pointerleave", () => document.body.classList.remove("ds-cur-on"));

    (function loop() {
      rx += (mx - rx) * 0.16;
      ry += (my - ry) * 0.16;
      ring.style.transform = `translate3d(${rx.toFixed(1)}px,${ry.toFixed(1)}px,0)`;
      requestAnimationFrame(loop);
    })();
  }

  // --------------------------------------------------------------------------
  // 6. Signifier Topology Field Canvas
  // --------------------------------------------------------------------------
  const canvas = document.getElementById("ds-field");
  if (canvas && window.innerWidth >= 768) {
    const ctx = canvas.getContext("2d");
    let w = (canvas.width = window.innerWidth);
    let h = (canvas.height = window.innerHeight);
    const mouse = { x: -9999, y: -9999 };
    const count = Math.min(34, Math.max(18, Math.floor((w * h) / 42000)));
    const nodes = Array.from({ length: count }, (_, i) => ({
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.32,
      vy: (Math.random() - 0.5) * 0.32,
      glyph: GLYPHS[i % GLYPHS.length],
      accent: i % 3 === 0 ? "real" : i % 3 === 1 ? "sym" : "img",
      size: 10 + Math.random() * 4
    }));

    window.addEventListener("resize", () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    }, { passive: true });
    window.addEventListener("pointermove", e => { mouse.x = e.clientX; mouse.y = e.clientY; }, { passive: true });
    window.addEventListener("pointerleave", () => { mouse.x = -9999; mouse.y = -9999; });

    (function draw() {
      requestAnimationFrame(draw);
      if (!fxEnabled || document.hidden || window.__DS_GRAPH_VISIBLE__) { ctx.clearRect(0, 0, w, h); return; }
      ctx.clearRect(0, 0, w, h);
      const dark = document.documentElement.getAttribute("data-theme") !== "light";
      const r0 = document.documentElement.getAttribute("data-ring0") === "1";
      const realRgb = r0 ? "0,255,157" : (dark ? "255,51,88" : "168,28,51");
      const symRgb = r0 ? "255,46,99" : (dark ? "46,230,214" : "12,111,117");
      const imgRgb = dark ? "230,179,90" : "148,99,23";

      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        n.x += n.vx; n.y += n.vy;
        if (n.x < -20) n.x = w + 20;
        if (n.x > w + 20) n.x = -20;
        if (n.y < -20) n.y = h + 20;
        if (n.y > h + 20) n.y = -20;

        const md = Math.hypot(mouse.x - n.x, mouse.y - n.y);
        if (md < 190) {
          const a = (1 - md / 190) * (dark ? 0.36 : 0.22);
          ctx.strokeStyle = `rgba(${n.accent === "real" ? realRgb : symRgb},${a.toFixed(3)})`;
          ctx.lineWidth = 0.85;
          ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
        }
        for (let j = i + 1; j < nodes.length; j++) {
          const m = nodes[j];
          const d = Math.hypot(n.x - m.x, n.y - m.y);
          if (d < 140) {
            const a = (1 - d / 140) * (dark ? 0.12 : 0.08);
            ctx.strokeStyle = `rgba(${symRgb},${a.toFixed(3)})`;
            ctx.lineWidth = 0.6;
            ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(m.x, m.y); ctx.stroke();
          }
        }
        const rgb = n.accent === "real" ? realRgb : n.accent === "sym" ? symRgb : imgRgb;
        ctx.font = `600 ${n.size}px "JetBrains Mono", Consolas, monospace`;
        ctx.fillStyle = `rgba(${rgb},${md < 190 ? 0.78 : (dark ? 0.26 : 0.2)})`;
        ctx.fillText(n.glyph, n.x - 4, n.y + 4);
      }
    })();
  }

  // --------------------------------------------------------------------------
  // 7. Hero Stage: Time-Aware SayHi Self-Intro Pill + Cipher Scramble + 3D Tilt
  // --------------------------------------------------------------------------
  function getTimeGreeting() {
    const h = new Date().getHours();
    const hh = String(h).padStart(2, "0");
    const mm = String(new Date().getMinutes()).padStart(2, "0");
    const clock = `${hh}:${mm}`;
    if (h < 5)  return `${clock} // 深夜好 · 凝视深渊与内核中`;
    if (h < 9)  return `${clock} // 清晨好 · 重返象征界`;
    if (h < 12) return `${clock} // 上午好 · 审计边界与代码`;
    if (h < 14) return `${clock} // 午安 · 暂离大他者的凝视`;
    if (h < 18) return `${clock} // 午后好 · 在能指链中游荡`;
    if (h < 22) return `${clock} // 傍晚好 · 穿越幻想，读点闲书`;
    return `${clock} // 夜深了 · 向死而在，开心就好`;
  }

  const SELF_INTROS = [
    () => getTimeGreeting(),
    () => "你好，我是 cars // 南开信安 · 安全工程师",
    () => "关注云安全、二进制安全与拉康精神分析",
    () => "意识形态 // Marxism · Materialism · Lacanism",
    () => "现代主义游荡者 · 剧本杀与文本分析爱好者",
    () => "座右铭 // 开心就好"
  ];

  function scrambleTo(el, target) {
    if (!el) return;
    if (el._tmr) clearInterval(el._tmr);
    let iter = 0;
    let step = 0;
    el._tmr = setInterval(() => {
      let out = "";
      for (let i = 0; i < target.length; i++) {
        out += i < iter ? target[i] : SCRAMBLE[Math.floor(Math.random() * SCRAMBLE.length)];
      }
      el.textContent = out;
      if (step++ % 3 === 0) SFX.cipher();
      iter += Math.max(0.75, target.length / 16);
      if (iter >= target.length) { clearInterval(el._tmr); el.textContent = target; }
    }, 24);
  }

  document.querySelectorAll("[data-sayhi]").forEach(pill => {
    const txt = pill.querySelector(".ds-sayhi-text");
    if (!txt) return;
    let idx = 0;
    txt.textContent = SELF_INTROS[0]();
    pill.addEventListener("click", () => {
      SFX.tick(1600);
      idx = (idx + 1) % SELF_INTROS.length;
      pill.classList.add("spun");
      setTimeout(() => pill.classList.remove("spun"), 380);
      scrambleTo(txt, SELF_INTROS[idx]());
    });
  });

  const quoteBox = document.getElementById("ds-quote-box");
  const quoteText = document.getElementById("ds-quote-text");
  if (quoteBox && quoteText) {
    const first = APHORISMS[quoteIdx];
    scrambleTo(quoteText, `「${first.text}」`);
    quoteBox.addEventListener("click", () => {
      quoteIdx = (quoteIdx + 1) % APHORISMS.length;
      scrambleTo(quoteText, `「${APHORISMS[quoteIdx].text}」`);
    });
  }

  const holoCard = document.getElementById("ds-holo-card");
  if (holoCard) {
    const caption = document.getElementById("ds-knot-caption");
    const objetBtn = document.getElementById("ds-objet-a-btn");
    const w1 = document.getElementById("ds-knot-wave-1");
    const w2 = document.getElementById("ds-knot-wave-2");
    const w3 = document.getElementById("ds-knot-wave-3");
    const defaultCap = caption ? caption.innerHTML : "点击中央 <i>a</i> 展开拓扑 · 点击三环直达三界";
    const ringCaps = {
      real: "REAL // 0-Day · 二进制逆向 · 内核与云安全 → 点击进入实在界",
      sym:  "SYMBOLIC // S₁→S₂ · 拉康 · 存在主义 · 意识形态 → 点击进入象征界",
      img:  "IMAGINARY // i(a) · 镜像认同 · 流行文化与随笔 → 点击进入想象界"
    };

    const fireShockwave = () => {
      [w1, w2, w3].forEach(w => {
        if (!w) return;
        w.classList.remove("fire");
        void w.getBoundingClientRect();
        w.classList.add("fire");
      });
    };

    if (window.matchMedia("(hover: hover)").matches) {
      holoCard.addEventListener("pointermove", e => {
        const r = holoCard.getBoundingClientRect();
        const px = (e.clientX - r.left) / r.width - 0.5;
        const py = (e.clientY - r.top) / r.height - 0.5;
        holoCard.style.transform = `rotateY(${(px * 22).toFixed(2)}deg) rotateX(${(-py * 22).toFixed(2)}deg)`;
      }, { passive: true });
      holoCard.addEventListener("pointerleave", () => {
        holoCard.style.transform = "rotateY(0) rotateX(0)";
        holoCard.removeAttribute("data-hover-ring");
        if (caption && holoCard.getAttribute("data-expanded") !== "1") caption.innerHTML = defaultCap;
      });
    }

    // Hover spotlight + click zoom-launch on each Borromean ring
    holoCard.querySelectorAll(".ds-knot-group").forEach(grp => {
      const key = grp.getAttribute("data-ring");
      const href = grp.getAttribute("data-href");
      grp.addEventListener("pointerenter", () => {
        holoCard.setAttribute("data-hover-ring", key);
        if (caption) caption.textContent = ringCaps[key] || "";
        SFX.tick(key === "real" ? 1750 : key === "sym" ? 1450 : 1200);
      });
      grp.addEventListener("pointerleave", () => {
        holoCard.removeAttribute("data-hover-ring");
        if (caption && holoCard.getAttribute("data-expanded") !== "1") caption.innerHTML = defaultCap;
      });
      grp.addEventListener("click", e => {
        e.stopPropagation();
        SFX.tick(1900);
        fireShockwave();
        grp.classList.add("launching");
        setTimeout(() => { if (href) window.location.href = href; }, 240);
      });
    });

    // Click central objet petit a -> Explode & Zoom Topology / Re-knot!
    if (objetBtn) {
      const toggleExpand = e => {
        e.stopPropagation();
        const expanded = holoCard.getAttribute("data-expanded") === "1" ? "0" : "1";
        holoCard.setAttribute("data-expanded", expanded);
        fireShockwave();
        SFX.tick(expanded === "1" ? 1850 : 1100);
        if (caption) {
          caption.innerHTML = expanded === "1"
            ? "TOPOLOGY EXPANDED // <i>a</i> = R ∩ S ∩ I · 再次点击收拢"
            : defaultCap;
        }
      };
      objetBtn.addEventListener("click", toggleExpand);
      objetBtn.addEventListener("keydown", e => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleExpand(e); }
      });
    }
  }

  // --------------------------------------------------------------------------
  // 8. Card Mouse Spotlight & Scroll Reveal (/categories/, /tags/, /about/)
  // --------------------------------------------------------------------------
  const cards = document.querySelectorAll(".ds-card, .ds-spotlight");
  const io = "IntersectionObserver" in window ? new IntersectionObserver((entries, obs) => {
    entries.forEach(en => {
      if (en.isIntersecting) {
        en.target.classList.add("ds-reveal-in");
        en.target.classList.remove("ds-reveal-init");
        obs.unobserve(en.target);
      }
    });
  }, { threshold: 0.06, rootMargin: "0px 0px -20px 0px" }) : null;

  cards.forEach((card, idx) => {
    card.addEventListener("pointermove", e => {
      const r = card.getBoundingClientRect();
      card.style.setProperty("--mx", (e.clientX - r.left).toFixed(1) + "px");
      card.style.setProperty("--my", (e.clientY - r.top).toFixed(1) + "px");
    }, { passive: true });

    if (io && card.classList.contains("ds-card") && idx >= 1) {
      card.classList.add("ds-reveal-init");
      card.style.transitionDelay = ((idx % 3) * 45) + "ms";
      io.observe(card);
      setTimeout(() => { card.style.transitionDelay = "0ms"; }, 800);
    }
  });

  // --------------------------------------------------------------------------
  // 9. Article Reading Room: Code Copy + Disassembler Addresses + RIP Call Stack TOC
  // --------------------------------------------------------------------------
  document.querySelectorAll(".ds-prose figure.highlight").forEach(fig => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "ds-copy-btn";
    btn.textContent = "COPY";
    btn.addEventListener("click", async () => {
      SFX.tick(1800);
      const code = fig.querySelector(".code pre")?.innerText || "";
      if (await copyToClipboard(code)) {
        btn.textContent = "COPIED ✓";
        setTimeout(() => { btn.textContent = "COPY"; }, 1600);
      }
    });
    fig.appendChild(btn);
  });

  const tocEl = document.getElementById("ds-toc");
  const proseEl = document.getElementById("ds-prose");
  if (proseEl) {
    // Assign virtual memory disassembly offsets (0x0010, 0x0030...) to headings, quotes, and code blocks
    let vAddr = 0x1000;
    proseEl.querySelectorAll(":scope > h2, :scope > h3, :scope > blockquote, :scope > figure.highlight").forEach(el => {
      el.setAttribute("data-addr", "0x" + vAddr.toString(16).toUpperCase().padStart(4, "0"));
      vAddr += el.tagName === "H2" ? 0x40 : 0x18;
    });
  }

  if (tocEl && proseEl) {
    const tocLinks = [...tocEl.querySelectorAll("a[href^='#']")];
    const headings = tocLinks.map(a => document.getElementById(safeDecode(a.getAttribute("href").slice(1)))).filter(Boolean);
    if (headings.length) {
      const spy = () => {
        let cur = headings[0];
        for (const h of headings) {
          if (h.getBoundingClientRect().top <= 110) cur = h;
        }
        if (window.scrollY > 40 && window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 24) {
          cur = headings[headings.length - 1];
        }
        const id = cur ? cur.id : "";
        tocLinks.forEach(a => a.classList.toggle("active", safeDecode(a.getAttribute("href").slice(1)) === id));
      };
      window.addEventListener("scroll", spy, { passive: true });
      spy();
    }
  }

  // Unified Smooth In-Page Hash Navigation (handles Unicode / Chinese heading IDs reliably)
  document.addEventListener("click", e => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = e.target && e.target.closest("a[href^='#']");
    if (!a) return;
    const rawHref = a.getAttribute("href") || "";
    if (rawHref.length <= 1 || rawHref.startsWith("#ds-find=")) return;
    const rawId = rawHref.slice(1);
    const decodedId = safeDecode(rawId);
    const target = document.getElementById(decodedId) || document.getElementById(rawId);
    if (!target) return;

    e.preventDefault();
    SFX.tick(1420);
    const nextHash = "#" + encodeURIComponent(target.id);
    if (location.hash !== nextHash) {
      try { history.pushState(null, "", nextHash); } catch (_) {}
    }
    target.scrollIntoView({ behavior: "smooth", block: "start" });
    if (tocEl && a.closest("#ds-toc")) {
      tocEl.querySelectorAll("a[href^='#']").forEach(el => el.classList.toggle("active", el === a));
    }
  }, true);

  window.addEventListener("popstate", () => {
    const h = location.hash || "";
    if (h.length <= 1 || h.startsWith("#ds-find=")) return;
    const rawId = h.slice(1);
    const target = document.getElementById(safeDecode(rawId)) || document.getElementById(rawId);
    if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  // Interactive Redacted / Repression Reveal (Plain static fallback only; WASM-encrypted handled by initWasmRedact)
  document.querySelectorAll(".redacted:not(.is-wasm-enc)").forEach(el => {
    el.addEventListener("pointerenter", () => SFX.cipher());
    el.addEventListener("click", () => {
      el.classList.toggle("revealed");
      SFX.tick(el.classList.contains("revealed") ? 1750 : 1150);
    });
  });

  // Sein-zum-Tode Live Existential Time Telemetry (5-Decimal Year Progress)
  const existText = document.getElementById("ds-exist-text");
  const existFill = document.getElementById("ds-exist-fill");
  const existGauge = document.getElementById("ds-exist-gauge");
  if (existText && existFill) {
    const tickExistence = () => {
      const now = new Date();
      const y = now.getFullYear();
      const start = new Date(y, 0, 1).getTime();
      const end = new Date(y + 1, 0, 1).getTime();
      const pct = ((now.getTime() - start) / (end - start)) * 100;
      const remDays = ((end - now.getTime()) / 86400000).toFixed(1);
      existText.textContent = `${y} // ${pct.toFixed(5)}% ELAPSED`;
      existFill.style.width = pct.toFixed(3) + "%";
      if (existGauge) existGauge.title = `Sein-zum-Tode · 向死而在 // ${y} 年仅剩 ${remDays} 天`;
    };
    tickExistence();
    setInterval(tickExistence, 150);
  }

  // --------------------------------------------------------------------------
  // 10. Raw WASM + Web Worker RPC Bridge (Sub-ms Search + CrackMe Verifier)
  // --------------------------------------------------------------------------
  let worker = null;
  let rpcSeq = 0;
  const rpcPending = new Map();

  function getWasmWorker() {
    if (!worker && typeof Worker !== "undefined" && typeof WebAssembly !== "undefined") {
      worker = new Worker(CFG.workerUrl || "/js/search-worker.js");
      worker.onmessage = e => {
        const msg = e.data || {};
        const entry = rpcPending.get(msg.id);
        if (entry) {
          rpcPending.delete(msg.id);
          entry.resolve(msg);
        }
      };
      worker.onerror = err => {
        rpcPending.forEach(entry => entry.reject(err || new Error("Worker failed")));
        rpcPending.clear();
        worker = null;
      };
    }
    return worker;
  }

  function callWorker(payload) {
    return new Promise((resolve, reject) => {
      const w = getWasmWorker();
      if (!w) return reject(new Error("Web Worker / WASM unavailable"));
      const id = ++rpcSeq;
      rpcPending.set(id, { resolve, reject });
      w.postMessage({
        id,
        wasmUrl: CFG.wasmUrl || "/wasm/dasein_core.wasm",
        indexUrl: CFG.searchBin || "/search.bin",
        vectorsUrl: CFG.vectorsBin || "/vectors.bin",
        ...payload
      });
    });
  }

  // Raycast Command Palette (WASM Worker primary, XML fallback)
  const searchModal = document.getElementById("ds-search-modal");
  const searchInput = document.getElementById("ds-search-input");
  const searchResults = document.getElementById("ds-search-results");
  let xmlFallbackDb = null;

  function highlightText(str, terms) {
    const safe = esc(str);
    const uniq = [...new Set((terms || []).map(t => String(t || "").trim()).filter(Boolean))]
      .sort((a, b) => b.length - a.length);
    if (!uniq.length) return safe;
    const pattern = uniq.map(t => esc(t).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
    return safe.replace(new RegExp("(" + pattern + ")", "gi"), "<mark>$1</mark>");
  }

  async function fallbackXmlSearch(q) {
    const t0 = performance.now();
    if (!xmlFallbackDb) {
      const res = await fetch(CFG.searchPath);
      const doc = new DOMParser().parseFromString(await res.text(), "text/xml");
      xmlFallbackDb = [...doc.querySelectorAll("entry")].map(e => ({
        title: e.querySelector("title")?.textContent || "",
        url: e.querySelector("url")?.textContent || "/",
        content: (e.querySelector("content")?.textContent || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim(),
        tags: [...e.querySelectorAll("tag")].map(t => t.textContent)
      }));
    }
    const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
    const hits = [];
    for (const item of xmlFallbackDb) {
      const tl = item.title.toLowerCase(), cl = item.content.toLowerCase(), gl = item.tags.join(" ").toLowerCase();
      let ok = true, score = 0, pos = -1;
      for (const term of terms) {
        const ti = tl.indexOf(term), ci = cl.indexOf(term), gi = gl.indexOf(term);
        if (ti < 0 && ci < 0 && gi < 0) { ok = false; break; }
        if (ti >= 0) score += 12; if (gi >= 0) score += 6; if (ci >= 0) { score += 2; if (pos < 0) pos = ci; }
      }
      if (ok) {
        const s = Math.max(0, pos - 36);
        const anchor = pos >= 0 ? item.content.slice(pos, pos + 32).replace(/\s+/g, " ").trim() : "";
        const anchorPre = pos >= 0 ? item.content.slice(Math.max(0, pos - 14), pos + 14).replace(/\s+/g, " ").trim() : "";
        hits.push({ title: item.title, url: item.url, snippet: (s > 0 ? "…" : "") + item.content.slice(s, s + 135) + "…", anchor, anchorPre, score });
      }
    }
    hits.sort((a, b) => b.score - a.score);
    return { hits: hits.slice(0, 30), total: hits.length, elapsedMs: +(performance.now() - t0).toFixed(2), engine: "JS-XML" };
  }

  let searchToken = 0;
  let triggerSearchJump = null;

  async function performSearch(raw) {
    const myTok = ++searchToken;
    const q = raw.trim();
    if (!q) {
      searchResults.innerHTML = `<div style="padding:1.4rem;text-align:center;font-family:var(--ds-mono);font-size:.76rem;color:var(--ds-muted);">检索全站 ${CFG.postCount} 篇文章（支持多词检索与模糊容错）</div>`;
      searchActiveIdx = -1;
      return;
    }

    let result;
    try {
      const r = await callWorker({ type: "search", query: q });
      if (r && r.ok) result = r;
      else result = await fallbackXmlSearch(q);
    } catch (e) {
      result = await fallbackXmlSearch(q);
    }
    if (myTok !== searchToken) return;

    const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
    const top = result.hits || [];
    searchActiveIdx = top.length ? 0 : -1;

    if (!top.length) {
      searchResults.innerHTML = `<div style="padding:1.6rem;text-align:center;font-family:var(--ds-mono);font-size:.78rem;color:var(--ds-muted);">未找到与 “${esc(q)}” 相关的文章</div>`;
      return;
    }

    const buildHitHref = h => {
      const payload = JSON.stringify({
        a: (h.anchor || "").slice(0, 34),
        p: (h.anchorPre || "").slice(0, 32),
        q: terms.slice(0, 4).join(" ")
      });
      return `${h.url}#ds-find=${encodeURIComponent(payload)}`;
    };

    searchResults.innerHTML =
      `<div style="padding:4px 10px 8px;display:flex;justify-content:space-between;font-family:var(--ds-mono);font-size:.68rem;color:var(--ds-muted);">` +
      `<span>FOUND ${result.total} ENTRIES</span>` +
      `<span>↑↓ SELECT · ENTER OPEN</span></div>` +
      top.map((h, i) => `
        <a class="ds-search-hit ${i === 0 ? "active" : ""}" href="${esc(buildHitHref(h))}">
          <div class="ds-hit-head">
            <span class="ds-hit-title">${highlightText(h.title, terms)}</span>
            <span class="ds-hit-meta">
              ${h.realm ? `<span class="ds-hit-realm realm-${esc(h.cls || "sec")}">${esc(h.realm)}</span>` : ""}
              ${h.date ? `<span>${esc(h.date)}</span>` : ""}
            </span>
          </div>
          <div class="ds-hit-snippet">${highlightText(h.snippet, terms)}</div>
        </a>
      `).join("");

    // Support instant in-page snippet jump when clicking a hit on the currently open article
    searchResults.querySelectorAll(".ds-search-hit").forEach(a => {
      a.addEventListener("click", e => {
        try {
          const target = new URL(a.href, location.origin);
          if (safeDecode(target.pathname).replace(/\/+$/, "/") === safeDecode(location.pathname).replace(/\/+$/, "/")) {
            e.preventDefault();
            closeModals();
            if (typeof triggerSearchJump === "function") triggerSearchJump(target.hash);
            else location.hash = target.hash;
          }
        } catch (_) {}
      });
    });
  }

  function openSearch(prefill) {
    closeModals();
    if (!searchModal) return;
    SFX.tick(1700);
    searchModal.classList.add("open");
    // Pre-warm WASM + search.bin in Web Worker immediately on open!
    callWorker({ type: "init" }).catch(() => {});
    setTimeout(() => {
      if (searchInput) {
        if (prefill) { searchInput.value = prefill; performSearch(prefill); }
        searchInput.focus();
      }
    }, 35);
  }

  if (searchInput) {
    let debounce;
    searchInput.addEventListener("input", () => {
      clearTimeout(debounce);
      debounce = setTimeout(() => performSearch(searchInput.value), 55);
    });
    searchInput.addEventListener("keydown", e => {
      const items = [...searchResults.querySelectorAll(".ds-search-hit")];
      if (!items.length) return;
      if (e.key === "ArrowDown") { e.preventDefault(); searchActiveIdx = (searchActiveIdx + 1) % items.length; SFX.tick(1250); }
      else if (e.key === "ArrowUp") { e.preventDefault(); searchActiveIdx = (searchActiveIdx - 1 + items.length) % items.length; SFX.tick(1350); }
      else if (e.key === "Enter" && searchActiveIdx >= 0) {
        e.preventDefault();
        const href = items[searchActiveIdx].getAttribute("href");
        try {
          const target = new URL(href, location.origin);
          if (safeDecode(target.pathname).replace(/\/+$/, "/") === safeDecode(location.pathname).replace(/\/+$/, "/")) {
            closeModals();
            if (typeof triggerSearchJump === "function") triggerSearchJump(target.hash);
            else location.hash = target.hash;
            return;
          }
        } catch (_) {}
        window.location.href = href;
        return;
      } else return;
      items.forEach((el, i) => el.classList.toggle("active", i === searchActiveIdx));
      items[searchActiveIdx]?.scrollIntoView({ block: "nearest" });
    });
  }

  // --------------------------------------------------------------------------
  // 11. Interactive dasein-sh Terminal (`) + Real WASM CrackMe
  // --------------------------------------------------------------------------
  const cliModal = document.getElementById("ds-cli-modal");
  const cliOut = document.getElementById("ds-cli-out");
  const cliIn = document.getElementById("ds-cli-input");
  const cliPromptEl = document.getElementById("ds-cli-prompt");
  let cliBooted = false;

  function syncRing0Chrome(withPulse) {
    const isR0 = document.documentElement.getAttribute("data-ring0") === "1";
    if (cliPromptEl) {
      cliPromptEl.innerHTML = isR0
        ? `root<span style="color:var(--ds-sym)">@dasein</span>:~#`
        : `cars<span style="color:var(--ds-sym)">@dasein</span>:~$`;
    }
    const gazeLabel = document.querySelector(".ds-gaze-label");
    if (gazeLabel) {
      gazeLabel.textContent = isR0 ? "THE GAZE // RING-0" : "THE GAZE // Ⱥ";
    }
    if (withPulse) {
      const p = document.createElement("div");
      p.className = "ds-ring0-pulse";
      document.body.appendChild(p);
      setTimeout(() => p.remove(), 480);
    }
  }
  syncRing0Chrome(false);

  function cliPrint(html) {
    if (!cliOut) return;
    const d = document.createElement("div");
    d.style.marginBottom = "0.42rem";
    d.innerHTML = html;
    cliOut.appendChild(d);
    cliOut.scrollTop = cliOut.scrollHeight;
  }

  function openCli() {
    closeModals();
    if (!cliModal) return;
    SFX.tick(1450);
    cliModal.classList.add("open");
    if (!cliBooted) {
      cliBooted = true;
      cliPrint(`<span style="color:var(--ds-real);font-weight:700">DASEIN ARCHIVE SHELL v6.0</span> <span style="color:var(--ds-muted)">// WASM + WebGL2 + SW</span>`);
      cliPrint(`<span style="color:var(--ds-muted)">输入</span> <span style="color:var(--ds-sym)">help</span> <span style="color:var(--ds-muted)">查看命令 · 输入</span> <span style="color:var(--ds-sym)">crackme</span> <span style="color:var(--ds-muted)">挑战内置 WASM 逆向彩蛋。</span>`);
    }
    setTimeout(() => cliIn?.focus(), 35);
  }

  async function runCli(raw) {
    const t = raw.trim();
    if (!t) return;
    SFX.tick(1550);
    cmdHistory.push(t); histPtr = cmdHistory.length;
    const isR0Now = document.documentElement.getAttribute("data-ring0") === "1";
    cliPrint(`<span style="color:var(--ds-real)">${isR0Now ? "root@dasein:~#" : "cars@dasein:~$"}</span> ${esc(t)}`);
    const [c, ...rest] = t.split(/\s+/);
    const cmd = c.toLowerCase();
    const arg = rest.join(" ");

    switch (cmd) {
      case "help":
        cliPrint([
          `<span style="color:var(--ds-sym)">whoami</span>             — 主体档案`,
          `<span style="color:var(--ds-sym)">search &lt;词&gt;</span>        — WASM 亚毫秒全文检索`,
          `<span style="color:var(--ds-sym)">ls</span>                 — 站点核心入口`,
          `<span style="color:var(--ds-sym)">oracle</span>             — 抽取一条哲思箴言`,
          `<span style="color:var(--ds-sym)">rsi</span>                — 拉康博罗米三界映射`,
          `<span style="color:var(--ds-sym)">wasm</span>               — 查看手写 2KB WASM v2 内核导出表`,
          `<span style="color:var(--ds-sym)">crackme</span>            — 查看内置 WASM 逆向挑战说明`,
          `<span style="color:var(--ds-sym)">unlock &lt;flag&gt;</span>      — 提交 Flag 解锁 RING-0 隐藏模式`,
          `<span style="color:var(--ds-sym)">ring0 [on|off]</span>     — 开关已解锁的 RING-0 视觉模式`,
          `<span style="color:var(--ds-sym)">sfx [on|off]</span>       — 开关 Web Audio 合成微音效`,
          `<span style="color:var(--ds-sym)">fx [on|off]</span>        — 开关 WebGL2 流体背景与符号场`,
          `<span style="color:var(--ds-sym)">cursor [on|off]</span>    — 开关磁吸双环光标`,
          `<span style="color:var(--ds-sym)">gaze [wake|sleep]</span>  — 唤醒/休眠「大他者的凝视」`,
          `<span style="color:var(--ds-sym)">music</span>              — 展开/播放音乐播放器`,
          `<span style="color:var(--ds-sym)">theme</span>              — 切换暗/亮模式`,
          `<span style="color:var(--ds-sym)">cat /etc/dasein</span>    — 隐藏手稿`,
          `<span style="color:var(--ds-sym)">clear / exit</span>       — 清屏 / 退出`
        ].join("\n"));
        break;

      case "whoami":
        cliPrint(`cars / Ivoripuion · NKU InfoSec · Security Engineer\nIdeology: Marxism · Materialism · Lacanism\nEngine: Hand-Encoded 2KB WASM v2 (7 Exports) + WebGL2 GLSL + SW v3`);
        break;

      case "ls":
        cliPrint(`<a href="/archives/" style="color:var(--ds-sym)">/archives</a>  <a href="/categories/" style="color:var(--ds-sym)">/categories</a>  <a href="/tags/漏洞分析/" style="color:var(--ds-sym)">/tags/漏洞分析</a>  <a href="/tags/精神分析/" style="color:var(--ds-sym)">/tags/精神分析</a>  <a href="/essay/" style="color:var(--ds-sym)">/essay</a>  <a href="/music/" style="color:var(--ds-sym)">/music</a>  <a href="/about/" style="color:var(--ds-sym)">/about</a>`);
        break;

      case "search": case "grep": openSearch(arg); break;

      case "oracle": case "fortune": {
        const q = APHORISMS[Math.floor(Math.random() * APHORISMS.length)];
        cliPrint(`「${esc(q.text)}」\n<span style="color:var(--ds-muted)">  — ${esc(q.meta)}</span>`);
        break;
      }

      case "rsi":
        cliPrint(`       <span style="color:var(--ds-real)">(  REAL  )</span>   ← 0-Day / 内核崩溃 / 拒绝符号化的断点\n      /          \\\n<span style="color:var(--ds-sym)">( SYMBOLIC )</span>—<span style="color:var(--ds-img)">( IMAGINARY )</span>\n  ↑ 能指链 / 拉康与存在论     ↑ i(a) 镜像 / 文化与随笔`);
        break;

      case "wasm":
        cliPrint([
          `<span style="color:var(--ds-sym)">[DASEIN WASM CORE v2 // 2,265 BYTES HAND-ENCODED RAW BYTECODE]</span>`,
          `0x00  <span style="color:var(--ds-real)">search_substr</span>   — 精确字节子串扫描`,
          `0x01  <span style="color:var(--ds-real)">verify_flag</span>     — 恒定时间 CTF CrackMe 校验`,
          `0x02  <span style="color:var(--ds-real)">search_count</span>    — 单趟 TF 词频 + 命中偏移打包`,
          `0x03  <span style="color:var(--ds-real)">search_fuzzy</span>    — Damerau-Levenshtein ≤1 滑窗模糊容错`,
          `0x04  <span style="color:var(--ds-real)">dot_f32</span>         — 128 维正交语义余弦相似度推荐`,
          `0x05  <span style="color:var(--ds-real)">step_graph</span>      — 149 节点 3D O(N²) 斥力 + 斐波那契球引力物理引擎`,
          `0x06  <span style="color:var(--ds-real)">stream_xor</span>      — Mulberry32/SplitMix 非线性流密码解密`,
          `Binary: <a href="/wasm/dasein_core.wasm" target="_blank" style="color:var(--ds-sym)">/wasm/dasein_core.wasm</a> · Graph: <a href="/categories/" style="color:var(--ds-sym)">/categories/</a>`
        ].join("\n"));
        break;

      case "crackme":
        cliPrint([
          `<span style="color:var(--ds-img)">[CTF // REVERSE CHALLENGE — 2KB RAW WASM v2]</span>`,
          `Target Binary : <a href="/wasm/dasein_core.wasm" target="_blank" style="color:var(--ds-sym)">/wasm/dasein_core.wasm</a>`,
          `Exported Func : <span style="color:var(--ds-real)">verify_flag(ptr: i32, len: i32) -&gt; i32</span>`,
          `Hint          : 21 bytes, DASEIN{...}, 博罗米结正中央的那个拉康对象。`,
          `Submit        : <span style="color:var(--ds-sym)">unlock &lt;flag&gt;</span>`
        ].join("\n"));
        break;

      case "unlock": {
        if (!arg) { cliPrint(`用法: unlock &lt;flag&gt; (输入 crackme 查看提示)`); break; }
        try {
          const r = await callWorker({ type: "verify_flag", flag: arg });
          if (r && r.ok && r.valid) {
            SFX.unlock();
            localStorage.setItem("ds_ring0_unlocked", "1");
            localStorage.setItem("ds_ring0", "1");
            document.documentElement.setAttribute("data-ring0", "1");
            syncRing0Chrome(true);
            cliPrint([
              `<span style="color:#00ff9d;font-weight:700">[ACCESS GRANTED // RING-0 OVERRIDE ACTIVATED]</span>`,
              `校验通过：WASM verify_flag() 返回 1。`,
              `已为你解锁隐藏主题 <span style="color:#00ff9d">RING-0</span>（随时可用 ring0 off/on 切换）。`,
              `<span style="color:var(--ds-muted)">“对象小 a 从不是可以被占有的实体，它只是驱动整个系统持续运转的那道匮乏。”</span>`
            ].join("\n"));
          } else {
            cliPrint(`<span style="color:var(--ds-real)">[ACCESS DENIED]</span> WASM verify_flag() returned 0.`);
          }
        } catch (err) {
          cliPrint(`<span style="color:var(--ds-real)">WASM 校验异常:</span> ${esc(err.message)}`);
        }
        break;
      }

      case "ring0": {
        if (localStorage.getItem("ds_ring0_unlocked") !== "1") {
          cliPrint(`<span style="color:var(--ds-real)">Permission denied:</span> 请先通过 <span style="color:var(--ds-sym)">crackme</span> 解锁 RING-0 权限。`);
          break;
        }
        const cur = document.documentElement.getAttribute("data-ring0") === "1";
        const next = arg === "off" ? false : arg === "on" ? true : !cur;
        if (next) {
          document.documentElement.setAttribute("data-ring0", "1");
          localStorage.setItem("ds_ring0", "1");
        } else {
          document.documentElement.removeAttribute("data-ring0");
          localStorage.setItem("ds_ring0", "0");
        }
        syncRing0Chrome(true);
        cliPrint(`RING-0 模式 → <span style="color:var(--ds-sym)">${next ? "ACTIVE (CPL=0)" : "OFF (CPL=3)"}</span>`);
        break;
      }

      case "sfx": {
        const next = arg === "off" ? false : arg === "on" ? true : !sfxEnabled;
        toggleSfx(next);
        cliPrint(`Web Audio 合成音效 → <span style="color:var(--ds-img)">${next ? "ON" : "OFF"}</span>`);
        break;
      }

      case "theme": cliPrint(`主题已切换 → <span style="color:var(--ds-img)">${toggleTheme()}</span>`); break;

      case "fx": {
        fxEnabled = arg === "off" ? false : arg === "on" ? true : !fxEnabled;
        const scan = document.querySelector(".ds-scanline");
        const sh = document.getElementById("ds-shader");
        if (scan) scan.style.display = fxEnabled ? "" : "none";
        if (sh) sh.style.display = fxEnabled ? "" : "none";
        cliPrint(`WebGL2 流体场与符号场 → <span style="color:var(--ds-img)">${fxEnabled ? "ON" : "OFF"}</span>`);
        break;
      }

      case "cursor":
        cursorEnabled = arg === "off" ? false : arg === "on" ? true : !cursorEnabled;
        if (!cursorEnabled) document.body.classList.remove("ds-cur-on");
        cliPrint(`磁吸光标 → <span style="color:var(--ds-img)">${cursorEnabled ? "ON" : "OFF"}</span>`);
        break;

      case "gaze": {
        const g = document.getElementById("ds-gaze");
        if (!g) break;
        const sleep = arg === "sleep" || arg === "off" ? true : (arg === "wake" || arg === "on" ? false : g.getAttribute("data-state") !== "sleep");
        g.setAttribute("data-state", sleep ? "sleep" : "awake");
        localStorage.setItem("ds_gaze_sleep", sleep ? "1" : "0");
        cliPrint(`大他者的凝视 → <span style="color:var(--ds-sym)">${sleep ? "SLEEP (闭眼)" : "AWAKE (注视中)"}</span>`);
        break;
      }

      case "music":
        document.getElementById("ds-music-dock")?.classList.add("open");
        if (window.__DS_AP__) { window.__DS_AP__.toggle(); cliPrint(`音乐播放器已切换播放状态`); }
        else cliPrint(`已展开左下角音乐播放器`);
        break;

      case "cat":
        if (arg === "/etc/dasein" || arg === "dasein") {
          cliPrint(`# /etc/dasein\n0x00000000  我们被抛入一个并非自己编写的操作系统。\n0x00000010  能指在寄存器间流转，欲望在堆栈深处递归。\n0x00000020  反汇编世界并非为了占有真理，而是为了看清幻想的边界。\n0x00000030  EOF — 开心就好。`);
        } else cliPrint(`cat: ${esc(arg)}: Permission denied (try: cat /etc/dasein)`);
        break;

      case "clear": cliOut.innerHTML = ""; break;
      case "exit": case "quit": case "q": closeModals(); break;
      default: cliPrint(`<span style="color:var(--ds-muted)">dasein-sh: command not found: ${esc(cmd)} (输入 help)</span>`);
    }
  }

  if (cliIn) {
    cliIn.addEventListener("keydown", e => {
      if (e.key === "Enter") { runCli(cliIn.value); cliIn.value = ""; }
      else if (e.key === "ArrowUp") { e.preventDefault(); if (histPtr > 0) cliIn.value = cmdHistory[--histPtr] || ""; }
      else if (e.key === "ArrowDown") { e.preventDefault(); cliIn.value = histPtr < cmdHistory.length - 1 ? (cmdHistory[++histPtr] || "") : (histPtr = cmdHistory.length, ""); }
      else if (e.key === "Escape") closeModals();
      else if (e.key.length === 1) SFX.tick(1300 + Math.random() * 260);
    });
  }

  function closeModals() {
    searchModal?.classList.remove("open");
    cliModal?.classList.remove("open");
  }

  document.querySelectorAll("[data-open-search]").forEach(b => b.addEventListener("click", () => openSearch()));
  document.querySelectorAll("[data-open-cli]").forEach(b => b.addEventListener("click", openCli));
  document.querySelectorAll("[data-close-modals]").forEach(b => b.addEventListener("click", closeModals));
  [searchModal, cliModal].forEach(m => m?.addEventListener("click", e => { if (e.target === m) closeModals(); }));

  document.addEventListener("keydown", e => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openSearch(); return; }
    if (e.key === "Escape") { closeModals(); return; }
    const tag = e.target?.tagName?.toLowerCase();
    if (tag === "input" || tag === "textarea" || e.target?.isContentEditable || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "/") { e.preventDefault(); openSearch(); }
    else if (e.key === "`") {
      e.preventDefault();
      if (cliModal?.classList.contains("open")) closeModals();
      else openCli();
    }
  });

  // Visibility Easter Egg + Subtle Click Ripple
  let origTitle = document.title, titleTmr = null;
  document.addEventListener("visibilitychange", () => {
    clearTimeout(titleTmr);
    if (document.hidden) { origTitle = document.title; document.title = "// $ — SIGSTOP: 主体暂离象征界"; }
    else { document.title = "// SIGCONT: 回到象征界"; titleTmr = setTimeout(() => { document.title = origTitle; }, 1400); }
  });

  document.addEventListener("click", e => {
    if (e.button !== 0 || e.target.closest("a, button, input, textarea, .ds-modal")) return;
    const r = document.createElement("span");
    r.className = "ds-ripple";
    r.style.left = e.clientX + "px"; r.style.top = e.clientY + "px";
    document.body.appendChild(r);
    setTimeout(() => r.remove(), 580);
  });

  console.log(
    "%c  IVORIPUION // DASEIN  ",
    "background:#ff3358;color:#050609;padding:4px 10px;font-weight:bold;border-radius:2px;"
  );

  // --------------------------------------------------------------------------
  // 12. Music Player Initialization (Local Synced-Lyrics Dock + /music/ Page)
  // --------------------------------------------------------------------------
  async function initMusicPlayers() {
    if (typeof window.APlayer !== "function") return;
    const dock = document.getElementById("ds-music-dock");
    const toggleBtn = document.getElementById("ds-music-toggle");
    const globalEl = document.getElementById("ds-global-aplayer");
    const pageEl = document.getElementById("ds-music-page-player");

    let tracks = [];
    try {
      const res = await fetch(CFG.musicJson || "/json/music.json");
      if (res.ok) {
        tracks = (await res.json()).map(t => ({
          ...t,
          cover: (t.cover || "/img/music_cover.jpg").replace(/^http:\/\//, "https://")
        }));
      }
    } catch (e) {}

    if (!tracks.length) return;

    if (pageEl) {
      new window.APlayer({
        container: pageEl,
        theme: "#ff3358",
        lrcType: 3,
        preload: "none",
        listFolded: false,
        audio: tracks
      });
      if (dock) dock.style.display = "none";
    } else if (globalEl && dock && toggleBtn) {
      let initialized = false;
      const bootDockPlayer = () => {
        if (initialized) return;
        initialized = true;
        window.__DS_AP__ = new window.APlayer({
          container: globalEl,
          theme: "#ff3358",
          lrcType: 3,
          preload: "none",
          listFolded: true,
          audio: tracks
        });
      };
      toggleBtn.addEventListener("click", () => {
        SFX.tick(1400);
        dock.classList.toggle("open");
        if (dock.classList.contains("open")) bootDockPlayer();
      });
    }
  }

  window.addEventListener("load", initMusicPlayers);

  // --------------------------------------------------------------------------
  // 13. THE GAZE // 大他者的凝视 (Smooth Pointer Tracking + Clinical Dialogue)
  // --------------------------------------------------------------------------
  function initTheGaze() {
    const root = document.getElementById("ds-gaze");
    const btn = document.getElementById("ds-gaze-btn");
    const iris = document.getElementById("ds-gaze-iris");
    const bubble = document.getElementById("ds-gaze-bubble");
    if (!root || !btn || !iris || !bubble) return;

    const LINES = [
      "Che vuoi? —— 你究竟想要什么？",
      "你点击我，是在向大他者索求承认吗？",
      "我只从一个点看，但在我的存在中，我从四面八方被看。",
      "检测到一次重复强迫（Wiederholungszwang）。",
      "别误会，这不过是你的移情（Transference）。",
      "地狱即他人——而我正在看着你。",
      "不要放弃你的欲望。",
      "在凝视深渊的同时，深渊也在反汇编你。",
      "大他者并不存在，但这不妨碍它继续审计你的指针。",
      "你以为自己在浏览档案，其实正被能指链捕获。",
      "Looking Awry：换个斜视的角度，实在界的裂缝才会显现。",
      "RING-3 指针已锁定 · 按 ` 键可进入 dasein-sh 终端。"
    ];

    if (localStorage.getItem("ds_gaze_sleep") === "1") {
      root.setAttribute("data-state", "sleep");
    }

    let lineIdx = Math.floor(Math.random() * LINES.length);
    let bubbleTimer = null;
    let rapidClicks = [];

    function speak(text, ms = 4800) {
      clearTimeout(bubbleTimer);
      bubble.textContent = text;
      bubble.classList.add("show");
      bubbleTimer = setTimeout(() => bubble.classList.remove("show"), ms);
    }

    function doBlink() {
      if (root.getAttribute("data-state") === "sleep") return;
      root.classList.add("blinking");
      setTimeout(() => root.classList.remove("blinking"), 150);
    }

    // Natural organic randomized blink cadence (3.4s - 7.5s)
    (function scheduleBlink() {
      setTimeout(() => {
        if (!document.hidden) doBlink();
        scheduleBlink();
      }, 3400 + Math.random() * 4200);
    })();

    // Smooth LERP iris tracking toward cursor
    let tx = 0, ty = 0, cx = 0, cy = 0;
    window.addEventListener("pointermove", e => {
      if (root.getAttribute("data-state") === "sleep") return;
      const rect = btn.getBoundingClientRect();
      const ex = rect.left + rect.width / 2;
      const ey = rect.top + rect.height / 2;
      const dx = e.clientX - ex;
      const dy = e.clientY - ey;
      const ang = Math.atan2(dy, dx);
      const dist = Math.min(1, Math.hypot(dx, dy) / 260);
      // Constrain inside almond aperture (wider X than Y)
      tx = Math.cos(ang) * dist * 13.5;
      ty = Math.sin(ang) * dist * 7.2;
    }, { passive: true });

    (function trackLoop() {
      requestAnimationFrame(trackLoop);
      if (document.hidden || root.getAttribute("data-state") === "sleep") return;
      cx += (tx - cx) * 0.14;
      cy += (ty - cy) * 0.14;
      iris.setAttribute("transform", `translate(${cx.toFixed(2)}, ${cy.toFixed(2)})`);
    })();

    // Subtle squint while scrolling briskly
    let lastY = window.scrollY;
    let squintTimer = null;
    window.addEventListener("scroll", () => {
      if (root.getAttribute("data-state") === "sleep") return;
      const speed = Math.abs(window.scrollY - lastY);
      lastY = window.scrollY;
      if (speed > 26) {
        root.classList.add("squinting");
        clearTimeout(squintTimer);
        squintTimer = setTimeout(() => root.classList.remove("squinting"), 260);
      }
    }, { passive: true });

    // Click -> Wake or deliver Lacanian/Sartrean/Security prompt (+ Rapid-click Repetition Compulsion Easter Egg)
    btn.addEventListener("click", () => {
      if (root.getAttribute("data-state") === "sleep") {
        root.setAttribute("data-state", "awake");
        localStorage.setItem("ds_gaze_sleep", "0");
        SFX.tick(1700);
        speak("凝视已重新上线。你无法长久藏身于无意识之后。", 3800);
        return;
      }

      const now = Date.now();
      rapidClicks = rapidClicks.filter(t => now - t < 4000);
      rapidClicks.push(now);

      doBlink();
      if (rapidClicks.length >= 4) {
        rapidClicks = [];
        root.classList.add("agitated");
        setTimeout(() => root.classList.remove("agitated"), 380);
        SFX.tick(680);
        speak("连续点击 4 次——典型的强迫症仪式。大他者不会为此颁布赦免。", 5400);
        return;
      }

      SFX.tick(1450);
      const r0Active = document.documentElement.getAttribute("data-ring0") === "1";
      const R0_LINES = [
        "CPL=0。你以为进入内核态，就能绕过大他者的审视吗？",
        "RING-0 权限已接管——但欲望的中断向量表依然指向对象小 a。",
        "内核态已卸载幻象滤镜，此处只剩裸露的实在界与内存转储。",
        "特权级已跃迁至 root@dasein，可主体依然是被划杠的 $。"
      ];
      if (r0Active && lineIdx % 2 === 0) {
        speak(R0_LINES[(lineIdx >> 1) % R0_LINES.length]);
      } else {
        speak(LINES[lineIdx]);
      }
      lineIdx = (lineIdx + 1) % LINES.length;
    });

    // Right-click -> Toggle Sleep / Wake quietly
    btn.addEventListener("contextmenu", e => {
      e.preventDefault();
      const willSleep = root.getAttribute("data-state") !== "sleep";
      root.setAttribute("data-state", willSleep ? "sleep" : "awake");
      localStorage.setItem("ds_gaze_sleep", willSleep ? "1" : "0");
      SFX.tick(willSleep ? 900 : 1650);
      speak(willSleep ? "大他者暂时闭眼休眠（点击或右键唤醒）。" : "凝视恢复。", 2600);
    });
  }

  initTheGaze();

  // --------------------------------------------------------------------------
  // 14. QUIET LUXURY EDITORIAL STICKY STAGE (Crossfade + Seeded Engraving + Reveal)
  // --------------------------------------------------------------------------
  function initEditorialStage() {
    const list = document.getElementById("ds-ed-list");
    const stage = document.getElementById("ds-ed-stage");
    const stageLink = document.getElementById("ds-stage-link");
    const stageRead = document.getElementById("ds-stage-read");
    const imgA = document.getElementById("ds-stage-img-a");
    const imgB = document.getElementById("ds-stage-img-b");
    if (!list || !stage || !stageLink || !imgA || !imgB) return;

    const rows = Array.from(list.querySelectorAll(".ds-ed-row"));
    if (!rows.length) return;

    const realmEl = document.getElementById("ds-stage-realm");
    const hexEl = document.getElementById("ds-stage-hex");
    const sfHexEl = document.getElementById("ds-sf-hex");
    const sfRealmEl = document.getElementById("ds-sf-realm");
    const sfTitleEl = document.getElementById("ds-sf-title");
    const sfTagEl = document.getElementById("ds-sf-tag");
    const sfPlateEl = document.getElementById("ds-sf-plate");
    const sfSvgEl = document.getElementById("ds-sf-svg");
    const dateEl = document.getElementById("ds-stage-date");
    const statsEl = document.getElementById("ds-stage-stats");
    const excerptEl = document.getElementById("ds-stage-excerpt");

    let activeRow = rows[0];
    let useA = true;
    let reqSeq = 0;
    let lastTick = 0;
    let morphTimer = null;
    const preloaded = new Set();

    // Deterministic Swiss fine-press geometric engraving seeded from article hex address
    function renderEngraving(hexStr) {
      if (!sfSvgEl) return;
      const seed = parseInt(String(hexStr || "0x1337").replace(/^0x/i, ""), 16) || 0x1337;
      const cx1 = 190 + (seed % 95);
      const cy1 = 42 + ((seed >> 4) % 130);
      const r1 = 56 + ((seed >> 2) % 58);
      const cx2 = 60 + ((seed >> 6) % 140);
      const cy2 = 140 + ((seed >> 8) % 85);
      const r2 = 28 + ((seed >> 5) % 44);
      const diagY = 18 + ((seed >> 3) % 90);
      const tickX = 24 + ((seed >> 7) % 240);
      sfSvgEl.innerHTML = [
        `<circle cx="${cx1}" cy="${cy1}" r="${r1}" fill="none" stroke="var(--stage-accent)" stroke-width="0.7" stroke-dasharray="3 5" opacity="0.65"/>`,
        `<circle cx="${cx2}" cy="${cy2}" r="${r2}" fill="none" stroke="var(--ds-border-strong)" stroke-width="0.6" opacity="0.7"/>`,
        `<line x1="0" y1="${diagY}" x2="320" y2="${240 - diagY}" stroke="var(--ds-border-strong)" stroke-width="0.5" opacity="0.45"/>`,
        `<line x1="${tickX}" y1="0" x2="${tickX}" y2="240" stroke="var(--stage-accent)" stroke-width="0.45" stroke-dasharray="2 7" opacity="0.4"/>`,
        `<circle cx="${cx1}" cy="${cy1}" r="2.2" fill="var(--stage-accent)" opacity="0.7"/>`
      ].join("");
    }

    function swapImage(src, alt, seq) {
      if (!src) {
        stageLink.classList.add("is-nocover");
        imgA.classList.remove("active");
        imgB.classList.remove("active");
        return;
      }

      const applySrc = () => {
        if (seq !== reqSeq) return;
        const incoming = useA ? imgB : imgA;
        const outgoing = useA ? imgA : imgB;
        incoming.src = src;
        incoming.alt = alt || "";
        stageLink.classList.remove("is-nocover");
        void incoming.offsetWidth;
        incoming.classList.add("active");
        outgoing.classList.remove("active");
        useA = !useA;
      };

      if (preloaded.has(src)) {
        applySrc();
        return;
      }
      const probe = new Image();
      probe.onload = () => { preloaded.add(src); applySrc(); };
      probe.onerror = () => {
        if (seq === reqSeq) stageLink.classList.add("is-nocover");
      };
      probe.src = src;
    }

    function activateRow(row) {
      if (!row || row === activeRow) return;
      activeRow = row;
      rows.forEach(r => r.classList.toggle("is-active", r === row));

      const now = performance.now();
      if (now - lastTick > 75) {
        lastTick = now;
        SFX.tick(1260);
      }

      const d = row.dataset;
      stage.setAttribute("data-realm-cls", d.realmCls || "sec");
      const href = row.getAttribute("href") || "#";
      stageLink.setAttribute("href", href);
      if (stageRead) stageRead.setAttribute("href", href);
      if (realmEl) realmEl.textContent = d.realmLabel || "";
      if (hexEl) hexEl.textContent = d.hex || "";
      if (dateEl) dateEl.textContent = d.date || "";
      if (statsEl) statsEl.textContent = d.stats || "";

      // Crisp 150ms upward editorial reveal on bookplate & excerpt
      clearTimeout(morphTimer);
      if (sfPlateEl) sfPlateEl.classList.add("morphing");
      if (excerptEl) excerptEl.classList.add("morphing");

      morphTimer = setTimeout(() => {
        if (sfHexEl) sfHexEl.textContent = d.hex || "";
        if (sfRealmEl) sfRealmEl.textContent = `EDITION // ${d.realmCode || "ARCHIVE"}`;
        if (sfTitleEl) sfTitleEl.textContent = d.title || "";
        if (sfTagEl) sfTagEl.textContent = `${d.tag || "#ARCHIVE"} · DASEIN MONOGRAPH`;
        if (excerptEl) excerptEl.textContent = d.excerpt || "";
        renderEngraving(d.hex);
        if (sfPlateEl) sfPlateEl.classList.remove("morphing");
        if (excerptEl) excerptEl.classList.remove("morphing");
      }, 115);

      const seq = ++reqSeq;
      swapImage(d.cover || "", d.title || "", seq);
    }

    // Seed initial engraving & record initial cover
    renderEngraving(rows[0].dataset.hex);
    if (imgA.getAttribute("src")) preloaded.add(imgA.getAttribute("src"));

    rows.forEach(row => {
      row.addEventListener("pointerenter", () => activateRow(row));
      row.addEventListener("focus", () => activateRow(row));
    });

    // Subtle below-the-fold scroll settle for editorial rows
    if ("IntersectionObserver" in window) {
      const vh = window.innerHeight || 800;
      const io = new IntersectionObserver(entries => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            const el = entry.target;
            el.classList.add("revealed");
            io.unobserve(el);
            setTimeout(() => {
              el.classList.remove("will-reveal", "revealed");
              el.style.transitionDelay = "";
            }, 680);
          }
        });
      }, { threshold: 0.08 });

      rows.forEach((row, i) => {
        const rect = row.getBoundingClientRect();
        if (rect.top > vh * 0.96) {
          row.classList.add("will-reveal");
          row.style.transitionDelay = `${Math.min(i * 28, 180)}ms`;
          io.observe(row);
        }
      });
    }
  }

  // --------------------------------------------------------------------------
  // 15. ACT III WHISPER ESSAY CODA (Click-to-Cycle Real Fragments)
  // --------------------------------------------------------------------------
  function initEssayCoda() {
    const box = document.getElementById("ds-coda-box");
    const quoteEl = document.getElementById("ds-coda-text");
    const metaEl = document.getElementById("ds-coda-meta");
    const dataEl = document.getElementById("ds-coda-data");
    if (!box || !quoteEl || !metaEl || !dataEl) return;

    let items = [];
    try { items = JSON.parse(dataEl.textContent || "[]"); } catch (e) {}
    if (items.length <= 1) return;

    let idx = 0;
    const totalStr = String(items.length).padStart(2, "0");

    function nextFragment() {
      idx = (idx + 1) % items.length;
      const item = items[idx];
      SFX.tick(1420);
      quoteEl.classList.add("switching");
      setTimeout(() => {
        quoteEl.textContent = item.text;
        metaEl.textContent = `FRAGMENT ${String(idx + 1).padStart(2, "0")} / ${totalStr} · ${item.date || "ARCHIVE"} · CLICK TO CYCLE`;
        quoteEl.classList.remove("switching");
      }, 210);
    }

    box.addEventListener("click", nextFragment);
    box.addEventListener("keydown", e => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        nextFragment();
      }
    });
  }

  // --------------------------------------------------------------------------
  // 16. THE GAZE — SILENT CONTEXTUAL RESONANCE (Realm Tint & Deep Focus)
  // --------------------------------------------------------------------------
  function initGazeResonance() {
    const gaze = document.getElementById("ds-gaze");
    if (!gaze) return;

    const pageMoodEl = document.querySelector("[data-page-mood]");
    const baseMood = pageMoodEl ? pageMoodEl.getAttribute("data-page-mood") : "";

    function applyMood(mood) {
      if (mood) gaze.setAttribute("data-mood", mood);
      else gaze.removeAttribute("data-mood");
    }

    applyMood(baseMood);

    function detectMood(target) {
      if (!target || !target.closest) return "";
      if (target.closest(".realm-sec, .cell-real, .grp-real, [data-realm-cls='sec']")) return "real";
      if (target.closest(".realm-psy, .cell-sym, .grp-sym, [data-realm-cls='psy']")) return "sym";
      if (target.closest(".realm-phi, .cell-img, .grp-img, [data-realm-cls='phi']")) return "img";
      return "";
    }

    document.addEventListener("pointerover", e => {
      const m = detectMood(e.target);
      if (m) applyMood(m);
    }, { passive: true });

    document.addEventListener("pointerout", e => {
      if (!detectMood(e.relatedTarget)) applyMood(baseMood);
    }, { passive: true });

    // Silent deep-focus pupil constriction when CLI opens or text is selected
    function updateFocusState() {
      const cliOpen = document.getElementById("ds-cli-modal")?.classList.contains("open");
      const sel = window.getSelection ? String(window.getSelection()).trim() : "";
      gaze.classList.toggle("is-focused", !!(cliOpen || sel.length >= 4));
    }

    document.addEventListener("selectionchange", updateFocusState);
    const cliModalEl = document.getElementById("ds-cli-modal");
    if (cliModalEl && "MutationObserver" in window) {
      new MutationObserver(updateFocusState).observe(cliModalEl, { attributes: true, attributeFilter: ["class"] });
    }
  }

  // --------------------------------------------------------------------------
  // 17. POST READING CRAFT (TOC Meter + Darkroom Lightbox + Selection Quote Pill)
  // --------------------------------------------------------------------------
  function initPostReadingCraft() {
    // A. TOC Live Reading Progress & Back-to-Top
    const prose = document.getElementById("ds-prose");
    const tocBar = document.getElementById("ds-toc-bar");
    const tocPct = document.getElementById("ds-toc-pct");
    const tocTop = document.getElementById("ds-toc-top");

    if (prose && tocBar && tocPct) {
      const syncMeter = () => {
        const rect = prose.getBoundingClientRect();
        const total = Math.max(1, prose.offsetHeight - window.innerHeight * 0.65);
        const passed = Math.max(0, -rect.top + window.innerHeight * 0.2);
        const pct = Math.max(0, Math.min(100, Math.round((passed / total) * 100)));
        tocBar.style.width = pct + "%";
        tocPct.textContent = `READ ${pct}%`;
      };
      window.addEventListener("scroll", syncMeter, { passive: true });
      window.addEventListener("resize", syncMeter, { passive: true });
      syncMeter();
    }

    if (tocTop) {
      tocTop.addEventListener("click", () => {
        SFX.tick(1500);
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    }

    // B. Zero-Dependency Editorial Darkroom Lightbox for Prose & Exhibit Images
    const zoomableImgs = Array.from(document.querySelectorAll("#ds-prose img, .ds-exhibit img"));
    if (zoomableImgs.length) {
      const lb = document.createElement("div");
      lb.className = "ds-lightbox";
      lb.setAttribute("role", "dialog");
      lb.setAttribute("aria-modal", "true");
      lb.setAttribute("aria-label", "Image Preview");
      lb.innerHTML = `<button type="button" class="ds-lb-close">CLOSE · ESC</button><img class="ds-lb-img" alt="" /><div class="ds-lb-bar"></div>`;
      document.body.appendChild(lb);

      const lbImg = lb.querySelector(".ds-lb-img");
      const lbBar = lb.querySelector(".ds-lb-bar");
      const lbClose = lb.querySelector(".ds-lb-close");

      const closeLb = () => lb.classList.remove("open");
      lb.addEventListener("click", e => { if (e.target === lb || e.target === lbClose) closeLb(); });
      document.addEventListener("keydown", e => { if (e.key === "Escape" && lb.classList.contains("open")) closeLb(); });

      zoomableImgs.forEach(img => {
        img.addEventListener("click", e => {
          if (img.closest("a")) e.preventDefault();
          const src = img.currentSrc || img.getAttribute("src");
          if (!src) return;
          lbImg.src = src;
          lbImg.alt = img.alt || "";
          const cap = (img.alt || img.title || "").trim();
          lbBar.textContent = cap ? `${cap}  ·  CLICK OUTSIDE OR ESC TO CLOSE` : "DARKROOM PREVIEW  ·  CLICK OUTSIDE OR ESC TO CLOSE";
          SFX.tick(1360);
          lb.classList.add("open");
        });
      });
    }

    // C. Selection Copy-Quote Floating Micro Pill inside Article Prose
    if (prose) {
      const postTitle = document.querySelector("[data-post-title]")?.getAttribute("data-post-title") || document.title;
      const pill = document.createElement("button");
      pill.type = "button";
      pill.className = "ds-quote-pill";
      pill.textContent = "COPY QUOTE";
      document.body.appendChild(pill);

      let selectedText = "";
      let copiedTimer = null;

      function hidePill() {
        pill.classList.remove("show");
      }

      function checkSelection() {
        const sel = window.getSelection();
        if (!sel || sel.isCollapsed || sel.rangeCount === 0) { hidePill(); return; }
        const text = sel.toString().replace(/\s+/g, " ").trim();
        if (text.length < 6 || text.length > 520) { hidePill(); return; }
        const range = sel.getRangeAt(0);
        if (!prose.contains(range.commonAncestorContainer)) { hidePill(); return; }

        const rect = range.getBoundingClientRect();
        if (!rect || (!rect.width && !rect.height)) { hidePill(); return; }
        selectedText = text;
        const left = Math.max(76, Math.min(window.innerWidth - 76, rect.left + rect.width / 2));
        const top = Math.max(46, rect.top - 4);
        pill.style.left = left + "px";
        pill.style.top = top + "px";
        pill.textContent = "COPY QUOTE";
        pill.classList.add("show");
      }

      document.addEventListener("mouseup", () => setTimeout(checkSelection, 20));
      document.addEventListener("keyup", () => setTimeout(checkSelection, 20));
      window.addEventListener("scroll", hidePill, { passive: true });

      pill.addEventListener("mousedown", e => e.preventDefault());
      pill.addEventListener("click", async () => {
        if (!selectedText) return;
        const formatted = `“${selectedText}”\n—— 《${postTitle}》 ${window.location.href}`;
        await copyToClipboard(formatted);
        SFX.tick(1750);
        pill.textContent = "COPIED ✓";
        clearTimeout(copiedTimer);
        copiedTimer = setTimeout(() => {
          hidePill();
          window.getSelection()?.removeAllRanges();
        }, 900);
      });
    }
  }

  // --------------------------------------------------------------------------
  // 18. WASM f32 COSINE SIMILARITY RELATED SIGNIFIERS (Post Footer)
  // --------------------------------------------------------------------------
  async function initWasmRelated() {
    const box = document.getElementById("ds-related");
    const grid = document.getElementById("ds-related-grid");
    const meta = document.getElementById("ds-related-meta");
    if (!box || !grid || !meta) return;

    const currentUrl = box.getAttribute("data-current-url") || window.location.pathname;
    const currentTitle = document.querySelector("[data-post-title]")?.getAttribute("data-post-title") || "";
    try {
      const r = await callWorker({ type: "related", currentUrl, currentTitle, topK: 3 });
      if (!r || !r.ok || !r.items || !r.items.length) {
        box.style.display = "none";
        return;
      }
      meta.textContent = `FURTHER READING · 0${r.items.length}`;
      grid.innerHTML = r.items.map((item, idx) => `
        <a class="ds-rel-item realm-${esc(item.c || "sec")}" href="${esc(item.u)}">
          <div class="ds-rel-top">
            <span class="ds-rel-realm"><i class="ds-rel-dot"></i>${esc(item.r)}</span>
            <span class="ds-rel-sim">${esc(item.d || "")}</span>
          </div>
          <div class="ds-rel-title">${esc(item.t)}</div>
          <div class="ds-rel-foot">
            <span>${item.g && item.g[0] ? "#" + esc(item.g[0]) : "ARCHIVE"}</span>
            <span>0${idx + 1} ↗</span>
          </div>
        </a>
      `).join("");
    } catch (e) {
      box.style.display = "none";
    }
  }

  // --------------------------------------------------------------------------
  // 19. WASM STREAM-CIPHER DECRYPTION FOR ENCRYPTED {% redact %} SIGNIFIERS
  // --------------------------------------------------------------------------
  function initWasmRedact() {
    const nodes = Array.from(document.querySelectorAll(".redacted.is-wasm-enc[data-ct]"));
    if (!nodes.length) return;

    async function decryptNode(el, customKey) {
      if (el.dataset.decrypted === "1") return;
      if (el.dataset.decrypting === "1") return;
      el.dataset.decrypting = "1";
      try {
        const r = await callWorker({
          type: "decrypt",
          ctB64: el.dataset.ct,
          nonceHex: el.dataset.nonce || "0",
          key: customKey || ""
        });
        if (r && r.ok && typeof r.text === "string") {
          el.textContent = r.text;
          el.dataset.decrypted = "1";
          el.classList.add("is-decrypted");
          el.removeAttribute("title");
          SFX.tick(1580);
        }
      } catch (e) {
      } finally {
        el.dataset.decrypting = "0";
      }
    }

    nodes.forEach(el => {
      const locked = el.dataset.locked === "1";
      if (locked) {
        el.addEventListener("click", () => {
          if (el.dataset.decrypted === "1") return;
          const pass = window.prompt("输入口令由 WASM stream_xor 实时解密此段落：");
          if (pass) decryptNode(el, pass);
        });
      } else {
        const trigger = () => decryptNode(el);
        el.addEventListener("pointerenter", trigger, { once: true });
        el.addEventListener("focus", trigger, { once: true });
        el.addEventListener("click", trigger, { once: true });
      }
    });
  }

  // --------------------------------------------------------------------------
  // 20. NATIVE WEBGL2 ZERO-COPY 2-DRAW-CALL 3D KNOWLEDGE GALAXY (/categories/)
  //     WASM f32 pos buffer -> GPU VBO (16B stride) · 0 GC/frame · Viewport-Gated
  // --------------------------------------------------------------------------
  async function initWasmKnowledgeGraph() {
    const stage = document.getElementById("ds-graph-stage");
    const canvas = document.getElementById("ds-graph-canvas");
    const tip = document.getElementById("ds-graph-tip");
    const zoomLbl = document.getElementById("ds-g-zoom");
    const btnIn = document.getElementById("ds-g-in");
    const btnOut = document.getElementById("ds-g-out");
    const btnSpin = document.getElementById("ds-g-spin");
    const btnReset = document.getElementById("ds-g-reset");
    const legendBtns = Array.from(document.querySelectorAll("[data-focus-realm]"));
    const rLabels = {
      sec: document.getElementById("ds-rl-sec"),
      psy: document.getElementById("ds-rl-psy"),
      phi: document.getElementById("ds-rl-phi")
    };
    if (!stage || !canvas || typeof WebAssembly === "undefined") return;

    const glOpts = { alpha: true, antialias: true, depth: false, premultipliedAlpha: false, powerPreference: "high-performance" };
    const gl = canvas.getContext("webgl2", glOpts) || canvas.getContext("webgl", glOpts);
    if (!gl) return;

    function compileShader(type, src) {
      const sh = gl.createShader(type);
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) return null;
      return sh;
    }

    function linkProgram(vsSrc, fsSrc) {
      const vs = compileShader(gl.VERTEX_SHADER, vsSrc);
      const fs = compileShader(gl.FRAGMENT_SHADER, fsSrc);
      if (!vs || !fs) return null;
      const p = gl.createProgram();
      gl.attachShader(p, vs);
      gl.attachShader(p, fs);
      gl.linkProgram(p);
      if (!gl.getProgramParameter(p, gl.LINK_STATUS)) return null;
      return p;
    }

    // --- Shader Program 1: Batched 3D Lines (All 130 Semantic Edges + 3 Astrolabe Rings = 1 Draw Call) ---
    const lineProg = linkProgram(
      `precision mediump float;
       attribute vec3 a_pos;
       attribute vec4 a_col;
       uniform vec2 u_res;
       uniform vec4 u_rot;
       uniform float u_fov;
       uniform vec2 u_pan;
       varying vec4 v_col;
       void main() {
         float x1 = a_pos.x * u_rot.x - a_pos.z * u_rot.y;
         float z1 = a_pos.x * u_rot.y + a_pos.z * u_rot.x;
         float y2 = a_pos.y * u_rot.z - z1 * u_rot.w;
         float z2 = a_pos.y * u_rot.w + z1 * u_rot.z;
         float depth = max(80.0, 640.0 + z2);
         float s = u_fov / depth;
         vec2 px = vec2(u_res.x * 0.5 + (x1 + u_pan.x) * s, u_res.y * 0.5 + (y2 + u_pan.y) * s);
         gl_Position = vec4((px.x / u_res.x) * 2.0 - 1.0, 1.0 - (px.y / u_res.y) * 2.0, 0.0, 1.0);
         float df = clamp(1.0 - z2 / 520.0, 0.25, 1.0);
         v_col = vec4(a_col.rgb, a_col.a * df);
       }`,
      `precision mediump float;
       varying vec4 v_col;
       void main() { gl_FragColor = v_col; }`
    );

    // --- Shader Program 2: Zero-Copy WASM 3D Star Sprites (All 149 Stars = 1 Draw Call, GPU Optical Flare) ---
    const starProg = linkProgram(
      `precision mediump float;
       attribute vec3 a_pos;
       attribute vec3 a_col;
       attribute vec3 a_meta;
       uniform vec2 u_res;
       uniform vec4 u_rot;
       uniform float u_fov;
       uniform vec2 u_pan;
       uniform float u_dpr;
       uniform float u_maxPt;
       varying vec3 v_col;
       varying float v_alpha;
       varying float v_state;
       varying float v_core;
       void main() {
         float x1 = a_pos.x * u_rot.x - a_pos.z * u_rot.y;
         float z1 = a_pos.x * u_rot.y + a_pos.z * u_rot.x;
         float y2 = a_pos.y * u_rot.z - z1 * u_rot.w;
         float z2 = a_pos.y * u_rot.w + z1 * u_rot.z;
         float depth = max(80.0, 640.0 + z2);
         float s = u_fov / depth;
         vec2 px = vec2(u_res.x * 0.5 + (x1 + u_pan.x) * s, u_res.y * 0.5 + (y2 + u_pan.y) * s);
         gl_Position = vec4((px.x / u_res.x) * 2.0 - 1.0, 1.0 - (px.y / u_res.y) * 2.0, 0.0, 1.0);
         float isHov = step(1.5, a_meta.z);
         float padMul = mix(4.2, 6.6, isHov);
         gl_PointSize = clamp(a_meta.x * s * u_dpr * padMul, 5.0, u_maxPt);
         float df = clamp(1.06 - z2 / 460.0, 0.30, 1.0);
         v_col = a_col;
         v_alpha = a_meta.y * mix(df, 1.0, step(0.5, a_meta.z));
         v_state = a_meta.z;
         v_core = mix(0.24, 0.155, isHov);
       }`,
      `precision mediump float;
       varying vec3 v_col;
       varying float v_alpha;
       varying float v_state;
       varying float v_core;
       void main() {
         vec2 uv = gl_PointCoord * 2.0 - 1.0;
         float d = length(uv);
         if (d > 1.0) discard;
         float isHov = step(1.5, v_state);
         float isNbr = step(0.5, v_state);
         float aura = exp(-d * d * mix(8.2, 5.0, isHov)) * mix(0.28, mix(0.38, 0.54, isHov), isNbr);
         float core = smoothstep(v_core + 0.055, v_core - 0.04, d);
         float spark = smoothstep(v_core * 0.56, 0.0, d) * mix(0.42, 0.92, isHov);
         float reticle = 0.0;
         if (isHov > 0.5) {
           float ring = smoothstep(0.034, 0.0, abs(d - 0.43)) * 0.88;
           float cH = smoothstep(0.022, 0.0, abs(uv.y)) * smoothstep(0.95, 0.22, abs(uv.x)) * 0.52;
           float cV = smoothstep(0.022, 0.0, abs(uv.x)) * smoothstep(0.95, 0.22, abs(uv.y)) * 0.52;
           reticle = max(ring, max(cH, cV));
         }
         vec3 rgb = mix(v_col, vec3(1.0), spark * 0.85);
         float a = clamp(max(max(core, aura), reticle), 0.0, 1.0) * v_alpha;
         gl_FragColor = vec4(rgb, a);
       }`
    );

    if (!lineProg || !starProg) return;

    try {
      const [wasmRes, graphRes] = await Promise.all([
        fetch(CFG.wasmUrl || "/wasm/dasein_core.wasm"),
        fetch(CFG.graphJson || "/graph.json")
      ]);
      if (!wasmRes.ok || !graphRes.ok) return;

      const [wasmBuf, graph] = await Promise.all([wasmRes.arrayBuffer(), graphRes.json()]);
      const { instance } = await WebAssembly.instantiate(wasmBuf);
      const w = instance.exports;
      const nodes = graph.nodes || [];
      const edges = graph.edges || [];
      const N = nodes.length;
      if (!N) return;

      // Zero-copy 3D linear memory layout inside WASM (16-byte stride: [x, y, z, pad])
      const strideBytes = Math.ceil((N * 16) / 32) * 32;
      const posPtr = 8192;
      const velPtr = posPtr + strideBytes;
      const ancPtr = velPtr + strideBytes;
      const edgPtr = ancPtr + strideBytes;

      const posF32 = new Float32Array(w.memory.buffer, posPtr, N * 4);
      const velF32 = new Float32Array(w.memory.buffer, velPtr, N * 4);
      const ancF32 = new Float32Array(w.memory.buffer, ancPtr, N * 4);
      const edgI32 = new Int32Array(w.memory.buffer, edgPtr, edges.length * 2);

      const adj = Array.from({ length: N }, () => new Set());
      for (let e = 0; e < edges.length; e++) {
        const u = edges[e][0], v = edges[e][1];
        edgI32[e * 2] = u;
        edgI32[e * 2 + 1] = v;
        adj[u].add(v);
        adj[v].add(u);
      }

      const WELLS = {
        sec: [0, -82, 24],
        psy: [-142, 64, -28],
        phi: [142, 64, 18]
      };
      const counts = { sec: 0, psy: 0, phi: 0 };
      nodes.forEach(nd => { counts[nd.c || "sec"] = (counts[nd.c || "sec"] || 0) + 1; });
      const slot = { sec: 0, psy: 0, phi: 0 };

      for (let i = 0; i < N; i++) {
        const c = nodes[i].c || "sec";
        const well = WELLS[c] || WELLS.sec;
        const k = slot[c]++;
        const tot = Math.max(1, counts[c]);
        const y = 1 - ((k + 0.5) / tot) * 2;
        const rad = Math.sqrt(Math.max(0, 1 - y * y));
        const theta = k * 2.399963;
        const R = c === "sec" ? 94 : 72;
        ancF32[i * 4] = posF32[i * 4] = well[0] + Math.cos(theta) * rad * R;
        ancF32[i * 4 + 1] = posF32[i * 4 + 1] = well[1] + y * R * 0.78;
        ancF32[i * 4 + 2] = posF32[i * 4 + 2] = well[2] + Math.sin(theta) * rad * R;
        velF32[i * 4] = velF32[i * 4 + 1] = velF32[i * 4 + 2] = 0;
      }

      // Pre-settle 90 3D WASM steps synchronously (< 4ms)
      for (let s = 0; s < 90; s++) w.step_graph(N, posPtr, velPtr, ancPtr, edgPtr, edges.length, -1);

      // --- GPU Buffer Setup (Zero-Copy posF32 VBO + Batched Lines VBO + Depth Index IBO) ---
      const RING_SEGS = 44;
      const totalLineVerts = (edges.length + 3 * RING_SEGS) * 2;
      const lineData = new Float32Array(totalLineVerts * 7); // [x,y,z, r,g,b,a]
      const starMetaData = new Float32Array(N * 6);          // [r,g,b, radius, alpha, state]
      const idxData = new Uint16Array(N);

      const lineBuf = gl.createBuffer();
      const posBuf = gl.createBuffer();
      const starMetaBuf = gl.createBuffer();
      const idxBuf = gl.createBuffer();

      gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
      gl.bufferData(gl.ARRAY_BUFFER, posF32, gl.DYNAMIC_DRAW);

      gl.bindBuffer(gl.ARRAY_BUFFER, starMetaBuf);
      gl.bufferData(gl.ARRAY_BUFFER, starMetaData.byteLength, gl.DYNAMIC_DRAW);

      gl.bindBuffer(gl.ARRAY_BUFFER, lineBuf);
      gl.bufferData(gl.ARRAY_BUFFER, lineData.byteLength, gl.DYNAMIC_DRAW);

      gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, idxBuf);
      gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, idxData.byteLength, gl.DYNAMIC_DRAW);

      // Cache uniform & attribute locations once (0 lookups per frame)
      const L = {
        pos: gl.getAttribLocation(lineProg, "a_pos"),
        col: gl.getAttribLocation(lineProg, "a_col"),
        res: gl.getUniformLocation(lineProg, "u_res"),
        rot: gl.getUniformLocation(lineProg, "u_rot"),
        fov: gl.getUniformLocation(lineProg, "u_fov"),
        pan: gl.getUniformLocation(lineProg, "u_pan")
      };
      const S = {
        pos: gl.getAttribLocation(starProg, "a_pos"),
        col: gl.getAttribLocation(starProg, "a_col"),
        meta: gl.getAttribLocation(starProg, "a_meta"),
        res: gl.getUniformLocation(starProg, "u_res"),
        rot: gl.getUniformLocation(starProg, "u_rot"),
        fov: gl.getUniformLocation(starProg, "u_fov"),
        pan: gl.getUniformLocation(starProg, "u_pan"),
        dpr: gl.getUniformLocation(starProg, "u_dpr"),
        maxPt: gl.getUniformLocation(starProg, "u_maxPt")
      };

      const maxPtSize = Math.min(256, gl.getParameter(gl.ALIASED_POINT_SIZE_RANGE)[1] || 64);

      // Precompute 3 static astrolabe ring vertex pairs (written once into tail of lineData!)
      const ringSpecs = [
        [WELLS.sec[0], WELLS.sec[1], WELLS.sec[2], 102, 0.45, 0.18],
        [WELLS.psy[0], WELLS.psy[1], WELLS.psy[2], 78, -0.5, 0.35],
        [WELLS.phi[0], WELLS.phi[1], WELLS.phi[2], 78, 0.5, -0.35]
      ];
      const ringBaseVert = edges.length * 2;

      let W = 900, H = 520, dpr = Math.min(window.devicePixelRatio || 1, 2);
      function resize() {
        const rect = stage.getBoundingClientRect();
        W = Math.max(320, Math.round(rect.width));
        H = Math.max(400, Math.round(rect.height));
        canvas.width = Math.round(W * dpr);
        canvas.height = Math.round(H * dpr);
        gl.viewport(0, 0, canvas.width, canvas.height);
      }
      resize();
      window.addEventListener("resize", resize, { passive: true });

      const baseRadii = nodes.map(n => Math.max(2.9, Math.min(6.6, 2.5 + Math.log10(Math.max(200, n.w || 600)) * 1.05)));
      const starScale = new Float32Array(N).fill(1.0);
      const projX = new Float32Array(N);
      const projY = new Float32Array(N);
      const projZ = new Float32Array(N);
      const projS = new Float32Array(N);
      const order = Array.from({ length: N }, (_, i) => i);

      let yaw = -0.22, pitch = 0.16;
      let targetYaw = yaw, targetPitch = pitch;
      let zoom = 1.0, targetZoom = 1.0;
      let camPanX = 0, camPanY = 0, targetPanX = 0, targetPanY = 0;
      let autoSpin = true;
      let focusRealm = "";
      let hoverIdx = -1;
      let lastTipIdx = -2;
      let dragNodeIdx = -1;
      let isOrbiting = false;
      let dragMoved = false;
      let lastPx = 0, lastPy = 0;
      let coolFrames = 0;
      let inViewport = true;
      let linesDirty = true;
      let metaDirty = true;
      let posDirty = false;
      let curThemeSig = "";

      // Viewport Gate: 0% CPU & 0% GPU when scrolled off-screen; pause background 2D #ds-field while visible!
      window.__DS_GRAPH_VISIBLE__ = true;
      if ("IntersectionObserver" in window) {
        new IntersectionObserver(entries => {
          inViewport = entries[0].isIntersecting;
          window.__DS_GRAPH_VISIBLE__ = inViewport;
        }, { threshold: 0.02 }).observe(stage);
      }

      const PAL_DARK = { sec: [1.0, 0.20, 0.345], psy: [0.18, 0.902, 0.839], phi: [0.902, 0.702, 0.353], edge: [1.0, 1.0, 1.0, 0.11], ring: [1.0, 1.0, 1.0, 0.085] };
      const PAL_R0   = { sec: [0.0, 1.0, 0.616],  psy: [1.0, 0.18, 0.388],   phi: [0.902, 0.702, 0.353], edge: [1.0, 1.0, 1.0, 0.11], ring: [1.0, 1.0, 1.0, 0.085] };
      const PAL_LITE = { sec: [0.651, 0.106, 0.161], psy: [0.078, 0.357, 0.388], phi: [0.541, 0.361, 0.078], edge: [0.086, 0.078, 0.071, 0.14], ring: [0.086, 0.078, 0.071, 0.10] };

      function getPal() {
        if (document.documentElement.getAttribute("data-theme") === "light") return PAL_LITE;
        if (document.documentElement.getAttribute("data-ring0") === "1") return PAL_R0;
        return PAL_DARK;
      }

      function writeLineVertex(vIdx, x, y, z, r, g, b, a) {
        const o = vIdx * 7;
        lineData[o] = x; lineData[o + 1] = y; lineData[o + 2] = z;
        lineData[o + 3] = r; lineData[o + 4] = g; lineData[o + 5] = b; lineData[o + 6] = a;
      }

      function rebuildLines(pal) {
        const hasHover = hoverIdx >= 0;
        const hovCol = hasHover ? (pal[nodes[hoverIdx].c] || pal.sec) : pal.sec;
        for (let e = 0; e < edges.length; e++) {
          const u = edges[e][0], v = edges[e][1];
          const active = hasHover && (u === hoverIdx || v === hoverIdx);
          const rDim = focusRealm && nodes[u].c !== focusRealm && nodes[v].c !== focusRealm;
          const r = active ? hovCol[0] : pal.edge[0];
          const g = active ? hovCol[1] : pal.edge[1];
          const b = active ? hovCol[2] : pal.edge[2];
          const a = active ? 0.88 : (hasHover || rDim ? 0.035 : pal.edge[3]);
          writeLineVertex(e * 2,     posF32[u * 4], posF32[u * 4 + 1], posF32[u * 4 + 2], r, g, b, a);
          writeLineVertex(e * 2 + 1, posF32[v * 4], posF32[v * 4 + 1], posF32[v * 4 + 2], r, g, b, a);
        }
        // Astrolabe equatorial rings
        let vi = ringBaseVert;
        const rc = pal.ring;
        for (let ri = 0; ri < ringSpecs.length; ri++) {
          const [cx0, cy0, cz0, rad, tX, tZ] = ringSpecs[ri];
          const stX = Math.sin(tX), ctX = Math.cos(tX), stZ = Math.sin(tZ), ctZ = Math.cos(tZ);
          for (let k = 0; k < RING_SEGS; k++) {
            const a0 = (k / RING_SEGS) * Math.PI * 2;
            const a1 = ((k + 0.55) / RING_SEGS) * Math.PI * 2; // dashed astrolabe look!
            const lx0 = Math.cos(a0) * rad, ly0 = Math.sin(a0) * rad * stX, lz0 = Math.sin(a0) * rad * ctX;
            const lx1 = Math.cos(a1) * rad, ly1 = Math.sin(a1) * rad * stX, lz1 = Math.sin(a1) * rad * ctX;
            writeLineVertex(vi++, cx0 + lx0 * ctZ - ly0 * stZ, cy0 + lx0 * stZ + ly0 * ctZ, cz0 + lz0, rc[0], rc[1], rc[2], rc[3]);
            writeLineVertex(vi++, cx0 + lx1 * ctZ - ly1 * stZ, cy0 + lx1 * stZ + ly1 * ctZ, cz0 + lz1, rc[0], rc[1], rc[2], rc[3]);
          }
        }
        gl.bindBuffer(gl.ARRAY_BUFFER, lineBuf);
        gl.bufferSubData(gl.ARRAY_BUFFER, 0, lineData);
        linesDirty = false;
      }

      function updateZoomUI() {
        if (zoomLbl) zoomLbl.textContent = Math.round(targetZoom * 100) + "%";
      }

      function setZoom(next) {
        targetZoom = Math.max(0.55, Math.min(2.8, next));
        updateZoomUI();
      }

      function syncRealmLabelClasses() {
        Object.keys(rLabels).forEach(k => rLabels[k]?.classList.toggle("active", focusRealm === k));
      }

      function focusOnRealm(realmKey) {
        focusRealm = focusRealm === realmKey ? "" : realmKey;
        legendBtns.forEach(b => b.classList.toggle("active", b.getAttribute("data-focus-realm") === focusRealm));
        syncRealmLabelClasses();
        linesDirty = true; metaDirty = true;
        SFX.tick(1480);
        if (!focusRealm) {
          targetPanX = 0; targetPanY = 0; setZoom(1.0);
          return;
        }
        if (focusRealm === "sec") { targetYaw = 0.0; targetPitch = 0.22; targetPanX = 0; targetPanY = 58; setZoom(1.48); }
        else if (focusRealm === "psy") { targetYaw = 0.36; targetPitch = -0.06; targetPanX = 105; targetPanY = -44; setZoom(1.55); }
        else if (focusRealm === "phi") { targetYaw = -0.36; targetPitch = -0.06; targetPanX = -105; targetPanY = -44; setZoom(1.55); }
      }

      legendBtns.forEach(b => b.addEventListener("click", () => focusOnRealm(b.getAttribute("data-focus-realm"))));
      btnIn?.addEventListener("click", () => { SFX.tick(1560); setZoom(targetZoom * 1.24); });
      btnOut?.addEventListener("click", () => { SFX.tick(1180); setZoom(targetZoom / 1.24); });
      btnSpin?.addEventListener("click", () => {
        autoSpin = !autoSpin;
        btnSpin.classList.toggle("active", autoSpin);
        SFX.tick(autoSpin ? 1500 : 1020);
      });
      btnReset?.addEventListener("click", () => {
        SFX.tick(1360);
        focusRealm = "";
        legendBtns.forEach(b => b.classList.remove("active"));
        syncRealmLabelClasses();
        targetYaw = -0.22; targetPitch = 0.16; targetPanX = 0; targetPanY = 0;
        setZoom(1.0);
        autoSpin = true;
        btnSpin?.classList.add("active");
        linesDirty = true; metaDirty = true;
      });

      // Only zoom on Ctrl/Meta+wheel so normal vertical page scroll is NEVER hijacked!
      canvas.addEventListener("wheel", e => {
        if (!e.ctrlKey && !e.metaKey) return;
        e.preventDefault();
        setZoom(targetZoom * (e.deltaY < 0 ? 1.14 : 0.88));
      }, { passive: false });

      function hitTest(x, y) {
        let best = -1, bestD2 = 320;
        for (let idx = N - 1; idx >= 0; idx--) {
          const i = order[idx];
          const dx = projX[i] - x;
          const dy = projY[i] - y;
          const d2 = dx * dx + dy * dy;
          const pickR = Math.max(13, baseRadii[i] * projS[i] * starScale[i] + 7);
          if (d2 < pickR * pickR && d2 < bestD2) { bestD2 = d2; best = i; }
        }
        return best;
      }

      function endPointer(e, allowNav) {
        try { canvas.releasePointerCapture(e.pointerId); } catch (_) {}
        if (dragNodeIdx >= 0) {
          const idx = dragNodeIdx;
          dragNodeIdx = -1;
          coolFrames = 95;
          if (allowNav && !dragMoved && nodes[idx]?.u) {
            SFX.tick(1680);
            window.location.href = nodes[idx].u;
          }
        }
        isOrbiting = false;
      }

      canvas.addEventListener("pointerdown", e => {
        const r = canvas.getBoundingClientRect();
        const x = e.clientX - r.left, y = e.clientY - r.top;
        lastPx = x; lastPy = y;
        dragMoved = false;
        const hit = hitTest(x, y);
        if (hit >= 0) {
          dragNodeIdx = hit;
          coolFrames = 110;
          SFX.tick(1340);
        } else {
          isOrbiting = true;
        }
        canvas.setPointerCapture(e.pointerId);
      });

      canvas.addEventListener("pointermove", e => {
        const r = canvas.getBoundingClientRect();
        const x = e.clientX - r.left, y = e.clientY - r.top;
        const dx = x - lastPx, dy = y - lastPy;
        lastPx = x; lastPy = y;
        if (Math.abs(dx) + Math.abs(dy) > 1.5) dragMoved = true;

        if (dragNodeIdx >= 0) {
          const s = Math.max(0.35, projS[dragNodeIdx]);
          const wxD = dx / s, wyD = dy / s;
          const cyI = Math.cos(yaw), syI = Math.sin(yaw);
          const cpI = Math.cos(pitch), spI = Math.sin(pitch);
          // Exact transpose of camera rotation matrix R^T * [wxD, wyD, 0]
          const y1 = wyD * cpI;
          const z1 = wyD * spI;
          const dwx = wxD * cyI + z1 * syI;
          const dwz = -wxD * syI + z1 * cyI;
          posF32[dragNodeIdx * 4] += dwx;
          posF32[dragNodeIdx * 4 + 1] += y1;
          posF32[dragNodeIdx * 4 + 2] += dwz;
          velF32[dragNodeIdx * 4] = velF32[dragNodeIdx * 4 + 1] = velF32[dragNodeIdx * 4 + 2] = 0;
          coolFrames = 110;
          posDirty = true; linesDirty = true;
        } else if (isOrbiting) {
          targetYaw += dx * 0.0075;
          targetPitch = Math.max(-1.12, Math.min(1.12, targetPitch + dy * 0.0068));
        }

        const hit = dragNodeIdx >= 0 ? dragNodeIdx : (isOrbiting ? -1 : hitTest(x, y));
        if (hit !== hoverIdx) {
          hoverIdx = hit;
          linesDirty = true;
          metaDirty = true;
        }
        canvas.style.cursor = (dragNodeIdx >= 0 || isOrbiting) ? "grabbing" : (hit >= 0 ? "pointer" : "grab");

        if (tip) {
          if (hit >= 0) {
            if (hit !== lastTipIdx) {
              lastTipIdx = hit;
              const nd = nodes[hit];
              tip.innerHTML = `<span class="gt-r realm-${esc(nd.c)}">${esc(nd.r)} · ${esc(nd.d || "")}</span><strong>${esc(nd.t)}</strong>${nd.g && nd.g.length ? `<span class="gt-tags">#${nd.g.slice(0, 3).map(esc).join("  #")}</span>` : ""}`;
            }
            const tx = projX[hit] + 20 > W - 245 ? Math.max(12, projX[hit] - 252) : Math.max(12, projX[hit] + 20);
            const ty = Math.max(12, Math.min(H - 102, projY[hit] - 24));
            tip.style.left = tx + "px";
            tip.style.top = ty + "px";
            tip.classList.add("show");
          } else if (lastTipIdx !== -1) {
            lastTipIdx = -1;
            tip.classList.remove("show");
          }
        }
      });

      canvas.addEventListener("pointerup", e => endPointer(e, true));
      canvas.addEventListener("pointercancel", e => endPointer(e, false));
      canvas.addEventListener("pointerleave", () => {
        if (dragNodeIdx < 0 && !isOrbiting) {
          if (hoverIdx !== -1) { hoverIdx = -1; linesDirty = true; metaDirty = true; }
          lastTipIdx = -1;
          tip?.classList.remove("show");
        }
      });

      gl.enable(gl.BLEND);
      gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
      gl.clearColor(0, 0, 0, 0);

      const labelAnchors = [
        { el: rLabels.sec, x: WELLS.sec[0], y: WELLS.sec[1] - 110, z: WELLS.sec[2] },
        { el: rLabels.psy, x: WELLS.psy[0], y: WELLS.psy[1] + 92,  z: WELLS.psy[2] },
        { el: rLabels.phi, x: WELLS.phi[0], y: WELLS.phi[1] + 92,  z: WELLS.phi[2] }
      ];

      function draw() {
        requestAnimationFrame(draw);
        if (!inViewport || document.hidden) return;

        // Smooth camera orbit + zoom easing
        if (autoSpin && !isOrbiting && dragNodeIdx < 0 && hoverIdx < 0) {
          targetYaw += 0.0020;
        }
        yaw += (targetYaw - yaw) * 0.10;
        pitch += (targetPitch - pitch) * 0.10;
        zoom += (targetZoom - zoom) * 0.12;
        camPanX += (targetPanX - camPanX) * 0.10;
        camPanY += (targetPanY - camPanY) * 0.10;

        // Run WASM 3D physics ONLY while dragging or cooling down
        if (dragNodeIdx >= 0 || coolFrames > 0) {
          w.step_graph(N, posPtr, velPtr, ancPtr, edgPtr, edges.length, dragNodeIdx);
          posDirty = true;
          linesDirty = true;
          if (dragNodeIdx < 0) {
            coolFrames--;
            let spd = 0;
            for (let i = 0; i < N; i++) {
              spd += Math.abs(velF32[i * 4]) + Math.abs(velF32[i * 4 + 1]) + Math.abs(velF32[i * 4 + 2]);
            }
            if (spd / N < 0.08) coolFrames = 0;
          }
        }

        const themeSig = (document.documentElement.getAttribute("data-theme") || "dark") + (document.documentElement.getAttribute("data-ring0") || "0");
        if (themeSig !== curThemeSig) {
          curThemeSig = themeSig;
          linesDirty = true;
          metaDirty = true;
        }
        const pal = getPal();

        const cy = Math.cos(yaw), sy = Math.sin(yaw);
        const cp = Math.cos(pitch), sp = Math.sin(pitch);
        const fov = Math.min(W, H) * 1.18 * zoom;
        const halfW = W * 0.5, halfH = H * 0.5;

        // Zero-GC inline 3D projection for hitTest & painter's index sort + star scale LERP
        const hasHover = hoverIdx >= 0;
        let scaleAnimating = false;
        for (let i = 0; i < N; i++) {
          const wx = posF32[i * 4], wy = posF32[i * 4 + 1], wz = posF32[i * 4 + 2];
          const x1 = wx * cy - wz * sy;
          const z1 = wx * sy + wz * cy;
          const y2 = wy * cp - z1 * sp;
          const z2 = wy * sp + z1 * cp;
          const s = fov / Math.max(80, 640 + z2);
          projX[i] = halfW + (x1 + camPanX) * s;
          projY[i] = halfH + (y2 + camPanY) * s;
          projZ[i] = z2;
          projS[i] = s;

          const isHov = i === hoverIdx;
          const isNbr = hasHover && adj[hoverIdx].has(i);
          const want = isHov ? 2.55 : (isNbr ? 1.48 : 1.0);
          const diff = want - starScale[i];
          if (Math.abs(diff) > 0.004) {
            starScale[i] += diff * 0.18;
            scaleAnimating = true;
          } else {
            starScale[i] = want;
          }
        }

        // Depth-sort 149 Uint16 indices back-to-front (298 bytes!)
        order.sort((a, b) => projZ[b] - projZ[a]);
        for (let k = 0; k < N; k++) idxData[k] = order[k];

        // Upload changed GPU buffers only (Zero-Copy WASM posF32 -> GPU VBO!)
        if (posDirty) {
          gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
          gl.bufferSubData(gl.ARRAY_BUFFER, 0, posF32);
          posDirty = false;
        }
        if (linesDirty) rebuildLines(pal);

        if (metaDirty || scaleAnimating) {
          for (let i = 0; i < N; i++) {
            const isHov = i === hoverIdx;
            const isNbr = hasHover && adj[hoverIdx].has(i);
            const rDim = focusRealm && nodes[i].c !== focusRealm;
            const col = pal[nodes[i].c] || pal.sec;
            const o = i * 6;
            starMetaData[o] = col[0];
            starMetaData[o + 1] = col[1];
            starMetaData[o + 2] = col[2];
            starMetaData[o + 3] = baseRadii[i] * starScale[i];
            starMetaData[o + 4] = hasHover ? (isHov || isNbr ? 1.0 : 0.15) : (rDim ? 0.14 : 0.94);
            starMetaData[o + 5] = isHov ? 2.0 : (isNbr ? 1.0 : 0.0);
          }
          gl.bindBuffer(gl.ARRAY_BUFFER, starMetaBuf);
          gl.bufferSubData(gl.ARRAY_BUFFER, 0, starMetaData);
          metaDirty = false;
        }

        gl.clear(gl.COLOR_BUFFER_BIT);

        // === GPU DRAW CALL #1: All 130 3D Edges + 3 Astrolabe Rings ===
        gl.useProgram(lineProg);
        gl.uniform2f(L.res, W, H);
        gl.uniform4f(L.rot, cy, sy, cp, sp);
        gl.uniform1f(L.fov, fov);
        gl.uniform2f(L.pan, camPanX, camPanY);
        gl.bindBuffer(gl.ARRAY_BUFFER, lineBuf);
        gl.enableVertexAttribArray(L.pos);
        gl.vertexAttribPointer(L.pos, 3, gl.FLOAT, false, 28, 0);
        gl.enableVertexAttribArray(L.col);
        gl.vertexAttribPointer(L.col, 4, gl.FLOAT, false, 28, 12);
        gl.drawArrays(gl.LINES, 0, totalLineVerts);
        gl.disableVertexAttribArray(L.pos);
        gl.disableVertexAttribArray(L.col);

        // === GPU DRAW CALL #2: All 149 Zero-Copy WASM Stars (Depth-Sorted Point Sprites) ===
        gl.useProgram(starProg);
        gl.uniform2f(S.res, W, H);
        gl.uniform4f(S.rot, cy, sy, cp, sp);
        gl.uniform1f(S.fov, fov);
        gl.uniform2f(S.pan, camPanX, camPanY);
        gl.uniform1f(S.dpr, dpr);
        gl.uniform1f(S.maxPt, maxPtSize);

        gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
        gl.enableVertexAttribArray(S.pos);
        gl.vertexAttribPointer(S.pos, 3, gl.FLOAT, false, 16, 0); // 16B WASM stride!

        gl.bindBuffer(gl.ARRAY_BUFFER, starMetaBuf);
        gl.enableVertexAttribArray(S.col);
        gl.vertexAttribPointer(S.col, 3, gl.FLOAT, false, 24, 0);
        gl.enableVertexAttribArray(S.meta);
        gl.vertexAttribPointer(S.meta, 3, gl.FLOAT, false, 24, 12);

        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, idxBuf);
        gl.bufferSubData(gl.ELEMENT_ARRAY_BUFFER, 0, idxData);
        gl.drawElements(gl.POINTS, N, gl.UNSIGNED_SHORT, 0);
        gl.disableVertexAttribArray(S.pos);
        gl.disableVertexAttribArray(S.col);
        gl.disableVertexAttribArray(S.meta);

        // Position 3 GPU-composited HTML realm labels (0 Canvas text overhead)
        for (let r = 0; r < 3; r++) {
          const la = labelAnchors[r];
          if (!la.el) continue;
          const x1 = la.x * cy - la.z * sy;
          const z1 = la.x * sy + la.z * cy;
          const y2 = la.y * cp - z1 * sp;
          const z2 = la.y * sp + z1 * cp;
          const s = fov / Math.max(80, 640 + z2);
          const lx = Math.max(88, Math.min(W - 88, halfW + (x1 + camPanX) * s));
          const ly = Math.max(14, Math.min(H - 20, halfH + (y2 + camPanY) * s));
          la.el.style.transform = `translate3d(${lx.toFixed(1)}px,${ly.toFixed(1)}px,0) translate(-50%,-50%)`;
        }
      }

      draw();
    } catch (e) {}
  }

  // --------------------------------------------------------------------------
  // 21. SEARCH SNIPPET DIRECT JUMP & CONTEXT HIGHLIGHT (#ds-find=...)
  // --------------------------------------------------------------------------
  function initSearchJump() {
    const prose = document.getElementById("ds-prose");
    if (!prose) return;

    let settleTimer = null;

    function clearPreviousJump() {
      clearTimeout(settleTimer);
      prose.querySelectorAll(".ds-jump-block").forEach(el => el.classList.remove("ds-jump-block", "ds-jump-settled"));
      prose.querySelectorAll(".ds-jump-line").forEach(el => el.classList.remove("ds-jump-line"));
      prose.querySelectorAll("mark.ds-jump-hit").forEach(m => {
        const parent = m.parentNode;
        if (!parent) return;
        parent.replaceChild(document.createTextNode(m.textContent || ""), m);
        parent.normalize();
      });
    }

    function wrapFirstMatchInBlock(block, needles) {
      const walker = document.createTreeWalker(block, NodeFilter.SHOW_TEXT, {
        acceptNode(node) {
          if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
          const p = node.parentElement;
          if (!p || p.closest("script, style, .gutter, .ds-copy-btn, mjx-container")) return NodeFilter.FILTER_REJECT;
          return NodeFilter.FILTER_ACCEPT;
        }
      });
      const textNodes = [];
      let cur;
      while ((cur = walker.nextNode())) textNodes.push(cur);

      for (const needle of needles) {
        const lowNeedle = needle.toLowerCase();
        if (!lowNeedle) continue;
        for (const tn of textNodes) {
          const val = tn.nodeValue;
          const idx = val.toLowerCase().indexOf(lowNeedle);
          if (idx >= 0 && idx < val.length) {
            const matchNode = tn.splitText(idx);
            const splitLen = Math.min(needle.length, matchNode.nodeValue.length);
            if (splitLen < matchNode.nodeValue.length) matchNode.splitText(splitLen);
            const mark = document.createElement("mark");
            mark.className = "ds-jump-hit";
            matchNode.parentNode.insertBefore(mark, matchNode);
            mark.appendChild(matchNode);
            return mark;
          }
        }
      }
      return null;
    }

    function runJump(explicitHash) {
      const hash = typeof explicitHash === "string" ? explicitHash : (location.hash || "");
      if (!hash.startsWith("#ds-find=")) return;

      let payload = null;
      try {
        payload = JSON.parse(safeDecode(hash.slice(9)));
      } catch (_) {
        return;
      }
      if (!payload) return;

      const anchorRaw = String(payload.a || "").replace(/\s+/g, " ").trim().toLowerCase();
      const anchorPre = String(payload.p || "").replace(/\s+/g, " ").trim().toLowerCase();
      const terms = String(payload.q || "").toLowerCase().split(/\s+/).filter(Boolean).sort((a, b) => b.length - a.length);
      if (!anchorRaw && !anchorPre && !terms.length) return;

      clearPreviousJump();

      // Candidate readable blocks inside article prose (including individual code lines, skipping gutter)
      const blocks = Array.from(prose.querySelectorAll("p, li, blockquote, h1, h2, h3, h4, td.code .line, pre, td:not(.gutter)"))
        .filter(el => !el.closest(".gutter") && (el.textContent || "").trim().length > 0);

      const entries = blocks.map(el => {
        const norm = (el.textContent || "").replace(/\s+/g, " ").trim().toLowerCase();
        return { el, norm, compact: norm.replace(/\s+/g, "") };
      });

      const findDeepest = pred => {
        const matches = entries.filter(pred);
        if (!matches.length) return null;
        for (let i = 0; i < matches.length; i++) {
          const cand = matches[i].el;
          if (!matches.some((other, j) => j !== i && cand.contains(other.el))) return cand;
        }
        return matches[0].el;
      };

      const matchPhrase = phrase => {
        if (!phrase || phrase.length < 3) return null;
        const compact = phrase.replace(/\s+/g, "");
        return findDeepest(e => e.norm.includes(phrase) || (compact.length >= 3 && e.compact.includes(compact)));
      };

      let targetBlock = null;

      // Tier 1: Exact snippet anchors (centered pre+hit first, then forward hit, then progressive slices)
      const probes = [];
      if (anchorPre.length >= 4) probes.push(anchorPre);
      if (anchorRaw.length >= 4) probes.push(anchorRaw);
      if (anchorRaw.length > 18) probes.push(anchorRaw.slice(0, 18));
      if (anchorPre.length > 16) probes.push(anchorPre.slice(-16));
      if (anchorRaw.length > 10) probes.push(anchorRaw.slice(0, 10));
      for (const pr of probes) {
        targetBlock = matchPhrase(pr);
        if (targetBlock) break;
      }

      // Tier 2: All query terms in same leaf block
      if (!targetBlock && terms.length > 1) {
        targetBlock = findDeepest(e => terms.every(t => e.norm.includes(t) || e.compact.includes(t)));
      }

      // Tier 3: First leaf block containing primary (longest) query term
      if (!targetBlock && terms.length) {
        for (const t of terms) {
          targetBlock = findDeepest(e => e.norm.includes(t) || e.compact.includes(t));
          if (targetBlock) break;
        }
      }

      if (!targetBlock) return;

      // Build highlight needles: prefer query terms, plus short anchor tokens for fuzzy typo matches
      const needles = [...terms];
      if (anchorRaw) {
        const firstWord = anchorRaw.split(/[\s,.;:!?，。；：！？]+/)[0];
        if (firstWord && firstWord.length >= 2) needles.push(firstWord);
        if (anchorRaw.length >= 4) needles.push(anchorRaw.slice(0, Math.min(12, anchorRaw.length)));
      }

      const markEl = wrapFirstMatchInBlock(targetBlock, needles);
      const scrollEl = markEl || targetBlock;
      const highlightBlock = targetBlock.closest("figure.highlight") || targetBlock;
      highlightBlock.classList.add("ds-jump-block");
      if (targetBlock.classList.contains("line")) targetBlock.classList.add("ds-jump-line");

      const scrollToTarget = behavior => {
        scrollEl.scrollIntoView({ behavior, block: "center" });
      };

      // Cross-page deep jumps land immediately on the exact snippet (like Chrome text-fragments);
      // same-page or nearby jumps glide smoothly.
      const isSamePageJump = typeof explicitHash === "string";
      requestAnimationFrame(() => {
        const dist = Math.abs(scrollEl.getBoundingClientRect().top);
        const mode = (!isSamePageJump && dist > window.innerHeight * 2.2) ? "instant" : "smooth";
        scrollToTarget(mode);
      });
      if (document.readyState !== "complete") {
        let userInteracted = false;
        const markInteracted = () => { userInteracted = true; };
        const detach = () => {
          window.removeEventListener("wheel", markInteracted);
          window.removeEventListener("touchstart", markInteracted);
          window.removeEventListener("keydown", markInteracted);
        };
        window.addEventListener("wheel", markInteracted, { once: true, passive: true });
        window.addEventListener("touchstart", markInteracted, { once: true, passive: true });
        window.addEventListener("keydown", markInteracted, { once: true, passive: true });
        window.addEventListener("load", () => {
          detach();
          if (userInteracted || !scrollEl.isConnected) return;
          const r = scrollEl.getBoundingClientRect();
          if (r.top < 80 || r.bottom > window.innerHeight - 60) scrollToTarget("smooth");
        }, { once: true });
      }

      // Gently settle block halo after 4.5s while keeping crisp inline <mark> readable
      settleTimer = setTimeout(() => highlightBlock.classList.add("ds-jump-settled"), 4500);

      // Silently clean canonical URL bar
      try {
        if (location.hash.startsWith("#ds-find=")) {
          history.replaceState(null, "", location.pathname + location.search);
        }
      } catch (_) {}
    }

    triggerSearchJump = runJump;
    if (document.prerendering) {
      document.addEventListener("prerenderingchange", () => runJump(), { once: true });
    } else {
      runJump();
    }
    window.addEventListener("hashchange", () => runJump());
  }

  initEditorialStage();
  initEssayCoda();
  initGazeResonance();
  initPostReadingCraft();
  initWasmRelated();
  initWasmRedact();
  initWasmKnowledgeGraph();
  initSearchJump();
})();
