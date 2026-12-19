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

  // --------------------------------------------------------------------------
  // 0. Service Worker Offline Cache Registration (GitHub Pages HTTPS & localhost)
  // --------------------------------------------------------------------------
  if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1")) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register(CFG.swUrl || "/sw.js").catch(() => {});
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
      const hit = e.target && e.target.closest("a, button, .ds-card, .ds-realm-card, .ds-min-quote, .ds-holo-open, input");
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
      if (!fxEnabled || document.hidden) { ctx.clearRect(0, 0, w, h); return; }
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
  // 8. Feed Filter + Bento/Index Switcher + Card Spotlight & Hover Preview
  // --------------------------------------------------------------------------
  const feed = document.getElementById("ds-feed");
  const filterTabs = document.getElementById("ds-filter-tabs");
  const viewSwitch = document.getElementById("ds-view-switch");
  const previewBox = document.getElementById("ds-hover-preview");
  const previewImg = previewBox ? previewBox.querySelector("img") : null;

  let currentView = localStorage.getItem("ds_view") || "bento";
  function applyView(v) {
    currentView = v;
    localStorage.setItem("ds_view", v);
    if (feed) feed.classList.toggle("mode-list", v === "list");
    if (viewSwitch) {
      viewSwitch.querySelectorAll(".ds-view-btn").forEach(b => b.classList.toggle("active", b.getAttribute("data-view") === v));
    }
    if (previewBox) previewBox.classList.remove("show");
  }
  if (feed) applyView(currentView);

  if (filterTabs && feed) {
    filterTabs.querySelectorAll(".ds-tab").forEach(tab => {
      tab.addEventListener("click", () => {
        SFX.tick(1500);
        filterTabs.querySelectorAll(".ds-tab").forEach(t => t.classList.remove("active"));
        tab.classList.add("active");
        const f = tab.getAttribute("data-filter");
        feed.querySelectorAll(".ds-card").forEach(c => {
          c.classList.toggle("hidden", f !== "ALL" && c.getAttribute("data-domain") !== f);
        });
      });
    });
  }

  if (viewSwitch) {
    viewSwitch.querySelectorAll(".ds-view-btn").forEach(btn => {
      btn.addEventListener("click", () => { SFX.tick(1350); applyView(btn.getAttribute("data-view")); });
    });
  }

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

      if (feed && feed.classList.contains("mode-list") && card.classList.contains("ds-card") && previewBox && previewImg) {
        const src = card.getAttribute("data-cover");
        if (src) {
          if (previewImg.src !== src) previewImg.src = src;
          const px = Math.min(window.innerWidth - 286, e.clientX + 26);
          const py = Math.max(24, Math.min(window.innerHeight - 178, e.clientY - 78));
          previewBox.style.transform = `translate3d(${px}px,${py}px,0)`;
          previewBox.classList.add("show");
        }
      }
    }, { passive: true });
    card.addEventListener("pointerleave", () => { if (previewBox) previewBox.classList.remove("show"); });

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
    btn.addEventListener("click", () => {
      SFX.tick(1800);
      const code = fig.querySelector(".code pre")?.innerText || "";
      navigator.clipboard?.writeText(code).then(() => {
        btn.textContent = "COPIED ✓";
        setTimeout(() => { btn.textContent = "COPY"; }, 1600);
      });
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
    const headings = tocLinks.map(a => document.getElementById(decodeURIComponent(a.getAttribute("href").slice(1)))).filter(Boolean);
    if (headings.length) {
      const spy = () => {
        let cur = headings[0];
        for (const h of headings) {
          if (h.getBoundingClientRect().top <= 110) cur = h;
        }
        const id = cur ? cur.id : "";
        tocLinks.forEach(a => a.classList.toggle("active", decodeURIComponent(a.getAttribute("href").slice(1)) === id));
      };
      window.addEventListener("scroll", spy, { passive: true });
      spy();
    }
  }

  // Interactive Redacted / Repression Reveal (Hover + Click Toggle + Cipher SFX)
  document.querySelectorAll(".redacted").forEach(el => {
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
        const resolver = rpcPending.get(msg.id);
        if (resolver) {
          rpcPending.delete(msg.id);
          resolver(msg);
        }
      };
    }
    return worker;
  }

  function callWorker(payload) {
    return new Promise((resolve, reject) => {
      const w = getWasmWorker();
      if (!w) return reject(new Error("Web Worker / WASM unavailable"));
      const id = ++rpcSeq;
      rpcPending.set(id, resolve);
      w.postMessage({
        id,
        wasmUrl: CFG.wasmUrl || "/wasm/dasein_core.wasm",
        indexUrl: CFG.searchBin || "/search.bin",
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
    let out = esc(str);
    terms.forEach(t => {
      if (!t) return;
      const re = new RegExp("(" + t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")", "gi");
      out = out.replace(re, "<mark>$1</mark>");
    });
    return out;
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
        hits.push({ title: item.title, url: item.url, snippet: (s > 0 ? "…" : "") + item.content.slice(s, s + 135) + "…", score });
      }
    }
    hits.sort((a, b) => b.score - a.score);
    return { hits: hits.slice(0, 30), total: hits.length, elapsedMs: +(performance.now() - t0).toFixed(2), engine: "JS-XML" };
  }

  async function performSearch(raw) {
    const q = raw.trim();
    if (!q) {
      searchResults.innerHTML = `<div style="padding:1.4rem;text-align:center;font-family:var(--ds-mono);font-size:.76rem;color:var(--ds-muted);">WASM + WORKER READY // 检索全站 ${CFG.postCount} 篇文章</div>`;
      searchActiveIdx = -1;
      return;
    }

    let result;
    try {
      const r = await callWorker({ type: "search", query: q });
      if (r && r.ok) result = { ...r, engine: "WASM+WORKER" };
      else result = await fallbackXmlSearch(q);
    } catch (e) {
      result = await fallbackXmlSearch(q);
    }

    const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
    const top = result.hits || [];
    searchActiveIdx = top.length ? 0 : -1;

    if (!top.length) {
      searchResults.innerHTML = `<div style="padding:1.6rem;text-align:center;font-family:var(--ds-mono);font-size:.78rem;color:var(--ds-muted);">NO MATCH FOR "${esc(q)}" · ${result.engine} (${result.elapsedMs}ms)</div>`;
      return;
    }

    searchResults.innerHTML =
      `<div style="padding:4px 10px 8px;display:flex;justify-content:space-between;font-family:var(--ds-mono);font-size:.68rem;color:var(--ds-muted);">` +
      `<span>FOUND ${result.total} ENTRIES (TOP ${top.length})</span>` +
      `<span style="color:var(--ds-sym)">${result.engine} // ${result.elapsedMs}ms</span></div>` +
      top.map((h, i) => `
        <a class="ds-search-hit ${i === 0 ? "active" : ""}" href="${esc(h.url)}">
          <div class="ds-hit-title">${highlightText(h.title, terms)}</div>
          <div class="ds-hit-snippet">${highlightText(h.snippet, terms)}</div>
        </a>
      `).join("");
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
        window.location.href = items[searchActiveIdx].getAttribute("href");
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
  let cliBooted = false;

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
    cliPrint(`<span style="color:var(--ds-real)">cars@dasein:~$</span> ${esc(t)}`);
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
          `<span style="color:var(--ds-sym)">crackme</span>            — 查看内置 WASM 逆向挑战说明`,
          `<span style="color:var(--ds-sym)">unlock &lt;flag&gt;</span>      — 提交 Flag 解锁 RING-0 隐藏模式`,
          `<span style="color:var(--ds-sym)">ring0 [on|off]</span>     — 开关已解锁的 RING-0 视觉模式`,
          `<span style="color:var(--ds-sym)">sfx [on|off]</span>       — 开关 Web Audio 合成微音效`,
          `<span style="color:var(--ds-sym)">fx [on|off]</span>        — 开关 WebGL2 流体背景与符号场`,
          `<span style="color:var(--ds-sym)">cursor [on|off]</span>    — 开关磁吸双环光标`,
          `<span style="color:var(--ds-sym)">music</span>              — 展开/播放音乐播放器`,
          `<span style="color:var(--ds-sym)">theme</span>              — 切换暗/亮模式`,
          `<span style="color:var(--ds-sym)">cat /etc/dasein</span>    — 隐藏手稿`,
          `<span style="color:var(--ds-sym)">clear / exit</span>       — 清屏 / 退出`
        ].join("\n"));
        break;

      case "whoami":
        cliPrint(`cars / Ivoripuion · NKU InfoSec · Security Engineer\nIdeology: Marxism · Materialism · Lacanism\nEngine: Hand-Encoded 318B WASM + WebGL2 GLSL + ServiceWorker`);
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

      case "crackme":
        cliPrint([
          `<span style="color:var(--ds-img)">[CTF // REVERSE CHALLENGE — 318B RAW WASM]</span>`,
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
        cliPrint(`RING-0 模式 → <span style="color:var(--ds-sym)">${next ? "ACTIVE" : "OFF"}</span>`);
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
    "%c  IVORIPUION // DASEIN v6  %c  RAW WASM · WEBGL2 GLSL · SPECULATION RULES · SW  ",
    "background:#ff3358;color:#050609;padding:4px 8px;font-weight:bold;border-radius:2px 0 0 2px;",
    "background:#0d0f16;color:#2ee6d6;padding:4px 8px;border-radius:0 2px 2px 0;"
  );
  console.log(
    "%c[CTF] Curious? Inspect /wasm/dasein_core.wasm and run `crackme` in dasein-sh (press `` ` ``).",
    "color:#e6b35a;font-family:monospace;"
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
})();
