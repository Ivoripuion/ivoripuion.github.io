/* ==========================================================================
   DASEIN WASM SEARCH WORKER
   Runs hand-encoded /wasm/dasein_core.wasm over /search.bin off the main thread.
   Zero main-thread blocking · Sub-millisecond substring scan · UTF-8 safe snippets
   ========================================================================== */

let wasm = null;
let memView = null;
let metaList = null;
let haystackBase = 4096; // Offset in WASM linear memory (0x0000..0x0FFF reserved for data/needles)
let initPromise = null;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

async function ensureReady(wasmUrl, indexUrl) {
  if (initPromise) return initPromise;
  initPromise = (async () => {
    const t0 = performance.now();
    const [wasmRes, binRes] = await Promise.all([fetch(wasmUrl), fetch(indexUrl)]);
    const [wasmBuf, binBuf] = await Promise.all([wasmRes.arrayBuffer(), binRes.arrayBuffer()]);

    const { instance } = await WebAssembly.instantiate(wasmBuf);
    wasm = instance.exports;

    // Parse DSBN binary format: [4B magic "DSBN"][4B u32 metaLen][metaJSON][rawHaystackBytes]
    const dv = new DataView(binBuf);
    const magic = String.fromCharCode(dv.getUint8(0), dv.getUint8(1), dv.getUint8(2), dv.getUint8(3));
    if (magic !== "DSBN") throw new Error("Invalid search.bin magic: " + magic);

    const metaLen = dv.getUint32(4, true);
    const metaBytes = new Uint8Array(binBuf, 8, metaLen);
    metaList = JSON.parse(decoder.decode(metaBytes));

    const hayBytes = new Uint8Array(binBuf, 8 + metaLen);
    const neededBytes = haystackBase + hayBytes.length + 65536;
    const currentBytes = wasm.memory.buffer.byteLength;
    if (neededBytes > currentBytes) {
      const extraPages = Math.ceil((neededBytes - currentBytes) / 65536);
      wasm.memory.grow(extraPages);
    }
    memView = new Uint8Array(wasm.memory.buffer);
    memView.set(hayBytes, haystackBase);

    return {
      ready: true,
      posts: metaList.length,
      bytes: binBuf.byteLength,
      loadMs: +(performance.now() - t0).toFixed(1)
    };
  })();
  return initPromise;
}

// Snap UTF-8 byte offset safely to a character start boundary
function clampUtf8Start(buf, pos, minPos) {
  let p = Math.max(minPos, pos);
  while (p > minPos && (buf[p] & 0xc0) === 0x80) p--;
  return p;
}

function clampUtf8End(buf, pos, maxPos) {
  let p = Math.min(maxPos, pos);
  while (p < maxPos && (buf[p] & 0xc0) === 0x80) p++;
  return p;
}

function runWasmSearch(query) {
  const t0 = performance.now();
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length || !wasm || !metaList) {
    return { hits: [], total: 0, elapsedMs: 0 };
  }

  // Encode all search terms into WASM scratch region (0x0400..0x0FFF)
  const encodedTerms = [];
  let scratchPtr = 1024;
  for (const term of terms) {
    const bytes = encoder.encode(term);
    if (scratchPtr + bytes.length >= haystackBase) break;
    memView.set(bytes, scratchPtr);
    encodedTerms.push({ term, ptr: scratchPtr, len: bytes.length });
    scratchPtr += bytes.length;
  }

  const hits = [];
  for (let i = 0; i < metaList.length; i++) {
    const p = metaList[i];
    const hayStart = haystackBase + p.ho;
    let ok = true;
    let score = 0;
    let firstByteMatch = -1;

    for (let k = 0; k < encodedTerms.length; k++) {
      const et = encodedTerms[k];
      const inTitle = p.tl.indexOf(et.term) >= 0;
      const inTag = p.gl.indexOf(et.term) >= 0;
      // Call native WASM byte-level substring search on the full article body!
      const bodyPos = wasm.search_substr(hayStart, p.hl, et.ptr, et.len);

      if (!inTitle && !inTag && bodyPos < 0) {
        ok = false;
        break;
      }
      if (inTitle) score += 12;
      if (inTag) score += 6;
      if (bodyPos >= 0) {
        score += 2;
        if (firstByteMatch < 0) firstByteMatch = bodyPos;
      }
    }

    if (ok) {
      const hayEnd = hayStart + p.hl;
      const center = firstByteMatch >= 0 ? hayStart + firstByteMatch : hayStart;
      const sStart = clampUtf8Start(memView, center - 72, hayStart);
      const sEnd = clampUtf8End(memView, center + 210, hayEnd);
      const rawSnippet = decoder.decode(memView.subarray(sStart, sEnd));
      const snippet = (sStart > hayStart ? "…" : "") + rawSnippet + (sEnd < hayEnd ? "…" : "");

      hits.push({
        title: p.t,
        url: p.u,
        tags: p.g,
        snippet,
        score
      });
    }
  }

  hits.sort((a, b) => b.score - a.score);
  return {
    hits: hits.slice(0, 30),
    total: hits.length,
    elapsedMs: +(performance.now() - t0).toFixed(2)
  };
}

self.onmessage = async e => {
  const { id, type, wasmUrl, indexUrl, query, flag } = e.data || {};
  try {
    if (type === "init") {
      const info = await ensureReady(wasmUrl, indexUrl);
      self.postMessage({ id, type: "init", ok: true, info });
    } else if (type === "search") {
      await ensureReady(wasmUrl, indexUrl);
      const res = runWasmSearch(query || "");
      self.postMessage({ id, type: "search", ok: true, ...res });
    } else if (type === "verify_flag") {
      // Load WASM even if search.bin wasn't initialized yet
      if (!wasm) {
        const res = await fetch(wasmUrl);
        const { instance } = await WebAssembly.instantiate(await res.arrayBuffer());
        wasm = instance.exports;
        memView = new Uint8Array(wasm.memory.buffer);
      }
      const bytes = encoder.encode(String(flag || ""));
      const ptr = 1024;
      memView.set(bytes, ptr);
      const valid = wasm.verify_flag(ptr, bytes.length) === 1;
      self.postMessage({ id, type: "verify_flag", ok: true, valid });
    }
  } catch (err) {
    self.postMessage({ id, type, ok: false, error: err.message });
  }
};
