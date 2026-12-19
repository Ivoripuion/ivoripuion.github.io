/* ==========================================================================
   DASEIN WASM CORE v2 WORKER
   Runs hand-encoded 2KB /wasm/dasein_core.wasm off the main thread:
     1. Multi-term BM25 TF + Damerau-Levenshtein <= 1 Fuzzy Search (/search.bin)
     2. f32 Cosine Similarity Related Signifiers (/vectors.bin)
     3. Mulberry32/SplitMix Stream Cipher Decryption (stream_xor)
     4. Constant-Time CTF CrackMe Verification (verify_flag)
   ========================================================================== */

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

let wasmBufPromise = null;

// Dedicated isolated WASM instances so vectors/crypto never wait on search.bin
let searchWasm = null;
let searchMem = null;
let searchMeta = null;
let searchInitPromise = null;
const HAYSTACK_BASE = 4096;

let utilWasm = null;
let utilMem = null;
let utilF32 = null;
let utilInitPromise = null;

let vecMeta = null;
let vecDim = 64;
let vecBase = 8192; // 8-byte aligned offset inside utilWasm linear memory
let vecInitPromise = null;

function loadWasmBytes(wasmUrl) {
  if (!wasmBufPromise) {
    wasmBufPromise = fetch(wasmUrl).then(r => {
      if (!r.ok) throw new Error("WASM HTTP " + r.status);
      return r.arrayBuffer();
    });
  }
  return wasmBufPromise;
}

async function ensureUtilWasm(wasmUrl) {
  if (utilInitPromise) return utilInitPromise;
  utilInitPromise = (async () => {
    const buf = await loadWasmBytes(wasmUrl);
    const { instance } = await WebAssembly.instantiate(buf);
    utilWasm = instance.exports;
    utilMem = new Uint8Array(utilWasm.memory.buffer);
    utilF32 = new Float32Array(utilWasm.memory.buffer);
    return utilWasm;
  })();
  return utilInitPromise;
}

async function ensureSearchReady(wasmUrl, indexUrl) {
  if (searchInitPromise) return searchInitPromise;
  searchInitPromise = (async () => {
    const t0 = performance.now();
    const [wasmBuf, binRes] = await Promise.all([loadWasmBytes(wasmUrl), fetch(indexUrl)]);
    if (!binRes.ok) throw new Error("search.bin HTTP " + binRes.status);
    const binBuf = await binRes.arrayBuffer();

    const { instance } = await WebAssembly.instantiate(wasmBuf);
    searchWasm = instance.exports;

    const dv = new DataView(binBuf);
    const magic = String.fromCharCode(dv.getUint8(0), dv.getUint8(1), dv.getUint8(2), dv.getUint8(3));
    if (magic !== "DSBN") throw new Error("Invalid search.bin magic: " + magic);

    const metaLen = dv.getUint32(4, true);
    searchMeta = JSON.parse(decoder.decode(new Uint8Array(binBuf, 8, metaLen)));

    const hayBytes = new Uint8Array(binBuf, 8 + metaLen);
    const needed = HAYSTACK_BASE + hayBytes.length + 65536;
    if (needed > searchWasm.memory.buffer.byteLength) {
      searchWasm.memory.grow(Math.ceil((needed - searchWasm.memory.buffer.byteLength) / 65536));
    }
    searchMem = new Uint8Array(searchWasm.memory.buffer);
    searchMem.set(hayBytes, HAYSTACK_BASE);

    return {
      ready: true,
      posts: searchMeta.length,
      bytes: binBuf.byteLength,
      wasmBytes: wasmBuf.byteLength,
      loadMs: +(performance.now() - t0).toFixed(1)
    };
  })();
  return searchInitPromise;
}

async function ensureVectorsReady(wasmUrl, vectorsUrl) {
  if (vecInitPromise) return vecInitPromise;
  vecInitPromise = (async () => {
    await ensureUtilWasm(wasmUrl);
    const res = await fetch(vectorsUrl);
    if (!res.ok) throw new Error("vectors.bin HTTP " + res.status);
    const buf = await res.arrayBuffer();
    const dv = new DataView(buf);
    const magic = String.fromCharCode(dv.getUint8(0), dv.getUint8(1), dv.getUint8(2), dv.getUint8(3));
    if (magic !== "DSVC") throw new Error("Invalid vectors.bin magic: " + magic);

    const nPosts = dv.getUint32(4, true);
    vecDim = dv.getUint32(8, true);
    const metaLen = dv.getUint32(12, true);
    vecMeta = JSON.parse(decoder.decode(new Uint8Array(buf, 16, metaLen)));

    const rawVecBytes = new Uint8Array(buf, 16 + metaLen, nPosts * vecDim * 4);
    const needed = vecBase + rawVecBytes.length + 16384;
    if (needed > utilWasm.memory.buffer.byteLength) {
      utilWasm.memory.grow(Math.ceil((needed - utilWasm.memory.buffer.byteLength) / 65536));
      utilMem = new Uint8Array(utilWasm.memory.buffer);
      utilF32 = new Float32Array(utilWasm.memory.buffer);
    }
    utilMem.set(rawVecBytes, vecBase);
    return { nPosts, dim: vecDim };
  })();
  return vecInitPromise;
}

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
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  if (!terms.length || !searchWasm || !searchMeta) {
    return { hits: [], total: 0, terms: [], elapsedMs: 0 };
  }

  const encodedTerms = [];
  let scratchPtr = 1024;
  for (const term of terms) {
    const bytes = encoder.encode(term);
    if (scratchPtr + bytes.length >= HAYSTACK_BASE) break;
    searchMem.set(bytes, scratchPtr);
    encodedTerms.push({ term, ptr: scratchPtr, len: bytes.length });
    scratchPtr += bytes.length;
  }

  const hits = [];
  for (let i = 0; i < searchMeta.length; i++) {
    const p = searchMeta[i];
    const hayStart = HAYSTACK_BASE + p.ho;
    let matchedTerms = 0;
    let score = 0;
    let totalTf = 0;
    let usedFuzzy = false;
    let firstByteMatch = -1;

    for (let k = 0; k < encodedTerms.length; k++) {
      const et = encodedTerms[k];
      const inTitle = p.tl.indexOf(et.term) >= 0;
      const inTag = p.gl.indexOf(et.term) >= 0;

      // Single-pass WASM exact count + first byte offset
      const packed = searchWasm.search_count(hayStart, p.hl, et.ptr, et.len);
      let bodyPos = -1;
      let tf = 0;
      if (packed >= 0) {
        tf = packed >> 24;
        bodyPos = packed & 0xffffff;
      }

      if (inTitle || inTag || bodyPos >= 0) {
        matchedTerms++;
        if (inTitle) score += 24;
        if (inTag) score += 12;
        if (bodyPos >= 0) {
          totalTf += tf;
          score += Math.min(20, 4 + Math.log2(1 + tf) * 4.5);
          if (firstByteMatch < 0) firstByteMatch = bodyPos;
        }
      } else if (et.len >= 3) {
        // Fallback: WASM Damerau-Levenshtein <= 1 fuzzy rescue (sub / swap / ins / del)
        const fzTitlePos = p.tl.length >= 3 ? (() => {
          const tb = encoder.encode(p.tl);
          if (scratchPtr + tb.length < HAYSTACK_BASE) {
            searchMem.set(tb, scratchPtr);
            return searchWasm.search_fuzzy(scratchPtr, tb.length, et.ptr, et.len);
          }
          return -1;
        })() : -1;

        const fzBodyPos = (fzTitlePos < 0 || firstByteMatch < 0)
          ? searchWasm.search_fuzzy(hayStart, p.hl, et.ptr, et.len)
          : -1;
        if (fzTitlePos >= 0 || fzBodyPos >= 0) {
          matchedTerms++;
          usedFuzzy = true;
          score += fzTitlePos >= 0 ? 11 : 5;
          if (fzBodyPos >= 0 && firstByteMatch < 0) firstByteMatch = fzBodyPos;
        }
      }
    }

    // Require all terms for <= 2 terms; allow N-1 partial match with bonus for all-term matches on >= 3 terms
    const minNeeded = encodedTerms.length <= 2 ? encodedTerms.length : encodedTerms.length - 1;
    if (matchedTerms >= minNeeded && matchedTerms > 0) {
      if (matchedTerms === encodedTerms.length && encodedTerms.length > 1) score += 10;

      const hayEnd = hayStart + p.hl;
      const center = firstByteMatch >= 0 ? hayStart + firstByteMatch : hayStart;
      const sStart = clampUtf8Start(searchMem, center - 70, hayStart);
      const sEnd = clampUtf8End(searchMem, center + 210, hayEnd);
      const rawSnippet = decoder.decode(searchMem.subarray(sStart, sEnd));
      const snippet = (sStart > hayStart ? "…" : "") + rawSnippet + (sEnd < hayEnd ? "…" : "");

      // Extract exact verbatim anchors around the WASM byte hit (works for exact & fuzzy hits!)
      let anchor = "";
      let anchorPre = "";
      if (firstByteMatch >= 0) {
        const aStart = clampUtf8Start(searchMem, center, hayStart);
        const aEnd = clampUtf8End(searchMem, center + 40, hayEnd);
        anchor = decoder.decode(searchMem.subarray(aStart, aEnd)).replace(/\s+/g, " ").trim();

        const pStart = clampUtf8Start(searchMem, center - 20, hayStart);
        const pEnd = clampUtf8End(searchMem, center + 18, hayEnd);
        anchorPre = decoder.decode(searchMem.subarray(pStart, pEnd)).replace(/\s+/g, " ").trim();
      }

      hits.push({
        title: p.t,
        url: p.u,
        tags: p.g,
        date: p.d || "",
        realm: p.r || "",
        cls: p.c || "sec",
        snippet,
        anchor,
        anchorPre,
        score: +score.toFixed(1),
        tf: totalTf,
        fuzzy: usedFuzzy
      });
    }
  }

  hits.sort((a, b) => b.score - a.score);
  return {
    hits: hits.slice(0, 30),
    total: hits.length,
    terms,
    elapsedMs: +(performance.now() - t0).toFixed(2)
  };
}

function safeDecode(u) {
  const s = String(u || "");
  try { return decodeURIComponent(s); } catch (_) { return s; }
}

function runWasmRelated(currentUrl, currentTitle, topK) {
  const t0 = performance.now();
  if (!utilWasm || !vecMeta) return { items: [], elapsedMs: 0 };

  const norm = u => safeDecode(u).replace(/index\.html$/, "").replace(/\/+$/, "/");
  const target = norm(currentUrl);
  let curIdx = -1;
  for (let i = 0; i < vecMeta.length; i++) {
    if (norm(vecMeta[i].u) === target) { curIdx = i; break; }
  }
  if (curIdx < 0 && currentTitle) {
    const tLow = String(currentTitle).trim().toLowerCase();
    for (let i = 0; i < vecMeta.length; i++) {
      if (String(vecMeta[i].t || "").trim().toLowerCase() === tLow) { curIdx = i; break; }
    }
  }
  if (curIdx < 0) return { items: [], elapsedMs: 0 };

  const stride = vecDim * 4;
  const curPtr = vecBase + curIdx * stride;
  const scored = [];
  for (let i = 0; i < vecMeta.length; i++) {
    if (i === curIdx) continue;
    const sim = utilWasm.dot_f32(curPtr, vecBase + i * stride, vecDim);
    if (sim > 0.05) scored.push({ idx: i, sim });
  }
  scored.sort((a, b) => b.sim - a.sim);
  const k = Math.max(1, Math.min(6, topK || 3));
  const items = scored.slice(0, k).map(s => ({
    ...vecMeta[s.idx],
    sim: Math.max(0, Math.min(0.99, +s.sim.toFixed(2)))
  }));
  return {
    items,
    totalCompared: vecMeta.length - 1,
    elapsedMs: +(performance.now() - t0).toFixed(3)
  };
}

function runWasmDecrypt(ctB64, nonceHex, keyStr) {
  const t0 = performance.now();
  const binStr = atob(ctB64);
  const len = binStr.length;
  const bufPtr = 1024;
  const keyPtr = 4096;
  for (let i = 0; i < len; i++) utilMem[bufPtr + i] = binStr.charCodeAt(i);
  const keyBytes = encoder.encode(String(keyStr || "DASEIN::OBJET_PETIT_A"));
  utilMem.set(keyBytes, keyPtr);
  const nonce = (parseInt(String(nonceHex || "0"), 16) >>> 0) | 0;
  utilWasm.stream_xor(bufPtr, len, keyPtr, keyBytes.length, nonce);
  const text = decoder.decode(utilMem.subarray(bufPtr, bufPtr + len));
  return { text, elapsedMs: +(performance.now() - t0).toFixed(3) };
}

self.onmessage = async e => {
  const { id, type, wasmUrl, indexUrl, vectorsUrl, query, flag, currentUrl, currentTitle, topK, ctB64, nonceHex, key } = e.data || {};
  try {
    if (type === "init") {
      const info = await ensureSearchReady(wasmUrl, indexUrl);
      self.postMessage({ id, type: "init", ok: true, info });
    } else if (type === "search") {
      await ensureSearchReady(wasmUrl, indexUrl);
      const res = runWasmSearch(query || "");
      self.postMessage({ id, type: "search", ok: true, ...res });
    } else if (type === "related") {
      await ensureVectorsReady(wasmUrl, vectorsUrl);
      const res = runWasmRelated(currentUrl, currentTitle, topK);
      self.postMessage({ id, type: "related", ok: true, ...res });
    } else if (type === "decrypt") {
      await ensureUtilWasm(wasmUrl);
      const res = runWasmDecrypt(ctB64, nonceHex, key);
      self.postMessage({ id, type: "decrypt", ok: true, ...res });
    } else if (type === "verify_flag") {
      await ensureUtilWasm(wasmUrl);
      const bytes = encoder.encode(String(flag || ""));
      const ptr = 1024;
      utilMem.set(bytes, ptr);
      const valid = utilWasm.verify_flag(ptr, bytes.length) === 1;
      self.postMessage({ id, type: "verify_flag", ok: true, valid });
    }
  } catch (err) {
    self.postMessage({ id, type, ok: false, error: err.message });
  }
};
