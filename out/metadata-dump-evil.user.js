// ==UserScript==
// @name         metadata dump
// @namespace    hesperus/metadata
// @version      4.0.0
// @description  Dump: Alt+click a picture, link, video or canvas to see what the file really is and what it carries. Alt+Shift+click takes the link behind a picture. Sweep: a small tab lists what the page already holds, without asking any server for anything.
// @match        *://*/*
// @grant        GM_xmlhttpRequest
// @grant        GM_registerMenuCommand
// @grant        GM_setClipboard
// @grant        GM_getValue
// @grant        GM_setValue
// @connect      *
// @sandbox      DOM
// @run-at       document-start
// ==/UserScript==

(() => {
// >>> METADATA ENGINE. No page access, no network, no Tampermonkey. Same block as metadata-engine.mjs. >>>
const MetadataEngine = (() => {
  "use strict";

  const VERSION = "4.0.0";

  // Every loop, list and unpacking step below obeys one of these numbers.
  const LIMITS = Object.freeze({
    inflate: 16 * 1024 * 1024, // most bytes any compressed text or profile may unpack to
    pixelInflate: 64 * 1024 * 1024, // same, for PNG picture data (only used to look behind it)
    keep: 400, // entries stored per list; totals stay exact
    strings: 300, stringLength: 400,
    tags: 4096, ifds: 64, tagBytes: 1024 * 1024,
    boxes: 4000, boxDepth: 24,
    cborItems: 50000, cborDepth: 40,
    svgText: 32 * 1024 * 1024, svgElements: 250000, nestedSvg: 3,
    findings: 250,
  });

  // ==========================================================================
  // 1. Bytes and text
  // ==========================================================================
  const u16be = (b, i) => (b[i] << 8) | b[i + 1];
  const u32be = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
  const u16le = (b, i) => b[i] | (b[i + 1] << 8);
  const u24le = (b, i) => b[i] | (b[i + 1] << 8) | (b[i + 2] << 16);
  const u32le = (b, i) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
  const u64be = (b, i) => u32be(b, i) * 4294967296 + u32be(b, i + 4);
  const hex2 = (n) => n.toString(16).padStart(2, "0");
  const hexAt = (n) => `0x${n.toString(16).padStart(4, "0")}`;
  const toHex = (b, max = b.length) => {
    let s = "";
    for (let i = 0; i < Math.min(b.length, max); i++) { s += hex2(b[i]); }
    return s;
  };
  // One character per byte. Used for signatures and tags, never for human text.
  const raw = (b, off = 0, len = b.length - off) => {
    let s = "";
    for (let i = Math.max(0, off); i < off + len && i < b.length; i++) { s += String.fromCharCode(b[i]); }
    return s;
  };
  const bytesOf = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
  const at = (b, off, sig) => {
    if (off < 0 || off + sig.length > b.length) { return false; }
    for (let i = 0; i < sig.length; i++) { if (b[off + i] !== sig.charCodeAt(i)) { return false; } }
    return true;
  };
  // Position of a byte pattern, or -1.
  const find = (b, sig, from = 0, to = b.length) => {
    const pat = typeof sig === "string" ? bytesOf(sig) : sig;
    for (let i = b.indexOf(pat[0], from); i >= 0 && i + pat.length <= to; i = b.indexOf(pat[0], i + 1)) {
      let k = 1;
      while (k < pat.length && b[i + k] === pat[k]) { k++; }
      if (k === pat.length) { return i; }
    }
    return -1;
  };
  const trimNul = (s) => s.replace(/[\0\s]+$/, "");
  // Human text: UTF-8 when it is valid UTF-8, Windows-1252 otherwise.
  const human = (b, cap = 65536) => {
    const part = b.length > cap ? b.subarray(0, cap) : b;
    try { return trimNul(new TextDecoder("utf-8", { fatal: true }).decode(part, { stream: b.length > cap })); }
    catch { return trimNul(new TextDecoder("windows-1252").decode(part)); }
  };
  // IPTC source types. Only the "trained" ones mean an AI model was involved.
  const sourceLabel = (kinds) => (kinds.some((k) => /trainedAlgorithmicMedia|compositeSynthetic/i.test(k)) ? ["high", "Labelled as AI-generated or AI-edited"]
    : kinds.some((k) => /algorithmic|digitalArt|digitalCreation|virtualRecording/i.test(k)) ? ["note", "Labelled as made on a computer, not by a camera"] : ["note", "Source label"]);
  const BIDI = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;
  // Makes invisible and control characters visible, so a name can't lie in the report either.
  const visible = (s, cap = 600) => {
    const t = String(s).replace(BIDI, (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`)
      .replace(/[\0-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "\u00b7");
    return t.length > cap ? `${t.slice(0, cap)}\u2026 (+${t.length - cap} characters)` : t;
  };
  const plural = (s) => s.replace(/\b(\d[\d,]*) ([^()\d]{0,40}?)\(s\)/g, (_, n, w) => `${n} ${w}${n === "1" ? "" : "s"}`);
  const size = (n) => {
    if (n < 1024) { return `${n} byte${n === 1 ? "" : "s"}`; }
    return n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(1)} MiB`;
  };
  const list = () => ({ total: 0, items: [] });
  const keep = (l, x, cap = LIMITS.keep) => { l.total++; if (l.items.length < cap) { l.items.push(x); } };
  const entropy = (b) => {
    if (!b.length) { return 0; }
    const c = new Uint32Array(256);
    for (let i = 0; i < b.length; i++) { c[b[i]]++; }
    let h = 0;
    for (const n of c) { if (n) { const p = n / b.length; h -= p * Math.log2(p); } }
    return +h.toFixed(4);
  };

  // ==========================================================================
  // 2. Checksums and hashes (plain JS, because crypto.subtle is missing on http:// pages)
  // ==========================================================================
  const CRC = new Uint32Array(256).map((_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) { c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; }
    return c;
  });
  const crc32 = (b, from, to) => {
    let c = 0xffffffff;
    for (let i = from; i < to; i++) { c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); }
    return (c ^ 0xffffffff) >>> 0;
  };
  const adler32 = (b) => {
    let x = 1, y = 0;
    for (let i = 0; i < b.length;) {
      const stop = Math.min(i + 3800, b.length);
      for (; i < stop; i++) { x += b[i]; y += x; }
      x %= 65521; y %= 65521;
    }
    return ((y << 16) | x) >>> 0;
  };
  const rotl = (x, n) => (x << n) | (x >>> (32 - n));
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  // Feeds 64-byte blocks of the padded message to fn.
  const blocks = (b, big, fn) => {
    const full = b.length >> 6;
    for (let i = 0; i < full; i++) { fn(b, i * 64); }
    const rest = b.length - full * 64;
    const tail = new Uint8Array(rest < 56 ? 64 : 128);
    tail.set(b.subarray(full * 64));
    tail[rest] = 0x80;
    const dv = new DataView(tail.buffer), end = tail.length - 8;
    const hi = Math.floor(b.length / 536870912), lo = (b.length << 3) >>> 0;
    dv.setUint32(end, big ? hi : lo, !big);
    dv.setUint32(end + 4, big ? lo : hi, !big);
    for (let i = 0; i < tail.length; i += 64) { fn(tail, i); }
  };
  const wordsHex = (h, big) => {
    const o = new Uint8Array(h.length * 4), dv = new DataView(o.buffer);
    h.forEach((v, i) => dv.setUint32(i * 4, v >>> 0, !big));
    return toHex(o);
  };
  const MD5_K = Int32Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296));
  const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  const md5 = (b) => {
    const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], m = new Int32Array(16);
    blocks(b, false, (d, o) => {
      for (let i = 0; i < 16; i++) { m[i] = u32le(d, o + i * 4); }
      let [a, x, c, e] = h;
      for (let i = 0; i < 64; i++) {
        const r = i >> 4;
        let f, g;
        if (r === 0) { f = (x & c) | (~x & e); g = i; }
        else if (r === 1) { f = (e & x) | (~e & c); g = (5 * i + 1) & 15; }
        else if (r === 2) { f = x ^ c ^ e; g = (3 * i + 5) & 15; }
        else { f = c ^ (x | ~e); g = (7 * i) & 15; }
        const t = e;
        e = c; c = x;
        x = (x + rotl((a + f + MD5_K[i] + m[g]) | 0, MD5_S[r * 4 + (i & 3)])) | 0;
        a = t;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + x) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0;
    });
    return wordsHex(h, false);
  };
  const sha1js = (b) => {
    const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0], w = new Int32Array(80);
    blocks(b, true, (d, o) => {
      for (let i = 0; i < 16; i++) { w[i] = u32be(d, o + i * 4); }
      for (let i = 16; i < 80; i++) { w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1); }
      let [a, x, c, e, f] = h;
      for (let i = 0; i < 80; i++) {
        const [g, k] = i < 20 ? [(x & c) | (~x & e), 0x5a827999] : i < 40 ? [x ^ c ^ e, 0x6ed9eba1]
          : i < 60 ? [(x & c) | (x & e) | (c & e), 0x8f1bbcdc] : [x ^ c ^ e, 0xca62c1d6];
        const t = (rotl(a, 5) + g + f + k + w[i]) | 0;
        f = e; e = c; c = rotl(x, 30); x = a; a = t;
      }
      [a, x, c, e, f].forEach((v, i) => { h[i] = (h[i] + v) | 0; });
    });
    return wordsHex(h, true);
  };
  const PRIMES = [];
  for (let n = 2; PRIMES.length < 64; n++) { if (PRIMES.every((p) => n % p)) { PRIMES.push(n); } }
  const frac = (x) => ((x - Math.floor(x)) * 4294967296) | 0;
  const SHA_K = Int32Array.from(PRIMES, (p) => frac(Math.cbrt(p)));
  const sha256js = (b) => {
    const h = PRIMES.slice(0, 8).map((p) => frac(Math.sqrt(p))), w = new Int32Array(64);
    blocks(b, true, (d, o) => {
      for (let i = 0; i < 16; i++) { w[i] = u32be(d, o + i * 4); }
      for (let i = 16; i < 64; i++) {
        const x = w[i - 15], y = w[i - 2];
        w[i] = (w[i - 16] + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + w[i - 7] + (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))) | 0;
      }
      let [a, p, c, e, f, g, i2, j] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (j + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ (~f & i2)) + SHA_K[i] + w[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & p) ^ (a & c) ^ (p & c))) | 0;
        j = i2; i2 = g; g = f; f = (e + t1) | 0; e = c; c = p; p = a; a = (t1 + t2) | 0;
      }
      [a, p, c, e, f, g, i2, j].forEach((v, i) => { h[i] = (h[i] + v) | 0; });
    });
    return wordsHex(h, true);
  };
  const sha = async (name, b) => {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (subtle) {
      try { return toHex(new Uint8Array(await subtle.digest(name, b))); } catch { /* use the JS version */ }
    }
    return name === "SHA-1" ? sha1js(b) : sha256js(b);
  };

  // ==========================================================================
  // 3. Unpacking, with a hard ceiling. Reports where the stream ended, because
  //    the browser's own unpacker refuses files with something hidden behind it.
  // ==========================================================================
  const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
  const LEN_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
  const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
  const DIST_BITS = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
  const CODE_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
  const huffman = (lens) => {
    const count = new Uint16Array(16), next = new Uint32Array(16);
    let max = 0;
    for (const l of lens) { if (l) { count[l]++; max = Math.max(max, l); } }
    if (!max) { return { max: 1, table: new Uint32Array(2) }; }
    for (let l = 1, code = 0; l <= 15; l++) {
      code = (code + count[l - 1]) << 1;
      next[l] = code;
      if (code + count[l] > (1 << l)) { throw new Error("broken code table"); }
    }
    const table = new Uint32Array(1 << max);
    for (let s = 0; s < lens.length; s++) {
      const l = lens[s];
      if (!l) { continue; }
      let code = next[l]++, rev = 0;
      for (let k = 0; k < l; k++) { rev = (rev << 1) | (code & 1); code >>= 1; }
      for (let k = rev; k < table.length; k += 1 << l) { table[k] = (s << 4) | l; }
    }
    return { max, table };
  };
  const FIXED_LIT = huffman(Uint8Array.from({ length: 288 }, (_, i) => (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8)));
  const FIXED_DIST = huffman(new Uint8Array(30).fill(5));
  // status: "ok" | "capped" | "truncated" | "corrupt"
  const inflateRaw = (src, start, cap) => {
    let pos = start, hold = 0, bits = 0, n = 0, status = "ok";
    let out = new Uint8Array(Math.min(cap, Math.max(1024, (src.length - start) * 3)));
    const fill = (k) => { while (bits < k) { hold |= (pos < src.length ? src[pos] : 0) << bits; pos++; bits += 8; } };
    const take = (k) => { if (!k) { return 0; } fill(k); const v = hold & ((1 << k) - 1); hold >>>= k; bits -= k; return v; };
    const symbol = (t) => {
      fill(t.max);
      const e = t.table[hold & ((1 << t.max) - 1)], l = e & 15;
      if (!l) { throw new Error("bad code"); }
      hold >>>= l; bits -= l;
      return e >> 4;
    };
    const past = () => pos - (bits >> 3) > src.length;
    const room = (k) => {
      if (n + k <= out.length) { return true; }
      if (n + k > cap) { return false; }
      const bigger = new Uint8Array(Math.min(cap, Math.max(out.length * 2, n + k)));
      bigger.set(out.subarray(0, n));
      out = bigger;
      return true;
    };
    try {
      for (let last = 0; !last && status === "ok";) {
        last = take(1);
        const type = take(2);
        if (type === 3) { throw new Error("bad block"); }
        if (type === 0) {
          hold = 0; pos -= bits >> 3; bits = 0;
          const len = u16le(src, pos);
          if (pos + 4 > src.length) { status = "truncated"; break; }
          if ((len ^ 0xffff) !== u16le(src, pos + 2)) { throw new Error("bad stored block"); }
          pos += 4;
          const got = Math.min(len, src.length - pos);
          if (!room(got)) { status = "capped"; break; }
          out.set(src.subarray(pos, pos + got), n);
          n += got; pos += got;
          if (got < len) { status = "truncated"; }
          continue;
        }
        let lit = FIXED_LIT, dist = FIXED_DIST;
        if (type === 2) {
          const nl = take(5) + 257, nd = take(5) + 1, nc = take(4) + 4, cl = new Uint8Array(19);
          for (let i = 0; i < nc; i++) { cl[CODE_ORDER[i]] = take(3); }
          const ct = huffman(cl), lens = new Uint8Array(nl + nd);
          for (let i = 0; i < nl + nd;) {
            const s = symbol(ct);
            if (s < 16) { lens[i++] = s; continue; }
            const v = s === 16 ? lens[i - 1] : 0;
            let r = s === 16 ? 3 + take(2) : s === 17 ? 3 + take(3) : 11 + take(7);
            while (r-- && i < nl + nd) { lens[i++] = v; }
          }
          lit = huffman(lens.subarray(0, nl)); dist = huffman(lens.subarray(nl));
        }
        for (;;) {
          const s = symbol(lit);
          if (past()) { status = "truncated"; break; }
          if (s === 256) { break; }
          if (s < 256) {
            if (!room(1)) { status = "capped"; break; }
            out[n++] = s;
            continue;
          }
          if (s > 285) { throw new Error("bad length"); }
          const len = LEN_BASE[s - 257] + take(LEN_BITS[s - 257]), ds = symbol(dist);
          if (ds > 29) { throw new Error("bad distance"); }
          const back = DIST_BASE[ds] + take(DIST_BITS[ds]);
          if (back > n) { throw new Error("bad distance"); }
          if (!room(len)) { status = "capped"; break; }
          for (let k = 0; k < len; k++, n++) { out[n] = out[n - back]; }
        }
      }
    } catch { status = past() ? "truncated" : "corrupt"; }
    return { data: out.subarray(0, n), end: Math.min(src.length, pos - (bits >> 3)), status };
  };
  const unzlib = (src, cap = LIMITS.inflate) => {
    if (src.length < 2 || (src[0] & 15) !== 8 || u16be(src, 0) % 31) { return { data: new Uint8Array(0), end: 0, status: "corrupt" }; }
    const r = inflateRaw(src, 2, cap);
    if (r.status === "ok") {
      if (r.end + 4 > src.length) { r.status = "truncated"; }
      else { r.checksum = u32be(src, r.end) === adler32(r.data); r.end += 4; }
    }
    return r;
  };
  const gunzip = (src, cap = LIMITS.svgText) => {
    let p = 10;
    const flags = src[3];
    if (flags & 4) { p += 2 + u16le(src, p); }
    for (const f of [8, 16]) { if (flags & f) { const z = src.indexOf(0, p); p = z < 0 ? src.length : z + 1; } }
    if (flags & 2) { p += 2; }
    const r = inflateRaw(src, p, cap);
    if (r.status === "ok") { r.end = Math.min(src.length, r.end + 8); }
    return r;
  };

  // ==========================================================================
  // 4. What is it really?
  // ==========================================================================
  // kind: [label, family, MIME types it may honestly be served as, file endings]
  const KINDS = {
    jpeg: ["JPEG image", "image", ["image/jpeg", "image/jpg", "image/pjpeg"], ["jpg", "jpeg", "jpe", "jfif"]],
    png: ["PNG image", "image", ["image/png", "image/x-png", "image/apng", "image/vnd.mozilla.apng"], ["png", "apng"]],
    gif: ["GIF image", "image", ["image/gif"], ["gif"]],
    webp: ["WebP image", "image", ["image/webp"], ["webp"]],
    avif: ["AVIF image", "image", ["image/avif"], ["avif"]],
    heic: ["HEIC/HEIF image", "image", ["image/heic", "image/heif", "image/heic-sequence", "image/heif-sequence"], ["heic", "heif", "hif"]],
    jxl: ["JPEG XL image", "image", ["image/jxl"], ["jxl"]],
    jp2: ["JPEG 2000 image", "image", ["image/jp2", "image/jpx"], ["jp2", "jpx", "j2k"]],
    tiff: ["TIFF image", "image", ["image/tiff", "image/x-adobe-dng"], ["tif", "tiff", "dng", "nef", "cr2", "arw"]],
    bmp: ["BMP image", "image", ["image/bmp", "image/x-ms-bmp"], ["bmp"]],
    ico: ["ICO icon", "image", ["image/x-icon", "image/vnd.microsoft.icon"], ["ico", "cur"]],
    psd: ["Photoshop document", "image", ["image/vnd.adobe.photoshop"], ["psd", "psb"]],
    svg: ["SVG image", "svg", ["image/svg+xml", "image/svg"], ["svg"]],
    svgz: ["compressed SVG image", "svg", ["image/svg+xml"], ["svgz"]],
    mp4: ["MP4 video", "media", ["video/mp4", "audio/mp4", "audio/x-m4a", "video/x-m4v", "video/3gpp", "video/iso.segment"], ["mp4", "m4v", "m4a", "3gp", "m4s"]],
    mov: ["QuickTime video", "media", ["video/quicktime"], ["mov"]],
    webm: ["WebM/Matroska video", "media", ["video/webm", "audio/webm", "video/x-matroska"], ["webm", "mkv", "weba"]],
    ogg: ["Ogg media", "media", ["audio/ogg", "video/ogg", "application/ogg"], ["ogg", "ogv", "oga", "opus"]],
    mp3: ["MP3 audio", "media", ["audio/mpeg", "audio/mp3"], ["mp3"]],
    wav: ["WAV audio", "media", ["audio/wav", "audio/x-wav", "audio/wave"], ["wav"]],
    avi: ["AVI video", "media", ["video/x-msvideo", "video/avi"], ["avi"]],
    flac: ["FLAC audio", "media", ["audio/flac", "audio/x-flac"], ["flac"]],
    woff: ["WOFF font", "font", ["font/woff", "application/font-woff", "application/x-font-woff"], ["woff"]],
    woff2: ["WOFF2 font", "font", ["font/woff2", "application/font-woff2"], ["woff2"]],
    sfnt: ["TrueType/OpenType font", "font", ["font/ttf", "font/otf", "font/sfnt", "font/collection", "application/x-font-ttf"], ["ttf", "otf", "ttc"]],
    pdf: ["PDF document", "document", ["application/pdf"], ["pdf"]],
    zip: ["ZIP archive", "archive", ["application/zip", "application/x-zip-compressed", "application/java-archive", "application/epub+zip", "application/vnd.android.package-archive", "application/x-xpinstall"], ["zip", "jar", "apk", "epub", "xpi", "docx", "xlsx", "pptx", "odt", "ods"]],
    rar: ["RAR archive", "archive", ["application/vnd.rar", "application/x-rar-compressed"], ["rar"]],
    "7z": ["7-Zip archive", "archive", ["application/x-7z-compressed"], ["7z"]],
    gzip: ["gzip archive", "archive", ["application/gzip", "application/x-gzip"], ["gz", "tgz"]],
    bzip2: ["bzip2 archive", "archive", ["application/x-bzip2"], ["bz2"]],
    xz: ["xz archive", "archive", ["application/x-xz"], ["xz"]],
    zstd: ["Zstandard archive", "archive", ["application/zstd"], ["zst"]],
    cab: ["Windows cabinet", "archive", ["application/vnd.ms-cab-compressed"], ["cab"]],
    crx: ["Chrome extension", "program", ["application/x-chrome-extension"], ["crx"]],
    pe: ["Windows program", "program", ["application/x-msdownload", "application/vnd.microsoft.portable-executable", "application/x-dosexec"], ["exe", "dll", "scr", "sys", "com", "msi"]],
    elf: ["Linux program", "program", ["application/x-executable", "application/x-elf", "application/x-sharedlib"], ["so", "elf", "run", "appimage"]],
    macho: ["macOS program", "program", ["application/x-mach-binary"], ["dylib"]],
    wasm: ["WebAssembly program", "program", ["application/wasm"], ["wasm"]],
    lnk: ["Windows shortcut", "program", ["application/x-ms-shortcut"], ["lnk"]],
    script: ["script with an interpreter line", "program", ["text/x-shellscript", "application/x-sh", "text/plain"], ["sh", "py", "pl", "rb"]],
    php: ["PHP code", "program", ["application/x-httpd-php", "text/x-php"], ["php"]],
    ole: ["old Microsoft Office or installer file", "document", ["application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint", "application/x-msi"], ["doc", "xls", "ppt", "msi"]],
    sqlite: ["SQLite database", "data", ["application/vnd.sqlite3", "application/x-sqlite3"], ["sqlite", "db", "sqlite3"]],
    html: ["web page (HTML)", "page", ["text/html", "application/xhtml+xml"], ["html", "htm", "xhtml", "php", "asp", "aspx", "jsp"]],
    xml: ["XML text", "text", ["text/xml", "application/xml", "application/rss+xml", "application/atom+xml"], ["xml", "rss", "xsd", "xmp"]],
    json: ["JSON text", "text", ["application/json", "application/manifest+json", "application/ld+json", "text/json"], ["json", "map", "webmanifest"]],
    text: ["plain text", "text", ["text/plain", "text/css", "text/javascript", "application/javascript", "application/x-javascript", "text/csv", "text/markdown"], ["txt", "css", "js", "mjs", "csv", "md", "log", "ini", "yml", "yaml", "py", "sh", "ts"]],
    empty: ["nothing at all (0 bytes)", "empty", [], []],
    unknown: ["unrecognised data", "unknown", [], []],
  };
  const FAMILY_WORD = { image: "a picture", svg: "an SVG picture", media: "video or audio", font: "a font", document: "a document", archive: "an archive",
    program: "a program", page: "a web page", text: "text", data: "a database", empty: "an empty file", unknown: "unrecognised data" };
  const MIME_KIND = new Map(), EXT_KIND = new Map();
  for (const [k, [, , mimes, exts]] of Object.entries(KINDS)) {
    for (const m of mimes) { if (!MIME_KIND.has(m)) { MIME_KIND.set(m, k); } }
    for (const e of exts) { if (!EXT_KIND.has(e)) { EXT_KIND.set(e, k); } }
  }
  const familyOfMime = (m) => {
    const k = MIME_KIND.get(m);
    if (k) { return KINDS[k][1]; }
    const top = m.split("/")[0];
    return { image: "image", video: "media", audio: "media", font: "font", text: "text" }[top] || null;
  };

  const SIGNATURES = [
    [0, "\xff\xd8\xff", "jpeg"], [0, "\x89PNG\r\n\x1a\n", "png"], [0, "GIF87a", "gif"], [0, "GIF89a", "gif"],
    [0, "II*\0", "tiff"], [0, "MM\0*", "tiff"], [0, "II+\0", "tiff"], [0, "MM\0+", "tiff"], [0, "8BPS\0", "psd"], [0, "\xff\x0a", "jxl"], [0, "\0\0\0\x0cJXL \r\n\x87\n", "jxl"],
    [0, "\0\0\0\x0cjP  \r\n\x87\n", "jp2"], [0, "%PDF-", "pdf"], [0, "PK\x03\x04", "zip"], [0, "PK\x05\x06", "zip"],
    [0, "Rar!\x1a\x07", "rar"], [0, "7z\xbc\xaf\x27\x1c", "7z"], [0, "\x1f\x8b\x08", "gzip"], [0, "\xfd7zXZ\0", "xz"],
    [0, "\x28\xb5\x2f\xfd", "zstd"], [0, "MSCF\0\0\0\0", "cab"], [0, "Cr24", "crx"], [0, "\x7fELF", "elf"], [0, "\0asm", "wasm"],
    [0, "\xcf\xfa\xed\xfe", "macho"], [0, "\xce\xfa\xed\xfe", "macho"], [0, "L\0\0\0\x01\x14\x02\0", "lnk"],
    [0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"], [0, "SQLite format 3\0", "sqlite"], [0, "\x1aE\xdf\xa3", "webm"],
    [0, "OggS\0", "ogg"], [0, "ID3", "mp3"], [0, "fLaC", "flac"], [0, "wOFF", "woff"], [0, "wOF2", "woff2"], [0, "OTTO", "sfnt"],
    [0, "ttcf", "sfnt"], [0, "\0\x01\0\0\0", "sfnt"], [0, "#!", "script"],
  ];
  const isPe = (b, o = 0) => {
    if (!at(b, o, "MZ") || o + 64 > b.length) { return false; }
    const e = u32le(b, o + 60);
    return e < 1048576 && at(b, o + e, "PE\0\0");
  };
  const decodeText = (b) => {
    if (b[0] === 0xff && b[1] === 0xfe) { return new TextDecoder("utf-16le").decode(b); }
    if (b[0] === 0xfe && b[1] === 0xff) { return new TextDecoder("utf-16be").decode(b); }
    return new TextDecoder("utf-8").decode(b);
  };
  const looksText = (b) => {
    const n = Math.min(b.length, 4096);
    if (n > 1 && ((b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff))) { return true; }
    let odd = 0;
    for (let i = 0; i < n; i++) {
      const v = b[i];
      if (v === 0) { return false; }
      if (v < 9 || (v > 13 && v < 32 && v !== 27)) { odd++; }
    }
    if (odd / n > 0.02) { return false; }
    const s = new TextDecoder("utf-8").decode(b.subarray(0, n));
    return (s.match(/\ufffd/g) || []).length / s.length < 0.1;
  };
  const textKind = (s) => {
    // Skip the byte order mark, XML line, comments and doctype to reach the first real tag.
    let i = 0, doctype = "";
    for (;;) {
      while (i < s.length && /[\s\ufeff]/.test(s[i])) { i++; }
      if (s.startsWith("<!--", i)) { const e = s.indexOf("-->", i); if (e < 0) { break; } i = e + 3; continue; }
      if (/^<\?xml/i.test(s.slice(i, i + 5))) { const e = s.indexOf("?>", i); if (e < 0) { break; } i = e + 2; continue; }
      if (/^<!doctype/i.test(s.slice(i, i + 9))) {
        doctype = (/^<!doctype\s+([\w:-]+)/i.exec(s.slice(i, i + 80)) || [])[1] || "";
        const sq = s.indexOf("[", i), gt = s.indexOf(">", i), close = sq >= 0 && sq < gt ? s.indexOf("]", sq) : -1;
        const e = s.indexOf(">", Math.max(i, close));
        if (e < 0) { break; }
        i = e + 1;
        continue;
      }
      break;
    }
    const rest = s.slice(i, i + 200);
    if (/^<\?php/i.test(rest)) { return "php"; }
    if (/^<(?:[\w-]+:)?svg[\s/>]/i.test(rest) || /^svg$/i.test(doctype)) { return "svg"; }
    if (/^html$/i.test(doctype) || /^<(?:html|head|body|script|title|meta|iframe|div|style|link|base|h1|p|a|table|form|center)[\s/>]/i.test(rest)) { return "html"; }
    if (i > 0 && /^<[\w?!]/.test(rest) && /^\s*\ufeff?<\?xml/i.test(s.slice(0, 60))) { return "xml"; }
    if (/^<[\w-]+:[\w-]+[\s>]/.test(rest) || /^<\?xpacket/.test(rest)) { return "xml"; }
    if (/^[[{]/.test(rest) && /^[[{][\s"'[{\]}\d\-tfn]/.test(rest)) { return "json"; }
    return "text";
  };
  const detect = (b) => {
    if (!b.length) { return "empty"; }
    for (const [off, sig, kind] of SIGNATURES) { if (at(b, off, sig)) { return kind; } }
    if (isPe(b)) { return "pe"; }
    if (at(b, 0, "RIFF")) {
      const t = raw(b, 8, 4);
      if (t === "WEBP") { return "webp"; }
      if (t === "WAVE") { return "wav"; }
      if (t === "AVI ") { return "avi"; }
    }
    if (at(b, 4, "ftyp")) {
      const brands = [raw(b, 8, 4)];
      for (let i = 16; i + 4 <= Math.min(u32be(b, 0), b.length, 256); i += 4) { brands.push(raw(b, i, 4)); }
      if (/^(avif|avis)$/.test(brands[0])) { return "avif"; }
      if (/^(hei[cxms]|hev[cxms]|mif1|msf1)$/.test(brands[0])) { return brands.includes("avif") ? "avif" : "heic"; }
      if (brands[0] === "qt  ") { return "mov"; }
      return "mp4";
    }
    if (/^(moov|mdat|wide|free|skip|styp|moof)$/.test(raw(b, 4, 4))) { return "mp4"; }
    if (b.length > 22 && u16le(b, 0) === 0 && (b[2] === 1 || b[2] === 2) && b[3] === 0 && u16le(b, 4) > 0 && u16le(b, 4) < 256
      && b[9] === 0 && u32le(b, 18) >= 6 + 16 * u16le(b, 4)) { return "ico"; }
    if (at(b, 0, "BM") && b.length > 26 && u32le(b, 14) >= 12 && u32le(b, 14) <= 124) { return "bmp"; }
    if (b[0] === 0xff && (b[1] & 0xe6) === 0xe2 && (b[2] >> 4) !== 15 && ((b[2] >> 2) & 3) !== 3) { return "mp3"; }
    if (at(b, 0, "BZh") && at(b, 4, "1AY&SY")) { return "bzip2"; }
    if (looksText(b)) { return textKind(decodeText(b.subarray(0, 65536))); }
    return "unknown";
  };

  // ==========================================================================
  // 5. EXIF / TIFF
  // ==========================================================================
  const TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4 };
  const TAGS = {
    0x0100: "ImageWidth", 0x0101: "ImageLength", 0x0102: "BitsPerSample", 0x0103: "Compression", 0x0106: "PhotometricInterpretation",
    0x010d: "DocumentName", 0x010e: "ImageDescription", 0x010f: "Make", 0x0110: "Model", 0x0111: "StripOffsets", 0x0112: "Orientation",
    0x0115: "SamplesPerPixel", 0x0116: "RowsPerStrip", 0x0117: "StripByteCounts", 0x011a: "XResolution", 0x011b: "YResolution", 0x0128: "ResolutionUnit",
    0x0131: "Software", 0x0132: "ModifyDate", 0x013b: "Artist", 0x013c: "HostComputer", 0x014a: "SubIFD", 0x0201: "ThumbnailOffset",
    0x0202: "ThumbnailLength", 0x0213: "YCbCrPositioning", 0x02bc: "XMP", 0x8298: "Copyright", 0x83bb: "IPTC", 0x8649: "PhotoshopSettings",
    0x8769: "ExifIFD", 0x8773: "ICC_Profile", 0x8825: "GPS", 0x829a: "ExposureTime", 0x829d: "FNumber", 0x8822: "ExposureProgram", 0x8827: "ISO",
    0x9000: "ExifVersion", 0x9003: "DateTimeOriginal", 0x9004: "CreateDate", 0x9010: "OffsetTime", 0x9011: "OffsetTimeOriginal",
    0x9012: "OffsetTimeDigitized", 0x9101: "ComponentsConfiguration", 0x9201: "ShutterSpeedValue", 0x9202: "ApertureValue", 0x9203: "BrightnessValue", 0x9204: "ExposureBiasValue",
    0x9205: "MaxApertureValue", 0x9206: "SubjectDistance", 0x9207: "MeteringMode", 0x9208: "LightSource", 0x9209: "Flash", 0x920a: "FocalLength", 0x9214: "SubjectArea",
    0x927c: "MakerNote", 0x9286: "UserComment", 0x9290: "SubSecTime", 0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized",
    0x9c9b: "XPTitle", 0x9c9c: "XPComment", 0x9c9d: "XPAuthor", 0x9c9e: "XPKeywords", 0x9c9f: "XPSubject", 0xa000: "FlashpixVersion",
    0xa001: "ColorSpace", 0xa002: "ExifImageWidth", 0xa003: "ExifImageHeight", 0xa005: "InteropIFD", 0xa20e: "FocalPlaneXResolution",
    0xa20f: "FocalPlaneYResolution", 0xa217: "SensingMethod", 0xa301: "SceneType", 0xa401: "CustomRendered", 0xa402: "ExposureMode", 0xa403: "WhiteBalance", 0xa404: "DigitalZoomRatio",
    0xa405: "FocalLengthIn35mm", 0xa406: "SceneCaptureType", 0xa420: "ImageUniqueID", 0xa430: "CameraOwnerName", 0xa431: "BodySerialNumber", 0xa432: "LensSpecification",
    0xa433: "LensMake", 0xa434: "LensModel", 0xa435: "LensSerialNumber", 0xa460: "CompositeImage", 0xc612: "DNGVersion", 0xc614: "UniqueCameraModel", 0xc62f: "CameraSerialNumber",
    0xc68b: "OriginalRawFileName", 0xea1c: "Padding", 0xea1d: "OffsetSchema",
  };
  const GPS_TAGS = { 0: "GPSVersionID", 1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude", 5: "GPSAltitudeRef", 6: "GPSAltitude",
    7: "GPSTimeStamp", 12: "GPSSpeedRef", 13: "GPSSpeed", 16: "GPSImgDirectionRef", 17: "GPSImgDirection", 18: "GPSMapDatum", 23: "GPSDestBearingRef", 24: "GPSDestBearing", 27: "GPSProcessingMethod",
    28: "GPSAreaInformation", 29: "GPSDateStamp", 31: "GPSHPositioningError" };
  const POINTERS = { 0x8769: "ExifIFD", 0x8825: "GPS", 0xa005: "InteropIFD", 0x014a: "SubIFD" };

  // base: where the TIFF header starts. All offsets inside are relative to it.
  const walkTiff = (b, base = 0, end = b.length) => {
    const le = at(b, base, "II"), magic = le ? u16le(b, base + 2) : u16be(b, base + 2);
    if (base + 8 > end || (!le && !at(b, base, "MM")) || magic !== 42) { return null; }
    const r16 = (o) => (le ? u16le(b, o) : u16be(b, o)), r32 = (o) => (le ? u32le(b, o) : u32be(b, o));
    const ifds = {}, seen = new Set(), problems = [], queue = [["IFD0", base + r32(base + 4)]];
    let chain = 0, tags = 0, loops = 0;
    while (queue.length && Object.keys(ifds).length < LIMITS.ifds) {
      const [label, off] = queue.shift();
      if (seen.has(off)) { loops++; continue; }
      seen.add(off);
      if (off < base + 8 || off + 2 > end) { problems.push(`${label} points outside the block`); continue; }
      const n = r16(off), entries = {};
      let name = label;
      for (let k = 2; ifds[name]; k++) { name = `${label} ${k}`; }
      ifds[name] = entries;
      if (off + 2 + n * 12 > end) { problems.push(`${name} claims ${n} tags but is cut short`); }
      for (let k = 0; k < n && off + 14 + 12 * k <= end && tags < LIMITS.tags; k++, tags++) {
        const e = off + 2 + 12 * k, tag = r16(e), type = r16(e + 2), count = r32(e + 4);
        const unit = TYPE_SIZE[type];
        if (!unit) { continue; }
        const bytes = unit * count, pos = bytes <= 4 ? e + 8 : base + r32(e + 8);
        const data = pos < end ? b.subarray(pos, Math.min(end, pos + Math.min(bytes, LIMITS.tagBytes))) : new Uint8Array(0);
        const names = label === "GPS" ? GPS_TAGS : TAGS;
        const key = names[tag] || `0x${tag.toString(16).padStart(4, "0")}`;
        const entry = { tag, type, count, offset: pos, bytes, value: tiffValue(data, le, type, count, unit, tag) };
        if (data.length < bytes && bytes <= LIMITS.tagBytes) { entry.cut_short = true; }
        if (!(key in entries)) { entries[key] = entry; }
        if (POINTERS[tag]) {
          for (const p of [entry.value].flat()) { if (typeof p === "number" && queue.length < LIMITS.ifds) { queue.push([POINTERS[tag], base + p]); } }
        }
      }
      const next = off + 2 + 12 * n;
      if (/^IFD/.test(label) && next + 4 <= end && r32(next)) { queue.push([`IFD${++chain}`, base + r32(next)]); }
    }
    if (loops) { problems.push("directories point back at each other (a loop); each was read once"); }
    return { offset: base, byte_order: le ? "little-endian (II)" : "big-endian (MM)", ifds, problems };
  };
  const tiffValue = (d, le, type, count, unit, tag) => {
    if (type === 2) { return human(d); }
    if (tag === 0x9286 && d.length >= 8) {
      const head = raw(d, 0, 8), body = d.subarray(8);
      if (head.startsWith("UNICODE")) { return trimNul(new TextDecoder(le ? "utf-16le" : "utf-16be").decode(body)); }
      return human(body);
    }
    if (tag >= 0x9c9b && tag <= 0x9c9f) { return trimNul(new TextDecoder("utf-16le").decode(d)); }
    if (type === 7 || ((type === 1 || type === 6) && count > 8)) {
      const s = d.length && d.length <= 64 && looksText(d) ? human(d) : "";
      return s || { bytes: count, hex: toHex(d, 32) };
    }
    const dv = new DataView(d.buffer, d.byteOffset, d.length), vals = [];
    for (let k = 0; k < Math.min(count, 64) && (k + 1) * unit <= d.length; k++) {
      const o = k * unit;
      if (type === 1) { vals.push(d[o]); }
      else if (type === 6) { vals.push(dv.getInt8(o)); }
      else if (type === 3) { vals.push(dv.getUint16(o, le)); }
      else if (type === 8) { vals.push(dv.getInt16(o, le)); }
      else if (type === 4 || type === 13) { vals.push(dv.getUint32(o, le)); }
      else if (type === 9) { vals.push(dv.getInt32(o, le)); }
      else if (type === 11) { vals.push(dv.getFloat32(o, le)); }
      else if (type === 12) { vals.push(dv.getFloat64(o, le)); }
      else {
        const [x, y] = type === 5 ? [dv.getUint32(o, le), dv.getUint32(o + 4, le)] : [dv.getInt32(o, le), dv.getInt32(o + 4, le)];
        vals.push(y ? +(x / y).toPrecision(12) : null);
      }
    }
    return vals.length === 1 ? vals[0] : vals;
  };
  const gpsOf = (tiff) => {
    const g = tiff.ifds.GPS, v = (k) => (g && g[k] ? g[k].value : null);
    const degrees = (x, ref) => {
      const [d, m = 0, s = 0] = [x].flat();
      return typeof d === "number" ? (d + (m || 0) / 60 + (s || 0) / 3600) * (/^[SW]/i.test(ref || "") ? -1 : 1) : NaN;
    };
    const lat = degrees(v("GPSLatitude"), v("GPSLatitudeRef")), lon = degrees(v("GPSLongitude"), v("GPSLongitudeRef"));
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) { return null; }
    const out = { latitude: +lat.toFixed(6), longitude: +lon.toFixed(6) };
    if (typeof v("GPSAltitude") === "number") { out.altitude_m = +(v("GPSAltitude") * (v("GPSAltitudeRef") === 1 ? -1 : 1)).toFixed(1); }
    if (v("GPSDateStamp")) { out.utc = `${v("GPSDateStamp")} ${[v("GPSTimeStamp")].flat().map((x) => String(Math.floor(x || 0)).padStart(2, "0")).join(":")}`; }
    return out;
  };
  const addTiff = (ctx, b, base, end, where) => {
    const t = walkTiff(b, base, end), here = (e) => (b === ctx.b && e ? [e.offset, e.offset + e.bytes] : null);
    if (!t) { ctx.add("note", "exif", "exif-unreadable", `EXIF block in ${where} could not be read`, toHex(b.subarray(base, base + 16))); return null; }
    t.where = where;
    t.in_file = b === ctx.b;
    const gps = gpsOf(t);
    if (gps) { t.gps = gps; }
    const one = t.ifds.IFD1;
    if (one && one.ThumbnailOffset && one.ThumbnailLength) {
      const s = base + one.ThumbnailOffset.value, e = s + one.ThumbnailLength.value;
      if (s < end && e <= end && at(b, s, "\xff\xd8\xff")) {
        const f = jpegSize(b, s, e);
        t.thumbnail = { offset: s, length: e - s, ...f };
        if (b === ctx.b) { ctx.region(s, e, "the EXIF thumbnail", "known"); ctx.carve("EXIF thumbnail", s, e, "jpg"); }
      }
    }
    ctx.rec.exif.push(t);
    const all = Object.assign({}, ...Object.values(t.ifds).reverse());
    const say = (sev, code, key, label) => {
      const v = all[key] && all[key].value;
      if (v !== undefined && v !== null && v !== "" && !(typeof v === "object" && !Array.isArray(v))) { ctx.add(sev, "exif", code, `${label}: ${v}`, where, here(all[key])); }
    };
    if (gps) {
      ctx.add("high", "exif", "gps", `GPS position: ${gps.latitude}, ${gps.longitude}`, [gps.altitude_m !== undefined ? `${gps.altitude_m} m above sea level` : "", gps.utc ? `${gps.utc} UTC` : ""].filter(Boolean).join(", "), here(t.ifds.GPS.GPSLatitude));
    } else if (t.ifds.GPS) { ctx.add("note", "exif", "gps-empty", "GPS block present, without a usable position"); }
    for (const [k, l] of [["Make", "Camera make"], ["Model", "Camera model"], ["BodySerialNumber", "Camera serial number"], ["CameraSerialNumber", "Camera serial number"], ["LensSerialNumber", "Lens serial number"],
      ["CameraOwnerName", "Camera owner"], ["Artist", "Artist"], ["XPAuthor", "Author"], ["HostComputer", "Computer"], ["ImageUniqueID", "Unique image ID"], ["OriginalRawFileName", "Original file name"]]) { say("high", "exif-identity", k, l); }
    for (const [k, l] of [["DateTimeOriginal", "Taken"], ["ModifyDate", "Last changed"], ["Software", "Software"], ["LensModel", "Lens"], ["Copyright", "Copyright"], ["ImageDescription", "Description"], ["DocumentName", "Document name"],
      ["XPTitle", "Title"], ["XPComment", "Comment"], ["XPKeywords", "Keywords"], ["XPSubject", "Subject"], ["UserComment", "User comment"]]) { say("note", "exif-detail", k, l); }
    if (all.DateTimeOriginal && all.ModifyDate && String(all.DateTimeOriginal.value) !== String(all.ModifyDate.value)) {
      const [was, now] = [clock(all.DateTimeOriginal.value), clock(all.ModifyDate.value)], back = was && now && now.ms < was.ms - 1000;
      ctx.add("note", back ? "conflict" : "exif", back ? "conflict-order" : "exif-edited", back ? "Changed before it was taken, according to its own dates" : "The file was changed after the picture was taken", back ? `Taken ${all.DateTimeOriginal.value}, changed ${all.ModifyDate.value}. A wrong clock, or edited dates.` : `${all.DateTimeOriginal.value} -> ${all.ModifyDate.value}`, here(all.ModifyDate));
    }
    if (all.MakerNote) {
      const note = all.MakerNote, m = addMaker(ctx, b, base, end, t.byte_order[0] === "l", note, all.Make && all.Make.value, "maker's notes");
      if (m) { t.maker = m; }
      if (!m || (!Object.keys(m.tags).length && m.vendor !== "Google")) { ctx.add("note", "exif", "makernote", `Maker's private notes: ${size(note.bytes)}`, m && m.unnamed ? `${m.unnamed} tags from ${m.vendor}, none that this recognises. ExifTool on the desktop can read them.` : "In a form this can't read. ExifTool on the desktop may.", here(note)); }
    }
    for (const p of t.problems) { ctx.add("note", "exif", "exif-odd", p, where); }
    return t;
  };

  // ==========================================================================
  // 6. IPTC, Photoshop blocks, ICC
  // ==========================================================================
  const IPTC = { "1:90": "CodedCharacterSet", "2:0": "RecordVersion", "2:5": "ObjectName", "2:25": "Keywords", "2:40": "Instructions", "2:55": "DateCreated", "2:60": "TimeCreated", "2:65": "OriginatingProgram",
    "2:80": "Byline", "2:85": "BylineTitle", "2:90": "City", "2:92": "Sublocation", "2:95": "State", "2:101": "Country", "2:103": "JobId", "2:105": "Headline", "2:110": "Credit", "2:115": "Source",
    "2:116": "Copyright", "2:118": "Contact", "2:120": "Caption", "2:122": "CaptionWriter" };
  const addIptc = (ctx, d, where) => {
    for (let p = 0; p + 5 <= d.length && d[p] === 0x1c;) {
      let len = u16be(d, p + 3), head = 5;
      if (len & 0x8000) {
        const n = len & 0x7fff;
        if (n > 4 || p + 5 + n > d.length) { break; }
        len = 0;
        for (let k = 0; k < n; k++) { len = len * 256 + d[p + 5 + k]; }
        head += n;
      }
      if (p + head + len > d.length) { ctx.add("note", "iptc", "iptc-odd", "IPTC block is cut short", where); break; }
      const id = `${d[p + 1]}:${d[p + 2]}`, v = d.subarray(p + head, p + head + len);
      const value = id === "2:0" ? String(u16be(v, 0)) : id === "1:90" ? toHex(v) : human(v);
      keep(ctx.rec.iptc, { id, name: IPTC[id] || id, value, at: ctx.spot(v) });
      p += head + len;
      if (id === "2:0" || id === "1:90" || !value) { continue; }
      const fb = /FBMD[0-9A-Fa-f]+/.exec(value);
      if (fb) {
        ctx.add("high", "platform", "facebook-id", "Facebook/Instagram tracking ID", `${fb[0]} in IPTC ${IPTC[id] || id}. Copies of the same upload carry the same ID.`, ctx.spot(v));
      } else { ctx.add(/^2:(80|90|92|118)$/.test(id) ? "high" : "note", "iptc", "iptc", `${IPTC[id] || `IPTC ${id}`}: ${value}`, where, ctx.spot(v)); }
    }
  };
  const IRB = { 0x03ed: "ResolutionInfo", 0x0404: "IPTC", 0x0406: "JPEG quality", 0x0409: "Thumbnail (old)", 0x040a: "Copyright flag", 0x040b: "URL", 0x040c: "Thumbnail", 0x040f: "ICC profile", 0x0414: "Document ID seed",
    0x041b: "Workflow URL", 0x041e: "URL list", 0x0421: "Version info", 0x0422: "EXIF", 0x0424: "XMP", 0x0425: "IPTC digest", 0x043e: "Auto-save path", 0x043f: "Auto-save format" };
  const addPhotoshop = (ctx, b, from, to) => {
    const out = [];
    for (let p = from; p + 12 <= to && at(b, p, "8BIM");) {
      const id = u16be(b, p + 4), nl = b[p + 6];
      let q = p + 7 + nl + ((nl + 1) % 2);
      const n = u32be(b, q);
      q += 4;
      if (q + n > to) { ctx.add("note", "photoshop", "irb-odd", "Photoshop block is cut short"); break; }
      const d = b.subarray(q, q + n);
      if (out.length < LIMITS.keep) { out.push({ id: `0x${id.toString(16).padStart(4, "0")}`, name: IRB[id] || "other", bytes: n, offset: q }); }
      if (id === 0x0404) { addIptc(ctx, d, "Photoshop block"); }
      else if (id === 0x0424) { addXmp(ctx, human(d, LIMITS.inflate), "Photoshop block", d); }
      else if (id === 0x0409 || id === 0x040c) {
        ctx.add("note", "photoshop", "irb-thumbnail", `Photoshop thumbnail, ${u32be(d, 4)} x ${u32be(d, 8)}`, "May show an earlier version of the picture.", ctx.spot(d));
        if (at(d, 28, "\xff\xd8\xff")) { ctx.region(q + 28, q + n, "the Photoshop thumbnail", "known"); ctx.carve("Photoshop thumbnail", q + 28, q + n, "jpg"); }
      } else if (id === 0x040b || id === 0x041b || id === 0x043e) { ctx.add("high", "photoshop", "irb-path", `${IRB[id]}: ${human(d)}`, "", ctx.spot(d)); }
      else if (id === 0x0421 && d.length > 13) {
        const n1 = u32be(d, 5);
        if (n1 < 200) { ctx.add("note", "photoshop", "irb-writer", `Written by ${trimNul(new TextDecoder("utf-16be").decode(d.subarray(9, 9 + n1 * 2)))}`, "", ctx.spot(d)); }
      }
      p = q + n + (n % 2);
    }
    ctx.rec.photoshop.push(...out);
    if (out.length) { ctx.add("info", "photoshop", "irb", `${out.length} Photoshop block(s)`, [...new Set(out.map((r) => r.name))].join(", ")); }
  };
  const addIcc = (ctx, d, where) => {
    if (d.length < 132 || !at(d, 36, "acsp")) { ctx.add("note", "colour", "icc-odd", "Colour profile does not look like one", where); return; }
    const out = { where, bytes: d.length, colour_space: raw(d, 16, 4).trim(), creator: trimNul(raw(d, 80, 4)),
      created: [u16be(d, 24), u16be(d, 26), u16be(d, 28)].map((x) => String(x).padStart(2, "0")).join("-") };
    for (let i = 0; i < Math.min(u32be(d, 128), 100) && 144 + i * 12 <= d.length; i++) {
      const o = 132 + i * 12, sig = raw(d, o, 4), s = u32be(d, o + 4), n = u32be(d, o + 8);
      if ((sig !== "desc" && sig !== "cprt") || s + n > d.length) { continue; }
      const type = raw(d, s, 4);
      let v = "";
      if (type === "desc") { v = human(d.subarray(s + 12, s + 12 + Math.min(u32be(d, s + 8), 400))); }
      else if (type === "text") { v = human(d.subarray(s + 8, s + n)); }
      else if (type === "mluc" && n >= 28) { v = trimNul(new TextDecoder("utf-16be").decode(d.subarray(s + u32be(d, s + 24), s + u32be(d, s + 24) + Math.min(u32be(d, s + 20), 800)))); }
      out[sig === "desc" ? "description" : "copyright"] = v;
    }
    ctx.rec.icc = out;
    ctx.add("info", "colour", "icc", `Colour profile: ${out.description || out.colour_space}`, `${size(d.length)}, dated ${out.created}${out.creator ? `, creator "${out.creator}"` : ""}. Monitor and editor profiles can hint at the machine used.`, ctx.spot(d));
  };

  // ==========================================================================
  // 7. Tag reader for SVG and XMP. Straight through the text once, and nothing
  //    is ever handed to the browser's own XML or HTML parser.
  // ==========================================================================
  const NAME_RX = /[^\s/>"'=<]+/y, ATTR_RX = /[^\s/>=]+/y, BARE_RX = /[^\s>]*/y;
  const readTags = (t, on, max = LIMITS.svgElements) => {
    const n = t.length;
    let i = 0, elements = 0;
    const until = (s, from) => { const e = t.indexOf(s, from); return e < 0 ? n : e; };
    while (i < n) {
      const lt = until("<", i);
      if (lt > i && on.text) { on.text(t.slice(i, lt)); }
      if (lt >= n) { break; }
      if (t.startsWith("<!--", lt)) { const e = until("-->", lt + 4); if (on.comment) { on.comment(t.slice(lt + 4, e)); } i = e + 3; continue; }
      if (t.startsWith("<![CDATA[", lt)) { const e = until("]]>", lt + 9); if (on.text) { on.text(t.slice(lt + 9, e), true); } i = e + 3; continue; }
      if (t[lt + 1] === "?") { const e = until("?>", lt + 2); if (on.pi) { on.pi(t.slice(lt + 2, e)); } i = e + 2; continue; }
      if (t[lt + 1] === "!") {
        let e = lt + 2, inner = false;
        for (; e < n; e++) {
          const c = t[e];
          if (c === '"' || c === "'") { e = until(c, e + 1); } else if (t.startsWith("<!--", e)) { e = until("-->", e) + 2; }
          else if (c === "[") { inner = true; } else if (c === "]") { inner = false; } else if (c === ">" && !inner) { break; }
        }
        if (on.doctype) { on.doctype(t.slice(lt + 2, e)); }
        i = e + 1;
        continue;
      }
      if (t[lt + 1] === "/") { const e = until(">", lt); if (on.close) { on.close(t.slice(lt + 2, e).trim()); } i = e + 1; continue; }
      NAME_RX.lastIndex = lt + 1;
      const m = NAME_RX.exec(t);
      if (!m) { if (on.text) { on.text("<"); } i = lt + 1; continue; }
      if (++elements > max) { return { elements, complete: false }; }
      const attrs = [];
      i = NAME_RX.lastIndex;
      let self = false;
      while (i < n) {
        const c = t[i];
        if (c === ">") { i++; break; }
        if (c === "<") { break; }
        if (c === "/") { self = t[i + 1] === ">"; i++; continue; }
        if (/\s/.test(c)) { i++; continue; }
        ATTR_RX.lastIndex = i;
        const a = ATTR_RX.exec(t);
        if (!a) { i++; continue; }
        i = ATTR_RX.lastIndex;
        let k = i;
        while (k < n && /\s/.test(t[k])) { k++; }
        let value = "";
        if (t[k] === "=") {
          k++;
          while (k < n && /\s/.test(t[k])) { k++; }
          if (t[k] === '"' || t[k] === "'") { const e = until(t[k], k + 1); value = t.slice(k + 1, e); i = e + 1; }
          else { BARE_RX.lastIndex = k; value = BARE_RX.exec(t)[0]; i = BARE_RX.lastIndex; }
        }
        attrs.push([a[0], value]);
      }
      if (on.open) { on.open(m[0], attrs, self, lt, Math.min(i, n)); }
    }
    return { elements, complete: true };
  };
  const NAMED = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", colon: ":", tab: "\t", newline: "\n", nbsp: "\u00a0", lpar: "(", rpar: ")" };
  const unescapeText = (s, dtd = null, depth = 0) => {
    if (!s.includes("&")) { return s; }
    const out = s.replace(/&(#x[0-9a-f]{1,8}|#\d{1,8}|[\w.:-]{1,64});?/gi, (all, e) => {
      if (e[0] === "#") {
        const n = /^#x/i.test(e) ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
        return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : "";
      }
      if (dtd && dtd.has(e) && depth < 6) { const v = dtd.get(e); return v.length < 4096 ? unescapeText(v, dtd, depth + 1).slice(0, 8192) : v.slice(0, 4096); }
      return NAMED[e.toLowerCase()] || all;
    });
    return out;
  };
  const localName = (s) => s.slice(s.indexOf(":") + 1);

  // ==========================================================================
  // 8. XMP
  // ==========================================================================
  // [field, severity, what to call it]
  const XMP_SAY = new Map([
    ["xmpMM:DocumentID", "note", "Document ID"], ["xmpMM:OriginalDocumentID", "note", "Original document ID"], ["xmpMM:InstanceID", "note", "Instance ID"],
    ["xmpMM:PreservedFileName", "high", "Original file name"], ["photoshop:DocumentAncestors", "note", "IDs of documents pasted into this one"], ["crs:RawFileName", "high", "Raw file name"],
    ["dc:creator", "high", "Creator"], ["dc:rights", "note", "Rights"], ["dc:title", "note", "Title"], ["dc:description", "note", "Description"], ["dc:subject", "note", "Keywords"],
    ["aux:SerialNumber", "high", "Camera serial number"], ["exifEX:BodySerialNumber", "high", "Camera serial number"], ["aux:OwnerName", "high", "Camera owner"], ["exifEX:CameraOwnerName", "high", "Camera owner"],
    ["aux:LensSerialNumber", "high", "Lens serial number"], ["tiff:Make", "note", "Camera make"], ["tiff:Model", "note", "Camera model"], ["aux:Lens", "note", "Lens"],
    ["exif:GPSLatitude", "high", "Latitude"], ["exif:GPSLongitude", "high", "Longitude"], ["Iptc4xmpExt:PersonInImage", "high", "Person in the picture"], ["mwg-rs:Name", "high", "Tagged face or region"],
    ["MPReg:PersonDisplayName", "high", "Tagged person"], ["Iptc4xmpCore:Location", "high", "Location"], ["photoshop:City", "high", "City"], ["photoshop:Country", "note", "Country"], ["photoshop:Credit", "note", "Credit"],
    ["photoshop:Source", "note", "Source"], ["photoshop:Instructions", "note", "Instructions"], ["photoshop:TransmissionReference", "note", "Job ID"], ["xmp:CreatorTool", "note", "Made with"], ["xmp:CreateDate", "note", "Created"], ["xmp:ModifyDate", "note", "Changed"],
    ["GCamera:MotionPhoto", "note", "Google motion photo"], ["GCamera:MicroVideo", "note", "Google motion photo"], ["GCamera:BurstID", "high", "Burst ID"], ["GDepth:Format", "note", "Depth map"], ["HDRGainMap:Version", "info", "HDR gain map"],
    ["digiKam:TagsList", "note", "digiKam tags"], ["lr:hierarchicalSubject", "note", "Lightroom keywords"], ["Attrib:Ads", "note", "Ad attribution"], ["Attrib:ExtId", "high", "Attribution ID"], ["Attrib:FbId", "high", "Facebook ID"],
  ].map(([k, ...v]) => [k, v]));
  const BLANK_IDS = /5d20892493bfdb11914a8590d31508c8|65e6390686cf11dba6e2d887ceacb407/i;
  const readXmp = (text) => {
    const fields = new Map(), stack = [], agents = new Set(), derived = [];
    let steps = 0;
    const put = (k, v) => { v = unescapeText(v).trim(); if (!v) { return; } if (!fields.has(k)) { if (fields.size >= LIMITS.keep) { return; } fields.set(k, []); } const a = fields.get(k); if (a.length < 50 && !a.includes(v)) { a.push(v); } };
    const owner = () => { for (let i = stack.length - 1; i >= 0; i--) { if (!/^(rdf|x):/.test(stack[i])) { return stack[i]; } } return null; };
    const r = readTags(text, {
      open(name, attrs, self) {
        if (!self && stack.length < 256) { stack.push(name); }
        for (const [k, v] of attrs) {
          if (/^(xmlns|rdf|xml|x)\b/.test(k) && k !== "rdf:resource") { continue; }
          if (k === "stEvt:action") { steps++; } else if (k === "stEvt:softwareAgent") { agents.add(unescapeText(v)); }
          else if (/^stRef:/.test(k)) { derived.push(`${localName(k)}=${unescapeText(v)}`); } else if (k === "rdf:resource") { if (owner()) { put(owner(), v); } } else { put(k, v); }
        }
      },
      close(name) { const i = stack.lastIndexOf(name); if (i >= 0) { stack.length = i; } },
      text(s) {
        if (!s.trim()) { return; }
        const k = owner();
        if (k === "stEvt:action") { steps++; } else if (k === "stEvt:softwareAgent") { agents.add(unescapeText(s)); }
        else if (k && /^stRef:/.test(k)) { derived.push(`${localName(k)}=${s.trim()}`); } else if (k) { put(k, s); }
      },
    }, 50000);
    return { characters: text.length, fields: Object.fromEntries(fields), history_steps: steps, history_software: [...agents].slice(0, 20), derived_from: [...new Set(derived)].slice(0, 20), complete: r.complete };
  };
  // Version-1 IDs carry the moment they were made, counted in 100 ns steps since 1582, and a slot for the network card's address.
  const idTime = (text) => {
    const m = /([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})/i.exec(text);
    if (!m) { return null; }
    const swap = (h) => h.match(/../g).reverse().join("");
    // Some programs write the first three groups back to front.
    for (const [lo, mid, hi] of [[m[1], m[2], m[3]], [swap(m[1]), swap(m[2]), swap(m[3])]]) {
      if (hi[0] !== "1" || !/[89ab]/i.test(m[4][0])) { continue; }
      const ms = Number(BigInt(`0x${hi.slice(1)}${mid}${lo}`) / 10000n) - 12219292800000;
      if (ms < 788918400000 || ms > Date.now() + 864e5) { continue; }
      const first = parseInt(m[5].slice(0, 2), 16);
      return { when: `${new Date(ms).toISOString().slice(0, 19).replace("T", " ")} UTC`, machine: m[5].toLowerCase(), real_card: (first & 3) === 0 && !/^0+$/.test(m[5]) };
    }
    return null;
  };
  // Where a piece of text sits in the raw bytes, or null.
  const locate = (b, text, from = 0, to = b.length) => {
    const want = new TextEncoder().encode(text.length > 200 ? text.slice(0, 200) : text);
    const i = want.length ? find(b, want, from, to) : -1;
    return i < 0 ? null : [i, i + want.length];
  };
  const addXmp = (ctx, text, where, src = null) => {
    const home = src && ctx.spot(src), here = (v) => (home ? locate(ctx.b, v, home[0], home[1]) : null);
    const x = { where, ...readXmp(text) };
    const twin = ctx.rec.xmp.some((o) => JSON.stringify(o.fields) === JSON.stringify(x.fields));
    if (twin || ctx.rec.xmp.length >= 20) { return; }
    ctx.rec.xmp.push(x);
    for (const [k, vals] of Object.entries(x.fields)) {
      if (/DigitalSourceType$/.test(k)) {
        const kinds = vals.map((v) => v.split("/").pop());
        ctx.add(sourceLabel(kinds)[0], "xmp", "source-type", sourceLabel(kinds)[1], kinds.join(", "), here(vals[0]));
        continue;
      }
      const say = XMP_SAY.get(k);
      if (!say) { continue; }
      const v = vals.join("; ");
      if (/DocumentID$/.test(k) && BLANK_IDS.test(v.replace(/-/g, ""))) { ctx.add("info", "xmp", "xmp-template", "Document ID from a blank Adobe template", "Shared by many unrelated files."); continue; }
      ctx.add(say[0], "xmp", "xmp", `${say[1]}: ${v}`, where, here(vals[0]));
    }
    const far = (x.fields["dcterms:provenance"] || []).find((v) => /^https?:/i.test(v));
    if (far) { ctx.add("note", "xmp", "c2pa-elsewhere", `Its Content Credentials are kept on a server: ${cleanAddress(far)}`, "The file only holds the address. Opening it tells that server you asked.", here(far)); }
    const crs = Object.keys(x.fields).filter((k) => k.startsWith("crs:")).length;
    if (crs > 5) { ctx.add("note", "xmp", "xmp-raw-settings", `${crs} Lightroom/Camera Raw settings`, "How someone edits is a fingerprint too."); }
    if (x.history_steps) { ctx.add("note", "xmp", "xmp-history", `Edit history: ${x.history_steps} step(s)`, x.history_software.join(", ")); }
    if (x.derived_from.length) { const from = (x.derived_from.find((d) => /^documentID=/.test(d)) || x.derived_from[0]).replace(/^\w+=/, ""); ctx.add("note", "xmp", "xmp-derived", `Made from: ${from}`, "The ID of the file this one came from. Files with the same source share it.", here(from)); }
    const pick = (list, rx) => list.find((v) => rx.test(v)), own = x.fields["xmpMM:DocumentID"] || x.fields["xmpMM:InstanceID"] || [];
    const dates = [["Source file created", (pick(x.derived_from, /^documentID=/) || x.derived_from[0] || "").replace(/^\w+=/, "")], ["This version created", own[0] || ""]];
    let card = "";
    for (const [label, id] of dates) {
      const t = BLANK_IDS.test(id.replace(/-/g, "")) ? null : idTime(id);
      if (!t) { continue; }
      (x.id_dates ||= []).push({ id, ...t });
      ctx.add("note", "xmp", "id-date", `${label}: ${t.when}`, "Read from the time built into its ID. It trusts that computer's clock.", here(id));
      if (t.real_card) { card = t.machine; }
    }
    if (card) { ctx.add("note", "xmp", "id-machine", `The ID may hold a network card's address: ${card.match(/../g).join(":")}`, "If it does, it points to one particular computer.", here(x.id_dates[0].id)); }
  };
  // ==========================================================================
  // 9a. Checking signatures. Plain JS on purpose: the browser's own crypto is
  //     missing on http:// pages, and a check must not depend on the page.
  //     Only public values pass through here, so timing doesn't matter.
  // ==========================================================================
  const big = (b) => (b.length ? BigInt(`0x${toHex(b)}`) : 0n);
  const bigBytes = (n, len) => { const h = n.toString(16).padStart(len * 2, "0"); return Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16)); };
  const mod = (a, m) => { const r = a % m; return r < 0n ? r + m : r; };
  const power = (x, e, m) => { let r = 1n; x = mod(x, m); for (; e > 0n; e >>= 1n) { if (e & 1n) { r = (r * x) % m; } x = (x * x) % m; } return r; };
  const inverse = (a, m) => { let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1]; } return mod(s0, m); };
  const join = (...parts) => { const o = new Uint8Array(parts.reduce((n, x) => n + x.length, 0)); parts.reduce((k, x) => { o.set(x, k); return k + x.length; }, 0); return o; };
  // SHA-384 and SHA-512. The constants are roots of primes, so they are worked out instead of typed in.
  const root = (n, k) => { let x = 1n << BigInt(Math.ceil(n.toString(2).length / k)); for (;;) { const y = ((BigInt(k) - 1n) * x + n / x ** BigInt(k - 1)) / BigInt(k); if (y >= x) { return x; } x = y; } };
  const W64 = (1n << 64n) - 1n;
  let wide = null;
  const sha512js = (b, short) => {
    if (!wide) {
      const p = [];
      for (let n = 2; p.length < 80; n++) { if (p.every((q) => n % q)) { p.push(n); } }
      const half = (v) => [Number(v >> 32n) | 0, Number(v & 0xffffffffn) | 0];
      wide = { k: p.map((x) => half(root(BigInt(x) << 192n, 3) & W64)), a: p.slice(0, 8).map((x) => half(root(BigInt(x) << 128n, 2) & W64)), b: p.slice(8, 16).map((x) => half(root(BigInt(x) << 128n, 2) & W64)) };
    }
    const H = (short ? wide.b : wide.a).map((x) => [...x]), tail = new Uint8Array(((b.length + 17 + 127) >> 7) * 128 - (b.length & ~127)), dv = new DataView(tail.buffer);
    tail.set(b.subarray(b.length & ~127)); tail[b.length & 127] = 0x80;
    dv.setUint32(tail.length - 8, Math.floor(b.length / 536870912)); dv.setUint32(tail.length - 4, (b.length << 3) >>> 0);
    const wh = new Int32Array(80), wl = new Int32Array(80);
    const round = (d, o) => {
      for (let i = 0; i < 16; i++) { wh[i] = u32be(d, o + i * 8); wl[i] = u32be(d, o + i * 8 + 4); }
      for (let i = 16; i < 80; i++) {
        const xh = wh[i - 15], xl = wl[i - 15], yh = wh[i - 2], yl = wl[i - 2];
        const ah = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7), al = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
        const ch = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6), cl = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));
        const lo = (wl[i - 16] >>> 0) + (al >>> 0) + (wl[i - 7] >>> 0) + (cl >>> 0);
        wl[i] = lo; wh[i] = wh[i - 16] + ah + wh[i - 7] + ch + Math.floor(lo / 4294967296);
      }
      const s = H.map((x) => [...x]);
      for (let i = 0; i < 80; i++) {
        const [a, p, c, e, f, g, j, k] = s;
        const e1h = ((f[0] >>> 14) | (f[1] << 18)) ^ ((f[0] >>> 18) | (f[1] << 14)) ^ ((f[1] >>> 9) | (f[0] << 23)), e1l = ((f[1] >>> 14) | (f[0] << 18)) ^ ((f[1] >>> 18) | (f[0] << 14)) ^ ((f[0] >>> 9) | (f[1] << 23));
        const l1 = (k[1] >>> 0) + (e1l >>> 0) + (((f[1] & g[1]) ^ (~f[1] & j[1])) >>> 0) + (wide.k[i][1] >>> 0) + (wl[i] >>> 0);
        const h1 = (k[0] + e1h + ((f[0] & g[0]) ^ (~f[0] & j[0])) + wide.k[i][0] + wh[i] + Math.floor(l1 / 4294967296)) | 0, t = l1 >>> 0;
        const e0h = ((a[0] >>> 28) | (a[1] << 4)) ^ ((a[1] >>> 2) | (a[0] << 30)) ^ ((a[1] >>> 7) | (a[0] << 25)), e0l = ((a[1] >>> 28) | (a[0] << 4)) ^ ((a[0] >>> 2) | (a[1] << 30)) ^ ((a[0] >>> 7) | (a[1] << 25));
        const l2 = t + (e0l >>> 0) + (((a[1] & p[1]) ^ (a[1] & c[1]) ^ (p[1] & c[1])) >>> 0), h2 = h1 + e0h + ((a[0] & p[0]) ^ (a[0] & c[0]) ^ (p[0] & c[0])) + Math.floor(l2 / 4294967296);
        const l3 = (e[1] >>> 0) + t;
        s.pop(); s.unshift([h2 | 0, l2 | 0]); s[4] = [(e[0] + h1 + Math.floor(l3 / 4294967296)) | 0, l3 | 0]; s[5] = f; s[6] = g; s[7] = j;
      }
      s.forEach((x, i) => { const l = (H[i][1] >>> 0) + (x[1] >>> 0); H[i] = [(H[i][0] + x[0] + Math.floor(l / 4294967296)) | 0, l | 0]; });
    };
    for (let o = 0; o + 128 <= b.length; o += 128) { round(b, o); }
    for (let o = 0; o < tail.length; o += 128) { round(tail, o); }
    const out = new Uint8Array(64), w = new DataView(out.buffer);
    H.forEach((x, i) => { w.setInt32(i * 8, x[0]); w.setInt32(i * 8 + 4, x[1]); });
    return short ? out.slice(0, 48) : out;
  };
  const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
  const digestJs = (bits, b) => (bits === 160 ? fromHex(sha1js(b)) : bits === 256 ? fromHex(sha256js(b)) : sha512js(b, bits === 384));
  // For whole files: the browser's version when there is one, because it is much faster.
  const digest = async (bits, b) => {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (subtle && b.length > 4096) { try { return new Uint8Array(await subtle.digest(`SHA-${bits}`, b)); } catch { /* use the JS version */ } }
    return digestJs(bits, b);
  };

  const CURVES = Object.fromEntries([
    ["1.2.840.10045.3.1.7", "P-256", 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n, "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"],
    ["1.3.132.0.34", "P-384", 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n, "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"],
    ["1.3.132.0.35", "P-521", 2n ** 521n - 1n, "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00", "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650", "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"],
  ].map(([oid, name, p, ...r]) => { const [b, x, y, n] = r.map((h) => BigInt(`0x${h}`)); return [oid, { name, p, b, x, y, n, len: Math.ceil(n.toString(16).length / 2) }]; }));
  // Points are [X, Y, Z] with x = X/Z^2, y = Y/Z^3.
  const twice = (P, p) => {
    const [X, Y, Z] = P;
    if (!Z || !Y) { return [1n, 1n, 0n]; }
    const d = (Z * Z) % p, g = (Y * Y) % p, b = (X * g) % p, a = mod(3n * (X - d) * (X + d), p), x = mod(a * a - 8n * b, p);
    return [x, mod(a * (4n * b - x) - 8n * g * g, p), mod(2n * Y * Z, p)];
  };
  const plus = (P, Q, p) => {
    if (!P[2]) { return Q; }
    if (!Q[2]) { return P; }
    const z1 = (P[2] * P[2]) % p, z2 = (Q[2] * Q[2]) % p, u1 = (P[0] * z2) % p, u2 = (Q[0] * z1) % p, s1 = (P[1] * z2 * Q[2]) % p, s2 = (Q[1] * z1 * P[2]) % p;
    if (u1 === u2) { return s1 === s2 ? twice(P, p) : [1n, 1n, 0n]; }
    const h = u2 - u1, r = s2 - s1, h2 = (h * h) % p, h3 = (h * h2) % p, v = (u1 * h2) % p, x = mod(r * r - h3 - 2n * v, p);
    return [x, mod(r * (v - x) - s1 * h3, p), mod(h * P[2] * Q[2], p)];
  };
  const ecdsaOk = (key, hash, r, s) => {
    const { p, b, n } = key.curve, { x, y } = key;
    if (r <= 0n || s <= 0n || r >= n || s >= n || x >= p || y >= p || mod(y * y - (x * x * x - 3n * x + b), p)) { return false; }
    const bits = n.toString(2).length, e = hash.length * 8 > bits ? big(hash) >> BigInt(hash.length * 8 - bits) : big(hash);
    const w = inverse(s, n), u = mod(e * w, n), v = mod(r * w, n), G = [key.curve.x, key.curve.y, 1n], Q = [x, y, 1n], sum = plus(G, Q, p);
    let R = [1n, 1n, 0n];
    for (let i = BigInt(bits - 1); i >= 0n; i--) { R = twice(R, p); const a = (u >> i) & 1n, c = (v >> i) & 1n; if (a && c) { R = plus(R, sum, p); } else if (a) { R = plus(R, G, p); } else if (c) { R = plus(R, Q, p); } }
    if (!R[2]) { return false; }
    const zi = inverse(R[2], p);
    return mod(R[0] * zi * zi, p) % n === r;
  };
  const rsaOpen = (key, sig) => { const s = big(sig); return s >= key.n ? null : bigBytes(power(s, key.e, key.n), Math.ceil(key.n.toString(2).length / 8)); };
  const mask = (seed, len, bits) => { const out = []; for (let i = 0; i * bits / 8 < len; i++) { out.push(digestJs(bits, join(seed, Uint8Array.of(0, 0, i >> 8, i & 255)))); } return join(...out).subarray(0, len); };
  const pssOk = (key, bits, hash, sig, salt = null) => {
    let em = rsaOpen(key, sig);
    const eb = key.n.toString(2).length - 1, h = bits / 8;
    if (!em) { return false; }
    em = em.subarray(em.length - Math.ceil(eb / 8));
    if (em[em.length - 1] !== 0xbc || em.length < h * 2 + 2) { return false; }
    const H = em.subarray(em.length - h - 1, em.length - 1), m = em.slice(0, em.length - h - 1), top = 0xff >> (em.length * 8 - eb);
    if (m[0] & ~top & 255) { return false; }
    mask(H, m.length, bits).forEach((v, i) => { m[i] ^= v; });
    m[0] &= top;
    const one = m.findIndex((v) => v !== 0);
    if (one < 0 || m[one] !== 1 || (salt !== null && m.length - one - 1 !== salt)) { return false; }
    return toHex(digestJs(bits, join(new Uint8Array(8), hash, m.subarray(one + 1)))) === toHex(H);
  };
  const DIGEST_INFO = { 160: "3021300906052b0e03021a05000414", 256: "3031300d060960864801650304020105000420", 384: "3041300d060960864801650304020205000430", 512: "3051300d060960864801650304020305000440" };
  const pkcsOk = (key, bits, hash, sig) => {
    const em = rsaOpen(key, sig), t = join(fromHex(DIGEST_INFO[bits]), hash);
    return !!em && toHex(em) === `0001${"ff".repeat(Math.max(0, em.length - t.length - 3))}00${toHex(t)}`;
  };
  let edwards = null;
  const ED = () => { if (edwards) { return edwards; } const p = 2n ** 255n - 19n, d = mod(-121665n * inverse(121666n, p), p), i = power(2n, (p - 1n) / 4n, p); edwards = { p, d, i, n: 2n ** 252n + 27742317777372353535851937790883648493n }; return edwards; };
  const edOk = (pub, msg, sig) => {
    const { p, d, i, n } = ED(), little = (b) => big(Uint8Array.from(b).reverse());
    const open = (b) => {
      const v = little(b), sign = v >> 255n, y = v & (2n ** 255n - 1n), y2 = (y * y) % p, u = mod(y2 - 1n, p), w = mod(d * y2 + 1n, p), x2 = (u * inverse(w, p)) % p;
      if (y >= p) { return null; }
      let x = power(x2, (p + 3n) / 8n, p);
      if (mod(x * x - x2, p)) { x = (x * i) % p; }
      if (mod(x * x - x2, p) || (!x && sign)) { return null; }
      if ((x & 1n) !== sign) { x = p - x; }
      return [x, y, 1n, (x * y) % p];
    };
    const sum = (P, Q) => {
      const a = mod((P[1] - P[0]) * (Q[1] - Q[0]), p), b = ((P[1] + P[0]) * (Q[1] + Q[0])) % p, c = (2n * P[3] * Q[3] * d) % p, e = (2n * P[2] * Q[2]) % p, E = b - a, F = e - c, G = e + c, H = b + a;
      return [mod(E * F, p), mod(G * H, p), mod(F * G, p), mod(E * H, p)];
    };
    const times = (P, k) => { let R = [0n, 1n, 1n, 0n]; for (; k > 0n; k >>= 1n) { if (k & 1n) { R = sum(R, P); } P = sum(P, P); } return R; };
    if (sig.length !== 64 || pub.length !== 32) { return false; }
    const R = open(sig.subarray(0, 32)), A = open(pub), s = little(sig.subarray(32));
    if (!R || !A || s >= n) { return false; }
    const gy = (4n * inverse(5n, p)) % p, B = open(bigBytes(gy, 32).reverse()), k = little(sha512js(join(sig.subarray(0, 32), pub, msg))) % n;
    const L = times(B, s), M = sum(R, times(A, k));
    return !mod(L[0] * M[2] - M[0] * L[2], p) && !mod(L[1] * M[2] - M[1] * L[2], p);
  };

  // ------------------------------------------------------------ certificates
  const der = (b, o = 0) => {
    let n = b[o + 1], h = 2;
    if (n & 128) { const k = n & 127; if (!k || k > 4) { throw new Error("der"); } n = 0; for (let i = 0; i < k; i++) { n = n * 256 + b[o + 2 + i]; } h += k; }
    if (!(o + h + n <= b.length)) { throw new Error("der"); }
    return { tag: b[o], all: b.subarray(o, o + h + n), body: b.subarray(o + h, o + h + n) };
  };
  const derKids = (t, max = 64) => { const out = []; for (let o = 0; o < t.body.length && out.length < max;) { const k = der(t.body, o); out.push(k); o += k.all.length; } return out; };
  const oidOf = (t) => { const b = t.body, o = [Math.min(2, Math.floor(b[0] / 40))]; o.push(b[0] - o[0] * 40); let v = 0; for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 127); if (!(b[i] & 128)) { o.push(v); v = 0; } } return o.join("."); };
  const derTime = (t) => { const s = raw(t.body), m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/.exec(s.length === 13 || s.length === 11 ? `${+s.slice(0, 2) < 50 ? 20 : 19}${s}` : s); return m ? Date.UTC(+(m[1]), m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)) : NaN; };
  const DN = { "2.5.4.3": "name", "2.5.4.10": "organisation", "2.5.4.11": "unit", "2.5.4.6": "country" };
  const derName = (t) => { const o = {}; for (const set of derKids(t)) { for (const seq of derKids(set)) { const [id, v] = derKids(seq), k = id && v && DN[oidOf(id)]; if (k) { o[k] = human(v.body); } } } return o; };
  const readCert = (bytes) => {
    const [tbs, alg, sig] = derKids(der(bytes)), f = derKids(tbs).filter((x, i) => i > 0 || x.tag !== 0xa0), [ka, kb] = derKids(f[5]), [oid, par] = derKids(ka), kind = oidOf(oid), pub = kb.body.subarray(1);
    const when = derKids(f[3]).map(derTime);
    let key = null;
    if (kind === "1.2.840.10045.2.1") { const curve = CURVES[oidOf(par)]; if (curve && pub[0] === 4) { const w = (pub.length - 1) / 2; key = { type: "EC", curve, x: big(pub.subarray(1, 1 + w)), y: big(pub.subarray(1 + w)), label: `${curve.name} key` }; } }
    else if (kind === "1.2.840.113549.1.1.1" || kind === "1.2.840.113549.1.1.10") { const [n, e] = derKids(der(pub)); key = { type: "RSA", n: big(n.body), e: big(e.body), label: `RSA key, ${big(n.body).toString(2).length} bits` }; }
    else if (kind === "1.3.101.112") { key = { type: "Ed", pub, label: "Ed25519 key" }; }
    if (key && key.type === "RSA" && (key.n.toString(2).length > 8192 || key.e > 2n ** 33n || !key.n)) { key = null; }
    return { bytes, tbs: tbs.all, alg, sig: sig.body.subarray(1), key, issuer: derName(f[2]), subject: derName(f[4]), issuer_raw: toHex(f[2].all), subject_raw: toHex(f[4].all), from: when[0], to: when[1] };
  };
  const SIGS = { "1.2.840.10045.4.3.2": ["EC", 256], "1.2.840.10045.4.3.3": ["EC", 384], "1.2.840.10045.4.3.4": ["EC", 512], "1.2.840.113549.1.1.5": ["RSA", 160], "1.2.840.113549.1.1.11": ["RSA", 256], "1.2.840.113549.1.1.12": ["RSA", 384], "1.2.840.113549.1.1.13": ["RSA", 512], "1.2.840.113549.1.1.10": ["PSS", 0], "1.3.101.112": ["Ed", 0] };
  const HASHES = { "1.3.14.3.2.26": 160, "2.16.840.1.101.3.4.2.1": 256, "2.16.840.1.101.3.4.2.2": 384, "2.16.840.1.101.3.4.2.3": 512 };
  // Did the holder of `by` sign `cert`? true, false, or null when the method isn't one we know.
  const certSignedBy = (cert, by) => {
    const [oid, par] = derKids(cert.alg), [kind, bits] = SIGS[oidOf(oid)] || [], key = by.key;
    if (!kind || !key) { return null; }
    if (kind === "EC" && key.type === "EC") { const [r, s] = derKids(der(cert.sig)); return ecdsaOk(key, digestJs(bits, cert.tbs), big(r.body), big(s.body)); }
    if (kind === "RSA" && key.type === "RSA") { return pkcsOk(key, bits, digestJs(bits, cert.tbs), cert.sig); }
    if (kind === "PSS" && key.type === "RSA") { const h = par && par.body.length ? derKids(par).find((x) => x.tag === 0xa0) : null, n = h ? HASHES[oidOf(derKids(der(h.body))[0])] : 160; return n ? pssOk(key, n, digestJs(n, cert.tbs), cert.sig) : null; }
    if (kind === "Ed" && key.type === "Ed") { return edOk(key.pub, cert.tbs, cert.sig); }
    return null;
  };
  // COSE_Sign1: the signature covers a small wrapper around the claim, rebuilt here byte for byte.
  const cborBytes = (b) => { const n = b.length; return join(n < 24 ? Uint8Array.of(0x40 | n) : n < 256 ? Uint8Array.of(0x58, n) : n < 65536 ? Uint8Array.of(0x59, n >> 8, n & 255) : Uint8Array.of(0x5a, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255), b); };
  const coseOk = (alg, key, prot, payload, sig) => {
    if (!key) { return null; }
    const msg = join(Uint8Array.of(0x84, 0x6a), bytesOf("Signature1"), cborBytes(prot), Uint8Array.of(0x40), cborBytes(payload));
    if (key.type === "EC" && [-7, -35, -36].includes(alg)) { const h = sig.length / 2; return sig.length === key.curve.len * 2 && ecdsaOk(key, digestJs({ "-7": 256, "-35": 384, "-36": 512 }[alg], msg), big(sig.subarray(0, h)), big(sig.subarray(h))); }
    if (key.type === "RSA" && [-37, -38, -39].includes(alg)) { const bits = { "-37": 256, "-38": 384, "-39": 512 }[alg]; return pssOk(key, bits, digestJs(bits, msg), sig, bits / 8); }
    if (key.type === "Ed" && (alg === -8 || alg === -19)) { return edOk(key.pub, msg, sig); }
    return null;
  };


  // ==========================================================================
  // 9. C2PA / Content Credentials: who signed it, what they claim, and whether
  //    the signature, the statements and the file still belong together. It
  //    can't say whether the certificate is on the official trust list.
  // ==========================================================================
  const cbor = (b) => {
    let p = 0, left = LIMITS.cborItems;
    const read = (depth) => {
      if (p >= b.length || --left < 0 || depth > LIMITS.cborDepth) { throw new Error("cbor limit"); }
      const major = b[p] >> 5, info = b[p++] & 31;
      let n = info;
      if (major === 7) {
        if (info === 25) { p += 2; return null; }
        if (info === 26) { p += 4; return new DataView(b.buffer, b.byteOffset + p - 4, 4).getFloat32(0); }
        if (info === 27) { p += 8; return new DataView(b.buffer, b.byteOffset + p - 8, 8).getFloat64(0); }
        return info === 20 ? false : info === 21 ? true : null;
      }
      if (info === 24) { n = b[p++]; } else if (info === 25) { n = u16be(b, p); p += 2; } else if (info === 26) { n = u32be(b, p); p += 4; } else if (info === 27) { n = u64be(b, p); p += 8; }
      else if (info > 27 && info < 31) { throw new Error("bad cbor"); }
      const open = info === 31, ended = () => { if (p >= b.length) { throw new Error("cbor cut short"); } if (b[p] === 0xff) { p++; return true; } return false; };
      if (major === 0) { return n; }
      if (major === 1) { return -1 - n; }
      if (major === 2 || major === 3) {
        if (open) { const parts = []; while (!ended()) { parts.push(read(depth + 1)); } return major === 3 ? parts.join("") : parts[0] || new Uint8Array(0); }
        if (p + n > b.length) { throw new Error("cbor cut short"); }
        const v = b.subarray(p, p + n);
        p += n;
        return major === 3 ? new TextDecoder().decode(v) : v;
      }
      if (major === 4) { const a = []; for (let i = 0; open ? !ended() : i < n; i++) { a.push(read(depth + 1)); } return a; }
      if (major === 5) { const m = new Map(); for (let i = 0; open ? !ended() : i < n; i++) { const k = read(depth + 1); m.set(k, read(depth + 1)); } return m; }
      return read(depth + 1);
    };
    return read(0);
  };
  const jumbf = (b, from, to, depth = 0, budget = { n: 2000 }) => {
    const out = [];
    for (let o = from; o + 8 <= to && depth < LIMITS.boxDepth && --budget.n > 0;) {
      let n = u32be(b, o), h = 8;
      if (n === 1) { n = u64be(b, o + 8); h = 16; } else if (n === 0) { n = to - o; }
      if (n < h || o + n > to) { break; }
      const box = { type: raw(b, o + 4, 4), data: b.subarray(o + h, o + n) };
      if (box.type === "jumb") {
        box.kids = jumbf(b, o + h, o + n, depth + 1, budget);
        const d = box.kids[0];
        if (d && d.type === "jumd" && d.data[16] & 2) { const z = d.data.indexOf(0, 17); box.label = human(d.data.subarray(17, z < 0 ? d.data.length : z)); }
      }
      out.push(box);
      o += n;
    }
    return out;
  };
  const ALG = { "-7": "ES256", "-35": "ES384", "-36": "ES512", "-8": "Ed25519", "-19": "Ed25519", "-37": "PS256", "-38": "PS384", "-39": "PS512" };
  const when = (ms) => (Number.isFinite(ms) ? `${new Date(ms).toISOString().slice(0, 19).replace("T", " ")} UTC` : "unknown");
  const bitsOf = (alg) => ({ sha256: 256, sha384: 384, sha512: 512 })[String(alg || "sha256").toLowerCase().replace("-", "")] || 0;
  // The time in a timestamp token. Read, not verified: the token has a signature of its own.
  const tokenTime = (open) => {
    const t = open.get("sigTst2") || open.get("sigTst"), first = t instanceof Map && (t.get("tstTokens") || [])[0], v = first instanceof Map && first.get("val");
    if (!(v instanceof Uint8Array)) { return null; }
    const i = find(v, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"); // "what follows is a timestamp"
    for (let k = i; i >= 0 && k < Math.min(v.length - 16, i + 400); k++) { if (v[k] === 0x18 && v[k + 1] >= 15 && v[k + 1] < 24 && /^20\d{12}/.test(raw(v, k + 2, 14))) { return derTime({ body: v.subarray(k + 2, k + 2 + v[k + 1]) }); } }
    return null;
  };
  // Video-style files: everything except the listed boxes. Newer versions also count where each outer box starts.
  const boxHash = async (b, bind, label) => {
    const rules = bind.get("exclusions"), bits = bitsOf(bind.get("alg")), want = bind.get("hash"), cuts = [], tops = [];
    if (!Array.isArray(rules) || !bits || !(want instanceof Uint8Array)) { return null; }
    const boxesIn = (from, to) => {
      const out = [];
      for (let o = from; o + 8 <= to && out.length < 5000;) {
        let n = u32be(b, o), h = 8;
        if (n === 1) { n = u64be(b, o + 8); h = 16; } else if (n === 0) { n = to - o; }
        if (n < h || o + n > to) { return null; }
        const type = raw(b, o + 4, 4);
        out.push({ type, from: o, to: o + n, inner: o + h + (type === "meta" ? 4 : 0) });
        o += n;
      }
      return out;
    };
    const outer = boxesIn(0, b.length);
    if (!outer) { return null; }
    for (const r of rules) {
      const path = r instanceof Map && typeof r.get("xpath") === "string" ? r.get("xpath").split("/").filter(Boolean) : [];
      if (!path.length || /\[/.test(r.get("xpath"))) { return null; }
      let found = outer.filter((x) => x.type === path[0]);
      for (const step of path.slice(1)) { const next = found.map((x) => boxesIn(x.inner, x.to)); if (next.includes(null)) { return null; } found = next.flat().filter((x) => x.type === step); }
      // Rules about live-stream pieces. Only a problem when the file has such pieces.
      if (found.length && (r.get("flags") || r.get("version"))) { return null; }
      for (const x of found) {
        if (r.get("length") && r.get("length") !== x.to - x.from) { continue; }
        if (!(r.get("data") || []).every((d) => { const v = d.get("value"), o = x.from + d.get("offset"); return v instanceof Uint8Array && toHex(b.subarray(o, o + v.length)) === toHex(v); })) { continue; }
        const parts = r.get("subset") || [];
        if (!parts.length) { cuts.push([x.from, x.to]); }
        for (const p of parts) { const o = x.from + p.get("offset"); if (o < x.to) { cuts.push([o, p.get("length") ? Math.min(x.to, o + p.get("length")) : x.to]); } }
      }
    }
    if (!/^c2pa\.hash\.bmff$/.test(label)) { tops.push(...outer.filter((x) => !cuts.some(([f, t]) => f <= x.from && t >= x.to)).map((x) => x.from)); }
    cuts.sort((x, y) => x[0] - y[0]);
    const parts = [];
    let pos = 0;
    const nextTop = (a, b2) => tops.find((x) => x >= a && x < b2);
    const copy = (to) => { while (pos < to) { const t = nextTop(pos, to); if (t === undefined) { parts.push(b.subarray(pos, to)); break; } if (t > pos) { parts.push(b.subarray(pos, t)); } const mark = new Uint8Array(8); new DataView(mark.buffer).setBigUint64(0, BigInt(t)); parts.push(mark); tops.splice(tops.indexOf(t), 1); pos = t; } };
    for (const [f, t] of cuts) { copy(f); pos = Math.max(pos, t); }
    copy(b.length);
    return toHex(await digest(bits, join(...parts))) === toHex(want);
  };
  const addC2pa = async (ctx, data, where, at = ctx.spot(data)) => {
    const store = jumbf(data, 0, data.length).find((x) => x.label === "c2pa");
    if (!store) { ctx.add("note", "c2pa", "jumbf", "JUMBF data that isn't a Content Credentials store", where); return; }
    const manifests = store.kids.filter((k) => k.type === "jumb");
    const text = (v) => (typeof v === "string" ? v : v instanceof Map ? text(v.get("name")) : "");
    const rawBody = (j) => { const c = j && j.kids && j.kids.find((k) => k.type === "cbor"); return c ? c.data : null; };
    const body = (j) => { const d = rawBody(j); if (!d) { return null; } try { return cbor(d); } catch { return null; } };
    const read = async (m) => {
      const out = { label: m.label, signature: "not checked", claims: [], actions: [], sources: [], ingredients: [] };
      const claimBox = m.kids.find((k) => /^c2pa\.claim/.test(k.label || "")), claim = body(claimBox), shelf = m.kids.find((k) => k.label === "c2pa.assertions"), shelves = (shelf && shelf.kids) || [];
      if (claim instanceof Map) {
        const info = [claim.get("claim_generator_info")].flat().filter((x) => x instanceof Map).map((x) => [x.get("name"), x.get("version")].filter(Boolean).join(" "));
        out.made_with = info.join(", ") || text(claim.get("claim_generator"));
        out.title = text(claim.get("dc:title"));
        // The claim lists a hash of every statement, so one can't be swapped without breaking the claim.
        const listed = ["assertions", "created_assertions", "gathered_assertions"].flatMap((k) => claim.get(k) || []).filter((x) => x instanceof Map).slice(0, 300);
        let same = 0, changed = 0, unread = 0;
        const named = new Set();
        for (const x of listed) {
          const url = text(x.get("url")), name = url.split("/").pop(), box = shelves.find((k) => k.label === name), bits = bitsOf(x.get("alg") || claim.get("alg")), want = x.get("hash");
          named.add(name);
          if (!box || !bits || !(want instanceof Uint8Array)) { unread++; } else if (toHex(digestJs(bits, box.data)) === toHex(want)) { same++; } else { changed++; }
        }
        const extra = shelves.filter((k) => k.label && !named.has(k.label)).length;
        out.statements = changed ? `${changed} of ${listed.length} changed after signing` : extra ? `${extra} added that the signer never listed` : unread ? `${same} of ${listed.length} intact, the rest could not be checked` : `all ${same} intact`;
        out.statements_ok = changed || extra ? false : unread ? null : same > 0;
      }
      const sig = body(m.kids.find((k) => k.label === "c2pa.signature"));
      if (Array.isArray(sig) && sig.length >= 4) {
        try {
          const prot = sig[0] instanceof Uint8Array && sig[0].length ? cbor(sig[0]) : new Map(), open = sig[1] instanceof Map ? sig[1] : new Map();
          const chain = [prot.get(33) || prot.get("x5chain") || open.get(33) || open.get("x5chain")].flat().filter((x) => x instanceof Uint8Array).slice(0, 8).map(readCert), leaf = chain[0];
          out.algorithm = ALG[prot.get(1)] || String(prot.get(1));
          out.signer = { subject: leaf.subject, issuer: leaf.issuer, valid_from: when(leaf.from), valid_to: when(leaf.to), key: leaf.key ? leaf.key.label : "unknown key type" };
          const good = claimBox && sig[3] instanceof Uint8Array ? coseOk(prot.get(1), leaf.key, sig[0], rawBody(claimBox), sig[3]) : null;
          out.signature = good === null ? "not checked, unknown method" : good ? "valid" : "BROKEN";
          const links = chain.slice(1).map((c, i) => certSignedBy(chain[i], c)), last = chain[chain.length - 1], top = last.subject.name || last.subject.organisation || "unnamed";
          out.chain = chain.map((c) => c.subject.name || c.subject.organisation || "unnamed").join(" < ");
          out.chain_check = links.includes(false) ? "BROKEN, one certificate was not issued by the next" : links.includes(null) ? "could not be checked" : chain.length === 1 ? (last.issuer_raw === last.subject_raw ? "the signer vouches for itself" : `stops at the signer, its issuer ${last.issuer.name || ""} is not included`.replace("  ", " ")) : `each certificate was issued by the next, up to ${top}`;
          const time = tokenTime(open);
          out.signed_at = time ? `${when(time)}, according to its timestamp` : "no timestamp";
          if (time ? time < leaf.from || time > leaf.to : Date.now() > leaf.to || Date.now() < leaf.from) { out.out_of_date = time ? "the certificate was not valid at that time" : "the certificate has expired since"; }
        } catch { out.signer_error = "certificate could not be read"; }
      }
      for (const a of shelves) {
        if (!a.label || out.claims.length >= 100) { continue; }
        out.claims.push(a.label);
        const v = /^c2pa\.(actions|ingredient|hash\.(data|bmff))/.test(a.label) ? body(a) : null;
        if (!(v instanceof Map)) { continue; }
        if (/^c2pa\.actions/.test(a.label)) {
          for (const x of (v.get("actions") || []).slice(0, 100)) {
            if (!(x instanceof Map)) { continue; }
            out.actions.push([text(x.get("action")), text(x.get("softwareAgent"))].filter(Boolean).join(" by "));
            if (x.get("digitalSourceType")) { out.sources.push(text(x.get("digitalSourceType")).split("/").pop()); }
          }
        } else if (/^c2pa\.ingredient/.test(a.label)) { out.ingredients.push(text(v.get("dc:title")) || "untitled"); }
        else { out.binding = [a.label, v]; }
      }
      return out;
    };
    const all = [];
    for (const m of manifests.slice(-20)) { all.push(await read(m)); }
    const now = all[all.length - 1];
    const rec = { where, bytes: data.length, manifests: manifests.length, active: now, earlier: all.slice(0, -1) };
    if (!now) { ctx.add("note", "c2pa", "c2pa-empty", "Empty Content Credentials store", where); return; }
    const [kind, bind] = now.binding || [];
    for (const m of all) { delete m.binding; }
    rec.file_matches_manifest = null;
    if (bind && !ctx.partial && /^c2pa\.hash\.data/.test(kind) && bitsOf(bind.get("alg")) && bind.get("hash") instanceof Uint8Array) {
      const cuts = (bind.get("exclusions") || []).map((x) => [x.get("start"), x.get("start") + x.get("length")]).sort((x, y) => x[0] - y[0]), parts = [];
      let pos = 0;
      for (const [s, e] of cuts) { if (s > pos) { parts.push(ctx.b.subarray(pos, s)); } pos = Math.max(pos, e); }
      if (pos < ctx.b.length) { parts.push(ctx.b.subarray(pos)); }
      rec.file_matches_manifest = toHex(await digest(bitsOf(bind.get("alg")), join(...parts))) === toHex(bind.get("hash"));
    } else if (bind && !ctx.partial && /^c2pa\.hash\.bmff/.test(kind)) { rec.file_matches_manifest = await boxHash(ctx.b, bind, kind.replace(/__\d+$/, "")); }
    ctx.rec.c2pa = rec;
    const s = now.signer && now.signer.subject, who = s ? [s.name, s.organisation].filter(Boolean).join(", ") : "", sound = now.signature === "valid" && now.statements_ok !== false && rec.file_matches_manifest !== false;
    if (now.signature === "BROKEN") { ctx.add("high", "c2pa", "c2pa-forged", "The Content Credentials signature is broken", `It names ${who || "someone"}, but their key did not sign this. Edited after signing, or never theirs.`, at); }
    if (now.statements_ok === false) { ctx.add("high", "c2pa", "c2pa-swapped", "Statements in the Content Credentials don't match what was signed", now.statements, at); }
    if (rec.file_matches_manifest === false) { ctx.add("high", "c2pa", "c2pa-mismatch", "The file was changed after it was signed", "Its contents no longer match the hash in the manifest."); }
    if (/^BROKEN/.test(now.chain_check || "")) { ctx.add("high", "c2pa", "c2pa-chain", "The signer's certificate was not issued by who it says", now.chain, at); }
    ctx.add("high", "c2pa", "c2pa-signer", s ? `Content Credentials name this signer: ${who}` : "Content Credentials present, signer unreadable",
      `${now.made_with ? `Made with ${now.made_with}. ` : ""}${s ? `Certificate from ${now.signer.issuer.organisation || now.signer.issuer.name || "an unnamed issuer"}. ` : ""}${now.signature === "valid" ? "The signature is valid. Whether the certificate is on the official trust list isn't checked here, and anyone can make one with any name on it." : now.signature === "BROKEN" ? "Don't believe the name." : "The signature could not be checked here, so treat the name as a claim."}`, at);
    if (sound) { ctx.add("ok", "c2pa", "c2pa-match", rec.file_matches_manifest ? "Signature, statements and file all belong together" : "Signature and statements belong together", rec.file_matches_manifest ? "" : "Whether they belong to this file could not be checked here."); }
    if (now.out_of_date) { ctx.add("note", "c2pa", "c2pa-date", `About the signer's certificate: ${now.out_of_date}`, `Valid ${now.signer.valid_from.slice(0, 10)} to ${now.signer.valid_to.slice(0, 10)}.`); }
    const older = rec.earlier.filter((m) => m.signature === "BROKEN" || m.statements_ok === false);
    if (older.length) { ctx.add("note", "c2pa", "c2pa-older", older.length === 1 ? "An earlier signature inside is broken" : `${older.length} earlier signatures inside are broken`, `From ${older.map((m) => (m.signer && m.signer.subject.name) || "someone unnamed").join(", ")}. That's about a file this one was made from.`); }
    const src = [...new Set(all.flatMap((m) => m.sources))];
    if (src.length) { ctx.add(sourceLabel(src)[0], "c2pa", "source-type", sourceLabel(src)[1], src.join(", ")); }
    if (now.actions.length) { ctx.add("note", "c2pa", "c2pa-actions", `Recorded steps: ${now.actions.slice(0, 8).join("; ")}`); }
  };

  // ==========================================================================
  // 10. Data after the end, and files hidden inside files
  // ==========================================================================
  const CODE = /<\?php|<script[\s>]|\beval\s*\(|base64_decode|powershell|\/bin\/(?:ba)?sh\b|cmd\.exe|\bsystem\s*\(|document\.write|WScript\.|<!ENTITY/i;
  const describeTail = (ctx, off, endName) => {
    const b = ctx.b, d = b.subarray(off);
    ctx.rec.end_of_file = { format_ends_at: off, file_ends_at: b.length };
    if (ctx.partial) { return; }
    if (!d.length) { ctx.add("ok", "structure", "tail-none", `Nothing after ${endName}`, "", [Math.max(0, off - 12), off]); return; }
    const zero = d.every((v) => v === 0), blank = zero || (d.length < 4096 && d.every((v) => v === 0 || v === 9 || v === 10 || v === 13 || v === 32));
    const kind = blank ? null : detect(d), info = { offset: off, bytes: d.length, entropy: entropy(d), first_bytes: toHex(d, 64) };
    ctx.rec.trailing = info;
    const declared = ctx.regions.filter((r) => r.declared && r.from >= off), covered = declared.reduce((n, r) => n + r.to - r.from, 0);
    const say = (sev, code, title, detail) => { info.reading = title; ctx.add(sev, "structure", code, title, detail, [off, b.length]); };
    if (blank) { say("info", "tail-padding", `${size(d.length)} of ${zero ? "zeros" : "blank space"} after ${endName}`, "Padding. Harmless."); return; }
    ctx.carve(`everything after ${endName}`, off, b.length, kind && KINDS[kind][3][0] && kind !== "text" ? KINDS[kind][3][0] : "bin");
    if (covered > d.length * 0.8) { say("note", "tail-declared", `${declared.length} extra picture(s) after ${endName}, listed in the file's own index`, "Usually a preview, depth map or HDR layer from the camera."); return; }
    const tail = raw(d, Math.max(0, d.length - 4), 4);
    if (tail === "SEFT") { say("note", "tail-samsung", `Samsung camera data after ${endName} (${size(d.length)})`, "Can include the edit history, or the original picture and a short video."); return; }
    if (kind === "mp4" || kind === "mov" || (find(d, "ftypmp42", 0, 4096) >= 0)) { say("note", "tail-motion", `A video sits after ${endName} (${size(d.length)})`, "Normal for a motion photo. The video can show the moments around the picture."); return; }
    if (ctx.rec.type.detected === "jpeg" && kind === "unknown" && info.entropy > 7.2) {
      let ff = 0, good = 0;
      for (let i = d.indexOf(0xff); i >= 0 && i < d.length - 1; i = d.indexOf(0xff, i + 1)) { ff++; if (d[i + 1] === 0 || (d[i + 1] >= 0xd0 && d[i + 1] <= 0xd9)) { good++; } }
      if (ff > 20 && good / ff > 0.97) { say("note", "tail-old-jpeg", `${size(d.length)} of leftover JPEG picture data after ${endName}`, "Looks like an older, larger picture that was overwritten in place. Some of it may be recoverable."); return; }
    }
    const known = kind && kind !== "unknown" && kind !== "text", word = known ? `${KINDS[kind][0]} hidden after ${endName}` : `${size(d.length)} of ${kind === "text" ? "text" : "unexplained data"} after ${endName}`;
    say("high", known ? "tail-file" : "tail-unknown", word, kind === "text" ? human(d, 400) : `${size(d.length)} starting at byte ${hexAt(off)}. ${known ? "Two files in one." : `Entropy ${info.entropy.toFixed(2)} of 8${info.entropy > 7.8 ? ", so compressed or encrypted" : ""}.`}`);
  };
  const HIDDEN = [
    ["ZIP archive", "PK\x03\x04", (b, i) => u16le(b, i + 4) <= 63 && [0, 1, 6, 8, 9, 12, 14, 93, 95, 99].includes(u16le(b, i + 8)) && u16le(b, i + 26) > 0 && u16le(b, i + 26) < 1024],
    ["Windows program", "MZ", isPe], ["Linux program", "\x7fELF", (b, i) => (b[i + 4] === 1 || b[i + 4] === 2) && (b[i + 5] === 1 || b[i + 5] === 2) && b[i + 6] === 1],
    ["PDF document", "%PDF-", (b, i) => /\d/.test(raw(b, i + 5, 1))], ["RAR archive", "Rar!\x1a\x07", (b, i) => b[i + 6] < 2], ["7-Zip archive", "7z\xbc\xaf\x27\x1c", () => true],
    ["SQLite database", "SQLite format 3\0", () => true], ["PNG image", "\x89PNG\r\n\x1a\n", (b, i) => at(b, i + 12, "IHDR")],
    ["JPEG image", "\xff\xd8\xff", (b, i) => (b[i + 3] >= 0xe0 && b[i + 3] <= 0xef && u16be(b, i + 4) >= 8 && /^(JFIF|Exif|Adobe|ICC_)/.test(raw(b, i + 6, 5))) || (b[i + 3] === 0xdb && u16be(b, i + 4) % 65 === 2)],
    ["Content Credentials", "c2pa\0", () => true],
  ];
  const addHidden = (ctx) => {
    const b = ctx.b, main = ctx.rec.type.detected;
    for (const [name, sig, test] of HIDDEN) {
      let said = 0;
      for (let i = find(b, sig, 1); i >= 0; i = find(b, sig, i + 1)) {
        if (!test(b, i)) { continue; }
        const r = ctx.regions.find((x) => i >= x.from && i < x.to);
        const hit = { what: name, offset: i, inside: r ? r.label : "an unmapped part" };
        keep(ctx.rec.binary.embedded, hit);
        const tail = ctx.rec.trailing && i >= ctx.rec.trailing.offset;
        const preview = r && /EXIF|eXIf|Photoshop/.test(r.label) && /JPEG|PNG/.test(name);
        if ((r && r.kind === "known") || preview || tail || said >= 3 || name === "Content Credentials") { continue; }
        // Archives and documents hold other files for a living.
        if (["zip", "pdf", "ole", "sqlite", "tiff", "psd", "crx", "pe", "elf", "ico"].includes(main)) { continue; }
        said++;
        ctx.add("high", "structure", "embedded-file", `${name} signature inside the file`, `At byte ${hexAt(i)}, inside ${hit.inside}.`, [i, i + sig.length]);
      }
    }
  };
  // Compressed data is full of short scraps that pass for text. Real words don't change case at every
  // letter, aren't half punctuation, and don't walk through the alphabet the way a Huffman table does.
  const scrap = (s) => {
    let flips = 0, steps = 0, run = 0, odd = 0, last = "";
    for (let i = 0; i < s.length; i++) {
      const c = s[i], k = /[a-z]/.test(c) ? "a" : /[A-Z]/.test(c) ? "A" : /\d/.test(c) ? "1" : "";
      if (!k && !/[\s.,:;/_\-]/.test(c)) { odd++; }
      if (k && last && k !== last) { flips++; }
      if (k) { last = k; }
      if (i && s.charCodeAt(i) === s.charCodeAt(i - 1) + 1) { run++; steps = Math.max(steps, run); } else { run = 0; }
    }
    if (steps >= 6 && /&'\(\)\*|CDEFGHIJ/.test(s)) { return true; }
    if (s.length >= 10 && new Set(s).size <= 2) { return true; }
    return s.length < 16 && (odd / s.length > 0.2 || (odd && flips > 1) || flips / s.length >= 0.45);
  };
  const addStrings = (ctx) => {
    const b = ctx.b, out = ctx.rec.binary.strings, code = [];
    const skip = ctx.regions.filter((r) => r.kind === "pixels" || /(Huffman|quantisation) tables/.test(r.label)).sort((x, y) => x.from - y.from);
    const scan = (from, to) => {
      let start = -1;
      for (let i = from; i <= to; i++) {
        const v = i < to ? b[i] : 0;
        if (v >= 32 && v < 127) { if (start < 0) { start = i; } continue; }
        if (start >= 0 && i - start >= 6) {
          const s = raw(b, start, Math.min(i - start, LIMITS.stringLength));
          const isCode = CODE.test(s);
          if (!isCode && scrap(s)) { out.scraps = (out.scraps || 0) + 1; } else { keep(out, { offset: start, text: s }, LIMITS.strings); }
          if (code.length < 5 && isCode) { code.push([start, s]); }
        }
        start = -1;
      }
    };
    let pos = 0;
    for (const r of skip) { if (r.from > pos) { scan(pos, r.from); } pos = Math.max(pos, r.to); }
    if (pos < b.length) { scan(pos, b.length); }
    if (["image", "media", "font"].includes(KINDS[ctx.rec.type.detected][1])) {
      for (const [o, s] of code) { ctx.add("high", "structure", "code-in-picture", "Something that looks like program code inside a media file", `At byte ${hexAt(o)}: ${s.slice(0, 160)}`, [o, o + s.length]); }
    }
  };

  // ==========================================================================
  // 11. JPEG
  // ==========================================================================
  const SOF = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
  const SOF_NAME = { 0xc0: "baseline", 0xc1: "extended", 0xc2: "progressive", 0xc3: "lossless", 0xc9: "arithmetic", 0xca: "progressive arithmetic" };
  const jpegSize = (b, from, to) => {
    for (let i = from + 2; i + 9 < to && b[i] === 0xff;) {
      if (SOF.has(b[i + 1])) { return { width: u16be(b, i + 7), height: u16be(b, i + 5) }; }
      i += 2 + u16be(b, i + 2);
    }
    return {};
  };
  // [APP number, opening bytes, name, severity, why it matters]
  const APPS = [
    [0, "JFXX", "JFIF extension", "note", "Can hold a thumbnail."], [0, "AVI1", "Motion JPEG", "note", "A frame taken from a video or webcam."], [0, "CIFF", "Canon CIFF", "note", "Old Canon camera."],
    [1, "FLIR", "FLIR", "note", "Thermal camera."], [2, "FPXR", "FlashPix", "note", ""], [3, "Meta", "Kodak", "note", "Kodak camera data."], [3, "_JPSJPS_", "Stereo JPEG", "note", "3D picture."],
    [4, "SCALADO", "Scalado", "note", "Phone camera software."], [4, "Qualcomm", "Qualcomm", "note", "Phone camera data."], [5, "ssuniqueid", "Samsung unique ID", "high", "One ID per picture."], [5, "RMETA", "Ricoh", "note", ""], [6, "EPPIM", "PrintIM", "info", ""],
    [6, "GoPro", "GoPro", "high", "Can hold telemetry such as GPS."], [7, "Qualcomm", "Qualcomm", "note", "Phone camera settings."], [7, "Huawei", "Huawei", "note", "Huawei phone data."], [10, "AROT", "Apple HDR", "note", "Written by an iPhone camera."], [11, "HDR_RI", "JPEG-HDR", "note", ""],
    [12, "Ducky", "Photoshop Save for Web", "note", ""], [12, "PictureInfo", "PictureInfo", "note", "Old camera text."], [13, "Adobe_CM", "Adobe colour", "info", ""],
  ];
  const ZIGZAG = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63];
  const LUMA = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99];
  const CHROMA = [17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99, ...new Array(32).fill(99)];
  const ijgQuality = (table, base) => {
    let best = null;
    for (let q = 1; q <= 100; q++) {
      const s = q < 50 ? Math.floor(5000 / q) : 200 - q * 2;
      let sum = 0;
      for (let i = 0; i < 64; i++) { sum += Math.abs(table[i] - Math.min(255, Math.max(1, Math.floor((base[ZIGZAG[i]] * s + 50) / 100)))); }
      if (!best || sum < best.sum) { best = { quality: q, sum, exact: sum === 0 }; }
    }
    return { quality: best.quality, exact: best.exact, average_difference: +(best.sum / 64).toFixed(2) };
  };
  const ANNEX_K = { 0: "0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0", 1: "0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0", 16: "0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,125", 17: "0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,119" };
  const parseJpeg = async (ctx) => {
    const b = ctx.b, n = b.length, segs = list(), tables = {}, huff = [], icc = [], ext = new Map(), jum = new Map();
    const out = { format: "JPEG", segments: segs, scans: 0 };
    ctx.rec.structure = out;
    let i = 2, end = -1, exifs = 0, odd = 0, bare = 0;
    while (i < n) {
      if (b[i] !== 0xff) { const j = b.indexOf(0xff, i); odd += (j < 0 ? n : j) - i; if (j < 0) { break; } i = j; }
      const start = i;
      while (i < n && b[i] === 0xff) { i++; }
      if (i >= n) { break; }
      const m = b[i++];
      if (m === 0xd9) { end = i; break; }
      if (m === 0 || m === 1 || (m >= 0xd0 && m <= 0xd8)) { bare++; continue; }
      const len = u16be(b, i);
      if (i + 2 > n || len < 2 || i + len > n) {
        if (!ctx.partial) { ctx.add("note", "structure", "jpeg-cut", `Block FF${hex2(m).toUpperCase()} claims ${len} bytes but the file ends first`, `At byte ${hexAt(start)}.`); }
        break;
      }
      const p = i + 2, e = i + len, d = b.subarray(p, e), app = m >= 0xe0 && m <= 0xef ? m - 0xe0 : -1;
      let name = app >= 0 ? `APP${app}` : { 0xdb: "quantisation tables", 0xc4: "Huffman tables", 0xda: "scan", 0xfe: "comment", 0xdd: "restart interval", 0xcc: "arithmetic tables" }[m] || `FF${hex2(m).toUpperCase()}`;
      let region = "structure";
      if (SOF.has(m)) {
        name = "frame header";
        if (!out.width) {
          Object.assign(out, { mode: SOF_NAME[m] || `type ${hex2(m)}`, bits: d[0], height: u16be(d, 1), width: u16be(d, 3), components: [] });
          for (let k = 0; k < d[5] && 6 + k * 3 + 2 < d.length; k++) { out.components.push({ id: d[6 + k * 3], h: d[7 + k * 3] >> 4, v: d[7 + k * 3] & 15 }); }
        } else { ctx.add("note", "structure", "jpeg-second-frame", "More than one frame header"); }
      } else if (m === 0xdb) {
        for (let q = 0; q + 65 <= d.length;) { const wide = d[q] >> 4, id = d[q] & 15, t = []; q++; for (let k = 0; k < 64; k++) { t.push(wide ? u16be(d, q + k * 2) : d[q + k]); } tables[id] = t; q += wide ? 128 : 64; }
      } else if (m === 0xc4) {
        for (let q = 0; q + 17 <= d.length && huff.length < 64;) { const c = d.subarray(q + 1, q + 17), sum = c.reduce((x, y) => x + y, 0); huff.push(ANNEX_K[d[q]] === [...c].join(",")); q += 17 + sum; }
      } else if (m === 0xdd) { out.restart_interval = u16be(d, 0); }
      else if (m === 0xfe) { ctx.add("note", "structure", "comment", `Comment: ${human(d)}`, "", ctx.spot(d)); (out.comments ||= []).push(human(d, 2000)); }
      else if (app === 0 && at(d, 0, "JFIF\0")) {
        name = "APP0 JFIF";
        out.jfif = { version: `${d[5]}.${String(d[6]).padStart(2, "0")}`, density: `${u16be(d, 8)}x${u16be(d, 10)}`, unit: ["none", "per inch", "per cm"][d[7]] || d[7] };
        if (d[12] && d[13]) { ctx.add("note", "structure", "jfif-thumbnail", `JFIF thumbnail ${d[12]} x ${d[13]}`); }
      } else if (app === 1 && at(d, 0, "Exif\0")) {
        name = "APP1 EXIF";
        if (++exifs <= 4) { addTiff(ctx, b, p + 6, e, "JPEG EXIF block"); }
        if (exifs === 2) { ctx.add("note", "exif", "exif-twice", "More than one EXIF block", "Programs may each read a different one."); }
      } else if (app === 1 && at(d, 0, "http://ns.adobe.com/xap/1.0/\0")) { name = "APP1 XMP"; addXmp(ctx, human(d.subarray(29), 70000), "JPEG XMP block", d); }
      else if (app === 1 && at(d, 0, "http://ns.adobe.com/xmp/extension/\0")) {
        name = "APP1 extended XMP";
        const id = raw(d, 35, 32), part = ext.get(id) || { total: u32be(d, 67), got: 0, parts: [] };
        if (part.got < LIMITS.inflate) { part.parts.push([u32be(d, 71), d.subarray(75)]); part.got += d.length - 75; }
        if (ext.size < 8) { ext.set(id, part); }
      } else if (app === 2 && at(d, 0, "ICC_PROFILE\0")) { name = "APP2 colour profile"; if (icc.length < 255) { icc.push([d[12], d.subarray(14)]); } }
      else if (app === 2 && at(d, 0, "MPF\0")) {
        name = "APP2 picture index";
        const t = walkTiff(b, p + 4, e), entry = t && t.ifds.IFD0 && t.ifds.IFD0["0xb002"];
        for (let k = 1; entry && k < Math.min(entry.bytes / 16, 32); k++) {
          const o = entry.offset + k * 16, r32 = at(b, p + 4, "II") ? u32le : u32be;
          if (o + 16 > e) { break; }
          const s = p + 4 + r32(b, o + 8), l = r32(b, o + 4), kind = { 0x10001: "preview", 0x10002: "large preview", 0x20001: "panorama part", 0x20002: "depth/stereo picture", 0x20003: "multi-angle picture" }[r32(b, o) & 0xffffff] || "extra picture";
          (out.extra_pictures ||= []).push({ kind, offset: s, bytes: l });
          if (s + l <= n && l) { ctx.region(s, s + l, `a ${kind} listed in the index`, "known", true); ctx.carve(kind, s, s + l, "jpg"); }
        }
      } else if (app === 11 && at(d, 0, "JP")) {
        name = "APP11 Content Credentials";
        const id = u16be(d, 2), seq = u32be(d, 4), g = jum.get(id) || [];
        // Every part after the first repeats the 8-byte box header.
        g.push([seq, d.subarray(seq > 1 ? 16 : 8)]);
        if (jum.size < 16) { jum.set(id, g); }
      } else if (app === 13 && at(d, 0, "Photoshop 3.0\0")) { name = "APP13 Photoshop"; addPhotoshop(ctx, b, p + 14, e); }
      else if (app === 14 && at(d, 0, "Adobe")) { name = "APP14 Adobe"; out.adobe_transform = d[11]; }
      else if (app >= 0) {
        const k = APPS.find(([a, sig]) => a === app && at(d, 0, sig));
        if (k) { name = `APP${app} ${k[2]}`; ctx.add(k[3], "structure", "app-block", `${k[2]} data (APP${app})`, [k[4], app === 5 ? human(d.subarray(0, 64)) : ""].filter(Boolean).join(" "), ctx.spot(d)); }
        else if (d.length) { out.unknown_apps = (out.unknown_apps || 0) + 1; if (out.unknown_apps <= 5) { ctx.add("note", "structure", "app-unknown", `Private data block (APP${app}, ${size(d.length)})`, human(d.subarray(0, 48)), ctx.spot(d)); } }
      }
      keep(segs, { offset: start, name, bytes: len + 2 });
      i = e;
      if (m === 0xda) {
        out.scans++;
        const from = i;
        for (i = b.indexOf(0xff, i); i >= 0; i = b.indexOf(0xff, i + 2)) { const x = b[i + 1]; if (x !== 0 && !(x >= 0xd0 && x <= 0xd7)) { break; } }
        if (i < 0) { i = n; }
        ctx.region(from, i, "the compressed picture data", "pixels");
        region = "scan header";
      }
      ctx.region(start, e, `the ${name} block`, /EXIF|XMP|Photoshop|comment|^APP\d+$/.test(name) ? "structure" : region === "structure" ? "known" : region);
    }
    for (const [, x] of ext) {
      const whole = new Uint8Array(Math.min(LIMITS.inflate, x.got));
      for (const [o, d] of x.parts) { if (o + d.length <= whole.length) { whole.set(d, o); } }
      addXmp(ctx, human(whole, LIMITS.inflate), "JPEG extended XMP");
    }
    const glue = (parts) => { const s = parts.sort((x, y) => x[0] - y[0]).map((x) => x[1]), o = new Uint8Array(s.reduce((k, x) => k + x.length, 0)); s.reduce((k, x) => { o.set(x, k); return k + x.length; }, 0); return o; };
    if (icc.length) { addIcc(ctx, glue(icc), "JPEG"); }
    for (const g of jum.values()) { await addC2pa(ctx, glue(g), "JPEG APP11 blocks"); }
    const enc = { chroma: chromaOf(out.components), restart_interval: out.restart_interval || 0 };
    if (tables[0]) { enc.luma = ijgQuality(tables[0], LUMA); }
    if (tables[1]) { enc.chroma_table = ijgQuality(tables[1], CHROMA); }
    if (huff.length) { enc.huffman = huff.every(Boolean) ? "standard" : "optimised"; }
    ctx.rec.encoder = enc;
    if (enc.luma) {
      const ok = enc.luma.exact && (!enc.chroma_table || enc.chroma_table.exact);
      ctx.add("info", "encoder", "jpeg-encoder", ok ? `Saved at quality ${enc.luma.quality} by a common JPEG library` : `Custom compression tables, close to quality ${enc.luma.quality}`,
        `${out.mode || "?"}, chroma ${enc.chroma}, ${enc.huffman || "no"} Huffman tables.${ok ? "" : " Cameras, Photoshop and big platforms use their own tables."}`);
    }
    if (bare > 50 || odd > 0) { ctx.add("note", "structure", "jpeg-stray", `Stray data between blocks${odd ? ` (${size(odd)})` : ""}`, "Ordinary encoders don't leave this."); }
    if (end > 0) { describeTail(ctx, end, "the end of the picture"); } else if (!ctx.partial) { ctx.add("note", "structure", "jpeg-no-end", "The picture has no end marker", "Cut short, or damaged."); }
  };
  const chromaOf = (c = []) => {
    if (c.length === 1) { return "none (greyscale)"; }
    const k = c.slice(0, 3).map((x) => `${x.h}${x.v}`).join(" ");
    return { "22 11 11": "4:2:0", "21 11 11": "4:2:2", "11 11 11": "4:4:4", "41 11 11": "4:1:1" }[k] || k || "unknown";
  };

  // ==========================================================================
  // 12. PNG
  // ==========================================================================
  const PNG_KNOWN = { IHDR: 1, PLTE: 1, IDAT: 1, IEND: 1, tRNS: 1, gAMA: 1, cHRM: 1, sRGB: 1, iCCP: 1, pHYs: 1, tEXt: 1, zTXt: 1, iTXt: 1, tIME: 1, eXIf: 1, bKGD: 1, sBIT: 1, hIST: 1, sPLT: 1, acTL: 1, fcTL: 1, fdAT: 1, cICP: 1, mDCV: 1, cLLI: 1, caBX: 1,
    iDOT: "Apple's PNG writer. Typical of iPhone and Mac screenshots.", CgBI: "iPhone app picture format.", vpAg: "ImageMagick canvas size.", caNv: "ImageMagick canvas size.", orNT: "Orientation.", oFFs: "Position.", mkBF: "Adobe Fireworks.", mkTS: "Adobe Fireworks.", prVW: "Adobe Fireworks preview." };
  const parsePng = async (ctx) => {
    const b = ctx.b, chunks = list(), out = { format: "PNG", chunks }, idat = [];
    ctx.rec.structure = out;
    let i = 8, end = -1, idatBytes = 0, badCrc = 0;
    const unknown = new Map();
    const unpack = (d, what) => {
      const r = unzlib(d);
      if (r.status === "capped") { ctx.add("high", "structure", "bomb", `${what} unpacks to more than ${size(LIMITS.inflate)}`, `Only ${size(d.length)} in the file. A decompression bomb, so unpacking stopped.`); return new Uint8Array(0); }
      if (r.status !== "ok") { ctx.add("note", "structure", "zlib-bad", `${what} is damaged or cut short`); }
      else if (r.end < d.length) { ctx.add("high", "structure", "chunk-tail", `${size(d.length - r.end)} hidden behind the compressed data in ${what}`, human(d.subarray(r.end, r.end + 200))); }
      return r.data;
    };
    while (i + 8 <= b.length) {
      const len = u32be(b, i), type = raw(b, i + 4, 4), e = i + 12 + len;
      if (!/^[A-Za-z]{4}$/.test(type)) { ctx.add("note", "structure", "png-odd", "Chunk with an impossible name", `At byte ${hexAt(i)}.`); break; }
      if (e > b.length) { if (!ctx.partial) { ctx.add("note", "structure", "png-cut", `${type} chunk claims ${size(len)} but the file ends first`, `At byte ${hexAt(i)}.`); } break; }
      const d = b.subarray(i + 8, e - 4), good = crc32(b, i + 4, e - 4) === u32be(b, e - 4);
      keep(chunks, { offset: i, type, bytes: len, checksum: good ? "ok" : "wrong" });
      if (!good && ++badCrc <= 5) { ctx.add("note", "structure", "png-checksum", `Wrong checksum on the ${type} chunk`, `At byte ${hexAt(i)}. Damage, or edited by hand.`); }
      let region = "known", label = `the ${type} chunk`;
      if (type === "IHDR" && len >= 13) {
        Object.assign(out, { width: u32be(d, 0), height: u32be(d, 4), bits: d[8], colour: ["grey", "?", "RGB", "palette", "grey + alpha", "?", "RGBA"][d[9]] || "?", interlaced: !!d[12] });
        out.kind = d[9];
        out.row = Math.ceil(out.width * out.bits * [1, 0, 3, 1, 2, 0, 4][d[9]] / 8) + 1;
      } else if (type === "IDAT") { region = "pixels"; idatBytes += len; if (idat.length < 100000) { idat.push(d); } }
      else if (type === "fdAT") { region = "pixels"; } else if (type === "acTL") { out.frames = u32be(d, 0); }
      else if (type === "tEXt" || type === "zTXt" || type === "iTXt") {
        region = "structure";
        const z = d.indexOf(0), key = human(d.subarray(0, z < 0 ? Math.min(79, d.length) : z));
        let v = d.subarray(z + 1);
        if (type === "zTXt") { v = unpack(d.subarray(z + 2), `the "${key}" text`); }
        if (type === "iTXt") { const packed = d[z + 1] === 1, a = d.indexOf(0, z + 3), c = d.indexOf(0, a + 1); v = a < 0 || c < 0 ? new Uint8Array(0) : d.subarray(c + 1); if (packed) { v = unpack(v, `the "${key}" text`); } }
        const s = human(v, 1048576);
        if (key === "XML:com.adobe.xmp") { label = "the XMP text"; addXmp(ctx, s, "PNG XMP text", v); }
        else if (/^Raw profile type (exif|APP1)/i.test(key)) {
          const hex = s.replace(/^\s*\w+\s+\d+/, "").replace(/\s+/g, ""), h = Uint8Array.from(hex.slice(0, 2097152).match(/../g) || [], (x) => parseInt(x, 16));
          addTiff(ctx, h, at(h, 0, "Exif") ? 6 : 0, h.length, "PNG raw EXIF text");
        } else {
          (out.texts ||= []).push({ key, text: s.slice(0, 20000) });
          const ai = /^(parameters|prompt|workflow|Dream|sd-metadata|invokeai)/i.test(key);
          if (s && out.texts.length <= 20) { ctx.add(ai ? "high" : "note", "structure", ai ? "ai-prompt" : "png-text", `${ai ? "AI image generator settings" : "Text"} "${key}": ${s}`, "", ctx.spot(v) || ctx.spot(d)); }
        }
      } else if (type === "eXIf") { region = "structure"; addTiff(ctx, b, i + 8 + (at(d, 0, "Exif") ? 6 : 0), e - 4, "PNG eXIf chunk"); }
      else if (type === "iCCP") { const p = unpack(d.subarray(d.indexOf(0) + 2), "the colour profile"); if (p.length) { addIcc(ctx, p, "PNG"); } }
      else if (type === "tIME" && len >= 7) { ctx.add("note", "structure", "png-time", `Last changed: ${u16be(d, 0)}-${String(d[2]).padStart(2, "0")}-${String(d[3]).padStart(2, "0")} ${[d[4], d[5], d[6]].map((x) => String(x).padStart(2, "0")).join(":")} UTC`); }
      else if (type === "pHYs" && len >= 9 && d[8] === 1) { out.dpi = Math.round(u32be(d, 0) * 0.0254); }
      else if (type === "caBX") { await addC2pa(ctx, d, "PNG caBX chunk"); }
      else if (type !== "IEND" && PNG_KNOWN[type] !== 1) {
        region = "structure";
        const u = unknown.get(type) || { n: 0, bytes: 0, first: d };
        u.n++; u.bytes += len;
        if (unknown.size < 50) { unknown.set(type, u); }
      }
      ctx.region(i, e, type === "IDAT" ? "the compressed picture data" : label, region);
      i = e;
      if (type === "IEND") { end = i; break; }
    }
    for (const [t, u] of unknown) {
      ctx.add(PNG_KNOWN[t] ? "info" : "note", "structure", "png-private", PNG_KNOWN[t] ? `${t} chunk` : `Non-standard chunk "${t}"${u.n > 1 ? ` x ${u.n}` : ""}, ${size(u.bytes)}`, PNG_KNOWN[t] || (looksText(u.first) && u.first.length ? human(u.first.subarray(0, 200)) : toHex(u.first, 24)), ctx.spot(u.first));
    }
    const need = out.row * out.height;
    if (end > 0 && idatBytes && !out.interlaced && need > 0 && need < LIMITS.pixelInflate && out.frames === undefined) {
      const all = idat.length === 1 ? idat[0] : new Uint8Array(idatBytes);
      if (idat.length > 1) { let o = 0; for (const x of idat) { all.set(x, o); o += x.length; } }
      const r = unzlib(all, need + 65536);
      if (r.data.length >= need) { ctx.rows = { data: r.data.subarray(0, need), w: out.width, h: out.height, bits: out.bits, colour: out.kind }; }
      if (r.status === "capped" || r.data.length > need) { ctx.add("high", "structure", "pixels-extra", "More picture data than the picture needs", `${out.width} x ${out.height} needs ${need} bytes. Extra rows can hide data, or leftovers from a crop.`); }
      else if (r.status === "ok" && r.end < all.length) { ctx.add("high", "structure", "pixels-tail", `${size(all.length - r.end)} hidden behind the compressed picture data`, toHex(all.subarray(r.end), 32)); }
      else if (r.status !== "ok" || r.data.length < need) { ctx.add("note", "structure", "pixels-bad", "The picture data is damaged or incomplete"); }
    }
    delete out.row; delete out.kind;
    ctx.rec.encoder = { data_chunks: chunks.items.filter((c) => c.type === "IDAT").length, order: chunks.items.slice(0, 24).map((c) => c.type).join(" ") };
    if (end > 0) { describeTail(ctx, end, "the end of the picture"); } else if (!ctx.partial) { ctx.add("note", "structure", "png-no-end", "The picture has no end chunk", "Cut short, or damaged."); }
  };

  // ==========================================================================
  // 13. GIF, WebP, ICO
  // ==========================================================================
  const parseGif = async (ctx) => {
    const b = ctx.b, n = b.length, out = { format: raw(b, 0, 6), width: u16le(b, 6), height: u16le(b, 8), frames: 0, comments: [], applications: [] };
    ctx.rec.structure = out;
    const skipBlocks = (p) => { while (p < n && b[p]) { p += b[p] + 1; } return p + 1; };
    const join = (p) => { const o = []; let t = 0; while (p < n && b[p] && t < LIMITS.inflate) { const d = b.subarray(p + 1, p + 1 + b[p]); o.push(d); t += d.length; p += b[p] + 1; } const r = new Uint8Array(t); o.reduce((k, x) => { r.set(x, k); return k + x.length; }, 0); return r; };
    let p = 13 + (b[10] & 128 ? 3 * 2 ** ((b[10] & 7) + 1) : 0), end = -1;
    ctx.region(0, p, "the header and palette", "known");
    while (p < n) {
      const start = p;
      if (b[p] === 0x3b) { end = p + 1; break; }
      if (b[p] === 0x2c) {
        out.frames++;
        p = skipBlocks(p + 11 + (b[p + 9] & 128 ? 3 * 2 ** ((b[p + 9] & 7) + 1) : 0));
        ctx.region(start, p, "the compressed picture data", "pixels");
      } else if (b[p] === 0x21) {
        const label = b[p + 1];
        p += 2;
        if (label === 0xfe) { const c = human(join(p)); if (out.comments.length < 50) { out.comments.push(c); ctx.add("note", "structure", "comment", `Comment: ${c}`); } p = skipBlocks(p); }
        else if (label === 0xff) {
          const id = raw(b, p + 1, b[p]), q = p + 1 + b[p];
          if (out.applications.length < 50) { out.applications.push(id); }
          if (/^XMP Data/.test(id)) {
            const s = q, f = find(b, "</x:xmpmeta>", q), z = f < 0 ? -1 : b.indexOf(0, f);
            if (f > 0) { addXmp(ctx, human(b.subarray(s, f + 12), LIMITS.inflate), "GIF XMP", b.subarray(s, f + 12)); p = z < 0 ? n : z + 2; } else { p = skipBlocks(q); }
          } else { if (/^C2PA_GIF/.test(id)) { await addC2pa(ctx, join(q), "GIF extension"); } else if (!/^(NETSCAPE|ANIMEXTS|ICCRGBG1)/.test(id)) { ctx.add("note", "structure", "gif-app", `Application block "${id}"`); } p = skipBlocks(q); }
        } else { p = skipBlocks(p); }
        ctx.region(start, p, "an extension block", "structure");
      } else { ctx.add("note", "structure", "gif-odd", "Broken block", `At byte ${hexAt(p)}.`); break; }
    }
    if (end > 0) { describeTail(ctx, end, "the end of the picture"); } else if (!ctx.partial) { ctx.add("note", "structure", "gif-no-end", "The picture has no end marker", "Cut short, or damaged."); }
  };
  const parseWebp = async (ctx) => {
    const b = ctx.b, chunks = list(), out = { format: "WebP", chunks }, riff = 8 + u32le(b, 4), stop = Math.min(b.length, riff);
    ctx.rec.structure = out;
    for (let i = 12; i + 8 <= stop;) {
      const type = raw(b, i, 4), len = u32le(b, i + 4), e = i + 8 + len;
      if (e > b.length) { if (!ctx.partial) { ctx.add("note", "structure", "webp-cut", `${type.trim()} chunk claims ${size(len)} but the file ends first`); } break; }
      const d = b.subarray(i + 8, e), pixels = /^(VP8 |VP8L|ALPH|ANMF)$/.test(type);
      keep(chunks, { offset: i, type: type.trim(), bytes: len });
      if (type === "VP8X") { Object.assign(out, { width: u24le(d, 4) + 1, height: u24le(d, 7) + 1, animated: !!(d[0] & 2), alpha: !!(d[0] & 16) }); }
      else if (type === "VP8 " && !out.width && at(d, 3, "\x9d\x01\x2a")) { out.width = u16le(d, 6) & 0x3fff; out.height = u16le(d, 8) & 0x3fff; out.mode = "lossy"; }
      else if (type === "VP8L" && !out.width && d[0] === 0x2f) { const v = u32le(d, 1); out.width = (v & 0x3fff) + 1; out.height = ((v >> 14) & 0x3fff) + 1; out.mode = "lossless"; }
      else if (type === "EXIF") { addTiff(ctx, b, i + 8 + (at(d, 0, "Exif") ? 6 : 0), e, "WebP EXIF chunk"); }
      else if (type === "XMP ") { addXmp(ctx, human(d, LIMITS.inflate), "WebP XMP chunk", d); } else if (type === "ICCP") { addIcc(ctx, d, "WebP"); } else if (type === "C2PA") { await addC2pa(ctx, d, "WebP C2PA chunk"); }
      else if (type === "ANMF") { out.frames = (out.frames || 0) + 1; }
      else if (!pixels && type !== "ANIM" && chunks.total < 50) { ctx.add("note", "structure", "webp-unknown", `Non-standard chunk "${type}", ${size(len)}`, toHex(d, 24)); }
      ctx.region(i, e, pixels ? "the compressed picture data" : `the ${type.trim()} chunk`, pixels ? "pixels" : /EXIF|XMP/.test(type) ? "structure" : "known");
      i = e + (len & 1);
    }
    if (riff <= b.length) { describeTail(ctx, riff + (riff & 1 && b[riff] === 0 ? 1 : 0), "the end of the picture"); }
    else if (!ctx.partial) { ctx.add("note", "structure", "webp-short", "The file is shorter than its header says"); }
  };
  const parseIco = (ctx) => {
    const b = ctx.b, n = u16le(b, 4), out = { format: b[2] === 2 ? "CUR" : "ICO", pictures: [] };
    ctx.rec.structure = out;
    let end = 6 + n * 16;
    ctx.region(0, end, "the icon directory", "known");
    for (let k = 0; k < n && 22 + k * 16 <= b.length; k++) {
      const o = 6 + k * 16, len = u32le(b, o + 8), off = u32le(b, o + 12), png = at(b, off, "\x89PNG");
      out.pictures.push({ size: `${b[o] || 256}x${b[o + 1] || 256}`, bits: u16le(b, o + 6), type: png ? "PNG" : "BMP", offset: off, bytes: len });
      if (off + len > b.length) { if (!ctx.partial) { ctx.add("note", "structure", "ico-cut", `Picture ${k + 1} points outside the file`); } continue; }
      if (png) { const w = u32be(b, off + 16), h = u32be(b, off + 20); if (w % 256 !== b[o] || h % 256 !== b[o + 1]) { ctx.add("note", "structure", "ico-size", `Picture ${k + 1} is really ${w} x ${h}, the directory says ${b[o] || 256} x ${b[o + 1] || 256}`); } }
      ctx.region(off, off + len, `icon picture ${k + 1}`, "known");
      // Plain pixels are full of bytes that happen to look like letters.
      if (!png && u32le(b, off) === 40) { ctx.region(off + 40, off + len, `the pixels of icon picture ${k + 1}`, "pixels"); }
      end = Math.max(end, off + len);
    }
    const marks = ctx.regions.slice().sort((x, y) => x.from - y.from);
    let pos = 0;
    for (const r of marks) { if (r.from > pos && b.subarray(pos, r.from).some((v) => v)) { ctx.add("high", "structure", "ico-gap", `${size(r.from - pos)} hidden between the icon's pictures`, `At byte ${hexAt(pos)}.`); } pos = Math.max(pos, r.to); }
    describeTail(ctx, end, "the last icon picture");
  };

  const parseBmp = (ctx) => {
    const b = ctx.b, w = u32le(b, 18) | 0, h = u32le(b, 22) | 0, bits = u16le(b, 28), start = u32le(b, 10), pack = u32le(b, 30), stated = u32le(b, 2), body = (((w * bits + 31) >> 5) * 4) * Math.abs(h);
    const end = (pack === 0 || pack === 3) && w > 0 && u32le(b, 14) >= 40 ? start + body : stated;
    ctx.rec.structure = { format: "BMP", width: w, height: Math.abs(h), bits, stored: h < 0 ? "top row first" : "bottom row first", packed: pack !== 0 && pack !== 3 };
    ctx.region(0, Math.min(start, b.length), "the header", "structure");
    ctx.region(start, Math.min(end, b.length), "the pixels", "pixels");
    if (start > 14 + u32le(b, 14) + 4 * Math.min(256, bits <= 8 ? 2 ** bits : 4)) { ctx.add("note", "structure", "bmp-gap", `${size(start - 14 - u32le(b, 14))} between the header and the pixels`, "More than a palette needs.", [14 + u32le(b, 14), start]); }
    if (end <= b.length) { describeTail(ctx, end, "the end of the picture"); } else if (!ctx.partial) { ctx.add("note", "structure", "bmp-cut", "The file ends before its picture does"); }
  };

  // ==========================================================================
  // 14. HEIC, AVIF, MP4, MOV
  // ==========================================================================
  const HOLDERS = new Set(["moov", "trak", "mdia", "minf", "stbl", "edts", "udta", "iprp", "ipco", "dinf", "moof", "traf", "ilst", "mvex"]);
  const ITUNES = { "\xa9too": "Encoder", "\xa9nam": "Title", "\xa9ART": "Artist", "\xa9cmt": "Comment", "\xa9swr": "Software", "\xa9mak": "Camera make", "\xa9mod": "Camera model", "\xa9day": "Date", "\xa9xyz": "GPS position", desc: "Description" };
  const parseBoxes = async (ctx) => {
    const b = ctx.b, boxes = list(), out = { format: KINDS[ctx.rec.type.detected][0], boxes }, items = new Map(), places = [], c2pa = [];
    ctx.rec.structure = out;
    let end = 0, count = 0, cut = false;
    const num = (o, k) => { let v = 0; for (let i = 0; i < k; i++) { v = v * 256 + (b[o + i] || 0); } return v; };
    const tag = (type, s) => { if (s && ITUNES[type]) { ctx.add(/xyz|mak|mod|ART/.test(type) ? "high" : "note", "media", "media-tag", `${ITUNES[type]}: ${s}`); } };
    const walk = (from, to, depth, parent) => {
      for (let o = from; o + 8 <= to;) {
        if (++count > LIMITS.boxes || depth > LIMITS.boxDepth) { out.stopped = "too many or too deeply nested boxes"; return; }
        let len = u32be(b, o), h = 8;
        const type = raw(b, o + 4, 4);
        if (len === 1) { len = u64be(b, o + 8); h = 16; } else if (len === 0) { len = to - o; }
        if (len < h) { if (depth === 0) { cut = true; } return; }
        const e = o + len, p = o + h;
        keep(boxes, { offset: o, type: visible(type), bytes: len, depth });
        if (depth === 0) {
          if (e > b.length) { cut = true; if (!ctx.partial) { ctx.add("note", "structure", "box-cut", `Box "${visible(type)}" claims ${size(len)} but the file ends first`); } }
          end = Math.min(e, b.length);
          ctx.region(o, end, `the "${visible(type)}" box`, type === "mdat" ? "pixels" : "known");
        }
        const lim = Math.min(e, to, b.length);
        if (type === "ftyp") { out.brand = raw(b, p, 4).trim(); }
        else if (type === "ispe" && lim - p >= 12) { const w = u32be(b, p + 4), hgt = u32be(b, p + 8); if (w * hgt > (out.width || 0) * (out.height || 0)) { out.width = w; out.height = hgt; } }
        else if (type === "mvhd" && lim - p >= 16) {
          const t = b[p] ? u64be(b, p + 4) : u32be(b, p + 4), unix = t - 2082844800;
          if (unix > 0 && unix < 4e9) { ctx.add("note", "media", "media-date", `Recorded or encoded: ${new Date(unix * 1000).toISOString().slice(0, 19).replace("T", " ")} UTC`); }
        } else if (type === "tkhd" && lim - p >= 84) { const q = p + (b[p] ? 88 : 76), w = u16be(b, q), g = u16be(b, q + 4); if (w && !out.width) { out.width = w; out.height = g; } }
        else if (parent === "udta" && ITUNES[type] && type[0] === "\xa9") { const k = u16be(b, p); tag(type, human(b.subarray(p + 4, Math.min(lim, p + 4 + k)))); }
        else if (parent === "ilst" && at(b, p + 4, "data")) { tag(type, human(b.subarray(p + 16, Math.min(lim, p + u32be(b, p))))); }
        else if (type === "uuid") {
          const id = toHex(b.subarray(p, p + 16));
          if (id === "be7acfcb97a942e89c71999491e3afac") { addXmp(ctx, human(b.subarray(p + 16, lim), LIMITS.inflate), "XMP box", b.subarray(p + 16, lim)); }
          else if (id === "d8fec3d61b0e483c92975828877ec481") { const z = b.indexOf(0, p + 20); if (raw(b, p + 20, z - p - 20) === "manifest") { c2pa.push(b.subarray(z + 9, lim)); } }
          else { ctx.add("note", "structure", "box-uuid", `Private box ${id}`, size(len)); }
        } else if (type === "infe" && b[p] >= 2) { const w = b[p] === 2 ? 2 : 4, id = num(p + 4, w), t = raw(b, p + 6 + w, 4); items.set(id, { type: t, mime: t === "mime" ? raw(b, b.indexOf(0, p + 10 + w) + 1, 40).split("\0")[0] : "" }); }
        else if (type === "iinf") { walk(p + (b[p] ? 8 : 6), lim, depth + 1, type); }
        else if (type === "iloc") {
          const v = b[p], [so, sl, sb, si] = [b[p + 4] >> 4, b[p + 4] & 15, b[p + 5] >> 4, b[p + 5] & 15], w = v < 2 ? 2 : 4;
          let q = p + 6 + w;
          for (let k = num(p + 6, w); k > 0 && q < lim && places.length < 2000; k--) {
            const id = num(q, w); q += w;
            const method = v ? u16be(b, q) & 15 : 0; q += v ? 4 : 2;
            const base = num(q, sb); q += sb;
            const ex = num(q, 2); q += 2;
            for (let x = 0; x < ex && q < lim; x++) { if (v) { q += si; } const off = num(q, so); q += so; const l = num(q, sl); q += sl; if (x === 0) { places.push({ id, method, offset: base + off, bytes: l, parts: ex }); } }
          }
        }
        if (type === "meta") { walk(at(b, p + 4, "hdlr") ? p : p + 4, lim, depth + 1, type); } else if (HOLDERS.has(type)) { walk(p, lim, depth + 1, type); }
        o = e;
      }
    };
    walk(0, b.length, 0, "");
    for (const x of places) {
      const it = items.get(x.id);
      if (!it || x.method !== 0 || x.offset + x.bytes > b.length || x.parts !== 1) { continue; }
      if (it.type === "Exif") { addTiff(ctx, b, x.offset + 4 + u32be(b, x.offset), x.offset + x.bytes, "EXIF item"); }
      else if (it.mime === "application/rdf+xml") { addXmp(ctx, human(b.subarray(x.offset, x.offset + x.bytes), LIMITS.inflate), "XMP item", b.subarray(x.offset, x.offset + x.bytes)); }
    }
    for (const d of c2pa) { await addC2pa(ctx, d, "C2PA box"); }
    if (end && !cut) { describeTail(ctx, end, "the last box"); } else if (cut && !ctx.partial && end < b.length) { describeTail(ctx, end, "the last readable box"); }
  };

  // ==========================================================================
  // 15. A quick look inside archives and documents
  // ==========================================================================
  const RUNS = /\.(exe|scr|com|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk|msi|jar|dll|sh|desktop|run|appimage|apk|reg|iso|img|html?)$/i;
  const parseZip = (ctx) => {
    const b = ctx.b, names = list(), out = { format: "ZIP", files: names };
    ctx.rec.structure = out;
    let eo = -1;
    for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) { if (at(b, i, "PK\x05\x06")) { eo = i; break; } }
    if (eo < 0) { if (!ctx.partial) { ctx.add("note", "structure", "zip-cut", "No table of contents, so the archive is cut short or damaged"); } return; }
    const entries = u16le(b, eo + 10), dirSize = u32le(b, eo + 12);
    const shift = eo - dirSize - u32le(b, eo + 16);
    let o = eo - dirSize, locked = 0, packed = 0, full = 0;
    const runs = [], escape = [], lying = [];
    for (let k = 0; k < entries && o >= 0 && at(b, o, "PK\x01\x02"); k++) {
      const nl = u16le(b, o + 28), name = human(b.subarray(o + 46, o + 46 + nl));
      keep(names, { name, bytes: u32le(b, o + 24) });
      if (u16le(b, o + 8) & 1) { locked++; }
      packed += u32le(b, o + 20); full += u32le(b, o + 24);
      if (runs.length < 8 && RUNS.test(name)) { runs.push(name); }
      if (escape.length < 8 && (/(^|[\\/])\.\.([\\/]|$)/.test(name) || /^([\\/]|[A-Za-z]:)/.test(name))) { escape.push(name); }
      if (lying.length < 8 && nameTricks(name).length) { lying.push(name); }
      o += 46 + nl + u16le(b, o + 30) + u16le(b, o + 32);
    }
    ctx.add("info", "structure", "zip-files", `${names.total} file(s) in the archive`, names.items.slice(0, 12).map((x) => x.name).join(", "));
    if (runs.length) { ctx.add("high", "structure", "zip-runs", "Holds files that can run", runs.join(", ")); }
    if (escape.length) { ctx.add("high", "structure", "zip-escape", "File names that try to leave the folder you unpack to", escape.join(", ")); }
    if (lying.length) { ctx.add("high", "structure", "zip-names", "Disguised file names", lying.join(", ")); }
    if (locked) { ctx.add("note", "structure", "zip-locked", `${locked} file(s) are password-protected`, "That also hides them from virus scanners."); }
    if (full > 1e9 && full / Math.max(1, packed) > 200) { ctx.add("high", "structure", "bomb", `Unpacks to ${size(full)} from ${size(packed)}`, "A decompression bomb. It was not unpacked."); }
    if (shift > 0) { ctx.add("note", "structure", "zip-front", `${size(shift)} in front of the archive`, "Self-extracting archives do this, and so do disguised ones."); }
  };
  const parsePdf = (ctx) => {
    ctx.rec.structure = { format: raw(ctx.b, 1, 7).trim() };
    for (const [sig, title] of [["/JavaScript", "Contains JavaScript"], ["/Launch", "Can try to start a program"], ["/EmbeddedFile", "Has files attached inside"], ["/OpenAction", "Does something as soon as it opens"], ["/Encrypt", "Encrypted"]]) {
      if (find(ctx.b, sig) >= 0) { ctx.add(/Java|Launch/.test(sig) ? "high" : "note", "structure", "pdf-active", title, `Found ${sig}. Packed objects weren't searched, so there may be more.`); }
    }
  };
  // ==========================================================================
  // 9b. Inside the picture itself. Pixels are decoded here, from the file's own
  //     bytes. A canvas would be easier, but it rounds colours, and Brave
  //     changes pixels on purpose when a script reads one.
  // ==========================================================================
  const pause = async (ctx, since) => { if (ctx.meta.pause && Date.now() - since.t > 40) { await ctx.meta.pause(); since.t = Date.now(); } };
  // Undoes the PNG row filters. Returns one byte per channel (the low one for 16-bit pictures).
  const pngPixels = async (ctx, rows, w, h, bits, colour) => {
    const ch = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[colour], bpp = Math.max(1, (ch * bits) >> 3), stride = Math.ceil((w * ch * bits) / 8), since = { t: Date.now() };
    if (!ch || rows.length < (stride + 1) * h || (bits < 8 && colour !== 3 && colour !== 0)) { return null; }
    const out = bits === 8 ? new Uint8Array(stride * h) : new Uint8Array(w * h * ch);
    let up = new Uint8Array(stride), row = new Uint8Array(stride);
    for (let y = 0; y < h; y++) {
      const o = y * (stride + 1), f = rows[o], src = rows.subarray(o + 1, o + 1 + stride);
      if (f > 4) { return null; }
      for (let x = 0; x < stride; x++) {
        const a = x >= bpp ? row[x - bpp] : 0, b = up[x];
        let p = 0;
        if (f === 1) { p = a; } else if (f === 2) { p = b; } else if (f === 3) { p = (a + b) >> 1; }
        else if (f === 4) { const c = x >= bpp ? up[x - bpp] : 0, q = a + b - c, pa = Math.abs(q - a), pb = Math.abs(q - b), pc = Math.abs(q - c); p = pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
        row[x] = src[x] + p;
      }
      if (bits === 8) { out.set(row, y * stride); }
      else if (bits === 16) { for (let x = 0; x < w * ch; x++) { out[y * w * ch + x] = row[x * 2 + 1]; } }
      else { for (let x = 0; x < w; x++) { out[y * w + x] = (row[(x * bits) >> 3] >> (8 - bits - ((x * bits) & 7))) & ((1 << bits) - 1); } }
      [up, row] = [row, up];
      if ((y & 63) === 63) { await pause(ctx, since); }
    }
    return { w, h, ch, data: out, names: { 1: colour === 3 ? "I" : "L", 2: "LA", 3: "RGB", 4: "RGBA" }[ch] };
  };
  // A PNG that sits inside another file, such as an icon.
  const innerPng = async (ctx, b) => {
    const parts = [];
    let head = null;
    for (let i = 8; i + 12 <= b.length;) { const n = u32be(b, i), t = raw(b, i + 4, 4); if (i + 12 + n > b.length) { break; } if (t === "IHDR") { head = b.subarray(i + 8, i + 21); } else if (t === "IDAT") { parts.push(b.subarray(i + 8, i + 8 + n)); } i += 12 + n; }
    if (!head || head[12] || !parts.length) { return null; }
    const w = u32be(head, 0), h = u32be(head, 4), need = (Math.ceil((w * head[8] * [1, 0, 3, 1, 2, 0, 4][head[9]]) / 8) + 1) * h;
    return need > 0 && need < LIMITS.pixelInflate ? pngPixels(ctx, unzlib(join(...parts), need + 1024).data, w, h, head[8], head[9]) : null;
  };
  // Uncompressed Windows bitmap, 24 or 32 bits. Icons store double the height, because a mask follows.
  const bmpPixels = (b, head, start, icon) => {
    const w = u32le(b, head + 4) | 0, hh = u32le(b, head + 8) | 0, h = icon ? Math.abs(hh) >> 1 : Math.abs(hh), bits = u16le(b, head + 14), pack = u32le(b, head + 16), ch = bits / 8, stride = (((w * bits) / 8 + 3) >> 2) * 4;
    if (w <= 0 || h <= 0 || w * h > 4e7 || (bits !== 24 && bits !== 32) || (pack !== 0 && pack !== 3) || start + stride * h > b.length) { return null; }
    const out = new Uint8Array(w * h * ch);
    for (let y = 0; y < h; y++) { const s = start + (hh > 0 ? h - 1 - y : y) * stride; for (let x = 0; x < w; x++) { const i = s + x * ch, o = (y * w + x) * ch; out[o] = b[i + 2]; out[o + 1] = b[i + 1]; out[o + 2] = b[i]; if (ch === 4) { out[o + 3] = b[i + 3]; } } }
    return { w, h, ch, data: out, names: ch === 4 ? "RGBA" : "RGB" };
  };

  // ------------------------------------------------- reading the lowest bits
  // One way of walking through a picture. `order` names the channels in the order they are read.
  const ORDERS = { RGB: ["RGB", "BGR", "R", "G", "B"], RGBA: ["RGB", "BGR", "RGBA", "ABGR", "R", "G", "B", "A"], L: ["L"], LA: ["L", "LA", "A"], I: ["I"] };
  const pullBits = (pic, how, max) => {
    const { w, h, ch, data } = pic, at = [...how.order].map((c) => pic.names.indexOf(c)), out = new Uint8Array(Math.min(max, Math.floor((w * h * at.length) / 8)));
    let n = 0, v = 0, k = 0, nine = 0;
    const total = w * h;
    for (let i = 0; i < total && n < out.length; i++) {
      const x = how.columns ? Math.floor(i / h) : i % w, y0 = how.columns ? i % h : Math.floor(i / w), y = how.upward ? h - 1 - y0 : y0, p = (y * w + x) * ch;
      for (const c of at) {
        // Stepic uses nine values per letter, and the ninth says whether to go on.
        if (how.ninth && ++nine === 9) { nine = 0; continue; }
        const bit = (data[p + c] >> how.bit) & 1;
        v = how.low_first ? v | (bit << k) : (v << 1) | bit;
        if (++k === 8) { if (n < out.length) { out[n++] = v; } v = 0; k = 0; }
      }
    }
    return out.subarray(0, n);
  };
  // Does this start like something a person wrote or a file someone hid? Random bits almost never do.
  const FILE_STARTS = ["\x89PNG\r\n\x1a\n", "PK\x03\x04", "%PDF-", "Rar!\x1a\x07", "7z\xbc\xaf\x27\x1c", "\x7fELF", "\xff\xd8\xff\xe0", "\xff\xd8\xff\xe1", "GIF89a", "GIF87a", "SQLite format 3\0", "-----BEGIN ", "\xfd7zXZ\0", "Salted__", "OPENSTEGO"];
  const readable = (d, from) => { let i = from; while (i < d.length) { const v = d[i]; if ((v >= 32 && v < 127) || v === 10 || v === 13 || v === 9) { i++; } else if (v >= 0xc3 && v < 0xe0 && (d[i + 1] & 0xc0) === 0x80) { i += 2; } else if (v >= 0xe1 && v < 0xf0 && (d[i + 1] & 0xc0) === 0x80 && (d[i + 2] & 0xc0) === 0x80) { i += 3; } else { break; } } return i; };
  const likeWriting = (s) => { const l = (s.match(/[\p{L}\d ]/gu) || []).length, seen = new Set(s).size; return l / s.length >= 0.75 && seen >= Math.min(8, Math.ceil(s.length / 2)) && !/(.{1,4})\1{4}/.test(s.slice(0, 64)); };
  const opens = (d, shortToo = true) => {
    if (d.length < 12) { return null; }
    for (const skip of [0, 4, 8]) { const f = FILE_STARTS.find((x) => at(d, skip, x)); if (f) { const k = detect(d.subarray(skip)); return { what: KINDS[k] && k !== "unknown" && k !== "text" ? KINDS[k][0] : f.startsWith("Salted") ? "OpenSSL-encrypted data" : f === "OPENSTEGO" ? "OpenStego message" : "key or certificate text", skip }; } }
    // Stated length, then exactly that much text. Short messages only count with such a length in front.
    const counted = /^(\d{1,6}):/.exec(raw(d, 0, 7));
    const lead = counted ? [[counted[0].length, +counted[1]]] : [[4, u32be(d, 0)], [4, u32le(d, 0)], [4, u32be(d, 0) / 8], [2, u16be(d, 0)], [2, u16le(d, 0)]];
    for (const [skip, n] of lead) {
      if (!Number.isInteger(n) || n < (counted ? 3 : skip === 2 || !shortToo ? 12 : 5) || n > 1e6) { continue; }
      const want = Math.min(d.length, skip + n), end = readable(d, skip), s = human(d.subarray(skip, want));
      if ((end >= want - 3 || (counted && s.length >= n)) && s.length >= Math.min(n, 3) && (counted || n < 16 ? /^[\p{L}\d\s.,!?'"():;/_-]+$/u.test(s) : likeWriting(s))) { return { what: "text", skip, text: s, length: n, stated: true }; }
    }
    for (const skip of [0, 1, 2, 4, 8]) {
      const end = readable(d, skip), s = human(d.subarray(skip, end));
      if (s.length >= 16 && likeWriting(s)) { return { what: "text", skip, text: s, length: s.length }; }
    }
    return null;
  };
  const wordsFor = (how) => `lowest bit${how.bit ? " but one" : ""} of ${how.order === "RGB" ? "red, green and blue" : how.order === "BGR" ? "blue, green and red" : how.order.split("").map((c) => ({ R: "red", G: "green", B: "blue", A: "transparency", L: "brightness", I: "the palette number" })[c]).join(", ")}, ${how.columns ? "column by column" : `row by row${how.upward ? " from the bottom" : ""}`}`;
  const searchBits = (pic) => {
    const tries = [];
    for (const order of ORDERS[pic.names]) { for (const bit of [0, 1]) { for (const [columns, upward] of [[false, false], [true, false], [false, true]]) { for (const low_first of [false, true]) { tries.push({ order, bit, columns, upward, low_first }); } } } }
    if (pic.ch >= 3) { tries.push({ order: "RGB", bit: 0, ninth: true }); }
    for (const how of tries) { const hit = opens(pullBits(pic, how, 2048), !how.bit && how.order.length > 2); if (hit) { return { tries: tries.length, how, hit }; } }
    return { tries: tries.length };
  };
  // Sample pair analysis (Dumitrescu, Wu and Wang, 2003): how much of the lowest bit plane has been
  // overwritten? Natural neighbours are lopsided in a known way, and overwriting evens that out.
  const samplePairs = (pic, channel, y0, y1) => {
    const { w, ch, data } = pic;
    const seen = new Uint32Array(256);
    let P = 0, X = 0, Y = 0, Z = 0, W = 0, C = 0;
    for (let y = y0; y < y1; y++) {
      for (let x = 0; x + 1 < w; x++) {
        const i = (y * w + x) * ch + channel, u = data[i], v = data[i + ch];
        // Clipped black and white always look overwritten, because nothing lies beyond them.
        if (u < 2 || v < 2 || u > 253 || v > 253) { continue; }
        P++; seen[v]++;
        if (u === v) { Z++; continue; }
        if ((v & 1) === 0 ? u < v : u > v) { X++; } else { Y++; }
        if (u >> 1 === v >> 1) { W++; } else if (u - v === 1 || v - u === 1) { C++; }
      }
    }
    const a = (W + Z) / 2, b = 2 * X - P, c = Y - X;
    // Second witness. Two neighbours one step apart are 6 and 7 as often as 7 and 8, in any untouched
    // picture. Overwriting lowest bits makes the 6-and-7 kind far more common. Heavy grain hides this, so then nothing is claimed.
    const tilt = W + C > 200 ? (W - C) / (W + C) : 0;
    // A flat colour with a little grain can lean the same way by luck. Its counts predict how much, so that part is taken off.
    let we = 0, ce = 0;
    for (let k = 2; k < 253; k++) { if (k & 1) { ce += seen[k] * seen[k + 1]; } else { we += seen[k] * seen[k + 1]; } }
    const luck = we + ce ? (we - ce) / (we + ce) : 0;
    // Third witness: overwriting fills both halves of every pair of values. Stretched contrast leaves one half empty.
    let lonely = 0, all = 0;
    for (let k = 0; k < 256; k += 2) { const n = seen[k] + seen[k + 1]; if (n > 40) { all += n; if (Math.min(seen[k], seen[k + 1]) < n * 0.04) { lonely += n; } } }
    const empty = all ? lonely / all : 0;
    if (!a) { return { rate: 0, flat: 0, tilt: 0, net: 0, empty }; }
    const disc = b * b - 4 * a * c, r = disc > 0 ? Math.sqrt(disc) : 0, p = Math.min(Math.abs((-b + r) / (2 * a)), Math.abs((-b - r) / (2 * a)));
    return { rate: Math.min(1, p), flat: Z / P, tilt, net: tilt > 0.95 ? tilt : tilt - Math.max(0, luck), empty };
  };
  // The number alone proves nothing: old, noisy photos reach 0.3 untouched. The pattern does. Hidden data
  // fills the picture evenly or stops at a sharp line, and camera noise wanders with what's in the picture.
  const readStrips = (strips) => {
    const avg = (a) => a.reduce((x, y) => x + y, 0) / a.length, r = strips.map((x) => x.rate), mean = avg(r), spread = Math.sqrt(avg(r.map((x) => (x - mean) ** 2)));
    const backed = (a, least) => avg(a.map((x) => x.net)) > least && a.filter((x) => x.net > least / 2).length >= a.length * 0.8 && avg(a.map((x) => x.empty)) < 0.05;
    if (mean > 0.88 && Math.min(...r) > 0.75 && backed(strips, 0.12)) { return { kind: "full", share: 1 }; }
    for (let k = 11; k >= 1; k--) {
      // The strip where it stops is only partly filled, so it is left out.
      const head = r.slice(0, k), rest = r.slice(k + 1);
      if (rest.length && avg(head) > 0.87 && Math.min(...head) > 0.78 && Math.max(...rest) < 0.6 && avg(rest) < 0.3 && rest[0] < avg(head) - 0.45 && backed(strips.slice(0, k), 0.12) && Math.abs(avg(strips.slice(k + 1).map((x) => x.tilt))) < 0.1) { return { kind: "top", share: +((k + Math.min(1, Math.max(0, r[k]))) / 12).toFixed(2) }; }
    }
    if (mean > 0.12 && spread < 0.02 + mean * 0.05 && backed(strips, 0.04 + mean * 0.08)) { return { kind: "even", share: +mean.toFixed(2) }; }
    return { kind: "none", share: 0 };
  };
  const lookInPixels = async (ctx, pic, name) => {
    const { w, h, ch, data, names } = pic, out = { picture: name }, since = { t: Date.now() };
    const s = searchBits(pic);
    out.ways_tried = s.tries;
    if (s.hit) {
      const all = pullBits(pic, s.how, LIMITS.inflate), from = s.hit.skip, end = s.hit.what === "text" ? Math.min(all.length, s.hit.stated ? from + s.hit.length : readable(all, from)) : all.length;
      out.message = { where: wordsFor(s.how), kind: s.hit.what, bytes: end - from, how: { ...s.how, skip: from, bytes: end - from }, ...(s.hit.what === "text" ? { text: human(all.subarray(from, end), 4000) } : { first_bytes: toHex(all.subarray(from), 32) }) };
    }
    await pause(ctx, since);
    const colour = names.startsWith("RGB") ? [0, 1, 2] : names[0] === "L" ? [0] : [];
    if (colour.length && w * h >= 10000 && h >= 16) {
      // Twelve strips, so a message that only fills the top shows up as a step.
      const strips = [];
      for (let k = 0; k < 12; k++) {
        const y0 = Math.floor((k * h) / 12), y1 = Math.min(Math.floor(((k + 1) * h) / 12), y0 + Math.max(1, Math.ceil(400000 / w))), r = colour.map((c) => samplePairs(pic, c, y0, y1));
        strips.push(Object.fromEntries(["rate", "flat", "tilt", "net", "empty"].map((key) => [key, r.reduce((n, x) => n + x[key], 0) / r.length])));
        await pause(ctx, since);
      }
      out.strips = strips.map((x) => +x.rate.toFixed(3));
      out.flat = +(strips.reduce((n, x) => n + x.flat, 0) / 12).toFixed(3);
      out.estimate = +(strips.reduce((n, x) => n + x.rate, 0) / 12).toFixed(3);
      out.tilt = +(strips.reduce((n, x) => n + x.tilt, 0) / 12).toFixed(3);
      out.reading = readStrips(strips);
    }
    if (names.endsWith("A")) {
      const a = ch - 1, seen = new Set();
      let clear = 0;
      for (let i = 0, n = w * h; i < n; i++) { const p = i * ch, v = data[p + a]; if (!v) { clear++; if (seen.size < 4096) { seen.add(ch === 4 ? (data[p] << 16) | (data[p + 1] << 8) | data[p + 2] : data[p]); } } }
      out.transparent = { pixels: clear, share: +(clear / (w * h)).toFixed(3), colours_underneath: seen.size };
    }
    return out;
  };

  // ==========================================================================
  // 9c. JPEG: down to the numbers it stores, without drawing anything
  // ==========================================================================
  const jpegNumbers = async (ctx, b, from, to, limit = 2.5e7) => {
    const qt = {}, hf = {}, comps = [], since = { t: Date.now() };
    let i = from + 2, w = 0, h = 0, mode = 0, restart = 0, hm = 1, vm = 1;
    const table = (counts, vals) => {
      const look = new Uint16Array(65536);
      let code = 0, k = 0;
      for (let l = 1; l <= 16; l++) { for (let n = 0; n < counts[l - 1]; n++, k++) { const a = code << (16 - l), e = a + (1 << (16 - l)); if (e > 65536) { return null; } look.fill((l << 8) | vals[k], a, e); code++; } code <<= 1; }
      return look;
    };
    // One pass over the picture. p is its header, start its first byte. Gives back where it ended, 0 for a kind
    // this can't read, or -1 for damage.
    const readScan = async (p, start) => {
      let i = start;
      const n = b[p], scan = [];
      for (let k = 0; k < n; k++) { const c = comps.find((x) => x.id === b[p + 1 + k * 2]); if (!c) { return 0; } const t = b[p + 2 + k * 2]; scan.push({ c, dc: hf[t >> 4], ac: hf[0x10 | (t & 15)] }); }
      const ss = b[p + 1 + n * 2], se = b[p + 2 + n * 2], ah = b[p + 3 + n * 2] >> 4, al = b[p + 3 + n * 2] & 15, prog = mode === 0xc2;
      if (!n || ss > 63 || se > 63 || se < ss || (!ah && ss === 0 && scan.some((x) => !x.dc)) || ((prog ? ss > 0 : true) && scan.some((x) => !x.ac))) { return 0; }
      // ---- bits
      let hold = 0, bits = 0, over = 0, eob = 0;
      const more = () => { while (bits <= 16) { let v = 0; if (i < to) { v = b[i]; if (v === 0xff) { if (b[i + 1] === 0) { i += 2; } else { v = 0; over++; } } else { i++; } } else { over++; } hold = ((hold << 8) | v) & 0xffffff; bits += 8; } };
      const sym = (t) => { more(); const x = t[(hold >> (bits - 16)) & 0xffff], l = x >> 8; if (!l) { throw new Error("bad picture data"); } bits -= l; return x & 255; };
      const get = (k) => { if (!k) { return 0; } more(); bits -= k; return (hold >> bits) & ((1 << k) - 1); };
      const ext = (k) => { const v = get(k); return v < 1 << (k - 1) ? v - (1 << k) + 1 : v; };
      const block = (s, o) => {
        const d = s.c.data;
        if (!prog) {
          const t = sym(s.dc);
          s.pred += t ? ext(t) : 0; d[o] = s.pred;
          for (let k = 1; k < 64; k++) { const rs = sym(s.ac), r = rs >> 4, q = rs & 15; if (!q) { if (r < 15) { break; } k += 15; continue; } k += r; if (k > 63) { break; } d[o + k] = ext(q); }
          return;
        }
        if (ss === 0) { if (ah) { if (get(1)) { d[o] |= 1 << al; } } else { const t = sym(s.dc); s.pred += t ? ext(t) : 0; d[o] = s.pred * (1 << al); } return; }
        if (!ah) {
          if (eob > 0) { eob--; return; }
          for (let k = ss; k <= se; k++) { const rs = sym(s.ac), r = rs >> 4, q = rs & 15; if (!q) { if (r < 15) { eob = (1 << r) - 1 + get(r); break; } k += 15; continue; } k += r; if (k > 63) { break; } d[o + k] = ext(q) * (1 << al); }
          return;
        }
        const one = 1 << al, fix = (j) => { if (get(1) && !(d[j] & one)) { d[j] += d[j] > 0 ? one : -one; } };
        let k = ss;
        if (!eob) {
          for (; k <= se; k++) {
            const rs = sym(s.ac), q = rs & 15;
            let r = rs >> 4, v = 0;
            if (q) { v = get(1) ? one : -one; } else if (r < 15) { eob = (1 << r) + get(r); break; }
            for (; k <= se; k++) { const j = o + k; if (d[j]) { fix(j); } else { if (r === 0) { if (v) { d[j] = v; } break; } r--; } }
          }
        }
        if (eob > 0) { for (; k <= se; k++) { if (d[o + k]) { fix(o + k); } } eob--; }
      };
      const single = n === 1, c0 = scan[0].c, mx = single ? c0.cw : Math.ceil(w / (8 * hm)), my = single ? c0.chh : Math.ceil(h / (8 * vm));
      for (const s of scan) { s.pred = 0; }
      try {
        for (let k = 0, total = mx * my; k < total && over < 8; k++) {
          if (restart && k && k % restart === 0) {
            bits = 0; hold = 0; eob = 0; over = 0;
            while (i + 1 < to && !(b[i] === 0xff && b[i + 1] >= 0xd0 && b[i + 1] <= 0xd7)) { if (b[i] === 0xff && b[i + 1] !== 0 && b[i + 1] !== 0xff) { break; } i++; }
            if (b[i] === 0xff && b[i + 1] >= 0xd0 && b[i + 1] <= 0xd7) { i += 2; }
            for (const s of scan) { s.pred = 0; }
          }
          const x = k % mx, y = (k - x) / mx;
          if (single) { const o = (y * c0.bw + x) * 64; block(scan[0], o); }
          else { for (const s of scan) { for (let v = 0; v < s.c.v; v++) { for (let u = 0; u < s.c.h; u++) { block(s, ((y * s.c.v + v) * s.c.bw + x * s.c.h + u) * 64); } } } }
          if (x === 0 && (y & 7) === 7) { await pause(ctx, since); }
        }
      } catch { return -1; }
      while (i + 1 < to && !(b[i] === 0xff && b[i + 1] !== 0 && b[i + 1] !== 0xff && !(b[i + 1] >= 0xd0 && b[i + 1] <= 0xd7))) { i++; }
      return i;
    };
    while (i + 4 <= to) {
      if (b[i] !== 0xff) { i++; continue; }
      const m = b[i + 1];
      if (m === 0xff) { i++; continue; }
      if (m === 0xd9) { break; }
      if (m === 0 || m === 1 || (m >= 0xd0 && m <= 0xd8)) { i += 2; continue; }
      const len = u16be(b, i + 2), p = i + 4, e = i + 2 + len;
      if (len < 2 || e > to) { break; }
      if (m === 0xdb) { for (let q = p; q + 65 <= e;) { const wide2 = b[q] >> 4, t = new Uint16Array(64); for (let k = 0; k < 64; k++) { t[k] = wide2 ? u16be(b, q + 1 + k * 2) : b[q + 1 + k]; } qt[b[q] & 15] = t; q += wide2 ? 129 : 65; } }
      else if (m === 0xc4) { for (let q = p; q + 17 <= e;) { const c = b.subarray(q + 1, q + 17), n = c.reduce((x, y) => x + y, 0); hf[b[q]] = table(c, b.subarray(q + 17, q + 17 + n)); q += 17 + n; } }
      else if (m === 0xdd) { restart = u16be(b, p); }
      else if (SOF.has(m)) {
        if (m > 0xc2 || b[p] !== 8 || comps.length) { return null; }
        mode = m; h = u16be(b, p + 1); w = u16be(b, p + 3);
        for (let k = 0; k < b[p + 5]; k++) { comps.push({ id: b[p + 6 + k * 3], h: b[p + 7 + k * 3] >> 4, v: b[p + 7 + k * 3] & 15, tq: b[p + 8 + k * 3] }); }
        if (!w || !h || !comps.length || comps.length > 4 || comps.some((c) => !c.h || !c.v || c.h > 4 || c.v > 4)) { return null; }
        hm = Math.max(...comps.map((c) => c.h)); vm = Math.max(...comps.map((c) => c.v));
        const mx = Math.ceil(w / (8 * hm)), my = Math.ceil(h / (8 * vm));
        if (comps.reduce((n, c) => n + mx * my * c.h * c.v * 64, 0) > limit * 3) { return null; }
        for (const c of comps) { c.bw = mx * c.h; c.bh = my * c.v; c.cw = Math.ceil(Math.ceil((w * c.h) / hm) / 8); c.chh = Math.ceil(Math.ceil((h * c.v) / vm) / 8); c.data = new Int16Array(c.bw * c.bh * 64); }
      }
      i = e;
      if (m !== 0xda) { continue; }
      if (!comps.length) { return null; }
      i = await readScan(p, e);
      if (i <= 0) { return i ? { w, h, comps, qt, prog: mode === 0xc2, broken: true } : null; }
    }
    return comps.length ? { w, h, hm, vm, comps, qt, prog: mode === 0xc2, broken: false } : null;
  };

  // JSteg and its relatives swap the lowest bit of every number that isn't 0 or 1.
  const numberBits = (num, how, max) => {
    const out = new Uint8Array(max), { comps, hm, vm, w, h } = num, use = how.luma ? comps.slice(0, 1) : comps, mx = comps.length === 1 ? comps[0].cw : Math.ceil(w / (8 * hm)), my = comps.length === 1 ? comps[0].chh : Math.ceil(h / (8 * vm));
    let n = 0, v = 0, k = 0;
    for (let m = 0; m < mx * my; m++) {
      const x = m % mx, y = (m - x) / mx;
      for (const c of use) {
        const ch = comps.length === 1 ? 1 : c.h, cv = comps.length === 1 ? 1 : c.v;
        for (let a = 0; a < cv; a++) { for (let u = 0; u < ch; u++) {
          const o = ((y * cv + a) * c.bw + x * ch + u) * 64;
          for (let j = how.dc ? 0 : 1; j < 64; j++) {
            const d = c.data[o + j];
            if (d === 0 || d === 1 || (how.skip_minus && d === -1)) { continue; }
            v = how.low_first ? v | ((d & 1) << k) : (v << 1) | (d & 1);
            if (++k === 8) { out[n++] = v; v = 0; k = 0; if (n === max) { return out; } }
          }
        } }
      }
    }
    return out.subarray(0, n);
  };
  const lookInNumbers = (num) => {
    const out = { picture: "the JPEG's stored numbers" }, tries = [], c = num.comps[0], blocks = c.bw * c.bh;
    for (const dc of [false, true]) { for (const skip_minus of [false, true]) { for (const luma of num.comps.length > 1 ? [false, true] : [true]) { for (const low_first of [false, true]) { tries.push({ dc, skip_minus, luma, low_first }); } } } }
    out.ways_tried = tries.length;
    for (const how of tries) {
      const hit = opens(numberBits(num, how, 2048));
      if (!hit) { continue; }
      const all = numberBits(num, how, 4 * 1024 * 1024), end = hit.what === "text" ? Math.min(all.length, hit.stated ? hit.skip + hit.length : readable(all, hit.skip)) : all.length;
      out.message = { where: `lowest bit of the JPEG's stored numbers${how.luma && num.comps.length > 1 ? ", brightness only" : ""}`, kind: hit.what, bytes: end - hit.skip, how: { ...how, numbers: true, skip: hit.skip, bytes: end - hit.skip }, ...(hit.what === "text" ? { text: human(all.subarray(hit.skip, end), 4000) } : { first_bytes: toHex(all.subarray(hit.skip), 32) }) };
      break;
    }
    // In an untouched picture small numbers are more common than the next size up: more -1s than -2s,
    // more 2s than 3s. Swapping lowest bits makes the two in each pair equally common, with a cliff after them.
    const tens = [];
    for (let t = 0; t < 10; t++) {
      const n = new Float64Array(13);
      for (let k = Math.floor((t * blocks) / 10) * 64, e = Math.floor(((t + 1) * blocks) / 10) * 64; k < e; k++) { if (k & 63) { const v = c.data[k]; if (v >= -6 && v <= 6) { n[v + 6]++; } } }
      tens.push(n);
    }
    // a and b are a pair, z comes after them.
    const pair = (a, b, z) => a + b > 1000 && Math.abs(Math.log((a + 1) / (b + 1))) < 2.5 / Math.sqrt(a + b) + 0.02 && Math.log((b + 1) / (z + 1)) > 0.3;
    // The next pair up has to agree, or it is just how this picture was saved.
    const also = (a, b, z) => a + b < 300 || (Math.abs(Math.log((a + 1) / (b + 1))) < 2.5 / Math.sqrt(a + b) + 0.02 && b > z * 1.08);
    const judge = (n) => { const v = (x) => n[x + 6]; return pair(v(2), v(3), v(4)) && also(v(4), v(5), v(6)) && ((pair(v(-2), v(-3), v(-4)) && also(v(-4), v(-5), v(-6))) || (pair(v(-1), v(-2), v(-3)) && also(v(-3), v(-4), v(-5)) && v(1) > v(2) * 1.3)); };
    out.evened_out = 0;
    for (let k = 10; k > 0; k--) { if (judge(tens.slice(0, k).reduce((x, y) => x.map((v, q) => v + y[q]), new Float64Array(13)))) { out.evened_out = k / 10; break; } }
    return out;
  };
  // A tiny grey version, made from each block's average. Good enough to tell two pictures apart.
  const jpegSketch = (num) => { const c = num.comps[0], q = (num.qt[c.tq] || [1])[0], o = new Float32Array(c.cw * c.chh); for (let y = 0; y < c.chh; y++) { for (let x = 0; x < c.cw; x++) { o[y * c.cw + x] = (c.data[(y * c.bw + x) * 64] * q) / 8 + 128; } } return { w: c.cw, h: c.chh, px: o, fw: num.w / 8 / (num.hm / c.h), fh: num.h / 8 / (num.vm / c.v) }; };
  // How alike are a thumbnail and the picture, from -1 to 1? Black bars on the thumbnail are left out.
  const likeness = (small, large) => {
    const grey = (x, y) => small.px[y * small.w + x];
    let [x0, y0, x1, y1] = [0, 0, Math.max(1, Math.floor(small.fw)), Math.max(1, Math.floor(small.fh))];
    const dark = (xs, ys) => { for (const y of ys) { for (const x of xs) { if (grey(x, y) > 20) { return false; } } } return true; }, span = (a, b) => Array.from({ length: Math.max(0, b - a) }, (_, i) => a + i);
    while (y1 - y0 > 6 && dark(span(x0, x1), [y0])) { y0++; }
    while (y1 - y0 > 6 && dark(span(x0, x1), [y1 - 1])) { y1--; }
    while (x1 - x0 > 6 && dark([x0], span(y0, y1))) { x0++; }
    while (x1 - x0 > 6 && dark([x1 - 1], span(y0, y1))) { x1--; }
    const W = x1 - x0, H = y1 - y0, A = [], B = [];
    if (W * H < 40) { return null; }
    for (let y = 0; y < H; y++) { for (let x = 0; x < W; x++) {
      const fx = [(x * large.fw) / W, ((x + 1) * large.fw) / W], fy = [(y * large.fh) / H, ((y + 1) * large.fh) / H];
      let s = 0, n = 0;
      for (let j = Math.floor(fy[0]); j < Math.max(fy[1], Math.floor(fy[0]) + 1) && j < large.h; j++) { for (let i = Math.floor(fx[0]); i < Math.max(fx[1], Math.floor(fx[0]) + 1) && i < large.w; i++) { s += large.px[j * large.w + i]; n++; } }
      A.push(grey(x0 + x, y0 + y)); B.push(n ? s / n : 128);
    } }
    const mean = (a) => a.reduce((p, q) => p + q, 0) / a.length, ma = mean(A), mb = mean(B);
    let ab = 0, aa = 0, bb = 0;
    A.forEach((v, i) => { ab += (v - ma) * (B[i] - mb); aa += (v - ma) ** 2; bb += (B[i] - mb) ** 2; });
    return aa / A.length < 30 || bb / B.length < 30 ? null : { score: +(ab / Math.sqrt(aa * bb)).toFixed(3), shape: (W / H) / (large.fw / large.fh) };
  };

  // ==========================================================================
  // 9d. Camera makers' private notes. ExifTool knows thousands of these tags.
  //     This reads the ones that point at a person, a camera or a moment.
  // ==========================================================================
  const OWNER = "high", TRACE = "note";
  // tag: [name, severity, what to say]. No third item means it is listed but makes no noise.
  const MAKERS = {
    Apple: { 0x0003: ["RunTime"], 0x000b: ["BurstUUID", TRACE, "Burst ID, the same for every shot in the burst"], 0x0011: ["ContentIdentifier", TRACE, "Live Photo ID, shared with its video"], 0x0015: ["ImageUniqueID", TRACE, "Apple's ID for this picture"], 0x0020: ["ImageCaptureRequestID", TRACE, "Apple's ID for this shot"], 0x002b: ["PhotoIdentifier", TRACE, "Apple's photo ID"] },
    Canon: { 0x0006: ["CanonImageType", TRACE, "Camera, in Canon's notes"], 0x0007: ["CanonFirmwareVersion"], 0x0008: ["FileNumber", TRACE, "File number on the camera's card"], 0x0009: ["OwnerName", OWNER, "Camera owner, in Canon's notes"], 0x000c: ["SerialNumber", OWNER, "Camera serial number, in Canon's notes"], 0x0028: ["ImageUniqueID", TRACE, "Canon's ID for this picture"], 0x0095: ["LensModel", TRACE, "Lens, in Canon's notes"], 0x0096: ["InternalSerialNumber", OWNER, "Internal serial number"] },
    Nikon: { 0x0004: ["Quality"], 0x001d: ["SerialNumber", OWNER, "Camera serial number, in Nikon's notes"], 0x0084: ["Lens"], 0x00a0: ["SerialNumber", OWNER, "Camera serial number, in Nikon's notes"], 0x00a7: ["ShutterCount", TRACE, "Shutter count, pictures this camera has taken"], 0x00a5: ["ImageCount"], 0x00a6: ["DeletedImageCount"] },
    Sony: { 0xb000: ["FileFormat"], 0xb020: ["CreativeStyle"], 0xb02b: ["FullImageSize"] },
    Samsung: { 0xa001: ["FirmwareName", TRACE, "Phone firmware"], 0xa002: ["SerialNumber", OWNER, "Serial number, in Samsung's notes"], 0xa004: ["LensFirmware"], 0xa005: ["InternalLensSerialNumber", OWNER, "Lens serial number, in Samsung's notes"] },
    Panasonic: { 0x0002: ["FirmwareVersion"], 0x0025: ["InternalSerialNumber", OWNER, "Internal serial number"], 0x0033: ["BabyAge", TRACE, "Baby's age"], 0x0036: ["TravelDay"], 0x0051: ["LensType", TRACE, "Lens, in Panasonic's notes"], 0x0052: ["LensSerialNumber", OWNER, "Lens serial number, in Panasonic's notes"], 0x0065: ["Title", TRACE, "Title"], 0x0066: ["BabyName", OWNER, "Baby's name"], 0x0067: ["Location", OWNER, "Place name"], 0x0069: ["Country", TRACE, "Country"], 0x006b: ["State", TRACE, "State"], 0x006d: ["City", OWNER, "City"], 0x006f: ["Landmark", OWNER, "Landmark"] },
    Olympus: { 0x0209: ["CameraID", TRACE, "Camera ID text"], 0x0404: ["SerialNumber", OWNER, "Serial number, in Olympus's notes"], 0x2010: ["Equipment"] },
    "Olympus equipment": { 0x0101: ["SerialNumber", OWNER, "Camera serial number, in Olympus's notes"], 0x0102: ["InternalSerialNumber", OWNER, "Internal serial number"], 0x0202: ["LensSerialNumber", OWNER, "Lens serial number, in Olympus's notes"], 0x0203: ["LensModel", TRACE, "Lens, in Olympus's notes"] },
    Fujifilm: { 0x0000: ["Version"], 0x0010: ["InternalSerialNumber", OWNER, "Internal serial number"], 0x1438: ["ImageCount", TRACE, "Pictures this camera has taken"], 0x4100: ["FacesDetected"] },
    Pentax: { 0x0229: ["SerialNumber", OWNER, "Camera serial number, in Pentax's notes"], 0x022e: ["Artist", OWNER, "Artist, in Pentax's notes"], 0x022f: ["Copyright", TRACE, "Copyright, in Pentax's notes"] },
    DJI: { 0x0001: ["Make"], 0x0003: ["SpeedX"], 0x0004: ["SpeedY"], 0x0005: ["SpeedZ"], 0x0006: ["Pitch"], 0x0007: ["Yaw"], 0x0008: ["Roll"] },
    Motorola: { 0x5500: ["BuildNumber", TRACE, "Phone build"], 0x5501: ["SerialNumber", OWNER, "Phone serial number"], 0x665e: ["Sensor"], 0x6705: ["ManufactureDate", TRACE, "Phone made on"] },
    Sigma: { 0x0002: ["SerialNumber", OWNER, "Camera serial number, in Sigma's notes"], 0x0017: ["Firmware"] },
    Ricoh: { 0x0002: ["FirmwareVersion"], 0x0005: ["SerialNumber", OWNER, "Camera serial number, in Ricoh's notes"] },
  };
  const readIfd = (b, off, base, end, le, names) => {
    const r16 = (o) => (le ? u16le(b, o) : u16be(b, o)), r32 = (o) => (le ? u32le(b, o) : u32be(b, o)), n = off + 2 <= end ? r16(off) : 0;
    if (!n || n > 512 || off + 2 + n * 12 > end) { return null; }
    const out = {}, unknown = new Set();
    let good = 0;
    for (let k = 0; k < n; k++) {
      const e = off + 2 + k * 12, tag = r16(e), type = r16(e + 2), count = r32(e + 4), unit = TYPE_SIZE[type];
      if (!unit || count > 1e7) { continue; }
      good++;
      const bytes = unit * count, pos = bytes <= 4 ? e + 8 : base + r32(e + 8);
      if (!names[tag]) { unknown.add(tag); continue; }
      if (pos < 0 || pos + bytes > b.length) { continue; }
      out[tag] = { tag, offset: pos, bytes, value: tiffValue(b.subarray(pos, pos + Math.min(bytes, 4096)), le, type, count, unit, tag) };
    }
    return good >= n * 0.7 ? { tags: out, total: n, unknown: unknown.size } : null;
  };
  // Apple packs its clock as a tiny property list: ticks since the phone was switched on, and ticks per second.
  const appleUptime = (d) => {
    if (!at(d, 0, "bplist00") || d.length < 40) { return null; }
    const tr = d.length - 32, os = d[tr + 6], count = u64be(d, tr + 8), table = u64be(d, tr + 24);
    if (!os || count > 64 || table + count * os > d.length) { return null; }
    const num = (o, n) => { let v = 0; for (let i = 0; i < n; i++) { v = v * 256 + d[o + i]; } return v; }, where = (i) => num(table + i * os, os);
    const read = (i) => { const o = where(i), t = d[o] >> 4, n = d[o] & 15; return t === 1 ? num(o + 1, 1 << n) : t === 5 ? raw(d, o + 1, n) : t === 13 ? Object.fromEntries(Array.from({ length: n }, (_, k) => [read(d[o + 1 + k]), read(d[o + 1 + n + k])])) : null; };
    const v = read(u64be(d, tr + 16)), s = v && v.timescale ? v.value / v.timescale : NaN;
    return Number.isFinite(s) && s > 0 && s < 4e8 ? s : null;
  };
  const span = (s) => { const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return [d ? `${d} day${d === 1 ? "" : "s"}` : "", h ? `${h} h` : "", !d && m ? `${m} min` : ""].filter(Boolean).join(" ") || `${Math.round(s)} seconds`; };
  // b is the whole file. base is where its TIFF header starts, note is the MakerNote tag.
  const addMaker = (ctx, b, base, end, le, note, make, where) => {
    const o = note.offset, stop = Math.min(end, o + note.bytes), is = (s) => at(b, o, s), m = String(make || "").toUpperCase();
    let vendor = null, r = null;
    const go = (name, off, from, little = le, till = stop) => { vendor = name; r = readIfd(b, off, from, till, little, MAKERS[name]); };
    if (is("Apple iOS\0")) { go("Apple", o + 14, o, false); }
    else if (is("Nikon\0\x02")) { const l = at(b, o + 10, "II"); go("Nikon", o + 10 + (l ? u32le(b, o + 14) : u32be(b, o + 14)), o + 10, l); }
    else if (is("Nikon\0\x01")) { go("Nikon", o + 8, base); if (r) { r.tags = {}; } }
    else if (is("SONY DSC ") || is("SONY CAM ") || is("SONY MOBILE")) { go("Sony", o + 12, base); }
    else if (is("Panasonic\0")) { go("Panasonic", o + 12, base); }
    else if (is("OLYMPUS\0") || is("OM SYSTEM\0")) { const h = is("OM") ? 12 : 8; go("Olympus", o + h + 4, o, at(b, o + h, "II")); if (r && r.tags[0x2010]) { const off = r.tags[0x2010].value; const q = typeof off === "number" ? readIfd(b, o + off, o, stop, at(b, o + h, "II"), MAKERS["Olympus equipment"]) : null; delete r.tags[0x2010]; if (q) { r.more = q; } } }
    else if (is("OLYMP\0") || is("EPSON\0")) { go("Olympus", o + 8, base); if (r) { delete r.tags[0x2010]; } }
    else if (is("FUJIFILM") || is("GENERALE")) { go("Fujifilm", o + u32le(b, o + 8), o, true); }
    else if (is("AOC\0")) { const order = raw(b, o + 4, 2); go("Pentax", o + 6, base, order === "II" ? true : order === "MM" ? false : le); }
    else if (is("PENTAX \0")) { go("Pentax", o + 10, o, at(b, o + 8, "II")); }
    else if (is("SIGMA\0\0\0") || is("FOVEON\0\0")) { go("Sigma", o + 10, base); }
    else if (is("Ricoh") || is("RICOH")) { go("Ricoh", o + 8, base); }
    else if (is("MOT\0")) { go("Motorola", o + 8, o); if (!r) { go("Motorola", o + 8, o, !le); } }
    else if (is("HDRP")) { vendor = "Google"; ctx.add("note", "exif", "makernote-google", "Google's camera left a packed debug log", "From a Pixel or Google's camera app. It is scrambled, and ExifTool can open it.", [o, o + 4]); }
    else if (m.startsWith("CANON")) { 
      go("Canon", o, base);
      // Canon counts from the start of the whole block. An editor that moves the notes breaks that, and the gap shows by how much.
      const bad = (x) => x && x.tags[6] && !/^[\x20-\x7e]+$/.test(String(x.tags[6].value));
      if (bad(r)) {
        const n = le ? u16le(b, o) : u16be(b, o);
        let low = Infinity;
        for (let k = 0; k < n; k++) { const e = o + 2 + k * 12, u = TYPE_SIZE[le ? u16le(b, e + 2) : u16be(b, e + 2)] || 0, c = le ? u32le(b, e + 4) : u32be(b, e + 4), v = le ? u32le(b, e + 8) : u32be(b, e + 8); if (u * c > 4 && v) { low = Math.min(low, v); } }
        const shift = o + 2 + n * 12 + 4 - base - low;
        go("Canon", o, base + shift);
        if (bad(r)) { r = null; } else { ctx.add("note", "exif", "maker-moved", "Canon's notes were moved after the picture was taken", `By ${Math.abs(shift)} bytes. A camera never does that, so some program rewrote this file's EXIF.`, [o, o + 2]); }
      }
    }
    else if (m.startsWith("SAMSUNG")) { go("Samsung", o, o); if (!r || !Object.keys(r.tags).length) { go("Samsung", o, base); } }
    else if (m.startsWith("DJI")) { go("DJI", o, base); }
    else if (m.startsWith("NIKON")) { go("Nikon", o, base); }
    else if (m.startsWith("SONY")) { go("Sony", o, base); }
    if (!vendor) { return null; }
    const rec = { vendor, where, bytes: note.bytes, tags: {}, unnamed: r ? r.unknown + (r.more ? r.more.unknown : 0) : null };
    for (const [part, table] of [[r, MAKERS[vendor]], [r && r.more, MAKERS["Olympus equipment"]]]) {
      for (const x of Object.values(part ? part.tags : {})) {
        const [name, sev, label] = table[x.tag], spot = [x.offset, x.offset + x.bytes];
        let v = x.value;
        if (v && v.hex) { const d = b.subarray(x.offset, x.offset + x.bytes), f = d.findIndex((y) => y !== 0), c = d.subarray(Math.max(0, f)), z = c.indexOf(0), t = trimNul(human(z > 0 ? c.subarray(0, z) : c)); v = name === "RunTime" ? appleUptime(d) : /^[\x20-\x7e]{3,}$/.test(t) ? t : v.hex; }
        if (Array.isArray(v) && name === "InternalSerialNumber") { v = toHex(b.subarray(x.offset, x.offset + x.bytes)); }
        if (v === null || v === undefined || v === "" || /^[\s0]*$/.test(String(v)) || /^(n\/a|unknown|none)$/i.test(String(v))) { continue; }
        if (vendor === "Canon" && name === "SerialNumber" && typeof v === "number") { v = String(v).padStart(10, "0"); }
        if (vendor === "Canon" && name === "FileNumber" && typeof v === "number") { v = `${Math.floor(v / 10000)}-${String(v % 10000).padStart(4, "0")}`; }
        if (name === "RunTime") {
          const t = span(v);
          ctx.add("note", "exif", "uptime", `The phone had been on for ${t}`, "Counted from its last restart. Pictures from the same stretch can be tied together.", spot);
          v = t;
        } else if (sev && ctx.rec.findings.length < 200) { ctx.add(sev, "exif", "maker", `${label}: ${[v].flat().join(" ")}`, where, spot); }
        if (!(name in rec.tags)) { rec.tags[name] = { value: typeof v === "object" ? [v].flat().join(" ") : v, offset: x.offset, bytes: x.bytes }; }
      }
    }
    return rec;
  };

  // ==========================================================================
  // 17b. What the address gives away
  // ==========================================================================
  const plausible = (ms) => ms > 1262304000000 && ms < Date.now() + 864e5;
  const addressClues = (ctx, address) => {
    let u;
    try { u = new URL(address); } catch { return; }
    const host = u.hostname, path = u.pathname, q = u.searchParams, say = (code, title, detail = "", sev = "note") => ctx.add(sev, "address", code, title, detail);
    // Discord and X number everything by the clock, so an ID is also a timestamp.
    const dated = (id, epoch) => { const ms = Number(BigInt(id) >> 22n) + epoch; return plausible(ms) ? ms : null; };
    let m = /\/attachments\/(\d{17,20})\/(\d{17,20})\//.exec(path);
    if (m && /(^|\.)discord(app)?\.(com|net)$/.test(host)) {
      const t = dated(m[2], 1420070400000), c = dated(m[1], 1420070400000);
      if (t) { say("address-date", `Uploaded to Discord: ${when(t)}`, `Read from the file's ID in the address.${c ? ` The channel was made ${when(c)}.` : ""}`); }
    }
    if (/(^|\.)twimg\.com$/.test(host)) {
      let id = null;
      m = /^\/(?:media|tweet_video_thumb|tweet_video)\/([\w-]{15})(?:[.:]|$)/.exec(path);
      if (m) { try { const b = bytesOf(atob(`${m[1].replace(/-/g, "+").replace(/_/g, "/")}=`)); id = BigInt(`0x${toHex(b, 8)}`); } catch { /* not that kind of name */ } }
      else { m = /\/(?:ext_tw_video(?:_thumb)?|amplify_video(?:_thumb)?|profile_images|card_img|community_banner_img)\/(\d{17,20})\//.exec(path); if (m) { id = BigInt(m[1]); } }
      const t = id && dated(id, 1288834974657);
      if (t) { say("address-date", `Uploaded to X/Twitter: ${when(t)}`, "Read from the file's ID in the address."); }
      m = /^\/profile_banners\/\d+\/(\d{10})/.exec(path);
      if (m && plausible(m[1] * 1000)) { say("address-date", `Uploaded to X/Twitter: ${when(m[1] * 1000)}`, "Read from the address."); }
    }
    const ends = [];
    if (/(^|\.)(fbcdn\.net|cdninstagram\.com)$/.test(host)) {
      if (/^[0-9a-f]{8}$/i.test(q.get("oe") || "")) { ends.push(parseInt(q.get("oe"), 16) * 1000); }
      try { const t = JSON.parse(atob((q.get("efg") || "").replace(/-/g, "+").replace(/_/g, "/"))).vencode_tag; if (t) { say("address-note", `Facebook's own label for this copy: ${t}`, "Packed into the address.", "info"); } } catch { /* no label */ }
    }
    if (/(^|\.)discord(app)?\.(com|net)$/.test(host) && /^[0-9a-f]{8}$/i.test(q.get("ex") || "")) { ends.push(parseInt(q.get("ex"), 16) * 1000); }
    for (const k of ["X-Amz", "X-Goog"]) { const d = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(q.get(`${k}-Date`) || ""); if (d) { const t = Date.UTC(d[1], d[2] - 1, d[3], d[4], d[5], d[6]); say("address-date", `The link was made: ${when(t)}`, "Written in the address.", "info"); if (+q.get(`${k}-Expires`)) { ends.push(t + q.get(`${k}-Expires`) * 1000); } } }
    if (/^\d{10}$/.test(q.get("Expires") || "")) { ends.push(q.get("Expires") * 1000); }
    for (const t of ends.filter((x) => plausible(x - 3.2e11)).slice(0, 1)) { say("address-ends", `The link stops working: ${when(t)}`, "Written in the address. Save the file if you need it after that.", "info"); }
    if (!ctx.rec.findings.some((f) => f.code === "address-date")) {
      const id = /[0-9a-f]{8}-[0-9a-f]{4}-([17])[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/i.exec(path), one = id && id[1] === "1" ? idTime(id[0]) : null;
      if (one) { say("address-date", `An ID in the address was made: ${one.when}`, "Version 1 IDs have the time built in."); }
      else if (id && id[1] === "7") { const t = parseInt(id[0].replace("-", "").slice(0, 12), 16); if (plausible(t)) { say("address-date", `An ID in the address was made: ${when(t)}`, "Version 7 IDs have the time built in."); } }
    }
    // Image servers hand out resized copies. The address often still names the original.
    let source = null;
    for (const k of ["url", "src", "image", "imgurl", "u"]) { const v = q.get(k); if (v && (/^https?:\/\//i.test(v) || (/\/_next\/image$|\/_vercel\/image$|\/_ipx\//.test(path) && v[0] === "/"))) { source = v; break; } }
    if (!source) { const t = (() => { try { return decodeURIComponent(path); } catch { return path; } })(); m = /.\/(https?:\/{1,2}[^/].*)$/i.exec(t); if (m) { source = m[1].replace(/^(https?:\/)(?=[^/])/i, "$1/"); } }
    if (!source && /^i[0-3]\.wp\.com$/.test(host)) { source = `https:/${path}`; }
    if (source) { try { const full = cleanAddress(new URL(source, u).href); say("address-original", `This is a copy made by an image server. The original: ${full}`, "The original may be larger and still have its metadata."); } catch { /* not an address after all */ } }
    else if ((m = /-(\d{2,4})x(\d{2,4})(\.\w{3,4})$/.exec(path))) { say("address-original", `The name ends in a size (${m[1]}x${m[2]}), the way WordPress names its resized copies`, `The original is probably the same address without "-${m[1]}x${m[2]}".`, "info"); }
  };

  // ==========================================================================
  // 17c. Does the file agree with itself?
  // ==========================================================================
  const clock = (s) => { const m = /^\s*(\d{4})[-:/]?(\d\d)[-:/]?(\d\d)(?:[T\s]*(\d\d):?(\d\d):?(\d\d)?)?/.exec(String(s || "")); if (!m || !+m[1] || +m[2] > 12 || !+m[2]) { return null; } const ms = Date.UTC(m[1], m[2] - 1, m[3], m[4] || 0, m[5] || 0, m[6] || 0); return { ms, timed: m[4] !== undefined, text: String(s).trim() }; };
  const crossCheck = (ctx) => {
    const { rec } = ctx, main = rec.exif[0], flat = {}, x = Object.assign({}, ...rec.xmp.map((v) => v.fields).reverse());
    for (const t of rec.exif.slice().reverse()) { for (const [n, e] of Object.entries(t.ifds)) { if (!/^IFD1/.test(n)) { for (const [k, v] of Object.entries(e)) { flat[k] = v; } } } }
    const val = (k) => (flat[k] && typeof flat[k].value !== "object" ? String(flat[k].value).trim() : ""), spot = (k) => (main && main.in_file && flat[k] ? [flat[k].offset, flat[k].offset + flat[k].bytes] : null), xmp = (...ks) => { for (const k of ks) { if (x[k]) { return String(x[k][0]).trim(); } } return ""; };
    const clash = (code, title, a, b, at, sev = "note") => ctx.add(sev, "conflict", code, title, `${a}, but ${b}.`, at);
    const ip = (id) => { const f = rec.iptc.items.find((i) => i.id === id); return f ? f.value : ""; };
    // When it was taken. Whole quarter hours apart is only a time zone.
    const taken = clock(val("DateTimeOriginal")), others = [["XMP", clock(xmp("exif:DateTimeOriginal", "photoshop:DateCreated"))], ["IPTC", clock(ip("2:55") && `${ip("2:55")}${/^\d{6}/.test(ip("2:60")) ? `T${ip("2:60")}` : ""}`)]];
    const apart = (a, b) => { const d = Math.abs(a.ms - b.ms); return a.timed && b.timed ? d > 90000 && !(d <= 504e5 && Math.min(d % 9e5, 9e5 - (d % 9e5)) <= 1000) : d > 1728e5; };
    for (const [n, t] of others) { if (taken && t && apart(taken, t)) { clash("conflict-date", "Two dates for when it was taken", `EXIF says ${taken.text}`, `${n} says ${t.text}`, spot("DateTimeOriginal")); } }
    const stem = /(?:^|\D)((?:19|20)\d\d)[-_]?([01]\d)[-_]?([0-3]\d)(?:\D{1,4}([0-2]\d)[-_.]?([0-5]\d)[-_.]?([0-5]\d))?(?:\D|$)/.exec(rec.input.name || ""), named = stem && clock(`${stem[1]}-${stem[2]}-${stem[3]}${stem[4] ? `T${stem[4]}:${stem[5]}:${stem[6]}` : ""}`);
    if (taken && named && Math.abs(taken.ms - named.ms) > 1728e5) { clash("conflict-name", "The file name and EXIF give different days", `The name says ${named.text.slice(0, 10)}`, `EXIF says ${taken.text}`, spot("DateTimeOriginal")); }
    const same = (a, b) => { const n = (s) => s.toLowerCase().replace(/[^\p{L}\d]/gu, ""), p = n(a), r = n(b); return !p || !r || p.includes(r) || r.includes(p); };
    for (const [k, xk, what] of [["Model", "tiff:Model", "camera models"], ["Make", "tiff:Make", "camera makers"]]) { if (!same(val(k), xmp(xk))) { clash("conflict-camera", `Two different ${what}`, `EXIF says ${val(k)}`, `XMP says ${xmp(xk)}`, spot(k), "high"); } }
    const serial = val("BodySerialNumber"), inner = rec.exif.map((t) => t.maker && t.maker.tags.SerialNumber).find(Boolean), bare = (s) => String(s).replace(/^0+|\D+$/g, "");
    if (serial && inner && !same(bare(serial), bare(inner.value))) { clash("conflict-serial", "Two different camera serial numbers", `EXIF says ${serial}`, `the maker's notes say ${inner.value}`, spot("BodySerialNumber"), "high"); }
    // Where
    const gps = main && rec.exif.map((t) => t.gps).find(Boolean), part = (s) => { const m = /^(\d+),(\d+(?:\.\d+)?)(?:,(\d+(?:\.\d+)?))?([NSEW])$/i.exec(s); return m ? (+m[1] + m[2] / 60 + (m[3] || 0) / 3600) * (/[SW]/i.test(m[4]) ? -1 : 1) : NaN; }, xl = part(xmp("exif:GPSLatitude")), xo = part(xmp("exif:GPSLongitude"));
    if (gps && Number.isFinite(xl) && Number.isFinite(xo) && (Math.abs(xl - gps.latitude) > 0.002 || Math.abs(xo - gps.longitude) > 0.004)) { clash("conflict-place", "Two different positions", `EXIF says ${gps.latitude}, ${gps.longitude}`, `XMP says ${xl.toFixed(6)}, ${xo.toFixed(6)}`, spot("GPSLatitude"), "high"); }
    // GPS keeps world time and the camera keeps local time, so the gap is the time zone.
    if (gps && gps.utc && taken && taken.timed) { const d = taken.ms - (clock(gps.utc) || { ms: NaN }).ms, h = Math.round(d / 9e5) / 4; if (Math.abs(h) <= 14 && Math.abs(d - h * 36e5) < 12e4) { ctx.add("info", "exif", "zone", `The camera's clock was ${h === 0 ? "on UTC" : `${Math.abs(h)} hour(s) ${h > 0 ? "ahead of" : "behind"} UTC`}`, "Worked out from its GPS time. It hints at the time zone even when the position is removed.", spot("DateTimeOriginal")); } }
    // How big it was
    const s = rec.structure, w = +val("ExifImageWidth"), h = +val("ExifImageHeight");
    if (s && Math.min(s.width, s.height) >= 32 && w > 0 && h > 0 && rec.type.family === "image" && !((w === s.width && h === s.height) || (w === s.height && h === s.width)) && Math.abs(w - s.width) + Math.abs(h - s.height) > 16) {
      const turned = (w > h) !== (s.width > s.height), [a, b] = turned ? [h, w] : [w, h], keeps = Math.abs(Math.log((a / b) / (s.width / s.height))) < 0.02;
      ctx.add("note", "conflict", "conflict-size", `EXIF remembers another size: ${w} x ${h}`, `The picture is ${s.width} x ${s.height}. ${keeps ? "Same shape, so it was resized after it was taken." : "The shape changed too, so something was cropped away."}`, spot("ExifImageWidth"));
    }
  };

  // ==========================================================================
  // 17d. Pixels and thumbnails: puts the readers of section 9 to work
  // ==========================================================================
  const addPixels = async (ctx) => {
    const { b, rec, meta } = ctx, kind = rec.type.detected, out = [], s = rec.structure || {};
    const tell = (r, from) => {
      out.push(r);
      if (r.message) {
        const m = r.message, text = m.kind === "text";
        ctx.add("high", "pixels", "hidden-message", text ? `A hidden message in ${r.picture}: ${m.text}` : `A hidden ${m.kind} in ${r.picture}`, `${size(m.bytes)}, in the ${m.where}.`);
        rec.extractable.push({ name: text ? "Hidden message" : `Hidden ${m.kind}`, bytes: m.bytes, ext: text ? "txt" : "bin", hidden: { ...m.how, at: from } });
        return;
      }
      const hint = "No readable message, so it could be encrypted or compressed. A strong hint, not proof.", k = r.reading;
      if (k && k.kind !== "none") { ctx.add("note", "pixels", "hidden-data", k.kind === "full" ? `The lowest bits of ${r.picture} look completely overwritten` : k.kind === "top" ? `The top ${Math.round(k.share * 100)}% of ${r.picture} looks like it carries hidden data` : `About ${Math.round(k.share * 100)}% of ${r.picture} looks overwritten with hidden data`, hint); }
      if (r.evened_out) { ctx.add("note", "pixels", "hidden-jsteg", "The JPEG's stored numbers pair up the way JSteg leaves them", `In ${r.evened_out === 1 ? "the whole picture" : `about the first ${Math.round(r.evened_out * 100)}%`}. It can happen by itself, mostly in diagrams and re-saved pictures. A hint, not proof.`); }
      const t = r.transparent;
      if (t && t.colours_underneath >= 256 && t.share >= 0.02) { ctx.add("note", "pixels", "under-transparent", `Something is left under the transparent parts of ${r.picture}`, `${t.colours_underneath >= 4096 ? "Over 4,000" : t.colours_underneath} different colours under ${Math.round(t.share * 100)}% of it. Often the background someone erased. Taking the transparency away shows it.`); }
    };
    if (meta.redrawn) { rec.pixels_skipped = "hidden messages in the pixels, because the browser redraws a canvas and Brave changes some of its pixels on purpose"; return; }
    if (kind === "png" && ctx.rows) { const r = ctx.rows, p = await pngPixels(ctx, r.data, r.w, r.h, r.bits, r.colour); if (p) { tell(await lookInPixels(ctx, p, "the pixels"), null); } }
    else if (kind === "bmp") { const p = bmpPixels(b, 14, u32le(b, 10), false); if (p) { tell(await lookInPixels(ctx, p, "the pixels"), null); } }
    else if (kind === "ico") {
      for (const [k, x] of (s.pictures || []).slice(0, 12).entries()) {
        const d = b.subarray(x.offset, x.offset + x.bytes), p = x.type === "PNG" ? await innerPng(ctx, d) : d.length > 40 && u32le(d, 0) === 40 ? bmpPixels(d, 0, 40, true) : null;
        if (p) { tell(await lookInPixels(ctx, p, s.pictures.length > 1 ? `icon picture ${k + 1}` : "the pixels"), [x.offset, x.offset + x.bytes]); }
      }
    } else if (kind === "jpeg") {
      const num = await jpegNumbers(ctx, b, 0, b.length);
      if (num && !num.broken) {
        tell(lookInNumbers(num), null);
        const sketch = jpegSketch(num);
        for (const x of rec.extractable.filter((e) => /^(EXIF|Photoshop) thumbnail$/.test(e.name))) {
          const small = await jpegNumbers(ctx, b, x.from, x.to, 2e6);
          if (!small || small.broken) { continue; }
          const a = likeness(jpegSketch(small), sketch);
          if (!a) { continue; }
          const turn = (k) => { const o = { ...k, w: k.h, h: k.w, fw: k.fh, fh: k.fw, px: new Float32Array(k.px.length) }; for (let y = 0; y < k.h; y++) { for (let q = 0; q < k.w; q++) { o.px[q * k.h + (k.h - 1 - y)] = k.px[y * k.w + q]; } } return o; };
          let best = a.score, t = jpegSketch(small);
          for (let k = 0; k < 3 && best < 0.8; k++) { t = turn(t); const l = likeness(t, sketch); if (l && l.score > best) { best = l.score; } }
          (rec.thumbnails ||= []).push({ name: x.name, likeness: best, turned: best > a.score });
          if (best < 0.6) { ctx.add("high", "exif", "thumbnail-other", `The ${x.name} shows something else than the picture`, `Likeness ${Math.max(0, best).toFixed(2)} of 1. It may be from before a crop or an edit. Save it from "Files inside" and look.`, [x.from, x.to]); }
        }
      }
    }
    if (!out.length) { return; }
    rec.pixels = out;
    if (!out.some((r) => r.message)) { ctx.add("ok", "pixels", "pixels-clean", `No readable message hidden in ${kind === "jpeg" ? "the picture's lowest bits" : "the lowest bits of the pixels"}`, `Read in ${out[0].ways_tried} different orders.`); }
  };
  /** Gets a file or message back out of the lowest bits. x comes from record.extractable. */
  const pullHidden = async (bytes, x) => {
    const how = x.hidden, ctx = { meta: {}, b: bytes }, part = how.at ? bytes.subarray(how.at[0], how.at[1]) : bytes, kind = detect(part);
    const all = how.numbers ? numberBits(await jpegNumbers(ctx, bytes, 0, bytes.length), how, how.skip + how.bytes)
      : pullBits(kind === "png" ? await innerPng(ctx, part) : how.at ? bmpPixels(part, 0, 40, true) : bmpPixels(part, 14, u32le(part, 10), false), how, how.skip + how.bytes);
    return all.slice(how.skip, how.skip + how.bytes);
  };

  // ==========================================================================
  // 19. The report. One layout, used by the pop-up and by the text file alike,
  //     so the two can't tell different stories.
  // ==========================================================================
  const NAMES = { sha256: "SHA-256", sha1: "SHA-1", md5: "MD5", took_ms: "took", dpi: "dots per inch", jfif: "JFIF", view_box: "view box", colour: "colours", mode: "compression", scans: "passes", adobe_transform: "Adobe colour code", unknown_apps: "private blocks", luma: "brightness tables", chroma_table: "colour tables", chroma: "colour detail", huffman: "Huffman tables", restart_interval: "restart every",
    data_chunks: "data chunks", order: "block order", brand: "brand", bits: "bits per channel", sent: "sent along", route: "sent through", redirects_seen: "redirects checked", ended_up_at: "ended up at", own_network: "own network", made_with: "made with", chain: "certificates", chain_check: "certificate chain", signed_at: "signed at", out_of_date: "out of date", history_steps: "edit steps", history_software: "edited with", auto_loads: "loads from outside", script_links: "links that run code", data_uris: "packed files", reference_loops: "shapes that refer to themselves", largest_copy: "most copies of one shape" };
  const title = (k) => NAMES[k] || String(k).replace(/_/g, " ");
  // Turns any value into words. No brackets, no quotes, no code.
  const words = (v) => {
    if (v === null || v === undefined || v === "") { return ""; }
    if (v === true) { return "yes"; }
    if (v === false) { return "no"; }
    if (Array.isArray(v)) { return v.map(words).filter(Boolean).join(", "); }
    if (typeof v === "object") { return "hex" in v && "bytes" in v ? `${size(v.bytes)}: ${v.hex.slice(0, 64).replace(/..(?=.)/g, "$& ")}${v.bytes > 32 ? " ..." : ""}` : Object.entries(v).map(([k, x]) => [title(k), words(x)]).filter(([, x]) => x).map((x) => x.join(" ")).join(", "); }
    return String(v);
  };
  const person = (n) => (n ? [n.name, n.unit, n.organisation, n.country].filter(Boolean).join(", ") : "");
  const exifWords = (k, v) => {
    if (typeof v === "number" && (k === "ExposureTime") && v > 0 && v < 0.5) { return `1/${Math.round(1 / v)} s`; }
    if (k === "FNumber" && typeof v === "number") { return `f/${+v.toFixed(1)}`; }
    if (k === "FocalLength" && typeof v === "number") { return `${+v.toFixed(2)} mm`; }
    return typeof v === "number" && !Number.isInteger(v) ? String(+v.toPrecision(7)) : Array.isArray(v) ? v.map((x) => (typeof x === "number" ? +x.toPrecision(7) : x)).join(", ") : words(v);
  };
  const jfifWords = (j) => (j ? `version ${j.version}${j.unit === "none" ? "" : `, ${j.density.replace("x", " x ")} ${j.unit}`}` : "");
  const tidy = (list) => list.map(([k, v]) => [title(k), visible(words(v), 4000)]).filter(([, v]) => v !== "");
  const counted = (l) => (l.total > l.items.length ? `first ${l.items.length} of ${l.total}` : `${l.total}`);
  const AREA = { type: "Type", structure: "Structure", fetch: "Request", metadata: "Metadata", encoder: "Encoder", size: "Size", svg: "SVG", exif: "EXIF", xmp: "XMP", iptc: "IPTC", c2pa: "Credentials", pixels: "Pixels", address: "Address", conflict: "Disagrees", name: "Name", media: "Media", platform: "Platform", photoshop: "Photoshop", colour: "Colour", engine: "This tool" };

  /**
   * layout(record, bytes) -> [{ id, label, hint, facts, head, rows, groups }]
   *   facts   [[name, value], ...]
   *   rows    [{ k, v, at, sub, level, title, detail, index }], things that sit somewhere in the file
   *   head    what to call the two columns of rows
   *   groups  [{ label, facts }], more facts under a small heading of their own
   */
  const layout = (r, bytes = null) => {
    const out = [], s = r.structure, place = (v) => (bytes ? locate(bytes, String(v)) : null), cap = r.input.bytes;
    const add = (id, label, hint, parts) => { const x = { id, label, hint: hint || "", facts: [], head: null, rows: [], groups: [], ...parts }; const safe = (list) => list.map(([k, v]) => [visible(k, 120), visible(v, 4000)]); x.hint = visible(x.hint, 120); x.facts = safe(x.facts); x.groups = x.groups.map((g) => ({ label: visible(g.label, 120), facts: safe(g.facts) })); x.rows = x.rows.map((row) => ({ ...row, k: visible(row.k, 120), v: visible(row.v, 4000) })); if (x.facts.length || x.rows.length || x.groups.length) { out.push(x); } };
    add("findings", "Findings", "", { head: ["Field", "Value"], rows: r.findings.map((f, index) => { const m = f.severity !== "ok" && /^([^:]{2,60}): ([\s\S]+)$/.exec(f.title); return { level: f.severity, title: f.title, detail: f.detail, k: m ? m[1] : AREA[f.area] || f.area, v: m ? m[2] : f.title, at: f.at || null, index }; }) });
    if (s) {
      const l = s.segments || s.chunks || s.boxes, extra = s.chunks ? (s.format === "PNG" ? 12 : 8) : 0, shape = /^\d+$/.test(String(s.width)) && s.width ? [["size", `${s.width} x ${s.height}`]] : [["width", s.width], ["height", s.height]];
      const listed = [...(s.pictures || []).map((p, i) => [`picture ${i + 1}`, `${p.size.replace("x", " x ")}, ${p.bits} bits, ${p.type}, ${size(p.bytes)} at byte ${hexAt(p.offset)}`]), ...(s.extra_pictures || []).map((p, i) => [`extra picture ${i + 1}`, `${p.kind}, ${size(p.bytes)} at byte ${hexAt(p.offset)}`]), ...(s.texts || []).map((t) => [`text "${t.key}"`, t.text])];
      const skip = new Set(["width", "height", "pictures", "extra_pictures", "texts", "components", "files", "segments", "chunks", "boxes", "format", "jfif"]), e = r.encoder || {}, tables = (q) => (q ? `quality ${q.quality}, ${q.exact ? "exactly the common tables" : "not the common tables, closest match"}` : "");
      const facts = tidy([["format", s.format], ...shape, ["jfif", jfifWords(s.jfif)], ...Object.entries(s).filter(([k, v]) => !skip.has(k) && v !== l), ...listed, ["chroma", e.chroma], ["luma", tables(e.luma)], ["chroma_table", tables(e.chroma_table)], ["huffman", e.huffman], ["restart_interval", e.restart_interval ? `${e.restart_interval} blocks` : ""], ["order", e.order]]);
      const t = r.trailing;
      if (t) { facts.push(...tidy([["after the end", `${size(t.bytes)} from byte ${hexAt(t.offset)}`], ["looks like", t.reading], ["starts with", t.first_bytes.slice(0, 64).replace(/..(?=.)/g, "$& ")]])); }
      add("structure", "Structure", l ? `${counted(l)} blocks` : s.files ? `${counted(s.files)} files` : s.format, { facts, head: l ? ["Block", "About"] : s.files ? ["File", "Size"] : null,
        rows: l ? l.items.map((x) => ({ k: "\u00a0\u00a0".repeat(x.depth || 0) + (x.name || x.type), v: `${size(x.bytes)}${x.checksum && x.checksum !== "ok" ? `, checksum ${x.checksum}` : ""}`, at: [x.offset, Math.min(cap, x.offset + x.bytes + extra)] })) : s.files ? s.files.items.map((x) => ({ k: x.name, v: size(x.bytes), at: null })) : [] });
    }
    r.exif.forEach((t, i) => {
      add(`exif${i}`, "EXIF", t.where, { head: ["Tag", "Value"], rows: Object.entries(t.ifds).flatMap(([n, e]) => Object.entries(e).map(([k, v]) => ({ k, v: exifWords(k, v.value), sub: n, at: t.in_file && v.bytes ? [v.offset, Math.min(cap, v.offset + v.bytes)] : null }))) });
      const m = t.maker;
      if (m) { add(`maker${i}`, "Maker's notes", m.unnamed ? `${m.vendor}, ${m.unnamed} more tags not read` : m.vendor, { head: ["Tag", "Value"], facts: Object.keys(m.tags).length ? [] : [["read", "nothing, see Not checked here"]], rows: Object.entries(m.tags).map(([k, v]) => ({ k, v: words(v.value), at: t.in_file ? [v.offset, v.offset + v.bytes] : null })) }); }
    });
    r.xmp.forEach((x, i) => add(`xmp${i}`, "XMP", x.where, { head: ["Field", "Value"], facts: tidy([["history_steps", x.history_steps || ""], ["history_software", x.history_software]]), rows: [...Object.entries(x.fields).flatMap(([k, vs]) => vs.map((v) => ({ k, v, at: place(v) }))), ...x.derived_from.map((d) => ({ k: `DerivedFrom ${d.split("=")[0]}`, v: d.slice(d.indexOf("=") + 1), at: place(d.slice(d.indexOf("=") + 1)) }))] }));
    if (r.iptc.total) { add("iptc", "IPTC", counted(r.iptc), { head: ["Field", "Value"], rows: r.iptc.items.map((x) => ({ k: x.name, v: x.value, at: x.at })) }); }
    if (r.photoshop.length) { add("photoshop", "Photoshop", `${r.photoshop.length} blocks`, { head: ["Block", "About"], rows: r.photoshop.map((x) => ({ k: x.name === "other" ? x.id : x.name, v: size(x.bytes), at: x.bytes ? [x.offset, x.offset + x.bytes] : null })) }); }
    if (r.icc) { add("icc", "Colour profile", r.icc.description, { facts: tidy(Object.entries(r.icc).map(([k, v]) => [k === "colour_space" ? "colour space" : k, k === "bytes" ? size(v) : v])) }); }
    if (r.c2pa) {
      const about = (m) => tidy([["signer", m.signer ? person(m.signer.subject) : m.signer_error], ["certificate from", m.signer ? person(m.signer.issuer) : ""], ["signature", m.signature === "valid" ? `valid (${m.algorithm}, ${m.signer.key})` : m.signature], ["statements", m.statements], ["signed_at", m.signed_at], ["out_of_date", m.out_of_date], ["certificate valid", m.signer ? `${m.signer.valid_from.slice(0, 10)} to ${m.signer.valid_to.slice(0, 10)}` : ""], ["chain", m.chain], ["chain_check", m.chain_check], ["made_with", m.made_with], ["title", m.title], ["steps", m.actions], ["source", m.sources], ["made from", m.ingredients], ["statements in it", m.claims]]);
      add("c2pa", "Content Credentials", r.c2pa.active.signature === "valid" ? "signature valid" : `signature ${r.c2pa.active.signature}`, { facts: [...about(r.c2pa.active).slice(0, 3), ["the file", r.c2pa.file_matches_manifest === null ? "could not be compared with what was signed" : r.c2pa.file_matches_manifest ? "unchanged since it was signed" : "CHANGED since it was signed"], ...about(r.c2pa.active).slice(3)], groups: r.c2pa.earlier.slice().reverse().map((m, i) => ({ label: `Earlier version ${i + 1}`, facts: about(m) })) });
    }
    if (r.svg) {
      const g = r.svg, drop = new Set(["characters", "width", "height", "view_box", "elements", "embedded", "editors", "entities", "foreign_tags", "complete"]);
      add("svg", "SVG", `${g.elements} elements`, { facts: tidy([["elements", g.elements], ["characters", g.characters], ["read to the end", g.complete], ["made_with", Object.entries(g.editors).map((x) => x.filter(Boolean).join(" "))], ...Object.entries(g).filter(([k, v]) => !drop.has(k) && !(Array.isArray(v) && !v.length) && v !== 0), ["text shorthand", g.entities.internal ? `${g.entities.internal}, grows to ${size(g.entities.grows_to)}` : ""], ["files it pulls in", g.entities.external], ["HTML inside", Object.entries(g.foreign_tags).map(([k, n]) => `${k} x ${n}`)]]),
        groups: g.embedded.map((x, i) => ({ label: `Packed file ${i + 1}`, facts: tidy([["in", x.in], ["says", x.claimed], ["is", x.real], ["size", size(x.bytes)]]) })) });
    }
    if (r.pixels) {
      add("pixels", "Inside the pixels", r.pixels.some((p) => p.message) ? "a message" : "", { facts: r.pixels.length > 1 ? [] : pixelFacts(r.pixels[0]), groups: r.pixels.length > 1 ? r.pixels.map((p) => ({ label: p.picture, facts: pixelFacts(p) })) : [] });
    }
    if (r.thumbnails) { add("thumbs", "Thumbnails", "", { facts: r.thumbnails.map((t) => [t.name, `${t.likeness >= 0.8 ? "shows the same picture" : t.likeness < 0.6 ? "shows something else" : "shows something similar"}${t.turned ? ", turned" : ""} (likeness ${Math.max(0, t.likeness).toFixed(2)} of 1)`]) }); }
    if (r.binary.strings.total) { add("text", "Text inside", counted(r.binary.strings), { head: ["#", "Text"], facts: r.binary.strings.scraps ? [["left out", `${r.binary.strings.scraps} scraps of random letters`]] : [], rows: r.binary.strings.items.map((x, i) => ({ k: String(i + 1), v: x.text, at: [x.offset, x.offset + x.text.length] })) }); }
    if (r.extractable.length) { add("inside", "Files inside", `${r.extractable.length} you can save`, { facts: r.extractable.map((x) => [x.name, x.hidden ? `${size(x.bytes)}, hidden in the picture's lowest bits` : `${size(x.bytes)} at byte ${hexAt(x.from)}`]) }); }
    const q = r.request || {};
    add("request", "Request", q.status ? `answered ${q.status}` : r.request ? "nothing was sent" : "", {
      facts: [...tidy(r.type.claims.map((k) => [`${k.source} says`, `${k.claim} (${k.verdict})`])), ...tidy([["status", q.status], ["asked_for", q.asked_for], ["ended_up_at", q.ended_up_at], ...(q.redirects || []).map((x, i) => [`step ${i + 1}`, x]), ...Object.entries(q).filter(([k]) => !["status", "asked_for", "ended_up_at", "redirects", "headers"].includes(k)).map(([k, v]) => [k, k === "took_ms" ? `${v} ms` : v])])],
      groups: q.headers ? [{ label: "What the server said", facts: Object.entries(q.headers).map(([k, v]) => [k, visible(v, 4000)]) }] : [] });
    if (r.hashes) { add("hashes", "Hashes", "SHA-256, SHA-1, MD5", { facts: tidy([["size", `${r.input.bytes} bytes`], ...Object.entries(r.hashes)]) }); }
    if (r.not_covered.length) { add("not", "Not checked here", "", { rows: r.not_covered.map((v) => ({ k: "", v, at: null })) }); }
    return out;
  };
  const pixelFacts = (p) => tidy([["looked at", p.picture], ["searched", `${p.ways_tried} ways of reading the lowest bits`], ["message", p.message ? p.message.text || p.message.kind : "none found"], ["found in", p.message ? p.message.where : ""], ["overwritten", p.reading ? (p.reading.kind === "none" ? "no sign of it" : `${{ full: "all of it", top: "from the top", even: "evenly" }[p.reading.kind]}, about ${Math.round(p.reading.share * 100)}%`) : p.evened_out === undefined ? "too small to tell" : p.evened_out ? `looks like JSteg, first ${Math.round(p.evened_out * 100)}%` : "no sign of it"],
    ["see-through parts", p.transparent && p.transparent.pixels ? `${Math.round(p.transparent.share * 100)}% of the picture, ${p.transparent.colours_underneath >= 4096 ? "over 4,000" : p.transparent.colours_underneath} colour${p.transparent.colours_underneath === 1 ? "" : "s"} underneath` : ""]]);

  const WIDTH = 84;
  // Breaks lines at spaces only, so an address or a hash can still be copied in one go.
  const wrap = (text, width) => String(text).trimEnd().split("\n").flatMap((line) => {
    const rows = [];
    let now = "";
    for (const w of line.split(" ")) { if (now && now.length + 1 + w.length > width) { rows.push(now); now = w; } else { now = now ? `${now} ${w}` : w; } }
    return [...rows, now];
  });
  const byteName = (at) => (at ? at[0].toString(16).padStart(4, "0") : "");
  // Writes any list of sections as plain text. Sweep uses it too.
  const textPage = (name, summary, sections, foot) => {
    const L = [name, ...wrap(summary, WIDTH)];
    // Name on the left, value on the right, and long values keep to their own column.
    const pair = (lead, k, v, w) => {
      const left = `${lead}${k}`, start = lead.length + w + 2, rows = wrap(v, Math.max(24, WIDTH - start)), fits = k.length <= w;
      if (!fits) { L.push(left); }
      rows.forEach((x, i) => L.push(`${i || !fits ? " ".repeat(start) : left.padEnd(start)}${x}`.trimEnd()));
    };
    const column = (names, most) => Math.min(most, Math.max(6, ...names.map((n) => n.length)));
    for (const s of sections) {
      const { label, hint = "", about = "", facts = [], rows = [], groups = [] } = s;
      L.push("", `${label.toUpperCase()} ${"-".repeat(Math.max(3, WIDTH - label.length - 1 - (hint ? hint.length + 1 : 0)))}${hint ? ` ${hint}` : ""}`);
      if (about) { for (const x of wrap(about, WIDTH - 4)) { L.push(`    ${x}`); } }
      const w = column([...facts, ...groups.flatMap((g) => g.facts)].map((f) => f[0]), 26);
      for (const [k, v] of facts) { pair("    ", k, v, w); }
      if (rows.length && rows[0].level) {
        for (const f of rows) {
          const at = f.at ? `at ${byteName(f.at)}` : "";
          wrap(f.title, WIDTH - 10 - (at ? at.length + 2 : 0)).forEach((x, i) => L.push(i ? `          ${x}` : `    ${f.level.toUpperCase().padEnd(6)}${at ? `${x.padEnd(WIDTH - 10 - at.length)}${at}` : x}`.trimEnd()));
          if (f.detail) { for (const x of wrap(f.detail, WIDTH - 10)) { L.push(`          ${x}`); } }
        }
      } else if (rows.length && !s.head) { for (const x of rows) { wrap(x.v, WIDTH - 6).forEach((t, i) => L.push(`    ${i ? "  " : "- "}${t}`)); } }
      else if (rows.length) {
        const c = column(rows.map((x) => x.k), 30), digits = Math.max(7, ...rows.map((x) => byteName(x.at).length)), spots = rows.some((x) => x.at), lead = (t) => (spots ? `    ${t.padStart(digits)}  ` : "    ");
        let sub = null;
        if (facts.length) { L.push(""); }
        L.push(`${lead("At byte")}${s.head[0].padEnd(c)}  ${s.head[1]}`);
        for (const x of rows) { if (x.sub && x.sub !== sub) { sub = x.sub; L.push(`${lead("")}[${sub}]`); } pair(lead(byteName(x.at)), x.k, x.v, c); }
      }
      for (const g of groups) { L.push("", `    ${g.label}`); for (const [k, v] of g.facts) { pair("    ", k, v, w); } }
      if (s.more) { L.push(`    ${s.more}`); }
    }
    L.push("", "-".repeat(WIDTH), foot);
    return `${L.join("\n")}\n`;
  };
  const renderText = (r, bytes = null) => textPage(`METADATA DUMP  ${visible(r.input.name || r.type.label, 200)}`, r.summary.join(" "), layout(r, bytes),
    `metadata dump ${r.engine.version}, ${r.engine.made_at.slice(0, 19).replace("T", " ")} UTC${r.took_ms === undefined ? "" : `, read in ${r.took_ms} ms`}`);


  // ==========================================================================
  // 16. SVG, read as hostile input: nothing is drawn, run or fetched
  // ==========================================================================
  const EDITORS = [[/adobe illustrator\s*([\d.]+)?/i, "Adobe Illustrator"], [/inkscape\s*([\d.]+)?/i, "Inkscape"], [/coreldraw\s*([\w.]+)?/i, "CorelDRAW"], [/affinity (?:designer|photo)/i, "Affinity"], [/\bfigma\b/i, "Figma"],
    [/(?:generator:|created with) sketch\s*([\d.]+)?/i, "Sketch"], [/(?:libre|open)office\s*([\d.]+)?/i, "LibreOffice"], [/matplotlib\s*v?([\d.]+)?/i, "Matplotlib"], [/graphviz(?: version ([\d.]+))?/i, "Graphviz"], [/draw\.io|diagrams\.net|mxfile/i, "draw.io"],
    [/excalidraw/i, "Excalidraw"], [/potrace\s*([\d.]+)?/i, "potrace"], [/\bcanva\b/i, "Canva"], [/font awesome[\w ]*?([\d.]+)?/i, "Font Awesome"], [/imagemagick/i, "ImageMagick"], [/svg repo/i, "SVG Repo"], [/plantuml/i, "PlantUML"], [/\bmermaid\b/i, "Mermaid"], [/generated with qt/i, "Qt"]];
  // Adds up a graph of "a contains b" without ever expanding it. Finds loops too.
  const unfold = (graph) => {
    const total = new Map(), state = new Map(), loops = [];
    for (const root of graph.keys()) {
      const stack = [[root, 0]];
      while (stack.length) {
        const top = stack[stack.length - 1], [id] = top, node = graph.get(id);
        if (top[1] === 0) { if (state.get(id) === 2) { stack.pop(); continue; } state.set(id, 1); }
        if (top[1] < node.refs.length) {
          const next = node.refs[top[1]++];
          if (!graph.has(next)) { continue; }
          if (state.get(next) === 1) { if (loops.length < 50) { loops.push(next); } } else if (!state.get(next)) { stack.push([next, 0]); }
          continue;
        }
        total.set(id, node.own + node.refs.reduce((n, r) => n + (total.get(r) || 0), 0));
        state.set(id, 2);
        stack.pop();
      }
    }
    return { total, loops };
  };
  const cssText = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\\(?:([0-9a-f]{1,6})\s?|(.))/gi, (_, h, c) => (h ? String.fromCodePoint(Math.min(parseInt(h, 16), 0x10ffff)) : c));
  const decodeDataUri = (uri) => {
    const comma = uri.indexOf(",");
    if (!/^data:/i.test(uri) || comma < 0) { return null; }
    const head = uri.slice(5, comma), mime = head.split(";")[0].trim().toLowerCase(), body = uri.slice(comma + 1), out = [];
    for (let i = 0; i < body.length; i++) {
      if (body[i] === "%" && /^[0-9a-f]{2}$/i.test(body.slice(i + 1, i + 3))) { out.push(parseInt(body.slice(i + 1, i + 3), 16)); i += 2; continue; }
      const c = body.codePointAt(i);
      if (c < 128) { out.push(c); } else { for (const v of new TextEncoder().encode(String.fromCodePoint(c))) { out.push(v); } if (c > 0xffff) { i++; } }
    }
    let bytes = Uint8Array.from(out);
    if (/;\s*base64\s*$/i.test(head)) {
      const s = raw(bytes).replace(/[^A-Za-z0-9+/_-]/g, "").replace(/-/g, "+").replace(/_/g, "/");
      try { bytes = bytesOf(atob(s.length % 4 === 1 ? s.slice(0, -1) : s)); } catch { return null; }
    }
    return { mime, bytes };
  };
  const analyzeSvg = (text, depth = 0) => {
    const out = { characters: text.length, scripts: [], handlers: [], script_links: [], auto_loads: [], links: [], relative: [], embedded: [], editors: {}, paths: [], foreign_tags: {}, entities: { internal: 0, external: [], loops: 0 } };
    const dtd = new Map(), ids = new Map(), stack = [], say = [], cut = (s, n = 300) => visible(s.replace(/\s+/g, " ").trim(), n);
    const add = (s, c, t, d = "") => say.push([s, c, t, d]), marks = {};
    let tagAt = null;
    const mark = (code) => { if (tagAt) { marks[code] ||= tagAt; } };
    let inStyle = null, inScript = false, foreign = 0, dataCount = 0;
    const url = (value, how, tag) => {
      // Browsers ignore tabs and newlines inside "java\nscript:", so drop them first.
      const u = unescapeText(value, dtd).replace(/[\t\n\r]/g, "").replace(/^[\0-\x20]+/, "").trim();
      if (!u || u[0] === "#") { return u; }
      const low = u.slice(0, 80).toLowerCase();
      if (/^(javascript|vbscript|livescript):/.test(low) || /^data:(text\/html|application\/xhtml|text\/xml)/.test(low)) { if (out.script_links.length < 50) { mark("svg-script-link"); out.script_links.push(cut(`${tag} ${how}: ${u}`)); } return null; }
      if (low.startsWith("data:")) {
        dataCount++;
        if (out.embedded.length < 60 && u.length < 8e6) {
          const d = decodeDataUri(u);
          if (d) {
            const kind = detect(d.bytes), e = { in: tag, claimed: d.mime || "not stated", real: KINDS[kind][0], bytes: d.bytes.length };
            if (kind === "svg" && depth < LIMITS.nestedSvg) { e.inside = analyzeSvg(decodeText(d.bytes), depth + 1); for (const [s, c, t, x] of e.inside.findings) { if (s === "high") { mark(c); add(s, c, `In an SVG inside this SVG: ${t}`, x); } } }
            const fam = KINDS[kind][1];
            if (/^(program|archive|page)$/.test(fam) && /^(image|font)\//.test(d.mime)) { add("high", "svg-data-lie", `Embedded data claims ${d.mime} but is ${FAMILY_WORD[fam]}`); }
            out.embedded.push(e);
          }
        }
        return null;
      }
      const list2 = /^(a|[\w-]+:a)$/i.test(tag) ? out.links : /^([a-z][\w+.-]*:|\/\/)/i.test(u) ? out.auto_loads : out.relative;
      if (list2.length < 200) { mark(list2 === out.auto_loads ? "svg-loads" : list2 === out.links ? "svg-links" : "svg-relative"); list2.push(cut(`${tag}: ${u}`)); }
      return null;
    };
    const css = (s, tag) => {
      const refs = [];
      for (const m of cssText(s).matchAll(/url\(\s*(?:"([^"]{0,4000})"|'([^']{0,4000})'|([^)"']{0,4000}))|@import\s+(?:"([^"]{0,2000})"|'([^']{0,2000})')/gi)) {
        const v = (m[1] || m[2] || m[3] || m[4] || m[5] || "").trim(), r = v && url(v, "style", m[4] || m[5] ? "style @import" : tag === "style" ? "style rule" : `${tag} style`);
        if (r) { refs.push(r.slice(1)); }
      }
      return refs;
    };
    const link = (ref) => { for (const s of stack) { if (s.id && s.node.refs.length < 20000) { s.node.refs.push(ref); } } };
    const r = readTags(text, {
      doctype(d) {
        let n = 0;
        for (const m of d.matchAll(/<!ENTITY\s+(%\s+)?([\w.:-]+)\s+(?:(SYSTEM|PUBLIC)\s+)?(?:"([^"]*)"|'([^']*)')(?:\s+(?:"([^"]*)"|'([^']*)'))?/gi)) {
          if (++n > 5000) { break; }
          if (m[3]) { out.entities.external.push(cut(m[6] || m[7] || m[4] || m[5] || "")); } else { out.entities.internal++; dtd.set(m[2], m[4] ?? m[5] ?? ""); }
        }
        const sys = /^DOCTYPE\s+\S+\s+(?:PUBLIC\s+["'][^"']*["']|SYSTEM)\s+["']([^"']+)["']/i.exec(d);
        if (sys && !/^https?:\/\/www\.w3\.org\//i.test(sys[1])) { out.entities.external.push(cut(sys[1])); }
      },
      pi(s) { if (/^xml-stylesheet/i.test(s)) { const m = /href\s*=\s*["']([^"']+)/i.exec(s); if (m) { url(m[1], "href", "xml-stylesheet"); } } },
      comment(s) { if (s.trim()) { (out.comments ||= []); if (out.comments.length < 30) { out.comments.push(cut(s)); } hint(s); } },
      open(name, attrs, self, from, to) {
        tagAt = [from, to];
        const tag = localName(name).toLowerCase(), get = (k) => { const a = attrs.find(([n]) => n.toLowerCase() === k); return a && a[1]; };
        if (stack.length >= 2048) { out.too_deep = true; return; }
        const id = get("id"), node = id && !ids.has(id) ? { own: 1, refs: [] } : null;
        for (const s of stack) { if (s.node) { s.node.own++; } }
        if (node) { ids.set(id, node); }
        const me = { name, id: node ? id : null, node };
        stack.push(me);
        if (tag === "svg" && out.width === undefined) { out.width = get("width") || null; out.height = get("height") || null; out.view_box = get("viewbox") || null; }
        if (foreign) { out.foreign_tags[tag] = (out.foreign_tags[tag] || 0) + 1; }
        if (tag === "foreignobject") { foreign++; out.foreign_objects = (out.foreign_objects || 0) + 1; }
        if (tag === "script") { inScript = true; mark("svg-script"); out.scripts.push(""); }
        if (tag === "style") { inStyle = []; }
        for (const [k, v] of attrs) {
          const a = localName(k).toLowerCase();
          if (/^on[a-z]{3,}/.test(a) && !k.includes(":")) { if (out.handlers.length < 100) { mark("svg-handler"); out.handlers.push(cut(`${tag} ${a}: ${unescapeText(v, dtd)}`)); } }
          else if (a === "href" || a === "src" || a === "srcset" || (a === "data" && tag === "object") || a === "action" || a === "poster") {
            if (a === "href" && tag === "script") { out.scripts[out.scripts.length - 1] = `loads ${cut(v)}`; }
            const ref = url(v, a, tag);
            if (ref && tag !== "a") { link(ref.slice(1)); }
          } else if (a === "style" || /url\s*\(|\\/i.test(v)) { for (const ref of css(unescapeText(v, dtd), tag)) { link(ref); } }
          else if (/^inkscape:version$/i.test(k)) { out.editors.Inkscape = v.split(" ")[0]; } else if (/^sodipodi:docname$/i.test(k)) { out.original_name = v; }
        }
        if (/^(set|animate)/.test(tag)) {
          const target = (get("attributename") || "").toLowerCase(), values = ["to", "from", "by", "values"].map((x) => unescapeText(get(x) || "", dtd)).filter(Boolean).join(";");
          if (/^on/.test(localName(target)) || (/href$/.test(target) && /script\s*:|data:text\/html/i.test(values.replace(/\s/g, "")))) { mark("svg-script-link"); out.script_links.push(cut(`${tag} rewrites ${target}: ${values}`)); }
        }
        if (self) { shut(stack.length - 1); }
      },
      close(name) { for (let i = stack.length - 1; i >= Math.max(0, stack.length - 64); i--) { if (stack[i].name === name) { shut(i); break; } } },
      text(s, cdata) {
        if (inScript) { const k = out.scripts.length - 1; if (out.scripts[k].length < 400) { out.scripts[k] = cut(out.scripts[k] + s, 400); } }
        else if (inStyle) { inStyle.push(cdata ? s : unescapeText(s, dtd)); }
        else if (s.length > 1 && s.trim()) { hint(s); if (!cdata && s.includes("&")) { for (const m of s.matchAll(/&([\w.:-]+);/g)) { const v = dtd.get(m[1]); if (v && /<script|\son\w+\s*=/i.test(v)) { out.scripts.push(cut(`inside entity ${m[1]}: ${v}`)); } } } }
      },
    });
    function shut(i) {
      for (const s of stack.splice(i)) {
        const tag = localName(s.name).toLowerCase();
        if (tag === "foreignobject") { foreign--; }
        if (tag === "script") { inScript = false; }
        if (tag === "style" && inStyle) { css(inStyle.join(""), "style"); inStyle = null; }
      }
    }
    function hint(s) { for (const [rx, n] of EDITORS) { const m = rx.exec(s.slice(0, 2000)); if (m) { out.editors[n] = m[1] || out.editors[n] || ""; } } }
    if (inStyle) { css(inStyle.join(""), "style"); }
    Object.assign(out, { elements: r.elements, complete: r.complete, data_uris: dataCount });
    for (const m of text.matchAll(/(?:\/home\/|\/Users\/|[A-Za-z]:\\(?:Users|Documents and Settings)\\)([^/\\"'<>\s:]{1,64})[/\\][^"'<>\r\n]{0,160}/g)) { if (out.paths.length < 20 && !out.paths.includes(m[0])) { marks["svg-path-leak"] ||= [m.index, m.index + m[0].length]; out.paths.push(m[0]); } }

    // What the entities and <use> copies would grow to, worked out without growing them.
    const eg = new Map([...dtd].map(([k, v]) => [k, { own: v.length, refs: [...v.matchAll(/&([\w.:-]+);/g)].slice(0, 5000).map((m) => m[1]) }]));
    const ex = unfold(eg), used = [...text.slice(text.indexOf("]>") + 1).matchAll(/&([\w.:-]+);/g)].slice(0, 100000).reduce((n, m) => n + (ex.total.get(m[1]) || 0), 0);
    const worst = Math.max(0, ...ex.total.values());
    out.entities.loops = ex.loops.length; out.entities.grows_to = Math.max(used, 0);
    const ug = unfold(ids), drawn = Math.max(0, ...ug.total.values());
    out.reference_loops = [...new Set(ug.loops)].slice(0, 20); out.largest_copy = drawn;

    const code = out.scripts.length + out.handlers.length + out.script_links.length;
    if (out.scripts.length) { add("high", "svg-script", `${out.scripts.length} script(s)`, out.scripts[0]); }
    if (out.handlers.length) { add("high", "svg-handler", `${out.handlers.length} event handler(s)`, out.handlers.slice(0, 4).join(" | ")); }
    if (out.script_links.length) { add("high", "svg-script-link", `${out.script_links.length} link(s) that run code`, out.script_links.slice(0, 4).join(" | ")); }
    if (out.auto_loads.length) { add("high", "svg-loads", `Asks for ${out.auto_loads.length} outside file(s)`, `${out.auto_loads.slice(0, 5).join(" | ")}. Enough to tell a server you opened it. Nothing was fetched.`); }
    if (out.relative.length) { add("note", "svg-relative", `Refers to ${out.relative.length} neighbouring file(s)`, out.relative.slice(0, 5).join(" | ")); }
    if (out.links.length) { add("info", "svg-links", `${out.links.length} clickable link(s)`, out.links.slice(0, 5).join(" | ")); }
    if (out.entities.external.length) { add("high", "svg-xxe", "Tries to pull in an outside file through its DOCTYPE", out.entities.external.slice(0, 4).join(" | ")); }
    if (worst > 5e6 || used > 5e6) { add("high", "svg-entity-bomb", `Text shorthand that grows to ${size(Math.max(worst, used))}`, "A billion-laughs bomb. It was measured, never expanded."); }
    else if (out.entities.loops) { add("high", "svg-entity-loop", "Text shorthand that refers to itself"); }
    else if (out.entities.internal) { add("info", "svg-entities", `${out.entities.internal} text shorthand(s) in the DOCTYPE`, "Small and harmless. Old Illustrator files use these for styles."); }
    if (drawn > 1e6) { add("high", "svg-use-bomb", `Copies of copies: one shape draws ${drawn.toExponential(1)} elements`, "Meant to freeze whatever opens it."); }
    if (out.reference_loops.length) { add("note", "svg-loop", `A shape refers to itself: #${out.reference_loops.slice(0, 5).join(", #")}`, "Viewers normally ignore this."); }
    const html = Object.keys(out.foreign_tags).filter((t) => /^(iframe|object|embed|form|input|link|meta|base|video|audio|img|html|body|div|p)$/.test(t));
    if (html.length) { add(/iframe|object|embed|form|input|meta|base/.test(html.join()) ? "high" : "note", "svg-html", `HTML inside the drawing: ${html.join(", ")}`); }
    if (out.paths.length) { add("high", "svg-path-leak", "Leaks a path from its maker's computer", out.paths.slice(0, 3).join(" | ")); }
    if (out.original_name) { add("note", "svg-name", `Original file name: ${out.original_name}`); }
    for (const [n, v] of Object.entries(out.editors)) { add("note", "svg-editor", `Made with ${n}${v ? ` ${v}` : ""}`); }
    if (!r.complete) { add("note", "svg-limit", `Stopped reading after ${LIMITS.svgElements.toLocaleString("en")} elements`); }
    if (!code) { add("ok", "svg-no-code", "No scripts, event handlers or code links"); }
    if (!out.auto_loads.length && !out.entities.external.length) { add("ok", "svg-no-loads", "Asks for nothing from outside"); }
    if (code) { add("info", "svg-context", "Scripts run if this is opened as a page or pasted into one", "Browsers don't run them when the file is only shown as a picture."); }
    out.findings = say.map((f) => [...f, marks[f[1]] || null]);
    return out;
  };

  // ==========================================================================
  // 17. Names and claims
  // ==========================================================================
  const nameTricks = (name) => {
    const out = [];
    if (/[\u202a-\u202e\u2066-\u2069]/.test(name)) { out.push("hidden characters that reverse the text, so the real ending isn't where it looks"); }
    const m = /\.(jpe?g|png|gif|webp|svg|pdf|docx?|xlsx?|txt|mp[34]|mov|zip)[\s._-]*\.(\w{1,8})$/i.exec(name);
    if (m && RUNS.test(`.${m[2]}`)) { out.push(`a double ending: looks like .${m[1]}, is really .${m[2]}`); }
    if (/\s{5,}\.\w+$/.test(name)) { out.push("a run of spaces that pushes the real ending out of sight"); }
    return out;
  };
  // A copy of an address that is safe to pass on: no login, no fragment, no parameter values.
  // Names stay, because which parameters there were is often the interesting part.
  const PLAIN_KEYS = /^(w|h|x|y|q|v|ver|version|width|height|quality|fit|crop|dpr|format|fm|auto|size|lang|page)$/i;
  const cleanAddress = (text) => {
    if (/^(data|blob|javascript):/i.test(text)) { return text.length > 120 ? `${text.slice(0, 80)}...` : text; }
    let u;
    try { u = new URL(text); } catch { return text.replace(/[?#][\s\S]*$/, "?[removed]"); }
    const path = u.pathname.replace(/;(\w+)=[^/;]*/g, ";$1=[removed]").replace(/eyJ[\w-]{10,}(?:\.[\w-]+)*/g, "[removed]").replace(/(^|\/)(?=[^/]*[a-z])(?=[^/]*[A-Z])(?=[^/]*\d)[\w~=-]{48,}(?=\/|$)/g, "$1[removed]");
    const parts = u.search.slice(1).split("&").filter(Boolean).map((p) => {
      const i = p.indexOf("="), k = i < 0 ? p : p.slice(0, i), v = i < 0 ? "" : p.slice(i + 1);
      if (i < 0) { return k.length > 24 ? "[removed]" : k; }
      return PLAIN_KEYS.test(k) && /^[\w.,-]{1,12}$/.test(v) ? p : `${k.length > 40 ? "[removed]" : k}=[removed]`;
    });
    return `${u.protocol}//${u.host}${path}${parts.length ? `?${parts.join("&")}` : ""}${u.hash.length > 1 ? "#[removed]" : ""}`;
  };
  // Says why an address is not on the public internet, or null. The URL parser has already
  // turned tricks like 2130706433, 0x7f.1 and 0177.0.0.1 into plain 127.0.0.1.
  const ip4 = (a, b) => (a === 127 ? "this computer itself" : a === 0 ? "this computer itself" : a === 169 && b === 254 ? "a link-local address, used by routers and cloud servers for internal data"
    : a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) ? "part of a private network, such as your home or work network" : a === 100 && b >= 64 && b < 128 ? "part of a provider's or VPN's internal network"
      : a >= 224 || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) ? "an address reserved for special use" : null);
  const insideNetwork = (address) => {
    let host;
    try { host = new URL(address).hostname.toLowerCase().replace(/\.$/, ""); } catch { return null; }
    if (!host) { return null; }
    if (host[0] === "[") {
      const [left, right] = host.slice(1, -1).split("::"), words = (s) => (s ? s.split(":") : []), l = words(left), r = words(right);
      const w = [...l, ...new Array(right === undefined ? 0 : Math.max(0, 8 - l.length - r.length)).fill("0"), ...r].map((x) => parseInt(x, 16) || 0);
      const four = (i) => ip4(w[i] >> 8, w[i] & 255);
      if (w.slice(0, 7).every((x) => x === 0) && w[7] < 2) { return "this computer itself"; }
      if (w.slice(0, 5).every((x) => x === 0) && (w[5] === 0xffff || w[5] === 0)) { return four(6); }
      if (w[0] === 0x64 && w[1] === 0xff9b) { return four(6); }
      if (w[0] === 0x2002) { return four(1); }
      if ((w[0] & 0xffc0) === 0xfe80) { return "a link-local address, reachable only on your own network"; }
      if ((w[0] & 0xfe00) === 0xfc00 || (w[0] & 0xffc0) === 0xfec0) { return "part of a private network, such as your home or work network"; }
      return w[0] >= 0xff00 ? "an address reserved for special use" : null;
    }
    const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(host);
    if (m) { return ip4(+m[1], +m[2]); }
    if (/(^|\.)localhost$/.test(host) || /(^|\.)(localtest\.me|lvh\.me|vcap\.me)$/.test(host)) { return "this computer itself"; }
    const wild = /(?:^|[.-])(\d{1,3})[.-](\d{1,3})[.-]\d{1,3}[.-]\d{1,3}\.(?:nip\.io|sslip\.io|xip\.io)$/.exec(host);
    if (wild) { return ip4(+wild[1], +wild[2]); }
    if (!host.includes(".") || /\.(local|internal|intranet|lan|home|corp|private|localdomain|home\.arpa)$/.test(host)) { return "a name that only works inside a private network"; }
    return null;
  };
  const NAME_HINTS = [[/^PXL_\d{8}_\d+/, "Google Pixel camera"], [/^MVIMG_\d+/, "Google motion photo"], [/^IMG-\d{8}-WA\d+/, "WhatsApp"], [/^IMG_\d{4}\b/, "iPhone or Canon camera"], [/^DSCN?F?_?\d+/i, "Nikon, Sony or Fujifilm camera"], [/^\d{8}_\d{6}/, "Samsung camera"],
    [/^Screenshot[_ -]/i, "phone or desktop screenshot"], [/^Screen Shot \d{4}/, "Mac screenshot"], [/^\d{6,}_\d{8,}_\d{6,}_[a-z]$/, "Facebook/Instagram. The middle number is usually the photo's ID"], [/^signal-\d{4}/, "Signal"], [/^photo_\d{4}-\d\d-\d\d/, "Telegram"], [/^FB_IMG_\d+/, "Facebook app, with the save time in the number"], [/^[A-Za-z0-9_-]{15}$/, "the pattern X/Twitter uses for uploads"]];
  const SCREENS = { "1170x2532": "iPhone 12/13/14", "1179x2556": "iPhone 14 Pro/15/16", "1206x2622": "iPhone 16 Pro/17", "1284x2778": "iPhone 12/13 Pro Max", "1290x2796": "iPhone 14 Pro Max/15 Plus", "1320x2868": "iPhone 16 Pro Max", "1125x2436": "iPhone X/XS/11 Pro", "828x1792": "iPhone XR/11", "750x1334": "iPhone 6-8/SE", "1080x2340": "many Android phones", "1080x2400": "many Android phones", "1440x3120": "Samsung S24/S25 Ultra", "1440x3200": "Samsung S20/S21 Ultra" };
  const CAMERAS = { "4032x3024": "a 12 MP phone camera", "4000x3000": "a 12 MP Android camera", "8064x6048": "a 48 MP iPhone camera", "5712x4284": "a 24 MP iPhone camera", "8160x6120": "a 50 MP phone camera", "4080x3060": "a 12 MP Samsung/Pixel camera", "4080x3072": "a Google Pixel camera", "6000x4000": "a 24 MP camera" };
  const checkClaims = (ctx) => {
    const { meta, rec } = ctx, kind = rec.type.detected, [label, family, mimes, exts] = KINDS[kind], claims = rec.type.claims;
    const judge = (who, what, fam, honest) => {
      const c = { source: who, claim: what, verdict: "match" };
      claims.push(c);
      if (honest) { return; }
      if (kind === "empty") { c.verdict = "empty"; return; }
      if (!fam || (fam === family && family === "text")) { c.verdict = "unclear"; return; }
      c.verdict = "mismatch";
      const same = fam === family || (fam === "image" && family === "svg" && who !== "server") || (fam === "text" && family === "svg") || (fam === "text" && kind === "script");
      const risky = /^(program|archive|page|document|data)$/.test(family) || (fam !== "text" && family === "text") || kind === "unknown" || family === "svg";
      const sev = same ? "note" : risky ? "high" : "note";
      const extra = same ? "Same kind of thing, different format. Image servers do this all the time." : family === "page" ? "Often just an error or login page. Worth reading." : kind === "unknown" ? "The bytes match no known format. Damaged, encrypted, or something in disguise." : "";
      ctx.add(sev, "type", "type-mismatch", `The ${who} says ${what}, but it is ${/^[aeiou]/i.test(label) ? "an" : "a"} ${label}`.replace("is a plain text", "is plain text").replace("is an unrecognised data", "is unrecognised data").replace(/is a ((?:JSON|XML) text)/, "is $1").replace("is a nothing at all", "is nothing at all"), extra, [0, Math.min(16, ctx.b.length)]);
    };
    const mime = (meta.content_type || "").split(";")[0].trim().toLowerCase();
    if (mime === "application/octet-stream" || mime === "binary/octet-stream" || mime === "application/force-download") { claims.push({ source: "server", claim: mime, verdict: "unclear" }); ctx.add("info", "type", "type-vague", `The server only calls it ${mime}`, "That means \"some file\". It commits to nothing."); }
    else if (mime) { judge("server", mime, familyOfMime(mime), mimes.includes(mime) || (kind === "text" && familyOfMime(mime) === "text") || (family === "text" && mime === "text/plain")); }
    const name = meta.name || "", ext = (/\.([A-Za-z0-9]{1,8})$/.exec(name) || [])[1];
    const ek = ext && EXT_KIND.get(ext.toLowerCase());
    if (ek) {
      const ok = exts.includes(ext.toLowerCase()) || ek === kind;
      const had = rec.findings.some((f) => f.code === "type-mismatch");
      if (ok || !had) { judge("file name", `.${ext}`, KINDS[ek][1], ok); } else { claims.push({ source: "file name", claim: `.${ext}`, verdict: "mismatch" }); }
    }
    if (meta.expected_family && kind !== "empty") {
      const same = meta.expected_family === family || (meta.expected_family === "image" && family === "svg");
      claims.push({ source: "page", claim: `shown as ${FAMILY_WORD[meta.expected_family]}`, verdict: same ? "match" : "mismatch" });
      if (!same && !rec.findings.some((f) => f.code === "type-mismatch")) { ctx.add("high", "type", "type-mismatch", `The page uses it as ${FAMILY_WORD[meta.expected_family]}, but it is ${FAMILY_WORD[family]}`, `${label}.`); }
    }
    if (kind === "empty") { ctx.add("note", "type", "empty", "The file is empty"); }
    if (claims.length && claims.every((c) => c.verdict === "match")) { ctx.add("ok", "type", "type-match", `It is what it says it is: ${label}`, "", [0, Math.min(8, ctx.b.length)]); }
    for (const t of nameTricks(name)) { ctx.add("high", "type", "name-trick", `The file name uses ${t}`, name); }
    const stem = name.replace(/\.[^.]*$/, ""), h = NAME_HINTS.find(([rx]) => rx.test(stem));
    if (h) { ctx.add("info", "name", "name-hint", `The name looks like it came from: ${h[1]}`, name); }
    const pkg = /^Screenshot[_-].*_((?:com|org|net|io)\.[\w.]+)$/i.exec(stem);
    if (pkg) { ctx.add("high", "name", "name-app", `The screenshot's name says which app was open: ${pkg[1]}`); }
  };

  // ==========================================================================
  // 18. The front door
  // ==========================================================================
  const RANK = { high: 0, note: 1, info: 2, ok: 3 };
  /**
   * analyze(bytes, meta) -> record. Plain data, ready for JSON.
   *   bytes  Uint8Array (or ArrayBuffer)
   *   meta   all optional: name, url, content_type (from the server), expected_family ("image" or "media",
   *          what the page used it as), partial (true when only the start of the file was fetched), total_bytes,
   *          notes (your own findings to merge in: { severity, area, code, title, detail }), quick (true skips the
   *          pixels), redrawn (true for a canvas), pause (an async function, called now and then during long work)
   */
  const analyze = async (input, meta = {}) => {
    const b = input instanceof Uint8Array ? input : new Uint8Array(input), started = Date.now(), kind = detect(b);
    const [label, family] = KINDS[kind];
    const rec = {
      engine: { name: "metadata-engine", version: VERSION, schema: 2, made_at: new Date().toISOString() },
      input: { name: meta.name || null, url: meta.url || null, content_type: meta.content_type || null, bytes: b.length, partial: !!meta.partial, total_bytes: meta.partial ? meta.total_bytes || null : b.length },
      type: { detected: kind, label, family, claims: [] },
      hashes: null, structure: null, encoder: null, trailing: null, end_of_file: null, exif: [], xmp: [], iptc: list(), photoshop: [], icc: null, c2pa: null, svg: null,
      map: [], binary: { entropy: entropy(b), first_bytes: toHex(b, 64), last_bytes: toHex(b.subarray(Math.max(0, b.length - 64))), embedded: list(), strings: list() },
      extractable: [], findings: [], findings_total: 0, summary: [], not_covered: [],
    };
    const ctx = {
      b, meta, rec, partial: !!meta.partial, regions: [],
      add(severity, area, code, title, detail = "", at = null) {
        title = visible(plural(title), 300); detail = visible(detail || "", 600);
        if (rec.findings.some((f) => f.code === code && f.title === title)) { return; }
        rec.findings_total++;
        if (rec.findings.length < LIMITS.findings || severity === "high") { rec.findings.push({ severity, area, code, title, detail, ...(at && at[0] >= 0 && at[1] > at[0] && at[1] <= b.length ? { at } : {}) }); }
      },
      // Where a slice of the file sits in the file. Null for anything that was unpacked or glued together.
      spot(part) { return part && part.length && part.buffer === b.buffer ? [part.byteOffset - b.byteOffset, part.byteOffset - b.byteOffset + part.length] : null; },
      region(from, to, name, sort, declared = false) { if (to > from && ctx.regions.length < 20000) { ctx.regions.push({ from, to, label: name, kind: sort, declared }); } },
      carve(name, from, to, ext) { if (rec.extractable.length < 30 && !rec.extractable.some((x) => x.from === from && x.to === to)) { rec.extractable.push({ name, from, to, bytes: to - from, ext }); } },
    };
    // One broken parser must not take the rest of the report down with it.
    const guard = async (what, fn) => {
      try { await fn(); } catch (e) { ctx.add("note", "engine", "parser-failed", `The ${what} reader gave up on this file`, `${e && e.message}. The other checks still ran.`); }
    };
    if (!ctx.partial) { rec.hashes = { sha256: await sha("SHA-256", b), sha1: await sha("SHA-1", b), md5: md5(b) }; }
    for (const x of meta.notes || []) { ctx.add(x.severity, x.area, x.code, x.title, x.detail); }
    await guard("type", () => checkClaims(ctx));
    const parsers = { jpeg: parseJpeg, png: parsePng, gif: parseGif, webp: parseWebp, ico: parseIco, bmp: parseBmp, avif: parseBoxes, heic: parseBoxes, mp4: parseBoxes, mov: parseBoxes, zip: parseZip, pdf: parsePdf };
    if (parsers[kind]) { await guard(label, () => parsers[kind](ctx)); }
    if (kind === "tiff") {
      await guard("TIFF", () => {
        const t = addTiff(ctx, b, 0, b.length, "TIFF file"), one = t && t.ifds.IFD0;
        if (one) { rec.structure = { format: one.DNGVersion ? "DNG" : "TIFF", width: one.ImageWidth && one.ImageWidth.value, height: one.ImageLength && one.ImageLength.value, directories: Object.keys(t.ifds) }; }
      });
    }
    let svgText = null;
    if (kind === "svg") { svgText = decodeText(b.subarray(0, LIMITS.svgText)); }
    if (kind === "gzip" && (/\.svgz$/i.test(meta.name || "") || /svg/i.test(meta.content_type || ""))) {
      await guard("compressed SVG", () => {
        const r = gunzip(b);
        if (r.status === "capped") { ctx.add("high", "structure", "bomb", `Unpacks to more than ${size(LIMITS.svgText)}`, `Only ${size(b.length)} in the file. A decompression bomb, so unpacking stopped.`); }
        if (r.status === "ok" && r.end < b.length) { describeTail(ctx, r.end, "the compressed SVG"); }
        if (textKind(decodeText(r.data.subarray(0, 65536))) === "svg") {
          Object.assign(rec.type, { detected: "svgz", label: KINDS.svgz[0], family: "svg" });
          rec.findings = rec.findings.filter((f) => f.code !== "type-mismatch");
          for (const c of rec.type.claims) { c.verdict = "match"; }
          if (r.status !== "capped") { svgText = decodeText(r.data); }
        }
      });
    }
    if (svgText !== null) {
      await guard("SVG", async () => {
        const { findings, ...svg } = analyzeSvg(svgText);
        rec.svg = svg;
        rec.structure = { format: "SVG", width: svg.width, height: svg.height, view_box: svg.view_box, elements: svg.elements };
        // Character positions become byte positions. Only possible for plain UTF-8 that wasn't compressed.
        const plain = kind === "svg" && b[0] !== 0xff && b[0] !== 0xfe, bom = b[0] === 0xef && b[1] === 0xbb ? 3 : 0, enc = new TextEncoder();
        const place = (at) => { if (!at || !plain) { return null; } const from = bom + enc.encode(svgText.slice(0, at[0])).length; return [from, from + enc.encode(svgText.slice(at[0], at[1])).length]; };
        for (const [s, c, t, d, at] of findings) { ctx.add(s, "svg", c, t, d, place(at)); }
        if (svgText.includes("<x:xmpmeta")) { const i = svgText.indexOf("<x:xmpmeta"), e = svgText.indexOf("</x:xmpmeta>", i); if (e > 0) { addXmp(ctx, svgText.slice(i, e + 12), "SVG metadata", kind === "svg" ? b : null); } }
        const m = /<(?:\w+:)?manifest\b[^>]*>([A-Za-z0-9+/=\s]+)<\//.exec(svgText.slice(0, 4e6));
        if (m) { await addC2pa(ctx, bytesOf(atob(m[1].replace(/\s/g, ""))), "SVG metadata"); }
      });
    }
    if (meta.url) { await guard("address", () => addressClues(ctx, meta.url)); }
    await guard("cross-check", () => crossCheck(ctx));
    if (family === "image" && !ctx.partial && !meta.quick) { await guard("pixel", () => addPixels(ctx)); }
    await guard("hidden file", () => addHidden(ctx));
    await guard("text", () => addStrings(ctx));
    const s = rec.structure;
    if (s && s.width && family === "image") {
      const { width: w, height: h } = s, key = `${Math.min(w, h)}x${Math.max(w, h)}`, long = `${Math.max(w, h)}x${Math.min(w, h)}`;
      const hit = SCREENS[key] ? `Exactly the screen size of: ${SCREENS[key]}` : CAMERAS[long] ? `Exactly the size of a photo from ${CAMERAS[long]}` : Math.max(w, h) === 2048 || Math.max(w, h) === 4096 ? "Long side is a round limit, typical of a platform's resized copy" : "";
      if (hit) { ctx.add("info", "size", "size-hint", `${w} x ${h} pixels. ${hit}`); }
      // Comparing what they show beats comparing their shapes, when that was possible.
      const thumb = rec.thumbnails ? null : rec.exif.map((t) => t.thumbnail).find((t) => t && t.width);
      // Cameras pad a 4:3 thumbnail with black bars, so only a clear difference counts.
      if (thumb && Math.abs(Math.log((thumb.width / thumb.height) / (w / h))) > 0.05 && Math.abs(Math.log((thumb.height / thumb.width) / (w / h))) > 0.05) {
        ctx.add("high", "exif", "thumbnail-differs", `The built-in thumbnail has another shape: ${thumb.width} x ${thumb.height}`, `The picture is ${w} x ${h}. The thumbnail may show it before it was cropped. You can save it below.`);
      }
      if (w * h > 2e8) { ctx.add("high", "structure", "bomb", `Claims to be ${w} x ${h} pixels`, "Opening it could eat all your memory."); }
    }
    const own = rec.exif.length || rec.xmp.length || rec.iptc.total || rec.c2pa || rec.photoshop.length || rec.findings.some((f) => /^(png-text|ai-prompt|comment|media-tag|png-time|app-block|facebook-id)$/.test(f.code));
    if (family === "image" && !own && !ctx.partial && parsers[kind]) { ctx.add("ok", "metadata", "no-metadata", "No EXIF, XMP, IPTC, comments or text blocks"); }

    const notes = rec.exif.map((t) => t.maker).filter(Boolean), other = notes.reduce((n, m) => n + (m.unnamed || 0), 0);
    rec.not_covered = [notes.length ? `${other || "the"} other tags in ${notes[0].vendor}'s private notes, and rare tags elsewhere (ExifTool knows those)` : "rare tags that only ExifTool knows"];
    if (rec.c2pa) { rec.not_covered.push("whether the signer is on the official trust list (c2patool can check)"); }
    if (family === "image") { rec.not_covered.push(rec.pixels ? "messages hidden with a password, or scattered by careful tools such as steghide, F5 and OpenStego" : rec.pixels_skipped || `hidden messages in the pixels${["png", "jpeg", "bmp", "ico"].includes(kind) ? ", because this kind of picture data can't be unpacked here" : `. That works for PNG, JPEG, BMP and ICO, not for ${label} files`}`); }
    if (!["image", "svg", "media"].includes(family)) { rec.not_covered = []; }
    if (family === "page") { rec.not_covered.push("what the page's scripts do, or who they talk to. For web pages only the type, the visible code and hidden files are checked"); }
    if (ctx.partial) { rec.not_covered.unshift("everything after the part that was fetched"); }
    if (["jxl", "jp2", "psd", "webm", "ogg", "mp3", "wav", "avi", "flac", "woff", "woff2", "sfnt"].includes(kind)) { rec.not_covered.unshift(`the inner structure of ${label} files. Only type, text and hidden files were checked`); }
    rec.map = ctx.regions.filter((x) => !/^icon directory/.test(x.label)).sort((x, y) => x.from - y.from || y.to - x.to).slice(0, 600).map((x) => ({ from: x.from, to: x.to, what: x.label, kind: x.kind }));
    if (rec.trailing) { rec.map.push({ from: rec.trailing.offset, to: b.length, what: "data after the end", kind: "tail" }); }
    rec.findings.sort((x, y) => RANK[x.severity] - RANK[y.severity]);
    const n = (sev) => rec.findings.filter((f) => f.severity === sev).length, dims = s && s.width && family !== "svg" ? `, ${s.width} x ${s.height}` : "";
    const name = rec.type.label;
    rec.summary = [`${name[0].toUpperCase()}${name.slice(1)}${dims}, ${ctx.partial ? `first ${size(b.length)}${meta.total_bytes ? ` of ${size(meta.total_bytes)}` : ""}` : size(b.length)}.`,
      n("high") ? `${n("high")} ${n("high") === 1 ? "thing stands" : "things stand"} out.` : n("note") ? "Nothing alarming. A few details below." : "Nothing stands out."];
    rec.counts = { high: n("high"), note: n("note"), info: n("info"), ok: n("ok") };
    rec.took_ms = Date.now() - started;
    return rec;
  };

  return Object.freeze({ VERSION, LIMITS, analyze, layout, renderText, textPage, pullHidden, detect, analyzeSvg, decodeDataUri, decodeText, cleanAddress, insideNetwork, locate, idTime, nameTricks,
    formatSize: size, showHidden: visible, describeKind: (k) => ({ label: KINDS[k][0], family: KINDS[k][1], word: FAMILY_WORD[KINDS[k][1]], mimes: KINDS[k][2] }), familyOfMime });
})();
// <<< END OF METADATA ENGINE <<<

  // ==========================================================================
  // THE TAMPERMONKEY HALF: clicks, fetching, the panel, saving.
  // Rules: page text only ever goes in as text. Fetched bytes never touch the
  // page except as a download you asked for. Nothing is fetched unless you
  // click. Nothing inside your own network is fetched unless you say so twice.
  // ==========================================================================
  "use strict";

  const CAP = 64 * 1024 * 1024; // biggest file taken in full
  const PEEK = 2 * 1024 * 1024; // first bite of a video or sound file
  const { formatSize, showHidden, cleanAddress, insideNetwork } = MetadataEngine;
  const TOP = window.top === window.self;

  // ---------------------------------------------------------------- fetching
  const info = typeof GM_info === "object" && GM_info ? GM_info : {};
  const canStepRedirects = info.scriptHandler === "Tampermonkey" && (() => {
    const [a = 0, b = 0, c = 0] = String(info.version || "").split(".").map(Number);
    return a > 5 || (a === 5 && (b > 3 || (b === 3 && c >= 2)));
  })();
  // In a private window everything must leave the way that window does. Tampermonkey's own requests don't:
  // from a Tor window they go out over the normal connection and show your real address. A script can't tell
  // Tor from an ordinary private window, so both are treated with the same care.
  const PRIVATE = info.isIncognito === true;
  let running = null;
  const stopRunning = () => { if (running) { try { running.abort(); } catch { /* already finished */ } running = null; } };
  // Small settings. They fall back to memory when the manager has no storage.
  const memory = {};
  const setting = (k, d) => { try { return GM_getValue(k, d); } catch { return k in memory ? memory[k] : d; } };
  const remember = (k, v) => { try { GM_setValue(k, v); } catch { memory[k] = v; } };

  // ------------------------------------------------- your own network is off limits
  // Thrown when a fetch needs your say-so. The panel turns it into a question.
  class Hold extends Error { constructor(title, detail, button, change) { super(title); Object.assign(this, { title, detail, button, change }); } }
  // An address can only be judged by how it is written. A public name that secretly
  // points at 192.168.x.x looks like any other name from in here.
  const gate = (address, target, from) => {
    if (/\.onion\.?$/i.test(new URL(address).hostname) && target.via !== "page") { throw new Hold("This address only exists on Tor", "Tampermonkey can't reach it, and trying would tell your internet provider's name server which one you wanted.", "Ask through this page instead", { via: "page" }); }
    const why = insideNetwork(address);
    if (!why) { return; }
    const u = new URL(address);
    if ((target.allow || []).includes(u.host)) { return; }
    // On a page of that very machine you are already talking to it.
    if (!from && u.hostname === location.hostname) { return; }
    throw new Hold(from ? "The server tried to send you inside your own network" : "This address points inside your own network",
      `${u.host} is ${why}. ${from ? `The redirect came from ${new URL(from).host}. Public sites have no good reason to do that. ` : ""}Nothing was sent there. Even a request without cookies can make a router or a local program do something.`,
      `Fetch from ${u.host} this once`, { allow: [...(target.allow || []), u.host] });
  };

  // One request. No cookies, no referrer. Resolves even for 404s, because an error page is evidence too.
  const request = (url, { range, redirect }) => new Promise((resolve, reject) => {
    let call = null, tooBig = false, late = false, timer = 0;
    const done = (act) => (x) => { clearTimeout(timer); act(x); };
    const details = {
      method: "GET", url, anonymous: true, responseType: "arraybuffer",
      headers: range ? { Range: `bytes=0-${range - 1}` } : {},
      // Not every manager reports progress in no-cookie mode, so this is the second line of defence. The Range header is the first.
      onprogress(p) { if (p && p.loaded > (range || CAP) + 65536 && call) { tooBig = true; call.abort(); } },
      onload: done(resolve),
      onerror: done((e) => reject(new Error(`The request failed${e && e.error ? ` (${String(e.error).slice(0, 200)})` : ""}. The server may be down, or Tampermonkey wasn't allowed to contact it.`))),
      onabort: done(() => reject(new Error(late ? "The server took longer than a minute." : tooBig ? `The file is bigger than ${formatSize(range || CAP)} and the server ignored the size limit.` : "Stopped."))),
    };
    if (redirect) { details.redirect = redirect; }
    call = GM_xmlhttpRequest(details);
    running = call;
    // Tampermonkey's own time limit doesn't work for requests without cookies, so this one keeps the time.
    timer = setTimeout(() => { late = true; try { call.abort(); } catch { /* already gone */ } setTimeout(() => reject(new Error("The server took longer than a minute.")), 500); }, 60000);
  });
  // The other way out: the page's own door. Same route as everything else in this tab, Tor included.
  // The server has to allow it, which it does for the site's own files and often not for anyone else's.
  const throughPage = async (url, range) => {
    const stop = new AbortController(), timer = setTimeout(() => stop.abort(), 60000);
    running = stop;
    try {
      const r = await fetch(url, { credentials: "omit", referrerPolicy: "no-referrer", redirect: "follow", signal: stop.signal, headers: range ? { Range: `bytes=0-${range - 1}` } : {} });
      const parts = [], reader = r.body && r.body.getReader(), most = range || CAP;
      let n = 0;
      while (reader) { const { done, value } = await reader.read(); if (done) { break; } parts.push(value); n += value.length; if (n > most + 65536) { await reader.cancel(); if (!range) { throw new Error(`The file is bigger than ${formatSize(CAP)}.`); } break; } }
      const all = new Uint8Array(n);
      parts.reduce((o, x) => { all.set(x, o); return o + x.length; }, 0);
      return { status: r.status, finalUrl: r.url || url, response: all.buffer, responseHeaders: [...r.headers].map((x) => x.join(": ")).join("\r\n") };
    } catch (e) {
      if (stop.signal.aborted) { throw new Error("Stopped, or the server took longer than a minute."); }
      if (e instanceof TypeError) { return null; }
      throw e;
    } finally { clearTimeout(timer); }
  };
  const headersOf = (text) => {
    const out = {};
    for (const line of String(text || "").split(/\r?\n/)) {
      const i = line.indexOf(":");
      if (i > 0) { const k = line.slice(0, i).trim().toLowerCase(), v = line.slice(i + 1).trim(); out[k] = out[k] ? `${out[k]}, ${v}` : v; }
    }
    return out;
  };
  const nameFrom = (headers, url) => {
    const cd = headers["content-disposition"] || "";
    const star = /filename\*\s*=\s*[\w-]*'[^']*'([^;]+)/i.exec(cd), plain = /filename\s*=\s*(?:"([^"]*)"|([^;]+))/i.exec(cd);
    const tidy = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
    if (star) { return tidy(star[1].trim()); }
    if (plain) { return (plain[1] ?? plain[2]).trim(); }
    try { return tidy(new URL(url).pathname.split("/").pop()) || "file"; } catch { return "file"; }
  };
  const grab = async (url, range, target) => {
    const hops = [], began = Date.now(), page = (target.via || (PRIVATE ? "page" : "manager")) === "page", step = canStepRedirects && !target.follow && !page;
    let here = url, r;
    gate(url, { ...target, via: page ? "page" : "manager" }, null);
    if (page) {
      r = await throughPage(url, range);
      if (r && r.status === 416 && range) { r = await throughPage(url, 0); }
      if (!r) {
        throw new Hold("This file can't be fetched from inside the page", `${PRIVATE ? "This is a private window, so Dump asked through the page to stay on the same route. " : ""}The server only shares this file with its own pages, or the page's rules forbid it. Tampermonkey can still get it, but over your normal connection. If this is a Tor window, the server would then see your real address.`,
          "Fetch it outside this window", { via: "manager" });
      }
    }
    while (!page) {
      r = await request(here, { range, redirect: step ? "manual" : undefined });
      if (step && r.status >= 300 && r.status < 400) {
        const next = headersOf(r.responseHeaders).location;
        if (next && hops.length < 10) {
          const to = new URL(next, here);
          if (!/^https?:$/.test(to.protocol)) { throw new Error(`The server redirects to ${to.href.slice(0, 200)}, which isn't a web address.`); }
          gate(to.href, target, here);
          hops.push(`${r.status} ${here}`);
          here = to.href;
          continue;
        }
      }
      // Following blindly would skip the check above, so that is your call too.
      if (step && !r.status) { throw new Hold("The server redirects, and Tampermonkey won't say where", "Following it blindly means the address can't be checked first.", "Follow it anyway", { follow: true }); }
      if (r.status === 416 && range) { range = 0; continue; } // some servers refuse a size limit on small files
      break;
    }
    const headers = headersOf(r.responseHeaders), total = /\/(\d+)\s*$/.exec(headers["content-range"] || "");
    let bytes = new Uint8Array(r.response || new ArrayBuffer(0));
    const whole = total ? +total[1] : bytes.length;
    if (bytes.length > CAP) { bytes = bytes.slice(0, CAP); }
    const final = r.finalUrl || here;
    return {
      bytes, partial: bytes.length < whole, total_bytes: whole, headers, name: nameFrom(headers, final), content_type: headers["content-type"] || null,
      request: {
        status: r.status, asked_for: url, ended_up_at: final !== url ? final : null, redirects: hops.length ? hops : null, redirects_seen: step ? "every step" : "start and end only", route: page ? "this page, so the same way as the rest of this tab" : PRIVATE ? "Tampermonkey, over your normal connection. Not through Tor" : "Tampermonkey",
        own_network: insideNetwork(final) ? (final === here ? "yes, with your permission" : "yes, through a redirect") : null, sent: "no cookies, no referrer", took_ms: Date.now() - began,
        headers: Object.fromEntries(["server", "content-type", "content-length", "content-disposition", "x-content-type-options", "last-modified", "etag", "cache-control", "age", "via", "x-cache", "cf-cache-status", "content-security-policy"].filter((k) => headers[k]).map((k) => [k, headers[k]])),
      },
    };
  };

  // ------------------------------------------------- what did you click on?
  const absolute = (u) => { try { return new URL(u, document.baseURI).href; } catch { return null; } };
  const MEDIA = /\.(mp4|m4v|mov|webm|mkv|mp3|m4a|ogg|ogv|opus|wav|flac|avi)([?#]|$)/i;
  const targetOf = (el, wantLink) => {
    if (!el || !el.tagName) { return null; }
    const tag = el.localName, url = (u, what, family) => { const a = u && absolute(u); return a ? { url: a, what, family } : null; };
    if (tag === "a" || tag === "area") { const h = el.getAttribute("href") ?? el.getAttribute("xlink:href"); return h && !/^\s*#/.test(h) ? { url: absolute(h) || h, what: "link", from_link: true, promised: el.getAttribute("download") || null } : null; }
    if (wantLink) { return null; }
    if (tag === "img") { return url(el.currentSrc || el.src, "picture", "image"); }
    if (tag === "input" && el.type === "image") { return url(el.src, "picture button", "image"); }
    if (tag === "image") { return url(el.getAttribute("href") || el.getAttribute("xlink:href"), "picture in an SVG", "image"); }
    if (tag === "video" || tag === "audio") {
      const src = el.currentSrc || el.src;
      if (src && !src.startsWith("blob:")) { return url(src, tag, "media"); }
      if (el.poster) { return { ...url(el.poster, "video poster", "image"), aside: "The video itself is streamed in pieces, so this is its poster picture." }; }
      return src ? { problem: "This video is streamed in pieces through the page's own code, so there is no single file to fetch." } : null;
    }
    if (tag === "canvas") { return { canvas: el, what: "canvas" }; }
    if (tag === "embed" || tag === "object") { return url(el.src || el.data, "embedded file"); }
    return null;
  };
  // Everything under the pointer, top first. Looks inside open shadow roots too, where sites like MSN keep their cards.
  const underPointer = (x, y) => {
    const out = new Set(), roots = new Set();
    const dig = (root) => {
      roots.add(root);
      for (const el of root.elementsFromPoint(x, y)) {
        if (el.shadowRoot && !roots.has(el.shadowRoot) && roots.size < 40) { dig(el.shadowRoot); }
        out.add(el);
      }
    };
    dig(document);
    return [...out].slice(0, 80);
  };
  const isInside = (el, outer) => { for (let n = el; n; n = n.assignedSlot || n.parentNode || n.host) { if (n === outer) { return true; } } return false; };
  // True when the pointer is on the link's own words.
  const onWords = (link, x, y) => {
    const walk = document.createTreeWalker(link, NodeFilter.SHOW_TEXT), range = document.createRange();
    for (let n = walk.nextNode(), k = 0; n && k < 60; n = walk.nextNode(), k++) {
      if (!n.data.trim()) { continue; }
      range.selectNodeContents(n);
      for (const b of range.getClientRects()) { if (x >= b.left && x <= b.right && y >= b.top && y <= b.bottom) { return true; } }
    }
    return false;
  };
  // Order: the picture you can see, then the link. Many sites stretch an invisible link or sheet over their pictures.
  const resolve = (event) => {
    const { clientX: x, clientY: y } = event, path = event.composedPath().filter((n) => n.nodeType === 1);
    const linkEl = path.find((el) => targetOf(el, true)), link = linkEl ? { ...targetOf(linkEl, true), el: linkEl } : null;
    if (event.shiftKey) { return link; }
    for (const el of path) { if (el === linkEl) { break; } const t = targetOf(el, false); if (t) { return { ...t, el }; } }
    const svgIn = (el) => { const s = el.closest("svg"); return s ? s.ownerSVGElement || s : null; };
    const own = path.slice(0, linkEl ? path.indexOf(linkEl) : path.length).map(svgIn).find(Boolean);
    if (own) { return { svg: own, el: own, what: "inline SVG" }; }
    if (link && onWords(linkEl, x, y)) { return link; }
    const stack = underPointer(x, y);
    for (const el of stack) {
      if (!/^(img|video|canvas|image)$/.test(el.localName)) { continue; }
      const t = targetOf(el, false), box = el.getBoundingClientRect();
      // A picture that fills the window is wallpaper, unless it belongs to the link or nothing else was clicked.
      const wallpaper = box.width * box.height > innerWidth * innerHeight * 0.85;
      if (t && (!link || !wallpaper || isInside(el, linkEl))) { return { ...t, el }; }
    }
    for (const el of stack) { const s = svgIn(el); if (s && (!link || isInside(s, linkEl))) { return { svg: s, el: s, what: "inline SVG" }; } }
    for (const el of stack) {
      if ((link && !isInside(el, linkEl)) || el === document.body || el === document.documentElement) { continue; }
      const m = /url\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^)]*))\s*\)/.exec(getComputedStyle(el).backgroundImage);
      const u = m && absolute(m[1] || m[2] || m[3]);
      if (u) { return { url: u, el, what: "background picture", family: "image" }; }
    }
    return link ? { ...link, aside: "There was no picture under the pointer, so this is what the link leads to." } : null;
  };

  // ------------------------------------------------------------- one dump
  let current = null, ticket = 0;
  const analyse = async (got, meta) => {
    const notes = [], add = (severity, code, title, detail = "") => notes.push({ severity, area: "fetch", code, title, detail });
    const q = got.request || {};
    if (got.partial) { add("note", "partial", `Only the first ${formatSize(got.bytes.length)} of ${formatSize(got.total_bytes)} was fetched`, "Enough to tell what it is. Hashes and anything hidden at the end need the whole file."); }
    if (q.status >= 400) { add("note", "status", `The server answered ${q.status}`, "This is a second request without your cookies, so links that need a login or have expired will fail here."); }
    if (q.own_network && q.redirects_seen !== "every step" && q.ended_up_at) { add("high", "inside", "A redirect led inside your own network", "Your script manager followed it before it could be checked."); }
    if (q.ended_up_at) {
      const a = new URL(q.asked_for), b = new URL(q.ended_up_at);
      if (a.protocol === "https:" && b.protocol === "http:") { add("high", "downgrade", "Redirected from a secure address to an insecure one", q.ended_up_at); }
      else if (a.hostname !== b.hostname) { add("note", "redirect", `Redirected to another site: ${b.hostname}`, q.redirects ? `${q.redirects.length} step(s)` : ""); }
    }
    if (meta.promised && meta.promised !== got.name) { add("info", "download-name", `The page suggests saving it as: ${meta.promised}`); }
    if (meta.aside) { add("info", "aside", meta.aside); }
    const record = await MetadataEngine.analyze(got.bytes, { redrawn: !!got.redrawn, pause: () => new Promise((ok) => setTimeout(ok)), name: got.name, url: got.url || null, content_type: got.content_type, expected_family: meta.family, partial: got.partial, total_bytes: got.total_bytes, notes });
    record.request = { ...got.request, clicked: meta.what || null, page: location.href };
    return record;
  };
  const dump = async (target, whole = false) => {
    const mine = ++ticket;
    stopRunning();
    const stale = () => mine !== ticket;
    current = null;
    frame.around(target.el);
    panel.status(target.url ? `Fetching ${cleanAddress(target.url)}` : `Reading the ${target.what}`);
    try {
      let got;
      if (target.problem) { throw new Error(target.problem); }
      if (target.file) { got = { bytes: new Uint8Array(await target.file.arrayBuffer()), name: target.file.name, content_type: null, request: { sent: "nothing, this file was already on your computer" } }; }
      else if (target.svg) { got = { bytes: new TextEncoder().encode(new XMLSerializer().serializeToString(target.svg)), name: "inline.svg", content_type: null, request: { sent: "nothing, this was already in the page" } }; }
      else if (target.canvas) {
        const blob = await new Promise((ok, no) => { try { target.canvas.toBlob((b) => (b ? ok(b) : no(new Error("The canvas is empty."))), "image/png"); } catch (e) { no(e.name === "SecurityError" ? new Error("The browser won't let anyone read this canvas, because the page drew another site's picture on it.") : e); } });
        got = { bytes: new Uint8Array(await blob.arrayBuffer()), name: "canvas.png", content_type: null, redrawn: true, request: { sent: "nothing, this was already in the page", note: "Your browser made this PNG from the canvas just now, so its structure says nothing about the site." } };
      } else if (/^data:/i.test(target.url)) {
        const d = MetadataEngine.decodeDataUri(target.url);
        if (!d) { throw new Error("This data: address is broken and can't be decoded."); }
        got = { bytes: d.bytes, name: "", content_type: d.mime, request: { sent: "nothing, this was already in the page" } };
      } else if (/^blob:/i.test(target.url)) {
        const r = await fetch(target.url).catch(() => { throw new Error("The page has already thrown this blob away, or its rules block reading it."); });
        got = { bytes: new Uint8Array(await r.arrayBuffer()), name: "", content_type: r.headers.get("content-type"), request: { sent: "nothing, this was already in the page" } };
      } else if (/^https?:/i.test(target.url)) {
        const media = target.family === "media" || MEDIA.test(target.url);
        got = await grab(target.url, whole ? CAP : media ? PEEK : target.from_link ? CAP : 0, target);
        got.url = got.request.ended_up_at || target.url;
      } else { throw new Error(`This link isn't a file. It is: ${showHidden(target.url, 500)}`); }
      if (stale()) { return; }
      panel.status(`Reading ${formatSize(got.bytes.length)}`);
      await new Promise((ok) => setTimeout(ok, 30));
      const record = await analyse(got, target);
      if (stale()) { return; }
      current = { record, bytes: got.bytes, name: got.name, target };
      panel.show(current);
    } catch (e) { if (!stale()) { if (e instanceof Hold) { panel.hold(e, target, whole); } else { panel.fail(e.message || String(e), target); } } }
  };

  // ------------------------------------------------- what leaves this script
  // Reports get copied, saved and posted. Unless you tick "Full addresses", every address this
  // script recorded loses its login, its fragment and its parameter values first.
  const forSharing = (record, full) => {
    const q = record.request || {}, secret = new Set([record.input.url, q.asked_for, q.ended_up_at, q.page, ...(q.redirects || []).map((x) => x.replace(/^\d+ /, ""))].filter((x) => x && /^https?:/i.test(x)));
    const swaps = full ? [] : [...secret].map((x) => [x, cleanAddress(x)]).filter(([x, y]) => x !== y).sort((x, y) => y[0].length - x[0].length);
    const walk = (v) => (typeof v === "string" ? swaps.reduce((t, [x, y]) => t.split(x).join(y), v) : Array.isArray(v) ? v.map(walk) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : v);
    const out = walk(record);
    if (secret.size) { out.request.addresses = full ? "complete, may contain private links" : swaps.length ? "private parts removed" : "nothing private to remove"; }
    return out;
  };

  // ==========================================================================
  // SWEEP: what this page already holds. Reads only. No address found here is
  // ever given to anything that could fetch it, so a page can't steer it.
  // The idea of the badge and its four counts comes from a DeepSeek draft.
  // ==========================================================================
  const BUDGET = Object.freeze({ elements: 60000, roots: 400, svgs: 300, svgMs: 250, svgText: 2 * 1024 * 1024, uris: 400, uriEach: 2 * 1024 * 1024, uriAll: 20 * 1024 * 1024, rules: 20000, pictures: 2500, links: 4000, rows: 60 });
  const SHORTENERS = new Set(["bit.ly", "t.co", "tinyurl.com", "is.gd", "goo.gl", "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "rebrand.ly", "s.id", "shorturl.at", "tiny.cc", "t.ly", "lnkd.in", "shorte.st", "dlvr.it", "trib.al"]);
  // "www.mbl.is" and "a.mbl.is" are one site. Good enough without shipping the whole public suffix list.
  const siteOf = (host) => {
    const p = host.toLowerCase().replace(/\.$/, "").split(".");
    if (p.length < 3 || /^[\d.]+$|^\[/.test(host)) { return p.join("."); }
    return p.slice(/^(co|com|net|org|gov|ac|edu|or|ne|go)$/.test(p[p.length - 2]) && p[p.length - 1].length === 2 ? -3 : -2).join(".");
  };
  // Hands the page back its turn after every 12 ms of work.
  let turn = 0;
  const breathe = async () => {
    if (performance.now() - turn < 12) { return; }
    await new Promise((ok) => { if (window.requestIdleCallback) { requestIdleCallback(() => ok(), { timeout: 60 }); } else { setTimeout(ok, 10); } });
    turn = performance.now();
  };
  const tail = (address) => { const c = cleanAddress(address); return c.length > 160 ? `${c.slice(0, 70)}...${c.slice(-80)}` : c; };

  const sweep = (() => {
    let result = null, busy = false, on = false, watcher = null, timer = 0, gap = 3000;
    const own = siteOf(location.hostname);

    // The page and every open shadow root in it, where sites like MSN keep their cards.
    const allRoots = () => {
      const roots = [document];
      let seen = 0;
      for (let i = 0; i < roots.length && roots.length < BUDGET.roots; i++) {
        const walk = document.createTreeWalker(roots[i], NodeFilter.SHOW_ELEMENT);
        for (let n = walk.nextNode(); n && ++seen < BUDGET.elements; n = walk.nextNode()) { if (n.shadowRoot) { roots.push(n.shadowRoot); } }
      }
      return roots;
    };
    const group = (id, name, about) => ({ id, name, about, total: 0, rows: [] });
    const put = (g, row) => { g.total++; if (g.rows.length < BUDGET.rows) { g.rows.push(row); } };

    const passSvg = async (all, R) => {
      const g = group("svg", "Inline SVGs", "Drawn straight into the page."), seen = new Map(), stop = { ms: 0 };
      for (const el of all("svg")) {
        if (el.parentElement && el.parentElement.closest("svg")) { continue; }
        g.total++;
        if (seen.size >= BUDGET.svgs || stop.ms > BUDGET.svgMs) { R.skipped.svg = (R.skipped.svg || 0) + 1; continue; }
        const t0 = performance.now(), text = new XMLSerializer().serializeToString(el);
        if (text.length > BUDGET.svgText) { R.skipped.svg = (R.skipped.svg || 0) + 1; continue; }
        if (seen.has(text)) { seen.get(text).times++; continue; }
        const row = { el, svg: el, times: 1, level: "ok", title: "", detail: "" };
        seen.set(text, row);
        // In here, scripts and handlers are simply part of the page, which runs scripts anyway. Bombs and leaked folders still matter.
        for (const [sev, code, title, detail] of MetadataEngine.analyzeSvg(text).findings) {
          if (sev === "ok" || /^svg-(context|links|entities|relative)$/.test(code)) { continue; }
          const level = /bomb|path-leak/.test(code) ? "high" : code === "svg-editor" ? "info" : "note";
          if (!row.title || (level === "high" && row.level !== "high")) { Object.assign(row, { level, title: `Inline SVG: ${title}`, detail }); }
        }
        stop.ms += performance.now() - t0;
        await breathe();
      }
      const odd = [...seen.values()].filter((r) => r.title);
      g.rows = odd.slice(0, BUDGET.rows);
      g.about = odd.length ? `${odd.length} of ${g.total} worth a look. The rest are plain drawings.` : "All plain drawings.";
      R.groups.push(g);
    };

    const passData = async (all, R) => {
      const g = group("data", "Files packed into the page", "data: addresses. The whole file is inside the address."), seen = new Map(), dressed = [];
      const add = (u, el, where) => { u = (u || "").trim(); if (/^data:/i.test(u)) { if (seen.has(u)) { seen.get(u).times++; } else if (seen.size < BUDGET.uris) { seen.set(u, { el, where, times: 1 }); } else { R.skipped.data = (R.skipped.data || 0) + 1; } } };
      const css = (text, el, where) => { for (const m of text.matchAll(/url\(\s*(?:"(data:[^"]+)"|'(data:[^']+)'|(data:[^)\s]+))\s*\)/gi)) { add(m[1] || m[2] || m[3], el, where); } };
      for (const el of all("img,source,input[type=image],video[poster],object,embed,iframe,image,use,feImage")) {
        const tag = el.localName;
        for (const a of ["src", "poster", "data", "href", "xlink:href"]) { if (el.hasAttribute(a)) { add(el.getAttribute(a), el, tag); } }
        for (const m of (el.getAttribute("srcset") || "").matchAll(/(data:\S+?)(?:\s+[\d.]+[wx])?(?:,\s+|$)/gi)) { add(m[1], el, tag); }
      }
      for (const el of all("[style*='data:']")) { css(el.getAttribute("style"), el, "a style"); }
      let rules = 0;
      const sheet = (list, where) => { for (const x of list) { if (++rules > BUDGET.rules) { return; } if (x.cssRules && x.cssRules.length && !x.style) { sheet(x.cssRules, where); } else if (x.cssText.includes("data:")) { css(x.cssText, null, where); } } };
      for (const root of R.roots) { for (const s of root.styleSheets || []) { try { sheet(s.cssRules, "a style sheet"); } catch { dressed.push(s); } } await breathe(); }
      if (dressed.length) { R.skipped.sheets = dressed.length; }
      let left = BUDGET.uriAll;
      for (const [u, x] of seen) {
        const d = u.length <= BUDGET.uriEach && u.length < left ? MetadataEngine.decodeDataUri(u) : null;
        if (!d) { R.skipped.data = (R.skipped.data || 0) + 1; continue; }
        left -= d.bytes.length;
        const kind = MetadataEngine.detect(d.bytes), real = MetadataEngine.describeKind(kind), says = d.mime || "nothing";
        const row = { el: x.el, url: u, times: x.times, level: "ok", title: `${real.label}, ${formatSize(d.bytes.length)}`, detail: `In ${x.where}. Says it is ${says}.` };
        const claimed = MetadataEngine.familyOfMime(says), fits = real.mimes.includes(says) || claimed === real.family || (claimed === "image" && real.family === "svg") || kind === "empty" || (claimed === "text" && real.family === "svg");
        if (claimed && !fits) { row.level = /^(program|archive|page)$/.test(real.family) ? "high" : "note"; row.title = `Says it is ${says}, but it is ${real.word}`; row.detail = `In ${x.where}. Really: ${real.label}, ${formatSize(d.bytes.length)}.`; }
        else if (/^(program|archive)$/.test(real.family)) { row.level = "note"; }
        else if (kind === "svg") {
          const bad = MetadataEngine.analyzeSvg(MetadataEngine.decodeText(d.bytes)).findings.find(([s, c]) => s === "high" && c !== "svg-loads");
          if (bad) { row.level = /bomb|path-leak/.test(bad[1]) ? "high" : "note"; row.title = `Packed SVG: ${bad[2]}`; row.detail = `${bad[3]} Browsers don't run scripts in an SVG that is only shown as a picture.`; }
        }
        put(g, row);
      }
      R.groups.push(g);
    };

    const passPictures = async (all, R) => {
      const tiny = group("tiny", "Tiny pictures from other sites", "One or two pixels. Nearly always there to count you, not to be seen."), gone = group("hidden", "Pictures you can't see", "Loaded or named, but not shown right now. Menus, sliders and adverts do this all day."), broken = group("broken", "Pictures that didn't load", "Often your ad blocker at work.");
      const spots = new Map(), served = new Map(performance.getEntriesByType("resource").map((e) => [e.name, e])), lies = group("lies", "Pictures with the wrong type", "");
      let waiting = 0, told = 0, n = 0;
      for (const el of all("img")) {
        if (++n > BUDGET.pictures) { R.skipped.pictures = (R.skipped.pictures || 0) + 1; continue; }
        const src = el.currentSrc || el.src, box = el.getBoundingClientRect();
        if (!/^https?:/i.test(src)) { continue; }
        // The browser remembers what type the server gave, for this site's own files and others that allow it.
        const e = served.get(src), type = e && e.contentType ? e.contentType.split(";")[0].trim().toLowerCase() : "";
        if (type) {
          told++;
          if (!/^image\/|octet-stream/.test(type) && e.responseStatus < 400) { put(lies, { el, url: src, family: "image", level: "note", title: `Used as a picture, but the server calls it ${type}`, detail: tail(src) }); continue; }
        }
        if (el.loading === "lazy" && !el.complete) { waiting++; continue; }
        if (el.complete && !el.naturalWidth) {
          if (el.loading === "lazy" && (box.top > innerHeight || box.bottom < 0 || !box.width)) { waiting++; } else { put(broken, { el, url: src, family: "image", level: "info", title: new URL(src).host, detail: tail(src) }); }
          continue;
        }
        const other = siteOf(new URL(src).hostname) !== own, small = el.naturalWidth <= 2 && el.naturalHeight <= 2;
        if (small && other) { put(tiny, { el, url: src, family: "image", level: "note", title: `${el.naturalWidth} x ${el.naturalHeight} picture from ${new URL(src).host}`, detail: tail(src) }); continue; }
        const why = !box.width || !box.height ? "no size" : el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) ? "hidden by a style" : "";
        if (why) { const k = spots.get(src); if (k) { k.times++; gone.total++; } else { const row = { el, url: src, family: "image", times: 1, level: "info", title: src.split(/[?#]/)[0].split("/").pop() || src, detail: `${why}. ${tail(src)}` }; spots.set(src, row); put(gone, row); } }
        if (n % 20 === 0) { await breathe(); }
      }
      if (waiting) { gone.about += ` Another ${waiting} will load when you scroll to them.`; }
      lies.about = `The browser knew the server's answer for ${told} of ${n} pictures.`;
      R.groups.push(lies, tiny, gone, broken);
      R.waiting = waiting;
    };

    const passLinks = async (all, R) => {
      const g = group("links", "Odd links", ""), calm = { dead: 0, code: 0 };
      let n = 0;
      for (const el of all("a[href],area[href]")) {
        if (++n > BUDGET.links) { R.skipped.links = (R.skipped.links || 0) + 1; continue; }
        const href = el.getAttribute("href").replace(/[\t\n\r]/g, "").trim(), low = href.slice(0, 40).toLowerCase();
        if (!href || href[0] === "#") { continue; }
        const say = (level, title, detail = tail(href)) => put(g, { el, url: /^(https?|data):/i.test(absolute(href) || "") ? absolute(href) : null, from_link: true, level, title, detail: showHidden(detail, 300) });
        if (/^(javascript|vbscript):/.test(low)) {
          // javascript:void(0) and friends are how old-school buttons do nothing.
          if (/^javascript:\s*(void\s*\(?\s*0?\s*\)?|undefined|return(\s+false)?|\/\/|\{\s*\})?\s*;*\s*$/i.test(href)) { calm.dead++; } else { calm.code++; say("info", "Link that runs the page's own code", href); }
          continue;
        }
        if (low.startsWith("data:")) { say("note", "Link with a whole file packed inside"); continue; }
        let u;
        try { u = new URL(href, document.baseURI); } catch { continue; }
        if (!/^https?:$/.test(u.protocol)) { continue; }
        const why = insideNetwork(u.href), words = el.textContent.trim();
        if (u.username && /\./.test(decodeURIComponent(u.username))) { say("high", `Looks like it goes to ${u.username}, really goes to ${u.host}`); }
        else if (u.username || u.password) { say("note", "A login is written into the address"); }
        else if (why && u.hostname !== location.hostname) { say("note", "Points inside your own network", `${u.host} is ${why}.`); }
        else if (/^[\d.]+$|^\[/.test(u.hostname) && u.hostname !== location.hostname) { say("note", "Goes to a bare number instead of a name"); }
        else if (SHORTENERS.has(u.hostname.replace(/^www\./, ""))) { if (siteOf(u.hostname) !== own && !/^(twitter|x)\.com$/.test(own)) { say("info", "Shortened link, so you can't see where it goes"); } }
        else {
          const shown = words.length < 80 && /^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/?#:]|$)/i.exec(words);
          if (shown && siteOf(shown[1]) !== siteOf(u.hostname) && !/\.(html?|php|js|pdf|png|jpe?g|txt|json|md|zip|css|py|sh)$/i.test(shown[1])) { say("note", `Says ${shown[1]}, goes to ${u.hostname}`); }
          const save = el.getAttribute("download");
          if (save) { const trick = MetadataEngine.nameTricks(save)[0]; if (trick) { say("high", `The file name uses ${trick}`, save); } }
        }
        if (n % 50 === 0) { await breathe(); }
      }
      g.about = [calm.dead ? `${calm.dead} link(s) are just empty buttons (javascript:void)` : "", `${n} links read`].filter(Boolean).join(", ").concat(".");
      R.groups.push(g);
    };

    const passFrames = (all, R) => {
      const g = group("frames", "Invisible frames from other sites", "Whole pages inside this page, too small to see. Adverts, logins and trackers use them.");
      for (const el of all("iframe[src]")) {
        const u = absolute(el.getAttribute("src"));
        if (!u || !/^https?:/.test(u) || siteOf(new URL(u).hostname) === own) { continue; }
        const b = el.getBoundingClientRect();
        if (b.width <= 5 || b.height <= 5) { put(g, { el, url: u, from_link: true, level: "info", title: new URL(u).host, detail: tail(u) }); }
      }
      R.groups.push(g);
    };
    const passIcons = (all, R) => {
      const g = group("icons", "Icons", "The site's own icons. Favicons can be used to recognise you.");
      for (const el of all("link[rel~='icon' i],link[rel='apple-touch-icon' i],link[rel='apple-touch-icon-precomposed' i],link[rel='mask-icon' i]")) { const u = absolute(el.getAttribute("href")); if (u) { put(g, { url: u, family: "image", level: "info", title: `${el.rel}${el.sizes && el.sizes.value ? ` ${el.sizes.value}` : ""}`, detail: tail(u) }); } }
      if (!g.total && /^https?:/.test(location.protocol)) { put(g, { url: `${location.origin}/favicon.ico`, family: "image", level: "info", title: "None named", detail: "Browsers then try /favicon.ico by themselves." }); }
      R.groups.push(g);
    };
    const passHosts = (R) => {
      const g = group("hosts", "Other sites this page talked to", "From the browser's own list of what it loaded."), hosts = new Map();
      for (const e of performance.getEntriesByType("resource")) { let h; try { h = new URL(e.name).hostname; } catch { continue; } if (h && siteOf(h) !== own) { const x = hosts.get(h) || { n: 0, kinds: new Set() }; x.n++; x.kinds.add({ img: "pictures", script: "scripts", css: "style files", link: "style files", fetch: "data", xmlhttprequest: "data", iframe: "frames", beacon: "beacons", video: "video" }[e.initiatorType] || "other"); hosts.set(h, x); } }
      for (const [h, x] of [...hosts].sort((a, b) => b[1].n - a[1].n)) { put(g, { level: "info", title: h, detail: `${x.n} file${x.n === 1 ? "" : "s"}: ${[...x.kinds].join(", ")}` }); }
      R.groups.push(g);
    };

    const run = async () => {
      if (busy) { return result; }
      busy = true;
      const began = performance.now(), R = { when: new Date(), page: location.href, groups: [], skipped: {}, roots: allRoots(), failed: [] };
      const all = function* (selector) { for (const root of R.roots) { yield* root.querySelectorAll(selector); } };
      for (const [name, pass] of [["inline SVGs", passSvg], ["packed files", passData], ["pictures", passPictures], ["links", passLinks], ["frames", passFrames], ["icons", passIcons]]) {
        try { await pass(all, R); } catch (e) { R.failed.push(`${name}: ${e && e.message}`); }
        await breathe();
      }
      passHosts(R);
      const rows = R.groups.flatMap((g) => g.rows);
      R.high = rows.filter((x) => x.level === "high").length; R.note = rows.filter((x) => x.level === "note").length;
      R.took_ms = Math.round(performance.now() - began);
      delete R.roots;
      result = R;
      busy = false;
      if (on) { badge.show(R); }
      return R;
    };
    // Looks again after the page changes, at a slower and slower pace, and never in a background tab.
    const later = () => {
      if (timer || !on) { return; }
      timer = setTimeout(async () => { timer = 0; if (!on) { return; } if (document.hidden) { later(); return; } gap = Math.min(60000, gap * 2); await run(); }, gap);
    };
    const start = () => {
      if (on) { return; }
      on = true;
      const go = async () => { await breathe(); if (!on) { return; } await run(); watcher = new MutationObserver((list) => { if (list.some((m) => [...m.addedNodes].some((n) => n.nodeType === 1 && !badge.has(n) && !panel.has(n) && !frame.has(n)))) { later(); } }); watcher.observe(document.documentElement, { childList: true, subtree: true }); };
      if (document.readyState === "complete") { go(); } else { window.addEventListener("load", go, { once: true }); }
    };
    const stop = () => { on = false; clearTimeout(timer); timer = 0; if (watcher) { watcher.disconnect(); watcher = null; } badge.hide(); };
    const offHere = () => setting("sweep-off", []).includes(location.hostname);
    const flip = () => { const list = setting("sweep-off", []).filter((h) => h !== location.hostname), off = !offHere(); remember("sweep-off", off ? [...list, location.hostname] : list); if (off) { stop(); } else { start(); } return off; };
    // The pop-up and the copied report are both made from this.
    const view = (R, full) => {
      const detail = (r) => (full && r.url && !/^data:/i.test(r.url) ? r.url : r.detail), row = (x) => ({ ...x, title: `${showHidden(x.title, 220)}${x.times > 1 ? ` (${x.times} times)` : ""}`, detail: showHidden(detail(x) || "", full ? 4000 : 320) });
      const worth = R.groups.flatMap((g) => g.rows.filter((x) => x.level === "high" || x.level === "note")).sort((a, b) => (a.level === b.level ? 0 : a.level === "high" ? -1 : 1)).map(row);
      const left = Object.entries(R.skipped).map(([k, n]) => ({ svg: `${n} inline SVG(s)`, data: `${n} packed file(s)`, sheets: `${n} style sheet(s) from other sites, which the browser won't let scripts read`, pictures: `${n} picture(s)`, links: `${n} link(s)` }[k]).replace("(s)", n === 1 ? "" : "s"));
      return {
        name: location.hostname || "This page",
        summary: `${worth.length ? `${worth.length} worth a look.` : "Nothing odd."} Looked at ${R.when.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}, and asked no server for anything.`,
        worth,
        groups: R.groups.filter((g) => g.total).map((g) => ({ id: g.id, label: g.name, hint: String(g.total), about: g.about, rows: g.rows.map(row), more: g.total > g.rows.length && g.id !== "svg" && g.id !== "hidden" ? `Showing ${g.rows.length} of ${g.total}.` : "" })),
        missed: [left.length ? `Not read: ${left.join(", ")}.` : "", R.failed.length ? `Gave up on ${R.failed.join("; ")}` : ""].filter(Boolean),
      };
    };
    const report = (full) => {
      const R = result, v = view(R, full);
      return MetadataEngine.textPage(`METADATA SWEEP  ${v.name}`, v.summary, [{ label: "Page", facts: [["address", full ? R.page : cleanAddress(R.page)]] }, ...(v.worth.length ? [{ label: "Worth a look", hint: String(v.worth.length), rows: v.worth }] : []), ...v.groups, ...(v.missed.length ? [{ label: "Not read", rows: v.missed.map((x) => ({ k: "", v: x })) }] : [])],
        `metadata dump ${MetadataEngine.VERSION}, ${R.when.toISOString().slice(0, 19).replace("T", " ")} UTC, read in ${R.took_ms} ms`);
    };
    return { run, start, stop, flip, offHere, view, report, result: () => result };
  })();
  // ==========================================================================
  // THE LOOK: one column, plus a side that unfolds when something needs width
  // ==========================================================================
  const make = (tag, props = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) { if (k === "on") { for (const [e, f] of Object.entries(v)) { el.addEventListener(e, f); } } else if (k === "class") { el.className = v; } else if (k in el) { el[k] = v; } else { el.setAttribute(k, v); } }
    el.append(...kids.flat().filter((x) => x !== null && x !== undefined && x !== false).map((x) => (x instanceof Node ? x : String(x))));
    return el;
  };
  const icon = (d, size = 10, stroke = false) => {
    const ns = "http://www.w3.org/2000/svg", s = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
    s.setAttribute("width", size); s.setAttribute("height", size); s.setAttribute("viewBox", "0 0 14 14"); s.setAttribute("aria-hidden", "true");
    p.setAttribute("d", d); p.setAttribute("fill", stroke ? "none" : "currentColor");
    if (stroke) { p.setAttribute("stroke", "currentColor"); p.setAttribute("stroke-width", "2"); }
    s.append(p);
    return s;
  };
  const CROSS = "M1 1L13 13M13 1L1 13", RIGHT = "M3 0L12 7L3 14Z", LEFT = "M11 0L2 7L11 14Z";
  // A closed island with its own styles. Pages can't look in, style it or press its buttons.
  const island = (css) => {
    const host = document.createElement("div"), root = host.attachShadow({ mode: "closed" }), sheet = new CSSStyleSheet();
    sheet.replaceSync(css);
    root.adoptedStyleSheets = [sheet];
    root.addEventListener("click", (e) => { if (!e.isTrusted) { e.stopImmediatePropagation(); } }, true);
    return [host, root];
  };
  const attach = (host) => { if (!host.isConnected) { document.documentElement.append(host); } };
  const INK = `*{box-sizing:border-box;margin:0}
button{font:600 13px/1 "Noto Sans",system-ui,sans-serif;color:#eceeed;background:#2c3335;border:0;border-radius:4px;cursor:pointer}
button:hover{background:#3a4346}
button:focus-visible,input:focus-visible,.hex:focus-visible{outline:2px solid #ffbf2e;outline-offset:-2px}
@media print{:host{display:none!important}}`;

  // The amber frame around whatever the panel is talking about.
  const frame = (() => {
    let host = null, box, target = null, tick = 0;
    const follow = () => {
      if (!target || !target.isConnected) { off(); return; }
      const r = target.getBoundingClientRect(), seen = r.width > 0 && r.height > 0;
      box.style.cssText = seen ? `left:${r.left}px;top:${r.top}px;width:${r.width}px;height:${r.height}px` : "display:none";
      tick = requestAnimationFrame(follow);
    };
    const off = () => { cancelAnimationFrame(tick); target = null; if (host) { host.remove(); } };
    const around = (el) => {
      off();
      if (!el || !el.getBoundingClientRect) { return; }
      if (!host) { let root; [host, root] = island(":host{all:initial;position:fixed!important;inset:0!important;z-index:2147483645!important;pointer-events:none!important}div{position:fixed;box-shadow:0 0 0 3px #ffbf2e,0 0 0 5px #121516}@media print{:host{display:none!important}}"); box = make("div"); root.append(box); }
      target = el;
      attach(host);
      follow();
    };
    return { around, off, has: (n) => n === host };
  })();

  // The small tab at the edge of the page. Drag it up or down if it is in the way.
  const badge = (() => {
    let host = null, tab, num, words, latest = null;
    const build = () => {
      let root, from = 0, start = 0, moved = false;
      [host, root] = island(`:host{all:initial;position:fixed!important;right:0!important;z-index:2147483644!important}
${INK}
button{display:flex;align-items:center;height:28px;padding:0 9px;background:#121516;border-radius:4px 0 0 4px;border-left:3px solid #5b666a;opacity:.82;touch-action:none;box-shadow:0 2px 8px rgba(0,0,0,.3)}
button:hover,button:focus-visible{opacity:1;background:#121516}
.note{border-left-color:#ffbf2e}.high{border-left-color:#ff9763}
i{font-style:normal;font-weight:400;line-height:20px;color:#a7b1b3;white-space:nowrap;max-width:0;overflow:hidden}
button:hover i,button:focus-visible i{max-width:60vw;margin-left:8px}`);
      num = make("span"); words = make("i");
      tab = make("button", { on: {
        pointerdown: (e) => { tab.setPointerCapture(e.pointerId); from = e.clientY; start = host.getBoundingClientRect().top; moved = false; },
        pointermove: (e) => { if (!tab.hasPointerCapture(e.pointerId) || (!moved && Math.abs(e.clientY - from) < 5)) { return; } moved = true; place((start + e.clientY - from) / innerHeight); },
        pointerup: () => { if (moved) { remember("badge-at", host.getBoundingClientRect().top / innerHeight); } },
        click: () => { if (!moved) { panel.sweep(); } },
      } }, num, words);
      root.append(tab);
      place(setting("badge-at", 0.72));
    };
    const place = (at) => { host.style.setProperty("top", `${Math.round(Math.max(0, Math.min(0.95, at)) * 100)}%`, "important"); };
    const show = (R) => {
      latest = R || latest;
      if (!latest || panel.isOpen()) { return; }
      if (!host) { build(); }
      const n = latest.high + latest.note, count = (id) => (latest.groups.find((g) => g.id === id) || { total: 0 }).total;
      tab.className = latest.high ? "high" : latest.note ? "note" : "";
      num.textContent = n || "Sweep";
      words.textContent = [["svg", count("svg")], ["packed", count("data")], ["unseen", count("hidden")], ["waiting", latest.waiting], ["links", count("links")]].filter(([, v]) => v).map((x) => x.join(" ")).join(" \u00b7 ") || "nothing to list";
      tab.setAttribute("aria-label", `Sweep: ${n} worth a look. Open the list.`);
      attach(host);
    };
    const hide = () => { if (host) { host.remove(); } };
    return { show, hide, has: (n) => n === host };
  })();

  // ------------------------------------------------------------- the bytes
  const TONES = { exif: ["EXIF", "#9dd09b"], xmp: ["XMP", "#6cc7ee"], text: ["Text", "#ffbf2e"], block: ["Photoshop, C2PA", "#cdb0f0"], tail: ["After the end", "#ff9763"], pixels: ["Picture", "#8f9b9e"], frame: ["Structure", "#b9c2c4"] };
  const toneOf = (x) => (x.kind === "tail" ? "tail" : x.kind === "pixels" ? "pixels" : /exif/i.test(x.what) ? "exif" : /xmp/i.test(x.what) ? "xmp" : /photoshop|credentials|caBX|C2PA/i.test(x.what) ? "block" : /comment|tEXt|zTXt|iTXt|extension block/.test(x.what) ? "text" : "frame");
  const COPY_CAP = 2 * 1024 * 1024;
  // Only the rows you can see exist on the page, which is what keeps a 60 MB file quick. So the browser can't
  // select the rest by itself, and this does its own selecting: by byte, across the whole file.
  const hexView = (bytes, map, per, save) => {
    const ROW = 22, MAX = 200000, digits = Math.max(4, (bytes.length - 1).toString(16).length), rows = Math.ceil(bytes.length / per);
    const parts = map.map((x) => ({ ...x, tone: toneOf(x) })), starts = new Set(parts.map((x) => x.from));
    let base = 0, sel = [0, 0], anchor = 0, drawn = "", dragging = 0, mouse = null;
    const sheet = make("div", { class: "sheet" }), room = make("div", { class: "room" }, sheet), ruler = make("span", { class: "ruler" }, "0".repeat(50));
    const box = make("div", { class: "hex", tabIndex: 0, role: "region", "aria-label": "Bytes of the file. Drag to select, Control C to copy.", on: { scroll: () => draw() } }, ruler, room);
    const partAt = (i) => { let hit = null; for (const p of parts) { if (p.from > i) { break; } if (i < p.to) { hit = p; } } return hit; };
    const line = (r) => {
      const from = r * per, to = Math.min(from + per, bytes.length), hex = make("span"), text = make("span");
      let run = null;
      const flush = () => { if (!run) { return; } const hit = run.hit, style = `color:${hit ? "#121516" : TONES[run.tone][1]}${hit ? `;background:${TONES[run.tone][1]}` : ""}`; hex.append(make("i", { style }, run.h.join(" ")), " "); text.append(make("i", { style }, run.t)); run = null; };
      let p = partAt(from);
      for (let i = from; i < to; i++) {
        if (!p || i >= p.to || starts.has(i)) { p = partAt(i); }
        const tone = p ? p.tone : "frame", hit = i >= sel[0] && i < sel[1], v = bytes[i];
        if (!run || run.tone !== tone || run.hit !== hit) { flush(); run = { tone, hit, h: [], t: "" }; }
        run.h.push(v.toString(16).padStart(2, "0"));
        run.t += v > 31 && v < 127 ? String.fromCharCode(v) : ".";
      }
      flush();
      hex.style.width = `${per * 3}ch`;
      return make("div", { class: "line" }, make("span", { class: "at" }, from.toString(16).padStart(digits, "0")), hex, text);
    };
    const draw = () => {
      const top = Math.max(0, Math.floor(box.scrollTop / ROW) - 3), many = Math.min(Math.ceil((box.clientHeight || 400) / ROW) + 6, Math.min(rows - base, MAX) - top), key = `${base} ${top} ${many} ${sel}`;
      if (key === drawn) { return; }
      drawn = key;
      sheet.style.transform = `translateY(${top * ROW}px)`;
      sheet.replaceChildren(...Array.from({ length: Math.max(0, many) }, (_, i) => line(base + top + i)));
    };
    const go = (at) => {
      sel = at || [0, 0]; anchor = sel[0];
      const row = Math.floor(sel[0] / per);
      // Very long files are shown a few megabytes at a time, around the part you asked for.
      base = rows > MAX ? Math.max(0, Math.min(rows - MAX, row - MAX / 2)) : 0;
      room.style.height = `${Math.min(rows - base, MAX) * ROW}px`;
      box.scrollTop = Math.max(0, row - base - 2) * ROW;
      draw(); tell();
    };

    // ---- selecting
    const pick = (from, to) => { sel = [Math.max(0, Math.min(from, to)), Math.min(bytes.length, Math.max(from, to) + 1)]; draw(); tell(); };
    const under = (e) => {
      const r = box.getBoundingClientRect(), ch = ruler.getBoundingClientRect().width / 50, x = e.clientX - r.left - 18 + box.scrollLeft - digits * ch - 14, y = e.clientY - r.top - 4 + box.scrollTop;
      const row = Math.max(0, Math.min(Math.min(rows - base, MAX) - 1, Math.floor(y / ROW))), textAt = per * 3 * ch + 14, k = x >= textAt - 7 ? Math.floor((x - textAt) / ch) : Math.floor((x + ch / 2) / (3 * ch));
      return Math.min(bytes.length - 1, (base + row) * per + Math.max(0, Math.min(per - 1, k)));
    };
    const drag = () => {
      if (!mouse) { return; }
      const r = box.getBoundingClientRect(), far = mouse.clientY < r.top + 12 ? mouse.clientY - r.top - 12 : mouse.clientY > r.bottom - 12 ? mouse.clientY - r.bottom + 12 : 0;
      // Past the edge it scrolls on by itself, faster the further you pull.
      if (far) { box.scrollTop += Math.sign(far) * Math.min(1200, Math.abs(far) * (Math.abs(far) > 60 ? 6 : 1.5)); pick(anchor, under({ clientX: mouse.clientX, clientY: Math.max(r.top + 5, Math.min(r.bottom - 5, mouse.clientY)) })); }
      dragging = requestAnimationFrame(drag);
    };
    const drop = () => { cancelAnimationFrame(dragging); mouse = null; };
    box.addEventListener("pointerdown", (e) => {
      // A press on the scroll bar is not a press on a byte.
      if (e.button || !bytes.length || e.offsetX > box.clientWidth || e.offsetY > box.clientHeight + box.scrollTop + 22) { return; }
      const r = box.getBoundingClientRect();
      if (e.clientX > r.left + box.clientWidth || e.clientY > r.top + box.clientHeight) { return; }
      e.preventDefault(); box.focus({ preventScroll: true }); box.setPointerCapture(e.pointerId);
      const at = under(e);
      if (!e.shiftKey) { anchor = at; }
      pick(anchor, at);
      mouse = { clientX: e.clientX, clientY: e.clientY }; drag();
    });
    box.addEventListener("pointermove", (e) => { if (mouse) { mouse = { clientX: e.clientX, clientY: e.clientY }; pick(anchor, under(e)); } });
    box.addEventListener("pointerup", drop);
    box.addEventListener("pointercancel", drop);
    // Double-click takes the whole block the byte belongs to.
    box.addEventListener("dblclick", (e) => { const i = under(e), p = partAt(i); if (p) { anchor = p.from; pick(p.from, p.to - 1); } });
    box.addEventListener("keydown", (e) => {
      const key = e.key.toLowerCase(), ctrl = e.ctrlKey || e.metaKey;
      if (ctrl && key === "c") { e.preventDefault(); copy("hex"); } else if (ctrl && key === "a") { e.preventDefault(); anchor = 0; pick(0, bytes.length - 1); }
      else if (e.shiftKey && /^arrow/.test(key) && sel[1]) {
        e.preventDefault();
        const head = anchor === sel[0] ? sel[1] - 1 : sel[0], to = Math.max(0, Math.min(bytes.length - 1, head + { arrowleft: -1, arrowright: 1, arrowup: -per, arrowdown: per }[key]));
        pick(anchor, to);
        const y = (Math.floor(to / per) - base) * ROW;
        if (y < box.scrollTop) { box.scrollTop = y; } else if (y + ROW * 2 > box.scrollTop + box.clientHeight) { box.scrollTop = y + ROW * 2 - box.clientHeight; }
      }
    });

    // ---- copying
    const chosen = () => (sel[1] > sel[0] ? sel : [0, bytes.length]);
    const h2 = (v) => v.toString(16).padStart(2, "0");
    const asHex = ([from, to]) => { const out = []; for (let i = from; i < to; i += 16) { out.push(Array.from(bytes.subarray(i, Math.min(to, i + 16)), h2).join(" ")); } return out.join("\n"); };
    const asText = ([from, to]) => new TextDecoder("utf-8").decode(bytes.subarray(from, to));
    // The same shape xxd writes, so "xxd -r" turns it back into the file.
    const asDump = ([from, to]) => { const out = []; for (let i = from; i < to; i += 16) { const d = bytes.subarray(i, Math.min(to, i + 16)), h = Array.from(d, h2).join("").replace(/.{4}(?=.)/g, "$& "); out.push(`${i.toString(16).padStart(8, "0")}: ${h.padEnd(39)}  ${Array.from(d, (v) => (v > 31 && v < 127 ? String.fromCharCode(v) : ".")).join("")}`); } return out.join("\n"); };
    const info = make("span", { class: "chosen", role: "status" }), buttons = {};
    let quiet = 0;
    const copy = (how) => {
      const at = chosen();
      if (at[1] - at[0] > COPY_CAP) { return; }
      GM_setClipboard({ hex: asHex, text: asText, dump: asDump }[how](at));
      info.textContent = `Copied ${(at[1] - at[0]).toLocaleString("en")} byte${at[1] - at[0] === 1 ? "" : "s"}`;
      clearTimeout(quiet); quiet = setTimeout(tell, 1600);
    };
    const tell = () => {
      clearTimeout(quiet);
      const [from, to] = chosen(), n = to - from, some = sel[1] > sel[0];
      info.textContent = some ? `${n.toLocaleString("en")} byte${n === 1 ? "" : "s"}, ${from.toString(16).padStart(digits, "0")} to ${(to - 1).toString(16).padStart(digits, "0")}` : `Whole file, ${formatSize(n)}`;
      for (const b of Object.values(buttons)) { b.disabled = n > COPY_CAP; b.title = n > COPY_CAP ? `Too much for the clipboard. Select less than ${formatSize(COPY_CAP)}, or save it.` : ""; }
    };
    for (const [how, label] of [["hex", "Copy hex"], ["text", "Copy text"], ["dump", "Copy dump"]]) { buttons[how] = make("button", { on: { click: () => copy(how) } }, label); }
    const legend = make("div", { class: "legend" }, Object.entries(TONES).map(([k, [name, colour]]) => { const p = parts.find((x) => x.tone === k); return p ? make("button", { style: `color:${colour}`, title: `Select it, from byte ${p.from.toString(16).padStart(4, "0")}`, on: { click: () => go([p.from, p.to]) } }, name) : null; }));
    const tools = make("div", { class: "tools" }, info, Object.values(buttons), make("button", { "aria-label": "Save bytes", title: "Save the selected bytes as a file", on: { click: () => { const at = chosen(); save(bytes.slice(at[0], at[1]), at); } } }, "Save"));
    box.style.minWidth = `calc(${digits + per * 4}ch + 78px)`;
    return { el: make("div", { class: "bytes" }, legend, box, tools), go, redraw: () => { drawn = ""; draw(); } };
  };

  const CSS = `
:host{all:initial;position:fixed!important;right:16px!important;bottom:16px!important;z-index:2147483647!important;display:block!important;color-scheme:dark;filter:drop-shadow(0 10px 22px rgba(0,0,0,.36))}
${INK}
.wrap{display:flex;align-items:flex-end;color:#eceeed;font:14px/20px "Noto Sans",system-ui,sans-serif}
.col{position:relative;z-index:1;display:flex;flex-direction:column;width:min(440px,calc(100vw - 24px));max-height:min(786px,calc(100vh - 32px));background:#121516;border-top:3px solid #ffbf2e}
.foot{overflow:hidden;width:0}
.foot>div{display:flex;flex-direction:column;background:#121516;border-top:3px solid #ffbf2e;border-right:1px solid #2c3335}
.solo .col{display:none}.solo .foot>div{border-right:0}
@media (prefers-reduced-motion:no-preference){.side .foot{transition:width .22s cubic-bezier(.2,.8,.2,1)}}
h2{font:800 18px/24px "Noto Sans",system-ui,sans-serif;font-stretch:80%;overflow-wrap:anywhere}
.head{flex:none;display:flex;align-items:flex-start;padding:12px 4px 12px 16px;border-bottom:1px solid #2c3335}
.head div{flex:1;min-width:0}.head p{color:#a7b1b3;overflow-wrap:anywhere}
.plain{display:grid;place-items:center;min-width:40px;height:40px;background:none;padding:0 10px;white-space:nowrap}.plain:hover{background:#2c3335}
.head .plain{margin-top:-8px;padding:0}
.tabs{flex:none;display:flex;flex-wrap:wrap;padding:0 8px;border-bottom:1px solid #2c3335}
.tabs button{padding:9px 10px 8px;background:none;border-radius:0;border-bottom:3px solid transparent;color:#a7b1b3;font-size:14px;white-space:nowrap}
.tabs button:hover{color:#eceeed}.tabs [aria-pressed=true]{color:#eceeed;border-bottom-color:#ffbf2e}
.scroll{flex:1;min-height:0;overflow:auto;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:#5b666a #121516}
.f{display:grid;grid-template-columns:44px minmax(0,1fr);column-gap:10px;width:100%;padding:6px 16px;background:none;border-radius:0;border-bottom:1px solid #2c3335;font:14px/20px "Noto Sans",system-ui,sans-serif;text-align:left}
div.f{cursor:default}button.f:hover,.f.on{background:#2d3538}
.f b,.lv{font:700 11px/20px "Noto Sans Mono",ui-monospace,monospace}
.high b{color:#ff9763}.note b{color:#ffbf2e}.info b{color:#6cc7ee}.ok b{color:#9dd09b}
.f span,.f small{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:3;overflow:hidden;overflow-wrap:anywhere;min-width:0}
.f.on span,.f.on small,.f.all span,.f.all small{-webkit-line-clamp:unset}
.f small{grid-column:2;color:#a7b1b3;font-size:13px}
.f nav{grid-column:2;display:flex;gap:6px;padding:4px 0 2px}.f nav button{padding:6px 9px;font-size:12px}
.sec{display:grid;grid-template-columns:10px max-content minmax(0,1fr);column-gap:9px;align-items:center;width:100%;min-height:32px;padding:0 16px;background:none;border-radius:0;font-size:14px;text-align:left;color:#eceeed}
.sec:hover{background:#1f2527}.sec[aria-expanded=true]{background:#2d3538}
.sec svg{color:#a7b1b3}.sec[aria-expanded=true] svg{color:#ffbf2e}.sec[data-in][aria-expanded=true] svg{transform:rotate(90deg)}
.sec i{font-style:normal;font-weight:400;line-height:20px;color:#a7b1b3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.in{padding:2px 0 10px}.about{padding:6px 16px;color:#a7b1b3;font-size:13px}
dl{display:grid;grid-template-columns:minmax(92px,28%) minmax(0,1fr);gap:6px 12px;padding:4px 16px}
dt{color:#a7b1b3;font-size:13px;overflow-wrap:anywhere}dd{font:500 12.5px/20px "Noto Sans Mono",ui-monospace,monospace;overflow-wrap:anywhere;white-space:pre-wrap}
h3{font:600 13px/20px "Noto Sans",system-ui,sans-serif;padding:8px 16px 2px}
.bar{flex:none;display:flex;flex-direction:column;gap:10px;padding:12px 16px;background:#1a1e20;border-top:1px solid #2c3335}
.bar div{display:flex;flex-wrap:wrap;gap:6px}.bar button,.ask button{min-height:34px;padding:0 12px}
.main,.main:hover{background:#ffbf2e!important;color:#121516}
label{display:flex;align-items:center;gap:7px;min-height:24px;font-size:13px;white-space:nowrap;cursor:pointer;margin-right:12px}
label input{width:16px;height:16px;accent-color:#ffbf2e}
.bar input[type=text]{flex:1 0 100%;min-width:0;height:34px;padding:0 10px;background:#0b0d0d;border:1px solid #5b666a;border-radius:4px;color:#eceeed;font:13px/1.3 "Noto Sans Mono",ui-monospace,monospace}
input::placeholder{color:#a7b1b3;opacity:1}
.panes{flex:1;min-height:0;display:grid;grid-template-columns:minmax(0,1fr) auto}
.panes .scroll{border-right:1px solid #2c3335}
.tall .panes{grid-template-columns:minmax(0,1fr);grid-template-rows:minmax(0,1fr) minmax(0,1fr)}.tall .panes .scroll{border-right:0;border-bottom:1px solid #2c3335}
tr.sub th{padding:8px 8px 2px 18px;font-size:12.5px;line-height:18px;color:#a7b1b3;font-weight:500}td small{display:block;color:#a7b1b3;font-size:13px}
table{width:100%;border-collapse:separate;border-spacing:0}
thead th{position:sticky;top:0;height:32px;padding:0 8px;background:#121516;text-align:left;font-weight:500;font-size:13px;color:#a7b1b3;border-bottom:1px solid #2c3335}
thead th{white-space:nowrap}thead th:first-child{padding-left:18px}th:last-child,td:last-child{text-align:right;padding-right:16px}
td{padding:6px 8px;vertical-align:top;overflow-wrap:anywhere}td:last-child{font:500 13px/20px "Noto Sans Mono",ui-monospace,monospace;color:#a7b1b3;white-space:nowrap}
tbody th{padding:0;vertical-align:top;font-weight:400;width:26%}
tbody th button,tbody th span{display:block;width:100%;padding:6px 8px 6px 18px;background:none;border-radius:0;font-size:14px;line-height:20px;font-weight:600;text-align:left;overflow-wrap:anywhere}
tr.on>*{background:#2d3538}
td .cut{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:4;overflow:hidden}tr.on .cut{-webkit-line-clamp:unset}
.bytes{min-width:0;overflow:hidden;min-height:0;display:flex;flex-direction:column}
.legend{flex:none;display:flex;flex-wrap:wrap;align-items:center;gap:2px;min-height:32px;padding:0 10px;border-bottom:1px solid #2c3335}
.legend button{padding:4px 6px;background:none;font-size:13px}.legend button:hover{background:#2c3335}
.hex{flex:1;min-height:0;overflow:auto;padding:4px 18px;font:500 13px/22px "Noto Sans Mono",ui-monospace,monospace;white-space:pre;scrollbar-width:thin;scrollbar-color:#5b666a #121516}
.hex{cursor:text;user-select:none;-webkit-user-select:none;touch-action:pan-y}.ruler{position:absolute;visibility:hidden;pointer-events:none}
.tools{flex:none;width:0;min-width:100%;display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:7px 10px 9px 18px;border-top:1px solid #2c3335}
.tools button{min-height:30px;padding:0 10px;font-size:12.5px}.tools button:disabled{opacity:.45;cursor:default}.chosen{flex:1 0 100%;font:500 12.5px/18px "Noto Sans Mono",ui-monospace,monospace;color:#a7b1b3}
.room{position:relative}.sheet{position:absolute;top:0;left:0}.line{display:flex;gap:14px;height:22px}.at{color:#8f9b9e}.hex i{font-style:normal}
.say{padding:14px 16px;overflow-wrap:anywhere}.bad{color:#ffb49a}.ask{padding:4px 16px 16px;display:flex;flex-wrap:wrap;gap:8px}
.over{outline:2px dashed #ffbf2e;outline-offset:-8px}.hide{display:none!important}`;

  const panel = (() => {
    const AUTO = "unfold-by-itself";
    let host = null, wrap, col, foot, footIn, title, sub, views, body, bar, urlBox, picker;
    let auto = setting(AUTO, true), full = false, view = "dump", tab = null, picked = null, hex = null, sections = [], redo = null;
    const isOpen = () => !!host && host.isConnected;
    const saveAs = (bytes, name, type) => {
      const a = document.createElement("a"), link = URL.createObjectURL(new Blob([bytes], { type }));
      a.href = link;
      a.download = name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(link), 20000);
    };
    // Keep the file's own name and ending. Only characters that lie or break a path are replaced.
    const safeName = (n, fallback) => (n || fallback).replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\0-\x1f/\\:*?"<>|]/g, "_").replace(/^\.+/, "_").slice(-150);
    const button = (text, act, cls = "") => make("button", { class: cls, on: { click: act } }, text);
    const copyButton = (text, get) => { const b = button(text, () => { GM_setClipboard(get()); b.textContent = "Copied"; setTimeout(() => { b.textContent = text; }, 1500); }); return b; };
    const check = (text, on, act) => make("label", {}, make("input", { type: "checkbox", checked: on, on: { change: (e) => act(e.target.checked) } }), text);
    const pairs = (list) => make("dl", {}, list.flatMap(([k, v]) => [make("dt", {}, k), make("dd", {}, v)]));
    const factsOf = (s) => [s.facts.length ? pairs(s.facts) : null, ...s.groups.flatMap((g) => [make("h3", {}, g.label), pairs(g.facts)])].filter(Boolean);
    // The same sections the text report is written from. See layout() in the engine.
    const wide = (s) => s.rows.length > 0 && !!s.head;
    const insides = ({ record: r, bytes, name }) => { const stem = safeName(name, "file"); return make("div", { class: "ask" }, r.extractable.map((x) => button(`Save ${x.name}, ${formatSize(x.bytes)}`, async () => saveAs(x.hidden ? await MetadataEngine.pullHidden(bytes, x) : bytes.slice(x.from, x.to), `${stem}.${x.name.replace(/[^\w]+/g, "-").toLowerCase()}.${x.ext}`, "application/octet-stream")))); };
    const inColumn = (s) => [...factsOf(s), s.id === "inside" ? insides(current) : null, s.id === "not" ? s.rows.map((x) => make("p", { class: "about" }, x.v)) : s.rows.length ? pairs(s.rows.map((x) => [x.k, x.detail ? `${x.v}\n${x.detail}` : x.v])) : null].flat().filter(Boolean);

    // ---- folding
    const room = () => { const side = innerWidth - 32 - Math.min(440, innerWidth - 24), solo = side < 560, w = solo ? innerWidth - 24 : side; return { solo, w: Math.min(900, w), tall: Math.min(900, w) < 780 }; };
    const fit = () => {
      const { solo, w, tall } = room();
      wrap.className = `wrap ${tab ? (solo ? "solo" : "side") : "side"}`;
      foot.style.width = tab ? `${w}px` : "0px";
      footIn.style.width = `${w}px`;
      footIn.style.height = `${Math.min(innerHeight - 32, tall ? 660 : 450)}px`;
      footIn.className = tall ? "tall" : "";
    };
    const fold = () => { tab = null; picked = null; hex = null; if (footIn) { fit(); } marks(); };
    const marks = () => {
      for (const b of body.querySelectorAll("[data-sec]")) { if (!("in" in b.dataset)) { b.setAttribute("aria-expanded", String(tab === b.dataset.sec)); } }
      for (const b of body.querySelectorAll("[data-find]")) { b.classList.toggle("on", !!tab && picked === +b.dataset.find); }
    };
    const unfold = (id, finding = null) => {
      const c = current, s = sections.find((x) => x.id === id);
      if (!c || !s) { return; }
      tab = id; picked = null; hex = null;
      fit();
      const tabs = make("div", { class: "tabs" }, sections.map((x) => make("button", { "aria-pressed": String(x.id === id), title: x.hint, on: { click: () => unfold(x.id) } }, x.label)));
      const head = make("div", { class: "head" }, make("div", {}, title.cloneNode(true)), button("Save file", () => bar.querySelector(".main").dispatchEvent(new Event("save")), "plain"),
        make("button", { class: "plain", "aria-label": "Fold this side away", title: "Fold away (Esc)", on: { click: fold } }, wrap.classList.contains("solo") ? "Back" : icon(CROSS, 12, true)));
      if (!wide(s)) { footIn.replaceChildren(head, tabs, make("div", { class: "scroll" }, make("div", { class: "in" }, inColumn(s)))); marks(); return; }
      const tall = footIn.classList.contains("tall"), stem = safeName(c.name, "file");
      hex = hexView(c.bytes, c.record.map, tall && footIn.offsetWidth > 560 ? 16 : 8, (part, at) => saveAs(part, `${stem}.bytes-${at[0].toString(16)}-${(at[1] - 1).toString(16)}.bin`, "application/octet-stream"));
      const choose = (x, tr) => { for (const o of tr.parentNode.children) { o.classList.toggle("on", o === tr); } picked = x.index ?? null; hex.go(x.at); marks(); };
      let first = null, sub = null;
      const lines = s.rows.flatMap((x) => {
        const tone = x.at && (c.record.map.filter((m) => x.at[0] >= m.from && x.at[0] < m.to).pop()), colour = tone && /exif|xmp|text|block|tail/.test(toneOf(tone)) ? TONES[toneOf(tone)][1] : "#eceeed";
        const tr = make("tr", {}, make("th", { scope: "row" }, x.at ? make("button", { style: `color:${colour}`, on: { click: () => choose(x, tr) } }, x.k) : make("span", {}, x.k)), make("td", {}, make("div", { class: "cut" }, x.v), x.detail ? make("small", { class: "cut" }, x.detail) : null), make("td", {}, x.at ? x.at[0].toString(16).padStart(4, "0") : ""));
        if (x.at && (finding !== null ? x.index === finding : !first)) { first = [x, tr]; }
        if (!x.sub || x.sub === sub) { return tr; }
        sub = x.sub;
        return [make("tr", { class: "sub" }, make("th", { colSpan: 3 }, sub)), tr];
      });
      const table = make("div", { class: "scroll" }, make("table", {}, make("thead", {}, make("tr", {}, [...s.head, "At byte"].map((h) => make("th", { scope: "col" }, h)))), make("tbody", {}, lines)), factsOf(s));
      footIn.replaceChildren(head, tabs, make("div", { class: "panes" }, table, hex.el));
      const view2 = hex;
      requestAnimationFrame(() => { if (hex !== view2) { return; } if (first) { choose(...first); first[1].scrollIntoView({ block: "nearest" }); } else { hex.go(null); } });
      marks();
    };
    // A section that points at bytes unfolds the side. One that fits in the column folds it again.
    const press = (s, b) => {
      if (wide(s) && (auto || tab)) { if (tab === s.id) { fold(); } else { unfold(s.id); } return; }
      if (auto && tab) { fold(); }
      const open = b.getAttribute("aria-expanded") !== "true";
      b.setAttribute("aria-expanded", String(open));
      if (open) { b.after(make("div", { class: "in" }, inColumn(s))); } else { b.nextElementSibling.remove(); }
    };

    // ---- building
    const build = () => {
      let root;
      [host, root] = island(CSS);
      title = make("h2"); sub = make("p");
      const go = () => { const u = urlBox.value.trim(); if (u) { dump({ url: /^[a-z][a-z0-9+.-]*:(?!\d)/i.test(u) ? u : `https://${u}`, what: "pasted address", from_link: true }); } };
      urlBox = make("input", { type: "text", placeholder: "Paste an address, or drop a file here", spellcheck: false, "aria-label": "Address of a file", on: { keydown: (e) => { if (e.key === "Enter") { go(); } } } });
      picker = make("input", { type: "file", class: "hide", on: { change: () => { if (picker.files[0]) { dump({ file: picker.files[0], what: "file" }); } picker.value = ""; } } });
      views = make("div", { class: "tabs" });
      body = make("div", { class: "scroll" });
      bar = make("div");
      footIn = make("div"); foot = make("div", { class: "foot" }, footIn);
      col = make("section", { class: "col", role: "dialog", "aria-label": "metadata dump" },
        make("div", { class: "head" }, make("div", {}, title, sub), make("button", { class: "plain", title: "Close (Esc)", "aria-label": "Close", on: { click: close } }, icon(CROSS, 13, true))), views, body,
        make("div", { class: "bar" }, bar, make("div", {}, urlBox, button("Dump", go), button("Open a file", () => picker.click()), picker)));
      wrap = make("div", { class: "wrap side" }, foot, col);
      root.append(wrap);
      // Typing here must not set off the page's keyboard shortcuts.
      for (const t of ["keydown", "keyup", "keypress"]) { host.addEventListener(t, (e) => e.stopPropagation()); }
      const over = (e) => { e.preventDefault(); e.stopPropagation(); col.classList.add("over"); };
      host.addEventListener("dragenter", over);
      host.addEventListener("dragover", over);
      host.addEventListener("dragleave", () => col.classList.remove("over"));
      host.addEventListener("drop", (e) => {
        e.preventDefault(); e.stopPropagation(); col.classList.remove("over");
        if (!e.isTrusted) { return; }
        const f = e.dataTransfer.files[0], u = e.dataTransfer.getData("text/uri-list").split("\n").find((x) => /^https?:/.test(x));
        if (f) { dump({ file: f, what: "file" }); } else if (u) { dump({ url: u.trim(), what: "dropped address", from_link: true }); }
      });
      window.addEventListener("resize", () => { if (isOpen()) { if (tab) { unfold(tab, picked); } else { fit(); } } });
      window.addEventListener("keydown", (e) => { if (e.key === "Escape" && e.isTrusted && isOpen()) { e.stopPropagation(); if (tab) { fold(); } else { close(); } } }, true);
    };
    const open = () => { if (!host) { build(); } attach(host); badge.hide(); };
    const close = () => { if (host) { host.remove(); } ticket++; stopRunning(); frame.off(); fold(); if (TOP && !sweep.offHere()) { badge.show(); } };
    const paint = (next, name, line, content, controls) => {
      open();
      view = next;
      fold();
      title.textContent = showHidden(name, 160); sub.textContent = line;
      views.replaceChildren(...(TOP ? [["dump", "Dump", () => (current ? show(current) : welcome())], ["sweep", "Sweep", () => showSweep()]] : []).map(([id, label, act]) => make("button", { "aria-pressed": String(view === id), on: { click: act } }, label)));
      views.classList.toggle("hide", !TOP);
      body.replaceChildren(...content);
      body.scrollTop = 0;
      bar.replaceChildren(...(controls || []));
      bar.classList.toggle("hide", !controls);
    };

    // ---- the dump
    const show = (c) => {
      if (c !== redo) { full = false; redo = c; }
      const { record: r, bytes, target } = c, name = safeName(c.name, `file.${r.type.detected === "unknown" ? "bin" : r.type.detected}`), shared = forSharing(r, full), report = () => MetadataEngine.renderText(shared, bytes);
      sections = MetadataEngine.layout(shared, bytes);
      const finds = sections[0].rows.map((f, i) => make(f.at ? "button" : "div", { class: `f ${f.level}`, ...(f.at ? { "data-find": i, title: "Show the bytes", on: { click: () => { if (tab === "findings" && picked === i) { fold(); } else if (auto || tab) { unfold("findings", i); } } } } : {}) }, make("b", {}, f.level.toUpperCase()), make("span", {}, f.title), f.detail ? make("small", {}, f.detail) : null));
      const folds = sections.slice(1).map((s) => { const side = wide(s) && auto, b = make("button", { class: "sec", "data-sec": s.id, "aria-expanded": "false", ...(side ? {} : { "data-in": "" }), on: { click: () => press(s, b) } }, icon(side ? LEFT : RIGHT), make("span", {}, s.label), make("i", {}, s.hint)); return b; });
      const save = button(r.input.partial ? "Save this part" : "Save file", () => save.dispatchEvent(new Event("save")), "main");
      save.addEventListener("save", () => saveAs(bytes, r.input.partial ? `${name}.part` : name, "application/octet-stream"));
      paint("dump", c.name || r.type.label, r.summary.join(" "), [...finds, ...folds], [save,
        button("Save report", () => saveAs(report(), `${name}.metadata.txt`, "text/plain")), button("Save JSON", () => saveAs(JSON.stringify(shared, null, 2), `${name}.metadata.json`, "application/json")), copyButton("Copy report", report),
        r.input.partial && target.url && r.input.total_bytes <= CAP ? button(`Fetch all ${formatSize(r.input.total_bytes)}`, () => dump(target, true)) : null,
        make("div", {}, r.request && r.request.asked_for ? check("Full addresses", full, (on) => { full = on; show(c); }) : null, check("Unfold by itself", auto, (on) => { auto = on; remember(AUTO, on); show(c); }))].filter(Boolean));
    };
    const status = (t) => paint("dump", "metadata dump", "", [make("p", { class: "say", role: "status" }, showHidden(t, 400)), make("div", { class: "ask" }, button("Stop", close))]);
    const fail = (t, target) => paint("dump", "That didn't work", target.url ? cleanAddress(target.url).slice(0, 300) : "", [make("p", { class: "say bad", role: "alert" }, showHidden(t, 700)),
      canStepRedirects && !target.follow && /^https?:/i.test(target.url || "") ? make("div", { class: "ask" }, button("Try again without checking redirects", () => dump({ ...target, follow: true }))) : make("span")]);
    const hold = (h, target, whole) => paint("dump", h.title, cleanAddress(target.url || "").slice(0, 300), [make("p", { class: "say", role: "alert" }, showHidden(h.detail, 700)), make("div", { class: "ask" }, button("Leave it", close, "main"), button(h.button, () => dump({ ...target, ...h.change }, whole)))]);
    const welcome = () => { if (current) { show(current); } else { paint("dump", "metadata dump", "Alt+click a picture, link, video or canvas. Alt+Shift+click takes the link behind a picture.", []); } urlBox.focus(); };

    // ---- the sweep
    const line = (x) => make("div", { class: `f all ${x.level}` }, make("b", {}, x.level.toUpperCase()), make("span", {}, x.title), x.detail ? make("small", {}, x.detail) : null,
      x.url || x.svg || x.el ? make("nav", {}, x.svg ? button("Dump", () => dump({ svg: x.svg, el: x.el, what: "inline SVG" })) : x.url ? button("Dump", () => dump({ url: x.url, el: x.el, family: x.family, from_link: x.from_link, what: "found by Sweep" })) : null,
        x.el && x.el.isConnected && x.el.getClientRects().length ? button("Show me", () => { x.el.scrollIntoView({ block: "center" }); frame.around(x.el); }) : null) : null);
    const drawSweep = (R) => {
      const v = sweep.view(R, full);
      const groups = v.groups.map((g) => {
        const b = make("button", { class: "sec", "data-in": "", "aria-expanded": "false", on: { click: () => { const on = b.getAttribute("aria-expanded") !== "true"; b.setAttribute("aria-expanded", String(on)); if (on) { b.after(make("div", { class: "in" }, make("p", { class: "about" }, g.about), g.rows.map(line), g.more ? make("p", { class: "about" }, g.more) : null)); } else { b.nextElementSibling.remove(); } } } }, icon(RIGHT), make("span", {}, g.label), make("i", {}, g.hint));
        return b;
      });
      paint("sweep", v.name, v.summary, [...v.worth.slice(0, 40).map(line), ...groups, ...v.missed.map((x) => make("p", { class: "about" }, x))],
        [button("Look again", () => showSweep(true), "main"), copyButton("Copy report", () => sweep.report(full)), button(sweep.offHere() ? "Turn on for this site" : "Turn off for this site", () => { sweep.flip(); drawSweep(R); }), make("div", {}, check("Full addresses", full, (on) => { full = on; drawSweep(R); }))]);
    };
    const showSweep = async (again = false) => {
      let R = sweep.result();
      if (!R || again) { paint("sweep", location.hostname || "This page", "Looking", []); R = await sweep.run(); if (view !== "sweep" || !isOpen()) { return; } }
      if (R) { drawSweep(R); }
    };
    return { status, show, fail, hold, welcome, sweep: () => showSweep(), isOpen, has: (n) => !!host && n === host };
  })();


  // ==========================================================================
  // EVIL MAIL — mail and archive leak scanner (extension, schema 3)
  // ==========================================================================

  // ==========================================================================
  // EVIL MAIL MODULE — shared.js (EvilShared)
  // ==========================================================================
// ==========================================================================
// EVIL MAIL — shared ground
// Limits, bytes, text, hashes and the small words every other module needs.
// Nothing here knows what an email is, and nothing here touches the page.
// ==========================================================================
const EvilShared = (() => {
  "use strict";

  // The same spirit as the engine's LIMITS: every loop has a ceiling, and the
  // report says when a ceiling was hit instead of quietly pretending it wasn't.
  const LIMITS = Object.freeze({
    bytes: 32 * 1024 * 1024,      // most bytes any archive reader will take
    parts: 600,                    // MIME parts, nested messages included
    depth: 10,                     // multipart and message/rfc822 nesting
    urls: 12000,                   // URL candidates kept per archive
    params: 60000,                 // query parameters inspected per archive
    findings: 6000,                // findings kept per archive
    decodeRounds: 3,               // percent/entity decoding passes
    recurseDepth: 3,               // URLs inside URLs inside URLs
    headerValue: 64 * 1024,        // one header value, after unfolding
    partText: 8 * 1024 * 1024,     // one text part handed to the extractors
    attachment: 16 * 1024 * 1024,  // one attachment scanned in memory
    zipRatio: 100,                 // unpacked / packed ceiling
    zipTotal: 64 * 1024 * 1024,    // all unpacked bytes from one archive
    timeMs: 20000,                 // soft budget; the report records overruns
    yieldEvery: 25,                // parts between turns
  });

  const SEVERITY = Object.freeze({
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
    ok: 5,
  });

  const RANK = (severity) => (severity in SEVERITY ? SEVERITY[severity] : 9);
  const worse = (a, b) => (RANK(a) <= RANK(b) ? a : b);

  // ---------------------------------------------------------------- bytes
  const isBytes = (v) => v instanceof Uint8Array;
  const asBytes = (v) => (v instanceof Uint8Array ? v : v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(0));

  const concat = (list) => {
    let n = 0;
    for (const b of list) { n += b.length; }
    const out = new Uint8Array(n);
    let at = 0;
    for (const b of list) { out.set(b, at); at += b.length; }
    return out;
  };

  const slice = (b, from, to) => b.subarray(Math.max(0, from), Math.min(b.length, to));

  // A plain byte search. It is used for signatures and boundaries, not for
  // text, and it never allocates the haystack again.
  const indexOfBytes = (hay, needle, from = 0) => {
    if (!needle.length || needle.length > hay.length) { return -1; }
    const first = needle[0], last = hay.length - needle.length;
    outer: for (let i = Math.max(0, from); i <= last; i++) {
      if (hay[i] !== first) { continue; }
      for (let j = 1; j < needle.length; j++) { if (hay[i + j] !== needle[j]) { continue outer; } }
      return i;
    }
    return -1;
  };

  const startsWithBytes = (b, sig, at = 0) => {
    if (at < 0 || at + sig.length > b.length) { return false; }
    for (let i = 0; i < sig.length; i++) { if (b[at + i] !== sig.charCodeAt(i)) { return false; } }
    return true;
  };

  const hex = (b, max = b.length) => {
    let s = "";
    for (let i = 0; i < Math.min(b.length, max); i++) { s += b[i].toString(16).padStart(2, "0"); }
    return s;
  };

  const fromHex = (s) => {
    const clean = String(s).replace(/[^0-9a-f]/gi, "");
    const out = new Uint8Array(Math.floor(clean.length / 2));
    for (let i = 0; i < out.length; i++) { out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16); }
    return out;
  };

  // ---------------------------------------------------------------- text
  // TextDecoder is forgiving by default. We want that: a broken byte in a
  // subject line must not hide the token in the next header.
  const decode = (bytes, charset = "utf-8") => {
    const b = asBytes(bytes);
    if (!b.length) { return ""; }
    if (b[0] === 0xff && b[1] === 0xfe) { charset = "utf-16le"; }
    else if (b[0] === 0xfe && b[1] === 0xff) { charset = "utf-16be"; }
    try { return new TextDecoder(charset || "utf-8", { fatal: false }).decode(b); }
    catch { try { return new TextDecoder("utf-8", { fatal: false }).decode(b); } catch { return latin1(b); } }
  };

  // One character per byte. The fallback of last resort, and the right reader
  // for headers before RFC 2047 has had its say.
  const latin1 = (bytes) => {
    const b = asBytes(bytes);
    let s = "";
    const step = 0x8000;
    for (let i = 0; i < b.length; i += step) { s += String.fromCharCode(...b.subarray(i, Math.min(b.length, i + step))); }
    return s;
  };

  const utf8 = (s) => new TextEncoder().encode(String(s));

  const stripBom = (s) => (s.charCodeAt(0) === 0xfeff ? s.slice(1) : s);

  // Anything shown in a report goes through here. Controls become spaces,
  // runs of whitespace collapse, and the cap is measured in characters, not
  // bytes, so a multi-byte emoji cannot blow the row up.
  const visible = (value, max = 4000) => {
    let s = value === null || value === undefined ? "" : String(value);
    s = stripBom(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, " ")
      .replace(/\s+/g, " ").trim();
    return s.length > max ? `${s.slice(0, Math.max(0, max - 1))}…` : s;
  };

  const oneLine = (value, max = 4000) => visible(value, max).replace(/[\r\n]+/g, " ");

  // Header names are ASCII by definition. Lowercasing with a locale would be
  // a mistake in Turkish, so this is deliberately simple.
  const lower = (s) => String(s || "").replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

  const trim = (s) => String(s || "").replace(/^[\s\u0000]+|[\s\u0000]+$/g, "");

  const ellipsis = (s, n) => {
    const t = String(s || "");
    return t.length <= n ? t : `${t.slice(0, Math.max(0, n - 1))}…`;
  };

  const collapse = (s) => String(s || "").replace(/[ \t\r\n]+/g, " ").trim();

  // ---------------------------------------------------------------- numbers
  const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
  const pct = (n) => `${Math.round(clamp(n, 0, 1) * 100)}%`;
  const bytesLabel = (n) => {
    if (!Number.isFinite(n) || n < 0) { return "?"; }
    if (n < 1024) { return `${n} bytes`; }
    if (n < 1024 * 1024) { return `${(n / 1024).toFixed(1)} KB`; }
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  };

  // ---------------------------------------------------------------- hashes
  // FNV-1a is tiny and synchronous. It is not a security hash; it exists so a
  // report can say "the same token appeared in three messages" without keeping
  // the token. The async version upgrades to SHA-256 when the page allows it.
  const fnv1a = (s) => {
    let h = 0x811c9dc5;
    const t = String(s);
    for (let i = 0; i < t.length; i++) {
      h ^= t.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return (h >>> 0).toString(16).padStart(8, "0");
  };

  const hashSync = (s) => `fnv1a:${fnv1a(s)}`;

  const hashAsync = async (s) => {
    try {
      const subtle = globalThis.crypto && globalThis.crypto.subtle;
      if (subtle && globalThis.TextEncoder) {
        const d = await subtle.digest("SHA-256", utf8(s));
        return `sha256:${hex(new Uint8Array(d))}`;
      }
    } catch { /* an http page, an old manager, or a page that took crypto away */ }
    return hashSync(s);
  };

  // ---------------------------------------------------------------- entropy
  // Shannon, in bits per character. The caller decides what counts as opaque.
  const entropy = (s) => {
    const t = String(s);
    if (!t.length) { return 0; }
    const counts = new Map();
    for (let i = 0; i < t.length; i++) { const c = t[i]; counts.set(c, (counts.get(c) || 0) + 1); }
    let h = 0;
    for (const n of counts.values()) { const p = n / t.length; h -= p * Math.log2(p); }
    return h;
  };

  const BASE64URL = /^[A-Za-z0-9_-]+={0,2}$/;
  const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
  const HEX = /^[0-9a-f]+$/i;

  const opaqueShape = (value) => {
    const v = String(value || "");
    if (v.length < 20 || v.length > 4096) { return null; }
    const shape = BASE64URL.test(v) ? "base64url" : BASE64.test(v) ? "base64" : HEX.test(v) && v.length % 2 === 0 ? "hex" : null;
    if (!shape) { return null; }
    const h = entropy(v);
    if (h < 3.5) { return null; }
    return { shape, entropy: h };
  };

  // ---------------------------------------------------------------- base64
  // Tolerant on purpose: mail transfer encodings wrap lines, omit padding and
  // occasionally use the URL-safe alphabet in the wrong place.
  const b64ToBytes = (s) => {
    let t = String(s || "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (!t) { return new Uint8Array(0); }
    t = t.replace(/[^A-Za-z0-9+/=]/g, "");
    while (t.length % 4) { t += "="; }
    try {
      const bin = atob(t);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
      return out;
    } catch { return new Uint8Array(0); }
  };

  const b64ToText = (s, charset = "utf-8") => decode(b64ToBytes(s), charset);

  const b64urlToText = (s, charset = "utf-8") => {
    const t = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
    return b64ToText(t, charset);
  };

  // A JWT is three base64url pieces. We never verify it; we only read what the
  // sender put in it, because that is what leaked into the archive.
  const jwtParts = (s) => {
    const m = /^([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{0,})$/.exec(String(s || "").trim());
    if (!m) { return null; }
    const header = tryJson(b64urlToText(m[1]));
    const payload = tryJson(b64urlToText(m[2]));
    if (!header && !payload) { return null; }
    return { raw: m[0], header, payload, signature: m[3] };
  };

  // ---------------------------------------------------------------- json
  const tryJson = (s) => {
    const t = trim(s);
    if (!t || (t[0] !== "{" && t[0] !== "[")) { return null; }
    try { return JSON.parse(t); } catch { return null; }
  };

  // ---------------------------------------------------------------- urls
  // The URL constructor is the authority. These helpers only keep the callers
  // from having to write the same try/catch six times.
  const urlOf = (value, base) => {
    try { return base ? new URL(String(value), base) : new URL(String(value)); }
    catch { return null; }
  };

  const hostOf = (value, base) => {
    const u = urlOf(value, base);
    return u ? lower(u.hostname).replace(/\.$/, "") : "";
  };

  const canonicalUrl = (value, base) => {
    const u = urlOf(value, base);
    if (!u) { return ""; }
    u.hash = "";
    if ((u.protocol === "http:" && u.port === "80") || (u.protocol === "https:" && u.port === "443")) { u.port = ""; }
    u.hostname = lower(u.hostname).replace(/\.$/, "");
    return u.href;
  };

  const isHttp = (value) => /^https?:/i.test(String(value || "").trim());

  const safeHost = (value) => {
    const h = hostOf(value);
    return h || "?";
  };

  // A host is "own network" when it is a bare address or one of the usual
  // private ranges. The base script has a richer check; this one is only used
  // for report wording and never for fetching.
  const privateHost = (host) => {
    const h = lower(host).replace(/^\[|\]$/g, "");
    if (!h) { return false; }
    if (h === "localhost" || h.endsWith(".localhost") || h === "::1") { return true; }
    if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) { return true; }
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) { return true; }
    if (/^169\.254\./.test(h) || /^fe80:/i.test(h) || /^fc/i.test(h) || /^fd/i.test(h)) { return true; }
    return false;
  };

  // ---------------------------------------------------------------- masking
  // Keeps the first and last two characters and the length. That is enough to
  // recognise a value you already have, and not enough to use it.
  const mask = (value, keep = 2) => {
    const s = String(value === null || value === undefined ? "" : value);
    if (!s.length) { return ""; }
    if (s.length <= keep * 2 + 2) { return "•".repeat(Math.min(12, s.length)); }
    return `${s.slice(0, keep)}${"•".repeat(Math.min(16, s.length - keep * 2))}${s.slice(-keep)} (${s.length})`;
  };

  const maskEmail = (value) => {
    const s = String(value || "");
    const at = s.indexOf("@");
    if (at < 1) { return mask(s); }
    return `${s[0]}•••${s.slice(at)}`;
  };

  // ---------------------------------------------------------------- lists
  const uniqBy = (list, key) => {
    const seen = new Set(), out = [];
    for (const x of list) {
      const k = key(x);
      if (seen.has(k)) { continue; }
      seen.add(k);
      out.push(x);
    }
    return out;
  };

  const countBy = (list, key) => {
    const out = new Map();
    for (const x of list) { const k = key(x); out.set(k, (out.get(k) || 0) + 1); }
    return out;
  };

  const sortFindings = (list) => list.slice().sort((a, b) => RANK(a.severity) - RANK(b.severity) || String(a.category).localeCompare(String(b.category)) || String(a.param || "").localeCompare(String(b.param || "")));

  const findingKey = (f) => [f.rule, f.category, f.param, f.valueHash, f.host, f.source && f.source.part, f.source && f.source.header].join("\u0001");

  const dedupeFindings = (list) => {
    const seen = new Set(), out = [];
    for (const f of list) {
      const k = findingKey(f);
      if (seen.has(k)) { continue; }
      seen.add(k);
      out.push(f);
    }
    return out;
  };

  // ---------------------------------------------------------------- time
  const now = () => (globalThis.performance && performance.now ? performance.now() : Date.now());

  const sleep = (ms = 0) => new Promise((ok) => setTimeout(ok, ms));

  // Hands the page a turn. The parser calls this every N parts, so a 600-part
  // message does not freeze the tab that is only trying to show it.
  const breathe = async () => {
    await new Promise((ok) => {
      if (globalThis.requestIdleCallback) { requestIdleCallback(() => ok(), { timeout: 50 }); }
      else { setTimeout(ok, 0); }
    });
  };

  const budget = (ms = LIMITS.timeMs) => {
    const began = now();
    return { began, left: () => ms - (now() - began), over: () => now() - began > ms };
  };

  // ---------------------------------------------------------------- text bits
  const lines = (s) => String(s || "").split(/\r\n|\r|\n/);

  const words = (s) => String(s || "").split(/\s+/).filter(Boolean);

  const truncateMiddle = (s, max = 160) => {
    const t = String(s || "");
    if (t.length <= max) { return t; }
    const half = Math.floor((max - 3) / 2);
    return `${t.slice(0, half)}...${t.slice(-half)}`;
  };

  const escapeRegExp = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  const titleCase = (s) => String(s || "").replace(/(^|[\s_-])([a-z])/g, (m, a, b) => a + b.toUpperCase());

  // ---------------------------------------------------------------- export
  return Object.freeze({
    LIMITS, SEVERITY, RANK, worse,
    isBytes, asBytes, concat, slice, indexOfBytes, startsWithBytes, hex, fromHex,
    decode, latin1, utf8, stripBom, visible, oneLine, lower, trim, ellipsis, collapse,
    clamp, pct, bytesLabel,
    fnv1a, hashSync, hashAsync, entropy, opaqueShape,
    b64ToBytes, b64ToText, b64urlToText, jwtParts, tryJson,
    urlOf, hostOf, canonicalUrl, isHttp, safeHost, privateHost,
    mask, maskEmail,
    uniqBy, countBy, sortFindings, findingKey, dedupeFindings,
    now, sleep, breathe, budget,
    lines, words, truncateMiddle, escapeRegExp, titleCase,
  });
})();

  // ------------------------------------------------------------- listening
  // isTrusted: only real clicks count. A page can fake an Alt+click, and must not get to choose what is fetched.
  window.addEventListener("click", (e) => {
    if (!e.isTrusted || !e.altKey || e.button !== 0 || e.ctrlKey || e.metaKey || panel.has(e.target) || badge.has(e.target)) { return; }
    const target = resolve(e);
    if (!target) { return; }
    e.preventDefault();
    e.stopImmediatePropagation();
    dump(target);
  }, true);
  if (TOP) {
    GM_registerMenuCommand("Open metadata dump", () => panel.welcome());
    GM_registerMenuCommand("Sweep this page", () => panel.sweep());
    GM_registerMenuCommand("Sweep: turn the tab on or off for this site", () => sweep.flip());
    if (!sweep.offHere()) { sweep.start(); }
  }
})();
