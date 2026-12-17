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
