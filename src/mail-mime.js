// ==========================================================================
// EVIL MAIL — MIME, MHTML, HTTP and HAR at the byte level
// No DOM, no network, no eval. Everything here treats the archive as hostile:
// headers can be folded, bodies can lie about their encoding, and the only
// thing we trust is the bytes we actually read.
// ==========================================================================
const EvilMime = (() => {
  "use strict";

  const S = EvilShared;
  const LIMITS = S.LIMITS;

  // A header block larger than this is not a header block, it is a payload
  // wearing a header's clothes. We parse the first slice and say so.
  const MAX_HEADER_BLOCK = 2 * 1024 * 1024;
  const MAX_HEADER_COUNT = 8000;
  const MAX_WARNINGS = 240;
  const MAX_PARAMS = 128;
  const MAX_PARTIAL_GROUP = 4096;
  const MAX_BOUNDARY = 256;
  const MAX_EPILOGUE_TEXT = 16 * 1024;
  const MAX_HAR_ENTRIES = 2000;
  const MAX_HTTP_MESSAGES = 16;

  const SP = 0x20, HT = 0x09, CR = 0x0d, LF = 0x0a;
  const isWsp = (c) => c === SP || c === HT;
  const isEol = (c) => c === CR || c === LF;

  // ---------------------------------------------------------------- warnings
  // Every malformed thing becomes a sentence, and the sentences have a ceiling
  // so a file made of 30,000 broken lines cannot blow up the report.
  const warningSink = (sink) => {
    const list = [];
    let dropped = 0;
    const add = (msg) => {
      const text = S.oneLine(msg, 400);
      if (!text) { return; }
      if (list.length >= MAX_WARNINGS) { dropped++; return; }
      if (list.length && list[list.length - 1] === text) { return; }
      list.push(text);
    };
    const done = () => {
      if (dropped) {
        list.push(`${dropped} further warning${dropped === 1 ? "" : "s"} not shown`);
        dropped = 0;
      }
      return list;
    };
    return { add, list, done, get dropped() { return dropped; } };
  };

  // ---------------------------------------------------------------- byte bits
  // Read a byte as a character, never as text. Used for delimiters and encodings.
  const byteString = (b, from = 0, to = b.length) => S.latin1(b.subarray(Math.max(0, from), Math.min(b.length, to)));

  // Strings handed to byte-level decoders may come from headers or tests.
  // Keep the low byte, which is what a one-character-per-byte string means.
  const looseBytes = (v) => {
    if (v instanceof Uint8Array) { return v; }
    if (v instanceof ArrayBuffer) { return new Uint8Array(v); }
    const s = String(v === null || v === undefined ? "" : v);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      out[i] = c > 255 ? 0x3f : c;
    }
    return out;
  };

  const asInputBytes = (v) => {
    if (v instanceof Uint8Array) { return v; }
    if (v instanceof ArrayBuffer) { return new Uint8Array(v); }
    if (ArrayBuffer.isView(v)) { return new Uint8Array(v.buffer, v.byteOffset, v.byteLength); }
    if (v === null || v === undefined) { return new Uint8Array(0); }
    return S.utf8(String(v));
  };

  // The blank line is the only boundary headers and body share. Support CRLF
  // CRLF, LF LF, and the sloppy CRLF LF / LF CRLF hybrids real mailers produce.
  const findHeaderSplit = (b, start = 0, end = b.length) => {
    for (let i = Math.max(0, start); i < end; i++) {
      const c = b[i];
      if (c === CR) {
        if (i + 3 < end && b[i + 1] === LF && b[i + 2] === CR && b[i + 3] === LF) {
          return { headerEnd: i, bodyStart: i + 4, separator: "\r\n\r\n" };
        }
        if (i + 2 < end && b[i + 1] === LF && b[i + 2] === LF) {
          return { headerEnd: i, bodyStart: i + 3, separator: "\r\n\n" };
        }
      } else if (c === LF) {
        if (i + 1 < end && b[i + 1] === LF) {
          return { headerEnd: i, bodyStart: i + 2, separator: "\n\n" };
        }
        // LF CRLF is rare but a few broken Windows pipelines emit it.
        if (i + 2 < end && b[i + 1] === CR && b[i + 2] === LF) {
          return { headerEnd: i, bodyStart: i + 3, separator: "\n\r\n" };
        }
      }
    }
    return null;
  };

  // Next line boundary from `pos`. Returns the content end (before CR/LF) and
  // where the following line begins, or -1 when the buffer is spent.
  const nextLine = (b, pos, end) => {
    if (pos >= end) { return null; }
    let lf = b.indexOf(LF, pos);
    if (lf < 0 || lf >= end) { lf = -1; }
    let cr = -1;
    if (lf >= 0) {
      cr = lf > pos && b[lf - 1] === CR ? lf - 1 : lf;
      return { start: pos, end: cr, next: lf + 1, eol: true };
    }
    return { start: pos, end, next: end, eol: false };
  };

  // ---------------------------------------------------------------- utf-8
  // We need to know whether a byte sequence is genuinely UTF-8 before deciding
  // to fall back to Windows-1252. TextDecoder's replacement characters can't
  // tell us whether the sender meant them, so we validate the bytes ourselves.
  const validUtf8 = (b, from = 0, to = b.length, allowTruncatedTail = false) => {
    let i = Math.max(0, from);
    const end = Math.min(b.length, to);
    while (i < end) {
      const c = b[i];
      if (c < 0x80) { i++; continue; }
      if (c < 0xc2) { return false; }
      if (c < 0xe0) {
        if (i + 1 >= end) { return allowTruncatedTail; }
        if ((b[i + 1] & 0xc0) !== 0x80) { return false; }
        i += 2; continue;
      }
      if (c < 0xf0) {
        if (i + 2 >= end) { return allowTruncatedTail && (i + 1 >= end || (b[i + 1] & 0xc0) === 0x80); }
        const c1 = b[i + 1], c2 = b[i + 2];
        if ((c1 & 0xc0) !== 0x80 || (c2 & 0xc0) !== 0x80) { return false; }
        if (c === 0xe0 && c1 < 0xa0) { return false; }
        if (c === 0xed && c1 >= 0xa0) { return false; }
        i += 3; continue;
      }
      if (c < 0xf5) {
        if (i + 3 >= end) {
          if (!allowTruncatedTail) { return false; }
          let ok = (i + 1 >= end) || (b[i + 1] & 0xc0) === 0x80;
          if (ok && i + 2 < end) { ok = (b[i + 2] & 0xc0) === 0x80; }
          return ok;
        }
        const c1 = b[i + 1], c2 = b[i + 2], c3 = b[i + 3];
        if ((c1 & 0xc0) !== 0x80 || (c2 & 0xc0) !== 0x80 || (c3 & 0xc0) !== 0x80) { return false; }
        if (c === 0xf0 && c1 < 0x90) { return false; }
        if (c === 0xf4 && c1 >= 0x90) { return false; }
        i += 4; continue;
      }
      return false;
    }
    return true;
  };

  // ---------------------------------------------------------------- charsets
  // Labels are a zoo. Map the ones that matter and let TextDecoder try the
  // rest; an unknown label falls back to sniffing UTF-8 vs Windows-1252.
  const CHARSET_ALIASES = Object.freeze({
    "utf-8": "utf-8", "utf8": "utf-8", "unicode-1-1-utf-8": "utf-8", "utf_8": "utf-8", "x-unicode20utf8": "utf-8",
    "us-ascii": "windows-1252", "ascii": "windows-1252", "ansi_x3.4-1968": "windows-1252", "iso646-us": "windows-1252", "cp367": "windows-1252", "csascii": "windows-1252",
    "iso-8859-1": "windows-1252", "iso8859-1": "windows-1252", "iso_8859-1": "windows-1252", "iso88591": "windows-1252",
    "latin1": "windows-1252", "latin-1": "windows-1252", "l1": "windows-1252", "ibm819": "windows-1252", "cp819": "windows-1252", "csisolatin1": "windows-1252",
    "windows-1252": "windows-1252", "cp1252": "windows-1252", "win-1252": "windows-1252", "ms-ansi": "windows-1252", "x-cp1252": "windows-1252",
    "utf-16": "utf-16le", "utf16": "utf-16le", "utf-16le": "utf-16le", "utf_16le": "utf-16le", "ucs-2": "utf-16le", "unicode": "utf-16le",
    "utf-16be": "utf-16be", "utf_16be": "utf-16be", "unicodefffe": "utf-16be",
    "iso-8859-2": "iso-8859-2", "iso-8859-15": "iso-8859-15", "windows-1250": "windows-1250", "windows-1251": "windows-1251", "windows-1254": "windows-1254",
    "koi8-r": "koi8-r", "koi8-u": "koi8-u", "shift_jis": "shift_jis", "shift-jis": "shift_jis", "sjis": "shift_jis", "euc-jp": "euc-jp",
    "iso-2022-jp": "iso-2022-jp", "gb2312": "gbk", "gbk": "gbk", "gb18030": "gb18030", "big5": "big5", "euc-kr": "euc-kr",
  });

  const labelCache = new Map();
  const decoderSupports = (label) => {
    if (labelCache.has(label)) { return labelCache.get(label); }
    let ok = false;
    try { new TextDecoder(label, { fatal: false }); ok = true; } catch { ok = false; }
    labelCache.set(label, ok);
    return ok;
  };

  // Returns a label TextDecoder understands, or "" when we should guess.
  const normalizeCharset = (label) => {
    let s = String(label === null || label === undefined ? "" : label).trim().toLowerCase();
    s = s.replace(/^["']+|["']+$/g, "").replace(/[;].*$/, "").trim();
    // RFC 2231 leaves a language tag after a star: utf-8*en.
    const star = s.indexOf("*");
    if (star > 0) { s = s.slice(0, star).trim(); }
    if (!s) { return ""; }
    if (Object.prototype.hasOwnProperty.call(CHARSET_ALIASES, s)) { return CHARSET_ALIASES[s]; }
    if (s === "utf-7" || s === "unicode-1-1-utf-7" || s === "cp50220") { return ""; }
    if (decoderSupports(s)) { return s; }
    return "";
  };

  const detectCharset = (bytes) => {
    const b = asInputBytes(bytes);
    if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) { return "utf-8"; }
    if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) { return "utf-16le"; }
    if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) { return "utf-16be"; }
    // NUL-heavy start with alternating zeroes is UTF-16 without a BOM.
    if (b.length >= 4 && b[0] === 0x00 && b[1] !== 0x00 && b[2] === 0x00 && b[3] !== 0x00) { return "utf-16be"; }
    if (b.length >= 4 && b[0] !== 0x00 && b[1] === 0x00 && b[2] !== 0x00 && b[3] === 0x00) { return "utf-16le"; }
    const probe = Math.min(b.length, 65536);
    return validUtf8(b, 0, probe, b.length > probe) ? "utf-8" : "windows-1252";
  };

  // WHATWG says windows-1252 maps 0x80-0x9F to punctuation, but some
  // TextDecoder builds (small-ICU Node, old engines) leave them as C1
  // controls. Repair those so a smart quote does not become an invisible byte.
  const CP1252_C1 = Object.freeze({
    0x80: "\u20ac", 0x82: "\u201a", 0x83: "\u0192", 0x84: "\u201e", 0x85: "\u2026",
    0x86: "\u2020", 0x87: "\u2021", 0x88: "\u02c6", 0x89: "\u2030", 0x8a: "\u0160",
    0x8b: "\u2039", 0x8c: "\u0152", 0x8e: "\u017d", 0x91: "\u2018", 0x92: "\u2019",
    0x93: "\u201c", 0x94: "\u201d", 0x95: "\u2022", 0x96: "\u2013", 0x97: "\u2014",
    0x98: "\u02dc", 0x99: "\u2122", 0x9a: "\u0161", 0x9b: "\u203a", 0x9c: "\u0153",
    0x9e: "\u017e", 0x9f: "\u0178",
  });

  const fixCp1252 = (s) => {
    if (!/[\u0080-\u009f]/.test(s)) { return s; }
    return s.replace(/[\u0080-\u009f]/g, (c) => CP1252_C1[c.charCodeAt(0)] || c);
  };

  const decodeWindows1252 = (b) => fixCp1252(S.decode(b, "windows-1252"));

  // The one text door. BOM first, then the declared label, then UTF-8 when it
  // is valid, then Windows-1252. allowTail is for slices cut at a byte cap:
  // an incomplete multi-byte sequence at the very end is not an error there.
  const decodeCharset = (bytes, charset, opts = {}) => {
    try {
      const b = asInputBytes(bytes);
      if (!b.length) { return ""; }
      const allowTail = opts.allowTail === true;
      if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) {
        return S.stripBom(S.decode(b, "utf-8"));
      }
      if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) { return S.stripBom(S.decode(b, "utf-16le")); }
      if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) { return S.stripBom(S.decode(b, "utf-16be")); }
      let label = normalizeCharset(charset);
      if (!label) { label = detectCharset(b); }
      if (label === "utf-8") {
        if (!validUtf8(b, 0, b.length, allowTail)) { return decodeWindows1252(b); }
        return S.stripBom(S.decode(b, "utf-8"));
      }
      if (label === "windows-1252") { return decodeWindows1252(b); }
      if (label === "utf-16le" || label === "utf-16be") { return S.stripBom(S.decode(b, label)); }
      try { return S.decode(b, label); }
      catch { return decodeWindows1252(b); }
    } catch {
      try { return S.latin1(asInputBytes(bytes)); } catch { return ""; }
    }
  };

  // Kept separately so callers can ask "is this body really 8-bit UTF-8?".
  const looksUtf8 = (bytes) => validUtf8(asInputBytes(bytes), 0, Math.min(asInputBytes(bytes).length, 65536), true);

  // ---------------------------------------------------------------- transfer
  // Base64, written by hand rather than atob(): atob refuses missing padding
  // and throws on the first bad character, which loses the whole attachment.
  const B64_TABLE = new Int8Array(256).fill(-1);
  {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (let i = 0; i < alphabet.length; i++) { B64_TABLE[alphabet.charCodeAt(i)] = i; }
    B64_TABLE[0x2d] = 62; // '-' URL-safe
    B64_TABLE[0x5f] = 63; // '_' URL-safe
  }

  const HEX_TABLE = new Int8Array(256).fill(-1);
  {
    const digits = "0123456789abcdef";
    for (let i = 0; i < digits.length; i++) {
      HEX_TABLE[digits.charCodeAt(i)] = i;
      HEX_TABLE[digits.toUpperCase().charCodeAt(i)] = i;
    }
  }

  const growBuffer = (out, len, max) => {
    if (len < out.length) { return out; }
    const want = Math.min(max, Math.max(out.length * 2, len + 1024));
    if (want <= out.length) { return out; }
    const next = new Uint8Array(want);
    next.set(out.subarray(0, len));
    return next;
  };

  const decodeBase64Bytes = (input, max = LIMITS.bytes) => {
    const src = typeof input === "string" ? looseBytes(input) : asInputBytes(input);
    const cap = Math.max(0, max | 0);
    let out = new Uint8Array(Math.min(cap, Math.max(64, Math.ceil(src.length * 0.75) + 4)));
    let len = 0, acc = 0, count = 0, truncated = false, invalid = 0;
    const emit = (v) => {
      if (len >= cap) { truncated = true; return false; }
      if (len >= out.length) {
        out = growBuffer(out, len, cap);
        if (len >= out.length) { truncated = true; return false; }
      }
      out[len++] = v & 0xff;
      return true;
    };
    const flushRemainder = () => {
      if (count === 2) {
        if (!emit((acc >> 4) & 0xff)) { return false; }
      } else if (count === 3) {
        if (!emit((acc >> 10) & 0xff)) { return false; }
        if (!emit((acc >> 2) & 0xff)) { return false; }
      }
      acc = 0; count = 0;
      return true;
    };
    let stop = false;
    for (let i = 0; i < src.length && !stop; i++) {
      const c = src[i];
      if (c === 0x3d) { // '='
        if (!flushRemainder()) { stop = true; }
        continue;
      }
      const v = B64_TABLE[c];
      if (v < 0) {
        if (c !== SP && c !== HT && c !== CR && c !== LF && c !== 0x0b && c !== 0x0c) { invalid++; }
        continue;
      }
      acc = (acc << 6) | v;
      count++;
      if (count === 4) {
        if (!emit((acc >> 16) & 0xff) || !emit((acc >> 8) & 0xff) || !emit(acc & 0xff)) { stop = true; }
        acc = 0; count = 0;
      }
      if (acc > 0x7fffffff) { acc &= 0x3fffff; } // keep the shift register positive
    }
    if (!stop && count > 0) { flushRemainder(); }
    return { bytes: out.subarray(0, len), truncated, invalid };
  };

  // Quoted-printable. Soft breaks vanish, =XX becomes a byte, a broken '=' stays
  // literal so the rest of the line is not lost. Trailing WSP before EOL is
  // transport padding and is dropped per RFC 2045.
  const skipEol = (b, i) => {
    if (i >= b.length) { return i; }
    if (b[i] === CR) { return b[i + 1] === LF ? i + 2 : i + 1; }
    if (b[i] === LF) { return i + 1; }
    return i;
  };

  const decodeQuotedPrintable = (input, max = LIMITS.bytes) => {
    const src = asInputBytes(input);
    const cap = Math.max(0, max | 0);
    let out = new Uint8Array(Math.min(cap, Math.max(64, Math.ceil(src.length * 0.9) + 4)));
    let len = 0, truncated = false;
    const push = (v) => {
      if (len >= cap) { truncated = true; return false; }
      if (len >= out.length) {
        out = growBuffer(out, len, cap);
        if (len >= out.length) { truncated = true; return false; }
      }
      out[len++] = v;
      return true;
    };
    let i = 0;
    while (i < src.length) {
      const c = src[i];
      if (c === 0x3d) { // '='
        // = WSP* EOL is a soft break some mailers emit with trailing blanks.
        let j = i + 1;
        while (j < src.length && isWsp(src[j])) { j++; }
        if (j > i + 1 && j < src.length && isEol(src[j])) {
          i = skipEol(src, j);
          continue;
        }
        if (j < src.length && isEol(src[j])) { i = skipEol(src, j); continue; }
        if (i + 2 < src.length) {
          const h1 = HEX_TABLE[src[i + 1]], h2 = HEX_TABLE[src[i + 2]];
          if (h1 >= 0 && h2 >= 0) {
            if (!push((h1 << 4) | h2)) { break; }
            i += 3;
            continue;
          }
        }
        if (!push(0x3d)) { break; }
        i++;
        continue;
      }
      if (isWsp(c)) {
        let j = i;
        while (j < src.length && isWsp(src[j])) { j++; }
        if (j < src.length && isEol(src[j])) { i = j; continue; }
        // Keep interior spaces; only a run touching EOL is transport padding.
        let failed = false;
        for (; i < j; i++) { if (!push(src[i])) { failed = true; break; } }
        if (failed) { break; }
        continue;
      }
      if (!push(c)) { break; }
      i++;
    }
    return { bytes: out.subarray(0, len), truncated };
  };

  // x-uuencode, both the classic 3-bytes-to-4-chars form and begin-base64.
  // Cheap to support and old mailers still use it for binary attachments.
  const decodeUuencode = (input, max = LIMITS.bytes) => {
    const src = asInputBytes(input);
    // Locate the begin line without materialising the body as a string.
    let pos = 0, beginLine = null, end = src.length;
    for (let lines = 0; pos < end && lines < 4096; lines++) {
      const ln = nextLine(src, pos, end);
      if (!ln) { break; }
      const text = byteString(src, ln.start, ln.end);
      if (/^begin(?:-base64)?\s+\d+\s+/.test(text)) { beginLine = { ...ln, text, base64: /^begin-base64/.test(text) }; pos = ln.next; break; }
      if (text.trim()) { pos = ln.next; break; } // uu data without a begin line is not something we guess at
      pos = ln.next;
    }
    if (!beginLine) { return { bytes: src, truncated: false, passthrough: true }; }
    if (beginLine.base64) {
      const lines = [];
      let bytesBudget = 0;
      while (pos < end && lines.length < 200000) {
        const ln = nextLine(src, pos, end);
        if (!ln) { break; }
        const text = byteString(src, ln.start, ln.end).trim();
        pos = ln.next;
        if (!text || /^====\s*$/.test(text) || /^end\s*$/.test(text)) { break; }
        lines.push(text);
        bytesBudget += text.length;
        if (bytesBudget > 64 * 1024 * 1024) { break; }
      }
      return decodeBase64Bytes(lines.join(""), max);
    }
    const cap = Math.max(0, max | 0);
    let out = new Uint8Array(Math.min(cap, 4096));
    let len = 0, truncated = false, done = false;
    const push = (v) => {
      if (len >= cap) { truncated = true; return false; }
      if (len >= out.length) { out = growBuffer(out, len, cap); if (len >= out.length) { truncated = true; return false; } }
      out[len++] = v & 0xff;
      return true;
    };
    let lines = 0;
    while (pos < end && !done && lines < 500000) {
      const ln = nextLine(src, pos, end);
      if (!ln) { break; }
      lines++;
      pos = ln.next;
      if (ln.end <= ln.start) { continue; }
      const first = src[ln.start];
      if (first === 0x65 || first === 0x45) { // 'e' of "end"
        const probe = byteString(src, ln.start, ln.end).trim().toLowerCase();
        if (probe === "end") { break; }
      }
      let left = (first - 0x20) & 0x3f;
      if (left === 0) { done = true; break; }
      if (left > 63) { left = 0; }
      let p = ln.start + 1;
      const lineEnd = ln.end;
      while (left > 0 && p < lineEnd) {
        const v = [0, 0, 0, 0];
        for (let k = 0; k < 4; k++) {
          const ch = p + k < lineEnd ? src[p + k] : 0x60; // '`' encodes zero when a line is short
          v[k] = (ch - 0x20) & 0x3f;
        }
        p += 4;
        if (left > 0 && !push((v[0] << 2) | (v[1] >> 4))) { break; }
        left--;
        if (left > 0 && !push(((v[1] & 0x0f) << 4) | (v[2] >> 2))) { break; }
        left--;
        if (left > 0 && !push(((v[2] & 0x03) << 6) | v[3])) { break; }
        left--;
      }
      if (truncated) { break; }
    }
    return { bytes: out.subarray(0, len), truncated };
  };

  const PASSTHROUGH = new Set(["", "7bit", "7-bit", "8bit", "8-bit", "binary"]);
  const KNOWN_ENCODINGS = new Set([
    "base64", "base64url", "quoted-printable", "quopri", "x-uuencode", "uuencode", "x-uue", "uue", "x-uuencoded",
    "7bit", "7-bit", "8bit", "8-bit", "binary", "",
  ]);

  const normalizeEncoding = (encoding) => {
    let s = S.lower(S.trim(String(encoding === null || encoding === undefined ? "" : encoding)));
    const semi = s.indexOf(";");
    if (semi >= 0) { s = s.slice(0, semi).trim(); }
    s = s.replace(/^["']+|["']+$/g, "").trim();
    return s;
  };

  const decodeTransferEx = (body, encoding, max = LIMITS.bytes) => {
    const src = typeof body === "string" ? asInputBytes(body) : asInputBytes(body);
    const enc = normalizeEncoding(encoding);
    const cap = Math.max(0, max | 0);
    const cut = () => {
      if (src.length <= cap) { return { bytes: src, truncated: false }; }
      return { bytes: src.subarray(0, cap), truncated: true };
    };
    try {
      if (enc === "base64" || enc === "base64url") {
        const r = decodeBase64Bytes(src, cap);
        return { bytes: r.bytes, truncated: r.truncated };
      }
      if (enc === "quoted-printable" || enc === "quopri") { return decodeQuotedPrintable(src, cap); }
      if (enc === "x-uuencode" || enc === "uuencode" || enc === "x-uue" || enc === "uue" || enc === "x-uuencoded") {
        return decodeUuencode(src, cap);
      }
      if (PASSTHROUGH.has(enc)) { return cut(); }
      const r = cut();
      return { bytes: r.bytes, truncated: r.truncated, warning: `unknown transfer encoding "${S.ellipsis(enc, 40)}"; read as binary` };
    } catch (err) {
      return { bytes: src.subarray(0, cap), truncated: src.length > cap, warning: `transfer decoding failed; read as binary` };
    }
  };

  // Public form promised by the spec: bytes in, bytes out, never throws.
  const decodeTransfer = (body, encoding) => decodeTransferEx(body, encoding, LIMITS.bytes).bytes;

  // ---------------------------------------------------------------- RFC 2047
  // Encoded words are the one place a mail header can smuggle any charset it
  // likes. Whitespace between adjacent encoded words is swallowed; bytes from
  // adjacent words with the same charset are joined before decoding so a
  // multi-byte character split across two words does not turn into mojibake.
  const decodeQWord = (text) => {
    const out = [];
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (ch === "_") { out.push(0x20); continue; }
      if (ch === "=" && i + 2 < text.length) {
        const h1 = HEX_TABLE[text.charCodeAt(i + 1)], h2 = HEX_TABLE[text.charCodeAt(i + 2)];
        if (h1 >= 0 && h2 >= 0) { out.push((h1 << 4) | h2); i += 2; continue; }
      }
      const code = text.charCodeAt(i);
      if (code <= 255) { out.push(code); }
      else {
        const bytes = S.utf8(ch);
        for (let k = 0; k < bytes.length; k++) { out.push(bytes[k]); }
      }
    }
    return Uint8Array.from(out);
  };

  const decodeBWord = (text) => {
    // A header word is small; EvilShared's tolerant base64 is enough here.
    const clean = text.replace(/[^A-Za-z0-9+/=_-]/g, "");
    if (!clean) { return new Uint8Array(0); }
    // For very long words the shared helper is still bounded by the header cap.
    return S.b64ToBytes(clean);
  };

  // Literal runs of a header arrive as one-char-per-byte. If they carry high
  // bytes, decode them as UTF-8 when valid, otherwise as Windows-1252.
  const decodeRawHeaderRun = (text) => {
    if (!text) { return ""; }
    let high = false, over = false;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c > 0xff) { over = true; break; }
      if (c >= 0x80) { high = true; }
    }
    if (!high && !over) { return text; }
    if (over) { return text; }
    const bytes = new Uint8Array(text.length);
    for (let i = 0; i < text.length; i++) { bytes[i] = text.charCodeAt(i); }
    if (validUtf8(bytes, 0, bytes.length, false)) { return S.stripBom(S.decode(bytes, "utf-8")); }
    return S.decode(bytes, "windows-1252");
  };

  // Encoded-text cannot contain whitespace or '?'. Keeping the class tight
  // stops a broken opening "=?" from swallowing prose up to a later "?=".
  const EW_RE = /=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?=/g;

  const decodeWords = (text) => {
    try {
      const input = String(text === null || text === undefined ? "" : text);
      if (input.indexOf("=?") < 0) { return decodeRawHeaderRun(input); }
      const tokens = [];
      EW_RE.lastIndex = 0;
      let last = 0, matches = 0, match;
      while ((match = EW_RE.exec(input)) !== null && matches < 20000) {
        matches++;
        if (match.index > last) { tokens.push({ text: input.slice(last, match.index) }); }
        tokens.push({
          charsetRaw: match[1],
          encoding: match[2].toLowerCase(),
          data: match[3],
        });
        last = match.index + match[0].length;
        if (match[0].length === 0) { EW_RE.lastIndex++; }
      }
      if (last < input.length) { tokens.push({ text: input.slice(last) }); }
      let out = "";
      let group = null; // { label, rawLabel, bytes: [] }
      const flushGroup = () => {
        if (!group) { return; }
        if (group.bytes.length) {
          const buf = Uint8Array.from(group.bytes);
          out += group.label ? decodeCharset(buf, group.label) : decodeCharset(buf, group.rawLabel);
        }
        group = null;
      };
      const pushWord = (tok) => {
        const label = normalizeCharset(tok.charsetRaw);
        const rawLabel = S.lower(tok.charsetRaw).replace(/^["']+|["']+$/g, "");
        const key = label || `unknown:${rawLabel}`;
        const bytes = tok.encoding === "q" ? decodeQWord(tok.data) : decodeBWord(tok.data);
        if (group && group.key !== key) { flushGroup(); }
        if (!group) { group = { key, label, rawLabel, bytes: [] }; }
        for (let i = 0; i < bytes.length; i++) { group.bytes.push(bytes[i]); }
      };
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i];
        if (tok.text !== undefined) {
          // Whitespace between two encoded words is not content.
          const prevWord = i > 0 && tokens[i - 1].text === undefined;
          const nextWord = i + 1 < tokens.length && tokens[i + 1].text === undefined;
          if (prevWord && nextWord && /^[ \t\r\n]*$/.test(tok.text)) { continue; }
          flushGroup();
          out += decodeRawHeaderRun(tok.text);
        } else {
          pushWord(tok);
        }
      }
      flushGroup();
      return out;
    } catch {
      return String(text === null || text === undefined ? "" : text);
    }
  };

  // ---------------------------------------------------------------- parameters
  // Split a structured header on semicolons that are not inside quoted strings
  // or comments. The raw quote characters stay in each token for the param
  // reader below; this pass only finds the semicolons that count.
  const splitStructured = (input, maxTokens = MAX_PARAMS + 8) => {
    const s = String(input === null || input === undefined ? "" : input);
    const tokens = [];
    let start = 0, inQuote = false, escaped = false, comment = 0;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (inQuote) {
        if (escaped) { escaped = false; }
        else if (ch === "\\") { escaped = true; }
        else if (ch === "\"") { inQuote = false; }
        continue;
      }
      if (comment > 0) {
        if (escaped) { escaped = false; }
        else if (ch === "\\") { escaped = true; }
        else if (ch === "(") { comment++; }
        else if (ch === ")") { comment--; }
        continue;
      }
      if (ch === "\"") { inQuote = true; continue; }
      if (ch === "(") { comment = 1; continue; }
      if (ch === ";") {
        tokens.push(s.slice(start, i));
        start = i + 1;
        if (tokens.length >= maxTokens) { break; }
      }
    }
    if (tokens.length < maxTokens && start <= s.length) { tokens.push(s.slice(start)); }
    return tokens;
  };

  // Remove RFC 822 comments outside quotes without disturbing quoted text.
  const stripComments = (s) => {
    let out = "", inQuote = false, escaped = false, depth = 0;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (inQuote) {
        out += ch;
        if (escaped) { escaped = false; }
        else if (ch === "\\") { escaped = true; }
        else if (ch === "\"") { inQuote = false; }
        continue;
      }
      if (depth > 0) {
        if (escaped) { escaped = false; }
        else if (ch === "\\") { escaped = true; }
        else if (ch === "(") { depth++; }
        else if (ch === ")") { depth--; if (depth === 0) { out += " "; } }
        continue;
      }
      if (ch === "\"") { inQuote = true; out += ch; continue; }
      if (ch === "(") { depth = 1; continue; }
      out += ch;
    }
    return out;
  };

  const unquoteParam = (raw) => {
    let s = S.trim(stripComments(raw));
    if (!s) { return ""; }
    if (s[0] !== "\"") {
      // Unquoted values end at whitespace only in broken headers; keep the
      // whole token so a filename with spaces is not cut in half.
      return s;
    }
    let out = "", escaped = false;
    for (let i = 1; i < s.length; i++) {
      const ch = s[i];
      if (escaped) { out += ch; escaped = false; continue; }
      if (ch === "\\") { escaped = true; continue; }
      if (ch === "\"") { break; }
      out += ch;
    }
    if (escaped) { out += "\\"; }
    return out;
  };

  const percentDecodeBytes = (text, max = LIMITS.headerValue) => {
    const s = String(text || "");
    const out = [];
    for (let i = 0; i < s.length && out.length < max; i++) {
      const ch = s[i];
      if (ch === "%" && i + 2 < s.length) {
        const h1 = HEX_TABLE[s.charCodeAt(i + 1)], h2 = HEX_TABLE[s.charCodeAt(i + 2)];
        if (h1 >= 0 && h2 >= 0) { out.push((h1 << 4) | h2); i += 2; continue; }
      }
      const code = s.charCodeAt(i);
      if (code <= 255) { out.push(code); }
      else {
        const bytes = S.utf8(ch);
        for (let k = 0; k < bytes.length && out.length < max; k++) { out.push(bytes[k]); }
      }
    }
    return Uint8Array.from(out);
  };

  const PARAM_DANGER = new Set(["__proto__", "prototype", "constructor"]);
  const setParam = (obj, key, value) => {
    if (!key || PARAM_DANGER.has(key)) { return; }
    obj[key] = value;
  };

  // Reads `base; a=1; b="x;y"; c*=utf-8''...` into ordered entries first, then
  // resolves RFC 2231 extended values and continuations on top.
  const parseParams = (tokens, startIndex = 1) => {
    const result = {};
    const starEntries = [];
    const continuations = new Map();
    let count = 0;
    for (let i = startIndex; i < tokens.length && count < MAX_PARAMS; i++) {
      const token = tokens[i];
      if (!token || !token.trim()) { continue; }
      let eq = -1, inQuote = false, escaped = false;
      for (let k = 0; k < token.length; k++) {
        const ch = token[k];
        if (inQuote) {
          if (escaped) { escaped = false; }
          else if (ch === "\\") { escaped = true; }
          else if (ch === "\"") { inQuote = false; }
        } else if (ch === "\"") { inQuote = true; }
        else if (ch === "=") { eq = k; break; }
      }
      if (eq <= 0) { continue; }
      let name = S.lower(S.trim(stripComments(token.slice(0, eq)))).replace(/^["']+|["']+$/g, "");
      if (!name) { continue; }
      const value = unquoteParam(token.slice(eq + 1));
      count++;
      if (PARAM_DANGER.has(name)) { continue; }
      // name*0, name*0*, name*1 ... ; name* is a single extended value.
      const m = /^([^*]+)\*(\d+)(\*?)$/.exec(name);
      if (m) {
        const base = m[1];
        if (PARAM_DANGER.has(base)) { continue; }
        const index = parseInt(m[2], 10);
        if (!Number.isFinite(index) || index > 512) { continue; }
        if (!continuations.has(base)) { continuations.set(base, []); }
        continuations.get(base).push({ index, extended: m[3] === "*", value });
        continue;
      }
      const single = /^([^*]+)\*$/.exec(name);
      if (single) {
        const base = single[1];
        if (PARAM_DANGER.has(base)) { continue; }
        starEntries.push({ base, value });
        continue;
      }
      setParam(result, name, S.ellipsis(value, LIMITS.headerValue));
    }
    // Plain RFC 2231 single values: charset'language'percent-encoded.
    for (const entry of starEntries) {
      const raw = entry.value;
      const q1 = raw.indexOf("'"), q2 = q1 >= 0 ? raw.indexOf("'", q1 + 1) : -1;
      let charset = "", encoded = raw;
      if (q1 >= 0 && q2 >= 0) {
        charset = raw.slice(0, q1);
        encoded = raw.slice(q2 + 1);
      }
      const bytes = percentDecodeBytes(encoded, LIMITS.headerValue);
      const decoded = decodeCharset(bytes, charset || detectCharset(bytes));
      setParam(result, entry.base, decoded);
    }
    // Continuations: join segments in numeric order, percent-decoding starred
    // segments and keeping unstarred ones literally.
    for (const [base, segments] of continuations) {
      if (PARAM_DANGER.has(base)) { continue; }
      segments.sort((a, b) => a.index - b.index);
      const extra = segments.length > 512 ? segments.slice(0, 512) : segments;
      const bytes = [];
      let charset = "";
      const textual = [];
      let allPlain = true;
      for (const seg of extra) {
        let value = seg.value;
        if (seg.extended) {
          allPlain = false;
          if (seg.index === 0) {
            const q1 = value.indexOf("'"), q2 = q1 >= 0 ? value.indexOf("'", q1 + 1) : -1;
            if (q1 >= 0 && q2 >= 0) { charset = value.slice(0, q1); value = value.slice(q2 + 1); }
          }
          const part = percentDecodeBytes(value, LIMITS.headerValue);
          for (let k = 0; k < part.length && bytes.length < LIMITS.headerValue; k++) { bytes.push(part[k]); }
        } else {
          textual.push({ index: seg.index, value });
          // Plain segments sit in order among extended ones. Encode them so
          // the combined byte stream is decoded with the same charset.
          const part = looseBytes(value);
          for (let k = 0; k < part.length && bytes.length < LIMITS.headerValue; k++) { bytes.push(part[k]); }
        }
      }
      if (allPlain) {
        const joined = textual.map((x) => x.value).join("");
        setParam(result, base, S.ellipsis(joined, LIMITS.headerValue));
      } else {
        const buf = Uint8Array.from(bytes);
        setParam(result, base, decodeCharset(buf, charset || detectCharset(buf)));
      }
    }
    return result;
  };

  const TYPE_RE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i;

  // parseContentType("") -> text/plain, which is what RFC 2045 says a missing
  // Content-Type means. Garbage gets the same default rather than an exception.
  const parseContentType = (value) => {
    try {
      const tokens = splitStructured(value);
      const head = S.lower(S.trim(stripComments(tokens[0] || ""))).replace(/\s+/g, "");
      let mime = "text/plain";
      if (TYPE_RE.test(head)) { mime = head; }
      const slash = mime.indexOf("/");
      const type = slash > 0 ? mime.slice(0, slash) : "text";
      const subtype = slash > 0 ? mime.slice(slash + 1) : "plain";
      const params = parseParams(tokens, 1);
      return { mime, type, subtype, params };
    } catch {
      return { mime: "text/plain", type: "text", subtype: "plain", params: {} };
    }
  };

  // Content-Disposition is the same grammar with a bare word first.
  const parseDisposition = (value) => {
    try {
      if (value === null || value === undefined || !S.trim(String(value))) { return null; }
      const tokens = splitStructured(value);
      let type = S.lower(S.trim(stripComments(tokens[0] || ""))).replace(/\s+/g, "");
      if (!/^[a-z0-9!#$&^_.+-]+$/.test(type)) { type = "inline"; }
      const params = parseParams(tokens, 1);
      return { type, params };
    } catch {
      return { type: "inline", params: {} };
    }
  };

  // ---------------------------------------------------------------- headers
  // readHeaders works on the latin1 view of the header block so character
  // offsets are byte offsets. Everything that can be folded is unfolded first:
  // a continuation line is glued to its header with its leading whitespace
  // kept, which turns "Subject: a\r\n b" into "a b".
  const HEADER_NAME_RE = /^[!-9;-~]+$/;

  const readHeaders = (headerBytes, opts = {}) => {
    const baseOffset = Number.isFinite(opts.baseOffset) ? opts.baseOffset : 0;
    const warn = typeof opts.warn === "function" ? opts.warn : null;
    const headers = [];
    let envelopeFrom = null;
    let truncated = false;
    let malformedCount = 0;
    let truncatedValues = 0;
    let countCapped = false;
    // A string passed straight in keeps its Unicode characters; a byte array
    // is read one byte per character so character offsets are byte offsets.
    let text = typeof headerBytes === "string" ? headerBytes : S.latin1(asInputBytes(headerBytes));
    // A header block handed over without its separator may end in a stray CR.
    while (text.endsWith("\r") || text.endsWith("\n")) { text = text.slice(0, -1); }
    const valueCap = LIMITS.headerValue;
    let cur = null;
    let pos = 0;
    const flush = () => {
      if (!cur) { return; }
      let value = cur.value.replace(/[ \t]+$/, "");
      let raw = cur.raw;
      let cut = false;
      if (value.length > valueCap) { value = value.slice(0, valueCap); cut = true; }
      if (raw.length > valueCap) { raw = raw.slice(0, valueCap); cut = true; }
      if (cur.name.length > 160) { cur.name = cur.name.slice(0, 160); }
      const entry = {
        name: cur.name,
        value,
        raw,
        offset: cur.offset,
      };
      if (cur.malformed) { entry.malformed = true; }
      if (cut || cur.cut) { entry.truncated = true; truncatedValues++; }
      headers.push(entry);
      cur = null;
    };
    const firstLine = { flag: true };
    while (pos < text.length) {
      let nl = text.indexOf("\n", pos);
      const last = nl < 0;
      const endRaw = last ? text.length : nl;
      let lineEnd = endRaw;
      if (lineEnd > pos && text.charCodeAt(lineEnd - 1) === CR) { lineEnd--; }
      const line = text.slice(pos, lineEnd);
      const lineStart = pos;
      pos = last ? text.length : nl + 1;
      if (!line.length) { break; } // blank line terminates the block even if a caller left one in
      if (headers.length >= MAX_HEADER_COUNT && !cur) {
        countCapped = true;
        break;
      }
      // An mbox "From sender date" line is an envelope delimiter, not a header.
      // Its date contains colons, so test its shape, not the colon position.
      if (firstLine.flag && lineStart === 0 && mboxLine(line)) {
        firstLine.flag = false;
        envelopeFrom = S.trim(line.slice(5));
        if (last) { break; }
        continue;
      }
      firstLine.flag = false;
      if (line.charCodeAt(0) === SP || line.charCodeAt(0) === HT) {
        if (!cur) {
          malformedCount++;
          if (warn) { warn(`stray continuation line at offset ${baseOffset + lineStart}`); }
        } else {
          if (cur.raw.length < valueCap) {
            const room = valueCap - cur.raw.length;
            cur.raw += line.length > room ? line.slice(0, room) : line;
            if (line.length > room) { cur.cut = true; }
          } else { cur.cut = true; }
          if (cur.value.length < valueCap) {
            const room = valueCap - cur.value.length;
            cur.value += line.length > room ? line.slice(0, room) : line;
            if (line.length > room) { cur.cut = true; }
          } else { cur.cut = true; }
        }
        if (last) { break; }
        continue;
      }
      flush();
      const colon = line.indexOf(":");
      let name = "", value = "", malformed = false;
      if (colon <= 0) {
        malformed = true;
        name = "";
        value = S.trim(line);
      } else {
        name = line.slice(0, colon).replace(/[ \t]+$/, "").replace(/^[ \t]+/, "");
        value = line.slice(colon + 1).replace(/^[ \t]+/, "").replace(/[ \t]+$/, "");
        if (!name || !HEADER_NAME_RE.test(name)) { malformed = true; }
      }
      if (malformed) {
        malformedCount++;
        if (warn) { warn(`malformed header line at offset ${baseOffset + lineStart}`); }
      }
      const rawInit = colon > 0 ? `${name}:${line.slice(colon + 1)}` : line;
      cur = {
        name,
        value,
        raw: rawInit.length > valueCap ? rawInit.slice(0, valueCap) : rawInit,
        cut: rawInit.length > valueCap || value.length > valueCap,
        offset: baseOffset + lineStart,
        malformed,
      };
      if (last) { break; }
    }
    flush();
    if (countCapped && warn) { warn(`header count capped at ${MAX_HEADER_COUNT}`); }
    if (truncatedValues && warn) { warn(`${truncatedValues} header value${truncatedValues === 1 ? "" : "s"} capped at ${valueCap} bytes`); }
    if (truncatedValues) { truncated = true; }
    return { headers, envelopeFrom, malformed: malformedCount, truncated, countCapped };
  };

  const parseHeaders = (bytesOrText) => {
    try {
      if (typeof bytesOrText === "string") { return readHeaders(bytesOrText).headers; }
      return readHeaders(asInputBytes(bytesOrText)).headers;
    } catch {
      return [];
    }
  };

  // Header names are case-insensitive; values keep their bytes. Plain objects
  // are used so callers can JSON.stringify them, but defineProperty keeps a
  // header literally named __proto__ from rewriting the prototype.
  const headerMap = (headers) => {
    const map = {};
    if (!Array.isArray(headers)) { return map; }
    for (const h of headers) {
      if (!h || !h.name) { continue; }
      const key = S.lower(h.name.trim());
      if (!key) { continue; }
      if (!Object.prototype.hasOwnProperty.call(map, key)) {
        Object.defineProperty(map, key, { value: [], enumerable: true, writable: true, configurable: true });
      }
      map[key].push(h.value);
    }
    return map;
  };

  const headerValues = (source, name) => {
    const key = S.lower(String(name || ""));
    if (!key) { return []; }
    if (Array.isArray(source)) {
      const out = [];
      for (const h of source) {
        if (h && !h.malformed && S.lower(String(h.name || "")) === key) { out.push(h.value); }
      }
      return out;
    }
    if (source && typeof source === "object" && Object.prototype.hasOwnProperty.call(source, key)) {
      const v = source[key];
      if (Array.isArray(v)) { return v.slice(); }
      return [String(v)];
    }
    return [];
  };

  const firstHeader = (source, name, fallback = null) => {
    const vals = headerValues(source, name);
    return vals.length ? vals[0] : fallback;
  };

  // Unfolded, RFC 2047-decoded view of one header, for display and classification.
  const decodedHeader = (source, name, fallback = "") => {
    const vals = headerValues(source, name);
    if (!vals.length) { return fallback; }
    return decodeWords(vals.join(" "));
  };

  // ---------------------------------------------------------------- multipart
  // A delimiter counts only at the start of a line. Everything between a line
  // break and a delimiter belongs to the delimiter, not to the part, so the
  // part ends before the CRLF/LF that precedes the next delimiter.
  const matchDelimiter = (b, lineStart, lineEnd, boundary) => {
    const blen = boundary.length;
    if (lineEnd - lineStart < blen + 2) { return null; }
    for (let i = 0; i < blen; i++) {
      if (b[lineStart + 2 + i] !== boundary[i]) { return null; }
    }
    const at = lineStart + 2 + blen;
    let p = at;
    while (p < lineEnd && isWsp(b[p])) { p++; }
    let closing = false;
    if (p + 1 < lineEnd && b[p] === 0x2d && b[p + 1] === 0x2d) {
      closing = true;
      p += 2;
      while (p < lineEnd && isWsp(b[p])) { p++; }
      // A closing delimiter may also carry a comment-like tail in broken mail;
      // anything after "--" is tolerated as trailing junk, not content.
      return { closing: true, end: at };
    }
    if (p === lineEnd) { return { closing: false, end: at }; }
    // "--boundary extra" is not a delimiter per RFC 2046.
    return null;
  };

  const trimEolBefore = (b, pos, min) => {
    let end = pos;
    if (end > min && b[end - 1] === LF) { end--; }
    if (end > min && b[end - 1] === CR) { end--; }
    return end;
  };

  // Internal range splitter: keeps byte offsets so every Part knows where it
  // came from. opts.warn is called for every anomaly, opts.info collects flags.
  const splitMultipartRanges = (bodyBytes, boundary, opts = {}) => {
    const b = asInputBytes(bodyBytes);
    const warn = typeof opts.warn === "function" ? opts.warn : null;
    const info = opts.info || {};
    const bnd = typeof boundary === "string" ? looseBytes(boundary) : asInputBytes(boundary);
    const maxParts = Math.max(1, opts.maxParts || LIMITS.parts);
    info.boundary = byteString(bnd, 0, Math.min(bnd.length, MAX_BOUNDARY));
    info.preamble = null;
    info.epilogue = null;
    info.closed = false;
    info.found = false;
    info.truncated = false;
    info.emptyParts = 0;
    info.duplicateAfterClose = false;
    const ranges = [];
    if (!bnd.length || bnd.length > MAX_BOUNDARY) {
      if (warn) { warn(bnd.length ? `multipart boundary longer than ${MAX_BOUNDARY} bytes` : "multipart boundary is empty"); }
      if (warn) { warn("multipart boundary not found; body kept as one part"); }
      info.truncated = true;
      ranges.push({ start: 0, end: b.length });
      return ranges;
    }
    let pos = 0;
    let partStart = -1;
    let sawOpening = false;
    let closedAt = -1;
    let delimiterCount = 0;
    let preambleEnd = null;
    while (pos <= b.length) {
      if (pos >= b.length) { break; }
      const ln = nextLine(b, pos, b.length);
      if (!ln) { break; }
      const delim = matchDelimiter(b, ln.start, ln.end, bnd);
      if (delim) {
        delimiterCount++;
        info.found = true;
        if (!sawOpening) {
          sawOpening = true;
          preambleEnd = trimEolBefore(b, ln.start, 0);
          if (delim.closing) {
            // Closing delimiter with no opening part: empty multipart.
            info.closed = true;
            closedAt = ln.next;
            if (warn) { warn("multipart closed before any part was opened"); }
            break;
          }
          partStart = ln.next;
        } else if (delim.closing) {
          const partEnd = trimEolBefore(b, ln.start, partStart);
          if (ranges.length >= maxParts) {
            info.truncated = true;
            if (warn) { warn(`multipart part cap reached (${maxParts})`); }
          } else {
            const range = { start: partStart, end: Math.max(partStart, partEnd) };
            if (range.end === range.start) { info.emptyParts++; }
            ranges.push(range);
          }
          info.closed = true;
          closedAt = ln.next;
          break;
        } else {
          const partEnd = trimEolBefore(b, ln.start, partStart);
          if (ranges.length >= maxParts) {
            info.truncated = true;
            if (warn) { warn(`multipart part cap reached (${maxParts})`); }
            partStart = ln.next;
            // Keep scanning only to find the closing delimiter for the epilogue.
            pos = ln.next;
            continue;
          }
          const range = { start: partStart, end: Math.max(partStart, partEnd) };
          if (range.end === range.start) { info.emptyParts++; }
          ranges.push(range);
          partStart = ln.next;
        }
      }
      pos = ln.next;
      if (ln.next <= ln.start) { break; }
    }
    if (!sawOpening) {
      if (warn) { warn("multipart boundary not found; body kept as one part"); }
      info.truncated = true;
      ranges.push({ start: 0, end: b.length });
      return ranges;
    }
    if (!info.closed) {
      if (partStart >= 0 && partStart <= b.length) {
        if (ranges.length >= maxParts) {
          info.truncated = true;
          if (warn) { warn(`multipart part cap reached (${maxParts}); closing boundary missing`); }
        } else {
          const range = { start: partStart, end: b.length };
          if (range.end === range.start) { info.emptyParts++; }
          ranges.push(range);
        }
      }
      if (warn) { warn("multipart closing boundary missing"); }
      closedAt = b.length;
    }
    if (preambleEnd !== null && preambleEnd > 0) {
      // Preamble and epilogue are kept as short display strings only; slicing
      // the bytes before decoding keeps a 32 MB epilogue from being decoded.
      const pre = b.subarray(0, Math.min(preambleEnd, MAX_EPILOGUE_TEXT * 2));
      info.preamble = decodeCharset(pre, "utf-8").slice(0, MAX_EPILOGUE_TEXT);
    }
    if (closedAt >= 0 && closedAt < b.length) {
      // Anything after the closing delimiter is epilogue. If it still carries
      // another delimiter line, a mailer concatenated two multiparts; say so.
      const epi = b.subarray(closedAt);
      const epiHead = epi.subarray(0, Math.min(epi.length, MAX_EPILOGUE_TEXT * 2));
      info.epilogue = decodeCharset(epiHead, "utf-8").slice(0, MAX_EPILOGUE_TEXT);
      const epiScan = epi.subarray(0, Math.min(epi.length, 1024 * 1024));
      let ep = 0, extraDelims = 0, linesScanned = 0;
      while (ep < epiScan.length && extraDelims < 8 && linesScanned < 50000) {
        const ln = nextLine(epiScan, ep, epiScan.length);
        if (!ln) { break; }
        linesScanned++;
        if (matchDelimiter(epiScan, ln.start, ln.end, bnd)) { extraDelims++; }
        ep = ln.next;
      }
      if (extraDelims) {
        info.duplicateAfterClose = true;
        if (warn) { warn("multipart delimiter found after closing boundary; epilogue ignored"); }
      }
    }
    if (info.emptyParts && warn) { warn(`${info.emptyParts} empty multipart part${info.emptyParts === 1 ? "" : "s"}`); }
    return ranges;
  };

  // Public splitter returns plain byte arrays with preamble/epilogue removed.
  const splitMultipart = (body, boundary, opts = {}) => {
    try {
      const ranges = splitMultipartRanges(body, boundary, opts);
      const b = asInputBytes(body);
      return ranges.map((r) => b.subarray(r.start, r.end));
    } catch {
      return [];
    }
  };

  // ---------------------------------------------------------------- sniffing
  // The extension is a hint and the magic is the truth. A text file full of
  // email addresses is not an email; a file with MIME headers and no extension
  // is. Confidence is what lets the caller decide when to trust a weak hint.
  const KNOWN_MAIL_HEADERS = new Set([
    "from", "to", "cc", "bcc", "subject", "date", "message-id", "mime-version",
    "content-type", "content-transfer-encoding", "content-disposition", "content-id",
    "content-location", "content-base", "return-path", "received", "delivered-to",
    "reply-to", "sender", "in-reply-to", "references", "list-unsubscribe", "list-id",
    "dkim-signature", "authentication-results", "received-spf", "arc-seal", "arc-message-signature",
    "x-mailer", "user-agent", "snapshot-content-location", "content-class", "x-mimeole",
    "thread-index", "importance", "priority", "organization", "errors-to", "precedence",
    "auto-submitted", "feedback-id", "x-originating-ip", "x-spam-status", "x-google-dkim-signature",
  ]);

  const metaHints = (meta) => {
    const m = meta && typeof meta === "object" ? meta : {};
    const names = [];
    for (const v of [m.name, m.filename, m.fileName, m.path, m.file, m.label]) {
      if (typeof v === "string" && v.trim()) { names.push(v.trim()); }
    }
    if (typeof meta === "string" && meta.trim()) { names.push(meta.trim()); }
    let ext = "";
    for (const n of names) {
      const base = n.split(/[?#]/)[0];
      const match = /\.([A-Za-z0-9]{1,10})$/.exec(base);
      if (match) { ext = match[1].toLowerCase(); break; }
    }
    const mimes = [];
    const tags = [];
    for (const v of [m.mime, m.mimeType, m.contentType, m.type, m.kind, m.format, m.ext, m.extension]) {
      if (typeof v !== "string") { continue; }
      const t = S.lower(v.split(";")[0].trim());
      if (!t) { continue; }
      if (t.indexOf("/") > 0) { mimes.push(t); }
      tags.push(t);
    }
    if (!ext) {
      for (const t of tags) {
        if (t === "mht" || t === "mhtml") { ext = t; break; }
        if (t === "eml" || t === "email") { ext = "eml"; break; }
        if (t === "har") { ext = "har"; break; }
        if (t === "http") { ext = "http"; break; }
      }
    }
    const metaMhtml = tags.some((t) => t === "mht" || t === "mhtml" || /mhtml/.test(t));
    const metaEml = tags.some((t) => t === "eml" || t === "email" || t === "rfc822" || t === "message/rfc822");
    return { names, ext, mimes, tags, metaMhtml, metaEml, url: typeof m.url === "string" ? m.url : "" };
  };

  const mboxLine = (line) => {
    if (line.slice(0, 5) !== "From ") { return false; }
    // "From the desk of..." is prose, not an mbox delimiter. Require a date,
    // a dash placeholder, or an address-shaped token before whitespace.
    if (/^From - /.test(line)) { return true; }
    if (/^From \S+ (Mon|Tue|Wed|Thu|Fri|Sat|Sun) /.test(line)) { return true; }
    if (/^From \S+ \d{1,2}:\d{2}/.test(line)) { return true; }
    if (/^From [^\s@]+@[^\s]+\s/.test(line)) { return true; }
    return false;
  };

  const sniffHints = (b) => {
    // Strip a UTF-8 BOM and leading blank lines for the HTTP/HAR/header look.
    let at = 0;
    if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) { at = 3; }
    let nl = at;
    while (nl < b.length && (b[nl] === CR || b[nl] === LF)) { nl++; }
    const firstLineEnd = (() => {
      let e = at;
      while (e < b.length && e - at < 8192 && b[e] !== CR && b[e] !== LF) { e++; }
      return e;
    })();
    const firstLine = byteString(b, at, firstLineEnd);
    const launchLine = byteString(b, nl, (() => {
      let e = nl;
      while (e < b.length && e - nl < 8192 && b[e] !== CR && b[e] !== LF) { e++; }
      return e;
    })());
    return { at, firstLine, launchLine, nl };
  };

  const sniff = (bytes, meta) => {
    try {
      const raw = asInputBytes(bytes);
      if (!raw.length) { return null; }
      const b = raw.length > LIMITS.bytes ? raw.subarray(0, LIMITS.bytes) : raw;
      const hints = metaHints(meta);
      const { at, firstLine, launchLine, nl } = sniffHints(b);

      // --- HAR: JSON whose top level carries log.entries. Only the head is
      // inspected; parsing 32 MB of JSON just to sniff would be wasteful.
      if (b[at] === 0x7b) { // '{'
        const head = decodeCharset(b.subarray(at, Math.min(b.length, at + 512 * 1024)), "utf-8");
        const hasLog = /"log"\s*:\s*\{/.test(head);
        const hasEntries = /"entries"\s*:\s*\[/.test(head);
        if (hasLog && hasEntries) {
          return { kind: "har", confidence: hints.ext === "har" ? 0.97 : 0.94, reason: "JSON with log.entries" };
        }
        if (hints.ext === "har" && hasLog) {
          return { kind: "har", confidence: 0.66, reason: ".har extension with a log object but no entries array in the head" };
        }
        if (hints.ext === "har") {
          return { kind: "har", confidence: 0.5, reason: ".har extension on JSON-like content" };
        }
      }

      // --- HTTP: status line or request line, at byte zero.
      if (/^HTTP\/\d(?:\.\d)?\s+\d{3}(?:\s|$)/i.test(firstLine)) {
        return { kind: "http", confidence: 0.96, reason: "HTTP response status line" };
      }
      if (/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+\S+\s+HTTP\/\d/i.test(firstLine)) {
        return { kind: "http", confidence: 0.93, reason: "HTTP request line" };
      }
      // Leading blank lines before HTTP are seen in pasted dumps.
      if (nl !== at && /^HTTP\/\d/i.test(launchLine)) {
        return { kind: "http", confidence: 0.85, reason: "HTTP status line after leading blank lines" };
      }

      // --- Mail / MHTML: read the header block, but never scan more than 64 KB
      // for the shape. A NUL early means it is not a header block.
      const probeEnd = Math.min(b.length, at + 64 * 1024);
      let nulCount = 0;
      for (let i = at; i < Math.min(probeEnd, at + 4096); i++) { if (b[i] === 0) { nulCount++; } }
      const binary = nulCount > 16;
      const text = S.latin1(b.subarray(at, probeEnd));
      const lines = text.split(/\r\n|\n|\r/);
      let headerLike = 0, known = 0, sawBlank = false, mbox = false;
      let mimeVersion = false, multipart = false, multipartRelated = false;
      let returnPath = false, received = false, fromColon = false, snapshotLocation = false;
      let contentLocation = false, contentType = false, subject = false, messageId = false;
      let date = false;
      for (let i = 0; i < lines.length && i < 300; i++) {
        const line = lines[i];
        if (!line) { if (i > 0 || mbox) { sawBlank = true; } break; }
        if (i === 0 && mboxLine(line)) { mbox = true; continue; }
        if (line.charCodeAt(0) === SP || line.charCodeAt(0) === HT) { continue; }
        const colon = line.indexOf(":");
        if (colon <= 0) {
          // First non-header line before any header: not an email.
          if (!headerLike && !mbox) { break; }
          continue;
        }
        const name = line.slice(0, colon).trim();
        if (!HEADER_NAME_RE.test(name)) { continue; }
        headerLike++;
        const key = S.lower(name);
        const value = line.slice(colon + 1).trim();
        if (KNOWN_MAIL_HEADERS.has(key)) { known++; }
        if (key === "mime-version") { mimeVersion = true; }
        else if (key === "content-type") {
          contentType = true;
          if (/^multipart\//i.test(value)) { multipart = true; }
          if (/^multipart\/related\b/i.test(value)) { multipartRelated = true; }
        } else if (key === "return-path") { returnPath = true; }
        else if (key === "received" || key === "received-spf") { received = true; }
        else if (key === "from") { fromColon = true; }
        else if (key === "snapshot-content-location") { snapshotLocation = true; }
        else if (key === "content-location") { contentLocation = true; }
        else if (key === "subject") { subject = true; }
        else if (key === "message-id") { messageId = true; }
        else if (key === "date") { date = true; }
      }

      const extMhtml = hints.ext === "mht" || hints.ext === "mhtml" || hints.ext === "mhtl" || hints.ext === "maff" || !!hints.metaMhtml;
      const extEml = hints.ext === "eml" || hints.ext === "email" || hints.ext === "mbox" || hints.ext === "msg" || !!hints.metaEml;
      const mhtmlMime = hints.mimes.some((x) => x === "multipart/related" || /mhtml/i.test(x));
      const emlMime = hints.mimes.some((x) => x === "message/rfc822" || x === "message/global");

      if (!binary) {
        let confidence = 0;
        let reason = "";
        const strongSingle = mimeVersion || multipart || returnPath || received || snapshotLocation;
        if (known >= 2) { confidence = 0.72 + Math.min(0.18, known * 0.025); reason = `${known} known mail headers`; }
        if (strongSingle) {
          const c = multipart || mimeVersion ? 0.76 : 0.68;
          if (c > confidence) { confidence = c; reason = multipart ? "Content-Type: multipart header" : mimeVersion ? "MIME-Version header" : "mail routing header"; }
        }
        if (mimeVersion && contentType) { confidence = Math.max(confidence, 0.86); reason = "MIME-Version and Content-Type headers"; }
        if (known >= 4) { confidence = Math.max(confidence, 0.9); reason = `${known} known mail headers and a proper header block`; }
        if (mbox && headerLike >= 2) { confidence = Math.max(confidence, 0.8); reason = "mbox From line followed by headers"; }
        else if (mbox && known >= 1) { confidence = Math.max(confidence, 0.74); reason = "mbox From line with mail headers"; }
        else if (mbox && !headerLike) { confidence = Math.max(confidence, 0.52); reason = "mbox From line only"; }
        // A single From:/Date: pair is a letter, not mail, unless a Subject or
        // Message-ID is along for the ride. known>=2 already covers real headers.
        if (fromColon && (subject || messageId || date) && known >= 2) { confidence = Math.max(confidence, 0.8); }
        if (snapshotLocation || (contentLocation && multipartRelated) || (multipartRelated && extMhtml)) {
          confidence = Math.max(confidence, 0.9);
          reason = snapshotLocation ? "Snapshot-Content-Location in a MIME archive" : "multipart/related with Content-Location";
        }
        // Meta MIME hints can lift a weak archive, never override binary.
        if (emlMime && confidence > 0) { confidence = Math.max(confidence, 0.8); }
        if (mhtmlMime && (confidence > 0 || extMhtml)) { confidence = Math.max(confidence, extMhtml ? 0.85 : 0.64); if (!reason) { reason = "MIME hint describes a MIME archive"; } }

        if (confidence > 0) {
          const isMhtml = snapshotLocation || (multipartRelated && (contentLocation || extMhtml || mhtmlMime)) || (contentLocation && (multipart || mimeVersion)) || extMhtml;
          const kind = isMhtml ? "mhtml" : "eml";
          if (isMhtml && kind !== "eml" && confidence < 0.7 && (extMhtml || snapshotLocation)) {
            confidence = Math.max(confidence, 0.72);
            if (!reason) { reason = "MHT archive"; }
          }
          return { kind, confidence: Math.round(S.clamp(confidence, 0, 1) * 100) / 100, reason };
        }
      }

      // --- Extension-only fallbacks. These are deliberately low confidence and
      // never fire for content that looks like some other binary format.
      const magicBinary = b.length >= 4 && (
        (b[at] === 0x89 && b[at + 1] === 0x50) || (b[at] === 0xff && b[at + 1] === 0xd8) ||
        (b[at] === 0x50 && b[at + 1] === 0x4b) || (b[at] === 0x25 && b[at + 1] === 0x50) ||
        (b[at] === 0x47 && b[at + 1] === 0x49) || (b[at] === 0x52 && b[at + 1] === 0x49)
      );
      if (magicBinary) { return null; }
      if (extMhtml) {
        return { kind: "mhtml", confidence: binary ? 0.3 : 0.42, reason: ".mht/.mhtml name or type hint only" };
      }
      if (extEml) {
        return { kind: "eml", confidence: binary ? 0.28 : 0.38, reason: "mail name or type hint only; no MIME headers found" };
      }
      return null;
    } catch {
      return null;
    }
  };

  // ---------------------------------------------------------------- MIME tree
  const TEXTUAL_APPLICATION = new Set([
    "application/json", "application/xml", "application/javascript", "application/x-javascript",
    "application/x-www-form-urlencoded", "application/ecmascript", "application/ld+json",
    "image/svg+xml",
  ]);

  const isTextual = (ct) => {
    if (!ct) { return false; }
    if (ct.type === "text") { return true; }
    if (TEXTUAL_APPLICATION.has(ct.mime)) { return true; }
    if (ct.mime.endsWith("+xml") || ct.mime.endsWith("+json")) { return true; }
    return false;
  };

  const stripAngles = (value) => {
    let s = S.trim(String(value === null || value === undefined ? "" : value));
    if (s.length >= 2 && s[0] === "<" && s[s.length - 1] === ">") { s = s.slice(1, -1).trim(); }
    return s;
  };

  const cleanLocation = (value) => {
    if (value === null || value === undefined) { return null; }
    let s = decodeWords(String(value)).trim();
    if (s.length >= 2 && s[0] === "<" && s[s.length - 1] === ">") { s = s.slice(1, -1).trim(); }
    if (!s) { return null; }
    return S.ellipsis(s, 4096);
  };

  const cleanContentId = (value) => {
    if (value === null || value === undefined) { return null; }
    let s = stripAngles(decodeWords(String(value)));
    if (!s) { return null; }
    return S.ellipsis(s, 1024);
  };

  // Resolve a Content-Location against a Content-Base when both exist. A bare
  // file:// or cid: value passes through untouched; a relative path without a
  // base stays relative so the URL scanner can still see what was written.
  const resolveLocation = (location, base) => {
    if (!location) { return null; }
    if (base) {
      const u = S.urlOf(location, base);
      if (u) { return u.href; }
    }
    return location;
  };

  const safeFilename = (value) => {
    if (!value) { return null; }
    const decoded = decodeWords(String(value));
    const shown = S.visible(decoded, 1024);
    return shown || null;
  };

  const makeEntityContext = (opts = {}) => {
    const sink = warningSink();
    const state = {
      parts: 0,
      truncated: false,
      limited: false,
      textTruncated: 0,
      depthCapped: 0,
    };
    const onceSeen = new Set();
    const ctx = {
      state,
      sink,
      warn: (msg) => sink.add(msg),
      warnOnce: (key, msg) => {
        if (onceSeen.has(key)) { return; }
        onceSeen.add(key);
        sink.add(msg);
      },
      partials: new Map(),
      opts,
    };
    return ctx;
  };

  // A last-resort Part when a subtree could not be read. It still carries the
  // body bytes so the scanner can look at what survived.
  const fallbackPart = (bytes, spec) => {
    const body = asInputBytes(bytes);
    const ct = { mime: "application/octet-stream", type: "application", subtype: "octet-stream", params: {} };
    return {
      id: spec.id, depth: spec.depth, headers: [], headerMap: {}, contentType: ct, disposition: null,
      transferEncoding: "binary", charset: null, body, text: null, children: [],
      contentLocation: null, contentBase: null, contentId: null,
      isMultipart: false, isMessage: false, isText: false, isAttachment: true,
      size: body.length, offset: spec.offset || 0,
      filename: null, resolvedLocation: null, isExternal: false, isPartial: false,
      parseFailed: true,
    };
  };

  const childBudgetLeft = (ctx) => Math.max(0, LIMITS.parts - ctx.state.parts);

  const parseEntity = (bytes, ctx, spec) => {
    const id = spec.id;
    const depth = spec.depth;
    const offset = Number.isFinite(spec.offset) ? spec.offset : 0;
    if (ctx.state.parts >= LIMITS.parts) {
      return null;
    }
    ctx.state.parts++;
    try {
      return buildEntity(asInputBytes(bytes), ctx, { id, depth, offset, inheritedBase: spec.inheritedBase || null });
    } catch (err) {
      const message = err && err.message ? String(err.message) : "parse failure";
      ctx.warn(`part ${id}: ${message}`);
      ctx.state.truncated = true;
      return fallbackPart(bytes, { id, depth, offset });
    }
  };

  const buildEntity = (entity, ctx, spec) => {
    const { id, depth, offset, inheritedBase } = spec;
    const split = findHeaderSplit(entity);
    let headerRegion, bodyRegion, bodyOffset;
    if (split) {
      let headerEnd = split.headerEnd;
      if (headerEnd > MAX_HEADER_BLOCK) {
        ctx.warn(`header block for ${id} is ${headerEnd} bytes; only the first ${MAX_HEADER_BLOCK} parsed`);
        ctx.state.truncated = true;
        ctx.state.limited = true;
        headerEnd = MAX_HEADER_BLOCK;
      }
      headerRegion = entity.subarray(0, headerEnd);
      bodyRegion = entity.subarray(split.bodyStart);
      bodyOffset = offset + split.bodyStart;
    } else {
      // No blank line at all. If the first line looks like a header, treat the
      // file as headers-only; otherwise the whole thing is a body with no header.
      let probeEnd = 0;
      while (probeEnd < entity.length && probeEnd < 512 && entity[probeEnd] !== CR && entity[probeEnd] !== LF) { probeEnd++; }
      const probe = byteString(entity, 0, probeEnd);
      const headerish = /^[!-9;-~]+:/.test(probe) || mboxLine(probe);
      if (headerish) {
        ctx.warn(`no blank line between headers and body in ${id}`);
        headerRegion = entity.subarray(0, Math.min(entity.length, MAX_HEADER_BLOCK));
        if (entity.length > MAX_HEADER_BLOCK) { ctx.state.truncated = true; }
        bodyRegion = new Uint8Array(0);
        bodyOffset = offset + entity.length;
      } else {
        headerRegion = new Uint8Array(0);
        bodyRegion = entity;
        bodyOffset = offset;
        if (entity.length) { ctx.warn(`no header block in ${id}; body read as-is`); }
      }
    }

    const head = readHeaders(headerRegion, { baseOffset: offset, warn: ctx.warn });
    if (head.truncated) { ctx.state.limited = true; ctx.state.truncated = true; }
    const headers = head.headers;
    const map = headerMap(headers);
    const ctHeader = firstHeader(map, "content-type", "");
    const ct = parseContentType(ctHeader);
    const dispHeader = firstHeader(map, "content-disposition", "");
    let disposition = parseDisposition(dispHeader);
    if (disposition) {
      disposition.params = disposition.params || {};
    }

    const transferEncoding = normalizeEncoding(firstHeader(map, "content-transfer-encoding", "")) || "7bit";
    const passthrough = PASSTHROUGH.has(transferEncoding);
    const decoded = decodeTransferEx(bodyRegion, transferEncoding, LIMITS.bytes);
    if (decoded.truncated) {
      ctx.warn(`part ${id}: transfer decoding capped at ${LIMITS.bytes} bytes`);
      ctx.state.truncated = true;
      ctx.state.limited = true;
    }
    if (decoded.warning) { ctx.warn(`part ${id}: ${decoded.warning}`); }
    const body = decoded.bytes;
    const childOffsetBase = passthrough ? bodyOffset : offset;

    const charsetRaw = ct.params && ct.params.charset ? String(ct.params.charset) : null;
    const charset = charsetRaw ? (normalizeCharset(charsetRaw) || charsetRaw.slice(0, 40)) : null;
    const contentLocation = cleanLocation(firstHeader(map, "content-location", null));
    const contentBase = cleanLocation(firstHeader(map, "content-base", null));
    const contentId = cleanContentId(firstHeader(map, "content-id", null));
    const effectiveBase = contentBase || inheritedBase || null;
    const resolvedLocation = resolveLocation(contentLocation, effectiveBase);

    const subtype = ct.subtype;
    const isMultipart = ct.type === "multipart";
    const isMessage = ct.type === "message" && (subtype === "rfc822" || subtype === "global");
    const isPartial = ct.type === "message" && subtype === "partial";
    const isExternal = ct.type === "message" && subtype === "external-body";
    const isText = isTextual(ct);
    const filenameRaw = (disposition && (disposition.params.filename || disposition.params.name)) ||
      ct.params.name || ct.params.filename || null;
    const filename = safeFilename(filenameRaw);

    let isAttachment = false;
    if (disposition) {
      if (disposition.type === "attachment" || disposition.params.filename || disposition.params.name) { isAttachment = true; }
      else if (disposition.type !== "inline" && disposition.type !== "form-data") { isAttachment = true; }
    }
    if (!isAttachment && filename && !isMultipart && !isMessage && ct.type !== "text") { isAttachment = true; }
    if (!isAttachment && !isMultipart && !isMessage && ct.type === "application" && !isText && !contentId) { isAttachment = true; }

    // Text is decoded once, here, with a hard byte ceiling. The raw body stays
    // available for attachment scanners; text is capped at LIMITS.partText.
    let text = null;
    if (isText || ct.type === "message") {
      const limit = LIMITS.partText;
      let sliceLen = body.length;
      let allowTail = false;
      if (body.length > limit) {
        sliceLen = limit;
        allowTail = true;
        ctx.state.textTruncated++;
        ctx.state.truncated = true;
        ctx.state.limited = true;
      }
      const slice = body.subarray(0, Math.min(body.length, sliceLen));
      text = decodeCharset(slice, charset || (ct.type === "message" ? "utf-8" : null), { allowTail });
    }

    const part = {
      id,
      depth,
      headers,
      headerMap: map,
      contentType: ct,
      disposition,
      transferEncoding,
      charset,
      body,
      text,
      children: [],
      contentLocation,
      contentBase,
      contentId,
      isMultipart,
      isMessage,
      isText,
      isAttachment,
      size: body.length,
      offset,
      filename,
      resolvedLocation,
      isExternal,
      isPartial,
    };
    if (head.envelopeFrom && depth === 0) { part.envelopeFrom = head.envelopeFrom; }
    if (head.malformed) { part.malformedHeaders = head.malformed; }

    if (isMultipart) {
      part.children = parseMultipartChildren(part, body, ctx, { depth, childOffsetBase, effectiveBase, boundary: ct.params.boundary || null });
      // Reflection: parseMultipartChildren may have replaced children or set text.
    } else if (isMessage) {
      part.children = parseNestedMessage(part, body, ctx, { depth, bodyOffset, passthrough, effectiveBase });
    } else if (isPartial) {
      registerPartial(part, ctx);
    } else if (isExternal) {
      const externalBody = {
        accessType: ct.params["access-type"] || null,
        name: ct.params.name || null,
        site: ct.params.site || null,
        directory: ct.params.directory || null,
        mode: ct.params.mode || null,
        server: ct.params.server || null,
        params: ct.params,
      };
      part.external = true;
      part.externalBody = externalBody;
      part.isAttachment = true;
      ctx.warn(`part ${id}: message/external-body (${externalBody.accessType || "unknown"}) not fetched`);
    }
    return part;
  };

  const registerPartial = (part, ctx) => {
    const ct = part.contentType;
    const rawId = ct.params.id || ct.params["message-id"] || "";
    const idKey = S.trim(String(rawId)).slice(0, 512) || `anonymous:${part.id}`;
    const number = clampInt(ct.params.number, 1, MAX_PARTIAL_GROUP, NaN);
    const total = clampInt(ct.params.total, 1, MAX_PARTIAL_GROUP, NaN);
    part.partial = {
      id: idKey,
      number: Number.isFinite(number) ? number : null,
      total: Number.isFinite(total) ? total : null,
      complete: null,
    };
    if (!ctx.partials.has(idKey)) { ctx.partials.set(idKey, []); }
    const list = ctx.partials.get(idKey);
    if (list.length < MAX_PARTIAL_GROUP) { list.push({ part, number, total }); }
  };

  const clampInt = (value, lo, hi, fallback) => {
    if (value === null || value === undefined || String(value).trim() === "") { return fallback; }
    const n = Number(String(value).trim());
    if (!Number.isFinite(n)) { return fallback; }
    const i = Math.trunc(n);
    if (i < lo || i > hi) { return fallback; }
    return i;
  };

  const parseMultipartChildren = (part, body, ctx, info) => {
    const children = [];
    const boundary = info.boundary;
    if (!boundary) {
      ctx.warn(`part ${part.id}: multipart/${part.contentType.subtype} has no boundary parameter; body kept`);
      return children;
    }
    if (info.depth >= LIMITS.depth) {
      ctx.state.depthCapped++;
      ctx.state.truncated = true;
      ctx.warnOnce("depth", `MIME nesting depth cap reached (${LIMITS.depth}); deeper parts skipped`);
      return children;
    }
    const budget = childBudgetLeft(ctx);
    if (budget <= 0) {
      ctx.state.truncated = true;
      ctx.warnOnce("partcap", `MIME part cap reached (${LIMITS.parts}); remaining parts skipped`);
      return children;
    }
    const splitInfo = {};
    const ranges = splitMultipartRanges(body, boundary, { warn: ctx.warn, maxParts: budget, info: splitInfo });
    if (splitInfo.truncated) { ctx.state.truncated = true; }
    if (splitInfo.preamble !== null) { part.preamble = splitInfo.preamble; }
    if (splitInfo.epilogue !== null) { part.epilogue = splitInfo.epilogue; }
    for (let i = 0; i < ranges.length; i++) {
      if (ctx.state.parts >= LIMITS.parts) {
        ctx.state.truncated = true;
        ctx.warnOnce("partcap", `MIME part cap reached (${LIMITS.parts}); remaining parts skipped`);
        break;
      }
      const r = ranges[i];
      const childBytes = body.subarray(r.start, r.end);
      const child = parseEntity(childBytes, ctx, {
        id: `${part.id}/${i}`,
        depth: info.depth + 1,
        offset: info.childOffsetBase + r.start,
        inheritedBase: info.effectiveBase,
      });
      if (child) { children.push(child); }
    }
    return children;
  };

  const parseNestedMessage = (part, body, ctx, info) => {
    const children = [];
    if (!body.length) {
      ctx.warn(`part ${part.id}: ${part.contentType.mime} has an empty body`);
      return children;
    }
    if (info.depth >= LIMITS.depth) {
      ctx.state.depthCapped++;
      ctx.state.truncated = true;
      ctx.warnOnce("depth", `MIME nesting depth cap reached (${LIMITS.depth}); deeper parts skipped`);
      return children;
    }
    if (ctx.state.parts >= LIMITS.parts) {
      ctx.state.truncated = true;
      ctx.warnOnce("partcap", `MIME part cap reached (${LIMITS.parts}); remaining parts skipped`);
      return children;
    }
    const nestedOffset = info.passthrough ? info.bodyOffset : part.offset;
    const child = parseEntity(body, ctx, {
      id: `${part.id}/0`,
      depth: info.depth + 1,
      offset: nestedOffset,
      inheritedBase: info.effectiveBase,
    });
    if (child) {
      children.push(child);
    } else {
      ctx.warn(`part ${part.id}: nested message could not be parsed`);
    }
    return children;
  };

  // message/partial reassembly. Fragments can live in the same multipart tree
  // or arrive as separate files; in one archive we can only join the ones we
  // were given, and an incomplete group becomes a warning, not a failure.
  const reassemblePartials = (ctx) => {
    if (!ctx.partials.size) { return; }
    for (const [idKey, list] of ctx.partials) {
      if (!list.length) { continue; }
      const sorted = list.slice().sort((a, b) => {
        const an = a.number === undefined || a.number === null ? Number.MAX_SAFE_INTEGER : a.number;
        const bn = b.number === undefined || b.number === null ? Number.MAX_SAFE_INTEGER : b.number;
        return an - bn;
      });
      const knownTotals = [];
      for (const entry of list) { if (Number.isFinite(entry.total)) { knownTotals.push(entry.total); } }
      const total = knownTotals.length ? Math.max(...knownTotals) : NaN;
      if (knownTotals.length && knownTotals.some((t) => t !== total)) {
        ctx.warn(`message/partial id=${S.ellipsis(idKey, 60)}: fragments disagree about total part count`);
      }
      const byNumber = new Map();
      let invalid = 0;
      for (const entry of sorted) {
        if (!Number.isFinite(entry.number)) { invalid++; continue; }
        if (byNumber.has(entry.number)) {
          ctx.warn(`message/partial id=${S.ellipsis(idKey, 60)}: duplicate fragment number ${entry.number}`);
          continue;
        }
        byNumber.set(entry.number, entry);
      }
      let got = 0;
      const missing = [];
      if (Number.isFinite(total)) {
        for (let n = 1; n <= total; n++) {
          if (byNumber.has(n)) { got++; } else if (missing.length < 12) { missing.push(n); }
        }
      }
      const complete = Number.isFinite(total) && total >= 1 && total <= MAX_PARTIAL_GROUP && invalid === 0 && missing.length === 0 && got === total;
      if (!complete) {
        const totalLabel = Number.isFinite(total) ? String(total) : "?";
        const missLabel = missing.length ? `; missing ${missing.join(",")}` : "";
        ctx.warn(`message/partial id=${S.ellipsis(idKey, 60)}: incomplete (got ${got} of ${totalLabel}${missLabel})`);
        for (const entry of list) {
          entry.part.partial.complete = false;
          entry.part.partial.got = got;
          entry.part.partial.expected = Number.isFinite(total) ? total : null;
        }
        continue;
      }
      const container = byNumber.get(1).part;
      if (container.depth >= LIMITS.depth) {
        ctx.state.depthCapped++;
        ctx.state.truncated = true;
        ctx.warn(`message/partial id=${S.ellipsis(idKey, 60)}: reassembly skipped at depth cap`);
        for (const entry of list) { entry.part.partial.complete = false; }
        continue;
      }
      if (ctx.state.parts >= LIMITS.parts) {
        ctx.state.truncated = true;
        ctx.warnOnce("partcap", `MIME part cap reached (${LIMITS.parts}); remaining parts skipped`);
        for (const entry of list) { entry.part.partial.complete = false; }
        continue;
      }
      let totalBytes = 0;
      for (let n = 1; n <= total; n++) { totalBytes += byNumber.get(n).part.body.length; }
      const cap = LIMITS.bytes;
      const keep = Math.min(totalBytes, cap);
      const combined = new Uint8Array(keep);
      let at = 0;
      for (let n = 1; n <= total && at < keep; n++) {
        const src = byNumber.get(n).part.body;
        const room = Math.min(keep - at, src.length);
        combined.set(src.subarray(0, room), at);
        at += room;
      }
      let cut = totalBytes > cap;
      if (cut) {
        ctx.state.truncated = true;
        ctx.state.limited = true;
        ctx.warn(`message/partial id=${S.ellipsis(idKey, 60)}: reassembled message capped at ${cap} bytes`);
      }
      const nested = parseEntity(combined, ctx, {
        id: `${container.id}/0`,
        depth: container.depth + 1,
        offset: container.offset,
        inheritedBase: container.contentBase || null,
      });
      if (!nested) {
        for (const entry of list) { entry.part.partial.complete = false; }
        continue;
      }
      container.children = [nested];
      container.isMessage = true;
      container.isMultipart = false;
      container.reassembled = true;
      container.reassembledFrom = [];
      for (let n = 1; n <= total; n++) { container.reassembledFrom.push(byNumber.get(n).part.id); }
      container.reassembledBytes = totalBytes;
      container.body = combined;
      container.size = combined.length;
      const textLimit = LIMITS.partText;
      const textSlice = combined.length > textLimit ? combined.subarray(0, textLimit) : combined;
      if (combined.length > textLimit) { ctx.state.textTruncated++; ctx.state.truncated = true; }
      container.text = decodeCharset(textSlice, container.charset || "utf-8", { allowTail: combined.length <= textLimit });
      container.partial = {
        id: idKey,
        number: 1,
        total,
        complete: true,
        got,
        expected: total,
        truncated: cut,
      };
      for (const entry of list) {
        if (entry.part === container) { continue; }
        entry.part.partial.complete = true;
        entry.part.partial.got = got;
        entry.part.partial.expected = total;
        entry.part.partial.reassembledInto = container.id;
      }
    }
  };

  // Walk root-first depth-first without recursion, so a pathological tree can
  // never exhaust the stack, and stop after a hard ceiling of nodes.
  const walk = (message, fn) => {
    if (typeof fn !== "function") { return 0; }
    const root = message && typeof message === "object" && message.root ? message.root : message;
    if (!root || typeof root !== "object") { return 0; }
    const stack = [{ part: root, parent: null, index: 0 }];
    let count = 0;
    while (stack.length && count < 100000) {
      const top = stack.pop();
      const part = top.part;
      if (!part || typeof part !== "object") { continue; }
      count++;
      fn(part, top.parent, top.index);
      const kids = Array.isArray(part.children) ? part.children : [];
      for (let i = kids.length - 1; i >= 0; i--) {
        stack.push({ part: kids[i], parent: part, index: i });
      }
    }
    return count;
  };

  // Content-ID -> Part, angle brackets removed. Rebuilt from the tree so it is
  // always consistent with message.parts even after partial reassembly.
  const cidMap = (message) => {
    const map = new Map();
    try {
      if (!message || typeof message !== "object") { return map; }
      const visit = (part) => {
        if (!part) { return; }
        const cid = part.contentId ? stripAngles(String(part.contentId)) : "";
        if (cid && !map.has(cid)) { map.set(cid, part); }
      };
      if (Array.isArray(message.parts) && !message.root) {
        for (const p of message.parts) { visit(p); }
      } else {
        walk(message, visit);
      }
    } catch { /* an empty map is better than a throw */ }
    return map;
  };

  const buildByIdAndLocation = (parts, ctx) => {
    const byId = new Map();
    const byLocation = new Map();
    const dupIds = new Set();
    const dupLocations = new Set();
    for (const part of parts) {
      let cid = part.contentId ? stripAngles(part.contentId) : "";
      if (cid) {
        if (byId.has(cid)) {
          if (!dupIds.has(cid)) {
            dupIds.add(cid);
            ctx.warn(`duplicate Content-ID <${S.ellipsis(cid, 80)}>; first part kept`);
          }
        } else {
          byId.set(cid, part);
        }
      }
      const ownLocations = new Set();
      for (const loc of [part.contentLocation, part.resolvedLocation]) {
        if (!loc) { continue; }
        const key = S.ellipsis(loc, 4096);
        if (ownLocations.has(key)) { continue; }
        ownLocations.add(key);
        if (!byLocation.has(key)) { byLocation.set(key, []); }
        byLocation.get(key).push(part);
        if (byLocation.get(key).length > 1 && !dupLocations.has(key)) {
          dupLocations.add(key);
          ctx.warn(`duplicate Content-Location ${S.ellipsis(loc, 160)}; all copies kept`);
        }
      }
    }
    return { byId, byLocation };
  };

  const buildSnapshot = (root) => {
    const map = root.headerMap || {};
    const loc = cleanLocation(firstHeader(map, "snapshot-content-location", null));
    return {
      from: S.oneLine(decodedHeader(map, "from", ""), 2000),
      subject: S.oneLine(decodedHeader(map, "subject", ""), 4000),
      date: S.oneLine(decodedHeader(map, "date", ""), 500),
      snapshotContentLocation: loc,
      mimeVersion: S.oneLine(decodedHeader(map, "mime-version", ""), 200),
    };
  };

  const buildSearchMeta = (root, snapshot) => {
    const map = root.headerMap || {};
    return {
      subject: snapshot.subject,
      from: snapshot.from,
      to: S.oneLine(decodedHeader(map, "to", ""), 4000),
      cc: S.oneLine(decodedHeader(map, "cc", ""), 4000),
      replyTo: S.oneLine(decodedHeader(map, "reply-to", ""), 2000),
      date: snapshot.date,
      messageId: stripAngles(decodedHeader(map, "message-id", "")).slice(0, 1024),
      mimeVersion: snapshot.mimeVersion,
      envelopeFrom: root.envelopeFrom ? S.oneLine(root.envelopeFrom, 1000) : null,
      snapshotContentLocation: snapshot.snapshotContentLocation,
    };
  };

  const extIsMhtml = (hints) => hints.ext === "mht" || hints.ext === "mhtml" || hints.ext === "mhtl" || hints.ext === "maff" || !!hints.metaMhtml;

  const parseMime = (bytes, ctx, hints, sniffKind, requestedKind, originalBytes) => {
    // A UTF-8 BOM before the first header would otherwise glue itself to the
    // header name and turn "From" into a malformed line.
    let entityBytes = bytes;
    if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      entityBytes = bytes.subarray(3);
    }
    const root = parseEntity(entityBytes, ctx, { id: "root", depth: 0, offset: 0, inheritedBase: null }) ||
      fallbackPart(entityBytes, { id: "root", depth: 0, offset: 0 });
    reassemblePartials(ctx);
    const parts = [];
    walk(root, (part) => { parts.push(part); });
    const { byId, byLocation } = buildByIdAndLocation(parts, ctx);
    const snapshot = buildSnapshot(root);
    root.snapshot = snapshot;
    const meta = buildSearchMeta(root, snapshot);
    if (snapshot.snapshotContentLocation && !meta.snapshotContentLocation) { meta.snapshotContentLocation = snapshot.snapshotContentLocation; }
    const hasContentLocation = parts.some((p) => !!(p.contentLocation || p.resolvedLocation));
    const kind = (extIsMhtml(hints) || hasContentLocation || sniffKind === "mhtml" || requestedKind === "mhtml") ? "mhtml" : "eml";
    if (ctx.state.textTruncated) {
      ctx.warn(`${ctx.state.textTruncated} text part${ctx.state.textTruncated === 1 ? "" : "s"} capped at ${LIMITS.partText} bytes`);
    }
    if (ctx.state.depthCapped && !ctx.sink.list.some((w) => /depth cap/i.test(w))) {
      // The per-container warning usually already names the cap; this is only
      // a fallback in case it was dropped by the warning ceiling.
      ctx.warn(`MIME depth cap (${LIMITS.depth}) stopped ${ctx.state.depthCapped} container${ctx.state.depthCapped === 1 ? "" : "s"}`);
    }
    const warnings = ctx.sink.done();
    return {
      kind,
      root,
      parts,
      byId,
      warnings,
      truncated: !!ctx.state.truncated,
      bytes: originalBytes,
      snapshot,
      meta,
      byLocation,
    };
  };

  // ---------------------------------------------------------------- HTTP dumps
  // Raw HTTP is not MIME, but its headers look enough like MIME that the same
  // parser can read them. Transfer-Encoding: chunked is framing, not MIME, so
  // it is undone first and recorded separately.
  const decodeChunked = (input, max = LIMITS.bytes) => {
    const b = asInputBytes(input);
    const warnings = [];
    const chunks = [];
    let pos = 0, total = 0, complete = false, truncated = false;
    while (pos < b.length) {
      let nl = b.indexOf(LF, pos);
      const lineStart = pos;
      if (nl < 0) { nl = b.length; }
      let lineEnd = nl;
      if (lineEnd > pos && b[lineEnd - 1] === CR) { lineEnd--; }
      const line = byteString(b, pos, lineEnd).trim();
      pos = nl < b.length ? nl + 1 : b.length;
      if (!line) { continue; }
      const semi = line.indexOf(";");
      const hex = (semi >= 0 ? line.slice(0, semi) : line).trim();
      if (!/^[0-9a-fA-F]{1,12}$/.test(hex)) {
        warnings.push(`chunked size line is malformed at offset ${lineStart}`);
        break;
      }
      const size = parseInt(hex, 16);
      if (size === 0) {
        complete = true;
        // Trailers end at an empty line. They are metadata, not body.
        let trailerLines = 0;
        while (pos < b.length && trailerLines < 200) {
          let tnl = b.indexOf(LF, pos);
          if (tnl < 0) { tnl = b.length; }
          let te = tnl;
          if (te > pos && b[te - 1] === CR) { te--; }
          const tline = byteString(b, pos, te);
          pos = tnl < b.length ? tnl + 1 : b.length;
          trailerLines++;
          if (!tline.length) { break; }
        }
        break;
      }
      if (size > LIMITS.bytes) {
        warnings.push(`chunk size ${size} exceeds the archive cap`);
        truncated = true;
        break;
      }
      let take = Math.min(size, b.length - pos);
      if (take < size) {
        warnings.push(`chunked body is short: chunk declares ${size} bytes, ${take} present`);
        truncated = true;
      }
      if (total + take > max) {
        take = Math.max(0, max - total);
        truncated = true;
        warnings.push(`chunked body capped at ${max} bytes`);
      }
      if (take > 0) {
        chunks.push(b.subarray(pos, pos + take));
        total += take;
      }
      pos += size;
      if (pos < b.length && b[pos] === CR) { pos++; }
      if (pos < b.length && b[pos] === LF) { pos++; }
      if (truncated) { break; }
    }
    if (!complete && !truncated) { warnings.push("chunked body ended before the terminating zero chunk"); }
    return {
      bytes: chunks.length === 1 ? chunks[0] : S.concat(chunks),
      warnings,
      complete,
      truncated,
      consumed: pos,
    };
  };

  const bodyTextFor = (body, ct, charset, ctx) => {
    if (!(isTextual(ct) || ct.type === "message")) { return null; }
    const limit = LIMITS.partText;
    if (body.length > limit) {
      ctx.state.textTruncated++;
      ctx.state.truncated = true;
      ctx.state.limited = true;
      return decodeCharset(body.subarray(0, limit), charset || "utf-8", { allowTail: true });
    }
    return decodeCharset(body, charset || (ct.type === "message" ? "utf-8" : null), { allowTail: false });
  };

  const HTTP_START_RESPONSE = /^HTTP\/([\d.]+)\s+(\d{3})(?:\s+(.*))?$/i;
  const HTTP_START_REQUEST = /^([A-Z]+)\s+(\S+)\s+HTTP\/([\d.]+)$/i;

  const parseHttpStart = (line) => {
    const resp = HTTP_START_RESPONSE.exec(line);
    if (resp) {
      return { kind: "response", version: resp[1], protocol: `HTTP/${resp[1]}`, status: parseInt(resp[2], 10), statusText: (resp[3] || "").trim(), startLine: line };
    }
    const req = HTTP_START_REQUEST.exec(line);
    if (req) {
      return { kind: "request", method: req[1], target: req[2], version: req[3], protocol: `HTTP/${req[3]}`, startLine: line };
    }
    return null;
  };

  const parseHttp = (bytes, ctx, hints, originalBytes) => {
    const b = bytes;
    const summaries = [];
    let rootPart = null;
    let pos = 0;
    // Skip a BOM and leading blank lines.
    if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) { pos = 3; }
    while (pos < b.length && (b[pos] === CR || b[pos] === LF)) { pos++; }
    for (let messageIndex = 0; messageIndex < MAX_HTTP_MESSAGES && pos < b.length; messageIndex++) {
      while (pos < b.length && (b[pos] === CR || b[pos] === LF)) { pos++; }
      if (pos >= b.length) { break; }
      const rest = b.subarray(pos);
      const launchEnd = Math.min(rest.length, 8192);
      let le = 0;
      while (le < launchEnd && rest[le] !== CR && rest[le] !== LF) { le++; }
      const startLineProbe = byteString(rest, 0, le);
      if (messageIndex > 0 && !parseHttpStart(startLineProbe)) { break; }
      if (messageIndex === 0 && !parseHttpStart(startLineProbe)) {
        ctx.warn(`HTTP dump does not begin with a recognisable HTTP start line`);
      }
      const split = findHeaderSplit(rest);
      let headerView, bodyView, bodyViewStart;
      if (split) {
        const headerEnd = Math.min(split.headerEnd, MAX_HEADER_BLOCK);
        if (split.headerEnd > MAX_HEADER_BLOCK) {
          ctx.warn(`HTTP header block is ${split.headerEnd} bytes; only the first ${MAX_HEADER_BLOCK} parsed`);
          ctx.state.truncated = true;
        }
        headerView = rest.subarray(0, headerEnd);
        bodyViewStart = split.bodyStart;
        bodyView = rest.subarray(split.bodyStart);
      } else {
        headerView = rest.subarray(0, Math.min(rest.length, MAX_HEADER_BLOCK));
        bodyViewStart = rest.length;
        bodyView = new Uint8Array(0);
        ctx.warn("HTTP dump has no blank line between headers and body");
      }
      // First line is the start line; headers begin after it.
      let firstLf = headerView.indexOf(LF);
      let startLineEnd = firstLf < 0 ? headerView.length : firstLf;
      let startLineContentEnd = startLineEnd;
      if (startLineContentEnd > 0 && headerView[startLineContentEnd - 1] === CR) { startLineContentEnd--; }
      const startLine = byteString(headerView, 0, startLineContentEnd).trim();
      const headerBytes = firstLf < 0 ? new Uint8Array(0) : headerView.subarray(firstLf + 1);
      const head = readHeaders(headerBytes, { baseOffset: pos + (firstLf < 0 ? 0 : firstLf + 1), warn: ctx.warn });
      if (head.truncated) { ctx.state.limited = true; }
      const headers = head.headers;
      const map = headerMap(headers);
      const start = parseHttpStart(startLine);
      const httpVersion = start ? start.version : "";
      const contentLengthRaw = S.trim(firstHeader(map, "content-length", ""));
      let contentLength = null;
      if (/^\d{1,12}$/.test(contentLengthRaw)) { contentLength = parseInt(contentLengthRaw, 10); }
      const teHeader = S.lower(headerValues(map, "transfer-encoding").join(","));
      const chunked = /\bchunked\b/.test(teHeader);
      const contentEncoding = S.lower(S.trim(firstHeader(map, "content-encoding", ""))) || null;

      // Framing first: decide how many bytes of bodyView belong to this message.
      let framedBody, consumed = 0, httpTail = null;
      if (chunked) {
        httpTail = decodeChunked(bodyView, LIMITS.bytes);
        framedBody = httpTail.bytes;
        consumed = httpTail.consumed;
        for (const w of httpTail.warnings) { ctx.warn(`HTTP: ${w}`); }
        if (httpTail.truncated) { ctx.state.truncated = true; }
        if (contentLength !== null && httpTail.consumed < contentLength) {
          // Chunked wins over Content-Length per RFC 7230; note the mismatch.
          ctx.warn("HTTP message has both Transfer-Encoding: chunked and a longer Content-Length; chunked wins");
        }
      } else if (contentLength !== null) {
        const take = Math.min(contentLength, bodyView.length);
        framedBody = bodyView.subarray(0, take);
        consumed = take;
        if (take < contentLength) {
          ctx.warn(`HTTP body is short: Content-Length says ${contentLength} bytes, ${take} present`);
          ctx.state.truncated = true;
        }
      } else {
        framedBody = bodyView;
        consumed = bodyView.length;
      }

      const cte = normalizeEncoding(firstHeader(map, "content-transfer-encoding", ""));
      const transferEncoding = cte || "8bit";
      const decoded = decodeTransferEx(framedBody, transferEncoding, LIMITS.bytes);
      if (decoded.truncated) {
        ctx.warn(`HTTP body: transfer decoding capped at ${LIMITS.bytes} bytes`);
        ctx.state.truncated = true;
      }
      if (decoded.warning) { ctx.warn(`HTTP body: ${decoded.warning}`); }
      const body = decoded.bytes;
      const canPass = PASSTHROUGH.has(transferEncoding);
      const bodyOffset = pos + bodyViewStart;
      const childOffsetBase = canPass && !chunked ? bodyOffset : pos;

      const ctHeader = firstHeader(map, "content-type", "");
      const ct = parseContentType(ctHeader);
      const disposition = parseDisposition(firstHeader(map, "content-disposition", ""));
      const charsetRaw = ct.params && ct.params.charset ? String(ct.params.charset) : null;
      const charset = charsetRaw ? (normalizeCharset(charsetRaw) || charsetRaw.slice(0, 40)) : null;
      const contentLocation = cleanLocation(firstHeader(map, "content-location", null));
      const contentBase = cleanLocation(firstHeader(map, "content-base", null));
      const contentId = cleanContentId(firstHeader(map, "content-id", null));
      const resolvedLocation = resolveLocation(contentLocation, contentBase || null);
      const isMultipart = ct.type === "multipart";
      const isMessage = ct.type === "message" && (ct.subtype === "rfc822" || ct.subtype === "global");
      const isText = isTextual(ct);
      const filenameRaw = (disposition && (disposition.params.filename || disposition.params.name)) || ct.params.name || null;
      const filename = safeFilename(filenameRaw);
      const id = messageIndex === 0 ? "root" : `root/http${messageIndex}`;
      const part = {
        id,
        depth: messageIndex === 0 ? 0 : 1,
        headers,
        headerMap: map,
        contentType: ct,
        disposition,
        transferEncoding,
        charset,
        body,
        text: bodyTextFor(body, ct, charset, ctx),
        children: [],
        contentLocation,
        contentBase,
        contentId,
        isMultipart,
        isMessage,
        isText,
        isAttachment: !!(disposition && (disposition.type === "attachment" || disposition.params.filename)) || (!isMultipart && !isMessage && ct.type === "application" && !isText && !contentId),
        size: body.length,
        offset: pos,
        filename,
        resolvedLocation,
        isExternal: false,
        isPartial: false,
      };
      if (isMultipart) {
        part.children = parseMultipartChildren(part, body, ctx, {
          depth: part.depth, childOffsetBase, effectiveBase: contentBase || null, boundary: ct.params.boundary || null,
        });
      } else if (isMessage) {
        part.children = parseNestedMessage(part, body, ctx, {
          depth: part.depth, bodyOffset, passthrough: canPass && !chunked, effectiveBase: contentBase || null,
        });
      }

      const host = S.trim(firstHeader(map, "host", ""));
      let url = null;
      if (start && start.kind === "request") {
        if (/^https?:\/\//i.test(start.target)) { url = start.target; }
        else if (host) { url = `http://${host}${start.target.startsWith("/") ? "" : "/"}${start.target}`; }
        else { url = start.target; }
      }
      const info = {
        index: messageIndex,
        startLine: S.ellipsis(startLine, 2000),
        kind: start ? start.kind : "unknown",
        protocol: start ? start.protocol : httpVersion,
        version: start ? start.version : "",
        method: start && start.method ? start.method : null,
        target: start && start.target ? S.ellipsis(start.target, 4096) : null,
        url: url ? S.ellipsis(url, 8192) : null,
        status: start && Number.isFinite(start.status) ? start.status : null,
        statusText: start && start.statusText ? S.ellipsis(start.statusText, 300) : "",
        headers,
        contentLength,
        chunked: !!chunked,
        contentEncoding,
        transferEncoding,
        contentType: ct.mime,
        bodyBytes: framedBody.length,
        decodedBytes: body.length,
        complete: httpTail ? httpTail.complete : true,
      };
      summaries.push(info);
      if (!rootPart) {
        rootPart = part;
        rootPart.httpMessage = info;
      } else {
        if (!Array.isArray(rootPart.children)) { rootPart.children = []; }
        rootPart.children.push(part);
      }
      // Advance. Content-Length/chunked tell us where the next message starts;
      // without either, this message owns the rest of the file.
      const nextPos = pos + bodyViewStart + consumed;
      if (nextPos <= pos) { break; }
      pos = nextPos;
      if (messageIndex + 1 >= MAX_HTTP_MESSAGES && pos < b.length) {
        const probe = byteString(b, pos, Math.min(b.length, pos + 200));
        if (parseHttpStart(probe.split(/\r\n|\n|\r/)[0].trim())) {
          ctx.warn(`HTTP dump has more than ${MAX_HTTP_MESSAGES} messages; the rest was skipped`);
          ctx.state.truncated = true;
        }
        break;
      }
      if (contentLength === null && !chunked) { break; }
    }
    if (!rootPart) {
      rootPart = fallbackPart(b, { id: "root", depth: 0, offset: 0 });
      ctx.warn("HTTP dump produced no parseable message");
      ctx.state.truncated = true;
    }
    const parts = [];
    walk(rootPart, (part) => { parts.push(part); });
    const { byId, byLocation } = buildByIdAndLocation(parts, ctx);
    const emptySnapshot = { from: "", subject: "", date: "", snapshotContentLocation: null, mimeVersion: "" };
    const first = summaries[0] || null;
    const meta = {
      subject: first ? (first.status !== null ? `${first.status} ${first.statusText}`.trim() : `${first.method || ""} ${first.target || ""}`.trim()) : "",
      from: first && first.kind === "request" ? (first.url || "") : "",
      to: "", cc: "", replyTo: "", date: "", messageId: "", mimeVersion: "",
      envelopeFrom: null, snapshotContentLocation: null,
    };
    const warnings = ctx.sink.done();
    return {
      kind: "http",
      root: rootPart,
      parts,
      byId,
      warnings,
      truncated: !!ctx.state.truncated,
      bytes: originalBytes,
      snapshot: emptySnapshot,
      meta,
      byLocation,
      http: first,
      httpMessages: summaries,
    };
  };

  // ---------------------------------------------------------------- HAR
  // A HAR is a JSON document. The raw JSON becomes the root part's text so no
  // URL or token can hide behind escaping or an unusual entry shape, and each
  // log entry becomes a child part with its request URL, headers and body.
  const MAX_HAR_POST_TEXT = 1024 * 1024;

  const harText = (value, max = 4096) => (value === null || value === undefined ? "" : S.ellipsis(String(value), max));

  const harHeaderList = (list, max = 400) => {
    const out = [];
    if (!Array.isArray(list)) { return out; }
    for (let i = 0; i < list.length && out.length < max; i++) {
      const h = list[i];
      if (!h || typeof h !== "object") { continue; }
      let name = S.trim(String(h.name === null || h.name === undefined ? "" : h.name)).slice(0, 200);
      if (!name) { continue; }
      const value = S.ellipsis(String(h.value === null || h.value === undefined ? "" : h.value), LIMITS.headerValue);
      out.push({ name, value, raw: `${name}: ${value}`, offset: -1, synthetic: true });
    }
    return out;
  };

  const harQuery = (list) => {
    const out = [];
    if (!Array.isArray(list)) { return out; }
    for (let i = 0; i < list.length && out.length < 200; i++) {
      const q = list[i];
      if (!q || typeof q !== "object") { continue; }
      out.push({ name: harText(q.name, 512), value: harText(q.value, 4096) });
    }
    return out;
  };

  const harEntrySummary = (entry, index) => {
    const req = entry && entry.request && typeof entry.request === "object" ? entry.request : {};
    const res = entry && entry.response && typeof entry.response === "object" ? entry.response : {};
    const content = res.content && typeof res.content === "object" ? res.content : {};
    const post = req.postData && typeof req.postData === "object" ? req.postData : null;
    let postOut = null;
    if (post) {
      let postText = typeof post.text === "string" ? post.text : "";
      if (postText.length > MAX_HAR_POST_TEXT) { postText = postText.slice(0, MAX_HAR_POST_TEXT); }
      const params = [];
      if (Array.isArray(post.params)) {
        for (let i = 0; i < post.params.length && params.length < 200; i++) {
          const p = post.params[i];
          if (!p || typeof p !== "object") { continue; }
          params.push({ name: harText(p.name, 512), value: harText(p.value, 4096), fileName: harText(p.fileName, 512), contentType: harText(p.contentType, 200) });
        }
      }
      postOut = { mimeType: harText(post.mimeType, 200), text: postText, params };
    }
    return {
      index,
      startedDateTime: harText(entry && entry.startedDateTime, 100),
      time: entry && Number.isFinite(entry.time) ? entry.time : null,
      request: {
        method: harText(req.method, 20),
        url: harText(req.url, 16384),
        httpVersion: harText(req.httpVersion, 40),
        queryString: harQuery(req.queryString),
        headerCount: Array.isArray(req.headers) ? Math.min(req.headers.length, 1000) : 0,
        cookieCount: Array.isArray(req.cookies) ? Math.min(req.cookies.length, 500) : 0,
        postData: postOut,
      },
      response: {
        status: Number.isFinite(res.status) ? res.status : null,
        statusText: harText(res.statusText, 300),
        httpVersion: harText(res.httpVersion, 40),
        mimeType: harText(content.mimeType, 200),
        encoding: harText(content.encoding, 40),
        size: Number.isFinite(content.size) ? content.size : null,
        compression: Number.isFinite(content.compression) ? content.compression : null,
        redirectURL: harText(res.redirectURL, 8192),
        headerCount: Array.isArray(res.headers) ? Math.min(res.headers.length, 1000) : 0,
        cookieCount: Array.isArray(res.cookies) ? Math.min(res.cookies.length, 500) : 0,
      },
      serverIPAddress: harText(entry && entry.serverIPAddress, 200),
      connection: harText(entry && entry.connection, 200),
    };
  };

  const parseHar = (bytes, ctx, hints, originalBytes) => {
    const jsonText = decodeCharset(bytes, "utf-8");
    const json = S.tryJson(jsonText);
    const emptySnapshot = { from: "", subject: "", date: "", snapshotContentLocation: null, mimeVersion: "" };
    if (!json || typeof json !== "object" || Array.isArray(json) || !json.log || typeof json.log !== "object") {
      ctx.warn("HAR JSON could not be parsed or has no log object");
      ctx.state.truncated = true;
      const root = fallbackPart(bytes, { id: "root", depth: 0, offset: 0 });
      root.contentType = { mime: "application/json", type: "application", subtype: "json", params: {} };
      root.isText = true;
      root.isAttachment = false;
      root.charset = "utf-8";
      root.text = S.ellipsis(jsonText, LIMITS.partText);
      const warnings = ctx.sink.done();
      return {
        kind: "har", root, parts: [root], byId: new Map(), warnings, truncated: true, bytes: originalBytes,
        snapshot: emptySnapshot, meta: { subject: "", from: "", to: "", cc: "", replyTo: "", date: "", messageId: "", mimeVersion: "", envelopeFrom: null, snapshotContentLocation: null },
        byLocation: new Map(), har: null,
      };
    }
    const log = json.log;
    const entries = Array.isArray(log.entries) ? log.entries : [];
    if (!Array.isArray(log.entries)) { ctx.warn("HAR log.entries is missing or not an array"); }
    ctx.state.parts = 1; // the root part below
    let rootText = jsonText;
    if (rootText.length > LIMITS.partText) {
      rootText = rootText.slice(0, LIMITS.partText);
      ctx.state.textTruncated++;
      ctx.state.truncated = true;
      ctx.state.limited = true;
    }
    const root = {
      id: "root", depth: 0, headers: [], headerMap: {},
      contentType: { mime: "application/json", type: "application", subtype: "json", params: {} },
      disposition: null, transferEncoding: "8bit", charset: "utf-8",
      body: bytes, text: rootText, children: [],
      contentLocation: null, contentBase: null, contentId: null,
      isMultipart: false, isMessage: false, isText: true, isAttachment: false,
      size: bytes.length, offset: 0, filename: null, resolvedLocation: null,
      isExternal: false, isPartial: false,
    };
    let kept = 0, skipped = 0;
    const entryLimit = Math.min(entries.length, MAX_HAR_ENTRIES);
    for (let i = 0; i < entryLimit; i++) {
      if (ctx.state.parts >= LIMITS.parts) {
        ctx.state.truncated = true;
        ctx.warnOnce("partcap", `MIME part cap reached (${LIMITS.parts}); remaining parts skipped`);
        break;
      }
      const entry = entries[i];
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) { skipped++; continue; }
      const req = entry.request && typeof entry.request === "object" ? entry.request : {};
      const res = entry.response && typeof entry.response === "object" ? entry.response : {};
      const content = res.content && typeof res.content === "object" ? res.content : {};
      const headers = harHeaderList(req.headers).concat(harHeaderList(res.headers));
      const map = headerMap(headers);
      let mimeHeader = typeof content.mimeType === "string" ? content.mimeType : "";
      if (!mimeHeader) {
        mimeHeader = typeof content.text === "string" && content.text.length ? "text/plain" : "application/octet-stream";
      }
      const ct = parseContentType(mimeHeader);
      let body;
      let transferEncoding = "8bit";
      if (typeof content.text === "string" && content.text.length) {
        if (S.lower(String(content.encoding || "")) === "base64") {
          const decoded = decodeBase64Bytes(content.text, LIMITS.bytes);
          body = decoded.bytes;
          transferEncoding = "base64";
          if (decoded.truncated) {
            ctx.warn(`HAR entry ${i}: base64 content capped at ${LIMITS.bytes} bytes`);
            ctx.state.truncated = true;
          }
        } else {
          body = S.utf8(content.text);
          if (body.length > LIMITS.bytes) {
            body = body.subarray(0, LIMITS.bytes);
            ctx.warn(`HAR entry ${i}: content capped at ${LIMITS.bytes} bytes`);
            ctx.state.truncated = true;
          }
        }
      } else {
        body = new Uint8Array(0);
      }
      const charsetRaw = ct.params && ct.params.charset ? String(ct.params.charset) : null;
      const charset = charsetRaw ? (normalizeCharset(charsetRaw) || charsetRaw.slice(0, 40)) : null;
      const part = {
        id: `root/${i}`,
        depth: 1,
        headers,
        headerMap: map,
        contentType: ct,
        disposition: null,
        transferEncoding,
        charset,
        body,
        text: bodyTextFor(body, ct, charset, ctx),
        children: [],
        contentLocation: harText(req.url, 16384) || null,
        contentBase: null,
        contentId: null,
        isMultipart: false,
        isMessage: false,
        isText: isTextual(ct),
        isAttachment: false,
        size: body.length,
        offset: -1,
        filename: null,
        resolvedLocation: harText(req.url, 16384) || null,
        isExternal: false,
        isPartial: false,
        har: harEntrySummary(entry, i),
      };
      ctx.state.parts++;
      root.children.push(part);
      kept++;
    }
    const beyondLimit = entries.length - entryLimit;
    if (beyondLimit > 0) {
      ctx.state.truncated = true;
      ctx.warn(`HAR has ${entries.length} entries; only the first ${entryLimit} were read`);
    }
    if (skipped) { ctx.warn(`${skipped} HAR entr${skipped === 1 ? "y was" : "ies were"} not an object and skipped`); }
    const version = harText(log.version, 40);
    const creator = log.creator && typeof log.creator === "object"
      ? { name: harText(log.creator.name, 200), version: harText(log.creator.version, 100) }
      : null;
    const browser = log.browser && typeof log.browser === "object"
      ? { name: harText(log.browser.name, 200), version: harText(log.browser.version, 100) }
      : null;
    const harInfo = {
      version,
      creator,
      browser,
      pages: Array.isArray(log.pages) ? Math.min(log.pages.length, 1000) : 0,
      entries: entries.length,
      entriesKept: kept,
    };
    root.har = harInfo;
    const parts = [];
    walk(root, (part) => { parts.push(part); });
    const { byId, byLocation } = buildByIdAndLocation(parts, ctx);
    if (ctx.state.textTruncated) {
      ctx.warn(`${ctx.state.textTruncated} text part${ctx.state.textTruncated === 1 ? "" : "s"} capped at ${LIMITS.partText} bytes`);
    }
    const warnings = ctx.sink.done();
    return {
      kind: "har",
      root,
      parts,
      byId,
      warnings,
      truncated: !!ctx.state.truncated,
      bytes: originalBytes,
      snapshot: emptySnapshot,
      meta: {
        subject: `HAR ${version}`.trim(),
        from: creator ? creator.name : "",
        to: "", cc: "", replyTo: "", date: "", messageId: "", mimeVersion: "",
        envelopeFrom: null, snapshotContentLocation: null,
      },
      byLocation,
      har: harInfo,
    };
  };

  // ---------------------------------------------------------------- parse
  // parse() is the only door the rest of the extension needs. It sniffs unless
  // told what the file is, caps the input once, and catches everything.
  const parse = (rawBytes, opts = {}) => {
    const options = opts && typeof opts === "object" ? opts : {};
    let originalBytes = 0;
    let input;
    try {
      input = asInputBytes(rawBytes);
      originalBytes = input.length;
    } catch {
      input = new Uint8Array(0);
    }
    let bytes = input;
    let truncatedInput = false;
    if (bytes.length > LIMITS.bytes) {
      bytes = bytes.subarray(0, LIMITS.bytes);
      truncatedInput = true;
    }
    const metaObj = {};
    if (options.meta && typeof options.meta === "object") { Object.assign(metaObj, options.meta); }
    else if (typeof options.meta === "string") { metaObj.name = options.meta; }
    if (options.name) { metaObj.name = options.name; }
    if (options.filename) { metaObj.filename = options.filename; }
    if (options.mime) { metaObj.mime = options.mime; }
    if (options.url) { metaObj.url = options.url; }
    const hints = metaHints(metaObj);
    const requestedRaw = S.lower(S.trim(String(options.kind || "")));
    const requestedKind = ["eml", "mhtml", "http", "har"].includes(requestedRaw) ? requestedRaw : "";
    let sniffResult = null;
    try { sniffResult = sniff(bytes, metaObj); } catch { sniffResult = null; }
    const sniffKind = sniffResult && (sniffResult.kind === "eml" || sniffResult.kind === "mhtml") ? sniffResult.kind : "";
    let format;
    if (requestedKind === "http" || requestedKind === "har") { format = requestedKind; }
    else if (requestedKind === "eml" || requestedKind === "mhtml") { format = "mime"; }
    else if (sniffResult && (sniffResult.kind === "http" || sniffResult.kind === "har")) { format = sniffResult.kind; }
    else { format = "mime"; }
    const ctx = makeEntityContext(options);
    if (truncatedInput) {
      ctx.warn(`input truncated to ${LIMITS.bytes} bytes (was ${originalBytes})`);
      ctx.state.truncated = true;
    }
    if (options.kind && !requestedKind && format !== "mime") {
      ctx.warn(`unknown requested kind "${S.ellipsis(String(options.kind), 40)}"; sniffed instead`);
    }
    try {
      let result;
      if (format === "http") { result = parseHttp(bytes, ctx, hints, originalBytes); }
      else if (format === "har") { result = parseHar(bytes, ctx, hints, originalBytes); }
      else {
        const hintKind = sniffKind || (requestedKind === "mhtml" ? "mhtml" : requestedKind === "eml" ? "eml" : "");
        result = parseMime(bytes, ctx, hints, hintKind, requestedKind, originalBytes);
      }
      if (truncatedInput) { result.truncated = true; }
      if (!result.bytes && originalBytes) { result.bytes = originalBytes; }
      return result;
    } catch (err) {
      const detail = err && err.message ? String(err.message) : "unknown failure";
      ctx.warn(`parse failed: ${detail}`);
      const root = fallbackPart(bytes, { id: "root", depth: 0, offset: 0 });
      try {
        if (looksUtf8(bytes)) {
          root.isText = true;
          root.text = decodeCharset(bytes.subarray(0, Math.min(bytes.length, LIMITS.partText)), "utf-8");
          root.contentType = { mime: "text/plain", type: "text", subtype: "plain", params: {} };
        }
      } catch { /* the fallback is already usable */ }
      const warnings = ctx.sink.done();
      return {
        kind: requestedKind === "http" || requestedKind === "har" ? requestedKind : (sniffKind || (requestedKind === "mhtml" ? "mhtml" : "eml")),
        root,
        parts: [root],
        byId: new Map(),
        warnings,
        truncated: true,
        bytes: originalBytes,
        snapshot: { from: "", subject: "", date: "", snapshotContentLocation: null, mimeVersion: "" },
        meta: { subject: "", from: "", to: "", cc: "", replyTo: "", date: "", messageId: "", mimeVersion: "", envelopeFrom: null, snapshotContentLocation: null },
        byLocation: new Map(),
      };
    }
  };

  return Object.freeze({
    VERSION: "1.0.0",
    sniff,
    parse,
    decodeTransfer,
    decodeTransferEx,
    decodeBase64Bytes,
    decodeQuotedPrintable,
    decodeUuencode,
    decodeChunked,
    decodeWords,
    decodeCharset,
    detectCharset,
    normalizeCharset,
    validUtf8,
    parseHeaders,
    readHeaders,
    headerMap,
    headerValues,
    firstHeader,
    decodedHeader,
    parseContentType,
    parseDisposition,
    parseParams: (value) => parseParams(splitStructured(value), 0),
    splitMultipart,
    splitMultipartRanges,
    walk,
    cidMap,
    resolveLocation,
    findHeaderSplit,
    metaHints,
  });
})();
