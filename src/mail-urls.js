// ==========================================================================
// EVIL MAIL — URLs, read as hostile text
// Everything here treats an address as a claim, not a destination. Nothing is
// fetched, resolved or executed: a URL is a string with parts, and the parts
// are where the secrets live. The browser's URL parser is the only authority
// we consult, and only for grammar, never for traffic.
// ==========================================================================
const EvilUrls = (() => {
  "use strict";

  const S = EvilShared;
  const L = S.LIMITS;

  // The schemes a mail archive can usefully leak. `javascript:` and friends
  // are kept because a mail body that carries one is a finding in itself; the
  // classifier decides what to say about it. Anything else (`about:`, `urn:`)
  // is recorded by parse() but not hunted for in free text.
  const KEEP = new Set(["http", "https", "ftp", "ftps", "mailto", "tel", "sms", "cid", "data", "javascript", "vbscript", "blob", "file"]);
  const HOSTLESS = new Set(["mailto", "tel", "sms", "cid", "data", "javascript", "vbscript", "blob", "file", "about", "urn"]);

  // A URL that ends a sentence keeps the full stop. These are the marks we
  // take back, in ASCII and the full-width forms that arrive from East Asian
  // mail clients and copy-paste.
  const TRAIL = /[.,;:!?'"*。，、；：！？）】》」』”’]/;
  const TRAIL_UNICODE = /[。，、；：！？）】》」』”’]/;

  // Characters that end a candidate. Angle brackets are markup, quotes are
  // delimiters, and the zero-width/bidi family is where hostile text hides a
  // boundary from a human reader.
  const STOP = /[\s\u0000-\u001f\u007f-\u009f"'<>`\\^{}|\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/;

  // The same set, minus the bracket characters a URL may legitimately hold.
  // Used by the free-text scanner, which lets balanced brackets through and
  // trims the unbalanced ones afterwards.
  const STOP_TEXT = /[\s\u0000-\u001f\u007f-\u009f"'<>`\\^{}|\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/;

  const SCHEME = /^[a-z][a-z0-9+.-]*:/i;
  // The browser removes ASCII tabs and newlines before it parses an address,
  // so `java\nscript:` is `javascript:`. The hunt pattern allows those three
  // characters between the letters of a scheme; the token scanner keeps them
  // only inside the matched scheme, never in the path.
  const GAP = "[\\t\\n\\r]*";
  const obf = (word) => word.split("").map((c) => c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(GAP);
  const schemeObf = (word) => `${obf(word)}${GAP}:`;
  const MASTER = new RegExp(
    "(?:" +
    `${obf("http")}${GAP}s?${GAP}:${GAP}\\/${GAP}\\/|` +
    `${obf("ftp")}${GAP}s?${GAP}:${GAP}\\/${GAP}\\/|` +
    ["mailto", "tel", "sms", "cid", "data", "javascript", "vbscript", "blob", "file"].map(schemeObf).join("|") +
    `|\\b${obf("www")}${GAP}\\.` +
    ")",
    "gi"
  );

  const MAX_CANDIDATE = 512 * 1024;   // one absurd data: URI must not become the report
  const MAX_CHAIN = 32;               // decode tokens kept per hit
  const MAX_JSON_DEPTH = 64;

  const baseOf = (value) => {
    const b = S.trim(value || "");
    return b && SCHEME.test(b) || b.startsWith("//") ? b : b && !/\s/.test(b) ? b : "";
  };

  const trimCtl = (value) => String(value == null ? "" : value)
    .replace(/^[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+/, "")
    .replace(/[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+$/, "");

  // URL parsing strips tabs and newlines wherever they sit, and trims C0
  // controls and spaces at the ends. `java&NewLine;script:` relies on that.
  const cleanUrlInput = (value) => String(value == null ? "" : value)
    .replace(/[\t\n\r]/g, "")
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "")
    .replace(/^[\u0000-\u0020\u007f-\u009f]+|[\u0000-\u0020\u007f-\u009f]+$/g, "");

  const chainAdd = (chain, token) => {
    if (!token || chain.length >= MAX_CHAIN) { return chain; }
    if (!chain.includes(token)) { chain.push(token); }
    return chain;
  };

  const chainMerge = (...lists) => {
    const out = [];
    for (const list of lists) {
      if (!list) { continue; }
      for (const token of list) { chainAdd(out, token); }
    }
    return out;
  };

  const usefulScheme = (scheme) => KEEP.has(String(scheme || "").toLowerCase());

  // ---------------------------------------------------------------- entities
  // Named references that can change the meaning of an address. The full HTML
  // list is enormous and mostly typography; these are the ones that can make a
  // URL out of something that did not look like one, plus the ordinary text
  // ones that show up in subjects and bodies.
  const NAMED = Object.create(null);
  for (const [name, value] of [
    ["amp", "&"], ["AMP", "&"], ["lt", "<"], ["LT", "<"], ["gt", ">"], ["GT", ">"],
    ["quot", '"'], ["QUOT", '"'], ["apos", "'"], ["colon", ":"], ["semi", ";"], ["sol", "/"], ["bsol", "\\"],
    ["quest", "?"], ["num", "#"], ["equals", "="], ["percnt", "%"], ["plus", "+"], ["commat", "@"],
    ["dollar", "$"], ["ast", "*"], ["lpar", "("], ["rpar", ")"], ["lsqb", "["], ["rsqb", "]"],
    ["lcub", "{"], ["rcub", "}"], ["period", "."], ["comma", ","], ["excl", "!"], ["lowbar", "_"],
    ["verbar", "|"], ["vert", "|"], ["tilde", "~"], ["hyphen", "-"], ["dash", "-"], ["nbsp", "\u00a0"],
    ["NewLine", "\n"], ["newline", "\n"], ["Tab", "\t"], ["tab", "\t"], ["thinsp", "\u2009"], ["ensp", "\u2002"], ["emsp", "\u2003"],
    ["zwj", "\u200d"], ["zwnj", "\u200c"], ["lrm", "\u200e"], ["rlm", "\u200f"], ["shy", "\u00ad"],
    ["copy", "\u00a9"], ["reg", "\u00ae"], ["trade", "\u2122"], ["hellip", "\u2026"], ["mdash", "\u2014"], ["ndash", "\u2013"],
    ["lsquo", "\u2018"], ["rsquo", "\u2019"], ["ldquo", "\u201c"], ["rdquo", "\u201d"], ["laquo", "\u00ab"], ["raquo", "\u00bb"],
    ["times", "\u00d7"], ["divide", "\u00f7"], ["deg", "\u00b0"], ["euro", "\u20ac"], ["pound", "\u00a3"], ["yen", "\u00a5"],
    ["cent", "\u00a2"], ["sect", "\u00a7"], ["para", "\u00b6"], ["middot", "\u00b7"], ["bull", "\u2022"], ["dagger", "\u2020"],
    ["Dagger", "\u2021"], ["permil", "\u2030"], ["prime", "\u2032"], ["Prime", "\u2033"], ["frasl", "\u2044"],
    ["image", "\u2111"], ["weierp", "\u2118"], ["real", "\u211c"], ["alefsym", "\u2135"], ["larr", "\u2190"], ["uarr", "\u2191"],
    ["rarr", "\u2192"], ["darr", "\u2193"], ["harr", "\u2194"], ["crarr", "\u21b5"], ["lArr", "\u21d0"], ["uArr", "\u21d1"],
    ["rArr", "\u21d2"], ["dArr", "\u21d3"], ["hArr", "\u21d4"], ["forall", "\u2200"], ["part", "\u2202"], ["exist", "\u2203"],
    ["empty", "\u2205"], ["nabla", "\u2207"], ["isin", "\u2208"], ["notin", "\u2209"], ["ni", "\u220b"], ["prod", "\u220f"],
    ["sum", "\u2211"], ["minus", "\u2212"], ["lowast", "\u2217"], ["radic", "\u221a"], ["prop", "\u221d"], ["infin", "\u221e"],
    ["ang", "\u2220"], ["and", "\u2227"], ["or", "\u2228"], ["cap", "\u2229"], ["cup", "\u222a"], ["int", "\u222b"],
    ["there4", "\u2234"], ["sim", "\u223c"], ["cong", "\u2245"], ["asymp", "\u2248"], ["ne", "\u2260"], ["equiv", "\u2261"],
    ["le", "\u2264"], ["ge", "\u2265"], ["sub", "\u2282"], ["sup", "\u2283"], ["nsub", "\u2284"], ["sube", "\u2286"],
    ["supe", "\u2287"], ["oplus", "\u2295"], ["otimes", "\u2297"], ["perp", "\u22a5"], ["sdot", "\u22c5"], ["lceil", "\u2308"],
    ["rceil", "\u2309"], ["lfloor", "\u230a"], ["rfloor", "\u230b"], ["lang", "\u2329"], ["rang", "\u232a"], ["loz", "\u25ca"],
    ["spades", "\u2660"], ["clubs", "\u2663"], ["hearts", "\u2665"], ["diams", "\u2666"], ["check", "\u2713"], ["cross", "\u2717"],
    ["star", "\u2606"], ["phone", "\u260e"], ["female", "\u2640"], ["male", "\u2642"],
  ]) {
    if (!(name in NAMED)) { NAMED[name] = value; }
  }

  // Windows-1252 references in the C1 range. HTML5 maps 0x80-0x9F through this
  // table because a generation of pages was written in that encoding.
  const CP1252 = {
    0x80: "\u20ac", 0x82: "\u201a", 0x83: "\u0192", 0x84: "\u201e", 0x85: "\u2026",
    0x86: "\u2020", 0x87: "\u2021", 0x88: "\u02c6", 0x89: "\u2030", 0x8a: "\u0160",
    0x8b: "\u2039", 0x8c: "\u0152", 0x8e: "\u017d", 0x91: "\u2018", 0x92: "\u2019",
    0x93: "\u201c", 0x94: "\u201d", 0x95: "\u2022", 0x96: "\u2013", 0x97: "\u2014",
    0x98: "\u02dc", 0x99: "\u2122", 0x9a: "\u0161", 0x9b: "\u203a", 0x9c: "\u0153",
    0x9e: "\u017e", 0x9f: "\u0178",
  };

  const ENTITY_RX = /&(?:#[xX][0-9a-fA-F]{1,8}|#[0-9]{1,8}|[A-Za-z][A-Za-z0-9]{1,31});?/g;

  // One pass over the text, with a record of every replacement. The edits are
  // what lets a hit point back at the bytes that were really in the archive:
  // offsets stay in the original string even though matching happens on the
  // decoded copy.
  const decodeEntitiesMapped = (input) => {
    const src = String(input == null ? "" : input);
    if (src.indexOf("&") < 0) { return { text: src, chain: [], edits: [], rawLength: src.length }; }
    const edits = [], chain = [];
    let out = "", last = 0, m;
    ENTITY_RX.lastIndex = 0;
    while ((m = ENTITY_RX.exec(src))) {
      const token = m[0];
      const semi = token.endsWith(";");
      const body = token.slice(1, semi ? -1 : undefined);
      let rep = null;
      if (body[0] === "#") {
        const hex = body[1] === "x" || body[1] === "X";
        const digits = body.slice(hex ? 2 : 1);
        if (!digits) { continue; }
        let cp = parseInt(digits, hex ? 16 : 10);
        // A bare numeric reference is only safe when the next character is not
        // part of a word; otherwise `&#38;` and `&#38x` become the same thing.
        if (!semi && /[A-Za-z0-9]/.test(src[m.index + token.length] || "")) { continue; }
        if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) { cp = 0xfffd; }
        if (cp === 0) { cp = 0xfffd; }
        rep = CP1252[cp] || String.fromCodePoint(cp);
      } else {
        // Named references without a semicolon are left alone on purpose: in a
        // query string `&amp=1` is a parameter named "amp", not an ampersand.
        if (!semi) { continue; }
        const name = body.toLowerCase();
        if (name in NAMED) { rep = NAMED[name]; }
        else if (body in NAMED) { rep = NAMED[body]; }
      }
      if (rep === null) { continue; }
      if (m.index < last) { continue; }
      out += src.slice(last, m.index) + rep;
      edits.push({
        out: out.length - rep.length,
        raw: m.index,
        outLen: rep.length,
        rawLen: token.length,
        token,
        soft: /^[\t\n\r]$/.test(rep),
      });
      chainAdd(chain, token);
      last = m.index + token.length;
    }
    if (!edits.length) { return { text: src, chain: [], edits: [], rawLength: src.length }; }
    out += src.slice(last);
    let delta = 0;
    for (const edit of edits) {
      edit.deltaBefore = delta;
      delta += edit.rawLen - edit.outLen;
    }
    return { text: out, chain, edits, rawLength: src.length };
  };

  // Offsets from the decoded copy back to the original. Hits arrive in order,
  // but the binary search keeps random access cheap for nested and JSON work.
  const mapperFor = (edits, rawLength) => {
    if (!edits.length) {
      return {
        rawStart: (p) => Math.max(0, Math.min(rawLength, p)),
        rawEnd: (p) => Math.max(0, Math.min(rawLength, p)),
        chainIn: () => [],
      };
    }
    const lastWithOutAtOrBefore = (p) => {
      let lo = 0, hi = edits.length - 1, best = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (edits[mid].out <= p) { best = mid; lo = mid + 1; } else { hi = mid - 1; }
      }
      return best;
    };
    const lastWithOutBefore = (p) => {
      let lo = 0, hi = edits.length - 1, best = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (edits[mid].out < p) { best = mid; lo = mid + 1; } else { hi = mid - 1; }
      }
      return best;
    };
    const rawStart = (p) => {
      const i = lastWithOutAtOrBefore(p), edit = i >= 0 ? edits[i] : null;
      if (edit && p < edit.out + edit.outLen) { return edit.raw + Math.max(0, p - edit.out); }
      const delta = edit ? edit.deltaBefore + edit.rawLen - edit.outLen : 0;
      return Math.max(0, Math.min(rawLength, p + delta));
    };
    const rawEnd = (p) => {
      const i = lastWithOutBefore(p), edit = i >= 0 ? edits[i] : null;
      if (edit && p <= edit.out + edit.outLen) { return edit.raw + edit.rawLen; }
      const delta = edit ? edit.deltaBefore + edit.rawLen - edit.outLen : 0;
      return Math.max(0, Math.min(rawLength, p + delta));
    };
    const chainIn = (rawFrom, rawTo) => {
      const out = [];
      for (const edit of edits) {
        if (edit.raw >= rawFrom && edit.raw + edit.rawLen <= rawTo) { chainAdd(out, edit.token); }
        if (edit.raw > rawTo) { break; }
      }
      return out;
    };
    return { rawStart, rawEnd, chainIn };
  };

  const decodeEntities = (text) => {
    const d = decodeEntitiesMapped(text);
    return { text: d.text, chain: d.chain };
  };

  // ---------------------------------------------------------------- percent
  // Percent decoding is done in runs of %XX bytes, never one byte at a time,
  // so a UTF-8 sequence survives. A run that is not valid UTF-8 is read as
  // Latin-1, which is what a decade of mail clients actually meant.
  const utf8Strict = (() => {
    try { return new TextDecoder("utf-8", { fatal: true }); } catch { return null; }
  })();

  const bytesToText = (bytes) => {
    if (utf8Strict) {
      try { return utf8Strict.decode(bytes); } catch { /* fall through to Latin-1 */ }
    }
    let s = "";
    for (const b of bytes) { s += String.fromCharCode(b); }
    return s;
  };

  const hexPair = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
  const hexValue = (c) => (c <= 57 ? c - 48 : (c | 32) - 87);

  // The token shown in a decode chain. `%253D` is one token even though the
  // first pass only eats `%25`: the rest is the next layer, and showing the
  // whole thing is how a reader sees "this was encoded twice".
  const chainTokenFor = (value, at, run, decoded) => {
    if (decoded !== "%") { return run; }
    let end = at + run.length, extra = "";
    while (end + 2 <= value.length && hexPair(value.charCodeAt(end)) && hexPair(value.charCodeAt(end + 1)) && extra.length < 16) {
      extra += value.slice(end, end + 2);
      end += 2;
      const candidate = run + extra;
      try {
        const test = decodeURIComponent(candidate);
        if (!test.includes("%")) { break; }
      } catch {
        extra = extra.slice(0, -2);
        break;
      }
    }
    return run + extra;
  };

  const decodeOnce = (value, chain) => {
    const src = String(value);
    if (src.indexOf("%") < 0) { return src; }
    let out = "", i = 0;
    while (i < src.length) {
      if (src.charCodeAt(i) === 37 && i + 2 < src.length && hexPair(src.charCodeAt(i + 1)) && hexPair(src.charCodeAt(i + 2))) {
        const runStart = i;
        const bytes = [];
        while (i + 2 < src.length && src.charCodeAt(i) === 37 && hexPair(src.charCodeAt(i + 1)) && hexPair(src.charCodeAt(i + 2))) {
          bytes.push(hexValue(src.charCodeAt(i + 1)) * 16 + hexValue(src.charCodeAt(i + 2)));
          i += 3;
        }
        const decoded = bytesToText(Uint8Array.from(bytes));
        const run = src.slice(runStart, i);
        chainAdd(chain, chainTokenFor(src, runStart, run, decoded));
        out += decoded;
        continue;
      }
      out += src[i];
      i++;
    }
    return out;
  };

  const percentDecode = (value, rounds = L.decodeRounds) => {
    let current = String(value == null ? "" : value);
    const chain = [];
    const limit = S.clamp(Number.isFinite(rounds) ? Math.floor(rounds) : L.decodeRounds, 0, L.decodeRounds);
    if (!current.includes("%") || !limit) {
      return { value: current, chain, stable: !/%(?:[0-9a-f]{2})/i.test(current) };
    }
    // `%25` is the one sequence that can keep producing work after a pass. The
    // round ceiling and the equality check stop a crafted `%252525...` chain
    // from turning into a loop.
    for (let round = 0; round < limit; round++) {
      const next = decodeOnce(current, chain);
      if (next === current) { return { value: current, chain, stable: true }; }
      current = next;
      if (!/%(?:[0-9a-f]{2})/i.test(current)) { return { value: current, chain, stable: true }; }
    }
    return { value: current, chain, stable: !/%(?:[0-9a-f]{2})/i.test(current) };
  };

  const paramDecode = (value) => percentDecode(String(value).replace(/\+/g, " "), L.decodeRounds);

  // ---------------------------------------------------------------- params
  // Split on both separators the web has used. Empty values and duplicates
  // stay: `?a=&a=1` is two facts, not one.
  const parseParams = (query) => {
    const q = String(query == null ? "" : query).replace(/^[?#]/, "");
    if (!q) { return []; }
    const out = [];
    for (const piece of q.split(/[&;]/)) {
      if (!piece) { continue; }
      const eq = piece.indexOf("=");
      const rawName = eq < 0 ? piece : piece.slice(0, eq);
      const rawValue = eq < 0 ? "" : piece.slice(eq + 1);
      out.push({
        name: paramDecode(rawName).value,
        value: paramDecode(rawValue).value,
        rawName,
        rawValue,
      });
      if (out.length >= L.params) { break; }
    }
    return out;
  };

  // Fragments carry tokens too. Three shapes matter: a plain parameter list,
  // an OAuth-style `#access_token=...`, and a hash router that puts a query
  // behind a path (`#/route?token=...`).
  const parseHashParams = (fragment) => {
    let f = String(fragment == null ? "" : fragment);
    if (!f) { return []; }
    if (f[0] === "?") { f = f.slice(1); }
    else if (f.includes("?")) {
      const q = f.indexOf("?");
      const before = f.slice(0, q);
      if (!before.includes("=")) { f = f.slice(q + 1); }
    }
    if (!/[=&]/.test(f)) { return []; }
    return parseParams(f);
  };

  // ---------------------------------------------------------------- parse
  const isValid = (parts) => {
    const scheme = parts.scheme;
    if (!scheme) { return false; }
    if (HOSTLESS.has(scheme)) {
      if (scheme === "data") { return parts.href.length > "data:".length; }
      if (scheme === "file") { return parts.path.length > 0 || !!parts.host; }
      return parts.href.length > scheme.length + 1;
    }
    if (scheme === "http" || scheme === "https" || scheme === "ftp" || scheme === "ftps") { return !!parts.host; }
    return !!parts.host || parts.path.length > 0;
  };

  const parse = (value, base) => {
    const out = {
      href: "", scheme: "", host: "", port: "", path: "", query: "", fragment: "",
      params: [], hashParams: [], valid: false,
    };
    let raw = String(value == null ? "" : value);
    if (!raw.trim()) { return out; }
    // A whole value wrapped in angle brackets is an autolink, not markup.
    raw = raw.trim();
    if (raw.length > 2 && raw[0] === "<" && raw[raw.length - 1] === ">") { raw = raw.slice(1, -1).trim(); }
    const decoded = decodeEntitiesMapped(raw);
    let text = cleanUrlInput(decoded.text);
    if (!text) { out.href = raw; return out; }
    let b = baseOf(base);
    if (/^www\./i.test(text)) { text = `http://${text}`; }
    // A protocol-relative address with no base still needs a scheme. `https:`
    // is not a valid base URL by itself, so the scheme is prefixed instead.
    else if (text.startsWith("//") && !b) { text = `https:${text}`; }
    const u = S.urlOf(text, b || undefined);
    if (!u) { out.href = text; return out; }
    out.href = u.href;
    out.scheme = S.lower(u.protocol.replace(/:$/, ""));
    out.host = u.hostname ? S.lower(u.hostname).replace(/\.$/, "") : "";
    out.port = u.port || "";
    out.path = u.pathname || "";
    out.query = (u.search || "").replace(/^\?/, "");
    out.fragment = (u.hash || "").replace(/^#/, "");
    out.params = parseParams(out.query);
    out.hashParams = parseHashParams(out.fragment);
    out.valid = isValid(out);
    return out;
  };

  // ---------------------------------------------------------------- identity
  // Two spellings of the same address should collapse for counting, but a
  // fragment is not decoration: `#access_token=` is the whole point. So the
  // canonical form drops the fragment and the key puts it back.
  const canonical = (hit) => {
    const value = typeof hit === "string" ? hit : hit && (hit.url || hit.href || hit.raw) || "";
    return S.canonicalUrl(value) || S.trim(value);
  };

  const key = (hit) => {
    const value = typeof hit === "string" ? hit : hit && (hit.url || hit.href || hit.raw) || "";
    const c = canonical(hit);
    if (!c) { return S.trim(value); }
    const parts = parse(value);
    return parts.fragment ? `${c}\u0001#${parts.fragment}` : c;
  };

  const dedupe = (hits) => S.uniqBy(hits, key);

  // ---------------------------------------------------------------- output helpers
  const hitOf = (parsed, raw, start, end, how, chain, base) => ({
    url: parsed.href,
    raw,
    start,
    end,
    how,
    decodedFrom: chain || [],
    base: base || null,
  });

  // ---------------------------------------------------------------- free text
  const looksUrlish = (value) => {
    const t = trimCtl(value);
    if (!t) { return false; }
    const m = /^([a-z][a-z0-9+.-]*):/i.exec(t);
    if (m) { return usefulScheme(m[1]); }
    if (/^www\./i.test(t)) { return true; }
    if (t.startsWith("//")) { return true; }
    if (/^\/[^\s/]/.test(t)) { return true; }
    if (/^\.{1,2}\/[^\s]/.test(t)) { return true; }
    return false;
  };

  // The end of a candidate, with the punctuation a sentence added taken back
  // off. Brackets only lose their tail when they are unbalanced, so
  // `.../Foo_(bar)` keeps its closing parenthesis and `(see https://x)` does
  // not keep the sentence's.
  const trimCandidate = (value) => {
    let end = value.length;
    let openR = 0, closeR = 0, openS = 0, closeS = 0, openC = 0, closeC = 0;
    for (let i = 0; i < end; i++) {
      const c = value[i];
      if (c === "(") { openR++; } else if (c === ")") { closeR++; }
      else if (c === "[") { openS++; } else if (c === "]") { closeS++; }
      else if (c === "{") { openC++; } else if (c === "}") { closeC++; }
    }
    while (end > 0) {
      const c = value[end - 1];
      if (c === ")" && closeR > openR) { closeR--; end--; continue; }
      if (c === "]" && closeS > openS) { closeS--; end--; continue; }
      if (c === "}" && closeC > openC) { closeC--; end--; continue; }
      if (TRAIL.test(c)) { end--; continue; }
      break;
    }
    return end;
  };

  // Walk one candidate from its first character. The master regex found the
  // beginning; this decides where the token stops, which is the part a regex
  // alone always gets wrong.
  const scanUrlAt = (text, at, minEnd) => {
    let end = at;
    const limit = Math.min(text.length, at + MAX_CANDIDATE);
    while (end < limit) {
      const c = text[end];
      if (end < minEnd) {
        // Inside the scheme only tabs/newlines are tolerated, because the URL
        // parser strips those. Anything else still ends the candidate.
        if (c === "\t" || c === "\n" || c === "\r") { end++; continue; }
        if (STOP_TEXT.test(c)) { break; }
        end++;
        continue;
      }
      if (STOP_TEXT.test(c)) { break; }
      end++;
    }
    const cut = trimCandidate(text.slice(at, end));
    if (cut <= 0) { return null; }
    const raw = text.slice(at, at + cut);
    const value = /^www\./i.test(raw) ? `http://${raw}` : raw;
    return { value, raw, end: at + cut };
  };

  const boundaryOk = (text, at, matched) => {
    const prev = at > 0 ? text[at - 1] : "";
    const plain = matched.replace(/[\t\n\r]/g, "");
    if (/^www\./i.test(plain)) { return !/[A-Za-z0-9_.-]/.test(prev); }
    return !/[A-Za-z0-9_]/.test(prev);
  };

  // The public text scanner. It reads the entity-decoded copy so `&colon;`
  // cannot hide a scheme, but every hit points back at the original offsets.
  const extract = (text, ctx) => {
    const src = String(text == null ? "" : text);
    const c = typeof ctx === "string" ? { base: ctx } : ctx && typeof ctx === "object" ? ctx : {};
    const base = baseOf(c.base);
    const how = c.how || "plain";
    const cap = Math.max(0, Math.min(Number.isFinite(c.max) ? c.max : L.urls, L.urls));
    const hits = [];
    if (!src || !cap) { return hits; }
    const decoded = decodeEntitiesMapped(src);
    const map = mapperFor(decoded.edits, src.length);
    const scan = decoded.text;
    const rx = new RegExp(MASTER.source, "gi");
    let m;
    while ((m = rx.exec(scan))) {
      if (hits.length >= cap) { break; }
      const at = m.index;
      if (!boundaryOk(scan, at, m[0])) { rx.lastIndex = at + 1; continue; }
      const token = scanUrlAt(scan, at, at + m[0].length);
      if (!token) { rx.lastIndex = at + 1; continue; }
      const parsed = parse(token.value, base);
      if (!parsed.valid || !usefulScheme(parsed.scheme)) {
        rx.lastIndex = Math.max(at + m[0].length, token.end);
        continue;
      }
      const rawStart = map.rawStart(at);
      const rawEnd = map.rawEnd(token.end);
      const raw = src.slice(rawStart, rawEnd);
      const chain = map.chainIn(rawStart, rawEnd);
      if (/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/.test(raw)) { chainAdd(chain, "bidi"); }
      hits.push(hitOf(parsed, raw, rawStart, rawEnd, how, chain, base));
      rx.lastIndex = Math.max(token.end, at + m[0].length);
    }
    return hits;
  };

  // ---------------------------------------------------------------- css
  // CSS escapes are their own encoding. A stylesheet can write a scheme as
  // `\68 ttps:` and the browser reads `https:`; we read it the same way and
  // keep the escape in the chain so the report can say why it looked odd.
  const cssUnescape = (value) => {
    const src = String(value == null ? "" : value);
    const chain = [];
    if (src.indexOf("\\") < 0) { return { value: src, chain }; }
    let out = "", i = 0;
    while (i < src.length) {
      if (src[i] !== "\\") { out += src[i]; i++; continue; }
      const m = /^\\([0-9a-f]{1,6})(\s?)/i.exec(src.slice(i));
      if (m) {
        const cp = parseInt(m[1], 16);
        out += cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : "\ufffd";
        chainAdd(chain, m[0]);
        i += m[0].length;
        continue;
      }
      if (i + 1 < src.length) {
        out += src[i + 1];
        chainAdd(chain, `\\${src[i + 1]}`);
        i += 2;
        continue;
      }
      out += "\\";
      i++;
    }
    return { value: out, chain };
  };

  const cssSkipString = (s, at) => {
    const quote = s[at];
    let i = at + 1;
    while (i < s.length) {
      if (s[i] === "\\") { i += 2; continue; }
      if (s[i] === quote) { return i + 1; }
      if (s[i] === "\n" || s[i] === "\r") { return i; }
      i++;
    }
    return i;
  };

  const cssBalanced = (s, open) => {
    let depth = 0;
    let i = open;
    while (i < s.length) {
      const c = s[i];
      if (c === '"' || c === "'") { i = cssSkipString(s, i); continue; }
      if (c === "(") { depth++; }
      else if (c === ")") { depth--; if (depth <= 0) { return i + 1; } }
      i++;
    }
    return s.length;
  };

  const cssUrlAt = (s, open) => {
    let i = open + 1;
    while (i < s.length && /\s/.test(s[i])) { i++; }
    if (i >= s.length) { return null; }
    if (s[i] === '"' || s[i] === "'") {
      const end = cssSkipString(s, i);
      const inner = s.slice(i + 1, end - 1);
      let k = end;
      while (k < s.length && /\s/.test(s[k])) { k++; }
      if (s[k] !== ")") { return { raw: inner, start: i + 1, end: k }; }
      return { raw: inner, start: i + 1, end: k + 1 };
    }
    let k = i;
    while (k < s.length && s[k] !== ")" && !/\s/.test(s[k])) {
      if (s[k] === "\\") {
        const esc = /^\\[0-9a-f]{1,6}\s?/i.exec(s.slice(k, k + 9));
        k += esc ? esc[0].length : Math.min(2, s.length - k);
        continue;
      }
      k++;
    }
    const raw = s.slice(i, k);
    while (k < s.length && /\s/.test(s[k])) { k++; }
    return { raw, start: i, end: s[k] === ")" ? k + 1 : k };
  };

  const extractCss = (css, base) => {
    const src = String(css == null ? "" : css);
    const b = baseOf(base);
    const hits = [];
    if (!src) { return hits; }
    // Comments are not fetched, so a URL in one is text, not a resource. Mask
    // them instead of deleting them: the offsets of everything else survive.
    const masked = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\r\n]/g, " "));
    const used = new Set();
    const add = (rawValue, at) => {
      if (hits.length >= L.urls) { return; }
      const rawText = String(rawValue);
      if (!rawText) { return; }
      const trimmed = rawText.replace(/^[\s\u0000-\u001f]+|[\s\u0000-\u001f]+$/g, "");
      if (!trimmed || trimmed[0] === "#") { return; }
      const lead = rawText.indexOf(trimmed);
      const start = at + Math.max(0, lead);
      const end = start + trimmed.length;
      const range = `${start}:${end}`;
      if (used.has(range)) { return; }
      const un = cssUnescape(trimmed);
      const parsed = parse(un.value, b);
      if (!parsed.valid || !usefulScheme(parsed.scheme)) { return; }
      used.add(range);
      hits.push(hitOf(parsed, src.slice(start, end), start, end, "css-url", un.chain, b));
    };
    const scanImageSet = (open, close) => {
      let i = open + 1;
      while (i < close) {
        const c = masked[i];
        if (/\s|,/.test(c)) { i++; continue; }
        if (c === '"' || c === "'") {
          const end = cssSkipString(masked, i);
          add(masked.slice(i + 1, end - 1), i + 1);
          i = end;
          continue;
        }
        if (/^url\s*\(/i.test(masked.slice(i, i + 64))) {
          const p = cssUrlAt(masked, masked.indexOf("(", i));
          if (p) { add(p.raw, p.start); i = p.end; continue; }
        }
        if (/^type\s*\(/i.test(masked.slice(i, i + 64)) || /^format\s*\(/i.test(masked.slice(i, i + 64))) {
          i = cssBalanced(masked, masked.indexOf("(", i));
          continue;
        }
        i++;
      }
    };
    // A custom property can hold a bare quoted address. The declaration is the
    // boundary; inside it, only strings that look like addresses are taken.
    const scanCustom = (start, end) => {
      let i = start;
      while (i < end) {
        const c = masked[i];
        if (c === '"' || c === "'") {
          const stop = cssSkipString(masked, i);
          const inner = masked.slice(i + 1, stop - 1);
          const un = cssUnescape(inner);
          if (looksUrlish(un.value)) { add(inner, i + 1); }
          i = stop;
          continue;
        }
        i++;
      }
    };
    let i = 0;
    while (i < masked.length && hits.length < L.urls) {
      const c = masked[i];
      if (c === "/" && masked[i + 1] === "*") {
        const close = masked.indexOf("*/", i + 2);
        i = close < 0 ? masked.length : close + 2;
        continue;
      }
      if (c === '"' || c === "'") { i = cssSkipString(masked, i); continue; }
      if (c === "@" && /^@import\b/i.test(masked.slice(i, i + 8))) {
        let j = i + 7;
        while (j < masked.length && /\s/.test(masked[j])) { j++; }
        if (masked[j] === '"' || masked[j] === "'") {
          const stop = cssSkipString(masked, j);
          add(masked.slice(j + 1, stop - 1), j + 1);
          i = stop;
          continue;
        }
        i = j;
        continue;
      }
      if ((c === "u" || c === "U") && !/[-\w]/.test(masked[i - 1] || "") && /^url\s*\(/i.test(masked.slice(i, i + 64))) {
        const p = cssUrlAt(masked, masked.indexOf("(", i));
        if (p) { add(p.raw, p.start); i = p.end; continue; }
        i++;
        continue;
      }
      const image = (c === "i" || c === "I") && /^image-set\s*\(/i.test(masked.slice(i, i + 64));
      const webkit = c === "-" && /^-webkit-image-set\s*\(/i.test(masked.slice(i, i + 64));
      if ((image || webkit) && !/[-\w]/.test(masked[i - 1] || "")) {
        const open = masked.indexOf("(", i);
        const close = cssBalanced(masked, open);
        scanImageSet(open, close);
        i = open + 1;
        continue;
      }
      if (c === "-" && masked[i + 1] === "-" && !/[-\w]/.test(masked[i - 1] || "")) {
        const colon = masked.indexOf(":", i);
        if (colon > i && /^--[\w-]+\s*$/.test(masked.slice(i, colon))) {
          let j = colon + 1, depth = 0;
          while (j < masked.length) {
            const d = masked[j];
            if (d === '"' || d === "'") { j = cssSkipString(masked, j); continue; }
            if (d === "(") { depth++; } else if (d === ")") { depth = Math.max(0, depth - 1); }
            else if ((d === ";" || d === "}") && !depth) { break; }
            j++;
          }
          scanCustom(colon + 1, j);
          i = colon + 1;
          continue;
        }
      }
      i++;
    }
    return hits;
  };

  // ---------------------------------------------------------------- html
  const ATTR_TRIM = /^[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*|[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*$/g;

  const decodedTrimBounds = (text) => {
    const s = String(text || "");
    const lead = (/^[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*/.exec(s) || [""])[0].length;
    const tail = (/[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*$/.exec(s) || [""])[0].length;
    return { start: lead, end: Math.max(lead, s.length - tail) };
  };

  const skipDeclaration = (src, at) => {
    let i = at, depth = 0;
    while (i < src.length) {
      const c = src[i];
      if (c === '"' || c === "'") {
        const close = src.indexOf(c, i + 1);
        i = close < 0 ? src.length : close + 1;
        continue;
      }
      if (c === "[") { depth++; }
      else if (c === "]") { depth = Math.max(0, depth - 1); }
      else if (c === ">" && !depth) { return i + 1; }
      i++;
    }
    return i;
  };

  // One tag, attribute by attribute. Quotes can hold `>`, unquoted values end
  // at whitespace or `>`, and the first character has to be a letter: `< 5`
  // is text, not an element called "5".
  // `<https://host/path>` in a mail body is an autolink, not an element
  // called `https:`. Anything shaped like a bracket-wrapped address is text.
  const AUTOLINK_TAG = /^<(?:https?|ftps?):\/\/|^<(?:mailto|tel|sms|cid|data|javascript|vbscript|blob|file):/i;

  const readTag = (src, lt) => {
    const n = src.length;
    const first = src[lt + 1] || "";
    if (!/[A-Za-z]/.test(first)) { return { name: "", lower: "", attrs: [], end: lt + 1, selfClose: false }; }
    if (AUTOLINK_TAG.test(src.slice(lt, lt + 32))) { return { name: "", lower: "", attrs: [], end: lt + 1, selfClose: false }; }
    let i = lt + 1;
    while (i < n && !/[\s/>]/.test(src[i])) { i++; }
    const name = src.slice(lt + 1, i);
    if (!name || /[<>]/.test(name)) { return { name: "", lower: "", attrs: [], end: lt + 1, selfClose: false }; }
    const attrs = [];
    let selfClose = false, end = n;
    while (i < n) {
      while (i < n && /\s/.test(src[i])) { i++; }
      if (i >= n) { end = n; break; }
      const c = src[i];
      if (c === ">") { end = i + 1; break; }
      if (c === "/") {
        if (src[i + 1] === ">") { selfClose = true; end = i + 2; break; }
        i++;
        continue;
      }
      if (c === "<") { end = i; break; }
      if (c === "=") { i++; continue; }
      const nameStart = i;
      while (i < n && !/[\s=/>]/.test(src[i])) { i++; }
      if (i === nameStart) { i++; continue; }
      const attrName = src.slice(nameStart, i);
      let j = i;
      while (j < n && /\s/.test(src[j])) { j++; }
      let hasValue = false, valueStart = i, valueEnd = i;
      if (src[j] === "=") {
        hasValue = true;
        j++;
        while (j < n && /\s/.test(src[j])) { j++; }
        if (src[j] === '"' || src[j] === "'") {
          const q = src[j];
          valueStart = j + 1;
          const close = src.indexOf(q, valueStart);
          if (close < 0) { valueEnd = n; i = n; } else { valueEnd = close; i = close + 1; }
        } else {
          valueStart = j;
          let k = j;
          while (k < n && !/[\s>]/.test(src[k])) { k++; }
          valueEnd = k;
          i = k;
        }
      }
      attrs.push({ name: attrName, lower: attrName.toLowerCase(), valueStart, valueEnd, raw: hasValue ? src.slice(valueStart, valueEnd) : "", hasValue });
    }
    return { name, lower: name.toLowerCase(), attrs, end, selfClose };
  };

  // srcset is comma-separated only where a comma is not part of a URL. The
  // browser reads characters until whitespace, then drops trailing commas, so
  // `data:image/png;base64,AAAA 1x, /next.png 2x` keeps its payload intact.
  const parseSrcset = (value) => {
    const s = String(value || "");
    const out = [];
    let i = 0;
    const n = s.length;
    while (i < n && out.length < 4096) {
      while (i < n && /\s/.test(s[i])) { i++; }
      if (i >= n) { break; }
      if (s[i] === ",") { i++; continue; }
      const start = i;
      while (i < n && !/\s/.test(s[i])) { i++; }
      let end = i;
      while (end > start && s[end - 1] === ",") { end--; }
      const hadComma = end < i;
      if (!hadComma) {
        let depth = 0;
        while (i < n) {
          const c = s[i];
          if (c === "(") { depth++; }
          else if (c === ")") { depth = Math.max(0, depth - 1); }
          else if (c === "," && !depth) { i++; break; }
          i++;
        }
      }
      if (end > start) { out.push({ value: s.slice(start, end), start, end }); }
    }
    return out;
  };

  const findBaseInHtml = (src, fallback) => {
    const n = src.length;
    let i = 0;
    while (i < n) {
      const lt = src.indexOf("<", i);
      if (lt < 0) { break; }
      if (src.startsWith("<!--", lt)) { const c = src.indexOf("-->", lt + 4); i = c < 0 ? n : c + 3; continue; }
      if (src.startsWith("<![CDATA[", lt)) { const c = src.indexOf("]]>", lt + 9); i = c < 0 ? n : c + 3; continue; }
      if (src.startsWith("<!", lt)) { i = skipDeclaration(src, lt + 2); continue; }
      if (src.startsWith("<?", lt)) { const c = src.indexOf("?>", lt + 2); i = c < 0 ? n : c + 2; continue; }
      if (src[lt + 1] === "/") { const gt = src.indexOf(">", lt + 2); i = gt < 0 ? n : gt + 1; continue; }
      const tag = readTag(src, lt);
      if (!tag.name) { i = lt + 1; continue; }
      const local = tag.lower.split(":").pop();
      i = Math.max(tag.end, lt + 1);
      if (local === "base") {
        const href = tag.attrs.find((a) => a.lower === "href" && a.hasValue);
        if (!href) { continue; } // a base without href is ignored, keep looking
        const dec = decodeEntitiesMapped(href.raw);
        const bounds = decodedTrimBounds(dec.text);
        const value = cleanUrlInput(dec.text.slice(bounds.start, bounds.end));
        if (!value) { return { resolved: fallback, hit: null }; }
        const parsed = parse(value, fallback);
        const map = mapperFor(dec.edits, href.raw.length);
        const relS = map.rawStart(bounds.start), relE = map.rawEnd(bounds.end);
        const ok = parsed.valid && usefulScheme(parsed.scheme);
        const http = ok && (parsed.scheme === "http" || parsed.scheme === "https");
        return {
          resolved: http ? parsed.href : fallback,
          hit: ok ? { parsed, start: href.valueStart + relS, end: href.valueStart + relE, chain: map.chainIn(relS, relE) } : null,
        };
      }
      if (!tag.selfClose && (local === "script" || local === "style" || local === "textarea" || local === "title")) {
        const rx = new RegExp(`</${local}\\b`, "i");
        const m = rx.exec(src.slice(i));
        if (m) {
          const gt = src.indexOf(">", i + m.index);
          i = gt < 0 ? n : gt + 1;
        } else { i = n; }
      }
    }
    return { resolved: fallback, hit: null };
  };

  const findRefreshUrl = (text) => {
    const rx = /(^|[^A-Za-z0-9_-])url\s*=/gi;
    let m;
    while ((m = rx.exec(text))) {
      let j = m.index + m[0].length;
      while (j < text.length && /\s/.test(text[j])) { j++; }
      if (text[j] === '"' || text[j] === "'") {
        const q = text[j];
        const close = text.indexOf(q, j + 1);
        if (close < 0) { return null; }
        return { value: text.slice(j + 1, close), start: j + 1, end: close };
      }
      let k = j;
      while (k < text.length && text[k] !== ";" && !/\s/.test(text[k])) { k++; }
      return { value: text.slice(j, k), start: j, end: k };
    }
    return null;
  };

  const scanHtml = (src, base, depth) => {
    const hits = [];
    if (!src) { return hits; }
    const b = baseOf(base);
    const pre = findBaseInHtml(src, b);
    const docBase = pre.resolved || b;

    const record = (parsed, rawStart, rawEnd, how, chain) => {
      if (hits.length >= L.urls || !parsed || !parsed.valid || !usefulScheme(parsed.scheme)) { return; }
      if (rawEnd <= rawStart) { return; }
      const raw = src.slice(rawStart, rawEnd);
      const c = chainMerge(chain);
      if (/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/.test(raw)) { chainAdd(c, "bidi"); }
      hits.push(hitOf(parsed, raw, rawStart, rawEnd, how, c, docBase || null));
    };

    if (pre.hit) {
      record(pre.hit.parsed, pre.hit.start, pre.hit.end, "href", pre.hit.chain);
    }

    const scanText = (from, to) => {
      if (to <= from || hits.length >= L.urls) { return; }
      const seg = src.slice(from, to);
      const found = extract(seg, { base: docBase, how: "plain", max: L.urls - hits.length });
      for (const h of found) {
        if (hits.length >= L.urls) { break; }
        hits.push({
          ...h,
          start: from + h.start,
          end: from + h.end,
          decodedFrom: chainMerge(h.decodedFrom),
          base: docBase || h.base || null,
        });
      }
    };

    const addAttrUrl = (attr, how) => {
      if (!attr.hasValue || !attr.raw) { return; }
      const raw = attr.raw;
      const dec = decodeEntitiesMapped(raw);
      const map = mapperFor(dec.edits, raw.length);
      const bounds = decodedTrimBounds(dec.text);
      if (bounds.end <= bounds.start) { return; }
      const value = cleanUrlInput(dec.text.slice(bounds.start, bounds.end));
      if (!value) { return; }
      if (value[0] === "#" && !/[?=]/.test(value)) { return; }
      const parsed = parse(value, docBase);
      if (!parsed.valid || !usefulScheme(parsed.scheme)) { return; }
      const relS = map.rawStart(bounds.start), relE = map.rawEnd(bounds.end);
      record(parsed, attr.valueStart + relS, attr.valueStart + relE, how, map.chainIn(relS, relE));
    };

    const processSrcset = (raw, absStart) => {
      const dec = decodeEntitiesMapped(raw);
      const map = mapperFor(dec.edits, raw.length);
      for (const cand of parseSrcset(dec.text)) {
        if (hits.length >= L.urls) { break; }
        const value = cleanUrlInput(cand.value);
        if (!value || (value[0] === "#" && !/[?=]/.test(value))) { continue; }
        const parsed = parse(value, docBase);
        if (!parsed.valid || !usefulScheme(parsed.scheme)) { continue; }
        const relS = map.rawStart(cand.start), relE = map.rawEnd(cand.end);
        record(parsed, absStart + relS, absStart + relE, "srcset", map.chainIn(relS, relE));
      }
    };

    const processStyleAttr = (raw, absStart) => {
      const dec = decodeEntitiesMapped(raw);
      const map = mapperFor(dec.edits, raw.length);
      for (const h of extractCss(dec.text, docBase)) {
        if (hits.length >= L.urls) { break; }
        const relS = map.rawStart(h.start), relE = map.rawEnd(h.end);
        const parsed = parse(h.url, docBase);
        record(parsed, absStart + relS, absStart + relE, "css-url", chainMerge(h.decodedFrom, map.chainIn(relS, relE)));
      }
    };

    const processList = (raw, absStart, how) => {
      const dec = decodeEntitiesMapped(raw);
      const map = mapperFor(dec.edits, raw.length);
      const rx = /[^\s]+/g;
      let m;
      while ((m = rx.exec(dec.text))) {
        if (hits.length >= L.urls) { break; }
        const value = cleanUrlInput(m[0]);
        if (!value || (value[0] === "#" && !/[?=]/.test(value))) { continue; }
        const parsed = parse(value, docBase);
        if (!parsed.valid || !usefulScheme(parsed.scheme)) { continue; }
        const relS = map.rawStart(m.index), relE = map.rawEnd(m.index + m[0].length);
        record(parsed, absStart + relS, absStart + relE, how, map.chainIn(relS, relE));
      }
    };

    const processDataAttr = (lowerName, raw, absStart) => {
      const dec = decodeEntitiesMapped(raw);
      const map = mapperFor(dec.edits, raw.length);
      const bounds = decodedTrimBounds(dec.text);
      if (bounds.end <= bounds.start) { return; }
      const how = /href/i.test(lowerName) ? "href" : /src|image|img|poster|icon/i.test(lowerName) ? "src" : "plain";
      const trimmed = dec.text.slice(bounds.start, bounds.end);
      const direct = cleanUrlInput(trimmed);
      if (direct && looksUrlish(direct)) {
        const parsed = parse(direct, docBase);
        if (parsed.valid && usefulScheme(parsed.scheme)) {
          const relS = map.rawStart(bounds.start), relE = map.rawEnd(bounds.end);
          record(parsed, absStart + relS, absStart + relE, how, map.chainIn(relS, relE));
          return;
        }
      }
      if ((trimmed[0] === "{" || trimmed[0] === "[") && S.tryJson(trimmed)) {
        for (const h of extractJson(trimmed, docBase)) {
          if (hits.length >= L.urls) { break; }
          const relS = map.rawStart(bounds.start + h.start), relE = map.rawEnd(bounds.start + h.end);
          record(parse(h.url, docBase), absStart + relS, absStart + relE, how, chainMerge(map.chainIn(relS, relE), h.decodedFrom));
        }
        return;
      }
      for (const h of extract(trimmed, { base: docBase, how, max: L.urls - hits.length })) {
        if (hits.length >= L.urls) { break; }
        const relS = map.rawStart(bounds.start + h.start), relE = map.rawEnd(bounds.start + h.end);
        record(parse(h.url, docBase), absStart + relS, absStart + relE, how, chainMerge(map.chainIn(relS, relE), h.decodedFrom));
      }
    };

    const processMetaRefresh = (raw, absStart) => {
      const dec = decodeEntitiesMapped(raw);
      const map = mapperFor(dec.edits, raw.length);
      const target = findRefreshUrl(dec.text);
      if (target) {
        const value = cleanUrlInput(target.value);
        if (value) {
          const parsed = parse(value, docBase);
          if (parsed.valid && usefulScheme(parsed.scheme)) {
            const relS = map.rawStart(target.start), relE = map.rawEnd(target.end);
            record(parsed, absStart + relS, absStart + relE, "meta-refresh", map.chainIn(relS, relE));
            return;
          }
        }
      }
      for (const h of extract(dec.text, { base: docBase, how: "meta-refresh", max: L.urls - hits.length })) {
        if (hits.length >= L.urls) { break; }
        const relS = map.rawStart(h.start), relE = map.rawEnd(h.end);
        record(parse(h.url, docBase), absStart + relS, absStart + relE, "meta-refresh", chainMerge(map.chainIn(relS, relE), h.decodedFrom));
      }
    };

    const processSrcdoc = (raw, absStart) => {
      if (depth >= L.recurseDepth) { return; }
      const dec = decodeEntitiesMapped(raw);
      const map = mapperFor(dec.edits, raw.length);
      const inner = scanHtml(dec.text, docBase, depth + 1);
      for (const h of inner) {
        if (hits.length >= L.urls) { break; }
        const relS = map.rawStart(h.start), relE = map.rawEnd(h.end);
        if (relE <= relS) { continue; }
        const parsed = parse(h.url, docBase);
        record(parsed, absStart + relS, absStart + relE, h.how, chainMerge(map.chainIn(relS, relE), h.decodedFrom));
      }
    };

    const processStyleBlock = (content, contentStart) => {
      for (const h of extractCss(content, docBase)) {
        if (hits.length >= L.urls) { break; }
        const parsed = parse(h.url, docBase);
        record(parsed, contentStart + h.start, contentStart + h.end, h.how || "css-url", h.decodedFrom);
      }
    };

    const processScriptBlock = (content, contentStart, tag) => {
      const typeAttr = tag.attrs.find((a) => a.lower === "type" && a.hasValue);
      const type = typeAttr ? cleanUrlInput(decodeEntities(typeAttr.raw).text).toLowerCase() : "";
      const json = /(?:^|[/+])json\b|importmap/.test(type);
      const found = json
        ? extractJson(content, docBase)
        : extract(content, { base: docBase, how: "plain", max: L.urls - hits.length });
      for (const h of found) {
        if (hits.length >= L.urls) { break; }
        record(parse(h.url, docBase), contentStart + h.start, contentStart + h.end, h.how || (json ? "json" : "plain"), h.decodedFrom);
      }
    };

    const processAttrs = (tag, localTag, inSvg) => {
      const byLower = new Map();
      for (const a of tag.attrs) { if (!byLower.has(a.lower)) { byLower.set(a.lower, a); } }
      if (localTag === "meta") {
        const he = byLower.get("http-equiv"), ct = byLower.get("content");
        if (he && he.hasValue && ct && ct.hasValue) {
          const kind = cleanUrlInput(decodeEntities(he.raw).text).toLowerCase();
          if (kind === "refresh") { processMetaRefresh(ct.raw, ct.valueStart); }
          else if (kind === "location") { addAttrUrl(ct, "meta-refresh"); }
        }
      }
      for (const a of tag.attrs) {
        if (!a.hasValue) { continue; }
        const lower = a.lower;
        if (lower === "srcset" || lower === "imagesrcset") { processSrcset(a.raw, a.valueStart); continue; }
        if (lower === "style") { processStyleAttr(a.raw, a.valueStart); continue; }
        if (lower === "srcdoc") { processSrcdoc(a.raw, a.valueStart); continue; }
        if (lower === "ping") { processList(a.raw, a.valueStart, "href"); continue; }
        if (lower === "archive" && (localTag === "object" || localTag === "applet")) { processList(a.raw, a.valueStart, "src"); continue; }
        if (lower.startsWith("data-")) { processDataAttr(lower, a.raw, a.valueStart); continue; }
        if (localTag === "base" && lower === "href") { continue; }
        if (localTag === "meta") { continue; }
        const isUrlAttr = lower === "href" || lower === "xlink:href" || lower === "src" || lower === "action"
          || lower === "formaction" || lower === "poster" || lower === "cite" || lower === "longdesc"
          || lower === "usemap" || lower === "background" || lower === "manifest" || lower === "codebase"
          || lower === "classid" || (lower === "data" && (localTag === "object" || localTag === "embed"));
        if (!isUrlAttr) { continue; }
        let how = "href";
        if (lower === "xlink:href" || inSvg) { how = "svg"; }
        else if (lower === "src" || lower === "poster" || lower === "background" || lower === "data") { how = "src"; }
        addAttrUrl(a, how);
      }
    };

    let i = 0, svgDepth = 0;
    const n = src.length;
    while (i < n && hits.length < L.urls) {
      const lt = src.indexOf("<", i);
      if (lt < 0) { scanText(i, n); break; }
      if (lt > i) { scanText(i, lt); }
      if (src.startsWith("<!--", lt)) {
        const close = src.indexOf("-->", lt + 4);
        scanText(lt + 4, close < 0 ? n : close);
        i = close < 0 ? n : close + 3;
        continue;
      }
      if (src.startsWith("<![CDATA[", lt)) {
        const close = src.indexOf("]]>", lt + 9);
        scanText(lt + 9, close < 0 ? n : close);
        i = close < 0 ? n : close + 3;
        continue;
      }
      if (src.startsWith("<!", lt)) { i = skipDeclaration(src, lt + 2); continue; }
      if (src.startsWith("<?", lt)) { const close = src.indexOf("?>", lt + 2); i = close < 0 ? n : close + 2; continue; }
      if (src[lt + 1] === "/") {
        const gt = src.indexOf(">", lt + 2);
        const name = src.slice(lt + 2, gt < 0 ? n : gt).trim().split(/\s/)[0].toLowerCase();
        if (name.split(":").pop() === "svg" && svgDepth > 0) { svgDepth--; }
        i = gt < 0 ? n : gt + 1;
        continue;
      }
      const tag = readTag(src, lt);
      if (!tag.name) { scanText(lt, lt + 1); i = lt + 1; continue; }
      const local = tag.lower.split(":").pop();
      const inSvg = svgDepth > 0 || local === "svg";
      processAttrs(tag, local, inSvg);
      i = Math.max(tag.end, lt + 1);
      if (tag.selfClose) { continue; }
      if (local === "svg") { svgDepth++; continue; }
      if (local === "style" || local === "script" || local === "textarea" || local === "title") {
        const rx = new RegExp(`</${local}\\b`, "i");
        const rest = src.slice(i);
        const m = rx.exec(rest);
        const contentEnd = m ? i + m.index : n;
        if (local === "style") { processStyleBlock(src.slice(i, contentEnd), i); }
        else if (local === "script") { processScriptBlock(src.slice(i, contentEnd), i, tag); }
        else { scanText(i, contentEnd); }
        if (m) {
          const gt = src.indexOf(">", contentEnd);
          i = gt < 0 ? n : gt + 1;
        } else { i = n; }
        continue;
      }
    }
    return hits;
  };

  const extractHtml = (html, base, opts) => {
    const src = String(html == null ? "" : html);
    const depth = opts && Number.isFinite(opts.depth) ? Math.max(0, Math.min(opts.depth, L.recurseDepth)) : 0;
    return scanHtml(src, baseOf(base), depth);
  };

  // ---------------------------------------------------------------- json
  // JSON has its own escapes (`\/`, `\u0026`), and a HAR or JSON-LD blob can
  // be megabytes of keys before the first address. The strings are decoded one
  // at a time with an edit list, so a URL keeps its offset in the original
  // text instead of wherever JSON.parse would have put it.
  const decodeJsonString = (inner) => {
    const src = String(inner == null ? "" : inner);
    if (src.indexOf("\\") < 0) { return { value: src, chain: [], edits: [] }; }
    const chain = [], edits = [];
    let out = "", i = 0;
    while (i < src.length) {
      const c = src[i];
      if (c !== "\\") { out += c; i++; continue; }
      const d = src[i + 1];
      let rep = null, len = 2;
      if (d === "u" && /^[0-9a-fA-F]{4}$/.test(src.slice(i + 2, i + 6))) {
        const hi = parseInt(src.slice(i + 2, i + 6), 16);
        len = 6;
        if (hi >= 0xd800 && hi <= 0xdbff && src[i + 6] === "\\" && src[i + 7] === "u"
          && /^[0-9a-fA-F]{4}$/.test(src.slice(i + 8, i + 12))) {
          const lo = parseInt(src.slice(i + 8, i + 12), 16);
          if (lo >= 0xdc00 && lo <= 0xdfff) {
            rep = String.fromCharCode(hi, lo);
            len = 12;
          }
        }
        if (rep === null) { rep = String.fromCharCode(hi); }
      } else if (d === "n") { rep = "\n"; }
      else if (d === "r") { rep = "\r"; }
      else if (d === "t") { rep = "\t"; }
      else if (d === "b") { rep = "\b"; }
      else if (d === "f") { rep = "\f"; }
      else if (d === '"' || d === "\\" || d === "/") { rep = d; }
      if (rep === null) {
        // Not a JSON escape. Leave the backslash alone: inventing a character
        // here would make a malformed string look like a clean URL.
        out += c;
        i++;
        continue;
      }
      const token = src.slice(i, i + len);
      out += rep;
      edits.push({ out: out.length - rep.length, raw: i, outLen: rep.length, rawLen: len, token, soft: false });
      chainAdd(chain, token);
      i += len;
    }
    let delta = 0;
    for (const edit of edits) {
      edit.deltaBefore = delta;
      delta += edit.rawLen - edit.outLen;
    }
    return { value: out, chain, edits };
  };

  const parseJsonDoc = (src) => {
    let pos = 0;
    const fail = () => { throw new Error("json"); };
    const ws = () => { while (pos < src.length && (src[pos] === " " || src[pos] === "\t" || src[pos] === "\n" || src[pos] === "\r" || src[pos] === "\ufeff")) { pos++; } };
    const parseString = () => {
      if (src[pos] !== '"') { fail(); }
      const innerStart = pos + 1;
      let i = pos + 1;
      while (i < src.length) {
        const c = src[i];
        if (c === "\\") { i += 2; continue; }
        if (c === '"') { break; }
        if (c === "\n" || c === "\r") { fail(); }
        i++;
      }
      if (i >= src.length || src[i] !== '"') { fail(); }
      const raw = src.slice(innerStart, i);
      pos = i + 1;
      const dec = decodeJsonString(raw);
      return {
        type: "string", start: innerStart, end: i, raw,
        value: dec.value, chain: dec.chain, edits: dec.edits,
        map: mapperFor(dec.edits, raw.length),
      };
    };
    const parseValue = (depth) => {
      if (depth > MAX_JSON_DEPTH) { fail(); }
      ws();
      const c = src[pos];
      if (c === undefined) { fail(); }
      if (c === '"') { return parseString(); }
      if (c === "{") {
        pos++;
        const entries = [];
        ws();
        if (src[pos] === "}") { pos++; return { type: "object", entries }; }
        for (;;) {
          ws();
          const keyNode = parseString();
          ws();
          if (src[pos] !== ":") { fail(); }
          pos++;
          const value = parseValue(depth + 1);
          entries.push({ key: keyNode.value, keyLower: keyNode.value.toLowerCase(), value, keyStart: keyNode.start });
          ws();
          if (src[pos] === ",") { pos++; continue; }
          if (src[pos] === "}") { pos++; break; }
          fail();
        }
        return { type: "object", entries };
      }
      if (c === "[") {
        pos++;
        const items = [];
        ws();
        if (src[pos] === "]") { pos++; return { type: "array", items }; }
        for (;;) {
          items.push(parseValue(depth + 1));
          ws();
          if (src[pos] === ",") { pos++; continue; }
          if (src[pos] === "]") { pos++; break; }
          fail();
        }
        return { type: "array", items };
      }
      if (src.startsWith("true", pos)) { pos += 4; return { type: "literal", value: true }; }
      if (src.startsWith("false", pos)) { pos += 5; return { type: "literal", value: false }; }
      if (src.startsWith("null", pos)) { pos += 4; return { type: "literal", value: null }; }
      const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(src.slice(pos, pos + 64));
      if (!m) { fail(); }
      pos += m[0].length;
      return { type: "number", value: Number(m[0]) };
    };
    const roots = [];
    ws();
    while (pos < src.length) {
      const before = pos;
      roots.push(parseValue(0));
      if (pos === before) { fail(); }
      ws();
    }
    return roots;
  };

  const extractJson = (text, base) => {
    const src = String(text == null ? "" : text);
    const b = baseOf(base);
    const hits = [];
    if (!src || !src.trim()) { return hits; }

    const emit = (parsed, rawStart, rawEnd, how, chain) => {
      if (hits.length >= L.urls || !parsed || !parsed.valid || !usefulScheme(parsed.scheme)) { return; }
      if (rawEnd <= rawStart) { return; }
      hits.push(hitOf(parsed, src.slice(rawStart, rawEnd), rawStart, rawEnd, how, chainMerge(chain), b || null));
    };

    const considerString = (node, into) => {
      if (into.length >= L.urls) { return; }
      const value = node.value;
      const bounds = decodedTrimBounds(value);
      if (bounds.end <= bounds.start) { return; }
      const trimmed = value.slice(bounds.start, bounds.end);
      const relS = node.map.rawStart(bounds.start), relE = node.map.rawEnd(bounds.end);
      if (relE <= relS) { return; }
      const absS = node.start + relS, absE = node.start + relE;
      const strChain = node.map.chainIn(relS, relE);
      const cleaned = cleanUrlInput(trimmed);
      // One address and nothing else. A JSON string can be a data: URL whose
      // body has spaces or markup, so data: is read whole rather than split.
      if (cleaned && ((looksUrlish(cleaned) && !/\s/.test(cleaned)) || /^data:/i.test(cleaned))) {
        if (cleaned[0] === "#" && !/[?=]/.test(cleaned)) { return; }
        const parsed = parse(cleaned, b);
        if (parsed.valid && usefulScheme(parsed.scheme)) {
          const ent = trimmed.indexOf("&") >= 0 ? decodeEntitiesMapped(trimmed).chain : [];
          into.push(hitOf(parsed, src.slice(absS, absE), absS, absE, "json", chainMerge(strChain, ent), b || null));
          return;
        }
      }
      // Strings that are not an address can still carry one (`message`,
      // `next` blobs, HTML fragments). extract() finds those and the node's
      // map puts the offsets back on the JSON source.
      if (!/(?:https?|ftps?|mailto|tel|sms|cid|data|javascript|vbscript|blob|file):|www\./i.test(trimmed)) { return; }
      const found = extract(trimmed, { base: b, how: "json", max: L.urls - into.length });
      for (const h of found) {
        if (into.length >= L.urls) { break; }
        const decStart = bounds.start + h.start, decEnd = bounds.start + h.end;
        const rS = node.start + node.map.rawStart(decStart), rE = node.start + node.map.rawEnd(decEnd);
        emit(parse(h.url, b), rS, rE, "json", chainMerge(node.map.chainIn(rS - node.start, rE - node.start), h.decodedFrom));
      }
    };

    const scalar = (node) => {
      if (!node) { return null; }
      if (node.type === "string") { return node.value; }
      if (node.type === "number" || node.type === "literal") { return String(node.value); }
      return null;
    };

    const walk = (node) => {
      if (!node || hits.length >= L.urls) { return; }
      if (node.type === "string") {
        const own = [];
        considerString(node, own);
        for (const h of own) { if (hits.length < L.urls) { hits.push(h); } }
        return;
      }
      if (node.type === "array") {
        for (const item of node.items) { walk(item); }
        return;
      }
      if (node.type === "object") {
        const perEntry = new Map();
        for (const entry of node.entries) {
          const own = [];
          if (entry.value && entry.value.type === "string") {
            considerString(entry.value, own);
          } else {
            walk(entry.value);
          }
          perEntry.set(entry, own);
          for (const h of own) { if (hits.length < L.urls) { hits.push(h); } }
        }
        // HAR and several browser exports keep the query in a `queryString`
        // array and sometimes leave it out of `url`. When both are in one
        // object, rebuild the complete address for the inspector; the `url`
        // entry keeps its own raw text and offsets.
        const qsEntry = node.entries.find((e) => e.keyLower === "querystring" && e.value && e.value.type === "array");
        const urlEntry = node.entries.find((e) => e.keyLower === "url" && e.value && e.value.type === "string");
        if (qsEntry && urlEntry) {
          const pairs = [];
          for (const item of qsEntry.value.items) {
            if (!item || item.type !== "object" || pairs.length >= 200) { continue; }
            const nameE = item.entries.find((e) => e.keyLower === "name");
            const valueE = item.entries.find((e) => e.keyLower === "value");
            const name = nameE ? scalar(nameE.value) : null;
            const value = valueE ? scalar(valueE.value) : null;
            if (name === null || value === null || !name) { continue; }
            pairs.push({ name, value });
          }
          const urlHits = perEntry.get(urlEntry) || [];
          const baseHit = urlHits.find((h) => h && h.url);
          if (pairs.length && baseHit) {
            const parsed = parse(baseHit.url, b);
            const have = new Set(parsed.params.map((p) => `${p.name}\u0001${p.value}`));
            const add = pairs.filter((p) => !have.has(`${p.name}\u0001${p.value}`));
            if (add.length) {
              let u = baseHit.url;
              const hashAt = u.indexOf("#");
              let head = hashAt >= 0 ? u.slice(0, hashAt) : u;
              const frag = hashAt >= 0 ? u.slice(hashAt) : "";
              for (const p of add) {
                let encName, encValue;
                try { encName = encodeURIComponent(p.name); encValue = encodeURIComponent(p.value); } catch { continue; }
                head += `${head.includes("?") ? "&" : "?"}${encName}=${encValue}`;
                if (head.length > 8192) { break; }
              }
              const rebuilt = `${head}${frag}`;
              if (rebuilt !== baseHit.url) {
                const parsed2 = parse(rebuilt, b);
                if (parsed2.valid && usefulScheme(parsed2.scheme) && hits.length < L.urls) {
                  hits.push({ ...baseHit, url: parsed2.href, how: "json" });
                }
              }
            }
          }
        }
        return;
      }
    };

    let roots = null;
    try { roots = parseJsonDoc(src); } catch { roots = null; }
    if (roots) {
      for (const root of roots) { walk(root); }
      return hits;
    }
    // Malformed JSON, JSONP or a truncated export: read every string literal
    // on its own. It is less precise about structure but it does not drop the
    // addresses that are already in the text.
    const rx = /"((?:[^"\\\r\n]|\\.)*)"/g;
    let m;
    while ((m = rx.exec(src)) && hits.length < L.urls) {
      const inner = m[1];
      const dec = decodeJsonString(inner);
      const node = {
        type: "string", start: m.index + 1, end: m.index + 1 + inner.length, raw: inner,
        value: dec.value, chain: dec.chain, edits: dec.edits,
        map: mapperFor(dec.edits, inner.length),
      };
      const own = [];
      considerString(node, own);
      for (const h of own) { if (hits.length < L.urls) { hits.push(h); } }
    }
    return hits;
  };

  // ---------------------------------------------------------------- headers
  // One header value has no name attached at this layer, so the shape has to
  // say what it is: angle-bracket lists (Link, List-Unsubscribe), refresh
  // directives, CSP report endpoints, a Report-To JSON object, or one address.
  const extractHeader = (value, base) => {
    const src = String(value == null ? "" : value);
    const b = baseOf(base && typeof base === "object" ? base.base : base);
    const hits = [];
    if (!src.trim()) { return hits; }
    const emitted = [];
    const overlap = (s, e) => emitted.some(([a, z]) => s < z && e > a);

    const add = (rawValue, at) => {
      if (hits.length >= L.urls) { return false; }
      const rawText = String(rawValue == null ? "" : rawValue);
      const lead = (/^[\s\u0000-\u001f\u007f-\u009f]*/.exec(rawText) || [""])[0].length;
      const trimmed = rawText.slice(lead).replace(/[\s\u0000-\u001f\u007f-\u009f]+$/, "");
      if (!trimmed) { return false; }
      const start = at + lead, end = start + trimmed.length;
      if (overlap(start, end)) { return false; }
      const clean = cleanUrlInput(trimmed);
      if (!clean) { return false; }
      if (clean[0] === "#" && !/[?=]/.test(clean)) { return false; }
      const parsed = parse(clean, b);
      if (!parsed.valid || !usefulScheme(parsed.scheme)) { return false; }
      const chain = trimmed.indexOf("&") >= 0 ? decodeEntitiesMapped(trimmed).chain : [];
      if (/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/.test(trimmed)) { chainAdd(chain, "bidi"); }
      emitted.push([start, end]);
      hits.push(hitOf(parsed, src.slice(start, end), start, end, "header", chain, b || null));
      return true;
    };

    const addJson = (jsonHits) => {
      for (const h of jsonHits) {
        if (hits.length >= L.urls) { break; }
        if (overlap(h.start, h.end)) { continue; }
        emitted.push([h.start, h.end]);
        hits.push({ ...h, how: "header", base: h.base || b || null });
      }
    };

    const whole = src.trim();
    // Report-To and Report-To-like JSON objects. A broken one still goes
    // through the JSON reader's string fallback instead of being dropped.
    if (whole[0] === "{" || whole[0] === "[") {
      const foundJson = extractJson(src, b);
      if (foundJson.length) {
        addJson(foundJson);
        return hits;
      }
    }

    // Link and List-Unsubscribe put addresses inside angle brackets. Params
    // after `>` (rel, as, title) belong to the bracket, not the URL.
    const angle = /<([^<>]{1,8192})>/g;
    let am;
    while ((am = angle.exec(src)) && hits.length < L.urls) {
      add(am[1], am.index + 1);
    }

    // Refresh: `0; url=...` in any of its quote habits.
    const refreshTarget = findRefreshUrl(src);
    if (refreshTarget && hits.length < L.urls) {
      add(refreshTarget.value, refreshTarget.start);
    } else {
      const bare = /^\s*\d+(?:\.\d+)?\s*[;,]\s*(\S+)/.exec(src);
      if (bare && /^[a-z][a-z0-9+.-]*:|^www\.|^\/\//i.test(bare[1])) {
        const at = src.indexOf(bare[1], bare.index + bare[0].length - bare[1].length);
        if (at >= 0) { add(bare[1], at); }
      }
    }

    // CSP report-uri and report-to endpoints. `report-to` in a CSP names a
    // group; in a Report-To header it is JSON (handled above). Either way any
    // address that follows is worth reading.
    const csp = /\breport-(?:uri|to)\b\s*([^;]*)/gi;
    let cm;
    while ((cm = csp.exec(src)) && hits.length < L.urls) {
      const seg = cm[1], segStart = cm.index + cm[0].length - seg.length;
      const tok = /[^\s,]+/g;
      let tm;
      while ((tm = tok.exec(seg)) && hits.length < L.urls) {
        const rawTok = tm[0];
        const inner = rawTok.replace(/^["']|["']$/g, "");
        if (!inner) { continue; }
        if (looksUrlish(inner) || /^\/|^\.{1,2}\//.test(inner)) {
          const rel = rawTok.indexOf(inner);
          add(inner, segStart + tm.index + Math.max(0, rel));
        }
      }
    }

    // A single token is Location, Content-Location, Content-Base or a bare
    // address. A relative reference is accepted here because headers like
    // Content-Location are allowed to be one.
    if (!/\s/.test(whole) && whole && hits.length < L.urls) {
      const at = src.indexOf(whole);
      add(whole, at < 0 ? 0 : at);
    }

    // Anything left: space-separated CSP endpoints, stray addresses outside
    // the brackets, comma-separated oddities. Plain extraction already knows
    // which tokens look like addresses.
    const plain = extract(src, { base: b, how: "header", max: L.urls - hits.length });
    for (const h of plain) {
      if (hits.length >= L.urls) { break; }
      if (overlap(h.start, h.end)) { continue; }
      emitted.push([h.start, h.end]);
      hits.push(h);
    }
    return hits;
  };

  // ---------------------------------------------------------------- nested
  // A query parameter is allowed to be a whole other URL, wrapped in base64,
  // JSON or a JWT. The wrapper is not the interesting part; the address inside
  // it is. Every walk is bounded and remembers what it has visited, so a
  // `next=` cycle is a `next=` cycle and not a stack overflow.
  const jwtUrlStrings = (jwt) => {
    const out = [];
    // Iterative on purpose: a payload is just JSON from a stranger, and
    // `[[[[...` deep enough would blow the call stack of a recursive walk.
    const stack = [{ v: jwt.payload, path: "payload" }];
    let nodes = 0;
    while (stack.length && out.length < 120 && nodes < 6000) {
      const frame = stack.pop();
      nodes++;
      const value = frame.v, path = frame.path;
      if (typeof value === "string") {
        const s = value.trim();
        if (!s) { continue; }
        if (looksUrlish(s)) { out.push({ value: s, path }); continue; }
        if (s.includes("%")) {
          const d = percentDecode(s, L.decodeRounds);
          if (looksUrlish(d.value)) { out.push({ value: d.value, path, chain: d.chain }); continue; }
        }
        const last = path.split(".").pop().split("[")[0].toLowerCase();
        if ((last === "aud" || last === "iss" || last === "redirect_uri") && /^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:\/.*)?$/.test(s)) {
          out.push({ value: `https://${s}`, path, chain: ["jwt-host"] });
          continue;
        }
        if (/(?:https?|ftps?|mailto|tel|cid):|www\./i.test(s)) {
          for (const h of extract(s, { base: "", how: "jwt" })) {
            out.push({ value: h.url, path, chain: h.decodedFrom });
          }
        }
        continue;
      }
      if (Array.isArray(value)) {
        for (let i = value.length - 1; i >= 0; i--) {
          if (stack.length < 6000) { stack.push({ v: value[i], path: `${path}[${i}]` }); }
        }
        continue;
      }
      if (value && typeof value === "object") {
        const keys = Object.keys(value);
        for (let i = keys.length - 1; i >= 0; i--) {
          const k = keys[i];
          if (stack.length < 6000) { stack.push({ v: value[k], path: `${path}.${k}` }); }
        }
      }
    }
    return out;
  };

  const expandNested = (urlHit, opts) => {
    const o = opts && typeof opts === "object" ? opts : {};
    const maxDepth = S.clamp(Number.isFinite(o.depth) ? Math.floor(o.depth) : L.recurseDepth, 1, L.recurseDepth);
    const cap = Math.max(0, Math.min(Number.isFinite(o.max) ? o.max : L.urls, L.urls));
    const out = [];
    if (!cap || !urlHit) { return out; }
    const root = typeof urlHit === "string"
      ? { url: urlHit, raw: urlHit, start: 0, end: urlHit.length, how: "nested", decodedFrom: [], base: o.base || null }
      : urlHit;
    const rootParsed = parse(root.url || root.raw || "", root.base || o.base || "");
    if (!rootParsed.valid) { return out; }

    const seen = new Set();
    const markSeen = (url) => {
      const k = key(url);
      if (!k || seen.has(k)) { return false; }
      seen.add(k);
      return true;
    };
    markSeen(rootParsed.href);

    const baseFor = (h, parsed) => {
      if (parsed && parsed.valid && (parsed.scheme === "http" || parsed.scheme === "https")) {
        return parsed.href.replace(/#[\s\S]*$/, "");
      }
      return h.base || o.base || "";
    };

    const locate = (parent, needle) => {
      if (needle) {
        const hay = String(parent.raw || "");
        const at = hay.indexOf(needle);
        if (at >= 0) { return { start: parent.start + at, end: parent.start + at + needle.length }; }
      }
      return { start: parent.start || 0, end: parent.end || 0 };
    };

    const pushNested = (parent, parsed, raw, chain, needle, how, base) => {
      if (out.length >= cap || !parsed.valid || !usefulScheme(parsed.scheme)) { return null; }
      if (!markSeen(parsed.href)) { return null; }
      const loc = locate(parent, needle || raw);
      const hit = {
        url: parsed.href,
        raw: raw,
        start: loc.start,
        end: loc.end,
        how: how || "nested",
        decodedFrom: chainMerge(chain),
        base: base || null,
      };
      out.push(hit);
      return hit;
    };

    const checkData = (parent, parsed) => {
      const href = parsed.href;
      const comma = href.indexOf(",");
      if (comma < 0 || comma > 200) { return; }
      const head = href.slice(5, comma);
      if (/;\s*base64\b/i.test(head)) { return; }
      const body = href.slice(comma + 1);
      if (body.length > 8192) { return; }
      const dec = percentDecode(body, 2);
      const text = dec.value;
      if (!text || !/(?:https?|ftp|mailto):|www\.|<\w+/i.test(text)) { return; }
      const found = /<\w+[\s>]/.test(text)
        ? extractHtml(text, o.base || "")
        : extract(text, { base: o.base || "", how: "nested", max: cap - out.length });
      for (const h of found) {
        if (out.length >= cap) { break; }
        const dataBase = parent.base || o.base || "";
        const p = parse(h.url, dataBase);
        if (!p.valid || !usefulScheme(p.scheme) || !markSeen(p.href)) { continue; }
        const loc = locate(parent, parent.raw || "");
        out.push({
          url: p.href,
          raw: h.raw,
          start: loc.start,
          end: loc.end,
          how: "nested",
          decodedFrom: chainMerge(parent.decodedFrom || [], dec.chain, h.decodedFrom),
          base: parent.base || o.base || null,
        });
      }
    };

    const EXPAND_SCHEMES = new Set(["http", "https", "ftp", "ftps", "mailto", "sms", "tel"]);
    const mentionsUrl = (s) => /(?:https?|ftps?|mailto|tel|sms|cid|data|javascript|vbscript|blob|file):|www\./i.test(s);
    const MAX_LAYER = 8;
    const MAX_WRAP_NODES = 6000;

    // One string value, with whatever wrapping it came in. The wrappers can
    // stack (a JWT in a JSON blob in a base64 parameter), so each unwrap gets
    // a small budget instead of trusting the sender to stop.
    const expandText = (parent, parentBase, rawVal, input, chain2, depth, layer) => {
      const trimmed = S.trim(input);
      if (!trimmed || out.length >= cap) { return 0; }
      const layerOk = layer < MAX_LAYER;

      // 1. A JWT is three base64url parts. Only the payload is read; nothing
      //    is verified or trusted, and the header is not a place we look for
      //    destinations.
      const jwt = layerOk && trimmed.indexOf(".") >= 0 ? S.jwtParts(trimmed) : null;
      if (jwt) {
        const jwtChain = chainMerge(chain2, ["jwt"]);
        let emitted = 0;
        for (const u of jwtUrlStrings(jwt)) {
          if (out.length >= cap) { break; }
          const parsed = parse(u.value, parentBase);
          if (!parsed.valid || !usefulScheme(parsed.scheme)) { continue; }
          const hit = pushNested(parent, parsed, u.value, chainMerge(jwtChain, u.chain || []), rawVal, "jwt", parentBase);
          if (hit) { emitted++; visit(hit, depth + 1, parsed); }
        }
        return emitted;
      }

      // 2. A value inside a wrapper may be percent-encoded once more. The
      //    chain keeps the extra tokens, and only a decode that yields a URL,
      //    JSON, a wrapper or text with an address is worth recursing into.
      if (layerOk && !looksUrlish(trimmed) && trimmed.indexOf("%") >= 0) {
        const pct = percentDecode(trimmed, L.decodeRounds);
        if (pct.chain.length && pct.value !== trimmed) {
          const pv = S.trim(pct.value);
          const pctJwt = pv.indexOf(".") >= 0 && /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./.test(pv);
          if (looksUrlish(pv) || pv[0] === "{" || pv[0] === "[" || mentionsUrl(pv) || pctJwt) {
            const got = expandText(parent, parentBase, rawVal, pct.value, chainMerge(chain2, pct.chain), depth, layer + 1);
            if (got) { return got; }
          }
        }
      }

      // 3. The whole value is one address. A parameter value is exact, not
      //    prose, so sentence punctuation is not taken off. A data: URL can
      //    hold spaces and markup in its payload, so it is admitted as-is.
      if (looksUrlish(trimmed) && (!/\s/.test(trimmed) || /^data:/i.test(trimmed))) {
        const parsed = parse(trimmed, parentBase);
        if (parsed.valid && usefulScheme(parsed.scheme)) {
          const hit = pushNested(parent, parsed, trimmed, chain2, rawVal, "nested", parentBase);
          if (hit) { visit(hit, depth + 1, parsed); return 1; }
          return 0;
        }
      }

      // 4. Base64 / base64url: decode it and run this same reader on the
      //    result, so a URL, JSON blob, JWT or text payload all work alike.
      if (layerOk && trimmed.length >= 12 && trimmed.length <= 16384 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed)) {
        const decoded = S.b64urlToText(trimmed);
        const t = S.trim(decoded);
        const b64Jwt = t.indexOf(".") >= 0 && /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./.test(t);
        if (t && (looksUrlish(t) || t[0] === "{" || t[0] === "[" || mentionsUrl(t) || b64Jwt)) {
          const b64Chain = chainMerge(chain2, [`b64:${S.ellipsis(trimmed, 20)}`]);
          const got = expandText(parent, parentBase, rawVal, decoded, b64Chain, depth, layer + 1);
          if (got) { return got; }
        }
      }

      // 5. JSON: addresses inside string values come from the JSON reader
      //    first, so their escapes stay in the chain. Then walk the parsed
      //    structure iteratively (JSON.parse has no depth ceiling of its own)
      //    and send wrapper-shaped strings back through expandText.
      if (layerOk && (trimmed[0] === "{" || trimmed[0] === "[") && trimmed.length < 512 * 1024) {
        const parsedJson = S.tryJson(trimmed);
        if (parsedJson) {
          let emitted = 0;
          for (const h of extractJson(trimmed, parentBase)) {
            if (out.length >= cap) { break; }
            const p = parse(h.url, parentBase);
            if (!p.valid || !usefulScheme(p.scheme)) { continue; }
            const hit = pushNested(parent, p, h.raw, chainMerge(chain2, h.decodedFrom), rawVal, "nested", parentBase);
            if (hit) { emitted++; visit(hit, depth + 1, p); }
          }
          const stack = [parsedJson];
          let nodes = 0, tries = 0;
          while (stack.length && nodes < MAX_WRAP_NODES && tries < 400 && out.length < cap) {
            const v = stack.pop();
            nodes++;
            if (typeof v === "string") {
              const s = v;
              if (!s || s.length > 64 * 1024) { continue; }
              const b64shape = s.length >= 12 && s.length <= 16384 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(s);
              const jwtish = s.indexOf(".") >= 0 && /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./.test(s);
              if (!(/^data:/i.test(s) || s[0] === "{" || s[0] === "[" || b64shape || jwtish || s.indexOf("%") >= 0)) { continue; }
              tries++;
              emitted += expandText(parent, parentBase, rawVal, s, chain2, depth, layer + 1);
              continue;
            }
            if (Array.isArray(v)) {
              for (const x of v) { if (stack.length < MAX_WRAP_NODES) { stack.push(x); } }
              continue;
            }
            if (v && typeof v === "object") {
              for (const k of Object.keys(v)) { if (stack.length < MAX_WRAP_NODES) { stack.push(v[k]); } }
            }
          }
          if (emitted) { return emitted; }
        }
      }

      // 6. Text that holds one or more addresses. extract() trims sentence
      //    punctuation and gives every hit its own chain.
      let picked = 0;
      for (const h of extract(trimmed, { base: parentBase, how: "nested", max: cap - out.length })) {
        if (out.length >= cap) { break; }
        const p = parse(h.url, parentBase);
        if (!p.valid || !usefulScheme(p.scheme)) { continue; }
        const hit = pushNested(parent, p, h.raw, chainMerge(chain2, h.decodedFrom), rawVal, "nested", parentBase);
        if (hit) { picked++; visit(hit, depth + 1, p); }
      }
      return picked;
    };

    const visit = (h, depth, parsed) => {
      if (depth > maxDepth || out.length >= cap) { return; }
      const p = parsed || parse(h.url, h.base || o.base || "");
      if (!p.valid) { return; }
      if (p.scheme === "data") { checkData(h, p); return; }
      // cid:, blob:, javascript: and file: have no query semantics worth
      // following, and the hostless ones cannot anchor a relative next hop.
      if (!EXPAND_SCHEMES.has(p.scheme)) { return; }
      const parentBase = baseFor(h, p);
      const chain = h.decodedFrom || [];
      for (const param of p.params.concat(p.hashParams)) {
        if (out.length >= cap || depth >= maxDepth) { break; }
        if (!param.rawValue && !param.value) { continue; }
        if (param.rawValue.length > 256 * 1024) { continue; }
        const dec = percentDecode(param.rawValue.replace(/\+/g, " "), L.decodeRounds);
        expandText(h, parentBase, param.rawValue, param.value, chainMerge(chain, dec.chain), depth, 0);
      }
    };

    visit(root, 0, rootParsed);
    return out;
  };

  return Object.freeze({
    extract,
    parse,
    parseParams,
    parseHashParams,
    decodeEntities,
    percentDecode,
    extractHtml,
    extractCss,
    extractJson,
    extractHeader,
    expandNested,
    canonical,
    key,
    dedupe,
    looksUrlish,
  });
})();
