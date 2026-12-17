// ==========================================================================
// EVIL MAIL — ingest
// The surfaces around the body: headers, attachments, raw HTTP, HAR dumps and
// access logs. Nothing here fetches, unzips to disk, renders a PDF or runs a
// macro. Every loop has a ceiling; every failure becomes a warning, not a throw.
// ==========================================================================
const EvilIngest = (() => {
  "use strict";

  const VERSION = "1.0.0";
  const LIMITS = EvilShared.LIMITS;

  // Local ceilings. They are smaller than the archive-wide limits because a
  // single header, a single PDF stream or a single log line is not the archive.
  const MAX_HEADERS = 400;
  const MAX_MESSAGES = 200;
  const MAX_HAR_ENTRIES = 500;
  const MAX_LOG_LINES = 5000;
  const MAX_ZIP_ENTRIES = 2000;
  const MAX_ZIP_SCAN = 200;
  const MAX_PDF_HITS = 5000;
  const MAX_TEXT = LIMITS.partText;
  const MAX_PREVIEW = 8192;
  const MAX_BODY_SCAN = 2 * 1024 * 1024;
  const MAX_PARAMS = 2000;

  const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

  // ------------------------------------------------------------------ small
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  const get = (o, k, d) => {
    try { return o && typeof o === "object" && k in o ? o[k] : d; }
    catch { return d; }
  };

  const arr = (v) => (Array.isArray(v) ? v : []);
  const str = (v, max = 65536) => {
    try {
      const s = v === null || v === undefined ? "" : String(v);
      return s.length > max ? s.slice(0, max) : s;
    } catch { return ""; }
  };
  const num = (v, d = 0) => {
    const n = typeof v === "number" ? v : Number(v);
    return Number.isFinite(n) ? n : d;
  };
  const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
  const lower = (s) => EvilShared.lower(s);
  const trim = (s) => EvilShared.trim(s);
  const oneLine = (s, n = 400) => EvilShared.oneLine(s, n);
  const visible = (s, n = 400) => EvilShared.visible(s, n);

  // A byte pattern, kept as bytes so a binary scan never builds a second copy
  // of the file just to call indexOf.
  const B = (s) => EvilShared.utf8(s);

  const bytesOf = (v) => {
    if (v instanceof Uint8Array) { return v; }
    if (v instanceof ArrayBuffer) { return new Uint8Array(v); }
    if (ArrayBuffer.isView(v)) { return new Uint8Array(v.buffer, v.byteOffset, v.byteLength); }
    if (typeof v === "string") { return EvilShared.utf8(v); }
    return new Uint8Array(0);
  };

  const textOf = (v, charset = "utf-8") => {
    if (typeof v === "string") { return v; }
    try { return EvilShared.decode(bytesOf(v), charset); } catch { return ""; }
  };

  const decodePercent = (s) => {
    const t = str(s, 16384).replace(/\+/g, " ");
    try { return decodeURIComponent(t); }
    catch {
      // One broken escape must not hide the rest of the value.
      return t.replace(/%([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
    }
  };

  const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

  const decodeEntities = (s, rounds = 2) => {
    let t = String(s || "");
    for (let r = 0; r < rounds; r++) {
      if (t.indexOf("&") < 0) { break; }
      t = t.replace(/&(#x?[0-9a-f]{1,6}|[a-z]{2,8});/gi, (m, body) => {
        if (body[0] === "#") {
          const hex = body[1] === "x" || body[1] === "X";
          const n = parseInt(body.slice(hex ? 2 : 1), hex ? 16 : 10);
          if (!Number.isFinite(n) || n < 0 || n > 0x10ffff) { return m; }
          try { return String.fromCodePoint(n); } catch { return m; }
        }
        const v = ENTITIES[lower(body)];
        return v === undefined ? m : v;
      });
    }
    return t;
  };

  // ------------------------------------------------------------------ context
  // The engine owns the real context. We copy only what we need and keep the
  // warning array by reference so the report sees what the scanner saw.
  const baseCtx = (part, ctx) => {
    const base = ctx && typeof ctx === "object" ? ctx : {};
    const warnings = Array.isArray(base.warnings) ? base.warnings : [];
    const counters = base.counters && typeof base.counters === "object"
      ? base.counters
      : { findings: 0, urls: 0, headers: 0 };
    const pid = str(get(part, "id", get(base, "partId", "?")), 200) || "?";
    const depth = num(get(part, "depth", get(base, "mimeDepth", 0)), 0);
    const enc = str(get(base, "encoding", ""), 80);
    return {
      part: part || get(base, "part", null),
      partId: pid,
      mimeDepth: depth,
      encoding: enc,
      // EvilClassify reads ctx.source when it builds findings. Giving it the
      // normalized source here keeps classifier rows pointing at the same MIME
      // part the ingest rows do.
      source: { part: pid, header: null, offset: 0, mimeDepth: depth, encoding: enc },
      warnings,
      counters,
      budget: get(base, "budget", null),
      zipDepth: num(get(base, "zipDepth", 0), 0),
      attachmentDepth: num(get(base, "attachmentDepth", 0), 0),
      limits: get(base, "limits", null) || LIMITS,
      parent: base,
    };
  };

  const WARN_SEEN = new WeakMap();

  const warn = (ctx, message) => {
    try {
      const text = oneLine(message, 300);
      if (!text) { return; }
      const list = ctx && Array.isArray(ctx.warnings) ? ctx.warnings : null;
      const key = list || (ctx && typeof ctx === "object" ? ctx : null);
      if (!key) { return; }
      let seen = WARN_SEEN.get(key);
      if (!seen) { seen = new Set(); WARN_SEEN.set(key, seen); }
      if (seen.has(text)) { return; }
      seen.add(text);
      if (list && list.length < 200) {
        try { list.push(text); } catch { /* a frozen caller array is not our problem */ }
      }
      const add = ctx && typeof ctx.addWarning === "function" ? ctx.addWarning : null;
      if (add) { try { add(text); } catch { /* keep scanning */ } }
    } catch { /* warnings must never be the reason a scan stops */ }
  };

  const overBudget = (ctx) => {
    try {
      const b = ctx && ctx.budget;
      return !!(b && typeof b.over === "function" && b.over());
    } catch { return false; }
  };

  // ------------------------------------------------------------------ findings
  const sourceOf = (ctx, extra) => {
    const p = ctx && ctx.part ? ctx.part : null;
    return {
      part: str(get(p, "id", ctx && ctx.partId ? ctx.partId : "?"), 200) || "?",
      header: extra && extra.header ? str(extra.header, 100) : null,
      offset: Math.max(0, num(extra && extra.offset, 0)),
      mimeDepth: num(get(p, "depth", ctx ? ctx.mimeDepth : 0), 0),
      encoding: str((extra && extra.encoding) || (ctx && ctx.encoding) || "", 60),
    };
  };

  const valueBits = (value) => {
    const v = value === null || value === undefined ? "" : str(value, 65536);
    return {
      valueMasked: v ? EvilShared.mask(v) : "",
      valueHash: v ? EvilShared.hashSync(v) : "",
      valueLen: v.length,
    };
  };

  const makeFinding = (spec, ctx) => {
    const s = spec && typeof spec === "object" ? spec : {};
    const bits = valueBits(s.value);
    // Most call sites pass source as `{ header, offset, encoding }`, while a
    // few use the flattened fields. Read either without letting an undefined
    // flattened field hide the object one.
    const src = s.source && typeof s.source === "object" ? s.source : null;
    const srcBits = src
      ? {
        header: src.header !== undefined ? src.header : s.header,
        offset: src.offset !== undefined ? src.offset : s.offset,
        encoding: src.encoding !== undefined ? src.encoding : s.encoding,
      }
      : s;
    return {
      category: str(s.category || "ingest.note", 80),
      severity: SEVERITIES.has(s.severity) ? s.severity : "info",
      rule: str(s.rule || "ingest.note", 80),
      param: s.param === null || s.param === undefined ? null : str(s.param, 120),
      valueMasked: s.valueMasked !== undefined ? str(s.valueMasked, 200) : bits.valueMasked,
      valueHash: s.valueHash !== undefined ? str(s.valueHash, 80) : bits.valueHash,
      valueLen: s.valueLen !== undefined ? num(s.valueLen, bits.valueLen) : bits.valueLen,
      scheme: str(s.scheme || "", 20),
      host: str(s.host || "", 255),
      path: str(s.path || "", 1024),
      source: sourceOf(ctx, srcBits),
      decodedFrom: arr(s.decodedFrom).slice(0, 10).map((x) => str(x, 40)),
      confidence: clamp(num(s.confidence, 0.7), 0, 1),
      title: str(s.title || "", 200),
      detail: str(s.detail || "", 500),
    };
  };

  const countFinding = (ctx, list) => {
    const counters = ctx && ctx.counters;
    if (counters && typeof counters === "object") {
      if (num(counters.findings, 0) >= LIMITS.findings) {
        warn(ctx, "Finding cap reached; the rest were counted but not kept.");
        return false;
      }
      counters.findings = num(counters.findings, 0) + 1;
    }
    return list.length < LIMITS.findings;
  };

  const emit = (ctx, list, spec) => {
    try {
      if (!countFinding(ctx, list)) { return null; }
      const f = makeFinding(spec, ctx);
      list.push(f);
      return f;
    } catch { return null; }
  };

  // Classifier findings are already shaped. We fill gaps, never overwrite a
  // redaction the classifier chose, and never copy a raw value into the record.
  const adopt = (ctx, list, f, extra) => {
    if (!f || typeof f !== "object") { return null; }
    try {
      if (!countFinding(ctx, list)) { return null; }
      const value = f.value === undefined ? "" : str(f.value, 65536);
      const src = f.source && typeof f.source === "object" ? f.source : null;
      const out = {
        category: str(f.category || "url.parameter", 80),
        severity: SEVERITIES.has(f.severity) ? f.severity : "info",
        rule: str(f.rule || "url.parameter", 80),
        param: f.param === null || f.param === undefined ? null : str(f.param, 120),
        valueMasked: str(f.valueMasked !== undefined ? f.valueMasked : (value ? EvilShared.mask(value) : ""), 200),
        valueHash: str(f.valueHash !== undefined ? f.valueHash : (value ? EvilShared.hashSync(value) : ""), 80),
        valueLen: f.valueLen !== undefined ? num(f.valueLen, value.length) : value.length,
        scheme: str(f.scheme || (extra && extra.scheme) || "", 20),
        host: str(f.host || (extra && extra.host) || "", 255),
        path: str(f.path || (extra && extra.path) || "", 1024),
        source: src ? {
          part: str(src.part || (ctx && ctx.partId) || "?", 200),
          header: src.header === undefined || src.header === null
            ? (extra && extra.header ? str(extra.header, 100) : null)
            : str(src.header, 100),
          offset: Math.max(0, src.offset === null || src.offset === undefined
            ? num(extra && extra.offset, 0)
            : num(src.offset, extra && extra.offset)),
          mimeDepth: src.mimeDepth === null || src.mimeDepth === undefined
            ? num(ctx ? ctx.mimeDepth : 0, 0)
            : num(src.mimeDepth, 0),
          encoding: str(src.encoding || (extra && extra.encoding) || (ctx && ctx.encoding) || "", 60),
        } : sourceOf(ctx, extra),
        decodedFrom: arr(f.decodedFrom).slice(0, 10).map((x) => str(x, 40)),
        confidence: clamp(num(f.confidence, 0.8), 0, 1),
        title: str(f.title || "", 200),
        detail: str(f.detail || "", 500),
      };
      list.push(out);
      return out;
    } catch { return null; }
  };

  // Nested scanners already counted their findings against the shared counter.
  // absorb() merges them without counting twice; finalize() dedupes later.
  const absorb = (list, items) => {
    for (const f of arr(items)) {
      if (f && typeof f === "object" && list.length < LIMITS.findings) { list.push(f); }
    }
  };

  const finalize = (list) => {
    try {
      const clean = list.filter((f) => f && typeof f === "object");
      const deduped = EvilShared.dedupeFindings(clean);
      return EvilShared.sortFindings(deduped);
    } catch { return list; }
  };

  // ------------------------------------------------------------------ adapters
  // mail-urls and mail-classify are earlier namespaces in the build. Their
  // exact arity is theirs to choose, so the calls below try the shapes the
  // spec allows and stop at the first array. A missing module is a warning,
  // not a crash: the rest of the header scanner still has work to do.
  const urlModule = () => {
    try { return typeof EvilUrls !== "undefined" && EvilUrls ? EvilUrls : null; }
    catch { return null; }
  };

  const classifyModule = () => {
    try { return typeof EvilClassify !== "undefined" && EvilClassify ? EvilClassify : null; }
    catch { return null; }
  };

  const asHits = (v) => {
    if (Array.isArray(v)) { return v; }
    if (v && typeof v === "object" && Array.isArray(v.hits)) { return v.hits; }
    if (v && typeof v === "object" && typeof v.url === "string") { return [v]; }
    return [];
  };

  const asFindings = (v) => {
    if (Array.isArray(v)) { return v; }
    if (v && typeof v === "object" && Array.isArray(v.findings)) { return v.findings; }
    if (v && typeof v === "object" && typeof v.category === "string") { return [v]; }
    return [];
  };

  const normHit = (h, fallbackHow = "header") => {
    if (!h) { return null; }
    if (typeof h === "string") { h = { url: h, raw: h }; }
    if (typeof h !== "object") { return null; }
    const url = str(h.url || h.href || h.raw || h.value, 8192);
    if (!url) { return null; }
    return {
      url,
      raw: str(h.raw || h.url || url, 16384),
      start: Math.max(0, num(h.start, 0)),
      end: Math.max(0, num(h.end, url.length)),
      how: str(h.how || fallbackHow, 30),
      decodedFrom: arr(h.decodedFrom).slice(0, 10).map((x) => str(x, 40)),
      base: h.base ? str(h.base, 2048) : null,
    };
  };

  const dedupeHits = (hits) => EvilShared.uniqBy(hits.filter(Boolean), (h) => `${h.url}\u0001${h.how}\u0001${h.start}`);

  const fallbackExtract = (value) => {
    // Used only when mail-urls is absent. It deliberately finds less than the
    // real extractor: absolute http(s) and mailto, stopping at markup.
    const text = str(value, LIMITS.headerValue);
    const out = [];
    const rx = /(?:https?:\/\/|mailto:)[^\s<>"'`]+/gi;
    let m, guard = 0;
    while ((m = rx.exec(text)) && guard++ < 500) {
      let raw = m[0];
      while (/[),.;\]}]$/.test(raw)) { raw = raw.slice(0, -1); }
      if (!raw) { continue; }
      out.push({ url: raw, raw, start: m.index, end: m.index + raw.length, how: "plain", decodedFrom: [] });
    }
    return out;
  };

  const extractHeader = (value, ctx, header) => {
    const text = str(value, LIMITS.headerValue);
    if (!text) { return []; }
    const m = urlModule();
    let raw = null;
    if (m) {
      for (const name of ["extractHeader", "extract"]) {
        if (typeof m[name] !== "function") { continue; }
        try {
          raw = m[name](text, str(get(ctx, "base", ""), 2048));
          if (raw !== undefined) { break; }
        } catch (e) {
          warn(ctx, `${name} could not read ${header || "a header"}: ${oneLine(e && e.message, 120)}`);
        }
      }
    } else {
      warn(ctx, "mail-urls is not loaded; using the small header URL scan.");
    }
    const hits = dedupeHits(asHits(raw === null ? fallbackExtract(text) : raw).map((h) => normHit(h, "header")));
    if (ctx && ctx.counters) { ctx.counters.urls = num(ctx.counters.urls, 0) + hits.length; }
    return hits;
  };

  const extractText = (value, ctx, how = "plain") => {
    const text = str(value, MAX_TEXT);
    if (!text) { return []; }
    const m = urlModule();
    let raw = null;
    if (m) {
      for (const name of ["extract", "extractText", "scanText"]) {
        if (typeof m[name] !== "function") { continue; }
        try {
          raw = m[name](text, { base: str(get(ctx, "base", ""), 2048), how, max: LIMITS.urls });
          if (raw !== undefined) { break; }
        } catch (e) {
          warn(ctx, `${name} could not read text: ${oneLine(e && e.message, 120)}`);
        }
      }
    } else {
      warn(ctx, "mail-urls is not loaded; using the small text URL scan.");
    }
    const hits = dedupeHits(asHits(raw === null ? fallbackExtract(text) : raw).map((h) => normHit(h, how)));
    if (ctx && ctx.counters) { ctx.counters.urls = num(ctx.counters.urls, 0) + hits.length; }
    return hits;
  };

  const extractHtml = (value, ctx) => {
    const text = str(value, MAX_TEXT);
    if (!text) { return []; }
    const m = urlModule();
    let raw = null;
    if (m) {
      for (const name of ["extractHtml", "extract"]) {
        if (typeof m[name] !== "function") { continue; }
        try {
          raw = name === "extractHtml"
            ? m[name](text, str(get(ctx, "base", ""), 2048), { depth: 0 })
            : m[name](text, { base: str(get(ctx, "base", ""), 2048), how: "html", max: LIMITS.urls });
          if (raw !== undefined) { break; }
        } catch (e) {
          warn(ctx, `${name} could not read HTML: ${oneLine(e && e.message, 120)}`);
        }
      }
    } else {
      warn(ctx, "mail-urls is not loaded; using the small HTML URL scan.");
    }
    const hits = dedupeHits(asHits(raw === null ? fallbackExtract(text) : raw).map((h) => normHit(h, "html")));
    if (ctx && ctx.counters) { ctx.counters.urls = num(ctx.counters.urls, 0) + hits.length; }
    return hits;
  };

  const parseUrl = (value, base = "") => {
    const raw = str(value, 16384);
    const m = urlModule();
    if (m && typeof m.parse === "function") {
      try {
        const p = m.parse(raw, str(base, 2048) || undefined);
        if (p && typeof p === "object") { return p; }
      } catch { /* fall through to the platform parser */ }
    }
    const u = EvilShared.urlOf(raw);
    if (!u) {
      return { href: raw, scheme: "", host: "", port: "", path: "", query: "", fragment: "", params: [], hashParams: [], valid: false };
    }
    const params = [];
    try {
      u.searchParams.forEach((v, k) => params.push({ name: k, value: v, rawName: k, rawValue: v }));
    } catch { /* a URL with a broken query is still a URL */ }
    const hashParams = [];
    try {
      const hp = new URLSearchParams(u.hash.replace(/^#/, ""));
      hp.forEach((v, k) => hashParams.push({ name: k, value: v, rawName: k, rawValue: v }));
    } catch { /* ignore */ }
    return {
      href: u.href,
      scheme: lower(u.protocol.replace(/:$/, "")),
      host: lower(u.hostname).replace(/\.$/, ""),
      port: u.port,
      path: u.pathname,
      query: u.search.replace(/^\?/, ""),
      fragment: u.hash.replace(/^#/, ""),
      params,
      hashParams,
      valid: true,
    };
  };

  const urlMeta = (url) => {
    const p = parseUrl(url);
    return { scheme: str(p.scheme, 20), host: str(p.host, 255), path: str(p.path, 1024) };
  };

  const classifyHeader = (name, value, ctx, header) => {
    const m = classifyModule();
    if (!m || typeof m.scanHeader !== "function") {
      warn(ctx, "mail-classify is not loaded; header rules were skipped.");
      return [];
    }
    const h = header || { name, value };
    const attempts = [];
    try {
      const arity = m.scanHeader.length;
      if (arity >= 3) {
        attempts.push(() => m.scanHeader(name, value, ctx));
        attempts.push(() => m.scanHeader(h, ctx));
      } else if (arity === 2) {
        attempts.push(() => m.scanHeader(h, ctx));
        attempts.push(() => m.scanHeader(name, value));
      } else {
        attempts.push(() => m.scanHeader(h, ctx));
      }
      if (ctx && ctx.part) { attempts.push(() => m.scanHeader(ctx.part, h, ctx)); }
    } catch {
      attempts.push(() => m.scanHeader(h, ctx));
    }
    for (const call of attempts) {
      try {
        const got = call();
        if (got === undefined || got === null) { continue; }
        return asFindings(got);
      } catch (e) {
        warn(ctx, `scanHeader could not read ${name}: ${oneLine(e && e.message, 120)}`);
      }
    }
    return [];
  };

  const classifyHit = (hit, ctx, extra) => {
    const m = classifyModule();
    if (!m || !hit) { return []; }
    const names = ["scanUrl", "classifyUrl", "scanHit", "classifyHit"];
    for (const name of names) {
      if (typeof m[name] !== "function") { continue; }
      const parsed = parseUrl(hit.url);
      const attempts = [
        () => m[name](parsed, ctx),
        () => m[name](hit, ctx),
        () => m[name](hit.url, ctx),
      ];
      for (const call of attempts) {
        try {
          const got = call();
          if (got === undefined || got === null) { continue; }
          const found = asFindings(got);
          if (!found.length) { continue; }
          const meta = urlMeta(hit.url);
          return found.map((f) => {
            if (!f || typeof f !== "object") { return f; }
            return Object.assign({}, f, {
              scheme: f.scheme || meta.scheme,
              host: f.host || meta.host,
              path: f.path || meta.path,
              decodedFrom: arr(f.decodedFrom).length ? f.decodedFrom : hit.decodedFrom,
              source: f.source || sourceOf(ctx, { header: extra && extra.header, offset: extra && extra.offset, encoding: extra && extra.encoding }),
            });
          });
        } catch (e) {
          warn(ctx, `${name} could not classify a URL: ${oneLine(e && e.message, 120)}`);
        }
      }
    }
    return [];
  };

  const emitUrl = (hit, ctx, list, extra) => {
    if (!hit) { return []; }
    const meta = urlMeta(hit.url);
    const ex = Object.assign({ scheme: meta.scheme, host: meta.host, path: meta.path }, extra || {});
    const out = [];
    for (const f of classifyHit(hit, ctx, ex)) {
      const got = adopt(ctx, list, f, ex);
      if (got) { out.push(got); }
    }
    return out;
  };

  // ------------------------------------------------------------------ header text
  // EvilMime has already unfolded most headers; a raw block handed straight to
  // scanHeaders has not. Unfolding twice is harmless, so do it here too.
  const unfold = (value) => {
    let s = str(value, LIMITS.headerValue);
    if (s.indexOf("\n") < 0 && s.indexOf("\r") < 0) { return EvilShared.collapse(s); }
    s = s.replace(/\r\n|\r|\n/g, "\n").replace(/\n[ \t]+/g, " ");
    return EvilShared.collapse(s);
  };

  const qDecodeBytes = (s, charset = "utf-8") => {
    const t = String(s || "").replace(/_/g, " ");
    const out = [];
    for (let i = 0; i < t.length && out.length < 65536; i++) {
      if (t[i] === "=" && /^[0-9a-f]{2}$/i.test(t.slice(i + 1, i + 3))) {
        out.push(parseInt(t.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        const code = t.charCodeAt(i);
        if (code < 128) { out.push(code); }
        else { for (const b of EvilShared.utf8(t[i])) { out.push(b); } }
      }
    }
    try { return EvilShared.decode(new Uint8Array(out), charset || "utf-8"); }
    catch { return EvilShared.latin1(new Uint8Array(out)); }
  };

  const cleanCharset = (cs) => {
    const c = lower(String(cs || "").replace(/^["']|["']$/g, "")).split("*")[0];
    if (/^(utf-?8|us-ascii|ascii|iso-8859-1|latin1|windows-1252|cp1252|utf-16(le|be)?|shift_jis|euc-jp|gb2312|gbk|big5|koi8-r|iso-8859-\d+|windows-125\d)$/.test(c)) { return c; }
    return "utf-8";
  };

  // RFC 2047 encoded words show up in Subject, From and filenames. Decoding
  // them here is not cosmetic: a base64 word can hide a URL or an address.
  const decodeWords = (value) => {
    const s = str(value, LIMITS.headerValue);
    if (s.indexOf("=?") < 0) { return { text: s, used: [] }; }
    const used = [];
    let out = s.replace(/=\?([^?\s]{1,40})\?([bBqQ])\?([^?\s]{0,4000})\?=/g, (m, cs, enc, body) => {
      try {
        const charset = cleanCharset(cs);
        if (lower(enc) === "b") {
          const bytes = EvilShared.b64ToBytes(body);
          if (!bytes.length) { return m; }
          used.push("rfc2047-b");
          return EvilShared.decode(bytes, charset);
        }
        used.push("rfc2047-q");
        return qDecodeBytes(body, charset);
      } catch { return m; }
    });
    // Adjacent encoded words are joined without the whitespace between them.
    out = out.replace(/\?=\s+=\?/g, "?==?");
    return { text: out, used: Array.from(new Set(used)) };
  };

  // Split on a separator that lives at the top level only. Angle brackets,
  // quotes and parentheses all have meaning in the headers that use this.
  const splitTopLevel = (value, sep = ",") => {
    const s = str(value, LIMITS.headerValue);
    const out = [];
    let start = 0, quote = false, esc = false, angle = 0, paren = 0, bracket = 0;
    for (let i = 0; i < s.length && out.length < 500; i++) {
      const c = s[i];
      if (esc) { esc = false; continue; }
      if (c === "\\") { esc = true; continue; }
      if (c === '"' && !angle) { quote = !quote; continue; }
      if (quote) { continue; }
      if (c === "<") { angle++; continue; }
      if (c === ">" && angle) { angle--; continue; }
      if (c === "(") { paren++; continue; }
      if (c === ")" && paren) { paren--; continue; }
      if (c === "[") { bracket++; continue; }
      if (c === "]" && bracket) { bracket--; continue; }
      if (c === sep && !angle && !paren && !bracket) {
        out.push({ text: s.slice(start, i), start, end: i });
        start = i + 1;
      }
    }
    if (start <= s.length) { out.push({ text: s.slice(start), start, end: s.length }); }
    return out;
  };

  const unquote = (v) => {
    let s = trim(v);
    if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
      s = s.slice(1, -1).replace(/\\(.)/g, "$1");
    }
    return s;
  };

  const decodeRfc2231 = (value) => {
    const s = str(value, 8192);
    const parts = s.split("'");
    let charset = "utf-8", encoded = s;
    if (parts.length >= 3) { charset = cleanCharset(parts[0]); encoded = parts.slice(2).join("'"); }
    const bytes = [];
    for (let i = 0; i < encoded.length && bytes.length < 4096; i++) {
      if (encoded[i] === "%" && /^[0-9a-f]{2}$/i.test(encoded.slice(i + 1, i + 3))) {
        bytes.push(parseInt(encoded.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        const code = encoded.charCodeAt(i);
        if (code < 128) { bytes.push(code); }
        else { for (const b of EvilShared.utf8(encoded[i])) { bytes.push(b); } }
      }
    }
    try { return EvilShared.decode(new Uint8Array(bytes), charset); }
    catch { return EvilShared.latin1(new Uint8Array(bytes)); }
  };

  const splitParams = (value) => {
    const tokens = splitTopLevel(value, ";");
    const head = tokens.length ? tokens.shift().text : "";
    const params = {}, list = [];
    for (const t of tokens) {
      const raw = trim(t.text);
      if (!raw) { continue; }
      const eq = raw.indexOf("=");
      const name = lower(trim(eq < 0 ? raw : raw.slice(0, eq)));
      const val = eq < 0 ? "" : unquote(raw.slice(eq + 1));
      if (!name) { continue; }
      if (!(name in params)) { params[name] = val; }
      if (list.length < 100) { list.push({ name, value: val, raw }); }
    }
    return { value: trim(head), params, list };
  };

  const filenameFromParams = (params) => {
    if (!params || typeof params !== "object") { return ""; }
    if (params["filename*"]) { return decodeRfc2231(params["filename*"]); }
    const pieces = [];
    for (let i = 0; i < 20; i++) {
      const star = params[`filename*${i}*`];
      const plain = params[`filename*${i}`];
      if (star !== undefined) { pieces.push(star); }
      else if (plain !== undefined) { pieces.push(encodeURIComponent(plain)); }
      else { break; }
    }
    if (pieces.length) { return decodeRfc2231(pieces.join("")); }
    if (params["filename"]) { return decodeRfc2231(params["filename"]); }
    if (params["name"]) { return decodeRfc2231(params["name"]); }
    return "";
  };

  const EMAIL_RX = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,6}/g;

  const addressesIn = (value) => {
    const s = str(value, LIMITS.headerValue);
    const out = [], seen = new Set();
    const angle = /<([^<>\s]{1,320})>/g;
    let m, guard = 0;
    while ((m = angle.exec(s)) && guard++ < 100) {
      const addr = trim(m[1]).replace(/^mailto:/i, "");
      if (addr && !seen.has(lower(addr))) {
        seen.add(lower(addr));
        out.push({ address: addr, name: "", raw: m[0] });
      }
    }
    if (!out.length) {
      EMAIL_RX.lastIndex = 0;
      let g = 0;
      while ((m = EMAIL_RX.exec(s)) && g++ < 100) {
        const addr = m[0];
        const key = lower(addr);
        if (!seen.has(key) && addr.length <= 320) {
          seen.add(key);
          out.push({ address: addr, name: "", raw: addr });
        }
      }
    }
    return out.slice(0, 30);
  };

  const isEmail = (v) => {
    const s = trim(v);
    return s.length <= 320 && /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(s);
  };

  const ipv4sIn = (value) => {
    const s = str(value, LIMITS.headerValue);
    const out = [], seen = new Set();
    const rx = /(?:^|[^\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])/g;
    let m, guard = 0;
    while ((m = rx.exec(s)) && guard++ < 200) {
      const ip = m[1];
      const parts = ip.split(".").map(Number);
      if (parts.length !== 4 || parts.some((n) => n > 255)) { continue; }
      if (!seen.has(ip)) { seen.add(ip); out.push(ip); }
    }
    // IPv6 is only worth a second look when there are at least two colons.
    const rx6 = /(?:^|[\s\[(])([0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7})(?=[\]) ,;]|$)/gi;
    guard = 0;
    while ((m = rx6.exec(s)) && guard++ < 100) {
      const ip = m[1];
      if (!seen.has(lower(ip))) { seen.add(lower(ip)); out.push(ip); }
    }
    return out.slice(0, 30);
  };

  const messageIdsIn = (value) => {
    const s = str(value, LIMITS.headerValue);
    const out = [], seen = new Set();
    const rx = /<([^<>\s]{1,400})>/g;
    let m, guard = 0;
    while ((m = rx.exec(s)) && guard++ < 100) {
      const id = m[1];
      if (!seen.has(id)) { seen.add(id); out.push(id); }
    }
    if (!out.length) {
      for (const part of s.split(/[\s,]+/)) {
        if (part.length >= 8 && part.indexOf("@") > 0 && out.length < 30) { out.push(part.replace(/^<|>$/g, "")); }
      }
    }
    return out.slice(0, 60);
  };

  const parseTagAttrs = (tag) => {
    const s = str(tag, 16384);
    const attrs = {}, list = [];
    const rx = /([A-Za-z_:][-A-Za-z0-9_:.]{0,40})\s*=\s*(?:"([^"]{0,8192})"|'([^']{0,8192})'|([^\s"'=<>`]{0,8192}))/g;
    let m, guard = 0;
    while ((m = rx.exec(s)) && guard++ < 100) {
      const name = lower(m[1]);
      const value = decodeEntities(m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : (m[4] || ""));
      if (!hasOwn(attrs, name)) { attrs[name] = value; }
      list.push({ name, value });
    }
    return { attrs, list };
  };

  const xmlTagValue = (text, name) => {
    const t = str(text, 2 * 1024 * 1024);
    const safe = EvilShared.escapeRegExp(name);
    const rx = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${safe}(?:\\s[^>]{0,256})?>([\\s\\S]{0,8192}?)<\\/(?:[A-Za-z0-9_.-]+:)?${safe}>`, "i");
    const m = rx.exec(t);
    if (!m) { return ""; }
    return decodeEntities(trim(m[1].replace(/^<!\[CDATA\[|\]\]>$/g, "")));
  };

  const maskFileName = (name) => {
    const s = str(name, 512);
    if (!s) { return ""; }
    const m = /(\.[A-Za-z0-9]{1,12})$/.exec(s);
    const ext = m ? m[1] : "";
    const base = ext ? s.slice(0, -ext.length) : s;
    return `${EvilShared.mask(base, 2)}${ext}`;
  };

  const paramBits = (name, value, source) => {
    const v = str(value, 8192);
    return {
      name: str(name, 200),
      value: v,
      valueMasked: v ? EvilShared.mask(v) : "",
      valueHash: v ? EvilShared.hashSync(v) : "",
      valueLen: v.length,
      source: source || "query",
    };
  };

  // ------------------------------------------------------------------ header lists
  // Every header surface arrives in one of four shapes depending on whether it
  // came from EvilMime, a HAR entry, a raw HTTP block or a test. Flatten them
  // all to {name, value, raw, offset} before anyone else has to care.
  const headerRecords = (input) => {
    const out = [];
    const push = (name, value, raw, offset) => {
      if (out.length >= MAX_HEADERS) { return; }
      const n = str(name, 100).replace(/[\r\n:]/g, "");
      if (!n) { return; }
      const v = str(value === null || value === undefined ? "" : value, LIMITS.headerValue);
      out.push({ name: n, value: v, raw: str(raw === undefined ? v : raw, LIMITS.headerValue), offset: Math.max(0, num(offset, 0)) });
    };
    const fromList = (list) => {
      for (const h of arr(list)) {
        if (out.length >= MAX_HEADERS) { break; }
        if (!h) { continue; }
        if (typeof h === "string") {
          const i = h.indexOf(":");
          if (i > 0) { push(h.slice(0, i), trim(h.slice(i + 1)), h, 0); }
        } else if (Array.isArray(h)) {
          push(h[0], h[1], h[1], 0);
        } else if (typeof h === "object") {
          const name = get(h, "name", get(h, "key", ""));
          const value = get(h, "value", get(h, "raw", ""));
          if (Array.isArray(value)) {
            for (const v of value) { push(name, v, get(h, "raw", v), get(h, "offset", 0)); }
          } else {
            push(name, value, get(h, "raw", value), get(h, "offset", 0));
          }
        }
      }
    };
    if (typeof input === "string" || input instanceof Uint8Array) {
      const text = typeof input === "string" ? input : EvilShared.latin1(input);
      let at = 0;
      for (const line of text.split(/\r\n|\r|\n/)) {
        if (out.length >= MAX_HEADERS || at > LIMITS.headerValue * 4) { break; }
        // A raw message handed to scanHeaders carries a body after the first
        // blank line. Stop there; the body has its own scanners.
        if (!line.trim()) { at += line.length + 2; break; }
        const i = line.indexOf(":");
        if (i > 0) { push(line.slice(0, i), trim(line.slice(i + 1)), line, at); }
        at += line.length + 2;
      }
      return out;
    }
    if (Array.isArray(input)) {
      fromList(input);
      return out;
    }
    if (input && typeof input === "object") {
      const inner = get(input, "headers", null);
      if (typeof inner === "string" || inner instanceof Uint8Array) {
        return headerRecords(inner);
      }
      if (inner && !Array.isArray(inner) && typeof inner === "object") {
        for (const k of Object.keys(inner)) {
          if (out.length >= MAX_HEADERS) { break; }
          const v = get(inner, k, "");
          if (Array.isArray(v)) { for (const x of v) { push(k, x, x, 0); } }
          else { push(k, v, v, 0); }
        }
        return out;
      }
      if (Array.isArray(inner)) {
        fromList(inner);
        if (out.length || !get(input, "headerMap", null)) { return out; }
      }
      const map = get(input, "headerMap", null);
      if (map && typeof map === "object" && !Array.isArray(map)) {
        for (const k of Object.keys(map)) {
          if (out.length >= MAX_HEADERS) { break; }
          const v = get(map, k, "");
          if (Array.isArray(v)) { for (const x of v) { push(k, x, x, 0); } }
          else { push(k, v, v, 0); }
        }
        if (out.length) { return out; }
      }
      if (inner) { return out; }
      for (const k of Object.keys(input)) {
        if (out.length >= MAX_HEADERS) { break; }
        const v = get(input, k, "");
        if (Array.isArray(v)) { for (const x of v) { push(k, x, x, 0); } }
        else if (typeof v === "string") { push(k, v, v, 0); }
      }
    }
    return out;
  };

  const cookieNameIsSession = (name) => /^(?:__host-|__secure-)?(?:session|sess|sid|auth|access|refresh|token|jwt|remember|login|user|csrf|xsrf|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid)/i.test(String(name || ""));

  const parseSetCookie = (value) => {
    const parts = splitTopLevel(value, ";");
    const first = parts.length ? parts.shift().text : "";
    const eq = first.indexOf("=");
    if (eq <= 0) { return null; }
    const name = trim(first.slice(0, eq));
    let val = trim(first.slice(eq + 1));
    if (val.length >= 2 && val[0] === '"' && val[val.length - 1] === '"') { val = val.slice(1, -1).replace(/\\(.)/g, "$1"); }
    const attrs = {};
    for (const p of parts) {
      const t = trim(p.text);
      if (!t) { continue; }
      const i = t.indexOf("=");
      const k = lower(trim(i < 0 ? t : t.slice(0, i)));
      const v = i < 0 ? "" : unquote(t.slice(i + 1));
      if (k) { attrs[k] = v; }
    }
    return { name: str(name, 128), value: str(val, 4096), attrs };
  };

  const parseCookieHeader = (value) => {
    const out = [];
    for (const part of splitTopLevel(value, ";")) {
      if (out.length >= 200) { break; }
      const t = trim(part.text);
      if (!t) { continue; }
      const eq = t.indexOf("=");
      if (eq <= 0) { continue; }
      let v = trim(t.slice(eq + 1));
      if (v.length >= 2 && v[0] === '"' && v[v.length - 1] === '"') { v = v.slice(1, -1); }
      out.push({ name: str(trim(t.slice(0, eq)), 128), value: str(v, 4096) });
    }
    return out;
  };

  const classifyCookie = (name, value, attrs, ctx) => {
    const m = classifyModule();
    if (!m) { return []; }
    for (const fn of ["scanCookie", "classifyCookie"]) {
      if (typeof m[fn] !== "function") { continue; }
      for (const call of [() => m[fn](name, value, attrs, ctx), () => m[fn]({ name, value, attrs }, ctx), () => m[fn](name, value)]) {
        try {
          const got = call();
          if (got === undefined || got === null) { continue; }
          return asFindings(got);
        } catch { /* try the next shape */ }
      }
    }
    return [];
  };

  const cookieFlags = (attrs) => {
    const flags = [];
    for (const k of ["domain", "path", "expires", "max-age", "samesite", "priority", "partitioned"]) {
      if (attrs[k] !== undefined) { flags.push(`${k}=${attrs[k] || "true"}`); }
    }
    if (attrs.secure !== undefined) { flags.push("secure"); }
    if (attrs.httponly !== undefined) { flags.push("httponly"); }
    return flags.join("; ");
  };

  const cookieFinding = (cookie, attrs, ctx, out, header, offset) => {
    const name = cookie.name, value = cookie.value;
    const lname = lower(name);
    const session = cookieNameIsSession(lname);
    const shape = value.length >= 16 ? EvilShared.opaqueShape(value) : null;
    const bits = valueBits(value);
    const category = session ? "cookie.session" : shape ? "cookie.opaque" : "cookie.value";
    const severity = session ? "high" : shape ? "medium" : "low";
    emit(ctx, out, {
      category, severity,
      rule: session ? "ingest.cookie.session" : shape ? "ingest.cookie.opaque" : "ingest.cookie.value",
      param: name, value: value, valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
      source: { header, offset },
      title: session ? "Session cookie in the archive" : "Cookie value",
      detail: session
        ? "A cookie with a session-style name. If it has not expired it may still open the account."
        : shape ? `A ${shape.shape} cookie value (${value.length} characters).` : "A cookie value carried in the dump.",
      confidence: session ? 0.9 : 0.7,
    });
    for (const f of classifyCookie(name, value, attrs, ctx)) {
      adopt(ctx, out, f, { header, offset });
    }
    if (attrs) {
      const flags = cookieFlags(attrs);
      if (flags) {
        emit(ctx, out, {
          category: "cookie.attributes", severity: "info", rule: "ingest.cookie.attributes",
          param: name, value: flags, valueMasked: visible(flags, 200), valueHash: EvilShared.hashSync(flags), valueLen: flags.length,
          source: { header, offset },
          title: "Cookie scope flags",
          detail: "Where and how long the browser was willing to send this cookie.",
          confidence: 0.95,
        });
      }
      if (attrs.domain) {
        emit(ctx, out, {
          category: "cookie.domain", severity: "low", rule: "ingest.cookie.domain", param: name, value: attrs.domain,
          source: { header, offset }, title: "Cookie shared across a domain", detail: "The Domain attribute widens the cookie past the exact host.", confidence: 0.9,
        });
      }
      if (attrs["max-age"] !== undefined || attrs.expires !== undefined) {
        const maxAge = num(attrs["max-age"], NaN);
        let longLived = Number.isFinite(maxAge) && maxAge > 31536000;
        if (!longLived && attrs.expires) {
          const when = Date.parse(attrs.expires);
          longLived = Number.isFinite(when) && when - Date.now() > 31536000 * 1000;
        }
        if (longLived) {
          emit(ctx, out, {
            category: "cookie.longlived", severity: "low", rule: "ingest.cookie.longlived", param: name, value: value,
            source: { header, offset }, title: "Cookie lives for more than a year", detail: "A long expiry makes an archived cookie useful for longer.", confidence: 0.8,
          });
        }
      }
      if (lower(attrs.samesite || "") === "none" && attrs.secure === undefined) {
        emit(ctx, out, {
          category: "cookie.samesite", severity: "medium", rule: "ingest.cookie.samesite", param: name, value: value,
          source: { header, offset }, title: "SameSite=None without Secure", detail: "Missing Secure lets the cookie travel over plain HTTP.", confidence: 0.85,
        });
      }
      if (attrs.secure === undefined && (attrs.domain || lower(attrs.samesite || "") === "none")) {
        emit(ctx, out, {
          category: "cookie.insecure", severity: "low", rule: "ingest.cookie.insecure", param: name, value: value,
          source: { header, offset }, title: "Cookie without the Secure flag", detail: "The cookie can be sent over an unencrypted connection.", confidence: 0.75,
        });
      }
    }
  };

  // Set-Cookie and Cookie both land here. The caller can hand over a raw block,
  // a list of {name,value}, a map, or a list of Set-Cookie strings.
  const scanCookies = (headers, ctx) => {
    const c = baseCtx({ id: ctx && ctx.partId ? ctx.partId : "headers" }, ctx);
    const out = [];
    try {
      const records = headerRecords(headers);
      let count = 0;
      for (const h of records) {
        if (count >= 200) { warn(c, "Cookie scan stopped at 200 cookies."); break; }
        const n = lower(h.name);
        if (n === "set-cookie") {
          const one = parseSetCookie(h.value);
          if (!one) { warn(c, "A Set-Cookie header could not be parsed."); continue; }
          cookieFinding(one, one.attrs, c, out, h.name, h.offset);
          count++;
        } else if (n === "cookie" || n === "cookie2") {
          for (const one of parseCookieHeader(h.value)) {
            if (count >= 200) { break; }
            cookieFinding(one, null, c, out, h.name, h.offset);
            count++;
          }
        }
      }
    } catch (e) { warn(c, `Cookie scan stopped: ${oneLine(e && e.message, 120)}`); }
    return finalize(out);
  };

  // ------------------------------------------------------------------ Link
  // RFC 8288 allows commas inside quoted parameters and angle brackets around
  // the target, so the split has to respect both. A Link header in an archive
  // is often the only place a pagination or unsubscribe token survives.
  const scanLinkHeader = (value, ctx) => {
    const c = baseCtx({ id: ctx && ctx.partId ? ctx.partId : "link" }, ctx);
    const out = [];
    try {
      const text = Array.isArray(value) ? value.join(", ") : str(value, LIMITS.headerValue);
      if (!text) { return []; }
      let guard = 0;
      for (const entry of splitTopLevel(text, ",")) {
        if (guard++ >= 200) { warn(c, "Link header stopped at 200 entries."); break; }
        const raw = trim(entry.text);
        if (!raw) { continue; }
        let uri = "";
        if (raw[0] === "<") {
          const close = raw.indexOf(">");
          if (close > 1) { uri = trim(raw.slice(1, close)); }
        }
        if (!uri) {
          // A few generators emit a bare URL with parameters. Take the first token.
          uri = trim(raw.split(/[;\s]/)[0] || "");
        }
        if (!uri) { warn(c, "A Link header entry had no target."); continue; }
        const rest = raw.indexOf(">") >= 0 ? raw.slice(raw.indexOf(">") + 1) : raw.slice(uri.length);
        const parsed = splitParams("x" + rest);
        const rel = lower(parsed.params.rel || "").split(/\s+/).filter(Boolean);
        const hit = normHit({ url: uri, raw: uri, start: entry.start, end: entry.start + raw.length, how: "header" }, "header");
        if (hit) {
          emitUrl(hit, c, out, { header: "Link", offset: entry.start });
        }
        const meta = urlMeta(uri);
        const relText = rel.join(" ") || "unstated";
        let severity = "info", category = "link.relation";
        if (rel.some((r) => /unsubscribe|optout/.test(r))) { severity = "medium"; category = "link.unsubscribe"; }
        else if (rel.some((r) => /preconnect|dns-prefetch/.test(r))) { severity = "low"; category = "link.preconnect"; }
        else if (rel.some((r) => /next|prev|first|last/.test(r))) { severity = "low"; category = "link.pagination"; }
        else if (rel.some((r) => /preload|modulepreload/.test(r))) { severity = "info"; category = "link.preload"; }
        else if (rel.some((r) => /alternate|canonical|author|describedby/.test(r))) { severity = "low"; category = "link.alternate"; }
        emit(c, out, {
          category, severity, rule: `ingest.link.${category.split(".")[1] || "relation"}`,
          param: "rel", value: uri,
          scheme: meta.scheme, host: meta.host, path: meta.path,
          source: { header: "Link", offset: entry.start },
          title: `Link relation: ${relText}`,
          detail: `The header points at ${meta.host || "a relative target"}; the relation is ${relText}.`,
          confidence: 0.85,
        });
        if (parsed.params.anchor) {
          const ah = normHit({ url: parsed.params.anchor, raw: parsed.params.anchor, start: entry.start, end: entry.start + raw.length, how: "header" });
          if (ah) { emitUrl(ah, c, out, { header: "Link", offset: entry.start }); }
        }
        for (const k of ["title", "title*", "type", "hreflang", "media", "as", "crossorigin", "sizes"]) {
          const v = parsed.params[k];
          if (v && /https?:\/\//i.test(v)) {
            const vh = normHit({ url: v, raw: v, start: entry.start, end: entry.start + raw.length, how: "header" });
            if (vh) { emitUrl(vh, c, out, { header: "Link", offset: entry.start }); }
          }
        }
      }
    } catch (e) { warn(c, `Link header scan stopped: ${oneLine(e && e.message, 120)}`); }
    return finalize(out);
  };

  // ------------------------------------------------------------------ CSP
  // A CSP is a list of who the page is allowed to talk to. In an archive the
  // report-uri is the interesting part: it is a live endpoint that receives
  // browsing data, and it sometimes carries a token in its query string.
  const CSP_KEYWORDS = new Set(["self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic", "unsafe-hashes", "report-sample", "wasm-unsafe-eval"]);
  const CSP_EXTERNAL_DIRECTIVES = new Set(["connect-src", "form-action", "frame-src", "child-src", "report-uri", "report-to"]);

  const cspHostOf = (source) => {
    let s = trim(source);
    if (!s) { return ""; }
    if (/^https?:\/\//i.test(s)) {
      const p = parseUrl(s);
      return str(p.host, 255);
    }
    if (/^[a-z][a-z0-9+.-]*:$/i.test(s)) { return ""; }
    if (/^\*$/.test(s)) { return "*"; }
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
    const m = /^(\*\.)?([A-Za-z0-9](?:[A-Za-z0-9.-]{0,253}[A-Za-z0-9])?)(?::\d{1,5})?(?:\/.*)?$/.exec(s);
    return m ? lower(`${m[1] || ""}${m[2]}`) : "";
  };

  const scanCsp = (value, ctx) => {
    const c = baseCtx({ id: ctx && ctx.partId ? ctx.partId : "csp" }, ctx);
    const out = [];
    try {
      const text = Array.isArray(value) ? value.join("; ") : str(value, LIMITS.headerValue);
      if (!text) { return []; }
      const seenDirectives = new Set();
      let dcount = 0;
      for (const chunk of splitTopLevel(text, ";")) {
        if (dcount++ >= 100) { warn(c, "CSP stopped at 100 directives."); break; }
        const raw = trim(chunk.text);
        if (!raw) { continue; }
        const parts = raw.split(/\s+/);
        const name = lower(parts[0]);
        if (!/^[a-z][a-z0-9-]{0,40}$/.test(name)) { warn(c, "A CSP directive name was not valid."); continue; }
        if (seenDirectives.has(name)) { warn(c, `CSP repeats the ${name} directive; the first one wins.`); }
        seenDirectives.add(name);
        const sources = parts.slice(1, 200);
        if (CSP_EXTERNAL_DIRECTIVES.has(name)) {
          emit(c, out, {
            category: "csp.directive", severity: "info", rule: "ingest.csp.directive", param: name,
            value: sources.join(" "), valueMasked: visible(sources.join(" "), 200),
            source: { header: "Content-Security-Policy", offset: chunk.start },
            title: `CSP ${name} lists ${sources.length} source${sources.length === 1 ? "" : "s"}`,
            detail: "CSP allows the page to load or report to these places.", confidence: 0.8,
          });
        }
        for (const rawSource of sources) {
          const src = unquote(rawSource);
          const ls = lower(src);
          if (!src) { continue; }
          if (ls === "*") {
            emit(c, out, {
              category: "csp.wildcard", severity: "low", rule: "ingest.csp.wildcard", param: name, value: src,
              source: { header: "Content-Security-Policy", offset: chunk.start },
              title: "CSP allows any host", detail: "A wildcard source in a mail attachment or archive weakens the policy to nothing.",
              confidence: 0.9,
            });
            continue;
          }
          if (CSP_KEYWORDS.has(ls)) {
            if (ls === "unsafe-inline" || ls === "unsafe-eval") {
              emit(c, out, {
                category: "csp.unsafe", severity: "low", rule: "ingest.csp.unsafe", param: name, value: ls,
                source: { header: "Content-Security-Policy", offset: chunk.start },
                title: `CSP allows ${ls}`, detail: "Inline or evaluated script weakens the policy that protects the archived page.",
                confidence: 0.85,
              });
            }
            continue;
          }
          if (/^nonce-[A-Za-z0-9+/=_-]{8,500}$/.test(src) || /^sha(?:256|384|512)-[A-Za-z0-9+/=_-]{8,500}$/.test(src)) {
            const kind = src.startsWith("nonce-") ? "nonce" : "hash";
            emit(c, out, {
              category: `csp.${kind}`, severity: "info", rule: `ingest.csp.${kind}`, param: name, value: src,
              source: { header: "Content-Security-Policy", offset: chunk.start },
              title: `CSP ${kind} source`, detail: "A per-response allowance. It is not a secret, but it says which script was trusted.",
              confidence: 0.8,
            });
            continue;
          }
          if (/^(?:data|blob|filesystem|mediastream):$/.test(ls)) {
            emit(c, out, {
              category: "csp.scheme", severity: /^(default-src|script-src|object-src)$/.test(name) ? "medium" : "low",
              rule: "ingest.csp.scheme", param: name, value: src,
              source: { header: "Content-Security-Policy", offset: chunk.start },
              title: `CSP allows ${ls}`, detail: "A scheme source can carry inline script or data past the policy.",
              confidence: 0.8,
            });
            continue;
          }
          if (/^https?:\/\//i.test(src)) {
            const hit = normHit({ url: src, raw: src, start: chunk.start, end: chunk.start + raw.length, how: "header" }, "header");
            if (hit) { emitUrl(hit, c, out, { header: "Content-Security-Policy", offset: chunk.start }); }
            if (name === "report-uri") {
              const meta = urlMeta(src);
              emit(c, out, {
                category: "csp.report", severity: "medium", rule: "ingest.csp.report", param: "report-uri", value: src,
                scheme: meta.scheme, host: meta.host, path: meta.path,
                source: { header: "Content-Security-Policy", offset: chunk.start },
                title: "CSP report endpoint", detail: "Violation reports are sent to this URL, often with the page URL and a token.",
                confidence: 0.9,
              });
            }
            continue;
          }
          if (name === "report-uri") {
            emit(c, out, {
              category: "csp.report", severity: "medium", rule: "ingest.csp.report", param: "report-uri", value: src,
              source: { header: "Content-Security-Policy", offset: chunk.start },
              title: "CSP report endpoint", detail: "Violation reports are sent to this relative or scheme-less target.", confidence: 0.75,
            });
            continue;
          }
          const host = cspHostOf(src);
          if (host && CSP_EXTERNAL_DIRECTIVES.has(name)) {
            emit(c, out, {
              category: "csp.host", severity: "info", rule: "ingest.csp.host", param: name, value: src,
              host: host === "*" ? "" : host,
              source: { header: "Content-Security-Policy", offset: chunk.start },
              title: `CSP ${name} allows ${host}`, detail: "A host allowed by the policy in the archived page.", confidence: 0.7,
            });
          }
        }
      }
    } catch (e) { warn(c, `CSP scan stopped: ${oneLine(e && e.message, 120)}`); }
    return finalize(out);
  };

  // ------------------------------------------------------------------ List-Unsubscribe
  const unsubscribeKind = (uri) => {
    const s = lower(trim(uri));
    if (s.startsWith("mailto:")) { return "mailto"; }
    if (s.startsWith("https://")) { return "https"; }
    if (s.startsWith("http://")) { return "http"; }
    const m = /^([a-z][a-z0-9+.-]{0,20}):/.exec(s);
    return m ? m[1] : "other";
  };

  const unsubscribeEntries = (value, baseOffset = 0) => {
    const out = [];
    const text = str(value, LIMITS.headerValue);
    for (const tok of splitTopLevel(text, ",")) {
      if (out.length >= 40) { break; }
      const raw = tok.text;
      const lead = raw.search(/\S/);
      if (lead < 0) { continue; }
      const t = raw.slice(lead);
      let found = false, i = 0;
      while (i < t.length && out.length < 40) {
        const lt = t.indexOf("<", i);
        if (lt < 0) { break; }
        const gt = t.indexOf(">", lt + 1);
        if (gt < 0) { break; }
        const uri = trim(t.slice(lt + 1, gt));
        if (uri) {
          out.push({
            uri, raw: t.slice(lt, gt + 1), kind: unsubscribeKind(uri),
            start: baseOffset + tok.start + lead + lt,
            end: baseOffset + tok.start + lead + gt + 1,
          });
          found = true;
        }
        i = gt + 1;
      }
      if (!found && /^(?:https?:|mailto:|[a-z][a-z0-9+.-]{1,20}:)/i.test(t)) {
        const first = t.split(/[\s,]+/)[0];
        if (first) {
          out.push({ uri: first, raw: first, kind: unsubscribeKind(first), start: baseOffset + tok.start + lead, end: baseOffset + tok.start + lead + first.length });
        }
      }
    }
    return out;
  };

  const parseMailto = (uri) => {
    const s = str(uri, 8192).replace(/^mailto:/i, "");
    const q = s.indexOf("?");
    const head = q < 0 ? s : s.slice(0, q);
    const query = q < 0 ? "" : s.slice(q + 1);
    const addresses = [];
    for (const a of head.split(",")) {
      const addr = trim(decodePercent(a));
      if (addr && addr.indexOf("@") > 0) { addresses.push(addr); }
    }
    const params = [];
    for (const pair of query.split("&")) {
      if (!pair || params.length >= 100) { continue; }
      const eq = pair.indexOf("=");
      const name = trim(decodePercent(eq < 0 ? pair : pair.slice(0, eq)));
      const value = decodePercent(eq < 0 ? "" : pair.slice(eq + 1));
      if (name) { params.push({ name, value }); }
    }
    return { addresses, params };
  };

  const UNSUB_TOKEN_NAME = /token|key|sig|hash|hmac|mac|secret|code|auth|verify|confirm|subscri|member|contact|recipient|email|user|uid|mid|campaign|list|data|expires|nonce|(?:^|[._-])(?:id|u|e|c|l|m|t)(?:$|[._-])/i;

  const scanUnsubscribeState = (state, c, out) => {
    const requestHeader = "List-Unsubscribe";
    const emitHits = (hit, header, offset) => emitUrl(hit, c, out, { header, offset });
    for (const item of state.lists) {
      const entries = unsubscribeEntries(item.value, item.offset);
      if (!entries.length) { warn(c, "List-Unsubscribe had no bracketed URL or mailto."); }
      for (const entry of entries) {
        const parsed = parseUrl(entry.uri);
        const meta = urlMeta(entry.uri);
        const bits = valueBits(entry.uri);
        if (entry.kind === "https" || entry.kind === "http") {
          const hit = normHit({ url: entry.uri, raw: entry.raw, start: entry.start, end: entry.end, how: "header" }, "header");
          if (hit) { emitHits(hit, requestHeader, entry.start); }
          const params = arr(parsed.params);
          const tokenParams = [];
          for (const p of params) {
            const pv = str(p.value, 8192);
            const pn = str(p.name, 200);
            if (!pn) { continue; }
            if (UNSUB_TOKEN_NAME.test(pn) || (pv.length >= 12 && /^[A-Za-z0-9_.~-]{12,}$/.test(pv))) {
              tokenParams.push({ name: pn, value: pv });
            }
            if (isEmail(pv)) {
              emit(c, out, {
                category: "pii.email", severity: "high", rule: "ingest.unsubscribe.subscriber", param: pn, value: pv,
                valueMasked: EvilShared.maskEmail(pv), scheme: meta.scheme, host: meta.host, path: meta.path,
                source: { header: requestHeader, offset: entry.start },
                title: "Subscriber address in the unsubscribe link",
                detail: "The link identifies the person as well as the subscription.", confidence: 0.95,
              });
            }
          }
          // A path segment can be the token when the query string is empty.
          const pathSegs = String(parsed.path || meta.path || "").split("/").filter(Boolean);
          const pathTokens = pathSegs.filter((s) => s.length >= 16 && /^[A-Za-z0-9_.~-]{16,}$/.test(s));
          const hasToken = tokenParams.length > 0 || pathTokens.length > 0;
          emit(c, out, {
            category: "unsubscribe.endpoint",
            severity: hasToken ? "high" : "medium",
            rule: "ingest.unsubscribe.endpoint",
            param: requestHeader, value: entry.uri,
            valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
            scheme: meta.scheme, host: meta.host, path: meta.path,
            source: { header: requestHeader, offset: entry.start },
            title: hasToken ? "Unsubscribe link with a token" : "Unsubscribe endpoint",
            detail: hasToken
              ? "The link changes the subscription without a login, so anyone with the archive can use it."
              : "A one-click opt-out endpoint tied to the subscriber.",
            confidence: 0.92,
          });
          for (const p of tokenParams.slice(0, 30)) {
            emit(c, out, {
              category: "unsubscribe.token", severity: "high", rule: "ingest.unsubscribe.token",
              param: p.name, value: p.value,
              scheme: meta.scheme, host: meta.host, path: meta.path,
              source: { header: requestHeader, offset: entry.start },
              title: "Unsubscribe token",
              detail: "A per-recipient value in the opt-out URL. It is a capability, not just an identifier.",
              confidence: 0.95,
            });
          }
          for (const seg of pathTokens.slice(0, 10)) {
            emit(c, out, {
              category: "unsubscribe.token", severity: "high", rule: "ingest.unsubscribe.pathToken",
              param: "path", value: seg,
              scheme: meta.scheme, host: meta.host, path: meta.path,
              source: { header: requestHeader, offset: entry.start },
              title: "Opaque path segment in an unsubscribe link",
              detail: "The token is in the path instead of the query string; the effect is the same.",
              confidence: 0.8,
            });
          }
          if (entry.kind === "http") {
            emit(c, out, {
              category: "unsubscribe.insecure", severity: "low", rule: "ingest.unsubscribe.insecure",
              param: requestHeader, value: entry.uri,
              scheme: meta.scheme, host: meta.host, path: meta.path,
              source: { header: requestHeader, offset: entry.start },
              title: "Unsubscribe link uses plain HTTP",
              detail: "The token would travel without encryption.", confidence: 0.8,
            });
          }
        } else if (entry.kind === "mailto") {
          const mail = parseMailto(entry.uri);
          emit(c, out, {
            category: "unsubscribe.mailto", severity: "medium", rule: "ingest.unsubscribe.mailto",
            param: requestHeader, value: entry.uri,
            source: { header: requestHeader, offset: entry.start },
            title: "Mailto unsubscribe address",
            detail: mail.params.length
              ? "The mailto link carries a subject or body that identifies the subscription."
              : "An unsubscribe request sent by mail; the address alone is less sensitive than a URL token.",
            confidence: 0.85,
          });
          for (const addr of mail.addresses.slice(0, 10)) {
            emit(c, out, {
              category: "pii.email", severity: "medium", rule: "ingest.pii.email", param: requestHeader,
              value: addr, valueMasked: EvilShared.maskEmail(addr),
              source: { header: requestHeader, offset: entry.start },
              title: "Address in a mailto link", detail: "The mailbox that receives unsubscribe requests.", confidence: 0.8,
            });
          }
          for (const p of mail.params.slice(0, 20)) {
            if (p.name && p.value) {
              emit(c, out, {
                category: "unsubscribe.mailtoParam", severity: UNSUB_TOKEN_NAME.test(p.name) ? "medium" : "low",
                rule: "ingest.unsubscribe.mailtoParam", param: p.name, value: p.value,
                source: { header: requestHeader, offset: entry.start },
                title: "Parameter in a mailto unsubscribe link",
                detail: "The subject or body is generated per subscriber.", confidence: 0.7,
              });
            }
          }
        } else {
          emit(c, out, {
            category: "unsubscribe.scheme", severity: /^(javascript|data|vbscript)$/.test(entry.kind) ? "high" : "info",
            rule: "ingest.unsubscribe.scheme", param: requestHeader, value: entry.uri,
            source: { header: requestHeader, offset: entry.start },
            title: `Unsubscribe entry uses ${entry.kind}`, detail: "Not an http(s) or mailto link; treat it as hostile.",
            confidence: 0.8,
          });
          if (/^(javascript|data):/i.test(entry.uri)) { warn(c, "List-Unsubscribe contains a script-like URI."); }
        }
      }
    }
    let oneClick = false;
    for (const p of state.posts) {
      if (/one[-\s]?click/i.test(p.value)) {
        oneClick = true;
        emit(c, out, {
          category: "unsubscribe.oneclick", severity: "high", rule: "ingest.unsubscribe.oneclick",
          param: "List-Unsubscribe-Post", value: trim(p.value),
          source: { header: "List-Unsubscribe-Post", offset: p.offset },
          title: "One-click unsubscribe is enabled",
          detail: "The sender accepts an unauthenticated POST to the HTTPS endpoint. A reader who has the archive can unsubscribe the recipient, and a token in the URL makes it a capability.",
          confidence: 0.95,
        });
      }
    }
    if (oneClick && !state.lists.some((x) => unsubscribeEntries(x.value, x.offset).some((e) => e.kind === "https"))) {
      warn(c, "One-click unsubscribe is advertised without an HTTPS endpoint.");
    }
    if (state.lists.length > 1) {
      emit(c, out, {
        category: "unsubscribe.multiple", severity: "info", rule: "ingest.unsubscribe.multiple",
        param: "List-Unsubscribe", value: String(state.lists.length),
        source: { header: "List-Unsubscribe", offset: state.lists[0].offset },
        title: `${state.lists.length} List-Unsubscribe headers`,
        detail: "More than one list header; the reader may honour the first or all of them.", confidence: 0.8,
      });
    }
  };

  // ------------------------------------------------------------------ ESP headers
  // ESP headers are breadcrumbs: campaign, recipient and message IDs that tie
  // one archived message to a person, a send and often a live tracking URL.
  const ESP_PREFIXES = [
    ["x-mc-", "Mailchimp/Mandrill"], ["x-mailchimp-", "Mailchimp"], ["x-mandrill-", "Mandrill"],
    ["x-sg-", "SendGrid"], ["x-sendgrid-", "SendGrid"],
    ["x-klaviyo-", "Klaviyo"], ["x-braze-", "Braze"], ["x-iterable-", "Iterable"], ["x-itbl-", "Iterable"],
    ["x-campaignmonitor-", "Campaign Monitor"], ["x-campaign-monitor-", "Campaign Monitor"], ["x-cm-", "Campaign Monitor"],
    ["x-ctct-", "Constant Contact"], ["x-cc-", "Constant Contact"],
    ["x-mailgun-", "Mailgun"], ["x-pm-", "Postmark"], ["x-msys-", "SparkPost"], ["x-ses-", "Amazon SES"],
    ["x-mailin-", "Brevo"], ["x-sib-", "Brevo"], ["x-hubspot-", "HubSpot"], ["x-hs-", "HubSpot"],
    ["x-sfmc-", "Salesforce Marketing Cloud"], ["x-exacttarget-", "Salesforce Marketing Cloud"],
  ];

  const espProvider = (name) => {
    const n = lower(name);
    for (const [prefix, provider] of ESP_PREFIXES) { if (n.startsWith(prefix)) { return provider; } }
    return null;
  };

  const flattenPairs = (value, prefix = "", out = [], depth = 0, seen = null) => {
    if (out.length >= 500 || depth > 5) { return out; }
    if (value === null || value === undefined) { return out; }
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      if (prefix) { out.push({ path: prefix, value: str(value, 8192) }); }
      return out;
    }
    const s = seen || new WeakSet();
    if (typeof value === "object") {
      if (s.has(value)) { return out; }
      s.add(value);
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length && i < 100 && out.length < 500; i++) {
        flattenPairs(value[i], `${prefix}[${i}]`, out, depth + 1, s);
      }
      return out;
    }
    if (typeof value === "object") {
      for (const k of Object.keys(value).slice(0, 200)) {
        if (out.length >= 500) { break; }
        flattenPairs(get(value, k, ""), prefix ? `${prefix}.${k}` : k, out, depth + 1, s);
      }
    }
    return out;
  };

  const kvPairs = (value) => {
    const s = str(value, 32768);
    const json = EvilShared.tryJson(s);
    if (json && typeof json === "object") { return flattenPairs(json); }
    const out = [];
    for (const sep of ["&", ";"]) {
      if (out.length) { break; }
      for (const part of s.split(sep)) {
        if (out.length >= 200) { break; }
        const eq = part.indexOf("=");
        if (eq <= 0) { continue; }
        const k = trim(decodePercent(part.slice(0, eq)));
        const v = trim(decodePercent(part.slice(eq + 1)));
        if (k) { out.push({ path: k, value: v }); }
      }
    }
    if (!out.length && s.indexOf(":") > 0 && s.indexOf(" ") < 0) {
      const bits = s.split(":");
      if (bits.length >= 2 && bits.length <= 12) {
        bits.forEach((v, i) => out.push({ path: `part${i}`, value: trim(v) }));
      }
    }
    return out;
  };

  const espIdKind = (name) => {
    const n = lower(name);
    if (/recipient|subscriber|contact|member|customer|profile|audience|email/.test(n)) { return { kind: "recipient", severity: "high", label: "recipient" }; }
    if (/campaign|message|list|flow|journey|job|template|batch|send|sequence|automation/.test(n)) { return { kind: "campaign", severity: "medium", label: "campaign" }; }
    if (/account|tenant|org|workspace|domain/.test(n)) { return { kind: "account", severity: "medium", label: "account" }; }
    return { kind: "id", severity: "low", label: "identifier" };
  };

  const scanEspValue = (value, headerName, provider, c, out, offset) => {
    const v = str(value, 32768);
    if (!v) { return; }
    const idInfo = espIdKind(headerName);
    const bits = valueBits(v);
    const meta = urlMeta(v);
    if (/^https?:\/\//i.test(trim(v))) {
      emit(c, out, {
        category: "esp.url", severity: "medium", rule: "ingest.esp.url", param: headerName, value: v,
        scheme: meta.scheme, host: meta.host, path: meta.path, source: { header: headerName, offset },
        title: `${provider} tracking URL in a header`,
        detail: "A campaign or click URL kept in the header. It often identifies the recipient too.", confidence: 0.9,
      });
      const hit = normHit({ url: trim(v), raw: v, start: 0, end: v.length, how: "header" }, "header");
      if (hit) { emitUrl(hit, c, out, { header: headerName, offset }); }
      return;
    }
    if (isEmail(trim(v))) {
      emit(c, out, {
        category: "pii.email", severity: "high", rule: "ingest.esp.email", param: headerName, value: trim(v),
        valueMasked: EvilShared.maskEmail(trim(v)), source: { header: headerName, offset },
        title: `${provider} recipient address in a header`,
        detail: "The ESP put the subscriber's address in the header block.", confidence: 0.95,
      });
      return;
    }
    const pairs = (v[0] === "{" || v[0] === "[" || v.indexOf("=") > 0) ? kvPairs(v) : [];
    if (pairs.length) {
      for (const p of pairs.slice(0, 60)) {
        const pv = str(p.value, 8192);
        if (!pv) { continue; }
        const pk = str(p.path, 200);
        const pBits = valueBits(pv);
        if (/^https?:\/\//i.test(pv)) {
          const pm = urlMeta(pv);
          emit(c, out, {
            category: "esp.url", severity: "medium", rule: "ingest.esp.url", param: `${headerName}:${pk}`, value: pv,
            scheme: pm.scheme, host: pm.host, path: pm.path, source: { header: headerName, offset },
            title: `${provider} URL in ${pk}`, detail: "A URL carried in an ESP metadata field.", confidence: 0.88,
          });
          const hit = normHit({ url: pv, raw: pv, start: 0, end: pv.length, how: "header" }, "header");
          if (hit) { emitUrl(hit, c, out, { header: headerName, offset }); }
        } else if (isEmail(pv)) {
          emit(c, out, {
            category: "pii.email", severity: "high", rule: "ingest.esp.email", param: `${headerName}:${pk}`, value: pv,
            valueMasked: EvilShared.maskEmail(pv), source: { header: headerName, offset },
            title: `${provider} recipient address in ${pk}`, detail: "A subscriber address inside ESP metadata.", confidence: 0.95,
          });
        } else if (/token|secret|key|jwt|auth|password/i.test(pk) || (pv.length >= 20 && EvilShared.opaqueShape(pv))) {
          emit(c, out, {
            category: "esp.token", severity: "high", rule: "ingest.esp.token", param: `${headerName}:${pk}`, value: pv,
            valueMasked: pBits.valueMasked, valueHash: pBits.valueHash, valueLen: pBits.valueLen,
            source: { header: headerName, offset },
            title: `${provider} token in header metadata`, detail: "A token-like value in an ESP field.", confidence: 0.85,
          });
        } else if (/campaign|recipient|subscriber|contact|member|customer|user|list|message|job|flow|journey|email/i.test(pk)) {
          emit(c, out, {
            category: `esp.${espIdKind(pk).kind}`, severity: espIdKind(pk).severity, rule: "ingest.esp.id", param: `${headerName}:${pk}`, value: pv,
            valueMasked: pBits.valueMasked, valueHash: pBits.valueHash, valueLen: pBits.valueLen,
            source: { header: headerName, offset },
            title: `${provider} ${espIdKind(pk).label} identifier`, detail: "An identifier that links the message to a send or a person.", confidence: 0.8,
          });
        }
      }
      return;
    }
    const shape = v.length >= 12 ? EvilShared.opaqueShape(v) : null;
    const looksId = /^[A-Za-z0-9_.:/+=-]{8,4096}$/.test(v);
    if (shape || looksId) {
      emit(c, out, {
        category: `esp.${idInfo.kind}`, severity: idInfo.severity, rule: "ingest.esp.id", param: headerName, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: headerName, offset },
        title: `${provider} ${idInfo.label} identifier`,
        detail: shape ? `A ${shape.shape} identifier in an ESP header.` : "An identifier the ESP attached to this message.",
        confidence: 0.8,
      });
    }
  };

  const scanEsp = (name, value, c, out, offset) => {
    const provider = espProvider(name);
    if (!provider) { return false; }
    const bits = valueBits(value);
    emit(c, out, {
      category: "esp.header", severity: "info", rule: "ingest.esp.header", param: name, value: value,
      valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
      source: { header: name, offset },
      title: `${provider} header ${name}`,
      detail: "An email service provider header. It is a breadcrumb to the send, the list or the recipient.",
      confidence: 0.9,
    });
    scanEspValue(value, name, provider, c, out, offset);
    return true;
  };

  const scanFeedbackId = (name, value, c, out, offset) => {
    const parts = str(value, 8192).split(":");
    const labels = ["scope", "campaign", "customer", "message"];
    const severities = ["info", "medium", "high", "medium"];
    emit(c, out, {
      category: "feedback.id", severity: "medium", rule: "ingest.feedback.id", param: name, value: value,
      source: { header: name, offset },
      title: "Feedback-ID breadcrumb",
      detail: "Feedback-ID links the message to a campaign, a customer and a send. It is a correlation key, not a secret.",
      confidence: 0.85,
    });
    for (let i = 0; i < Math.min(parts.length, labels.length); i++) {
      const v = trim(parts[i]);
      if (!v) { continue; }
      emit(c, out, {
        category: `feedback.${labels[i]}`, severity: severities[i], rule: `ingest.feedback.${labels[i]}`,
        param: `${name}:${i}`, value: v, source: { header: name, offset },
        title: `Feedback-ID ${labels[i]}`,
        detail: labels[i] === "customer" ? "A customer identifier; it can join this message to every other message sent to the same account." : "One field of the Feedback-ID correlation key.",
        confidence: 0.8,
      });
    }
    if (parts.length > 4) {
      for (const extra of parts.slice(4, 8)) {
        if (trim(extra)) {
          emit(c, out, {
            category: "feedback.extra", severity: "low", rule: "ingest.feedback.extra", param: name, value: trim(extra),
            source: { header: name, offset }, title: "Extra Feedback-ID field", detail: "Beyond the common four-field form.", confidence: 0.6,
          });
        }
      }
    }
  };

  // ------------------------------------------------------------------ authentication
  // Authentication-Results is a claim by one MX about another. We record the
  // claim, the domain and the identity; we never treat "pass" as truth.
  const parseAuthClause = (clause) => {
    const s = trim(clause);
    const m = /^([A-Za-z][A-Za-z0-9-]{0,20})\s*=\s*([A-Za-z][A-Za-z0-9_-]{0,20})(.*)$/.exec(s);
    if (!m) { return null; }
    const props = {};
    const rest = m[3] || "";
    const rx = /([A-Za-z][A-Za-z0-9_.-]{0,40})\s*=\s*(?:"([^"]{0,1024})"|([^\s;()]{0,1024}))/g;
    let pm, guard = 0;
    while ((pm = rx.exec(rest)) && guard++ < 100) {
      const key = lower(pm[1]);
      if (!(key in props)) { props[key] = pm[2] !== undefined ? pm[2] : (pm[3] || ""); }
    }
    return { method: lower(m[1]), result: lower(m[2]), comment: (rest.match(/\(([^()]{0,300})\)/) || [])[1] || "", props };
  };

  const scanAuthResults = (name, value, c, out, offset, prefix = "") => {
    const chunks = splitTopLevel(value, ";").map((x) => trim(x.text)).filter(Boolean);
    if (!chunks.length) { return; }
    let authserv = chunks[0];
    let start = 0;
    if (/^i=\d{1,3}$/i.test(authserv)) {
      emit(c, out, {
        category: "arc.instance", severity: "info", rule: "ingest.arc.instance", param: name, value: authserv,
        source: { header: name, offset }, title: "ARC instance", detail: "Which hop in the ARC chain this result belongs to.",
        confidence: 0.8,
      });
      start = 1;
      authserv = chunks[1] || "";
    }
    if (authserv && !/^[a-z][a-z0-9-]*=/.test(lower(authserv))) {
      const host = lower(authserv.split(/\s+/)[0]).replace(/[;)]+$/, "").replace(/:\d+$/, "");
      if (host) {
        emit(c, out, {
          category: "auth.host", severity: "info", rule: `${prefix ? "ingest.arc" : "ingest.auth"}.host`,
          param: name, value: host, host: host.indexOf(".") > 0 ? host : "",
          source: { header: name, offset },
          title: `${prefix ? "ARC" : "Authentication-Results"} host`, detail: "The host that made the authentication claim.",
          confidence: 0.75,
        });
      }
    }
    for (const clause of chunks.slice(start)) {
      const parsed = parseAuthClause(clause);
      if (!parsed) { continue; }
      const { method, result, props, comment } = parsed;
      const bad = /^(fail|softfail|temperror|permerror|none|neutral)$/.test(result);
      const severity = method === "dmarc" && bad ? "medium" : bad ? "low" : "info";
      const bits = valueBits(result);
      emit(c, out, {
        category: `${prefix ? "arc" : "auth"}.result`, severity,
        rule: `${prefix ? "ingest.arc" : "ingest.auth"}.result`,
        param: method, value: result, valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset },
        title: `${method.toUpperCase()} ${result}${comment ? ` (${visible(comment, 80)})` : ""}`,
        detail: bad
          ? `The ${method} check did not pass. On forwarded mail that is common; on a direct message it is worth a second look.`
          : `The ${method} check passed according to ${authserv || "the receiving host"}.`,
        confidence: 0.8,
      });
      for (const key of Object.keys(props).slice(0, 30)) {
        const pv = str(props[key], 1024);
        const lk = lower(key);
        if (!pv) { continue; }
        const pBits = valueBits(pv);
        if (lk === "header.d" || lk === "header.from" || lk === "smtp.mailfrom" || lk === "smtp.helo" || lk === "policy" || lk === "reason") {
          const addr = trim(pv).replace(/^@/, "");
          if (addr.indexOf("@") > 0) {
            emit(c, out, {
              category: "pii.email", severity: "low", rule: `${prefix ? "ingest.arc" : "ingest.auth"}.identity`,
              param: `${method}:${lk}`, value: addr, valueMasked: EvilShared.maskEmail(addr),
              source: { header: name, offset },
              title: `Identity claimed by ${method}`, detail: "An address or domain that took part in the authentication check.",
              confidence: 0.85,
            });
          } else if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(addr)) {
            emit(c, out, {
              category: "auth.domain", severity: "low", rule: `${prefix ? "ingest.arc" : "ingest.auth"}.domain`,
              param: `${method}:${lk}`, value: addr, host: lower(addr),
              source: { header: name, offset },
              title: `Domain claimed by ${method}`, detail: "A domain that took part in the authentication check.",
              confidence: 0.8,
            });
          }
        } else if (lk === "header.i") {
          const idn = trim(pv).replace(/^@/, "");
          emit(c, out, {
            category: "auth.identity", severity: "low", rule: `${prefix ? "ingest.arc" : "ingest.auth"}.identity`,
            param: `${method}:header.i`, value: idn, valueMasked: idn.indexOf("@") > 0 ? EvilShared.maskEmail(idn) : EvilShared.mask(idn),
            source: { header: name, offset },
            title: `DKIM identity claimed by ${method}`, detail: "The i= identity the signer claimed.",
            confidence: 0.8,
          });
        } else if (lk === "header.s") {
          emit(c, out, {
            category: "auth.selector", severity: "info", rule: `${prefix ? "ingest.arc" : "ingest.auth"}.selector`,
            param: `${method}:header.s`, value: pv, valueMasked: pBits.valueMasked, valueHash: pBits.valueHash,
            source: { header: name, offset }, title: `DKIM selector ${pv}`, detail: "The selector names the DNS key that signed the message.",
            confidence: 0.8,
          });
        } else if (lk === "header.b" || lk === "header.bh") {
          emit(c, out, {
            category: "auth.signature", severity: "info", rule: `${prefix ? "ingest.arc" : "ingest.auth"}.signature`,
            param: `${method}:${lk}`, value: pv, source: { header: name, offset },
            title: `Signature material reported by ${method}`,
            detail: `A base64 value of ${pv.length} characters. Kept only as a hash.`, confidence: 0.7,
          });
        } else if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(trim(pv))) {
          const host = lower(trim(pv));
          emit(c, out, {
            category: "auth.domain", severity: "low", rule: `${prefix ? "ingest.arc" : "ingest.auth"}.domain`,
            param: `${method}:${key}`, value: host, host,
            source: { header: name, offset }, title: `${method} property ${key}`, detail: "A domain appearing in the authentication result.",
            confidence: 0.7,
          });
        }
      }
    }
  };

  // ------------------------------------------------------------------ Received
  // Received lines are the hop chain: hostnames, addresses and usually the
  // envelope recipient the message was delivered for.
  const scanReceived = (name, value, c, out, offset) => {
    const text = str(value, LIMITS.headerValue);
    if (!text) { return; }
    const protos = [];
    let m;
    const withRx = /\bwith\s+([A-Za-z0-9._-]{1,40})/i;
    if ((m = withRx.exec(text))) { protos.push(m[1]); }
    if (protos.length) {
      emit(c, out, {
        category: "received.protocol", severity: "info", rule: "ingest.received.protocol", param: name, value: protos[0],
        source: { header: name, offset }, title: `Received over ${protos[0]}`, detail: "The transport the previous hop used.", confidence: 0.7,
      });
    }
    const forRx = /\bfor\s+<([^<>\s]{1,320})>/i;
    if ((m = forRx.exec(text))) {
      const addr = trim(m[1]);
      if (addr) {
        emit(c, out, {
          category: "pii.email", severity: "medium", rule: "ingest.received.recipient", param: name, value: addr,
          valueMasked: EvilShared.maskEmail(addr), source: { header: name, offset },
          title: "Envelope recipient on a Received line",
          detail: "The address the message was delivered for, written by the receiving host.", confidence: 0.9,
        });
      }
    }
    const idRx = /\bid\s+([A-Za-z0-9._~+/=-]{2,120})(?=[\s;]|$)/i;
    if ((m = idRx.exec(text))) {
      emit(c, out, {
        category: "received.id", severity: "low", rule: "ingest.received.id", param: name, value: m[1],
        source: { header: name, offset },
        title: "Queue identifier on a Received line",
        detail: "A per-hop queue ID. It links logs at the receiving host to this message.", confidence: 0.75,
      });
    }
    const hosts = [];
    const fromRx = /\bfrom\s+([A-Za-z0-9._-]{1,255})/i;
    if ((m = fromRx.exec(text)) && !/^\d+\.\d+\.\d+\.\d+$/.test(m[1])) { hosts.push({ role: "from", host: lower(m[1]).replace(/\.$/, "") }); }
    const byRx = /\bby\s+([A-Za-z0-9._-]{1,255})/i;
    if ((m = byRx.exec(text)) && !/^\d+\.\d+\.\d+\.\d+$/.test(m[1])) { hosts.push({ role: "by", host: lower(m[1]).replace(/\.$/, "") }); }
    for (const h of hosts.slice(0, 4)) {
      if (h.host.length < 2 || h.host.indexOf(".") < 0) { continue; }
      emit(c, out, {
        category: "received.host", severity: "info", rule: "ingest.received.host", param: `${name}:${h.role}`, value: h.host,
        host: h.host, source: { header: name, offset },
        title: `Received ${h.role} ${h.host}`, detail: "A mail host in the delivery chain.", confidence: 0.75,
      });
    }
    const ips = ipv4sIn(text).filter((x) => /^\d+\.\d+\.\d+\.\d+$/.test(x)).slice(0, 10);
    for (const ip of ips) {
      const priv = EvilShared.privateHost(ip);
      emit(c, out, {
        category: priv ? "received.privateIp" : "received.ip", severity: priv ? "info" : "low",
        rule: "ingest.received.ip", param: name, value: ip, host: ip,
        source: { header: name, offset },
        title: priv ? "Private address on a Received line" : "Public address on a Received line",
        detail: priv
          ? "A private or loopback address; it only makes sense inside the sender's network."
          : "An IP in the delivery chain. It can be joined to other logs from the same mail.",
        confidence: 0.85,
      });
    }
  };

  // ------------------------------------------------------------------ DKIM / ARC
  const dkimTags = (value) => {
    const tags = {};
    for (const part of splitTopLevel(value, ";")) {
      const t = trim(part.text);
      if (!t) { continue; }
      const eq = t.indexOf("=");
      if (eq <= 0) { continue; }
      const k = lower(trim(t.slice(0, eq)));
      const v = trim(t.slice(eq + 1)).replace(/\s+/g, "");
      if (k && !(k in tags)) { tags[k] = str(v, 8192); }
    }
    return tags;
  };

  const isoFromSeconds = (s) => {
    const n = Number(s);
    if (!Number.isFinite(n) || n < 0 || n > 32503680000) { return ""; }
    try { return new Date(n * 1000).toISOString(); } catch { return ""; }
  };

  const scanDkim = (name, value, c, out, offset, arc = false) => {
    const tags = dkimTags(value);
    const prefix = arc ? "arc" : "dkim";
    const domain = lower(tags.d || "");
    const identity = tags.i || "";
    const selector = tags.s || "";
    const sig = tags.b || "";
    if (!Object.keys(tags).length) { warn(c, `${name} had no tags.`); return; }
    if (domain) {
      emit(c, out, {
        category: `${prefix}.domain`, severity: "low", rule: `ingest.${prefix}.domain`, param: name, value: domain, host: domain,
        source: { header: name, offset }, title: `${arc ? "ARC" : "DKIM"} signing domain ${domain}`,
        detail: "The domain that claims to have signed this message.", confidence: 0.9,
      });
    }
    if (identity) {
      const clean = identity.replace(/^@/, "");
      const idEmail = clean.indexOf("@") > 0;
      const idDomain = lower(idEmail ? clean.split("@").pop() : clean);
      emit(c, out, {
        category: "dkim.identity", severity: "medium", rule: `ingest.${prefix}.identity`, param: name, value: clean,
        valueMasked: idEmail ? EvilShared.maskEmail(clean) : EvilShared.mask(clean), host: idDomain,
        source: { header: name, offset },
        title: "DKIM signing identity", detail: "The i= identity the signer claimed; it can be an address or a domain.",
        confidence: 0.85,
      });
      if (domain && idDomain && idDomain !== domain && !idDomain.endsWith(`.${domain}`) && !domain.endsWith(`.${idDomain}`)) {
        emit(c, out, {
          category: "dkim.mismatch", severity: "medium", rule: `ingest.${prefix}.mismatch`, param: name, value: identity,
          host: idDomain, source: { header: name, offset },
          title: "DKIM identity and signing domain differ",
          detail: `d=${domain} signs for i=${idDomain}. That is allowed by the spec but often marks a third-party sender.`,
          confidence: 0.8,
        });
      }
    }
    if (selector) {
      emit(c, out, {
        category: "dkim.selector", severity: "info", rule: `ingest.${prefix}.selector`, param: name, value: selector,
        source: { header: name, offset }, title: `Signing selector ${selector}`,
        detail: "The selector tells a verifier which DNS key to fetch.", confidence: 0.8,
      });
    }
    if (sig) {
      emit(c, out, {
        category: "dkim.signature", severity: "info", rule: `ingest.${prefix}.signature`, param: name, value: sig,
        source: { header: name, offset }, title: `${arc ? "ARC" : "DKIM"} signature block`,
        detail: `A base64 signature of ${sig.length} characters. Kept as a hash so messages signed by the same key can be grouped.`,
        confidence: 0.75,
      });
    }
    if (tags.bh) {
      emit(c, out, {
        category: "dkim.bodyhash", severity: "info", rule: `ingest.${prefix}.bodyhash`, param: name, value: tags.bh,
        source: { header: name, offset }, title: "DKIM body hash", detail: "A hash of the signed body; it is not reversible, but it links copies of the same message.",
        confidence: 0.7,
      });
    }
    if (tags.a || tags.c) {
      emit(c, out, {
        category: "dkim.algorithm", severity: "info", rule: `ingest.${prefix}.algorithm`, param: name,
        value: `${tags.a || "?"}${tags.c ? `; ${tags.c}` : ""}`,
        source: { header: name, offset }, title: "DKIM algorithm and canonicalisation",
        detail: "How the signature was made. A short key or a weak hash is worth noting.", confidence: 0.75,
      });
    }
    if (tags.h) {
      emit(c, out, {
        category: "dkim.headers", severity: "info", rule: `ingest.${prefix}.headers`, param: name, value: tags.h,
        source: { header: name, offset }, title: "Headers covered by the signature",
        detail: "The h= list shows which headers a verifier protects; missing From or Subject is worth noticing.",
        confidence: 0.7,
      });
    }
    if (tags.t || tags.x) {
      emit(c, out, {
        category: "dkim.time", severity: "info", rule: `ingest.${prefix}.time`, param: name,
        value: [isoFromSeconds(tags.t), isoFromSeconds(tags.x)].filter(Boolean).join(" / ") || `${tags.t || ""}/${tags.x || ""}`,
        source: { header: name, offset }, title: "Signature timestamp",
        detail: "When the signature was made and when it expires.", confidence: 0.7,
      });
    }
    if (arc) {
      if (tags.cv) {
        emit(c, out, {
          category: "arc.chain", severity: /^(fail|none)$/i.test(tags.cv) ? "low" : "info", rule: "ingest.arc.chain",
          param: name, value: tags.cv, source: { header: name, offset },
          title: `ARC chain validation: ${tags.cv}`, detail: "cv= records what the sealing hop thought of the chain before it.", confidence: 0.8,
        });
      }
      if (tags.i) {
        emit(c, out, {
          category: "arc.instance", severity: "info", rule: "ingest.arc.instance", param: name, value: tags.i,
          source: { header: name, offset }, title: `ARC instance ${tags.i}`, detail: "Which sealing hop this signature belongs to.", confidence: 0.75,
        });
      }
    }
  };

  // ------------------------------------------------------------------ envelope
  const ENVELOPE_KIND = {
    "return-path": ["envelope.returnPath", "low", "Return-Path", "Where bounces go. It is often a different domain from the sender."],
    "delivered-to": ["envelope.recipient", "medium", "Delivered-To", "The mailbox the message was delivered to, written by the receiving system."],
    "x-original-to": ["envelope.recipient", "medium", "X-Original-To", "The original recipient before aliasing or forwarding."],
    "x-forwarded-to": ["envelope.recipient", "medium", "X-Forwarded-To", "A forwarding target; it shows the message moved between mailboxes."],
    "x-envelope-from": ["envelope.sender", "medium", "X-Envelope-From", "The envelope sender, which can differ from the From header."],
    "errors-to": ["envelope.sender", "low", "Errors-To", "The address that receives delivery errors."],
    "reply-to": ["envelope.replyTo", "medium", "Reply-To", "Where a reply goes. A different domain is normal for mailing lists and suspicious otherwise."],
    "sender": ["envelope.sender", "medium", "Sender", "The mailbox that actually sent the message on behalf of the author."],
  };

  const scanEnvelope = (name, value, c, out, offset) => {
    const info = ENVELOPE_KIND[lower(name)];
    if (!info) { return; }
    const [category, severity, label, why] = info;
    const addresses = addressesIn(value);
    const first = addresses.length ? addresses[0].address : trim(value);
    const bits = valueBits(first || "(empty)");
    if (!first || /^<>?$/.test(trim(value))) {
      emit(c, out, {
        category, severity: "info", rule: `ingest.${category}`, param: name, value: "(empty)",
        source: { header: name, offset },
        title: `${label} is empty`,
        detail: lower(name) === "return-path" ? "An empty Return-Path marks a bounce or a null sender." : "The header carries no address.",
        confidence: 0.85,
      });
      return;
    }
    emit(c, out, {
      category, severity, rule: `ingest.${category}`, param: name, value: first,
      valueMasked: first.indexOf("@") > 0 ? EvilShared.maskEmail(trim(first).replace(/^<|>$/g, "")) : bits.valueMasked,
      valueHash: bits.valueHash, valueLen: bits.valueLen,
      source: { header: name, offset },
      title: `${label}${addresses.length > 1 ? ` (${addresses.length} addresses)` : ""}`,
      detail: `${why}${addresses.length > 1 ? ` ${addresses.length - 1} more address${addresses.length === 2 ? "" : "es"} follow.` : ""}`,
      confidence: 0.9,
    });
    const addr = trim(first).replace(/^<|>$/g, "");
    const at = addr.indexOf("@");
    if (at > 0 && addr.slice(0, at).indexOf("+") > 0) {
      emit(c, out, {
        category: "envelope.plusTag", severity: "low", rule: "ingest.envelope.plusTag", param: name, value: addr,
        valueMasked: EvilShared.maskEmail(addr), source: { header: name, offset },
        title: "Plus-addressed recipient",
        detail: "A sub-address after + is often a per-service tag that identifies where the address was used.",
        confidence: 0.8,
      });
    }
    for (const extra of addresses.slice(1, 10)) {
      if (!extra.address || extra.address === first) { continue; }
      emit(c, out, {
        category: "envelope.address", severity: "low", rule: "ingest.envelope.address", param: name, value: extra.address,
        valueMasked: extra.address.indexOf("@") > 0 ? EvilShared.maskEmail(extra.address) : EvilShared.mask(extra.address),
        source: { header: name, offset },
        title: `Additional address in ${label}`, detail: "A second address in the same envelope header.", confidence: 0.75,
      });
    }
  };

  // ------------------------------------------------------------------ message IDs
  const scanMessageIdHeader = (name, value, c, out, offset, state) => {
    const ids = messageIdsIn(value);
    if (!ids.length) { return; }
    const lname = lower(name);
    for (const id of ids) {
      if (state.ids.size < 500) { state.ids.add(lower(id)); }
      const at = id.lastIndexOf("@");
      const domain = at > 0 ? lower(id.slice(at + 1)).replace(/[>.,;]+$/, "") : "";
      if (domain && state.idDomains.size < 100) { state.idDomains.add(domain); }
    }
    if (!state.firstId) { state.firstId = { value: ids[0], header: name, offset }; }
    state.idHeaders++;
    const first = ids[0];
    const at = first.lastIndexOf("@");
    const domain = at > 0 ? lower(first.slice(at + 1)).replace(/[>.,;]+$/, "") : "";
    emit(c, out, {
      category: lname === "references" || lname === "in-reply-to" ? "thread.reference" : "message.id",
      severity: "info",
      rule: lname === "references" || lname === "in-reply-to" ? "ingest.thread.reference" : "ingest.messageId",
      param: name, value: first,
      host: domain,
      source: { header: name, offset },
      title: lname === "references" || lname === "in-reply-to"
        ? `Thread reference (${ids.length} ID${ids.length === 1 ? "" : "s"})`
        : "Message-ID",
      detail: lname === "references" || lname === "in-reply-to"
        ? "Message IDs in the thread. They join this message to the rest of the conversation without exposing the subject."
        : "A message identifier. The part before @ is often a timestamp or a hash; the domain names the sender's mail system.",
      confidence: 0.8,
    });
    if (domain) {
      emit(c, out, {
        category: "message.idDomain", severity: "info", rule: "ingest.messageId.domain", param: name, value: domain, host: domain,
        source: { header: name, offset }, title: "Message-ID domain",
        detail: "The domain the sender's mail system stamped on the message.", confidence: 0.7,
      });
    }
  };

  const finishMessageIds = (state, c, out) => {
    if (state.ids.size > 1) {
      const joined = Array.from(state.ids).sort().join("\n");
      emit(c, out, {
        category: "thread.ids", severity: "info", rule: "ingest.thread.ids", param: "Message-ID",
        value: joined, valueMasked: EvilShared.mask(joined), valueHash: EvilShared.hashSync(joined), valueLen: joined.length,
        source: { header: state.firstId ? state.firstId.header : "Message-ID", offset: state.firstId ? state.firstId.offset : 0 },
        title: `${state.ids.size} message IDs in the header block`,
        detail: "The message carries more than one ID. Hashed as a set so the thread can be matched without keeping the IDs.",
        confidence: 0.75,
      });
    }
    if (state.idDomains.size > 0) {
      const joined = Array.from(state.idDomains).sort().join(", ");
      emit(c, out, {
        category: "thread.domains", severity: "info", rule: "ingest.thread.domains", param: "Message-ID", value: joined,
        valueMasked: visible(joined, 200), valueHash: EvilShared.hashSync(joined),
        source: { header: state.firstId ? state.firstId.header : "Message-ID", offset: state.firstId ? state.firstId.offset : 0 },
        title: `${state.idDomains.size} Message-ID domain${state.idDomains.size === 1 ? "" : "s"}`,
        detail: "The mail systems that issued IDs in the thread.", confidence: 0.7,
      });
    }
  };

  // ------------------------------------------------------------------ Exchange / Google / spam
  const scanExchange = (name, value, c, out, offset) => {
    const lname = lower(name);
    const v = str(value, 8192);
    if (!v) { return; }
    const bits = valueBits(v);
    const meta = urlMeta(v);
    if (/crosstenant/.test(lname)) {
      emit(c, out, {
        category: "exchange.tenant", severity: "medium", rule: "ingest.exchange.tenant", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "Exchange cross-tenant identifier",
        detail: "A tenant or organization identifier. It names the Microsoft 365 tenant the message passed through.",
        confidence: 0.85,
      });
      return;
    }
    if (/organization-authdomain|organization-authsource|organization-authas/.test(lname)) {
      const host = lower(v).replace(/^https?:\/\//, "").split(/[/:]/)[0];
      emit(c, out, {
        category: "exchange.org", severity: /authdomain|authsource/.test(lname) ? "medium" : "low",
        rule: "ingest.exchange.org", param: name, value: v, host: host.indexOf(".") > 0 ? host : "",
        source: { header: name, offset }, title: "Exchange organization identity",
        detail: "Organization and authentication details from the Exchange transport headers.",
        confidence: 0.8,
      });
      return;
    }
    if (/transport-rules|message-classification/.test(lname)) {
      emit(c, out, {
        category: "exchange.rules", severity: "low", rule: "ingest.exchange.rules", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "Exchange transport metadata",
        detail: "Marks that transport rules or a classification touched the message. The value can name internal policies.",
        confidence: 0.75,
      });
      return;
    }
    if (/^https?:\/\//i.test(v)) {
      emit(c, out, {
        category: "exchange.url", severity: "medium", rule: "ingest.exchange.url", param: name, value: v,
        scheme: meta.scheme, host: meta.host, path: meta.path, source: { header: name, offset },
        title: "URL in an Exchange header", detail: "A link carried in an Exchange transport header.", confidence: 0.8,
      });
      return;
    }
    emit(c, out, {
      category: "exchange.header", severity: "info", rule: "ingest.exchange.header", param: name, value: v,
      valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
      source: { header: name, offset }, title: `Exchange header ${name}`,
      detail: "A Microsoft Exchange transport header. Kept for routing context.", confidence: 0.75,
    });
  };

  const scanGoogle = (name, value, c, out, offset) => {
    const lname = lower(name);
    const v = str(value, 8192);
    if (!v) { return; }
    if (lname === "x-google-dkim-signature") {
      scanDkim(name, v, c, out, offset, false);
      return;
    }
    const bits = valueBits(v);
    if (lname === "x-google-smtp-source") {
      emit(c, out, {
        category: "google.smtpSource", severity: "low", rule: "ingest.google.smtpSource", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "Google SMTP source",
        detail: "A base64 identifier for the sending path inside Google's mail system.", confidence: 0.75,
      });
      return;
    }
    if (lname === "x-google-original-from") {
      const addrs = addressesIn(v);
      const addr = addrs.length ? addrs[0].address : v;
      emit(c, out, {
        category: "pii.email", severity: "medium", rule: "ingest.google.originalFrom", param: name, value: addr,
        valueMasked: addr.indexOf("@") > 0 ? EvilShared.maskEmail(addr) : bits.valueMasked,
        source: { header: name, offset }, title: "Original From address",
        detail: "The address before a Google group or alias rewrote the header.", confidence: 0.85,
      });
      return;
    }
    if (/^https?:\/\//i.test(v)) {
      const meta = urlMeta(v);
      emit(c, out, {
        category: "google.url", severity: "low", rule: "ingest.google.url", param: name, value: v,
        scheme: meta.scheme, host: meta.host, path: meta.path, source: { header: name, offset },
        title: "URL in a Google header", detail: "A link carried in a Google-added header.", confidence: 0.75,
      });
      return;
    }
    emit(c, out, {
      category: "google.header", severity: "info", rule: "ingest.google.header", param: name, value: v,
      valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
      source: { header: name, offset }, title: `Google header ${name}`,
      detail: "A Google-added header. It can tie the message to a mailbox or a delivery path.", confidence: 0.7,
    });
  };

  const scanSpam = (name, value, c, out, offset) => {
    const lname = lower(name);
    const v = str(value, LIMITS.headerValue);
    if (!v) { return; }
    const bits = valueBits(v);
    if (lname === "x-spam-status" || lname === "x-spam-score") {
      const score = (/(?:score|hits)\s*=\s*([-0-9.]+)/i.exec(v) || [])[1] || "";
      emit(c, out, {
        category: "spam.score", severity: "info", rule: "ingest.spam.score", param: name, value: score || v,
        valueMasked: EvilShared.mask(score || v), source: { header: name, offset },
        title: "Spam score in the header", detail: "How the filter rated the message. Useful to tell a filtered phish from a delivered one.",
        confidence: 0.8,
      });
      return;
    }
    if (lname === "x-spam-report" || lname === "x-spam-flag" || lname === "x-spam-level") {
      emit(c, out, {
        category: "spam.report", severity: "low", rule: "ingest.spam.report", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "Spam filter report",
        detail: "The rules that fired. The report can name internal filters, IPs or URLs.",
        confidence: 0.75,
      });
      return;
    }
    emit(c, out, {
      category: "spam.header", severity: "info", rule: "ingest.spam.header", param: name, value: v,
      valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
      source: { header: name, offset }, title: `Spam header ${name}`, detail: "A spam-filter header.", confidence: 0.7,
    });
  };

  const scanReceivedSpf = (name, value, c, out, offset) => {
    const v = str(value, LIMITS.headerValue);
    const m = /^([A-Za-z]+)/.exec(trim(v));
    const result = m ? lower(m[1]) : "";
    if (!result) { return; }
    emit(c, out, {
      category: "auth.result", severity: /^(fail|softfail|permerror|temperror)$/.test(result) ? "low" : "info",
      rule: "ingest.auth.spfHeader", param: name, value: result, source: { header: name, offset },
      title: `Received-SPF ${result}`, detail: "An SPF result recorded by the receiving host as a header.", confidence: 0.8,
    });
    const env = (/\benvelope-from=([^\s;]+)/i.exec(v) || [])[1] || "";
    if (env && env.indexOf("@") > 0) {
      emit(c, out, {
        category: "pii.email", severity: "low", rule: "ingest.auth.identity", param: name, value: env.replace(/^<|>$/g, ""),
        valueMasked: EvilShared.maskEmail(env.replace(/^<|>$/g, "")), source: { header: name, offset },
        title: "Envelope sender in Received-SPF", detail: "The address the SPF check was made for.", confidence: 0.8,
      });
    }
  };

  const scanCampaignMisc = (name, value, c, out, offset) => {
    const lname = lower(name);
    const v = str(value, 8192);
    const bits = valueBits(v);
    if (lname.startsWith("x-campaign-")) {
      emit(c, out, {
        category: "campaign.id", severity: "medium", rule: "ingest.campaign.id", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: `Campaign header ${name}`,
        detail: "A campaign identifier. It groups this message with every other copy of the same send.", confidence: 0.8,
      });
      scanEspValue(v, name, "Campaign", c, out, offset);
      return true;
    }
    if (lname === "x-mailer") {
      emit(c, out, {
        category: "mailer", severity: "info", rule: "ingest.mailer", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "X-Mailer software",
        detail: "The program that built the message. It fingerprints the sender's tooling.", confidence: 0.8,
      });
      return true;
    }
    if (lname === "x-priority" || lname === "x-msmail-priority") {
      emit(c, out, {
        category: "priority", severity: "info", rule: "ingest.priority", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "Message priority", detail: "Set by the sender's mail client.", confidence: 0.7,
      });
      return true;
    }
    if (lname.startsWith("x-msmail-")) {
      emit(c, out, {
        category: "msmail.header", severity: "info", rule: "ingest.msmail", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: `Outlook header ${name}`,
        detail: "An Outlook/Windows Mail header. Autoreply or organization values can name a team or a mailbox.",
        confidence: 0.75,
      });
      const addrs = addressesIn(v);
      for (const a of addrs.slice(0, 5)) {
        emit(c, out, {
          category: "pii.email", severity: "low", rule: "ingest.pii.email", param: name, value: a.address,
          valueMasked: EvilShared.maskEmail(a.address), source: { header: name, offset },
          title: "Address in an Outlook header", detail: "An address in an X-MSMail header.", confidence: 0.8,
        });
      }
      return true;
    }
    return false;
  };

  // ------------------------------------------------------------------ content headers
  const scanFilename = (filename, c, out, header, offset, rawValue) => {
    const name = str(filename, 512);
    if (!name) { return; }
    const v = rawValue === undefined ? name : str(rawValue, 512);
    const lname = lower(name);
    const ext = (lname.match(/(\.[a-z0-9]{1,12})$/) || [])[1] || "";
    emit(c, out, {
      category: "attachment.filename", severity: "low", rule: "ingest.attachment.filename", param: header || "filename",
      value: name, valueMasked: maskFileName(name),
      source: { header: header || null, offset },
      title: "Attachment filename", detail: ext ? `The attachment names an extension: ${ext}.` : "The attachment has a filename without an extension.",
      confidence: 0.85,
    });
    if (/[\/\\]|\.\.|^[A-Za-z]:/.test(v) || /^~/.test(v)) {
      emit(c, out, {
        category: "attachment.traversal", severity: "high", rule: "ingest.attachment.traversal", param: header || "filename",
        value: name, valueMasked: maskFileName(name), source: { header: header || null, offset },
        title: "Filename carries a path", detail: "A separator or parent-directory segment can escape the folder a naive unpacker writes to.",
        confidence: 0.9,
      });
    }
    if (/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(name)) {
      emit(c, out, {
        category: "attachment.nameTrick", severity: "high", rule: "ingest.attachment.nameTrick", param: header || "filename",
        value: name, valueMasked: maskFileName(name), source: { header: header || null, offset },
        title: "Filename contains control or direction characters",
        detail: "Invisible characters can make an executable look like a document in a file list.",
        confidence: 0.9,
      });
    }
    if (/\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|zip|html?|csv)\.(?:exe|scr|js|jse|vbs|vbe|bat|cmd|com|pif|lnk|jar|ps1|hta|msi|dll)$/i.test(lname)) {
      emit(c, out, {
        category: "attachment.doubleExtension", severity: "high", rule: "ingest.attachment.doubleExtension", param: header || "filename",
        value: name, valueMasked: maskFileName(name), source: { header: header || null, offset },
        title: "Double extension in a filename", detail: "A document extension followed by a runnable one is a classic disguise.",
        confidence: 0.9,
      });
    }
    if (name.length > 180) {
      emit(c, out, {
        category: "attachment.longName", severity: "low", rule: "ingest.attachment.longName", param: header || "filename",
        value: name, valueMasked: maskFileName(name), source: { header: header || null, offset },
        title: "Very long attachment filename", detail: "Long names are used to hide the real extension beyond the visible column.",
        confidence: 0.7,
      });
    }
    const urls = extractHeader(name, c, header || "filename");
    for (const hit of urls) { emitUrl(hit, c, out, { header: header || null, offset }); }
  };

  const scanContentHeader = (name, value, c, out, offset) => {
    const lname = lower(name);
    const v = str(value, LIMITS.headerValue);
    const bits = valueBits(v);
    if (lname === "content-location" || lname === "content-base") {
      const meta = urlMeta(v);
      emit(c, out, {
        category: "content.location", severity: "low", rule: `ingest.${lname}`, param: name, value: v,
        scheme: meta.scheme, host: meta.host, path: meta.path, source: { header: name, offset },
        title: `${name} base for relative links`,
        detail: "Relative links in the part resolve against this location, so it can change where a click goes.",
        confidence: 0.85,
      });
      return;
    }
    if (lname === "content-id") {
      const cid = trim(v).replace(/^<|>$/g, "");
      emit(c, out, {
        category: "content.id", severity: "info", rule: "ingest.content.id", param: name, value: cid,
        valueMasked: cid.indexOf("@") > 0 ? EvilShared.maskEmail(cid) : bits.valueMasked,
        source: { header: name, offset }, title: "Content-ID",
        detail: "The part identifier other parts use to reference this one (cid: links).", confidence: 0.7,
      });
      if (cid.indexOf("@") > 0) {
        emit(c, out, {
          category: "pii.email", severity: "low", rule: "ingest.pii.email", param: name, value: cid,
          valueMasked: EvilShared.maskEmail(cid), source: { header: name, offset },
          title: "Content-ID looks like an address", detail: "Some mailers stamp the sender's address into the Content-ID.", confidence: 0.7,
        });
      }
      return;
    }
    if (lname === "content-disposition" || lname === "content-type") {
      const parsed = splitParams(v);
      const filename = filenameFromParams(parsed.params);
      if (filename) { scanFilename(filename, c, out, name, offset, filename); }
      if (lname === "content-disposition") {
        const disp = lower(parsed.value || "");
        if (disp) {
          emit(c, out, {
            category: "attachment.disposition", severity: "info", rule: "ingest.attachment.disposition", param: name, value: disp,
            source: { header: name, offset }, title: `Content-Disposition: ${disp}`,
            detail: disp === "attachment" ? "The part is meant to be saved, not shown inline." : "How the mailer suggests the part be shown.",
            confidence: 0.8,
          });
        }
      }
      return;
    }
    if (lname === "content-description") {
      emit(c, out, {
        category: "content.description", severity: "low", rule: "ingest.content.description", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "Content-Description",
        detail: "A free-text label for the part. It can name a person or a project.", confidence: 0.7,
      });
    }
  };

  // ------------------------------------------------------------------ raw HTTP headers
  const API_KEY_HEADERS = new Set([
    "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "x-session-token",
    "x-amz-security-token", "x-goog-api-key", "x-functions-key", "ocp-apim-subscription-key",
    "x-rapidapi-key", "private-token", "x-gitlab-token", "x-github-token", "x-auth", "x-token",
  ]);

  const CORRELATION_HEADERS = new Set([
    "x-request-id", "x-correlation-id", "x-amzn-requestid", "x-amzn-trace-id", "x-b3-traceid",
    "x-b3-spanid", "traceparent", "tracestate", "x-cloud-trace-context", "x-ms-request-id",
    "x-azure-ref", "x-amz-cf-id", "x-amz-request-id", "x-varnish", "x-served-by",
  ]);

  const IP_HEADERS = new Set(["x-forwarded-for", "x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip", "x-cluster-client-ip", "forwarded", "x-original-forwarded-for"]);

  const FINGERPRINT_HEADERS = new Set(["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-runtime"]);

  const parseChallenge = (value) => {
    const out = [];
    for (const entry of splitTopLevel(value, ",")) {
      const raw = trim(entry.text);
      if (!raw) { continue; }
      const m = /^([A-Za-z][A-Za-z0-9_-]{0,30})(?:\s+([\s\S]{0,4096}))?$/.exec(raw);
      if (!m) { continue; }
      const scheme = m[1], rest = m[2] || "";
      const params = {};
      const rx = /([A-Za-z][A-Za-z0-9_-]{0,40})\s*=\s*(?:"([^"]{0,1024})"|([^\s,]{0,1024}))/g;
      let pm, guard = 0;
      while ((pm = rx.exec(rest)) && guard++ < 50) {
        const k = lower(pm[1]);
        if (!(k in params)) { params[k] = pm[2] !== undefined ? pm[2] : (pm[3] || ""); }
      }
      out.push({ scheme, rest, params });
    }
    return out;
  };

  const scanAuthChallenge = (name, value, c, out, offset, proxy) => {
    for (const ch of parseChallenge(value)) {
      const scheme = ch.scheme;
      const bits = valueBits(scheme);
      emit(c, out, {
        category: proxy ? "http.proxyChallenge" : "http.challenge",
        severity: "info", rule: "ingest.http.challenge", param: name, value: scheme,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset },
        title: `${scheme} authentication challenge`,
        detail: "The server asked for credentials. A challenge can name an internal realm, a nonce or an error detail.",
        confidence: 0.8,
      });
      if (ch.params.realm) {
        emit(c, out, {
          category: "http.realm", severity: "info", rule: "ingest.http.realm", param: name, value: ch.params.realm,
          valueMasked: visible(ch.params.realm, 200),
          source: { header: name, offset }, title: `Authentication realm: ${visible(ch.params.realm, 80)}`,
          detail: "A realm label sometimes names an internal application or a host.", confidence: 0.75,
        });
      }
      for (const k of ["nonce", "opaque", "domain", "stale", "error", "error_description"]) {
        if (!ch.params[k]) { continue; }
        const pv = str(ch.params[k], 2048);
        const pBits = valueBits(pv);
        if (k === "error_description" && /https?:\/\//i.test(pv)) {
          const hit = normHit({ url: (pv.match(/https?:\/\/[^\s"'<>]+/) || [pv])[0], raw: pv, start: 0, end: pv.length, how: "header" });
          if (hit) { emitUrl(hit, c, out, { header: name, offset }); }
        }
        emit(c, out, {
          category: k === "error" || k === "error_description" ? "http.authError" : "http.challengeParam",
          severity: k === "nonce" || k === "opaque" ? "low" : "info",
          rule: `ingest.http.challenge.${k}`, param: `${name}:${k}`, value: pv,
          valueMasked: pBits.valueMasked, valueHash: pBits.valueHash, valueLen: pBits.valueLen,
          source: { header: name, offset },
          title: `Authentication ${k}`,
          detail: k === "nonce" || k === "opaque" ? "A value the server sent with the challenge; it is not a credential by itself." : "A detail from the authentication challenge.",
          confidence: 0.75,
        });
      }
      if (/^bearer$/i.test(scheme) && !Object.keys(ch.params).length && ch.rest) {
        emit(c, out, {
          category: "http.challengeParam", severity: "info", rule: "ingest.http.challenge.token68", param: name, value: ch.rest,
          source: { header: name, offset }, title: "Bearer challenge without parameters",
          detail: "The server accepts a bearer token but did not describe an error or a scope.", confidence: 0.6,
        });
      }
    }
  };

  const scanAuthorizationHeader = (name, value, c, out, offset) => {
    const v = trim(value);
    if (!v) { return; }
    const m = /^([A-Za-z][A-Za-z0-9._-]{0,30})\s+([\s\S]{1,8192})$/.exec(v);
    const scheme = m ? lower(m[1]) : "";
    const cred = m ? trim(m[2]) : v;
    const bits = valueBits(cred);
    emit(c, out, {
      category: "http.authorization", severity: "critical", rule: "ingest.http.authorization", param: name, value: cred,
      valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
      source: { header: name, offset },
      title: scheme ? `${scheme} authorization header` : "Authorization header without a scheme",
      detail: "A live credential in a raw HTTP dump. Anyone with the dump can replay it until it expires or is revoked.",
      confidence: 0.97,
    });
    if (scheme === "basic") {
      try {
        const decoded = EvilShared.decode(EvilShared.b64ToBytes(cred), "utf-8");
        const colon = decoded.indexOf(":");
        const user = colon >= 0 ? decoded.slice(0, colon) : decoded;
        const pass = colon >= 0 ? decoded.slice(colon + 1) : "";
        if (decoded) {
          emit(c, out, {
            category: "http.basic", severity: "critical", rule: "ingest.http.basic", param: name, value: user,
            valueMasked: user ? EvilShared.mask(user) : "", source: { header: name, offset },
            title: "HTTP Basic credentials",
            detail: pass ? "A username and password decoded from Basic auth. The password is not shown; the pair is a working credential." : "A Basic auth value with no colon.",
            confidence: 0.95,
          });
        }
      } catch { warn(c, "A Basic authorization value did not decode."); }
    } else if (scheme === "bearer") {
      const jwt = EvilShared.jwtParts(cred);
      if (jwt) {
        emit(c, out, {
          category: "http.jwt", severity: "critical", rule: "ingest.http.jwt", param: name, value: cred,
          valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
          source: { header: name, offset },
          title: "Bearer JWT",
          detail: "A JSON Web Token. It is a bearer capability; its claims are listed below, the signature is not checked.",
          confidence: 0.95,
        });
        const payload = jwt.payload && typeof jwt.payload === "object" ? jwt.payload : {};
        const claims = ["iss", "sub", "aud", "email", "preferred_username", "upn", "unique_name", "name", "scope", "scp", "role", "groups", "azp", "client_id", "sid", "jti", "exp", "iat", "nbf"];
        for (const k of claims) {
          if (!(k in payload)) { continue; }
          const pv = Array.isArray(payload[k]) ? payload[k].slice(0, 20).join(" ") : String(payload[k]);
          if (!pv) { continue; }
          if (k === "exp" || k === "iat" || k === "nbf") {
            const iso = isoFromSeconds(pv);
            if (!iso) { continue; }
            emit(c, out, {
              category: "jwt.claim", severity: "info", rule: `ingest.jwt.${k}`, param: k, value: iso,
              valueMasked: iso, source: { header: name, offset },
              title: `JWT ${k}`, detail: "A timestamp claim from the token payload.", confidence: 0.9,
            });
            continue;
          }
          const isAddr = isEmail(pv);
          emit(c, out, {
            category: isAddr ? "pii.email" : "jwt.claim", severity: isAddr || k === "sub" || k === "preferred_username" || k === "upn" || k === "unique_name" ? "medium" : "low",
            rule: `ingest.jwt.${k}`, param: k, value: pv,
            valueMasked: isAddr ? EvilShared.maskEmail(pv) : EvilShared.mask(pv),
            host: (k === "aud" || k === "iss") && /^https?:\/\//i.test(pv) ? urlMeta(pv).host : "",
            source: { header: name, offset },
            title: `JWT claim ${k}`, detail: "A claim from the bearer token payload.", confidence: 0.85,
          });
          if (/^https?:\/\//i.test(pv)) {
            const hit = normHit({ url: pv, raw: pv, start: 0, end: pv.length, how: "header" });
            if (hit) { emitUrl(hit, c, out, { header: name, offset }); }
          }
        }
      } else if (cred.split(".").length === 3) {
        warn(c, "A bearer token looked like a JWT but its payload did not decode.");
      }
    } else if (scheme === "digest") {
      const params = {};
      const rx = /([A-Za-z][A-Za-z0-9_-]{0,40})\s*=\s*(?:"([^"]{0,1024})"|([^\s,]{0,1024}))/g;
      let dm, guard = 0;
      while ((dm = rx.exec(cred)) && guard++ < 30) { params[lower(dm[1])] = dm[2] !== undefined ? dm[2] : (dm[3] || ""); }
      if (params.username) {
        emit(c, out, {
          category: "http.digest", severity: "critical", rule: "ingest.http.digest", param: name, value: params.username,
          valueMasked: EvilShared.mask(params.username), source: { header: name, offset },
          title: "HTTP Digest credentials",
          detail: "A username, nonce and response hash. The response is not replayable forever, but it names the account and the realm.",
          confidence: 0.9,
        });
      }
    }
  };

  const scanReportTo = (name, value, c, out, offset) => {
    const raw = Array.isArray(value) ? value.join(",") : str(value, LIMITS.headerValue);
    const parsed = EvilShared.tryJson(raw);
    if (parsed === null) { warn(c, "Report-To or NEL header was not valid JSON."); return; }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (const item of items.slice(0, 20)) {
      if (!item || typeof item !== "object") { continue; }
      const group = str(get(item, "group", ""), 100);
      if (lower(name) === "nel") {
        emit(c, out, {
          category: "nel.policy", severity: "info", rule: "ingest.nel.policy", param: "report_to", value: group || "(default)",
          source: { header: name, offset }, title: "Network Error Logging policy",
          detail: "NEL tells the browser to report connection failures to a named Report-To group. The endpoint is in the Report-To header.",
          confidence: 0.85,
        });
        continue;
      }
      if (group) {
        emit(c, out, {
          category: "report.group", severity: "info", rule: "ingest.report.group", param: "group", value: group,
          source: { header: name, offset }, title: `Report-To group ${group}`,
          detail: "A named reporting group. NEL and CSP report-to directives refer to it.", confidence: 0.8,
        });
      }
      const endpoints = arr(get(item, "endpoints", []));
      for (const ep of endpoints.slice(0, 10)) {
        const url = str(get(ep, "url", ""), 4096);
        if (!url) { continue; }
        const meta = urlMeta(url);
        const bits = valueBits(url);
        emit(c, out, {
          category: "report.endpoint", severity: "medium", rule: "ingest.report.endpoint", param: "Report-To", value: url,
          valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
          scheme: meta.scheme, host: meta.host, path: meta.path, source: { header: name, offset },
          title: "Reporting endpoint",
          detail: "The browser sends failure or violation reports here, sometimes with a token in the URL and the page's origin.",
          confidence: 0.9,
        });
        const hit = normHit({ url, raw: url, start: 0, end: url.length, how: "header" });
        if (hit) { emitUrl(hit, c, out, { header: name, offset }); }
      }
    }
  };

  const scanHttpHeader = (name, value, c, out, offset, state) => {
    const lname = lower(name);
    const v = str(value, LIMITS.headerValue);
    if (!v) { return false; }
    const bits = valueBits(v);
    const meta = urlMeta(v);
    if (lname === "host") {
      const hostOnly = lower(v).replace(/:\d+$/, "");
      emit(c, out, {
        category: "http.host", severity: "info", rule: "ingest.http.host", param: name, value: hostOnly,
        host: hostOnly.replace(/^\[|\]$/g, ""), source: { header: name, offset },
        title: "Host header", detail: "The virtual host the request was addressed to.", confidence: 0.8,
      });
      if (/^[^/@\s]+@/.test(v)) {
        emit(c, out, {
          category: "http.hostCredentials", severity: "high", rule: "ingest.http.hostCredentials", param: name, value: v,
          valueMasked: EvilShared.mask(v), source: { header: name, offset },
          title: "Credentials in a Host header", detail: "User-info before @ in Host is not standard and leaks a username or password.",
          confidence: 0.9,
        });
      }
      return true;
    }
    if (lname === "referer" || lname === "x-original-url" || lname === "x-rewrite-url") {
      emit(c, out, {
        category: "http.referer", severity: lname === "referer" ? "low" : "medium", rule: `ingest.http.${lname}`,
        param: name, value: v, scheme: meta.scheme, host: meta.host, path: meta.path,
        source: { header: name, offset },
        title: lname === "referer" ? "Referer URL" : `${name} URL`,
        detail: "A URL kept in a request header. Referers often carry a search term, a path or a session ID.",
        confidence: 0.85,
      });
      return true;
    }
    if (lname === "origin") {
      emit(c, out, {
        category: "http.origin", severity: "low", rule: "ingest.http.origin", param: name, value: v,
        scheme: meta.scheme, host: meta.host, source: { header: name, offset },
        title: "Origin header", detail: "The origin that made a cross-site request.", confidence: 0.8,
      });
      if (state && !state.origin) { state.origin = lower(v); }
      return true;
    }
    if (lname === "location") {
      emit(c, out, {
        category: "http.location", severity: "low", rule: "ingest.http.location", param: name, value: v,
        scheme: meta.scheme, host: meta.host, path: meta.path, source: { header: name, offset },
        title: "Redirect Location", detail: "A redirect target. Any query token in it is a capability if it is still live.",
        confidence: 0.85,
      });
      return true;
    }
    if (lname === "refresh") {
      const m = /^\s*(\d{0,6})\s*[;,]\s*url\s*=\s*(.+)$/i.exec(v);
      const uri = m ? unquote(trim(m[2])) : "";
      if (uri) {
        const rm = urlMeta(uri);
        const rb = valueBits(uri);
        emit(c, out, {
          category: "http.refresh", severity: "low", rule: "ingest.http.refresh", param: name, value: uri,
          valueMasked: rb.valueMasked, valueHash: rb.valueHash, valueLen: rb.valueLen,
          scheme: rm.scheme, host: rm.host, path: rm.path, source: { header: name, offset },
          title: "Meta Refresh target",
          detail: m[1] === "0" ? "A zero-second refresh redirects without a click." : `A refresh after ${m[1]} seconds.`,
          confidence: 0.85,
        });
        const hit = normHit({ url: uri, raw: uri, start: 0, end: uri.length, how: "header" });
        if (hit) { emitUrl(hit, c, out, { header: name, offset }); }
      } else {
        warn(c, "Refresh header had no url= target.");
      }
      return true;
    }
    if (lname === "link") {
      for (const f of scanLinkHeader(v, c)) { adopt(c, out, f, { header: name, offset }); }
      return true;
    }
    if (lname === "content-security-policy" || lname === "content-security-policy-report-only") {
      for (const f of scanCsp(v, c)) { adopt(c, out, f, { header: name, offset }); }
      return true;
    }
    if (lname === "set-cookie" || lname === "cookie" || lname === "cookie2") {
      for (const f of scanCookies([{ name, value: v, offset }], c)) { adopt(c, out, f, { header: name, offset }); }
      return true;
    }
    if (lname === "report-to" || lname === "nel") {
      scanReportTo(name, v, c, out, offset);
      return true;
    }
    if (lname === "www-authenticate" || lname === "proxy-authenticate") {
      scanAuthChallenge(name, v, c, out, offset, lname === "proxy-authenticate");
      return true;
    }
    if (lname === "authorization" || lname === "proxy-authorization") {
      scanAuthorizationHeader(name, v, c, out, offset);
      return true;
    }
    if (API_KEY_HEADERS.has(lname)) {
      emit(c, out, {
        category: "http.apiKey", severity: "critical", rule: "ingest.http.apiKey", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: `API key in ${name}`,
        detail: "A key meant to authenticate a client. It is a secret and is only masked here.",
        confidence: 0.95,
      });
      return true;
    }
    if (lname === "access-control-allow-origin") {
      if (state) { state.acao.push(lower(v)); }
      if (trim(v) === "*") {
        emit(c, out, {
          category: "cors.wildcard", severity: "low", rule: "ingest.cors.wildcard", param: name, value: "*",
          source: { header: name, offset }, title: "Access-Control-Allow-Origin: *",
          detail: "Any web page can read responses from this host; with credentials it is worse.",
          confidence: 0.9,
        });
      } else {
        emit(c, out, {
          category: "cors.origin", severity: "info", rule: "ingest.cors.origin", param: name, value: v,
          scheme: meta.scheme, host: meta.host, source: { header: name, offset },
          title: "Access-Control-Allow-Origin", detail: "The origin allowed to read cross-site responses.", confidence: 0.8,
        });
      }
      return true;
    }
    if (lname === "access-control-allow-credentials") {
      if (lower(trim(v)) === "true") {
        if (state) { state.acac = true; }
        emit(c, out, {
          category: "cors.credentials", severity: "info", rule: "ingest.cors.credentials", param: name, value: "true",
          source: { header: name, offset }, title: "CORS allows credentials",
          detail: "Cross-site responses may carry cookies or Authorization headers. Only risky when combined with a wildcard or reflected origin.",
          confidence: 0.8,
        });
      }
      return true;
    }
    if (IP_HEADERS.has(lname)) {
      const ips = ipv4sIn(v);
      emit(c, out, {
        category: "http.clientIp", severity: "low", rule: "ingest.http.clientIp", param: name,
        value: ips.length ? ips.join(", ") : v, valueMasked: ips.length ? ips.join(", ") : bits.valueMasked,
        host: ips[0] || "", source: { header: name, offset },
        title: `Client address in ${name}`,
        detail: "A forwarding header. The left-most address is client-supplied unless a proxy you trust rewrote it.",
        confidence: 0.8,
      });
      if (!ips.length && lname === "forwarded") {
        const fm = /for=("[^"]{0,200}"|[^;\s,]{0,200})/i.exec(v);
        if (fm) {
          emit(c, out, {
            category: "http.clientIp", severity: "low", rule: "ingest.http.forwardedFor", param: name, value: fm[1].replace(/^"|"$/g, ""),
            source: { header: name, offset }, title: "Forwarded for= value", detail: "A host or address in a Forwarded header.", confidence: 0.7,
          });
        }
      }
      return true;
    }
    if (CORRELATION_HEADERS.has(lname)) {
      emit(c, out, {
        category: "http.correlation", severity: "info", rule: "ingest.http.correlation", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: `Request correlation header ${name}`,
        detail: "Joins this request to server-side logs and traces.", confidence: 0.75,
      });
      return true;
    }
    if (lname === "x-debug-token" || lname === "x-debug-token-link") {
      emit(c, out, {
        category: "http.debugToken", severity: "high", rule: "ingest.http.debugToken", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        scheme: meta.scheme, host: meta.host, path: meta.path,
        source: { header: name, offset }, title: `Debug token in ${name}`,
        detail: "Framework debug tokens can expose stack traces, configuration or an interactive profiler.",
        confidence: 0.9,
      });
      if (lname === "x-debug-token-link") {
        const hit = normHit({ url: trim(v), raw: v, start: 0, end: v.length, how: "header" });
        if (hit) { emitUrl(hit, c, out, { header: name, offset }); }
      }
      return true;
    }
    if (lname === "etag") {
      emit(c, out, {
        category: "http.etag", severity: "info", rule: "ingest.http.etag", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: "ETag",
        detail: "A validator that can act as a stable identifier for a cached resource.", confidence: 0.65,
      });
      return true;
    }
    if (FINGERPRINT_HEADERS.has(lname)) {
      emit(c, out, {
        category: "http.fingerprint", severity: "info", rule: "ingest.http.fingerprint", param: name, value: v,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: name, offset }, title: `Server fingerprint ${name}`,
        detail: "Software and version information leaked by the server.", confidence: 0.75,
      });
      return true;
    }
    if (lname === "x-forwarded-host" || lname === "x-forwarded-proto" || lname === "x-forwarded-port" || lname === "x-forwarded-server") {
      emit(c, out, {
        category: "http.forwarded", severity: "info", rule: "ingest.http.forwarded", param: name, value: v,
        valueMasked: bits.valueMasked, host: lname === "x-forwarded-host" ? lower(v.split(",")[0]) : "",
        source: { header: name, offset }, title: `Proxy header ${name}`,
        detail: "A proxy added this header. It can reveal an internal host name or scheme.", confidence: 0.7,
      });
      return true;
    }
    return false;
  };

  const finishCors = (state, c, out) => {
    if (!state.acao.length) { return; }
    const wildcard = state.acao.some((v) => v === "*");
    if (wildcard && state.acac) {
      emit(c, out, {
        category: "cors.credentialsWildcard", severity: "high", rule: "ingest.cors.credentialsWildcard",
        param: "Access-Control-Allow-Origin", value: "*",
        source: { header: "Access-Control-Allow-Origin", offset: 0 },
        title: "CORS allows any origin with credentials",
        detail: "The wildcard is ignored by browsers when credentials are allowed, but a misconfigured proxy or an old client may still honour it.",
        confidence: 0.85,
      });
    }
    if (state.acac && state.origin && state.acao.some((v) => v === state.origin)) {
      emit(c, out, {
        category: "cors.reflect", severity: "medium", rule: "ingest.cors.reflect",
        param: "Access-Control-Allow-Origin", value: state.origin,
        scheme: urlMeta(state.origin).scheme, host: urlMeta(state.origin).host,
        source: { header: "Access-Control-Allow-Origin", offset: 0 },
        title: "CORS reflects the request origin with credentials",
        detail: "The response echoed the Origin header and allowed credentials, which lets that site read authenticated responses.",
        confidence: 0.8,
      });
    }
  };

  // ------------------------------------------------------------------ scanHeaders
  // The order matters only for readability: the classifier sees every header
  // first, then the generic URL extractor, then the header-specific readers.
  // Duplicate findings collapse at the end because the key is the same.
  const scanHeaders = (part, ctx) => {
    const c = baseCtx(part, ctx);
    const out = [];
    try {
      const records = headerRecords(part);
      if (!records.length) {
        warn(c, "There were no headers to scan.");
        return [];
      }
      const state = {
        lists: [], posts: [], ids: new Set(), idDomains: new Set(), idHeaders: 0, firstId: null,
        acao: [], acac: false, origin: null,
      };
      for (const h of records) {
        if (overBudget(c)) { warn(c, "Time budget ran out during the header scan."); break; }
        const name = h.name, lname = lower(name), value = h.value, offset = h.offset;
        if (!lname) { continue; }
        for (const f of classifyHeader(name, value, c, h)) {
          adopt(c, out, f, { header: name, offset });
        }
        const structured = lname === "link" || lname === "cookie" || lname === "set-cookie" || lname === "cookie2"
          || lname === "content-security-policy" || lname === "content-security-policy-report-only"
          || lname === "report-to" || lname === "nel";
        if (!structured) {
          for (const hit of extractHeader(value, c, name)) {
            emitUrl(hit, c, out, { header: name, offset });
          }
        }
        if (lname === "list-unsubscribe") { state.lists.push({ value, offset }); continue; }
        if (lname === "list-unsubscribe-post") { state.posts.push({ value, offset }); continue; }
        if (lname === "feedback-id") { scanFeedbackId(name, value, c, out, offset); continue; }
        if (lname.startsWith("x-campaign-") || lname === "x-mailer" || lname === "x-priority" || lname.startsWith("x-msmail-")) {
          if (scanCampaignMisc(name, value, c, out, offset)) { continue; }
        }
        if (espProvider(name)) { scanEsp(name, value, c, out, offset); continue; }
        if (lname === "authentication-results" || lname === "authentication-results-original") {
          scanAuthResults(name, value, c, out, offset, ""); continue;
        }
        if (lname === "arc-authentication-results") { scanAuthResults(name, value, c, out, offset, "arc"); continue; }
        if (lname === "received") { scanReceived(name, value, c, out, offset); continue; }
        if (lname === "received-spf") { scanReceivedSpf(name, value, c, out, offset); continue; }
        if (lname === "dkim-signature") { scanDkim(name, value, c, out, offset, false); continue; }
        if (lname === "arc-seal" || lname === "arc-message-signature") { scanDkim(name, value, c, out, offset, true); continue; }
        if (hasOwn(ENVELOPE_KIND, lname)) { scanEnvelope(name, value, c, out, offset); continue; }
        if (lname === "references" || lname === "in-reply-to" || lname === "message-id" || lname === "x-original-message-id" || lname === "x-google-original-message-id") {
          scanMessageIdHeader(name, value, c, out, offset, state); continue;
        }
        if (lname.startsWith("x-ms-exchange-")) { scanExchange(name, value, c, out, offset); continue; }
        if (lname.startsWith("x-google-") || lname.startsWith("x-goog-")) { scanGoogle(name, value, c, out, offset); continue; }
        if (lname.startsWith("x-spam-")) { scanSpam(name, value, c, out, offset); continue; }
        if (scanHttpHeader(name, value, c, out, offset, state)) { continue; }
        if (lname.startsWith("content-")) { scanContentHeader(name, value, c, out, offset); continue; }
      }
      scanUnsubscribeState(state, c, out);
      finishMessageIds(state, c, out);
      finishCors(state, c, out);
    } catch (e) {
      warn(c, `Header scan stopped early: ${oneLine(e && e.message, 120)}`);
    }
    return finalize(out);
  };

  // ==========================================================================
  // 3. Inflate and ZIP (in memory only)
  // Office documents and nested archives are ZIPs. The reader below lists the
  // central directory, never writes a file, caps every entry and refuses
  // archives whose expansion ratio or total size says "bomb".
  // ==========================================================================
  const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
  const LEN_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
  const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
  const DIST_BITS = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
  const CODE_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

  const buildHuffman = (lengths) => {
    let max = 0;
    const counts = new Uint16Array(16);
    for (const l of lengths) { if (l) { counts[l]++; if (l > max) { max = l; } } }
    if (!max) { return { table: new Uint32Array(1), max: 1 }; }
    let code = 0;
    const next = new Uint16Array(16);
    for (let bits = 1; bits <= 15; bits++) {
      code = (code + counts[bits - 1]) << 1;
      next[bits] = code;
    }
    const table = new Uint32Array(1 << max);
    for (let sym = 0; sym < lengths.length; sym++) {
      const l = lengths[sym];
      if (!l) { continue; }
      let c = next[l]++;
      let rev = 0;
      for (let k = 0; k < l; k++) { rev = (rev << 1) | (c & 1); c >>= 1; }
      const entry = (sym << 4) | l;
      for (let j = rev; j < table.length; j += 1 << l) { table[j] = entry; }
    }
    return { table, max };
  };

  let FIXED_LIT = null, FIXED_DIST = null;
  const fixedTables = () => {
    if (FIXED_LIT && FIXED_DIST) { return; }
    const lit = new Uint8Array(288);
    for (let i = 0; i <= 143; i++) { lit[i] = 8; }
    for (let i = 144; i <= 255; i++) { lit[i] = 9; }
    for (let i = 256; i <= 279; i++) { lit[i] = 7; }
    for (let i = 280; i <= 287; i++) { lit[i] = 8; }
    const dist = new Uint8Array(32).fill(5);
    FIXED_LIT = buildHuffman(lit);
    FIXED_DIST = buildHuffman(dist);
  };

  // Raw DEFLATE (RFC 1951). Subtlety: `hold` is a bit buffer over `pos`, so
  // rewinding to a byte boundary means giving back floor(bits/8) bytes.
  const inflateRaw = (src, start = 0, cap = 4 * 1024 * 1024) => {
    const b = src instanceof Uint8Array ? src : new Uint8Array(0);
    const limit = Math.max(0, Math.min(num(cap, 0), 64 * 1024 * 1024));
    let pos = Math.max(0, Math.min(b.length, num(start, 0)));
    let hold = 0, bits = 0, n = 0, status = "ok";
    let out = new Uint8Array(Math.min(Math.max(1024, limit), Math.max(1024, (b.length - pos) * 3)));
    if (limit === 0) { return { data: new Uint8Array(0), end: pos, status: "capped" }; }
    const fill = (k) => {
      while (bits < k) { hold |= (pos < b.length ? b[pos] : 0) << bits; pos++; bits += 8; }
    };
    const take = (k) => {
      if (!k) { return 0; }
      fill(k);
      const v = hold & ((1 << k) - 1);
      hold >>>= k;
      bits -= k;
      return v;
    };
    const symbol = (t) => {
      fill(t.max);
      const e = t.table[hold & ((1 << t.max) - 1)];
      const l = e & 15;
      if (!l) { throw new Error("bad code"); }
      hold >>>= l;
      bits -= l;
      return e >> 4;
    };
    const past = () => pos - (bits >> 3) > b.length;
    const room = (k) => {
      if (n + k <= out.length) { return true; }
      if (n + k > limit) { return false; }
      const bigger = new Uint8Array(Math.min(limit, Math.max(out.length * 2, n + k)));
      bigger.set(out.subarray(0, n));
      out = bigger;
      return true;
    };
    try {
      fixedTables();
      for (let last = 0; !last && status === "ok";) {
        last = take(1);
        const type = take(2);
        if (type === 3) { throw new Error("bad block type"); }
        if (type === 0) {
          hold = 0;
          pos -= bits >> 3;
          bits = 0;
          if (pos + 4 > b.length) { status = "truncated"; break; }
          const len = b[pos] | (b[pos + 1] << 8);
          const nlen = b[pos + 2] | (b[pos + 3] << 8);
          if ((len ^ 0xffff) !== nlen) { throw new Error("bad stored block"); }
          pos += 4;
          const got = Math.min(len, b.length - pos);
          if (!room(got)) { status = "capped"; break; }
          out.set(b.subarray(pos, pos + got), n);
          n += got;
          pos += got;
          if (got < len) { status = "truncated"; }
          continue;
        }
        let lit = FIXED_LIT, dist = FIXED_DIST;
        if (type === 2) {
          const nl = take(5) + 257;
          const nd = take(5) + 1;
          const nc = take(4) + 4;
          if (nl > 286 || nd > 30) { throw new Error("bad dynamic header"); }
          const cl = new Uint8Array(19);
          for (let i = 0; i < nc; i++) { cl[CODE_ORDER[i]] = take(3); }
          const ct = buildHuffman(cl);
          const lens = new Uint8Array(nl + nd);
          for (let i = 0; i < nl + nd;) {
            const s = symbol(ct);
            if (s < 16) { lens[i++] = s; continue; }
            const v = s === 16 ? lens[i - 1] : 0;
            let r = s === 16 ? 3 + take(2) : s === 17 ? 3 + take(3) : 11 + take(7);
            while (r-- > 0 && i < nl + nd) { lens[i++] = v; }
          }
          lit = buildHuffman(lens.subarray(0, nl));
          dist = buildHuffman(lens.subarray(nl));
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
          if (s > 285) { throw new Error("bad length code"); }
          const len = LEN_BASE[s - 257] + take(LEN_BITS[s - 257]);
          const ds = symbol(dist);
          if (ds > 29) { throw new Error("bad distance code"); }
          const back = DIST_BASE[ds] + take(DIST_BITS[ds]);
          if (back > n) { throw new Error("distance before start"); }
          if (!room(len)) { status = "capped"; break; }
          for (let k = 0; k < len; k++, n++) { out[n] = out[n - back]; }
        }
      }
    } catch { status = past() ? "truncated" : "corrupt"; }
    return { data: out.subarray(0, n), end: Math.min(b.length, Math.max(0, pos - (bits >> 3))), status };
  };

  const unzlib = (src, cap = 4 * 1024 * 1024) => {
    const b = src instanceof Uint8Array ? src : new Uint8Array(0);
    if (b.length < 2 || (b[0] & 15) !== 8 || ((b[0] << 8) | b[1]) % 31 !== 0) {
      return { data: new Uint8Array(0), end: 0, status: "corrupt" };
    }
    const r = inflateRaw(b, 2, cap);
    if (r.status === "corrupt") {
      const raw = inflateRaw(b, 0, cap);
      if (raw.status === "ok") { return raw; }
    }
    return r;
  };

  const ungzip = (src, cap = 4 * 1024 * 1024) => {
    const b = src instanceof Uint8Array ? src : new Uint8Array(0);
    if (b.length < 18 || b[0] !== 0x1f || b[1] !== 0x8b || b[2] !== 8) {
      return { data: new Uint8Array(0), end: 0, status: "corrupt" };
    }
    const flags = b[3];
    let p = 10;
    if (flags & 4) { if (p + 2 > b.length) { return { data: new Uint8Array(0), end: p, status: "truncated" }; } p += 2 + (b[p] | (b[p + 1] << 8)); }
    if (flags & 8) { while (p < b.length && b[p] !== 0) { p++; } p++; }
    if (flags & 16) { while (p < b.length && b[p] !== 0) { p++; } p++; }
    if (flags & 2) { p += 2; }
    if (p >= b.length) { return { data: new Uint8Array(0), end: p, status: "truncated" }; }
    return inflateRaw(b, p, cap);
  };

  // ------------------------------------------------------------------ ZIP directory
  const u16le = (b, o) => (o >= 0 && o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
  const u32le = (b, o) => (o >= 0 && o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
  const u64le = (b, o) => (o >= 0 && o + 8 <= b.length ? u32le(b, o) + u32le(b, o + 4) * 4294967296 : 0);

  const decodeZipName = (bytes, utf8Flag) => {
    let s = "";
    if (utf8Flag) {
      try { s = new TextDecoder("utf-8", { fatal: false }).decode(bytes); }
      catch { s = EvilShared.latin1(bytes); }
    } else {
      // Without the UTF-8 flag the spec says CP437. Latin-1 keeps the bytes
      // legible for the ASCII names that matter and never throws.
      try { s = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
      catch { s = EvilShared.latin1(bytes); }
    }
    return s.replace(/\u0000/g, "\u2400").slice(0, 512);
  };

  const findEocd = (b) => {
    const min = Math.max(0, b.length - 65557);
    for (let i = b.length - 22; i >= min; i--) {
      if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) { return i; }
    }
    return -1;
  };

  const zipExtraFields = (b, start, len, entry) => {
    let p = start, end = Math.min(b.length, start + len);
    let guard = 0;
    while (p + 4 <= end && guard++ < 100) {
      const id = u16le(b, p), size = u16le(b, p + 2);
      const body = p + 4;
      if (body + size > end) { break; }
      if (id === 0x0001) {
        let q = body;
        if (entry.uncompressed === 0xffffffff && q + 8 <= body + size) { entry.uncompressed = u64le(b, q); q += 8; }
        if (entry.compressed === 0xffffffff && q + 8 <= body + size) { entry.compressed = u64le(b, q); q += 8; }
        if (entry.localOffset === 0xffffffff && q + 8 <= body + size) { entry.localOffset = u64le(b, q); q += 8; }
        entry.zip64 = true;
      } else if (id === 0x7075 && size > 5) {
        // Info-ZIP Unicode Path: version, crc32, then UTF-8 bytes.
        try {
          const u = new TextDecoder("utf-8", { fatal: false }).decode(b.subarray(body + 5, body + size));
          if (u) { entry.name = u.replace(/\u0000/g, "\u2400").slice(0, 512); }
        } catch { /* keep the original name */ }
      }
      p = body + size;
    }
  };

  const readZip = (bytes, opts = {}) => {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(0);
    const warnings = [];
    const entries = [];
    const maxEntries = Math.max(1, Math.min(num(opts.maxEntries, MAX_ZIP_ENTRIES), 10000));
    const eocd = findEocd(b);
    if (eocd < 0) {
      return { entries, warnings: ["No ZIP end-of-central-directory record was found."], comment: "", zip64: false, entriesTotal: 0 };
    }
    let total = u16le(b, eocd + 10);
    let cdSize = u32le(b, eocd + 12);
    let cdOffset = u32le(b, eocd + 16);
    let zip64 = false;
    if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      const loc = eocd - 20;
      if (loc >= 0 && u32le(b, loc) === 0x07064b50) {
        const z64 = u64le(b, loc + 8);
        if (z64 >= 0 && z64 + 56 <= b.length && u32le(b, z64) === 0x06064b50) {
          zip64 = true;
          total = u64le(b, z64 + 32);
          cdSize = u64le(b, z64 + 40);
          cdOffset = u64le(b, z64 + 48);
        } else {
          warnings.push("A ZIP64 locator was present but its end record was not valid.");
        }
      } else {
        warnings.push("A ZIP field was 0xffffffff without a valid ZIP64 locator.");
      }
    }
    if (cdOffset < 0 || cdOffset > b.length) {
      return { entries, warnings: warnings.concat(["The ZIP central directory offset is outside the file."]), comment: "", zip64, entriesTotal: total };
    }
    if (cdOffset + cdSize > b.length) {
      warnings.push("The ZIP central directory runs past the end of the file; it was clamped.");
      cdSize = b.length - cdOffset;
    }
    if (total > maxEntries) { warnings.push(`ZIP lists ${total} entries; only the first ${maxEntries} were read.`); }
    const count = Math.min(total, maxEntries);
    let p = cdOffset;
    const end = Math.min(b.length, cdOffset + cdSize);
    for (let i = 0; i < count; i++) {
      if (p + 46 > end || u32le(b, p) !== 0x02014b50) {
        warnings.push(`ZIP central directory ended early at entry ${i}.`);
        break;
      }
      const flags = u16le(b, p + 8);
      const method = u16le(b, p + 10);
      const crc = u32le(b, p + 16);
      const entry = {
        name: "", flags, method, crc,
        compressed: u32le(b, p + 20),
        uncompressed: u32le(b, p + 24),
        localOffset: u32le(b, p + 42),
        encrypted: !!(flags & 1 || flags & 0x40),
        isDir: false, zip64: false, dataOffset: -1, error: "",
      };
      const nameLen = u16le(b, p + 28), extraLen = u16le(b, p + 30), commentLen = u16le(b, p + 32);
      const nameBytes = b.subarray(p + 46, Math.min(end, p + 46 + nameLen));
      entry.name = decodeZipName(nameBytes, !!(flags & 0x800));
      zipExtraFields(b, p + 46 + nameLen, extraLen, entry);
      entry.isDir = /\/$/.test(entry.name) || (entry.uncompressed === 0 && /\\$/.test(entry.name));
      // The central directory is supposed to carry the sizes. Trust the local
      // header only for its name/extra lengths, which is how we find the data.
      if (entry.localOffset >= 0 && entry.localOffset + 30 <= b.length && u32le(b, entry.localOffset) === 0x04034b50) {
        const lname = u16le(b, entry.localOffset + 26);
        const lextra = u16le(b, entry.localOffset + 28);
        const off = entry.localOffset + 30 + lname + lextra;
        if (off <= b.length) { entry.dataOffset = off; }
        else { entry.error = "data offset is past the end"; }
      } else {
        entry.error = "local header is missing";
      }
      if (entry.dataOffset >= 0) {
        const avail = b.length - entry.dataOffset;
        if (entry.compressed > avail) { entry.compressed = Math.max(0, avail); entry.error = entry.error || "compressed data runs past the end"; }
        if (entry.uncompressed > LIMITS.zipTotal) { entry.error = entry.error || "entry is larger than the archive cap"; }
      }
      entries.push(entry);
      p += 46 + nameLen + extraLen + commentLen;
      if (p > end) { warnings.push("ZIP central directory entry lengths ran past the directory."); break; }
    }
    return { entries, warnings, comment: "", zip64, entriesTotal: total };
  };

  const readZipEntry = (bytes, entry, cap = LIMITS.attachment) => {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(0);
    const limit = Math.max(0, Math.min(num(cap, 0), LIMITS.zipTotal));
    if (!entry || entry.error) { return { data: new Uint8Array(0), status: entry && entry.error ? entry.error : "missing" }; }
    if (entry.encrypted) { return { data: new Uint8Array(0), status: "encrypted" }; }
    if (entry.isDir) { return { data: new Uint8Array(0), status: "dir" }; }
    if (entry.method !== 0 && entry.method !== 8) { return { data: new Uint8Array(0), status: `unsupported method ${entry.method}` }; }
    if (entry.uncompressed > 1024 * 1024 && entry.uncompressed / Math.max(1, entry.compressed) > LIMITS.zipRatio) {
      return { data: new Uint8Array(0), status: "ratio" };
    }
    if (entry.uncompressed > limit) { return { data: new Uint8Array(0), status: "capped" }; }
    if (entry.dataOffset < 0 || entry.dataOffset > b.length) { return { data: new Uint8Array(0), status: "no data" }; }
    const comp = b.subarray(entry.dataOffset, Math.min(b.length, entry.dataOffset + entry.compressed));
    if (entry.method === 0) {
      if (comp.length > limit) { return { data: comp.subarray(0, limit), status: "capped" }; }
      return { data: comp, status: "ok" };
    }
    const r = inflateRaw(comp, 0, limit);
    if (r.status !== "ok") { return { data: r.data, status: r.status }; }
    if (entry.uncompressed > 0 && r.data.length < entry.uncompressed && r.data.length + 16 < entry.uncompressed) {
      return { data: r.data, status: "short" };
    }
    return { data: r.data, status: "ok" };
  };

  // ==========================================================================
  // 4. Attachments: vCard, iCalendar, PDF, Office, nested ZIP, HTML
  // ==========================================================================
  const scanTextUrls = (text, c, out, header, offset) => {
    const hits = extractText(text, c, "plain");
    for (const hit of hits) { emitUrl(hit, c, out, { header: header || null, offset: offset || 0 }); }
    return hits;
  };

  const scanTextEmails = (text, c, out, header, offset, severity = "low") => {
    const s = str(text, MAX_TEXT);
    const seen = new Set();
    let m, guard = 0;
    EMAIL_RX.lastIndex = 0;
    while ((m = EMAIL_RX.exec(s)) && guard++ < 200) {
      const addr = m[0];
      if (seen.has(lower(addr)) || addr.length > 320) { continue; }
      seen.add(lower(addr));
      emit(c, out, {
        category: "pii.email", severity, rule: "ingest.pii.email", param: header || null, value: addr,
        valueMasked: EvilShared.maskEmail(addr), source: { header: header || null, offset },
        title: "Email address", detail: "An address found in the attachment text.", confidence: 0.8,
      });
    }
  };

  // Unfold RFC-style continuation lines while keeping an approximate offset
  // into the decoded text. The offset is for the report, not for rebuilding.
  const unfoldLines = (text) => {
    const s = str(text, MAX_TEXT);
    const raw = s.split(/\r\n|\r|\n/);
    const out = [];
    let offset = 0, current = null;
    for (const line of raw) {
      if (/^[ \t]/.test(line) && current) {
        current.text += line.slice(1);
      } else {
        if (current) { out.push(current); }
        current = { text: line, offset };
      }
      offset += line.length + 2;
    }
    if (current) { out.push(current); }
    return out;
  };

  const qpDecodeText = (value) => {
    const s = String(value || "").replace(/=\r?\n/g, "");
    const bytes = [];
    for (let i = 0; i < s.length && bytes.length < 65536; i++) {
      if (s[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) {
        bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        const code = s.charCodeAt(i);
        if (code < 128) { bytes.push(code); }
        else { for (const b of EvilShared.utf8(s[i])) { bytes.push(b); } }
      }
    }
    try { return EvilShared.decode(new Uint8Array(bytes), "utf-8"); }
    catch { return EvilShared.latin1(new Uint8Array(bytes)); }
  };

  const splitPropertyLine = (line) => {
    const s = String(line || "");
    let colon = -1, quote = false, esc = false;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (esc) { esc = false; continue; }
      if (ch === "\\") { esc = true; continue; }
      if (ch === '"') { quote = !quote; continue; }
      if (ch === ":" && !quote) { colon = i; break; }
    }
    if (colon <= 0) { return null; }
    const head = s.slice(0, colon), value = s.slice(colon + 1);
    const parts = splitTopLevel(head, ";");
    const name = lower(trim(parts.length ? parts.shift().text : ""));
    if (!name || !/^[a-z0-9-]+$/.test(name)) { return null; }
    const params = {};
    for (const p of parts) {
      const t = trim(p.text);
      if (!t) { continue; }
      const eq = t.indexOf("=");
      if (eq < 0) { params[lower(t)] = "true"; continue; }
      const k = lower(trim(t.slice(0, eq)));
      const v = unquote(t.slice(eq + 1));
      if (!(k in params)) { params[k] = v; }
    }
    return { name, params, value, raw: s };
  };

  const unescapeVcard = (value) => String(value || "")
    .replace(/\\n/gi, "\n").replace(/\\,/g, ",").replace(/\\;/g, ";").replace(/\\\\/g, "\\");

  const scanVcard = (text, c, out, filename) => {
    let body = str(text, MAX_TEXT);
    if (!body) { return; }
    const hadQp = /QUOTED-PRINTABLE/i.test(body);
    if (hadQp) { body = body.replace(/=\r?\n/g, ""); }
    const lines = unfoldLines(body);
    if (lines.length > 10000) { warn(c, "vCard scan stopped at 10000 lines."); }
    let props = 0, cards = 0;
    for (const line of lines.slice(0, 10000)) {
      if (overBudget(c)) { warn(c, "Time budget ran out during the vCard scan."); break; }
      const raw = trim(line.text);
      if (!raw) { continue; }
      if (/^BEGIN:VCARD$/i.test(raw)) { cards++; continue; }
      if (/^END:VCARD$/i.test(raw)) { continue; }
      const parsed = splitPropertyLine(raw);
      if (!parsed) { continue; }
      props++;
      const name = parsed.name;
      let value = parsed.value;
      const qp = /quoted-printable/i.test(parsed.params.encoding || "");
      if (qp) { value = qpDecodeText(value); }
      const decodedFrom = qp ? ["quoted-printable"] : [];
      const src = { header: null, offset: line.offset, encoding: qp ? "qp>utf-8" : "utf-8" };
      const meta = { header: null, offset: line.offset, encoding: qp ? "qp>utf-8" : "utf-8", decodedFrom };
      const multi = (prop) => prop === "email" || prop === "tel" || prop === "url" || prop === "impp" || prop === "x-socialprofile" || prop === "x-tweet" ? splitTopLevel(value, ",").map((x) => trim(x.text)).filter(Boolean) : [value];
      if (name === "email" || name === "x-email") {
        for (const addr of multi("email").slice(0, 20)) {
          emit(c, out, Object.assign({
            category: "pii.email", severity: "medium", rule: "ingest.vcard.email", param: name, value: addr,
            valueMasked: EvilShared.maskEmail(addr), title: "vCard email address",
            detail: "An address stored in a contact card attached to the archive.", confidence: 0.95,
          }, src, { decodedFrom }));
        }
      } else if (name === "tel" || name === "x-tel") {
        for (const tel of multi("tel").slice(0, 20)) {
          emit(c, out, Object.assign({
            category: "pii.phone", severity: "medium", rule: "ingest.vcard.tel", param: name, value: tel,
            valueMasked: EvilShared.mask(tel), title: "vCard phone number",
            detail: "A phone number in a contact attachment. It is PII and often a second factor.", confidence: 0.9,
          }, src, { decodedFrom }));
        }
      } else if (name === "url" || name === "x-url" || name === "source" || name === "x-source" || (["photo", "logo", "sound"].includes(name) && /uri/i.test(parsed.params.value || ""))) {
        for (const uri of multi("url").slice(0, 20)) {
          if (!uri) { continue; }
          const um = urlMeta(uri);
          emit(c, out, Object.assign({
            category: "vcard.url", severity: "medium", rule: "ingest.vcard.url", param: name, value: uri,
            scheme: um.scheme, host: um.host, path: um.path, title: "URL in a vCard",
            detail: "A link stored with the contact. It can carry a tracking or profile identifier.", confidence: 0.85,
          }, src, { decodedFrom }));
          const hit = normHit({ url: uri, raw: uri, start: 0, end: uri.length, how: "vcard" }, "plain");
          if (hit) { emitUrl(hit, c, out, meta); }
        }
      } else if (name === "fn" || name === "n" || name === "nickname" || name === "x-displayname") {
        emit(c, out, Object.assign({
          category: "pii.name", severity: "low", rule: "ingest.vcard.name", param: name, value: value,
          valueMasked: EvilShared.mask(value), title: "Contact name", detail: "A person's name in a vCard attachment.", confidence: 0.85,
        }, src, { decodedFrom }));
      } else if (name === "adr" || name === "label") {
        emit(c, out, Object.assign({
          category: "pii.address", severity: "low", rule: "ingest.vcard.address", param: name, value: value,
          valueMasked: EvilShared.mask(value), title: "Postal address in a vCard",
          detail: "A home or work address in a contact card.", confidence: 0.85,
        }, src, { decodedFrom }));
      } else if (name === "bday" || name === "anniversary" || name === "x-birthday") {
        emit(c, out, Object.assign({
          category: "pii.birthday", severity: "medium", rule: "ingest.vcard.birthday", param: name, value: value,
          valueMasked: EvilShared.mask(value), title: "Birthday in a vCard",
          detail: "A date of birth is a common knowledge-based verification answer.", confidence: 0.85,
        }, src, { decodedFrom }));
      } else if (name === "org" || name === "title" || name === "role" || name === "department") {
        emit(c, out, Object.assign({
          category: "pii.employment", severity: "low", rule: "ingest.vcard.employment", param: name, value: value,
          valueMasked: EvilShared.mask(value), title: "Employment detail in a vCard",
          detail: "An employer, title or department from a contact attachment.", confidence: 0.8,
        }, src, { decodedFrom }));
      } else if (name === "uid" || name === "rev" || name === "prodid") {
        if (name === "uid") {
          emit(c, out, Object.assign({
            category: "vcard.uid", severity: "info", rule: "ingest.vcard.uid", param: name, value: value,
            title: "vCard UID", detail: "A stable identifier for the contact across address books.", confidence: 0.75,
          }, src, { decodedFrom }));
        }
      } else if (name === "key") {
        emit(c, out, Object.assign({
          category: "vcard.key", severity: "medium", rule: "ingest.vcard.key", param: name, value: value,
          title: "Key material in a vCard", detail: "A public key or a key URL stored with the contact. Kept as a hash.", confidence: 0.8,
        }, src, { decodedFrom }));
        if (/^https?:\/\//i.test(trim(value))) {
          const hit = normHit({ url: trim(value), raw: value, start: 0, end: value.length, how: "vcard" });
          if (hit) { emitUrl(hit, c, out, meta); }
        }
      } else if (name === "note" || name === "comment" || name === "x-comment") {
        emit(c, out, Object.assign({
          category: "vcard.note", severity: "low", rule: "ingest.vcard.note", param: name, value: value,
          valueMasked: EvilShared.mask(value), title: "Free-text note in a vCard",
          detail: "Notes often carry context about a person that was not meant to be shared.", confidence: 0.75,
        }, src, { decodedFrom }));
        scanTextUrls(value.slice(0, 8192), c, out, name, line.offset);
        scanTextEmails(value.slice(0, 8192), c, out, name, line.offset);
      } else if (name === "impp" || name.startsWith("x-social") || name === "x-twitter" || name === "x-linkedin" || name === "x-facebook" || name === "x-mastodon") {
        emit(c, out, Object.assign({
          category: "social.profile", severity: "medium", rule: "ingest.vcard.social", param: name, value: value,
          valueMasked: value.indexOf("http") === 0 ? EvilShared.mask(value) : EvilShared.mask(value),
          title: "Social profile in a vCard", detail: "A handle or profile URL that identifies the contact elsewhere.", confidence: 0.85,
        }, src, { decodedFrom }));
        for (const uri of multi("impp").slice(0, 10)) {
          if (/^https?:\/\//i.test(uri)) {
            const hit = normHit({ url: uri, raw: uri, start: 0, end: uri.length, how: "vcard" });
            if (hit) { emitUrl(hit, c, out, meta); }
          } else if (uri.indexOf("@") > 0) {
            emit(c, out, Object.assign({
              category: "pii.email", severity: "low", rule: "ingest.vcard.impp", param: name, value: uri,
              valueMasked: EvilShared.maskEmail(uri), title: "IM address in a vCard", detail: "An instant-messaging address.", confidence: 0.8,
            }, src, { decodedFrom }));
          }
        }
      } else if (["photo", "logo", "sound"].includes(name)) {
        emit(c, out, Object.assign({
          category: "vcard.media", severity: "info", rule: "ingest.vcard.media", param: name, value: value,
          title: "Photo or sound in a vCard", detail: `A media value of ${value.length} characters. Not decoded; hash only.`, confidence: 0.7,
        }, src, { decodedFrom }));
      } else if (name.startsWith("x-")) {
        const secretName = /token|secret|key|password|passcode|pin|auth|session|api/i.test(name);
        emit(c, out, Object.assign({
          category: secretName ? "vcard.secret" : "vcard.xprop", severity: secretName ? "high" : "info",
          rule: secretName ? "ingest.vcard.xsecret" : "ingest.vcard.xprop", param: name, value: value,
          valueMasked: EvilShared.mask(value), title: secretName ? `Secret-like vCard property ${name}` : `Vendor vCard property ${name}`,
          detail: secretName ? "A custom property whose name suggests a secret or a capability." : "A custom property. Its meaning belongs to the card's vendor.",
          confidence: 0.75,
        }, src, { decodedFrom }));
        scanTextUrls(value.slice(0, 8192), c, out, name, line.offset);
        scanTextEmails(value.slice(0, 8192), c, out, name, line.offset);
      } else if (name === "impp" || name === "mailer" || name === "agent") {
        scanTextUrls(value.slice(0, 4096), c, out, name, line.offset);
      }
    }
    emit(c, out, {
      category: "vcard.summary", severity: "info", rule: "ingest.vcard.summary", param: null,
      value: `${cards} card${cards === 1 ? "" : "s"}, ${props} properties`,
      source: { header: null, offset: 0, encoding: hadQp ? "qp>utf-8" : "utf-8" },
      title: "vCard attachment",
      detail: `A contact card with ${props} properties${filename ? ` (${maskFileName(filename)})` : ""}.`,
      confidence: 0.9,
    });
  };

  const scanIcal = (text, c, out, filename) => {
    const body = str(text, MAX_TEXT);
    if (!body) { return; }
    const lines = unfoldLines(body);
    if (lines.length > 10000) { warn(c, "iCalendar scan stopped at 10000 lines."); }
    const stack = [];
    let events = 0, attendees = 0, urls = 0;
    for (const line of lines.slice(0, 10000)) {
      if (overBudget(c)) { warn(c, "Time budget ran out during the iCalendar scan."); break; }
      const raw = trim(line.text);
      if (!raw) { continue; }
      const upper = raw.toUpperCase();
      if (upper.startsWith("BEGIN:")) { stack.push(upper.slice(6)); if (upper === "BEGIN:VEVENT") { events++; } continue; }
      if (upper.startsWith("END:")) { stack.pop(); continue; }
      const parsed = splitPropertyLine(raw);
      if (!parsed) { continue; }
      const name = parsed.name, value = parsed.value, params = parsed.params;
      const src = { header: null, offset: line.offset, encoding: "utf-8" };
      const inEvent = stack.some((x) => x === "VEVENT" || x === "VTODO" || x === "VJOURNAL" || x === "VFREEBUSY");
      if (name === "method") {
        emit(c, out, Object.assign({
          category: "ics.method", severity: "info", rule: "ingest.ics.method", param: name, value: value,
          title: `iCalendar method ${value}`, detail: "REQUEST invites, CANCEL withdraws and PUBLISH shares. The method explains why the attachment was sent.",
          confidence: 0.8,
        }, src));
        continue;
      }
      if (name === "url" || name === "x-url" || name === "conference" || name === "attach" || name === "image") {
        const uri = trim(value);
        if (!/^(?:https?:|mailto:)/i.test(uri) && name !== "url") { continue; }
        const um = urlMeta(uri);
        const meeting = name === "conference" || /meeting|teams|zoom|meet|webex/i.test(uri);
        emit(c, out, Object.assign({
          category: meeting ? "ics.meeting" : "ics.url", severity: meeting ? "high" : "medium",
          rule: meeting ? "ingest.ics.meeting" : "ingest.ics.url", param: name, value: uri,
          scheme: um.scheme, host: um.host, path: um.path,
          title: meeting ? "Meeting join link" : "URL in an iCalendar file",
          detail: meeting ? "A link that joins the meeting; it often carries a passcode or a personal room ID." : "A link in the calendar attachment.",
          confidence: 0.9,
        }, src));
        const hit = normHit({ url: uri, raw: uri, start: 0, end: uri.length, how: "plain" });
        if (hit) { emitUrl(hit, c, out, { header: null, offset: line.offset }); urls++; }
        continue;
      }
      if (name === "attendee" || name === "organizer") {
        const isOrg = name === "organizer";
        const emailParam = str(params.email || "", 320).replace(/^mailto:/i, "");
        const valueAddr = trim(value).replace(/^mailto:/i, "");
        const addr = isEmail(emailParam) ? emailParam : isEmail(valueAddr) ? valueAddr : "";
        const cn = str(params.cn || "", 200);
        if (addr) {
          emit(c, out, Object.assign({
            category: isOrg ? "ics.organizer" : "ics.attendee", severity: "medium",
            rule: isOrg ? "ingest.ics.organizer" : "ingest.ics.attendee", param: name, value: addr,
            valueMasked: EvilShared.maskEmail(addr), title: isOrg ? "Meeting organizer" : "Meeting attendee",
            detail: isOrg ? "The mailbox that organised the meeting." : "A mailbox invited to the meeting. The attendee list is PII.",
            confidence: 0.95,
          }, src));
          if (!isOrg) { attendees++; }
        }
        if (cn) {
          emit(c, out, Object.assign({
            category: "pii.name", severity: "low", rule: "ingest.ics.name", param: `${name};CN`, value: cn,
            valueMasked: EvilShared.mask(cn), title: isOrg ? "Organizer name" : "Attendee name",
            detail: "A display name in a calendar parameter.", confidence: 0.8,
          }, src));
        }
        const role = params.role || "", partstat = params.partstat || "", rsvp = params.rsvp || "";
        if (role || partstat || rsvp) {
          const flags = [role && `role=${role}`, partstat && `partstat=${partstat}`, rsvp && `rsvp=${rsvp}`].filter(Boolean).join("; ");
          emit(c, out, Object.assign({
            category: "ics.attendeeFlags", severity: "info", rule: "ingest.ics.flags", param: name, value: flags,
            valueMasked: visible(flags, 160), title: "Attendee participation flags",
            detail: "Whether the attendee accepted, declined or was required.", confidence: 0.75,
          }, src));
        }
        if (params.dir && /^https?:/i.test(params.dir)) {
          const hit = normHit({ url: params.dir, raw: params.dir, start: 0, end: params.dir.length, how: "plain" });
          if (hit) { emitUrl(hit, c, out, { header: null, offset: line.offset }); }
        }
        continue;
      }
      if (name === "description" || name === "summary" || name === "location" || name === "comment") {
        const sev = name === "description" ? "low" : "low";
        emit(c, out, Object.assign({
          category: `ics.${name}`, severity: sev, rule: `ingest.ics.${name}`, param: name, value: value,
          valueMasked: EvilShared.mask(value), title: `Calendar ${name}`,
          detail: name === "summary" ? "The meeting title can name a project, a client or a person." : name === "location" ? "A physical or virtual location." : "Free text from the calendar entry.",
          confidence: 0.8,
        }, src));
        scanTextUrls(value.slice(0, 8192), c, out, name, line.offset);
        scanTextEmails(value.slice(0, 8192), c, out, name, line.offset);
        continue;
      }
      if (name === "uid") {
        emit(c, out, Object.assign({
          category: "ics.uid", severity: "info", rule: "ingest.ics.uid", param: name, value: value,
          title: "iCalendar UID", detail: "A stable identifier for the event across calendars.", confidence: 0.75,
        }, src));
        continue;
      }
      if (name === "dtstart" || name === "dtend" || name === "due" || name === "duration") {
        if (inEvent && (name === "dtstart" || name === "dtend")) {
          emit(c, out, Object.assign({
            category: "ics.time", severity: "low", rule: "ingest.ics.time", param: name, value: value,
            valueMasked: visible(value, 80), title: `Meeting ${name}`,
            detail: "When the meeting is scheduled. It shows when the organiser is busy.", confidence: 0.7,
          }, src));
        }
        continue;
      }
      if (name === "rrule") {
        emit(c, out, Object.assign({
          category: "ics.rrule", severity: "low", rule: "ingest.ics.rrule", param: name, value: value,
          valueMasked: visible(value, 160), title: "Recurrence rule",
          detail: "How often the event repeats.", confidence: 0.65,
        }, src));
        continue;
      }
      if (name === "status" || name === "transp" || name === "class" || name === "sequence" || name === "priority") {
        if (name === "status") {
          emit(c, out, Object.assign({
            category: "ics.status", severity: "info", rule: "ingest.ics.status", param: name, value: value,
            title: `Event status ${value}`, detail: "Confirmed, tentative or cancelled.", confidence: 0.7,
          }, src));
        }
        continue;
      }
      if (name.startsWith("x-")) {
        const meeting = /google-conference|skypeteams|teamsmeeting|zoom|webex|meetingurl|online-meeting/i.test(name) && /^https?:\/\//i.test(trim(value));
        const secret = /token|secret|key|password|passcode|pin|auth|session|api/i.test(name);
        emit(c, out, Object.assign({
          category: meeting ? "ics.meeting" : secret ? "ics.secret" : "ics.xprop",
          severity: meeting ? "high" : secret ? "high" : "info",
          rule: meeting ? "ingest.ics.meeting" : secret ? "ingest.ics.xsecret" : "ingest.ics.xprop",
          param: name, value: value, valueMasked: meeting ? EvilShared.mask(value) : EvilShared.mask(value),
          scheme: urlMeta(value).scheme, host: urlMeta(value).host,
          title: meeting ? `Meeting link in ${name}` : secret ? `Secret-like property ${name}` : `Vendor calendar property ${name}`,
          detail: meeting ? "A vendor-specific join link for the meeting." : secret ? "A custom property whose name suggests a passcode or token." : "A custom iCalendar property.",
          confidence: 0.8,
        }, src));
        scanTextUrls(value.slice(0, 8192), c, out, name, line.offset);
        scanTextEmails(value.slice(0, 8192), c, out, name, line.offset);
        if (meeting) {
          const hit = normHit({ url: trim(value), raw: value, start: 0, end: value.length, how: "plain" });
          if (hit) { emitUrl(hit, c, out, { header: null, offset: line.offset }); urls++; }
        }
      }
    }
    emit(c, out, {
      category: "ics.summary", severity: "info", rule: "ingest.ics.summary", param: null,
      value: `${events} event${events === 1 ? "" : "s"}, ${attendees} attendee${attendees === 1 ? "" : "s"}, ${urls} link${urls === 1 ? "" : "s"}`,
      source: { header: null, offset: 0, encoding: "utf-8" },
      title: "iCalendar attachment",
      detail: `A calendar file${filename ? ` (${maskFileName(filename)})` : ""} with ${events} event${events === 1 ? "" : "s"}.`,
      confidence: 0.9,
    });
  };

  // ------------------------------------------------------------------ PDF
  // A PDF is scanned as bytes. We never render it and never run its JS. The
  // patterns below look for link annotations, launch/submit actions, embedded
  // files, JavaScript strings and XMP metadata, including inside Flate streams.
  const findBytesAll = (bytes, needle, max = 200) => {
    const pat = typeof needle === "string" ? B(needle) : needle;
    const out = [];
    if (!pat.length) { return out; }
    let from = 0;
    while (out.length < max) {
      const i = EvilShared.indexOfBytes(bytes, pat, from);
      if (i < 0) { break; }
      out.push(i);
      from = i + 1;
    }
    return out;
  };

  const pdfSkipWs = (b, p, end) => {
    while (p < end) {
      const ch = b[p];
      if (ch === 0 || ch === 9 || ch === 10 || ch === 12 || ch === 13 || ch === 32) { p++; continue; }
      if (ch === 37) { while (p < end && b[p] !== 10 && b[p] !== 13) { p++; } continue; }
      break;
    }
    return p;
  };

  const pdfReadString = (b, pos, end) => {
    const p = pdfSkipWs(b, pos, end);
    if (p >= end) { return null; }
    if (b[p] === 40) {
      let depth = 1, i = p + 1;
      const out = [];
      while (i < end && depth > 0 && out.length < 16384) {
        const ch = b[i++];
        if (ch === 92) {
          if (i >= end) { break; }
          const e = b[i++];
          if (e === 110) { out.push(10); }
          else if (e === 114) { out.push(13); }
          else if (e === 116) { out.push(9); }
          else if (e === 98) { out.push(8); }
          else if (e === 102) { out.push(12); }
          else if (e === 40 || e === 41 || e === 92) { out.push(e); }
          else if (e === 13) { if (i < end && b[i] === 10) { i++; } }
          else if (e === 10) { /* line continuation */ }
          else if (e >= 48 && e <= 55) {
            let oct = e - 48;
            for (let k = 0; k < 2 && i < end && b[i] >= 48 && b[i] <= 55; k++) { oct = oct * 8 + (b[i++] - 48); }
            out.push(oct & 255);
          } else { out.push(e); }
          continue;
        }
        if (ch === 40) { depth++; if (out.length < 16384) { out.push(ch); } continue; }
        if (ch === 41) { depth--; if (depth > 0) { out.push(ch); } continue; }
        out.push(ch);
      }
      if (depth !== 0) { return null; }
      let text = "";
      try { text = EvilShared.decode(new Uint8Array(out), "utf-8"); }
      catch { text = EvilShared.latin1(new Uint8Array(out)); }
      text = text.replace(/\u0000/g, "");
      return { text, start: p, end: i, hex: false };
    }
    if (b[p] === 60 && !(p + 1 < end && b[p + 1] === 60)) {
      let i = p + 1;
      let hex = "";
      while (i < end && b[i] !== 62 && hex.length < 32768) {
        const ch = b[i++];
        if ((ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 70) || (ch >= 97 && ch <= 102)) { hex += String.fromCharCode(ch); }
      }
      if (i >= end) { return null; }
      if (hex.length % 2) { hex += "0"; }
      const bytes = new Uint8Array(hex.length / 2);
      for (let k = 0; k < bytes.length; k++) { bytes[k] = parseInt(hex.slice(k * 2, k * 2 + 2), 16); }
      let text = "";
      if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) { text = EvilShared.decode(bytes, "utf-16be"); }
      else {
        try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
        catch { text = EvilShared.latin1(bytes); }
      }
      return { text, start: p, end: i + 1, hex: true };
    }
    return null;
  };

  const pdfNextString = (b, pos, end, window = 512) => {
    return pdfReadString(b, pos, Math.min(end, pos + window));
  };

  const pdfCodeAt = (b, pos, end) => {
    const direct = pdfReadString(b, pos, Math.min(end, pos + 4096));
    if (direct && direct.text) { return { text: direct.text, offset: direct.start, kind: "string" }; }
    // Some actions put the code in a following stream object.
    const p = pdfSkipWs(b, pos, Math.min(end, pos + 512));
    const streamAt = EvilShared.indexOfBytes(b, B("stream"), p);
    if (streamAt >= 0 && streamAt - p < 256) {
      let start = streamAt + 6;
      if (b[start] === 13 && b[start + 1] === 10) { start += 2; }
      else if (b[start] === 10) { start += 1; }
      const endAt = EvilShared.indexOfBytes(b, B("endstream"), start);
      if (endAt > start) {
        const slice = b.subarray(start, Math.min(endAt, start + 65536));
        return { text: EvilShared.latin1(slice), offset: start, kind: "stream" };
      }
    }
    return null;
  };

  const PDF_JS_APIS = ["app.launchURL", "this.submitForm", "this.getURL", "app.alert", "util.printf", "util.printd", "unescape", "atob", "eval", "exportDataObject", "Collab.collectEmailInfo", "RSS.addFeed", "getField", "submitForm", "launchURL", "Net.HTTP.request", "Soap.connect", "this.importDataObject"];

  const scanXmpFields = (xmp, c, out, offset) => {
    const text = str(xmp, 524288);
    if (!text) { return; }
    emit(c, out, {
      category: "pdf.xmp", severity: "info", rule: "ingest.pdf.xmp", param: "Metadata",
      value: `${text.length} characters`, source: { header: null, offset },
      title: "XMP metadata packet", detail: "RDF metadata embedded in the PDF. It often names the author, the tool and the source document.",
      confidence: 0.85,
    });
    const fields = ["dc:creator", "dc:title", "dc:description", "dc:subject", "xmp:CreatorTool", "pdf:Producer", "xmpMM:DocumentID", "xmpMM:InstanceID", "xmpMM:DerivedFrom", "photoshop:Credit", "photoshop:AuthorsPosition", "photoshop:Source", "Iptc4xmpCore:Location", "cp:Category", "xmpRights:WebStatement", "pdf:Keywords"];
    let found = 0;
    for (const tag of fields) {
      const safe = EvilShared.escapeRegExp(tag);
      const rx = new RegExp(`<${safe}(?:\\s[^>]{0,200})?>([\\s\\S]{0,8192}?)<\\/${safe}>`, "i");
      const m = rx.exec(text);
      if (!m) { continue; }
      const rawVal = m[1];
      const lis = [];
      const liRx = /<rdf:li[^>]{0,200}>([\s\S]{0,2048}?)<\/rdf:li>/gi;
      let lm, guard = 0;
      while ((lm = liRx.exec(rawVal)) && guard++ < 20) { lis.push(decodeEntities(lm[1].replace(/<[^>]{0,200}>/g, " "))); }
      const value = trim((lis.length ? lis.join("; ") : decodeEntities(rawVal.replace(/<[^>]{0,200}>/g, " "))).replace(/\s+/g, " "));
      if (!value) { continue; }
      found++;
      const bits = valueBits(value);
      if (tag === "dc:creator") {
        emit(c, out, {
          category: "pii.author", severity: "medium", rule: "ingest.pdf.xmp.creator", param: tag, value: value,
          valueMasked: EvilShared.mask(value), source: { header: null, offset },
          title: "PDF author in XMP", detail: "The creator recorded in XMP. It is PII and often survives redaction of the visible page.",
          confidence: 0.9,
        });
      } else if (tag === "xmpRights:WebStatement" || /^https?:\/\//i.test(value)) {
        const um = urlMeta(value);
        emit(c, out, {
          category: "pdf.url", severity: "medium", rule: "ingest.pdf.xmp.url", param: tag, value: value,
          scheme: um.scheme, host: um.host, path: um.path, source: { header: null, offset },
          title: `URL in XMP ${tag}`, detail: "A link recorded in the metadata packet.", confidence: 0.85,
        });
        const hit = normHit({ url: value, raw: value, start: 0, end: value.length, how: "pdf" });
        if (hit) { emitUrl(hit, c, out, { header: null, offset }); }
      } else if (tag === "xmpMM:DocumentID" || tag === "xmpMM:InstanceID" || tag === "xmpMM:DerivedFrom") {
        emit(c, out, {
          category: "pdf.documentId", severity: "low", rule: "ingest.pdf.xmp.id", param: tag, value: value,
          valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
          source: { header: null, offset }, title: `XMP identifier ${tag}`,
          detail: "A document identifier. It links copies of the same source file.", confidence: 0.8,
        });
      } else {
        emit(c, out, {
          category: "pdf.xmpField", severity: /title|description|subject|keywords/i.test(tag) ? "low" : "info",
          rule: "ingest.pdf.xmp.field", param: tag, value: value,
          valueMasked: EvilShared.mask(value), source: { header: null, offset },
          title: `XMP ${tag}`, detail: "A field from the PDF metadata packet.", confidence: 0.8,
        });
      }
      scanTextUrls(value.slice(0, 4096), c, out, tag, offset);
      scanTextEmails(value.slice(0, 4096), c, out, tag, offset);
      if (found >= 40) { break; }
    }
  };

  const pdfScanBuffer = (data, c, out, state) => {
    const b = data;
    const end = b.length;
    const base = state.baseOffset;
    const abs = (p) => base + p;
    if (state.depth === 0) {
      const head = EvilShared.latin1(b.subarray(0, 8));
      if (head.indexOf("%PDF-") < 0) { warn(c, "PDF attachment does not start with %PDF-."); }
    }
    // /URI and link annotations
    for (const pos of findBytesAll(b, "/URI", 300)) {
      if (state.count++ > MAX_PDF_HITS) { warn(c, "PDF pattern cap reached."); break; }
      const s = pdfNextString(b, pos + 4, end, 1024);
      if (!s || !s.text) { warn(c, "A /URI entry had no readable string."); continue; }
      const uri = trim(s.text);
      if (!uri || state.seenUris.has(uri)) { continue; }
      state.seenUris.add(uri);
      if (uri.length > 8192) { continue; }
      const um = urlMeta(uri);
      const bits = valueBits(uri);
      emit(c, out, {
        category: "pdf.uri", severity: "high", rule: "ingest.pdf.uri", param: "/URI", value: uri,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        scheme: um.scheme, host: um.host, path: um.path, source: { header: null, offset: abs(pos) },
        title: "Link annotation in a PDF",
        detail: "A clickable target stored in the PDF. It can carry a token or a tracking ID that the reader's PDF app will open.",
        confidence: 0.92,
      });
      const hit = normHit({ url: uri, raw: uri, start: 0, end: uri.length, how: "pdf" });
      if (hit) { emitUrl(hit, c, out, { header: null, offset: abs(pos) }); }
    }
    // automatic actions
    const auto = [
      ["/OpenAction", "pdf.openAction", "high", "PDF OpenAction", "An action the reader runs as soon as the document opens."],
      ["/AA", "pdf.additionalActions", "medium", "PDF additional actions", "Actions triggered by page open, close or cursor events."],
      ["/Launch", "pdf.launch", "critical", "PDF Launch action", "A PDF action that asks the viewer to launch a local file or program."],
      ["/SubmitForm", "pdf.submitForm", "high", "PDF SubmitForm action", "A PDF action that sends form data to a URL."],
      ["/GoToR", "pdf.remoteGoTo", "medium", "PDF remote GoTo", "Jumps to a destination in another file."],
      ["/GoToE", "pdf.embeddedGoTo", "medium", "PDF embedded GoTo", "Jumps into an embedded file."],
      ["/EmbeddedFile", "pdf.embeddedFile", "high", "Embedded file in a PDF", "The PDF carries a file inside it. The file is not extracted here."],
      ["/Filespec", "pdf.fileSpec", "medium", "PDF file specification", "Names a file, often the payload of an embedded file or a launch."],
      ["/RichMedia", "pdf.richMedia", "medium", "Rich media annotation", "Flash or video embedded in the PDF."],
      ["/XFA", "pdf.xfa", "medium", "XFA form data", "A dynamic form stored with the PDF; it can contain scripts and data."],
      ["/AcroForm", "pdf.acroForm", "info", "AcroForm present", "The PDF has fillable fields, which may already contain values."],
      ["/Annots", "pdf.annots", "info", "PDF annotations", "The PDF has annotations; link annotations may point outside."],
      ["/Metadata", "pdf.metadata", "info", "PDF metadata stream", "The document carries an XMP metadata stream."],
    ];
    for (const [pat, rule, sev, title, detail] of auto) {
      const hits = findBytesAll(b, pat, 80);
      if (!hits.length) { continue; }
      const first = hits[0];
      let extra = "";
      if (pat === "/Launch" || pat === "/EmbeddedFile" || pat === "/Filespec" || pat === "/GoToR") {
        const n = pdfNextString(b, first + pat.length, end, 1024);
        if (n && n.text) { extra = trim(n.text).slice(0, 200); }
      }
      emit(c, out, {
        category: rule, severity: sev, rule: `ingest.${rule}`, param: pat, value: extra || pat,
        valueMasked: extra ? maskFileName(extra) : pat,
        source: { header: null, offset: abs(first) },
        title, detail: `${detail}${hits.length > 1 ? ` ${hits.length} occurrences.` : ""}`,
        confidence: 0.88,
      });
      state.count += hits.length;
    }
    // JavaScript actions
    const jsPos = findBytesAll(b, "/JavaScript", 60).concat(findBytesAll(b, "/JS", 120)).sort((x, y) => x - y);
    let jsSeen = 0;
    const jsKeys = new Set();
    for (const pos of jsPos) {
      if (state.count++ > MAX_PDF_HITS) { break; }
      // Skip a /JS that is really /JavaScript (handled above) by checking the following byte.
      if (b[pos + 3] === 97 || b[pos + 3] === 65) { continue; }
      const code = pdfCodeAt(b, pos + 3, end);
      if (!code || !code.text) { warn(c, "A /JavaScript action had no readable code."); continue; }
      const text = code.text;
      const key = EvilShared.hashSync(text);
      if (jsKeys.has(key)) { continue; }
      jsKeys.add(key);
      jsSeen++;
      const bits = valueBits(text);
      emit(c, out, {
        category: "pdf.javascript", severity: "high", rule: "ingest.pdf.javascript", param: "/JS", value: text,
        valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
        source: { header: null, offset: abs(code.offset) },
        title: "JavaScript in a PDF",
        detail: "The PDF carries JavaScript. It is never run here; scripts are a common way to exfiltrate form data or launch a link.",
        confidence: 0.92,
      });
      for (const api of PDF_JS_APIS) {
        if (text.indexOf(api) >= 0) {
          emit(c, out, {
            category: "pdf.javascriptApi", severity: "high", rule: "ingest.pdf.javascriptApi", param: api, value: api,
            source: { header: null, offset: abs(code.offset) },
            title: `PDF JavaScript calls ${api}`, detail: "A high-risk PDF scripting API.", confidence: 0.9,
          });
        }
      }
      scanTextUrls(text.slice(0, 65536), c, out, "/JS", abs(code.offset));
      if (jsSeen >= 100) { warn(c, "PDF JavaScript cap reached."); break; }
    }
    // XMP packets
    for (const startPat of ["<?xpacket", "<x:xmpmeta", "<rdf:RDF"]) {
      const hits = findBytesAll(b, startPat, 4);
      for (const pos of hits) {
        if (state.xmpSeen.has(abs(pos))) { continue; }
        state.xmpSeen.add(abs(pos));
        let close = -1;
        if (startPat === "<?xpacket") { close = EvilShared.indexOfBytes(b, B("<?xpacket end"), pos + 9); }
        else if (startPat === "<x:xmpmeta") { close = EvilShared.indexOfBytes(b, B("</x:xmpmeta>"), pos + 9); if (close >= 0) { close += 12; } }
        else { close = EvilShared.indexOfBytes(b, B("</rdf:RDF>"), pos + 8); if (close >= 0) { close += 10; } }
        if (close < 0) { close = Math.min(end, pos + 524288); }
        const packet = b.subarray(pos, Math.min(end, Math.max(pos + 1, close), pos + 524288));
        scanXmpFields(EvilShared.latin1(packet), c, out, abs(pos));
        break;
      }
    }
    // Flate-compressed object streams. One level only: a stream inside a
    // stream is not worth the CPU an attacker would like us to spend.
    if (state.depth === 0 && state.decodedBytes < 16 * 1024 * 1024) {
      const streamHits = findBytesAll(b, "stream", 200);
      let streams = 0;
      for (const pos of streamHits) {
        if (streams >= 100 || state.decodedBytes >= 16 * 1024 * 1024) { break; }
        // Skip "endstream" and matches in the middle of a word.
        if (pos >= 3 && b[pos - 1] === 'd' && b[pos - 2] === 'n' && b[pos - 3] === 'e') { continue; }
        const before = b.subarray(Math.max(0, pos - 1024), pos);
        const dict = EvilShared.latin1(before);
        if (!/\/FlateDecode|\/Fl\b/.test(dict)) { continue; }
        if (/\/Subtype\s*\/Image|\/Type\s*\/(?:XRef|ObjStm)?\s*\/Image/.test(dict)) { continue; }
        let start = pos + 6;
        if (b[start] === 13 && b[start + 1] === 10) { start += 2; }
        else if (b[start] === 10) { start += 1; }
        else if (b[start] === 13) { start += 1; }
        else { continue; }
        const endAt = EvilShared.indexOfBytes(b, B("endstream"), start);
        if (endAt <= start) { continue; }
        const comp = b.subarray(start, Math.min(endAt, start + 8 * 1024 * 1024));
        const r = unzlib(comp, Math.min(4 * 1024 * 1024, 16 * 1024 * 1024 - state.decodedBytes));
        streams++;
        if (r.status !== "ok" || !r.data.length) { continue; }
        state.decodedBytes += r.data.length;
        pdfScanBuffer(r.data, c, out, {
          depth: 1, baseOffset: abs(pos), streamIndex: streams,
          seenUris: state.seenUris, seenXmp: state.xmpSeen, count: state.count,
          xmpSeen: state.xmpSeen, decodedBytes: state.decodedBytes,
        });
      }
    }
  };

  const scanPdf = (bytes, c, out, filename) => {
    const all = bytesOf(bytes);
    const limit = Math.min(all.length, LIMITS.attachment);
    if (all.length > limit) { warn(c, `PDF is ${EvilShared.bytesLabel(all.length)}; only the first ${EvilShared.bytesLabel(limit)} were scanned.`); }
    const data = all.subarray(0, limit);
    if (!data.length) { warn(c, "PDF attachment was empty."); return; }
    const state = {
      depth: 0, baseOffset: 0, seenUris: new Set(), seenXmp: new Set(), xmpSeen: new Set(),
      count: 0, decodedBytes: 0,
    };
    pdfScanBuffer(data, c, out, state);
    emit(c, out, {
      category: "pdf.summary", severity: "info", rule: "ingest.pdf.summary", param: null,
      value: `${EvilShared.bytesLabel(data.length)}${filename ? ` (${maskFileName(filename)})` : ""}`,
      source: { header: null, offset: 0, encoding: "binary" },
      title: "PDF attachment scanned as bytes",
      detail: `Pattern matches: ${state.count}. Compressed bytes inspected: ${EvilShared.bytesLabel(state.decodedBytes)}. Nothing was rendered or executed.`,
      confidence: 0.9,
    });
  };

  // ------------------------------------------------------------------ Office Open XML
  // The .rels files are the interesting part of an Office file: they say what
  // the document points at, including external templates and OLE objects.
  const ZIP_TEXT_EXT = new Set([
    ".url", ".webloc", ".html", ".htm", ".xhtml", ".eml", ".txt", ".xml", ".rels", ".json", ".csv",
    ".md", ".ini", ".config", ".yaml", ".yml", ".log", ".ics", ".vcf", ".svg", ".css", ".js",
  ]);

  const readZipText = (bytes, entry, cap, c) => {
    const r = readZipEntry(bytes, entry, cap);
    if (r.status !== "ok" && r.status !== "capped") {
      if (r.status !== "short") { warn(c, `ZIP entry ${visible(entry.name, 80)} was skipped (${r.status}).`); }
    }
    if (!r.data.length) { return ""; }
    return EvilShared.decode(r.data, "utf-8");
  };

  const scanRelsText = (text, c, out, entryName, offset = 0) => {
    const body = str(text, 2 * 1024 * 1024);
    if (!body) { return; }
    const rx = /<Relationship\b[^>]{0,8192}>/gi;
    let m, guard = 0;
    const seen = new Set();
    while ((m = rx.exec(body)) && guard++ < 1000) {
      const attrs = parseTagAttrs(m[0]).attrs;
      const type = str(attrs.type || "", 512);
      const target = str(attrs.target || "", 4096);
      const mode = lower(attrs.targetmode || "");
      const typeSuffix = lower(type.split("/").pop() || "");
      const external = mode === "external" || /^https?:\/\//i.test(target) || /^\/\//.test(target);
      const aid = str(attrs.id || "", 80);
      const src = { header: null, offset: offset + m.index, encoding: "utf-8" };
      if (external && target) {
        const uri = target.startsWith("//") ? `https:${target}` : target;
        const um = urlMeta(uri);
        const sev = /attachedtemplate|oleobject|package|externallink/.test(typeSuffix) ? "high" : "medium";
        emit(c, out, Object.assign({
          category: "office.external", severity: sev, rule: "ingest.office.external", param: aid || typeSuffix || "Target",
          value: uri, scheme: um.scheme, host: um.host, path: um.path,
          title: `External relationship in ${entryName}`,
          detail: `The Office part points outside the document (${typeSuffix || "relationship"}). Opening the file can contact or load from that URL.`,
          confidence: 0.92,
        }, src));
        const hit = normHit({ url: uri, raw: uri, start: m.index, end: m.index + target.length, how: "plain" }, "xml");
        if (hit) { emitUrl(hit, c, out, { header: null, offset: offset + m.index }); }
        const key = `${typeSuffix}\u0001${uri}`;
        if (!seen.has(key)) {
          seen.add(key);
          if (typeSuffix === "attachedtemplate") {
            emit(c, out, Object.assign({
              category: "office.attachedTemplate", severity: "critical", rule: "ingest.office.attachedTemplate", param: aid || "attachedTemplate", value: uri,
              title: "Remote attached template", detail: "Word will fetch and run macros or content from a remote template when the document opens. This is a known remote-code-execution path.",
              confidence: 0.95,
            }, src));
          } else if (typeSuffix === "oleobject" || typeSuffix === "package") {
            emit(c, out, Object.assign({
              category: "office.oleObject", severity: "high", rule: "ingest.office.oleObject", param: aid || typeSuffix, value: uri,
              title: "External OLE object", detail: "The document links to an OLE object or package outside the file.", confidence: 0.9,
            }, src));
          } else if (typeSuffix === "externallink" || typeSuffix === "externallinkpath") {
            emit(c, out, Object.assign({
              category: "office.externalLink", severity: "medium", rule: "ingest.office.externalLink", param: aid || typeSuffix, value: uri,
              title: "External workbook link", detail: "A spreadsheet formula can pull data from another workbook.", confidence: 0.85,
            }, src));
          } else if (typeSuffix === "hyperlink") {
            emit(c, out, Object.assign({
              category: "office.hyperlink", severity: "medium", rule: "ingest.office.hyperlink", param: aid || "hyperlink", value: uri,
              title: "Hyperlink in an Office document", detail: "A saved link. It can carry a token or a tracking identifier.", confidence: 0.85,
            }, src));
          }
        }
      } else if (typeSuffix === "oleobject" || typeSuffix === "package") {
        emit(c, out, Object.assign({
          category: "office.oleObject", severity: "high", rule: "ingest.office.oleObject", param: aid || typeSuffix, value: target || "(embedded)",
          title: "Embedded OLE object", detail: "The document carries an OLE object or package. Its payload was not extracted.", confidence: 0.9,
        }, src));
      } else if (target && (/\.\.\//.test(target) || /^[A-Za-z]:[\\/]/.test(target) || target.startsWith("/"))) {
        emit(c, out, Object.assign({
          category: "office.targetTraversal", severity: "low", rule: "ingest.office.targetTraversal", param: aid || "Target", value: target,
          title: "Relationship target leaves the package", detail: "An internal target uses a path outside the document's folder.", confidence: 0.7,
        }, src));
      }
    }
  };

  const scanCoreXml = (text, c, out, entryName) => {
    const src = { header: null, offset: 0, encoding: "utf-8" };
    const creator = xmlTagValue(text, "creator");
    const lastBy = xmlTagValue(text, "lastModifiedBy");
    for (const [value, rule, title] of [[creator, "ingest.office.creator", "Document author"], [lastBy, "ingest.office.lastModifiedBy", "Last modified by"]]) {
      if (!value) { continue; }
      emit(c, out, Object.assign({
        category: "pii.author", severity: "medium", rule, param: rule.split(".").pop(), value,
        valueMasked: EvilShared.mask(value), title: `Office ${title}`,
        detail: "The name recorded in docProps/core.xml. It is PII and often differs from the visible author.",
        confidence: 0.92,
      }, src));
    }
    const fields = ["title", "subject", "keywords", "description", "category", "contentStatus", "identifier", "language", "version", "revision", "created", "modified", "lastPrinted"];
    for (const f of fields.slice(0, 12)) {
      const value = xmlTagValue(text, f);
      if (!value) { continue; }
      emit(c, out, Object.assign({
        category: "office.metadata", severity: /title|subject|description|keywords/i.test(f) ? "low" : "info",
        rule: "ingest.office.metadata", param: f, value, valueMasked: EvilShared.mask(value),
        title: `Core property ${f}`, detail: "A field from docProps/core.xml.", confidence: 0.8,
      }, src));
      scanTextUrls(value.slice(0, 4096), c, out, `core:${f}`, 0);
      scanTextEmails(value.slice(0, 4096), c, out, `core:${f}`, 0);
    }
  };

  const scanAppXml = (text, c, out, entryName) => {
    const src = { header: null, offset: 0, encoding: "utf-8" };
    for (const [tag, category, rule, sev, title] of [
      ["Company", "office.company", "ingest.office.company", "medium", "Company in app.xml"],
      ["Manager", "pii.author", "ingest.office.manager", "medium", "Manager in app.xml"],
    ]) {
      const value = xmlTagValue(text, tag);
      if (!value) { continue; }
      emit(c, out, Object.assign({
        category, severity: sev, rule, param: tag, value, valueMasked: EvilShared.mask(value),
        title, detail: "A field from docProps/app.xml; it names an organisation or a person.", confidence: 0.88,
      }, src));
    }
    const template = xmlTagValue(text, "Template");
    if (template) {
      const normalized = template.replace(/\\/g, "/");
      const isUrl = /^https?:\/\//i.test(template);
      const pathLeak = /^[A-Za-z]:\/|\/Users\/|\/home\//.test(normalized);
      emit(c, out, Object.assign({
        category: "office.template", severity: isUrl || pathLeak ? "high" : "medium", rule: "ingest.office.template", param: "Template", value: template,
        valueMasked: maskFileName(template), title: "Document template path",
        detail: isUrl ? "The template is a URL; Word may fetch it on open." : pathLeak ? "The template path contains a local user or drive name." : "The template the document was based on.",
        confidence: 0.9,
      }, src));
      if (isUrl) {
        const hit = normHit({ url: template, raw: template, start: 0, end: template.length, how: "plain" });
        if (hit) { emitUrl(hit, c, out, { header: null, offset: 0 }); }
      }
    }
    const app = xmlTagValue(text, "Application");
    const appVer = xmlTagValue(text, "AppVersion");
    if (app || appVer) {
      emit(c, out, Object.assign({
        category: "office.app", severity: "info", rule: "ingest.office.app", param: "Application", value: `${app || "?"}${appVer ? ` ${appVer}` : ""}`,
        valueMasked: visible(`${app || "?"} ${appVer || ""}`, 160), title: "Office application and version",
        detail: "Names the program that saved the file.", confidence: 0.85,
      }, src));
    }
    const stats = ["Pages", "Words", "Characters", "Lines", "Paragraphs", "TotalTime", "DocSecurity", "ScaleCrop", "LinksUpToDate", "SharedDoc", "HyperlinksChanged"];
    const found = [];
    for (const s of stats) {
      const v = xmlTagValue(text, s);
      if (v) { found.push(`${s}=${v}`); }
    }
    if (found.length) {
      emit(c, out, Object.assign({
        category: "office.stats", severity: "info", rule: "ingest.office.stats", param: "app.xml", value: found.join("; "),
        valueMasked: visible(found.join("; "), 200), title: "Document statistics",
        detail: "Counts and flags written by the Office application.", confidence: 0.75,
      }, src));
    }
  };

  const scanCustomXml = (text, c, out, entryName) => {
    const body = str(text, 512 * 1024);
    const rx = /<property\b([^>]{0,2048})>([\s\S]{0,8192}?)<\/property>/gi;
    let m, guard = 0;
    while ((m = rx.exec(body)) && guard++ < 100) {
      const attrs = parseTagAttrs(`<x ${m[1]}>`).attrs;
      const name = str(attrs.name || "", 120);
      const value = trim(decodeEntities(m[2].replace(/<[^>]{0,200}>/g, "")));
      if (!name || !value) { continue; }
      const secretName = /token|secret|key|password|passcode|pin|auth|session|api/i.test(name);
      emit(c, out, {
        category: secretName ? "office.secret" : "office.custom", severity: secretName ? "high" : "low",
        rule: secretName ? "ingest.office.customSecret" : "ingest.office.custom", param: name, value,
        valueMasked: EvilShared.mask(value), source: { header: null, offset: m.index, encoding: "utf-8" },
        title: secretName ? `Secret-like custom property ${name}` : `Custom Office property ${name}`,
        detail: "A custom document property. These are often left by an organisation's template.",
        confidence: 0.8,
      });
      scanTextUrls(value.slice(0, 4096), c, out, name, m.index);
      scanTextEmails(value.slice(0, 4096), c, out, name, m.index);
    }
  };

  const isOfficeZip = (entries) => {
    const names = new Set(entries.slice(0, 2000).map((e) => lower(e.name)));
    if (names.has("[content_types].xml")) { return true; }
    for (const n of names) {
      if (n.startsWith("word/") || n.startsWith("xl/") || n.startsWith("ppt/") || n === "_rels/.rels" || n === "docprops/core.xml" || n === "docprops/app.xml") { return true; }
    }
    return false;
  };

  const scanOfficeZip = (bytes, zip, c, out, filename) => {
    const src = { header: null, offset: 0, encoding: "zip>xml" };
    const body = bytesOf(bytes);
    let readBytes = 0;
    let rels = 0, macros = 0, embeddings = 0, activex = 0;
    const seenEntries = new Set();
    const entries = zip.entries.slice(0, MAX_ZIP_ENTRIES);
    for (const entry of entries) {
      if (overBudget(c)) { warn(c, "Time budget ran out during the Office scan."); break; }
      if (entry.isDir) { continue; }
      const lname = lower(entry.name);
      const ext = (lname.match(/(\.[a-z0-9]{1,12})$/) || [])[1] || "";
      if (seenEntries.has(lname)) { continue; }
      seenEntries.add(lname);
      if (/(^|\/)vbaproject\.bin$/.test(lname) || /vbadata\.xml$/.test(lname)) {
        macros++;
        emit(c, out, Object.assign({
          category: "office.macro", severity: "critical", rule: "ingest.office.macro", param: entry.name, value: entry.name,
          valueMasked: maskFileName(entry.name), title: "VBA macro project in an Office file",
          detail: "The document contains a Visual Basic for Applications project. It was not extracted or executed. Macros are a common malware carrier.",
          confidence: 0.98,
        }, src));
        continue;
      }
      if (/(^|\/)(embeddings|activex)\//.test(lname)) {
        if (/\/embeddings\//.test(lname)) {
          embeddings++;
          emit(c, out, Object.assign({
            category: "office.embedded", severity: "high", rule: "ingest.office.embedded", param: entry.name, value: entry.name,
            valueMasked: maskFileName(entry.name), title: "Embedded object in an Office file",
            detail: "An embedded OLE object or package inside the document. Its payload was not extracted.",
            confidence: 0.92,
          }, src));
        } else {
          activex++;
          emit(c, out, Object.assign({
            category: "office.activeX", severity: "high", rule: "ingest.office.activeX", param: entry.name, value: entry.name,
            valueMasked: maskFileName(entry.name), title: "ActiveX control in an Office file",
            detail: "The document carries an ActiveX control, which can run code when the file is opened on Windows.",
            confidence: 0.95,
          }, src));
        }
        continue;
      }
      if (/^xl\/externallinks\//.test(lname)) {
        emit(c, out, Object.assign({
          category: "office.externalLink", severity: "medium", rule: "ingest.office.externalLink", param: entry.name, value: entry.name,
          valueMasked: maskFileName(entry.name), title: "External workbook link part",
          detail: "The workbook remembers another file it pulled data from.", confidence: 0.85,
        }, src));
        continue;
      }
      if (/^customxml\//.test(lname)) {
        if (/\.xml$/.test(lname)) {
          const txt = readZipText(body, entry, 128 * 1024, c);
          scanTextUrls(txt.slice(0, 32768), c, out, entry.name, 0);
        }
        continue;
      }
      if (ext === ".rels") {
        if (rels++ >= 150) { warn(c, "Office scan stopped after 150 relationship parts."); break; }
        const txt = readZipText(body, entry, 512 * 1024, c);
        readBytes += txt.length;
        scanRelsText(txt, c, out, entry.name, 0);
        continue;
      }
      if (lname === "docprops/core.xml") {
        const txt = readZipText(body, entry, 512 * 1024, c);
        readBytes += txt.length;
        scanCoreXml(txt, c, out, entry.name);
        continue;
      }
      if (lname === "docprops/app.xml") {
        const txt = readZipText(body, entry, 512 * 1024, c);
        readBytes += txt.length;
        scanAppXml(txt, c, out, entry.name);
        continue;
      }
      if (lname === "docprops/custom.xml") {
        const txt = readZipText(body, entry, 256 * 1024, c);
        readBytes += txt.length;
        scanCustomXml(txt, c, out, entry.name);
        continue;
      }
      if (lname === "word/settings.xml") {
        const txt = readZipText(body, entry, 256 * 1024, c);
        if (/<w:trackRevisions\b/i.test(txt)) {
          emit(c, out, Object.assign({
            category: "office.trackChanges", severity: "low", rule: "ingest.office.trackChanges", param: entry.name, value: "trackRevisions",
            title: "Track changes was on", detail: "Deleted text may still be recoverable from the document.", confidence: 0.75,
          }, src));
        }
        if (/<w:documentProtection\b/i.test(txt)) {
          emit(c, out, Object.assign({
            category: "office.protection", severity: "info", rule: "ingest.office.protection", param: entry.name, value: "documentProtection",
            title: "Document protection record", detail: "The document carries a protection setting; the hash may be crackable.", confidence: 0.7,
          }, src));
        }
        continue;
      }
      if (/^xl\/connections\.xml$/.test(lname)) {
        const txt = readZipText(body, entry, 512 * 1024, c);
        readBytes += txt.length;
        emit(c, out, Object.assign({
          category: "office.connection", severity: "medium", rule: "ingest.office.connection", param: entry.name, value: entry.name,
          title: "Workbook data connections", detail: "The workbook remembers external data sources; opening it may refresh them.", confidence: 0.85,
        }, src));
        scanTextUrls(txt.slice(0, 65536), c, out, entry.name, 0);
        continue;
      }
      if (/(^|\/)(sharedstrings|comments|footnotes|endnotes|document|workbook)\.xml$/.test(lname) || /^ppt\/slides\/slide\d+\.xml$/.test(lname)) {
        if (readBytes > 8 * 1024 * 1024) { continue; }
        const txt = readZipText(body, entry, 1024 * 1024, c);
        readBytes += txt.length;
        const urls = scanTextUrls(txt.slice(0, 262144), c, out, entry.name, 0);
        if (urls.length) {
          emit(c, out, Object.assign({
            category: "office.contentUrl", severity: "medium", rule: "ingest.office.contentUrl", param: entry.name,
            value: `${urls.length} URL${urls.length === 1 ? "" : "s"}`, source: { header: null, offset: 0, encoding: "zip>xml" },
            title: "URLs in Office document text", detail: "Links stored in the document body or shared strings.", confidence: 0.75,
          }, src));
        }
        continue;
      }
    }
    emit(c, out, {
      category: "office.summary", severity: "info", rule: "ingest.office.summary", param: null,
      value: `${entries.length} part${entries.length === 1 ? "" : "s"}${filename ? ` (${maskFileName(filename)})` : ""}`,
      source: { header: null, offset: 0, encoding: "zip>xml" },
      title: "Office document scanned in memory",
      detail: `Relationship parts: ${rels}. Macro parts: ${macros}. Embedded objects: ${embeddings}. ActiveX parts: ${activex}. Unpacked bytes inspected: ${EvilShared.bytesLabel(readBytes)}.`,
      confidence: 0.9,
    });
  };

  // ------------------------------------------------------------------ shortcuts and nested ZIP
  const ZIP_RISKY_EXT = /\.(?:exe|scr|com|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|dll|sys|lnk|reg|jar|iso|img|vhd|vhdx|docm|xlsm|pptm|dotm|xlam|ppam|url|webloc|scf|inf)$/i;

  const headerValueOf = (headers, name) => {
    const want = lower(name);
    for (const h of arr(headers)) {
      if (lower(get(h, "name", "")) === want) { return str(get(h, "value", ""), LIMITS.headerValue); }
    }
    return "";
  };

  const shortcutTarget = (text) => {
    const s = str(text, 65536);
    const m1 = /^\s*URL\s*=\s*([^\r\n]{1,8192})/im.exec(s);
    if (m1) { return trim(m1[1]); }
    const m2 = /<key>\s*URL\s*<\/key>\s*<string>\s*([^<]{1,8192})\s*<\/string>/i.exec(s);
    if (m2) { return decodeEntities(trim(m2[1])); }
    const m3 = /^\s*(https?:\/\/[^\s<>"']{1,8192})/im.exec(s);
    return m3 ? trim(m3[1]) : "";
  };

  const scanShortcutText = (text, c, out, label) => {
    const target = shortcutTarget(text);
    if (!target) {
      warn(c, `A shortcut entry${label ? ` (${oneLine(label, 60)})` : ""} had no URL target.`);
      return;
    }
    const meta = urlMeta(target);
    const bits = valueBits(target);
    emit(c, out, {
      category: "zip.shortcut", severity: /\.(?:exe|scr|bat|cmd|ps1|vbs|lnk|jar)$/i.test(meta.path) ? "critical" : "high",
      rule: "ingest.zip.shortcut", param: label || "URL", value: target,
      valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen,
      scheme: meta.scheme, host: meta.host, path: meta.path,
      source: { header: null, offset: 0, encoding: "utf-8" },
      title: "Internet shortcut inside the archive",
      detail: /\.(?:exe|scr|bat|cmd|ps1|vbs|lnk|jar)$/i.test(meta.path)
        ? "The shortcut points straight at an executable or script. Opening the shortcut downloads and runs it."
        : "A .url or .webloc file stores a link that is opened outside the archive. It often carries a token or a tracking identifier.",
      confidence: 0.92,
    });
    const hit = normHit({ url: target, raw: target, start: 0, end: target.length, how: "nested" }, "nested");
    if (hit) { emitUrl(hit, c, out, { header: null, offset: 0 }); }
    scanTextUrls(str(text, 32768), c, out, label || "shortcut", 0);
    scanTextEmails(str(text, 32768), c, out, label || "shortcut", 0);
  };

  const scanEmbeddedEml = (text, c, out, label) => {
    const body = str(text, MAX_TEXT);
    if (!body) { return; }
    const cut = /\r?\n\r?\n|\r\r/.exec(body);
    const headText = cut ? body.slice(0, cut.index) : body.slice(0, 65536);
    const rest = cut ? body.slice(cut.index + cut[0].length) : "";
    const pseudo = {
      id: `${c.partId}/${oneLine(label || "eml", 80)}`,
      depth: c.mimeDepth,
      headers: headerRecords(headText),
    };
    const got = scanHeaders(pseudo, c);
    absorb(out, got);
    if (rest) {
      scanTextUrls(rest.slice(0, MAX_TEXT), c, out, label || "eml", 0);
      scanTextEmails(rest.slice(0, 512 * 1024), c, out, label || "eml", 0);
      // A nested message that carries its own HTML body is common in forwarded
      // mail. The URL scan above already reads it; nothing is rendered.
    }
  };

  const scanZipEntryText = (txt, c, out, entryName) => {
    const name = str(entryName, 512);
    const ext = lower((name.match(/(\.[a-z0-9]{1,12})$/) || [])[1] || "");
    if (ext === ".rels") { scanRelsText(txt, c, out, name, 0); return; }
    if (ext === ".url" || ext === ".webloc") { scanShortcutText(txt, c, out, name); return; }
    if (ext === ".html" || ext === ".htm" || ext === ".xhtml" || ext === ".shtml") {
      const hits = extractHtml(txt, c);
      for (const hit of hits) { emitUrl(hit, c, out, { header: null, offset: hit.start }); }
      scanHtmlStructure(txt, c, out, name);
      scanTextEmails(txt.slice(0, 512 * 1024), c, out, name, 0);
      return;
    }
    if (ext === ".eml") { scanEmbeddedEml(txt, c, out, name); return; }
    if (ext === ".vcf") { scanVcard(txt, c, out, name); return; }
    if (ext === ".ics") { scanIcal(txt, c, out, name); return; }
    if (ext === ".svg") {
      const hits = extractHtml(txt, c);
      for (const hit of hits) { emitUrl(hit, c, out, { header: null, offset: hit.start }); }
      if (/<script\b/i.test(txt) || /\son[a-z]+\s*=/i.test(txt)) {
        emit(c, out, {
          category: "zip.svgScript", severity: "medium", rule: "ingest.zip.svgScript", param: name, value: name,
          valueMasked: maskFileName(name), source: { header: null, offset: 0, encoding: "utf-8" },
          title: "SVG inside the archive carries script",
          detail: "An SVG with script or event attributes can run when it is opened in a browser.",
          confidence: 0.85,
        });
      }
      return;
    }
    scanTextUrls(txt.slice(0, MAX_TEXT), c, out, name, 0);
    scanTextEmails(txt.slice(0, 512 * 1024), c, out, name, 0);
  };

  // Lists every entry and reads only the small set of text formats that can
  // carry links or more archives. Nothing is written to disk.
  const scanNestedZip = (bytes, zip, c, out, filename, depth, budget) => {
    const body = bytesOf(bytes);
    const total = zip.entries.length;
    const entries = zip.entries.slice(0, MAX_ZIP_SCAN);
    const pool = budget && typeof budget === "object" && Number.isFinite(budget.remaining)
      ? budget : { remaining: LIMITS.zipTotal };
    const startUnpacked = pool.remaining;
    let readBytes = 0, filesRead = 0, nested = 0, listed = 0;
    for (const w of arr(zip.warnings).slice(0, 10)) { warn(c, `ZIP: ${w}`); }
    if (total > entries.length) { warn(c, `ZIP lists ${total} entries; the first ${entries.length} were inspected.`); }
    for (const entry of entries) {
      if (overBudget(c)) { warn(c, "Time budget ran out during the ZIP scan."); break; }
      const name = str(entry.name, 512);
      const lname = lower(name);
      const ext = (lname.match(/(\.[a-z0-9]{1,12})$/) || [])[1] || "";
      listed++;
      emit(c, out, {
        category: entry.isDir ? "zip.directory" : "zip.entry",
        severity: entry.isDir ? "info" : ZIP_RISKY_EXT.test(lname) ? "high" : "info",
        rule: "ingest.zip.entry", param: name, value: name, valueMasked: maskFileName(name),
        source: { header: null, offset: 0, encoding: "zip" },
        title: entry.isDir ? "ZIP directory" : `ZIP entry ${name.length > 60 ? `${name.slice(0, 56)}...` : name}`,
        detail: entry.isDir
          ? "A folder in the archive."
          : `${entry.uncompressed || 0} bytes unpacked, ${entry.compressed || 0} packed${entry.encrypted ? ", encrypted" : ""}. Listed only; not extracted to disk.`,
        confidence: 0.9,
      });
      if (entry.encrypted) {
        emit(c, out, {
          category: "zip.encrypted", severity: "medium", rule: "ingest.zip.encrypted", param: name, value: name,
          valueMasked: maskFileName(name), source: { header: null, offset: 0, encoding: "zip" },
          title: "Encrypted ZIP entry",
          detail: "An encrypted entry hides its content from the scanner. A password-protected archive is also a common malware wrapper because mail gateways cannot read it.",
          confidence: 0.85,
        });
        continue;
      }
      if (/(?:^|[\/\\])\.\.(?:[\/\\]|$)/.test(name) || /^[A-Za-z]:[\\/]/.test(name) || name.startsWith("/") || name.startsWith("\\\\")) {
        emit(c, out, {
          category: "zip.traversal", severity: "high", rule: "ingest.zip.traversal", param: name, value: name,
          valueMasked: maskFileName(name), source: { header: null, offset: 0, encoding: "zip" },
          title: "ZIP entry name escapes the folder",
          detail: "The entry has an absolute path or a parent-directory segment. An unpacker that trusts it can write outside the destination.",
          confidence: 0.92,
        });
      }
      if (ZIP_RISKY_EXT.test(lname) && !entry.isDir) {
        emit(c, out, {
          category: "zip.riskyEntry", severity: /\.(?:exe|scr|bat|cmd|ps1|vbs|lnk|msi|hta)$/i.test(lname) ? "critical" : "high",
          rule: "ingest.zip.riskyEntry", param: name, value: name, valueMasked: maskFileName(name),
          source: { header: null, offset: 0, encoding: "zip" },
          title: "Runnable or shortcut file inside the archive",
          detail: "The archive carries a file type that can run or redirect when opened. Its contents were not executed.",
          confidence: 0.9,
        });
      }
      if (entry.isDir || entry.error) {
        if (entry.error) { warn(c, `ZIP entry ${visible(name, 60)}: ${oneLine(entry.error, 100)}.`); }
        continue;
      }
      if (entry.uncompressed > LIMITS.attachment) {
        warn(c, `ZIP entry ${visible(name, 60)} is larger than the per-file cap; skipped.`);
        continue;
      }
      const ratio = entry.uncompressed / Math.max(1, entry.compressed);
      if (entry.uncompressed > 262144 && ratio > LIMITS.zipRatio) {
        emit(c, out, {
          category: "zip.bomb", severity: "high", rule: "ingest.zip.ratio", param: name, value: name,
          valueMasked: maskFileName(name), source: { header: null, offset: 0, encoding: "zip" },
          title: "ZIP entry expands more than 100:1",
          detail: `The entry packs ${entry.compressed} bytes into ${entry.uncompressed}. That ratio is typical of a decompression bomb; it was not unpacked.`,
          confidence: 0.85,
        });
        continue;
      }
      const dataLen = entry.uncompressed || entry.compressed || 0;
      if (dataLen > pool.remaining) {
        emit(c, out, {
          category: "zip.bomb", severity: "high", rule: "ingest.zip.total", param: name, value: name,
          valueMasked: maskFileName(name), source: { header: null, offset: 0, encoding: "zip" },
          title: "ZIP unpacked size would pass the 64 MB cap",
          detail: "The remaining unpacked budget for this archive is exhausted, so the entry was left packed.",
          confidence: 0.85,
        });
        warn(c, "The ZIP unpacked-byte cap was reached; remaining entries were listed but not read.");
        break;
      }
      if (depth >= 2) {
        if (ext === ".zip" || ext === ".jar") { warn(c, "Nested ZIP depth cap reached; the inner archive was listed only."); }
        continue;
      }
      const isZipEntry = ext === ".zip" || ext === ".jar" || ext === ".apk" || ext === ".epub" || ext === ".xpi";
      const isOfficeEntry = /\.(?:docx?|xlsx?|pptx?|docm|xlsm|pptm|odt|ods|odp)$/.test(ext);
      if (!isZipEntry && !isOfficeEntry && !ZIP_TEXT_EXT.has(ext)) { continue; }
      const cap = Math.min(LIMITS.attachment, Math.max(1024, pool.remaining));
      const r = readZipEntry(body, entry, cap);
      if (r.status === "ratio" || (r.status !== "ok" && r.status !== "capped" && r.status !== "short")) {
        if (r.status === "ratio") {
          emit(c, out, {
            category: "zip.bomb", severity: "high", rule: "ingest.zip.ratio", param: name, value: name,
            valueMasked: maskFileName(name), source: { header: null, offset: 0, encoding: "zip" },
            title: "ZIP entry blocked by the expansion ratio",
            detail: "The entry expands more than 100:1 and was not unpacked.",
            confidence: 0.85,
          });
        } else if (r.status !== "encrypted" && r.status !== "dir") {
          warn(c, `ZIP entry ${visible(name, 60)} could not be read (${oneLine(r.status, 80)}).`);
        }
        continue;
      }
      if (!r.data.length) { continue; }
      // The budget is charged for bytes actually unpacked, capped entries included.
      pool.remaining = Math.max(0, pool.remaining - r.data.length);
      readBytes += r.data.length;
      filesRead++;
      const ec = Object.assign({}, c, {
        zipDepth: depth + 1,
        encoding: ext === ".rels" || ext === ".xml" || ext === ".html" ? "zip>utf-8" : "zip>utf-8",
      });
      if (isZipEntry || (r.data[0] === 0x50 && r.data[1] === 0x4b && r.data[2] === 0x03 && r.data[3] === 0x04)) {
        const inner = readZip(r.data);
        if (inner.entries.length) {
          nested++;
          emit(c, out, {
            category: "zip.nested", severity: "medium", rule: "ingest.zip.nested", param: name, value: name,
            valueMasked: maskFileName(name), source: { header: null, offset: 0, encoding: "zip" },
            title: "ZIP inside a ZIP",
            detail: `A nested archive with ${inner.entries.length} entries at recursion depth ${depth + 1}.`,
            confidence: 0.9,
          });
          scanNestedZip(r.data, inner, ec, out, name, depth + 1, pool);
        } else {
          warn(c, `Nested archive ${visible(name, 60)} had no readable entries.`);
        }
        continue;
      }
      const txt = EvilShared.decode(r.data, "utf-8");
      scanZipEntryText(txt, ec, out, name);
      if (r.status !== "ok") { warn(c, `ZIP entry ${visible(name, 60)} was only partly read (${r.status}).`); }
    }
    emit(c, out, {
      category: "zip.summary", severity: "info", rule: "ingest.zip.summary", param: null,
      value: `${total} entr${total === 1 ? "y" : "ies"}${filename ? ` (${maskFileName(filename)})` : ""}`,
      source: { header: null, offset: 0, encoding: "zip" },
      title: depth ? "Nested ZIP archive" : "ZIP archive listed in memory",
      detail: `Listed ${listed} of ${total} entries. Read ${filesRead} text entr${filesRead === 1 ? "y" : "ies"} (${EvilShared.bytesLabel(readBytes)}); ${nested} nested archive${nested === 1 ? "" : "s"}. Unpacked budget left: ${EvilShared.bytesLabel(pool.remaining)} of ${EvilShared.bytesLabel(LIMITS.zipTotal)}. Nothing was written to disk.`,
      confidence: 0.9,
    });
  };

  // ------------------------------------------------------------------ HTML attachments
  // The URL extractor owns links. This part only reads the structure around
  // them: where a form posts, which page a meta refresh jumps to, and whether
  // the document loads script or frames from somewhere else.
  const scanHtmlStructure = (text, c, out, label) => {
    const body = str(text, MAX_TEXT);
    if (!body) { return; }
    const src = { header: null, offset: 0, encoding: "utf-8" };
    let guard = 0, m;
    let forms = 0, passwordInputs = 0, scripts = 0, frames = 0, objects = 0;

    // <base href> changes every relative link in the document.
    const baseRx = /<base\b[^>]{0,4096}>/gi;
    let docBase = "";
    while ((m = baseRx.exec(body)) && guard++ < 20) {
      const attrs = parseTagAttrs(m[0]).attrs;
      if (attrs.href && !docBase) {
        docBase = str(attrs.href, 2048);
        const um = urlMeta(docBase);
        emit(c, out, Object.assign({
          category: "html.base", severity: "medium", rule: "ingest.html.base", param: "base href", value: docBase,
          scheme: um.scheme, host: um.host, path: um.path, title: "HTML base URL",
          detail: "Relative links in the attachment resolve against this address, which can redirect them to another host.",
          confidence: 0.9,
        }, src, { offset: m.index }));
      }
    }

    // Forms and password fields.
    const formRx = /<form\b[^>]{0,4096}>/gi;
    guard = 0;
    while ((m = formRx.exec(body)) && guard++ < 200) {
      forms++;
      const attrs = parseTagAttrs(m[0]).attrs;
      const action = str(attrs.action || "", 4096);
      const method = lower(attrs.method || "get");
      let resolved = action;
      if (action && !/^[a-z][a-z0-9+.-]*:/i.test(action)) {
        const p = parseUrl(action, docBase || undefined);
        if (p && p.valid) { resolved = p.href; }
      }
      const meta = urlMeta(resolved);
      const external = /^https?:/i.test(resolved) && meta.host && docBase && urlMeta(docBase).host && meta.host !== urlMeta(docBase).host;
      emit(c, out, Object.assign({
        category: "html.form", severity: external ? "high" : "medium", rule: "ingest.html.form",
        param: method === "post" ? "form[method=post]" : "form", value: resolved || "(no action)",
        scheme: meta.scheme, host: meta.host, path: meta.path,
        title: external ? "Form posts to another host" : "Form in an HTML attachment",
        detail: external
          ? "The form action sends whatever the reader types to a different host from the page's base. That is the shape of a credential-harvesting attachment."
          : "The attachment contains a form. It does nothing until it is opened in a browser.",
        confidence: 0.9,
      }, src, { offset: m.index }));
      if (resolved && (meta.scheme === "http" || meta.scheme === "https")) {
        const hit = normHit({ url: resolved, raw: action, start: m.index, end: m.index + m[0].length, how: "html" }, "html");
        if (hit) { emitUrl(hit, c, out, { header: null, offset: m.index }); }
      }
    }
    const inputRx = /<input\b[^>]{0,2048}>/gi;
    guard = 0;
    while ((m = inputRx.exec(body)) && guard++ < 500) {
      const attrs = parseTagAttrs(m[0]).attrs;
      if (lower(attrs.type || "") === "password") {
        passwordInputs++;
        emit(c, out, Object.assign({
          category: "html.passwordField", severity: "high", rule: "ingest.html.passwordField", param: "input[type=password]",
          value: str(attrs.name || "(unnamed)", 120), valueMasked: EvilShared.mask(str(attrs.name || "(unnamed)", 120)),
          title: "Password field in an HTML attachment",
          detail: "An email attachment has no reason to ask for a password. Attached HTML login forms are a classic credential phish.",
          confidence: 0.92,
        }, src, { offset: m.index }));
      }
    }

    // Meta refresh.
    const metaRx = /<meta\b[^>]{0,4096}>/gi;
    guard = 0;
    while ((m = metaRx.exec(body)) && guard++ < 200) {
      const attrs = parseTagAttrs(m[0]).attrs;
      if (lower(attrs["http-equiv"] || "") === "refresh") {
        const content = str(attrs.content || "", 4096);
        const rm = /^\s*(\d{0,6})\s*[;,]?\s*(?:url\s*=\s*)?(.+)$/i.exec(content);
        const uri = rm ? unquote(trim(rm[2])) : "";
        const meta = urlMeta(uri);
        emit(c, out, Object.assign({
          category: "html.metaRefresh", severity: "medium", rule: "ingest.html.metaRefresh", param: "meta refresh",
          value: uri || content, valueMasked: EvilShared.mask(uri || content), scheme: meta.scheme, host: meta.host, path: meta.path,
          title: "Meta refresh in an HTML attachment",
          detail: rm && rm[1] === "0"
            ? "The page redirects immediately, before the reader can see the content."
            : "The page redirects after a delay. The target is often where a tracking or landing URL lives.",
          confidence: 0.9,
        }, src, { offset: m.index }));
        if (uri) {
          const p = parseUrl(uri, docBase || undefined);
          const target = p && p.valid ? p.href : uri;
          const hit = normHit({ url: target, raw: uri, start: m.index, end: m.index + m[0].length, how: "meta-refresh" }, "meta-refresh");
          if (hit) { emitUrl(hit, c, out, { header: null, offset: m.index }); }
        }
      }
    }

    // Scripts: external sources and inline patterns that move data.
    const scriptRx = /<script\b([^>]{0,2048})>([\s\S]{0,65536}?)<\/script\s*>/gi;
    guard = 0;
    while ((m = scriptRx.exec(body)) && guard++ < 150) {
      scripts++;
      const attrs = parseTagAttrs(`<x ${m[1]}>`).attrs;
      const code = m[2] || "";
      const external = str(attrs.src || "", 4096);
      if (external) {
        const p = parseUrl(external, docBase || undefined);
        const target = p && p.valid ? p.href : external;
        const meta = urlMeta(target);
        emit(c, out, Object.assign({
          category: "html.externalScript", severity: "medium", rule: "ingest.html.externalScript", param: "script src",
          value: target, scheme: meta.scheme, host: meta.host, path: meta.path,
          title: "External script in an HTML attachment",
          detail: "The attachment loads code from another host. The host learns when the file is opened and can change what the script later does.",
          confidence: 0.88,
        }, src, { offset: m.index }));
        const hit = normHit({ url: target, raw: external, start: m.index, end: m.index + m[0].length, how: "src" }, "src");
        if (hit) { emitUrl(hit, c, out, { header: null, offset: m.index }); }
      }
      const risky = ["eval(", "atob(", "btoa(", "document.cookie", "window.location", "location.href", "location.replace", "sendBeacon", "XMLHttpRequest", "fetch("];
      const found = [];
      for (const r of risky) { if (code.indexOf(r) >= 0) { found.push(r.replace(/\($/, "")); } }
      if (code.replace(/\s+/g, "").length > 0) {
        emit(c, out, Object.assign({
          category: found.length ? "html.scriptRisk" : "html.inlineScript", severity: found.length ? "high" : "low",
          rule: found.length ? "ingest.html.scriptRisk" : "ingest.html.inlineScript", param: found.join(",") || "inline script",
          value: code.slice(0, 4096), valueMasked: EvilShared.mask(code.slice(0, 4096)),
          title: found.length ? "Inline script uses browser data APIs" : "Inline script in an HTML attachment",
          detail: found.length
            ? `The inline script mentions ${found.join(", ")}. Those APIs read cookies, redirect or send data out. It was not executed.`
            : "The attachment carries inline script. It was not executed or rendered.",
          confidence: 0.85,
        }, src, { offset: m.index }));
      }
      scanTextEmails(code.slice(0, 8192), c, out, "script", m.index);
    }

    // Frames, objects, embeds.
    const frameRx = /<(?:iframe|frame|object|embed)\b[^>]{0,4096}>/gi;
    guard = 0;
    while ((m = frameRx.exec(body)) && guard++ < 200) {
      const tag = lower((m[0].match(/^<([a-z]+)/) || [])[1] || "");
      const attrs = parseTagAttrs(m[0]).attrs;
      const raw = str(attrs.src || attrs.data || "", 4096);
      frames++;
      if (tag === "object" || tag === "embed") { objects++; }
      const p = raw ? parseUrl(raw, docBase || undefined) : null;
      const target = p && p.valid ? p.href : raw;
      const meta = urlMeta(target);
      emit(c, out, Object.assign({
        category: tag === "object" || tag === "embed" ? "html.activeObject" : "html.frame",
        severity: tag === "object" || tag === "embed" ? "high" : "medium",
        rule: `ingest.html.${tag === "object" || tag === "embed" ? "activeObject" : "frame"}`,
        param: tag, value: target || "(no source)", scheme: meta.scheme, host: meta.host, path: meta.path,
        valueMasked: target ? EvilShared.mask(target) : "(no source)",
        title: tag === "object" || tag === "embed" ? `Embedded ${tag} in an HTML attachment` : "Frame in an HTML attachment",
        detail: tag === "object" || tag === "embed"
          ? "The attachment embeds an object or plugin content, which can load remote or executable content."
          : "The attachment frames another page. The framed page can phish for credentials inside the mail view.",
        confidence: 0.88,
      }, src, { offset: m.index }));
      if (target) {
        const hit = normHit({ url: target, raw, start: m.index, end: m.index + m[0].length, how: "src" }, "src");
        if (hit) { emitUrl(hit, c, out, { header: null, offset: m.index }); }
      }
      if (attrs.srcdoc) {
        emit(c, out, Object.assign({
          category: "html.srcdoc", severity: "high", rule: "ingest.html.srcdoc", param: "srcdoc",
          value: attrs.srcdoc.slice(0, 1024), valueMasked: EvilShared.mask(attrs.srcdoc.slice(0, 1024)),
          title: "Inline frame document",
          detail: "An iframe carries its own HTML in an attribute, which hides it from simple link checks.",
          confidence: 0.85,
        }, src, { offset: m.index }));
        scanHtmlStructure(attrs.srcdoc.slice(0, 32768), c, out, `${label || "html"}:srcdoc`);
      }
    }

    // Links that phone home when clicked, data URLs, and javascript: URLs.
    const pingRx = /\sping\s*=\s*(?:"([^"]{0,2048})"|'([^']{0,2048})')/gi;
    guard = 0;
    while ((m = pingRx.exec(body)) && guard++ < 50) {
      const uri = trim(decodeEntities(m[1] !== undefined ? m[1] : (m[2] || "")));
      if (!uri) { continue; }
      const meta = urlMeta(uri);
      emit(c, out, Object.assign({
        category: "html.ping", severity: "medium", rule: "ingest.html.ping", param: "ping", value: uri,
        scheme: meta.scheme, host: meta.host, path: meta.path,
        title: "Link ping endpoint",
        detail: "The anchor reports every click to this URL, a tracking beacon that fires before navigation.",
        confidence: 0.9,
      }, src, { offset: m.index }));
      const hit = normHit({ url: uri, raw: uri, start: m.index, end: m.index + m[0].length, how: "href" }, "href");
      if (hit) { emitUrl(hit, c, out, { header: null, offset: m.index }); }
    }
    const jsRx = /\b(?:href|src|action)\s*=\s*["']?\s*javascript:([^"'>\s]{0,2048})/gi;
    guard = 0;
    while ((m = jsRx.exec(body)) && guard++ < 50) {
      emit(c, out, Object.assign({
        category: "html.javascriptUrl", severity: "high", rule: "ingest.html.javascriptUrl", param: "javascript:",
        value: m[1], valueMasked: EvilShared.mask(m[1]),
        title: "javascript: URL in an HTML attachment",
        detail: "A javascript: link runs code in the page that opens it. Inside a mail attachment that is almost always hostile.",
        confidence: 0.9,
      }, src, { offset: m.index }));
    }
    const dataRx = /\b(?:href|src|action)\s*=\s*["']?\s*data:([a-z0-9.+/-]{1,80})(?:;[^,"']{0,200})?,([^"'>\s]{1,2048})/gi;
    guard = 0;
    while ((m = dataRx.exec(body)) && guard++ < 50) {
      emit(c, out, Object.assign({
        category: "html.dataUri", severity: /html|svg/i.test(m[1]) ? "high" : "medium", rule: "ingest.html.dataUri",
        param: `data:${m[1]}`, value: m[2].slice(0, 512), valueMasked: EvilShared.mask(m[2].slice(0, 512)),
        title: `Inline data:${m[1]} URL`,
        detail: /html|svg/i.test(m[1]) ? "An HTML or SVG data URL runs in the origin that displays it." : "The resource is embedded in the document itself.",
        confidence: 0.85,
      }, src, { offset: m.index }));
    }

    const totalTags = guard;
    emit(c, out, {
      category: "html.structure", severity: "info", rule: "ingest.html.structure", param: null,
      value: `${forms} form${forms === 1 ? "" : "s"}, ${passwordInputs} password field${passwordInputs === 1 ? "" : "s"}, ${scripts} script${scripts === 1 ? "" : "s"}, ${frames} frame${frames === 1 ? "" : "s"}`,
      source: { header: null, offset: 0, encoding: "utf-8" },
      title: "HTML attachment structure",
      detail: `A${label ? ` ${maskFileName(label)}` : ""} was read as text: ${forms} form(s), ${passwordInputs} password field(s), ${scripts} script block(s), ${frames} frame/object/embed element(s). It was never rendered.${totalTags > 500 ? " Tag scan cap reached." : ""}`,
      confidence: 0.85,
    });
  };

  const scanHtmlText = (text, c, out, base, label) => {
    const body = str(text, MAX_TEXT);
    if (!body) { return; }
    const ctx = Object.assign({}, c, { base: str(base || "", 2048) });
    const hits = extractHtml(body, ctx);
    for (const hit of hits) { emitUrl(hit, c, out, { header: null, offset: hit.start || 0 }); }
    scanHtmlStructure(body, c, out, label);
    scanTextEmails(body.slice(0, 1024 * 1024), c, out, label || "html", 0);
    emit(c, out, {
      category: "html.summary", severity: "info", rule: "ingest.html.summary", param: null,
      value: `${body.length} characters, ${hits.length} URL hit${hits.length === 1 ? "" : "s"}${label ? ` (${maskFileName(label)})` : ""}`,
      source: { header: null, offset: 0, encoding: "utf-8" },
      title: "HTML attachment scanned",
      detail: "Links were extracted with the HTML extractor and the structure was read as text. No script was run and no resource was loaded.",
      confidence: 0.9,
    });
  };

  // ------------------------------------------------------------------ generic text
  const scanGenericText = (text, c, out, label) => {
    const body = str(text, MAX_TEXT);
    if (!body) { return; }
    if (/^\s*\[InternetShortcut\]/i.test(body) || /<key>\s*URL\s*<\/key>\s*<string>/i.test(body)) {
      scanShortcutText(body, c, out, label || "shortcut");
      return;
    }
    scanTextUrls(body, c, out, label || null, 0);
    scanTextEmails(body.slice(0, 1024 * 1024), c, out, label || null, 0);
    // A plain text file can still be a tiny HTML or JS file with the wrong extension.
    if (/<html\b|<!doctype\s+html|<form\b|<script\b/i.test(body.slice(0, 4096))) {
      scanHtmlStructure(body, c, out, label || "text");
    }
    if (/^\s*(?:var|let|const|function)\s+[A-Za-z_$]/.test(body.slice(0, 512)) || /\b(?:eval\s*\(|atob\s*\(|document\.cookie|XMLHttpRequest|fetch\s*\()/.test(body.slice(0, 65536))) {
      emit(c, out, {
        category: "text.script", severity: "medium", rule: "ingest.text.script", param: label || "text",
        value: label || "script-like text", valueMasked: maskFileName(label || "script-like text"),
        source: { header: null, offset: 0, encoding: "utf-8" },
        title: "Script-like text attachment",
        detail: "The attachment text looks like JavaScript. It was not executed; the URLs and addresses in it were scanned.",
        confidence: 0.7,
      });
    }
  };

  const printableStrings = (bytes, cap = 65536) => {
    const b = bytesOf(bytes);
    const max = Math.min(b.length, 512 * 1024);
    const out = [];
    let cur = "", used = 0, i = 0;
    while (i < max && used < cap && out.length < 400) {
      const ch = b[i];
      if (ch === 9 || ch === 10 || ch === 13 || (ch >= 32 && ch <= 126)) {
        if (ch === 13) { i++; continue; }
        cur += String.fromCharCode(ch);
        if (cur.length >= 8) {
          // Flush long strings as soon as they end below; keep the run bounded.
          if (cur.length > 512) { used += cur.length; out.push(cur); cur = ""; }
        }
      } else {
        if (cur.length >= 8) { used += cur.length; out.push(cur); }
        cur = "";
      }
      i++;
    }
    if (cur.length >= 8 && used < cap) { out.push(cur); }
    return out.join("\n").slice(0, cap);
  };

  // ------------------------------------------------------------------ scanAttachment
  const ATTACH_OFFICE_EXT = /\.(?:docx?|xlsx?|pptx?|docm|xlsm|pptm|dotm|xltm|potm|odt|ods|odp|ott|ots|otp)$/i;
  const ATTACH_ZIP_EXT = /\.(?:zip|jar|apk|epub|xpi|war|ear|egg|whl|cbz|ipa)$/i;

  const scanAttachment = (part, ctx) => {
    const source = ctx && typeof ctx === "object" ? ctx : {};
    const p = part && typeof part === "object" ? part : { id: "attachment", body: bytesOf(part) };
    const c = baseCtx(p, source);
    const out = [];
    try {
      if (p && p.part && typeof p.part === "object" && !p.body && !p.headers) {
        // The engine sometimes hands over { part: ... } instead of the part.
        return scanAttachment(p.part, source);
      }
      const headers = headerRecords(p);
      const ctField = get(p, "contentType", null);
      let mime = lower(str(get(ctField, "mime", "") || "", 160));
      const ctHeader = headerValueOf(headers, "content-type");
      if (!mime && ctHeader) { mime = lower(splitParams(ctHeader).value || ""); }
      let filename = "";
      const dispField = get(p, "disposition", null);
      if (dispField && typeof dispField === "object") {
        filename = filenameFromParams(get(dispField, "params", null) || {});
      }
      if (!filename && ctField && typeof ctField === "object") {
        filename = filenameFromParams(get(ctField, "params", null) || {});
      }
      if (!filename) {
        const dispHeader = headerValueOf(headers, "content-disposition");
        if (dispHeader) { filename = filenameFromParams(splitParams(dispHeader).params); }
      }
      filename = str(decodeWords(filename), 512);
      if (!filename) { filename = str(get(p, "name", "") || get(p, "filename", "") || "", 512); }

      let bytes = bytesOf(get(p, "body", null));
      let textVal = typeof get(p, "text", null) === "string" ? get(p, "text") : "";
      if (!bytes.length && typeof get(p, "content", null) === "string") { textVal = textVal || get(p, "content"); }
      if (!bytes.length && get(p, "content", null) instanceof Uint8Array) { bytes = get(p, "content"); }
      if (!bytes.length && textVal) { bytes = EvilShared.utf8(str(textVal, MAX_TEXT)); }
      if (bytes.length > LIMITS.attachment) {
        warn(c, `Attachment is ${EvilShared.bytesLabel(bytes.length)}; only the first ${EvilShared.bytesLabel(LIMITS.attachment)} were scanned.`);
        bytes = bytes.subarray(0, LIMITS.attachment);
      }
      if (!bytes.length && !textVal) {
        const nested = get(p, "children", null);
        emit(c, out, {
          category: "attachment.empty", severity: "info", rule: "ingest.attachment.empty", param: filename || mime || "attachment",
          value: "0 bytes", source: { header: null, offset: 0, encoding: "utf-8" },
          title: "Empty attachment or non-attachment part",
          detail: `The part has no bytes to scan${arr(nested).length ? ` and ${arr(nested).length} child part(s)` : ""}.`,
          confidence: 0.8,
        });
        return finalize(out);
      }
      const charset = cleanCharset(get(p, "charset", null) || (ctField && get(ctField, "params", {}).charset) || "utf-8");
      const decoded = textVal || EvilShared.decode(bytes.subarray(0, MAX_TEXT), charset);
      const head = EvilShared.latin1(bytes.subarray(0, Math.min(bytes.length, 16)));
      const lname = lower(filename);
      const ext = (lname.match(/(\.[a-z0-9]{1,12})$/) || [])[1] || "";
      const looksZip = bytes.length > 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07);
      const looksPdf = /^\s*%PDF-/.test(EvilShared.latin1(bytes.subarray(0, 1024)));
      const isVcard = /vcard|x-vcard/.test(mime) || ext === ".vcf" || /^\s*BEGIN:VCARD/im.test(decoded.slice(0, 4096));
      const isIcs = /calendar|ical/.test(mime) || ext === ".ics" || /^\s*BEGIN:VCALENDAR/im.test(decoded.slice(0, 4096));
      const isPdf = mime === "application/pdf" || ext === ".pdf" || looksPdf;
      const isHtml = /html/.test(mime) || [".html", ".htm", ".xhtml", ".shtml"].includes(ext) || /^\s*(?:<!doctype\s+html|<html\b)/i.test(decoded.slice(0, 2048));
      const isOffice = ATTACH_OFFICE_EXT.test(lname) || /(?:officedocument|ms-excel|ms-powerpoint|ms-word|opendocument\.(?:text|spreadsheet|presentation))/.test(mime);
      const isZip = looksZip && !isOffice || ATTACH_ZIP_EXT.test(lname) || mime === "application/zip" || mime === "application/java-archive";
      const isShortcut = ext === ".url" || ext === ".webloc" || /internetshortcut/i.test(decoded.slice(0, 2048));
      const isEml = /message\/rfc822|\beml\b/.test(mime) || ext === ".eml";

      const sample = bytes.subarray(0, Math.min(bytes.length, 65536));
      let printable = 0;
      if (!looksZip && !isPdf) {
        for (let i = 0; i < sample.length; i++) {
          const ch = sample[i];
          if (ch === 9 || ch === 10 || ch === 13 || (ch >= 32 && ch <= 126) || ch >= 0xc2) { printable++; }
        }
      }
      const textish = /^text\//.test(mime) || /json|xml|javascript|ecmascript|csv|yaml|sql|graphql|x-sh|shellscript/.test(mime)
        || [".txt", ".csv", ".md", ".json", ".xml", ".log", ".ini", ".conf", ".config", ".yaml", ".yml", ".js", ".css", ".sql", ".svg", ".rels", ".url", ".webloc"].includes(ext)
        || (!looksZip && !isPdf && sample.length > 0 && printable / sample.length > 0.85);

      emit(c, out, {
        category: "attachment.descriptor", severity: "info", rule: "ingest.attachment.descriptor", param: filename ? maskFileName(filename) : (mime || "attachment"),
        value: `${mime || "application/octet-stream"}; ${bytes.length} bytes; sha ${EvilShared.hashSync(EvilShared.latin1(bytes.subarray(0, Math.min(bytes.length, 32768))))}`,
        valueMasked: filename ? maskFileName(filename) : `${mime || "attachment"} (${EvilShared.bytesLabel(bytes.length)})`,
        source: { header: null, offset: 0, encoding: "binary" },
        title: filename ? `Attachment ${maskFileName(filename)}` : `Attachment (${mime || "unknown type"})`,
        detail: `${mime || "unknown MIME type"}, ${EvilShared.bytesLabel(bytes.length)} decoded${charset && charset !== "utf-8" ? `, charset ${charset}` : ""}. Read-only: no unpacking to disk, no rendering, no macro or script execution.`,
        confidence: 0.9,
      });
      if (filename) { scanFilename(filename, c, out, "Content-Disposition", 0, filename); }

      if (isVcard) {
        scanVcard(decoded, c, out, filename);
      } else if (isIcs) {
        scanIcal(decoded, c, out, filename);
      } else if (isPdf) {
        scanPdf(bytes, c, out, filename);
      } else if (isOffice || (looksZip && !isZip && isOffice)) {
        const zip = readZip(bytes);
        if (zip.entries.length && isOfficeZip(zip.entries)) {
          scanOfficeZip(bytes, zip, c, out, filename);
        } else if (zip.entries.length) {
          scanNestedZip(bytes, zip, c, out, filename, 0, { remaining: LIMITS.zipTotal });
        } else {
          warn(c, "An Office-looking attachment was not a readable ZIP package.");
          scanGenericText(decoded, c, out, filename);
        }
      } else if (isZip || looksZip) {
        const zip = readZip(bytes);
        if (zip.entries.length) {
          if (isOfficeZip(zip.entries)) { scanOfficeZip(bytes, zip, c, out, filename); }
          else { scanNestedZip(bytes, zip, c, out, filename, 0, { remaining: LIMITS.zipTotal }); }
        } else {
          warn(c, "A ZIP attachment had no readable central directory.");
        }
      } else if (isShortcut) {
        scanShortcutText(decoded, c, out, filename || "shortcut");
      } else if (isHtml && !isEml) {
        const base = str(get(p, "contentBase", "") || get(p, "contentLocation", "") || "", 2048);
        scanHtmlText(decoded, c, out, base, filename);
      } else if (isEml) {
        scanEmbeddedEml(decoded, c, out, filename || "eml");
      } else if (textish) {
        scanGenericText(decoded, c, out, filename);
      } else {
        emit(c, out, {
          category: "attachment.binary", severity: "info", rule: "ingest.attachment.binary", param: filename ? maskFileName(filename) : mime || "binary",
          value: `${bytes.length} bytes`, source: { header: null, offset: 0, encoding: "binary" },
          title: "Unrecognised binary attachment",
          detail: `The scanner does not render this type${mime ? ` (${mime})` : ""}. Only its printable strings were checked for links; the bytes were not executed.`,
          confidence: 0.8,
        });
        const strings = printableStrings(bytes, 65536);
        if (strings) {
          scanTextUrls(strings, c, out, filename || "strings", 0);
          scanTextEmails(strings, c, out, filename || "strings", 0);
        }
      }
    } catch (e) {
      warn(c, `Attachment scan stopped early: ${oneLine(e && e.message, 140)}`);
    }
    return finalize(out);
  };

  // ==========================================================================
  // 5. Raw HTTP dumps
  // A dump is a sequence of request and response blocks, sometimes only one
  // side, sometimes concatenated with LF instead of CRLF. The reader frames
  // each block by start line, headers and body length (Content-Length or
  // chunked), keeps offsets, and parses form, JSON and multipart bodies into
  // findings-ready parameter rows. It never connects to anything.
  // ==========================================================================
  const PARSE_BODY_STORE = 256 * 1024;
  const PARSE_BODY_TOTAL = 8 * 1024 * 1024;

  const joinBytes = (parts, total) => {
    const out = new Uint8Array(Math.max(0, total | 0));
    let at = 0;
    for (const p of arr(parts)) {
      if (!p || !p.length) { continue; }
      const n = Math.min(p.length, out.length - at);
      if (n <= 0) { break; }
      out.set(p.subarray(0, n), at);
      at += n;
    }
    return at === out.length ? out : out.subarray(0, at);
  };

  const bytesFromLatin1 = (s) => {
    const t = str(s, MAX_BODY_SCAN);
    const out = new Uint8Array(t.length);
    for (let i = 0; i < t.length; i++) { out[i] = t.charCodeAt(i) & 255; }
    return out;
  };

  const makeParam = (name, value, rawName, rawValue, source) => {
    const n = str(name, 200);
    const v = str(value, 8192);
    const bits = paramBits(n, v, source || "query");
    return {
      name: n,
      value: v,
      rawName: str(rawName === undefined || rawName === null ? n : rawName, 2048),
      rawValue: str(rawValue === undefined || rawValue === null ? v : rawValue, 8192),
      source: str(source || "query", 20),
      valueMasked: bits.valueMasked,
      valueHash: bits.valueHash,
      valueLen: bits.valueLen,
    };
  };

  const parseQueryPairs = (query, source = "query") => {
    let s = str(query, 262144);
    s = s.replace(/^[?#]/, "");
    const hash = s.indexOf("#");
    if (hash >= 0) { s = s.slice(0, hash); }
    if (!s) { return []; }
    const out = [];
    for (const piece of s.split("&")) {
      if (out.length >= MAX_PARAMS) { break; }
      if (!piece) { continue; }
      const eq = piece.indexOf("=");
      const rawName = eq < 0 ? piece : piece.slice(0, eq);
      const rawValue = eq < 0 ? "" : piece.slice(eq + 1);
      const name = decodePercent(rawName);
      const value = decodePercent(rawValue);
      if (!name) { continue; }
      const row = makeParam(name, value, rawName, rawValue, source);
      // decodePercent already turned + into a space; keep the raw form for
      // anyone rebuilding the request, bounded by makeParam.
      out.push(row);
    }
    return out;
  };

  const queryPartOf = (url) => {
    const s = str(url, 16384);
    const hash = s.indexOf("#");
    const preHash = hash >= 0 ? s.slice(0, hash) : s;
    const q = preHash.indexOf("?");
    return q >= 0 ? preHash.slice(q + 1) : "";
  };

  const flattenJsonLeaves = (value, prefix, out, depth) => {
    if (out.length >= MAX_PARAMS || depth > 5) { return; }
    if (value === null || value === undefined) { return; }
    if (Array.isArray(value)) {
      const n = Math.min(value.length, 200);
      for (let i = 0; i < n; i++) { flattenJsonLeaves(value[i], `${prefix}[${i}]`, out, depth + 1); }
      return;
    }
    if (typeof value === "object") {
      const keys = Object.keys(value).slice(0, 200);
      for (const k of keys) {
        flattenJsonLeaves(value[k], prefix ? `${prefix}.${k}` : k, out, depth + 1);
        if (out.length >= MAX_PARAMS) { break; }
      }
      return;
    }
    let text = typeof value === "string" ? value : String(value);
    if (text.length > 8192) { text = text.slice(0, 8192); }
    const name = str(prefix || "value", 200);
    out.push(makeParam(name, text, name, text, "json"));
  };

  const redactPreview = (text, max = 2048) => {
    try {
      let t = str(text, 32768);
      // Key/value pairs whose name says the value is a credential.
      t = t.replace(/((?:[?&]|^|[{,]\s*["']?)([A-Za-z0-9_.-]{1,64}(?:token|secret|password|passwd|passcode|api[_-]?key|access[_-]?key|auth|session|signature|sig|code|state|ticket|otp|jwt|bearer)[A-Za-z0-9_.-]{0,30}))["']?\s*([=:])\s*(?:"([^"\r\n]{1,2048})"|'([^'\r\n]{1,2048})'|([^&\s;,}\]]{1,2048}))/gi, (m, pre, key, sep, dq, sq, bare) => {
        const val = dq !== undefined ? dq : sq !== undefined ? sq : (bare || "");
        return `${pre}${sep}${EvilShared.mask(val)}`;
      });
      // Long opaque runs anywhere else in the preview are masked too, so a
      // token in a path segment or header value does not show up verbatim.
      t = t.replace(/[A-Za-z0-9_.-]{36,}/g, (m) => EvilShared.mask(m, 3));
      t = EvilShared.visible(t, max);
      return t.length >= max ? `${t.slice(0, Math.max(0, max - 1))}…` : t;
    } catch { return ""; }
  };

  // Multipart bodies are split on the literal boundary the header declared.
  // No regular expression touches the body, so a hostile boundary cannot
  // trigger backtracking.
  const parseMultipart = (rawLatin1, boundary, out) => {
    const files = [];
    const b = str(boundary, 200).replace(/^"|"$/g, "");
    if (!b || b.length > 200) { return files; }
    const marker = `--${b}`;
    const pieces = rawLatin1.split(marker);
    if (pieces.length > 402) { warn(out, "Multipart body had more than 400 parts; the rest were ignored."); }
    let guard = 0;
    for (let i = 1; i < pieces.length && guard++ < 400; i++) {
      let piece = pieces[i];
      if (piece.startsWith("--")) { break; }
      if (piece.startsWith("\r\n")) { piece = piece.slice(2); }
      else if (piece.startsWith("\n")) { piece = piece.slice(1); }
      let cut = piece.indexOf("\r\n\r\n");
      let sepLen = 4;
      if (cut < 0) { cut = piece.indexOf("\n\n"); sepLen = 2; }
      let headText = "", bodyText = "";
      if (cut >= 0) { headText = piece.slice(0, cut); bodyText = piece.slice(cut + sepLen); }
      else { headText = ""; bodyText = piece; }
      if (bodyText.endsWith("\r\n")) { bodyText = bodyText.slice(0, -2); }
      else if (bodyText.endsWith("\n")) { bodyText = bodyText.slice(0, -1); }
      const hs = headerRecords(headText);
      const disp = splitParams(headerValueOf(hs, "content-disposition"));
      const field = str(disp.params.name || "", 200);
      const filename = str(filenameFromParams(disp.params), 512);
      const ctype = headerValueOf(hs, "content-type") || "text/plain";
      if (filename) {
        if (files.length < 200) {
          files.push({
            field,
            filenameMasked: maskFileName(filename),
            filenameHash: filename ? EvilShared.hashSync(filename) : "",
            contentType: str(splitParams(ctype).value, 120),
            size: bodyText.length,
          });
        }
        continue;
      }
      if (!field) { continue; }
      if (out.length >= MAX_PARAMS) { break; }
      const val = bodyText.length > 16384 ? bodyText.slice(0, 16384) : bodyText;
      const decodedVal = textOf(bytesFromLatin1(val), "utf-8");
      const row = makeParam(field, decodedVal, field, val, "multipart");
      out.push(row);
    }
    return files;
  };

  const looksTextualMime = (mime, bodyText) => {
    const m = lower(mime || "");
    if (/^text\//.test(m) || /json|xml|javascript|ecmascript|x-www-form-urlencoded|x-ndjson|yaml|csv|graphql|x-sh|sql/.test(m)) { return true; }
    if (m && !/^application\/(?:octet-stream|pdf|zip|gzip|x-gzip|java-archive)/.test(m) && !/^(?:image|audio|video|font)\//.test(m)) {
      const sample = bodyText.slice(0, 2048);
      if (sample && !/[\u0000-\u0008\u000e-\u001f]/.test(sample)) { return true; }
    }
    const sample = bodyText.slice(0, Math.min(bodyText.length, 2048));
    if (!sample) { return false; }
    let ctrl = 0;
    for (let i = 0; i < sample.length; i++) {
      const ch = sample.charCodeAt(i);
      if (ch === 0 || (ch < 32 && ch !== 9 && ch !== 10 && ch !== 13)) { ctrl++; }
    }
    return ctrl === 0;
  };

  // The body half of a request or response. Returns what the message record
  // needs, with every loop capped and every failure a warning on ctx.
  const analyzeHttpBody = (bytes, contentType, c, opts = {}) => {
    const info = splitParams(contentType || "");
    const mime = lower(str(info.value || "", 160));
    const params = info.params || {};
    let charset = "utf-8";
    if (!/json|javascript|xml/.test(mime)) { charset = cleanCharset(params.charset || "utf-8"); }
    const sample = bytes.length > MAX_BODY_SCAN ? bytes.subarray(0, MAX_BODY_SCAN) : bytes;
    const cut = bytes.length > sample.length;
    const decoded = textOf(sample, charset);
    const out = {
      mimeType: mime,
      charset: charset === "utf-8" ? "" : charset,
      params: [],
      files: [],
      urls: [],
      body: "",
      bodyPreview: redactPreview(decoded, 2048),
      bodyTruncated: cut,
      structured: "",
    };
    const addUrls = (hits) => {
      for (const h of hits) { if (out.urls.length < 4000) { out.urls.push(h); } }
    };
    try {
      if (params.boundary && /^multipart\//.test(mime)) {
        out.structured = "multipart";
        const raw = EvilShared.latin1(sample);
        out.files = parseMultipart(raw, params.boundary, out.params);
        if (out.files.length) { out.structured = "multipart"; }
      } else if (/^application\/x-www-form-urlencoded/.test(mime) && decoded.trim()) {
        out.structured = "form";
        for (const p of parseQueryPairs(decoded, "form")) { out.params.push(p); }
      } else if (/json/.test(mime) || (/^\s*[{[]/.test(decoded) && !/^text\/html/.test(mime))) {
        const trimmed = decoded.trim();
        if (/^[{[]/.test(trimmed)) {
          const json = EvilShared.tryJson(decoded);
          if (json !== null && json !== undefined) {
            out.structured = "json";
            flattenJsonLeaves(json, "", out.params, 0);
          } else if (/json/.test(mime) && trimmed.length > 2) {
            warn(c, "A JSON body did not parse; it was treated as text.");
          }
        }
      } else if (!mime && /^[^<>\s&]+=[^&]*(?:&[^<>\s&]+=[^&]*)+/.test(decoded.trim().slice(0, 512))) {
        out.structured = "form";
        for (const p of parseQueryPairs(decoded, "form")) { out.params.push(p); }
      }
    } catch (e) {
      warn(c, `A request body could not be parsed: ${oneLine(e && e.message, 120)}`);
    }
    try {
      const textual = looksTextualMime(mime, decoded);
      if (textual && decoded) {
        const forScan = decoded.length > MAX_TEXT ? decoded.slice(0, MAX_TEXT) : decoded;
        const hits = /html/.test(mime) ? extractHtml(forScan, c) : extractText(forScan, c, "plain");
        addUrls(hits);
        // Values inside form/JSON/multipart rows can carry nested URLs.
        let n = 0;
        for (const p of out.params) {
          if (n++ >= 500) { break; }
          if (/https?(?:%3A|:)|%2F%2F|mailto:/i.test(p.value) && p.value.length <= 4096) {
            for (const h of extractText(p.value, c, "nested")) {
              if (out.urls.length < 4000) { out.urls.push(h); }
            }
          }
        }
      }
    } catch (e) {
      warn(c, `URLs in a request body could not be extracted: ${oneLine(e && e.message, 120)}`);
    }
    const stored = Math.max(0, Math.min(num(opts.storeCap, PARSE_BODY_STORE), PARSE_BODY_STORE));
    out.body = stored > 0 ? decoded.slice(0, Math.min(decoded.length, stored)) : "";
    if (out.body.length < decoded.length) { out.bodyTruncated = true; }
    out.urls = dedupeHits(out.urls);
    return out;
  };

  // Chunked transfer coding. Sizes are consumed even when the body itself is
  // past the storage cap, so the next message can still be found.
  const decodeChunkedBody = (src, start, storeCap) => {
    const chunks = [];
    const cap = Math.max(0, Math.min(num(storeCap, MAX_BODY_SCAN), MAX_BODY_SCAN));
    let pos = Math.max(0, num(start, 0));
    let total = 0, kept = 0, count = 0, complete = false, truncated = false, sizeOverflow = false;
    const b = src instanceof Uint8Array ? src : new Uint8Array(0);
    while (pos < b.length && count++ < 10000) {
      let eol = -1;
      const lim = Math.min(b.length, pos + 512);
      for (let i = pos; i < lim; i++) { if (b[i] === 10) { eol = i; break; } }
      if (eol < 0) { truncated = true; break; }
      let lineEnd = eol;
      if (lineEnd > pos && b[lineEnd - 1] === 13) { lineEnd--; }
      const line = trim(EvilShared.latin1(b.subarray(pos, lineEnd)));
      const semi = line.indexOf(";");
      const hex = trim(semi >= 0 ? line.slice(0, semi) : line);
      if (!/^[0-9a-fA-F]{1,12}$/.test(hex)) { truncated = true; break; }
      const size = parseInt(hex, 16);
      pos = eol + 1;
      if (!Number.isFinite(size) || size < 0) { truncated = true; break; }
      if (size === 0) {
        let tg = 0;
        while (pos < b.length && tg++ < 200) {
          let te = -1;
          const tl = Math.min(b.length, pos + 4096);
          for (let i = pos; i < tl; i++) { if (b[i] === 10) { te = i; break; } }
          if (te < 0) { pos = b.length; break; }
          let le = te;
          if (le > pos && b[le - 1] === 13) { le--; }
          const tline = EvilShared.latin1(b.subarray(pos, le));
          pos = te + 1;
          if (!tline.trim()) { break; }
        }
        complete = true;
        break;
      }
      if (size > LIMITS.bytes - total) { sizeOverflow = true; truncated = true; break; }
      const avail = b.length - pos;
      const take = Math.min(size, avail);
      const keep = Math.max(0, Math.min(take, cap - kept));
      if (keep > 0) {
        chunks.push(b.subarray(pos, pos + keep));
        kept += keep;
      }
      total += take;
      pos += take;
      if (take < size) { truncated = true; break; }
      if (pos < b.length && b[pos] === 13) { pos++; }
      if (pos < b.length && b[pos] === 10) { pos++; }
    }
    return {
      data: joinBytes(chunks, kept),
      end: pos,
      total,
      chunks: count,
      complete,
      truncated: truncated || sizeOverflow,
      capped: total > kept,
      sizeOverflow,
    };
  };

  // One header block. Offsets are character offsets into the latin-1 view,
  // which equal byte offsets into the original dump.
  const parseHttpHeaderBlock = (text, start, endLimit) => {
    const headers = [];
    let pos = Math.max(0, num(start, 0));
    const limit = Math.min(text.length, Math.max(pos, num(endLimit, text.length)));
    const headStart = pos;
    let ended = false, truncated = false, lines = 0, over = false;
    const MAX_HEAD_BYTES = 1024 * 1024;
    while (pos < limit && lines++ < 3000) {
      if (pos - headStart > MAX_HEAD_BYTES) { truncated = true; break; }
      let i = pos;
      const capAt = Math.min(limit, pos + 131072);
      while (i < capAt && text.charCodeAt(i) !== 10 && text.charCodeAt(i) !== 13) { i++; }
      const line = text.slice(pos, i);
      let next = i;
      if (next < limit) {
        if (text.charCodeAt(next) === 13 && next + 1 < limit && text.charCodeAt(next + 1) === 10) { next += 2; }
        else { next += 1; }
      }
      if (i >= capAt && capAt < limit) { truncated = true; }
      if (line === "" || /^[ \t]*$/.test(line)) { ended = true; pos = next; break; }
      if (/^[ \t]/.test(line) && headers.length) {
        const last = headers[headers.length - 1];
        const extra = trim(line);
        if (last.value.length + extra.length < LIMITS.headerValue) { last.value = `${last.value} ${extra}`.trim(); }
        else { truncated = true; }
      } else {
        const colon = line.indexOf(":");
        if (colon > 0) {
          if (headers.length >= MAX_HEADERS) {
            over = true;
          } else {
            const name = trim(line.slice(0, colon)).replace(/[\r\n]/g, "").slice(0, 100);
            let value = trim(line.slice(colon + 1));
            if (value.length > LIMITS.headerValue) { value = value.slice(0, LIMITS.headerValue); truncated = true; }
            if (name) { headers.push({ name, value, offset: pos }); }
          }
        } else if (line.trim()) {
          truncated = true;
        }
      }
      pos = next;
    }
    if (over) { truncated = true; }
    if (!ended) { truncated = true; }
    return { headers, pos, ended, truncated, bytes: Math.max(0, pos - headStart) };
  };

  const HTTP_NEXT_RX = /(?:\r?\n)(?=HTTP\/\d(?:\.\d)?[ \t]+\d{3}(?:[ \t\r\n]|$)|(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)[ \t]+[^\s\r\n]{1,8192}[ \t]+HTTP\/\d)/g;
  const findNextHttpStart = (text, from) => {
    HTTP_NEXT_RX.lastIndex = Math.max(0, num(from, 0));
    const m = HTTP_NEXT_RX.exec(text);
    return m ? m.index + m[0].length : -1;
  };

  const HTTP_METHODS_NO_BODY = new Set(["GET", "HEAD", "OPTIONS", "DELETE", "TRACE", "CONNECT"]);

  const parseHttp = (bytes, ctx) => {
    const warnings = Array.isArray(ctx && ctx.warnings) ? ctx.warnings : [];
    const base = Object.assign({}, ctx && typeof ctx === "object" ? ctx : {}, {
      warnings,
      counters: (ctx && ctx.counters && typeof ctx.counters === "object") ? ctx.counters : { findings: 0, urls: 0, headers: 0 },
    });
    const c = baseCtx({ id: "http" }, base);
    const result = {
      requests: [], responses: [], messages: [], exchanges: [],
      request: null, response: null, entries: [],
      urls: [], warnings,
      truncated: false, bytes: 0, messageCount: 0,
    };
    try {
      let src = bytes instanceof Uint8Array ? bytes : bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : ArrayBuffer.isView(bytes) ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength) : bytesOf(bytes);
      result.bytes = src.length;
      if (src.length > LIMITS.bytes) {
        warn(c, `HTTP dump is ${EvilShared.bytesLabel(src.length)}; only the first ${EvilShared.bytesLabel(LIMITS.bytes)} were read.`);
        src = src.subarray(0, LIMITS.bytes);
        result.truncated = true;
      }
      if (!src.length) {
        warn(c, "The HTTP dump was empty.");
        return result;
      }
      const text = EvilShared.latin1(src);
      const allUrls = [];
      let storedBodyChars = 0;
      let pos = 0;
      let pendingHead = false;
      let guard = 0;
      while (pos < text.length && result.messages.length < MAX_MESSAGES && guard++ < 5000) {
        if (overBudget(c)) { warn(c, "Time budget ran out during the HTTP parse."); result.truncated = true; break; }
        while (pos < text.length) {
          const ch = text.charCodeAt(pos);
          if (ch === 10 || ch === 13 || ch === 32 || ch === 9) { pos++; } else { break; }
        }
        if (pos >= text.length) { break; }
        // Start line.
        let i = pos;
        const capAt = Math.min(text.length, pos + 16384);
        while (i < capAt && text.charCodeAt(i) !== 10 && text.charCodeAt(i) !== 13) { i++; }
        const startLine = text.slice(pos, i);
        let next = i;
        if (next < text.length) {
          if (text.charCodeAt(next) === 13 && next + 1 < text.length && text.charCodeAt(next + 1) === 10) { next += 2; }
          else { next += 1; }
        }
        let kind = "", reqM = null, resM = null;
        if ((reqM = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)[ \t]+(\S{1,8192})[ \t]+HTTP\/(\d(?:\.\d)?)[ \t]*$/i.exec(startLine))) { kind = "request"; }
        else if ((resM = /^HTTP\/(\d(?:\.\d)?)[ \t]+(\d{3})(?:[ \t]+([^\r\n]{0,200}))?[ \t]*$/i.exec(startLine))) { kind = "response"; }
        if (!kind) {
          const skipTo = findNextHttpStart(text, pos);
          if (skipTo >= 0 && skipTo > pos) {
            warn(c, `HTTP parse skipped ${skipTo - pos} bytes before a start line.`);
            pos = skipTo;
            continue;
          }
          warn(c, "HTTP parse stopped at text that is not a request or status line.");
          result.truncated = true;
          break;
        }
        const startOffset = pos;
        const hb = parseHttpHeaderBlock(text, next, text.length);
        if (!hb.ended) { warn(c, "An HTTP header block ended without a blank line."); }
        if (hb.truncated) { warn(c, "An HTTP header block was capped or had invalid lines."); }
        const headers = hb.headers;
        const hget = (name) => {
          const want = lower(name);
          for (const h of headers) { if (lower(h.name) === want) { return h.value; } }
          return "";
        };
        const hall = (name) => {
          const want = lower(name);
          const out = [];
          for (const h of headers) { if (lower(h.name) === want) { out.push(h.value); } }
          return out;
        };
        const bodyStart = Math.min(text.length, hb.pos);
        const remaining = text.length - bodyStart;
        const te = lower(hget("transfer-encoding"));
        const clRaw = trim(hget("content-length"));
        const clPresent = clRaw.length > 0;
        const cl = /^\d{1,12}$/.test(clRaw) ? parseInt(clRaw, 10) : NaN;
        const ctHeader = hget("content-type");
        let bodyBytes = new Uint8Array(0);
        let bodyLen = 0;
        let bodyTrunc = false;
        let bodyEncoding = "identity";
        let bodyEnd = bodyStart;
        let responseStatus = 0;
        let method = "";
        let target = "";
        if (kind === "request") {
          method = reqM[1].toUpperCase();
          target = str(reqM[2], 8192);
        } else {
          responseStatus = parseInt(resM[2], 10);
        }
        const noBodyStatus = kind === "response" && (responseStatus < 200 || responseStatus === 204 || responseStatus === 304);
        if (/\bchunked\b/.test(te)) {
          const dec = decodeChunkedBody(src, bodyStart, MAX_BODY_SCAN);
          bodyBytes = dec.data;
          bodyLen = dec.total;
          bodyEnd = Math.max(bodyStart, Math.min(src.length, dec.end));
          bodyEncoding = "chunked";
          bodyTrunc = dec.truncated || dec.capped || dec.data.length < dec.total;
          if (!dec.complete) { warn(c, "A chunked body ended before the terminating zero-size chunk."); }
          if (dec.sizeOverflow) { warn(c, "A chunk size passed the archive byte limit."); }
          if (!dec.complete && bodyEnd <= bodyStart) {
            const nb = findNextHttpStart(text, Math.max(bodyStart + 1, bodyEnd));
            if (nb >= 0) { bodyEnd = nb; }
          }
        } else if (clPresent && Number.isFinite(cl)) {
          const take = Math.min(cl, remaining);
          if (cl > remaining) { bodyTrunc = true; warn(c, `A Content-Length of ${cl} passes the end of the dump by ${cl - remaining} bytes.`); }
          bodyLen = take;
          bodyEnd = bodyStart + take;
          bodyBytes = src.subarray(bodyStart, Math.min(bodyEnd, bodyStart + MAX_BODY_SCAN));
          bodyEncoding = "content-length";
          bodyTrunc = bodyTrunc || take > bodyBytes.length;
        } else if (clPresent) {
          warn(c, "A Content-Length header was not a number and was ignored.");
        }
        if (!/\bchunked\b/.test(te) && !(clPresent && Number.isFinite(cl))) {
          if (kind === "request" && (HTTP_METHODS_NO_BODY.has(method) || method === "HEAD")) {
            bodyEnd = bodyStart;
          } else if (kind === "response" && (noBodyStatus || pendingHead)) {
            bodyEnd = bodyStart;
          } else if (kind === "request" && HTTP_METHODS_NO_BODY.has(method)) {
            bodyEnd = bodyStart;
          } else {
            const nb = findNextHttpStart(text, bodyStart);
            bodyEnd = nb >= 0 ? nb : text.length;
            const avail = Math.max(0, bodyEnd - bodyStart);
            if (avail > LIMITS.bytes) { bodyEnd = bodyStart + LIMITS.bytes; bodyTrunc = true; result.truncated = true; }
            bodyLen = Math.max(0, bodyEnd - bodyStart);
            bodyBytes = src.subarray(bodyStart, Math.min(bodyEnd, bodyStart + MAX_BODY_SCAN));
            bodyTrunc = bodyTrunc || bodyLen > bodyBytes.length;
            if (kind === "request" || bodyLen > 0) {
              warn(c, kind === "response"
                ? "A response had no Content-Length or chunked encoding; its body was read to the next message or the end."
                : "A request had a body with no Content-Length or chunked encoding; it was read to the next message or the end.");
            }
          }
        }
        if (bodyEnd < bodyStart) { bodyEnd = bodyStart; }
        if (hb.pos > text.length) { bodyEnd = text.length; }
        // Build the message record before moving on.
        const msg = {
          type: kind,
          index: result.messages.length,
          offset: startOffset,
          startLine: str(startLine, 16384),
          version: kind === "request" ? `HTTP/${reqM[3]}` : `HTTP/${resM[1]}`,
          headers,
          contentType: lower(splitParams(ctHeader || "").value || ""),
          bodyEncoding,
          bodyLength: bodyLen,
          bodyTruncated: bodyTrunc,
          body: "",
          bodyPreview: "",
          params: [],
          urls: [],
          files: [],
          warnings: [],
        };
        if (kind === "request") {
          msg.method = method;
          msg.target = target;
          const host = trim(hget("host")).replace(/[\r\n]/g, "").slice(0, 300);
          const xfProto = lower(trim(hget("x-forwarded-proto"))).split(",")[0].trim();
          const scheme = xfProto === "https" ? "https" : "http";
          let resolved = target;
          if (/^https?:\/\//i.test(target)) {
            resolved = target;
          } else if (/^\/\//.test(target)) {
            resolved = `${scheme}:${target}`;
          } else if (target.startsWith("/") || target === "*") {
            if (target !== "*" && /^[A-Za-z0-9._~-]+(?::\d{1,5})?$|^\[[0-9a-fA-F:]{2,45}\](?::\d{1,5})?$/.test(host)) {
              resolved = `${scheme}://${host}${target}`;
            } else {
              resolved = target;
            }
          } else if (method === "CONNECT" && target) {
            resolved = `http://${target}`;
          }
          msg.url = str(resolved, 8192);
          msg.host = host;
          const parsedQuery = parseQueryPairs(queryPartOf(target), "query");
          for (const p of parsedQuery) { msg.params.push(p); }
          const cookieHeader = hall("cookie").join("; ");
          if (cookieHeader) {
            msg.cookies = [];
            for (const ck of parseCookieHeader(cookieHeader)) {
              const bits = valueBits(ck.value);
              msg.cookies.push({
                name: str(ck.name, 128), value: str(ck.value, 4096),
                valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen, source: "cookie",
              });
            }
          }
          const hit = normHit({ url: msg.url, raw: target, start: startOffset, end: startOffset + startLine.length, how: "header" }, "header");
          if (hit) { msg.urls.push(hit); allUrls.push(hit); }
        } else {
          msg.status = responseStatus;
          msg.statusText = str((resM[3] || "").trim(), 200);
          msg.ok = responseStatus >= 200 && responseStatus < 300;
          const loc = hget("location");
          if (loc) {
            msg.location = str(loc, 8192);
            const p = parseUrl(loc, msg.url || undefined);
            msg.redirectUrl = p && p.valid ? p.href : msg.location;
            const lh = normHit({ url: msg.redirectUrl, raw: loc, start: startOffset, end: startOffset + startLine.length, how: "header" }, "header");
            if (lh) { msg.urls.push(lh); allUrls.push(lh); }
            for (const p2 of parseQueryPairs(queryPartOf(msg.redirectUrl), "location")) { msg.params.push(p2); }
          }
          msg.cookies = [];
          for (const sc of hall("set-cookie")) {
            const one = parseSetCookie(sc);
            if (!one) { warn(c, "A Set-Cookie header could not be parsed."); continue; }
            const bits = valueBits(one.value);
            const attrs = one.attrs || {};
            msg.cookies.push({
              name: one.name, value: one.value, attrs,
              domain: str(attrs.domain || "", 255), path: str(attrs.path || "", 1024),
              valueMasked: bits.valueMasked, valueHash: bits.valueHash, valueLen: bits.valueLen, source: "set-cookie",
            });
          }
        }
        // URLs in header values that matter to a reader.
        for (const h of headers) {
          const ln = lower(h.name);
          if (!/^(?:referer|origin|location|refresh|link|content-location|content-base|x-original-url|x-rewrite-url|x-debug-token-link|access-control-allow-origin|report-to|nel|www-authenticate|proxy-authenticate|content-security-policy|content-security-policy-report-only)$/.test(ln)) { continue; }
          for (const hh of extractHeader(h.value, c, h.name)) {
            if (msg.urls.length < 1000) { msg.urls.push(hh); }
            allUrls.push(hh);
          }
        }
        // Body.
        if (bodyBytes.length > 0 || bodyLen > 0) {
          const allowance = Math.max(0, Math.min(PARSE_BODY_STORE, PARSE_BODY_TOTAL - storedBodyChars));
          const info = analyzeHttpBody(bodyBytes, ctHeader, c, { storeCap: allowance });
          msg.body = info.body;
          storedBodyChars += info.body.length;
          msg.bodyPreview = info.bodyPreview;
          msg.bodyTruncated = msg.bodyTruncated || info.bodyTruncated || (bodyBytes.length < bodyLen);
          msg.files = info.files;
          msg.structured = info.structured;
          msg.mimeType = info.mimeType || msg.contentType;
          if (info.charset) { msg.charset = info.charset; }
          for (const p of info.params) { if (msg.params.length < MAX_PARAMS) { msg.params.push(p); } }
          for (const h of info.urls) {
            if (msg.urls.length < 4000) { msg.urls.push(h); }
            allUrls.push(h);
          }
          if (bodyLen > bodyBytes.length) {
            warn(c, `A body of ${bodyLen} bytes was only partly scanned; the scan cap is ${EvilShared.bytesLabel(MAX_BODY_SCAN)}.`);
          }
        }
        if (bodyLen === 0 && !msg.body) { msg.bodyPreview = ""; }
        msg.urls = dedupeHits(msg.urls);
        if (msg.bodyTruncated) { result.truncated = true; }
        if (kind === "request" && msg.method === "HEAD") { pendingHead = true; }
        else if (kind === "response") { pendingHead = false; }
        result.messages.push(msg);
        // Advance. Skip at least the header block so a zero-length body cannot
        // loop forever on a malformed start line.
        const nextPos = Math.max(next, bodyEnd);
        pos = nextPos > pos ? nextPos : next;
        if (pos >= text.length) { break; }
      }
      if (pos < text.length && result.messages.length >= MAX_MESSAGES) {
        warn(c, `HTTP dump has more than ${MAX_MESSAGES} messages; the rest were ignored.`);
        result.truncated = true;
      }
      result.requests = result.messages.filter((m) => m.type === "request");
      result.responses = result.messages.filter((m) => m.type === "response");
      result.entries = result.messages;
      result.request = result.requests[0] || null;
      result.response = result.responses[0] || null;
      // Pair requests with the response that follows them.
      const exchanges = [];
      let open = null;
      for (const m of result.messages) {
        if (m.type === "request") {
          open = { index: exchanges.length, request: m, response: null };
          exchanges.push(open);
        } else {
          if (open && !open.response) { open.response = m; open = null; }
          else { exchanges.push({ index: exchanges.length, request: null, response: m }); open = null; }
        }
      }
      result.exchanges = exchanges;
      result.urls = dedupeHits(allUrls);
      result.messageCount = result.messages.length;
      if (!result.messages.length) { warn(c, "No HTTP messages were found in the dump."); }
    } catch (e) {
      warn(c, `HTTP parse stopped early: ${oneLine(e && e.message, 140)}`);
      result.truncated = true;
    }
    return result;
  };

  // ==========================================================================
  // 6. HAR exports
  // A HAR is a JSON log of browser requests. The fields that leak are the URL
  // and its query string, headers, cookies, post bodies, content text,
  // redirectURL, page metadata and the non-standard _initiator block. Huge
  // field values are capped; the result keeps entries, urls and warnings.
  // ==========================================================================
  const HAR_TEXT_CAP = 256 * 1024;
  const HAR_HEADER_CAP = 16384;
  const HAR_HEADERS_MAX = 200;

  const harHeaders = (list, where, c, state) => {
    const out = [];
    const raw = Array.isArray(list) ? list : [];
    if (raw.length > HAR_HEADERS_MAX) {
      warn(c, `${where} listed ${raw.length} headers; only the first ${HAR_HEADERS_MAX} were kept.`);
      if (state) { state.truncated = true; }
    }
    for (const h of raw.slice(0, HAR_HEADERS_MAX)) {
      let name = "", value = "";
      if (typeof h === "string") {
        const i = h.indexOf(":");
        if (i <= 0) { continue; }
        name = trim(h.slice(0, i));
        value = trim(h.slice(i + 1));
      } else if (h && typeof h === "object") {
        name = str(h.name || "", 100);
        value = h.value === null || h.value === undefined ? "" : String(h.value);
      } else {
        continue;
      }
      name = trim(name).replace(/[\r\n:]/g, "").slice(0, 100);
      if (!name) { continue; }
      if (value.length > HAR_HEADER_CAP) {
        value = value.slice(0, HAR_HEADER_CAP);
        if (state) { state.truncated = true; }
      }
      out.push({ name, value: str(value, HAR_HEADER_CAP) });
    }
    return out;
  };

  const harCookieOne = (raw, sourceLabel) => {
    let name = "", value = "", rest = {};
    if (typeof raw === "string") {
      const one = parseSetCookie(raw);
      if (!one) {
        const eq = raw.indexOf("=");
        if (eq <= 0) { return null; }
        name = trim(raw.slice(0, eq));
        value = trim(raw.slice(eq + 1));
      } else {
        name = one.name;
        value = one.value;
        rest = one.attrs || {};
      }
    } else if (raw && typeof raw === "object") {
      name = str(raw.name || "", 128);
      value = raw.value === null || raw.value === undefined ? "" : String(raw.value);
      rest = raw;
    } else {
      return null;
    }
    if (!name) { return null; }
    const bits = valueBits(value);
    return {
      name: str(name, 128),
      value: str(value, 4096),
      domain: str(get(rest, "domain", ""), 255),
      path: str(get(rest, "path", ""), 1024),
      expires: str(get(rest, "expires", ""), 64),
      httpOnly: !!(get(rest, "httponly", false) || get(rest, "httpOnly", false)),
      secure: !!get(rest, "secure", false),
      sameSite: str(get(rest, "samesite", "") || get(rest, "sameSite", "") || "", 40),
      source: str(sourceLabel || "cookie", 20),
      valueMasked: bits.valueMasked,
      valueHash: bits.valueHash,
      valueLen: bits.valueLen,
    };
  };

  const harCookies = (list, sourceLabel) => {
    const out = [];
    if (Array.isArray(list)) {
      for (const raw of list.slice(0, 300)) {
        const one = harCookieOne(raw, sourceLabel);
        if (one) { out.push(one); }
      }
    } else if (typeof list === "string") {
      for (const piece of list.split(/;\s*/).slice(0, 300)) {
        const eq = piece.indexOf("=");
        if (eq <= 0) { continue; }
        const one = harCookieOne({ name: trim(piece.slice(0, eq)), value: trim(piece.slice(eq + 1)) }, sourceLabel);
        if (one) { out.push(one); }
      }
    } else if (list && typeof list === "object") {
      for (const k of Object.keys(list).slice(0, 300)) {
        const one = harCookieOne({ name: k, value: list[k] }, sourceLabel);
        if (one) { out.push(one); }
      }
    }
    return out;
  };

  const harQueryList = (rawList, requestUrl) => {
    const out = [];
    const pushPair = (name, value, rawName, rawValue) => {
      if (out.length >= MAX_PARAMS) { return; }
      const p = makeParam(name, value, rawName, rawValue, "query");
      if (p.name) { out.push(p); }
    };
    if (Array.isArray(rawList) && rawList.length) {
      for (const q of rawList.slice(0, MAX_PARAMS)) {
        if (!q) { continue; }
        if (typeof q === "string") {
          const eq = q.indexOf("=");
          if (eq > 0) { pushPair(decodePercent(q.slice(0, eq)), decodePercent(q.slice(eq + 1)), q.slice(0, eq), q.slice(eq + 1)); }
        } else if (typeof q === "object") {
          const name = str(q.name === undefined || q.name === null ? "" : q.name, 200);
          let value = q.value === undefined || q.value === null ? "" : String(q.value);
          if (value.length > 8192) { value = value.slice(0, 8192); }
          if (name) { pushPair(name, value, name, value); }
        }
      }
    }
    if (!out.length && requestUrl) {
      const parsed = parseQueryPairs(queryPartOf(requestUrl), "query");
      for (const p of parsed) { if (out.length < MAX_PARAMS) { out.push(p); } }
    }
    return out;
  };

  const parseHar = (json, ctx) => {
    const warnings = Array.isArray(ctx && ctx.warnings) ? ctx.warnings : [];
    const base = Object.assign({}, ctx && typeof ctx === "object" ? ctx : {}, {
      warnings,
      counters: (ctx && ctx.counters && typeof ctx.counters === "object") ? ctx.counters : { findings: 0, urls: 0, headers: 0 },
    });
    const c = baseCtx({ id: "har" }, base);
    const result = {
      entries: [], urls: [], warnings,
      pages: [], creator: null, browser: null, version: "",
      truncated: false, entryCount: 0, totalEntries: 0,
    };
    try {
      let doc = json;
      if (typeof json === "string") {
        let text = json;
        if (text.length > LIMITS.bytes) {
          warn(c, "HAR text was larger than the archive byte limit; only its start was parsed.");
          text = text.slice(0, LIMITS.bytes);
          result.truncated = true;
        }
        doc = EvilShared.tryJson(text.replace(/^\uFEFF/, ""));
        if (doc === null) { warn(c, "HAR text was not valid JSON."); return result; }
      } else if (json instanceof Uint8Array || json instanceof ArrayBuffer || ArrayBuffer.isView(json)) {
        let b = bytesOf(json);
        if (b.length > LIMITS.bytes) {
          warn(c, "HAR file was larger than the archive byte limit; only its start was parsed.");
          b = b.subarray(0, LIMITS.bytes);
          result.truncated = true;
        }
        const text = EvilShared.decode(b, "utf-8").replace(/^\uFEFF/, "");
        doc = EvilShared.tryJson(text);
        if (doc === null) { warn(c, "HAR file was not valid JSON."); return result; }
      }
      if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
        warn(c, "HAR input was not a JSON object.");
        return result;
      }
      const log = doc.log && typeof doc.log === "object" ? doc.log : doc;
      const rawEntries = Array.isArray(log.entries) ? log.entries : Array.isArray(doc.entries) ? doc.entries : null;
      if (!rawEntries) { warn(c, "HAR had no log.entries array."); return result; }
      result.version = str(log.version || doc.version || "", 20);
      if (log.creator && typeof log.creator === "object") {
        result.creator = {
          name: str(log.creator.name || "", 120),
          version: str(log.creator.version || "", 60),
          comment: str(log.creator.comment || "", 200),
        };
      }
      if (log.browser && typeof log.browser === "object") {
        result.browser = {
          name: str(log.browser.name || "", 120),
          version: str(log.browser.version || "", 60),
        };
      }
      const allUrls = [];
      // Pages: title is masked, id and timing are kept.
      if (Array.isArray(log.pages)) {
        const pages = log.pages.slice(0, 500);
        if (log.pages.length > 500) {
          warn(c, `HAR listed ${log.pages.length} pages; the first 500 were kept.`);
          result.truncated = true;
        }
        for (let i = 0; i < pages.length; i++) {
          const p = pages[i];
          if (!p || typeof p !== "object") { continue; }
          const title = str(p.title === null || p.title === undefined ? "" : p.title, 512);
          const pageTimings = p.pageTimings && typeof p.pageTimings === "object" ? p.pageTimings : {};
          const timings = {};
          for (const k of ["onContentLoad", "onLoad", "_startRender", "_DOMContentLoadedEventEnd", "_loadEventEnd"]) {
            if (Number.isFinite(pageTimings[k])) { timings[k] = pageTimings[k]; }
          }
          const page = {
            index: i,
            id: str(p.id || "", 120),
            startedDateTime: str(p.startedDateTime || "", 40),
            titleMasked: title ? EvilShared.mask(title) : "",
            titleHash: title ? EvilShared.hashSync(title) : "",
            titleLen: title.length,
            pageTimings: timings,
          };
          result.pages.push(page);
          if (title && /https?:\/\//i.test(title)) {
            for (const h of extractText(title, c, "plain")) { allUrls.push(h); page.urls = (page.urls || []).concat([h]); }
          }
        }
      }
      if (rawEntries.length > MAX_HAR_ENTRIES) {
        warn(c, `HAR has ${rawEntries.length} entries; only the first ${MAX_HAR_ENTRIES} were inspected.`);
        result.truncated = true;
      }
      result.totalEntries = rawEntries.length;
      const entryState = { truncated: false };
      for (let i = 0; i < rawEntries.length && i < MAX_HAR_ENTRIES; i++) {
        if (overBudget(c)) { warn(c, "Time budget ran out during the HAR parse."); result.truncated = true; break; }
        const raw = rawEntries[i];
        if (!raw || typeof raw !== "object") {
          warn(c, `HAR entry ${i + 1} was not an object.`);
          continue;
        }
        const rq = raw.request && typeof raw.request === "object" ? raw.request : {};
        const rs = raw.response && typeof raw.response === "object" ? raw.response : {};
        const entryUrls = [];
        const addUrlHits = (hits) => {
          for (const h of hits) {
            if (!h || !h.url) { continue; }
            if (entryUrls.length < 1500) { entryUrls.push(h); }
            if (allUrls.length < 20000) { allUrls.push(h); }
          }
        };
        const requestUrl = str(rq.url === null || rq.url === undefined ? "" : rq.url, 16384);
        const method = lowMethod(rq.method);
        const reqHeaders = harHeaders(rq.headers, `HAR entry ${i + 1} request`, c, entryState);
        const rqHeaderGet = (name) => {
          const want = lower(name);
          for (const h of reqHeaders) { if (lower(h.name) === want) { return h.value; } }
          return "";
        };
        const queryString = harQueryList(rq.queryString, requestUrl);
        const reqCookies = harCookies(rq.cookies, "cookie");
        const cookieHeader = rqHeaderGet("cookie");
        if (cookieHeader) {
          for (const one of harCookies(cookieHeader, "cookie")) {
            if (!reqCookies.some((x) => x.name === one.name && x.value === one.value)) { reqCookies.push(one); }
          }
        }
        if (requestUrl) {
          const hit = normHit({ url: requestUrl, raw: requestUrl, start: 0, end: requestUrl.length, how: "header" }, "header");
          if (hit) { addUrlHits([hit]); }
        }
        // Query values can themselves hold URLs.
        for (const p of queryString.slice(0, 200)) {
          if (/https?(?:%3A|:)|%2F%2F|mailto:/i.test(p.value) && p.value.length <= 4096) {
            addUrlHits(extractText(p.value, c, "nested"));
          }
        }
        // Post data.
        let postData = null;
        let postParams = [];
        if (rq.postData !== undefined && rq.postData !== null) {
          const pd = typeof rq.postData === "string" ? { text: rq.postData } : (typeof rq.postData === "object" ? rq.postData : null);
          if (pd) {
            const mimeType = str(pd.mimeType || rqHeaderGet("content-type") || "", 160);
            let text = pd.text === null || pd.text === undefined ? "" : String(pd.text);
            const textTruncated = text.length > HAR_TEXT_CAP;
            if (textTruncated) {
              text = text.slice(0, HAR_TEXT_CAP);
              entryState.truncated = true;
            }
            postData = { mimeType, text, textTruncated, params: [], files: [] };
            const analysis = analyzeHarBody(mimeType, text, c);
            for (const p of analysis.params) { if (postParams.length < 1000) { postParams.push(p); } }
            postData.files = analysis.files;
            addUrlHits(analysis.urls);
            // HAR sometimes records parsed form parameters separately.
            if (Array.isArray(pd.params)) {
              for (const fp of pd.params.slice(0, 200)) {
                if (!fp || typeof fp !== "object") { continue; }
                const name = str(fp.name || "", 200);
                const value = str(fp.value === null || fp.value === undefined ? "" : fp.value, 8192);
                const fileName = str(fp.fileName || "", 512);
                if (fileName) {
                  if (postData.files.length < 200) {
                    postData.files.push({ field: name, filenameMasked: maskFileName(fileName), filenameHash: EvilShared.hashSync(fileName), contentType: str(fp.contentType || "", 120), size: value.length });
                  }
                } else if (name) {
                  const row = makeParam(name, value, name, value, "post");
                  postParams.push(row);
                }
              }
            }
            postData.params = postParams;
          }
        }
        // Response headers, cookies, redirect.
        const resHeaders = harHeaders(rs.headers, `HAR entry ${i + 1} response`, c, entryState);
        const headerGet = (headers, name) => {
          const want = lower(name);
          for (const h of headers) { if (lower(h.name) === want) { return h.value; } }
          return "";
        };
        const resCookies = harCookies(rs.cookies, "set-cookie");
        for (const sc of resHeaders) {
          if (lower(sc.name) !== "set-cookie") { continue; }
          const one = harCookieOne(sc.value, "set-cookie");
          if (one && !resCookies.some((x) => x.name === one.name && x.value === one.value)) { resCookies.push(one); }
        }
        let redirectURL = str(rs.redirectURL === null || rs.redirectURL === undefined ? "" : rs.redirectURL, 8192);
        const locationHeader = headerGet(resHeaders, "location");
        if (!redirectURL && locationHeader) { redirectURL = str(locationHeader, 8192); }
        if (redirectURL) {
          let resolved = redirectURL;
          if (requestUrl && !/^[a-z][a-z0-9+.-]*:/i.test(redirectURL)) {
            const p = parseUrl(redirectURL, requestUrl);
            if (p && p.valid) { resolved = p.href; }
          }
          const rHit = normHit({ url: resolved, raw: redirectURL, start: 0, end: redirectURL.length, how: "header" }, "header");
          if (rHit) { addUrlHits([rHit]); }
          for (const p of parseQueryPairs(queryPartOf(resolved), "redirect")) {
            if (postParams.length < MAX_PARAMS) { postParams.push(p); }
          }
        }
        // URLs hidden in interesting headers.
        const headerUrlNames = /^(?:location|referer|origin|link|refresh|content-location|content-base|x-original-url|x-rewrite-url|x-debug-token-link|access-control-allow-origin|report-to|nel|www-authenticate|proxy-authenticate|content-security-policy|content-security-policy-report-only)$/;
        for (const h of reqHeaders.concat(resHeaders)) {
          if (!headerUrlNames.test(lower(h.name))) { continue; }
          addUrlHits(extractHeader(h.value, c, h.name));
        }
        // Response content.
        let contentOut = null;
        if (rs.content && typeof rs.content === "object") {
          const rc = rs.content;
          let text = rc.text === null || rc.text === undefined ? "" : String(rc.text);
          const textTruncated = text.length > HAR_TEXT_CAP;
          if (textTruncated) { text = text.slice(0, HAR_TEXT_CAP); entryState.truncated = true; }
          const mimeType = str(rc.mimeType || headerGet(resHeaders, "content-type") || "", 160);
          contentOut = {
            size: num(rc.size, text.length),
            mimeType,
            text,
            textTruncated,
          };
          if (rc.encoding && lower(rc.encoding) !== "base64" && String(rc.encoding).length <= 40) { contentOut.encoding = str(rc.encoding, 40); }
          if (text) {
            const analysis = analyzeHarBody(mimeType, text, c);
            addUrlHits(analysis.urls);
          }
        }
        // _initiator: where the browser says the request came from.
        let initiator = null;
        const init = raw._initiator && typeof raw._initiator === "object" ? raw._initiator : null;
        if (init) {
          initiator = {
            type: str(init.type || "", 40),
            lineNumber: Number.isFinite(init.lineNumber) ? init.lineNumber : null,
            columnNumber: Number.isFinite(init.columnNumber) ? init.columnNumber : null,
            url: str(init.url || "", 8192),
          };
          if (initiator.url) {
            addUrlHits(extractText(initiator.url, c, "plain"));
          }
          if (init.stack && typeof init.stack === "object" && Array.isArray(init.stack.callFrames)) {
            initiator.stack = { description: str(init.stack.description || "", 80), callFrames: [] };
            for (const fr of init.stack.callFrames.slice(0, 25)) {
              if (!fr || typeof fr !== "object") { continue; }
              const frame = {
                functionName: str(fr.functionName || "", 120),
                url: str(fr.url || "", 8192),
                lineNumber: Number.isFinite(fr.lineNumber) ? fr.lineNumber : null,
                columnNumber: Number.isFinite(fr.columnNumber) ? fr.columnNumber : null,
              };
              initiator.stack.callFrames.push(frame);
              if (frame.url) { addUrlHits(extractText(frame.url, c, "plain")); }
            }
          }
          if (typeof init.parent === "object" && init.parent) {
            initiator.parent = { type: str(init.parent.type || "", 40), url: str(init.parent.url || "", 4096) };
            if (initiator.parent.url) { addUrlHits(extractText(initiator.parent.url, c, "plain")); }
          }
        }
        const timings = {};
        if (raw.timings && typeof raw.timings === "object") {
          for (const k of Object.keys(raw.timings).slice(0, 20)) {
            if (Number.isFinite(raw.timings[k])) { timings[str(k, 40)] = raw.timings[k]; }
          }
        }
        const request = {
          method,
          url: requestUrl,
          httpVersion: str(rq.httpVersion || "", 20),
          headers: reqHeaders,
          queryString: queryString.map((p) => ({
            name: p.name, value: p.value, rawName: p.rawName, rawValue: p.rawValue,
            valueMasked: p.valueMasked, valueHash: p.valueHash, valueLen: p.valueLen,
          })),
          cookies: reqCookies,
          headersSize: num(rq.headersSize, -1),
          bodySize: num(rq.bodySize, -1),
        };
        if (postData) { request.postData = postData; }
        const response = {
          status: num(rs.status, 0),
          statusText: str(rs.statusText || "", 200),
          httpVersion: str(rs.httpVersion || "", 20),
          headers: resHeaders,
          cookies: resCookies,
          redirectURL,
          headersSize: num(rs.headersSize, -1),
          bodySize: num(rs.bodySize, -1),
          _transferSize: num(rs._transferSize, -1),
        };
        if (contentOut) { response.content = contentOut; }
        const entry = {
          index: i,
          startedDateTime: str(raw.startedDateTime || "", 40),
          time: num(raw.time, 0),
          request,
          response,
          cache: raw.cache && typeof raw.cache === "object" ? { beforeRequest: null, afterRequest: null } : {},
          timings,
          serverIPAddress: str(raw.serverIPAddress || "", 64),
          connection: str(raw.connection || "", 80),
          pageref: str(raw.pageref || "", 120),
          _initiator: initiator,
          urls: dedupeHits(entryUrls),
        };
        if (raw.comment) { entry.comment = str(raw.comment, 200); }
        result.entries.push(entry);
      }
      if (entryState.truncated) { result.truncated = true; }
      result.entryCount = result.entries.length;
      result.urls = dedupeHits(allUrls);
      if (!result.entries.length) { warn(c, "HAR had no usable entries."); }
    } catch (e) {
      warn(c, `HAR parse stopped early: ${oneLine(e && e.message, 140)}`);
      result.truncated = true;
    }
    return result;
  };

  const lowMethod = (v) => {
    const s = str(v === null || v === undefined ? "" : v, 20).trim().toUpperCase();
    return s || "GET";
  };

  const analyzeHarBody = (mimeType, text, c) => {
    const out = { params: [], files: [], urls: [] };
    if (!text) { return out; }
    try {
      const bytes = EvilShared.utf8(text.slice(0, MAX_BODY_SCAN));
      const info = analyzeHttpBody(bytes, mimeType || "", c, { storeCap: 0 });
      out.params = info.params;
      out.files = info.files;
      out.urls = info.urls;
      if (!info.params.length && info.structured === "form") { out.params = info.params; }
    } catch (e) {
      warn(c, `A HAR body could not be parsed: ${oneLine(e && e.message, 120)}`);
    }
    return out;
  };

  // ==========================================================================
  // 7. Access logs
  // Combined and common log lines: host, ident, user, [timestamp], "METHOD
  // target HTTP/x", status, bytes, then optional quoted referer and
  // user-agent. The line is tokenized by hand and every quoted field has a
  // length cap, so no regular expression runs over attacker-supplied text.
  // ==========================================================================
  const accessQuote = (line, at) => {
    if (line.charCodeAt(at) !== 34) { return null; }
    let value = "";
    let i = at + 1;
    let guard = 0;
    while (i < line.length && guard++ < 16384) {
      const ch = line[i];
      if (ch === "\\" && i + 1 < line.length) {
        const n = line[i + 1];
        value += n === "n" ? "\n" : n === "t" ? "\t" : n === "r" ? "\r" : n;
        i += 2;
        continue;
      }
      if (ch === '"') { return { value: str(value, 16384), next: i + 1 }; }
      value += ch;
      i++;
    }
    return null;
  };

  const parseAccessLine = (line, lineNo) => {
    const n = line.length;
    // Find the quoted request field. Skip tokens that are not requests.
    let at = 0, tries = 0, req = null;
    let quoteStart = -1, quoteEnd = -1;
    while (at < n && tries++ < 60) {
      const q = line.indexOf('"', at);
      if (q < 0) { break; }
      const parsed = accessQuote(line, q);
      if (!parsed) { break; }
      const content = parsed.value;
      const rm = /^([A-Z]{3,10})[ \t]+(\S{1,8192})[ \t]+(HTTP\/\d(?:\.\d)?)$/.exec(content);
      if (rm) {
        req = { method: rm[1].toUpperCase(), target: str(rm[2], 8192), protocol: rm[3], raw: content };
        quoteStart = q;
        quoteEnd = parsed.next;
        break;
      }
      at = parsed.next;
    }
    if (!req) { return null; }
    const pre = line.slice(0, quoteStart);
    // Timestamp sits in [...] between the identity fields and the request.
    let timestamp = "";
    let prefixText = pre;
    const tsOpen = pre.lastIndexOf("[");
    if (tsOpen >= 0) {
      const tsClose = pre.indexOf("]", tsOpen + 1);
      if (tsClose > tsOpen && tsClose - tsOpen <= 80) {
        timestamp = str(trim(pre.slice(tsOpen + 1, tsClose)), 80);
        prefixText = pre.slice(0, tsOpen);
      }
    }
    const preTokens = prefixText.trim().split(/[ \t]+/).filter(Boolean);
    let server = "", clientIp = "", ident = "", user = "";
    if (preTokens.length >= 4) {
      server = str(preTokens[preTokens.length - 4], 255);
      clientIp = str(preTokens[preTokens.length - 3], 64);
      ident = str(preTokens[preTokens.length - 2], 128);
      user = str(preTokens[preTokens.length - 1], 200);
    } else if (preTokens.length === 3) {
      clientIp = str(preTokens[0], 64);
      ident = str(preTokens[1], 128);
      user = str(preTokens[2], 200);
    } else if (preTokens.length === 2) {
      clientIp = str(preTokens[0], 64);
      user = str(preTokens[1], 200);
    } else if (preTokens.length === 1) {
      clientIp = str(preTokens[0], 64);
    }
    if (ident === "-") { ident = ""; }
    if (user === "-") { user = ""; }
    let p = quoteEnd;
    const skipWs = () => { while (p < n && (line[p] === " " || line[p] === "\t")) { p++; } };
    const token = () => {
      skipWs();
      let start = p;
      while (p < n && line[p] !== " " && line[p] !== "\t") { p++; }
      return line.slice(start, p);
    };
    skipWs();
    let statusTok = token();
    let bytesTok = token();
    // Some servers log the status after a "-" placeholder or an extra field;
    // if the first token is not a status, look one token ahead.
    if (!/^(?:\d{3}|-)$/.test(statusTok) && /^\d{3}$/.test(bytesTok)) {
      statusTok = bytesTok;
      bytesTok = token();
    }
    const status = /^\d{3}$/.test(statusTok) ? parseInt(statusTok, 10) : 0;
    const bytes = /^\d{1,15}$/.test(bytesTok) ? parseInt(bytesTok, 10) : (/^-$/.test(bytesTok) ? 0 : -1);
    skipWs();
    let referer = "", userAgent = "", extra = "";
    if (p < n && line[p] === '"') {
      const q = accessQuote(line, p);
      if (q) { referer = q.value; p = q.next; }
    } else if (p < n) {
      const tok = token();
      if (tok && tok !== "-") { referer = tok; }
    }
    skipWs();
    if (p < n && line[p] === '"') {
      const q = accessQuote(line, p);
      if (q) { userAgent = q.value; p = q.next; }
    } else if (p < n) {
      const tok = token();
      if (tok && tok !== "-") { userAgent = tok; }
    }
    skipWs();
    if (p < n) { extra = str(line.slice(p, p + 500), 500); }
    if (referer === "-") { referer = ""; }
    if (userAgent === "-") { userAgent = ""; }
    const target = req.target;
    const qIdx = target.indexOf("?");
    const hashIdx = target.indexOf("#");
    const cut = hashIdx >= 0 ? hashIdx : target.length;
    const pathOnly = qIdx >= 0 ? target.slice(0, qIdx) : target.slice(0, cut);
    const query = qIdx >= 0 ? target.slice(qIdx + 1, cut) : "";
    const params = parseQueryPairs(query, "query");
    const refererParams = referer ? parseQueryPairs(queryPartOf(referer), "referer") : [];
    const urls = [];
    const addUrl = (u, raw, how) => {
      if (!u) { return; }
      const trimmed = trim(u);
      if (!/^(?:https?:)?\/\//i.test(trimmed) && !/^mailto:/i.test(trimmed)) { return; }
      const h = normHit({ url: trimmed, raw: raw || trimmed, start: null, end: null, how: how || "header" }, how || "header");
      if (h) { urls.push(h); }
    };
    if (/^https?:\/\//i.test(target)) { addUrl(target, target, "header"); }
    if (referer) {
      addUrl(referer, referer, "header");
      for (const h of extractText(referer.slice(0, 16384), null, "plain")) { urls.push(h); }
    }
    if (userAgent) {
      for (const h of extractText(userAgent.slice(0, 4096), null, "plain")) { urls.push(h); }
    }
    if (target.slice(0, 2) === "//" && server) { addUrl(`http:${target}`, target, "header"); }
    const format = timestamp && userAgent ? "combined" : timestamp ? "common" : "unknown";
    return {
      line: lineNo,
      format,
      server: server && server !== clientIp ? server : "",
      clientIp,
      ident,
      user,
      timestamp,
      method: req.method,
      target,
      path: str(pathOnly, 4096),
      query: str(query, 8192),
      protocol: req.protocol,
      url: /^https?:\/\//i.test(target) ? str(target, 8192) : str(target, 8192),
      status,
      bytes,
      referer: str(referer, 8192),
      userAgent: str(userAgent, 2048),
      extra: str(extra, 500),
      params,
      refererParams,
      urls: dedupeHits(urls),
    };
  };

  const parseAccessLog = (text) => {
    const out = [];
    try {
      let s = "";
      if (typeof text === "string") { s = text; }
      else if (text instanceof Uint8Array || text instanceof ArrayBuffer || ArrayBuffer.isView(text)) {
        const b = bytesOf(text);
        s = EvilShared.decode(b.subarray(0, LIMITS.bytes), "utf-8");
      } else {
        return out;
      }
      if (s.length > LIMITS.bytes) { s = s.slice(0, LIMITS.bytes); }
      if (!s) { return out; }
      const lines = s.split(/\r\n|\n|\r/);
      const cap = Math.min(lines.length, MAX_LOG_LINES);
      for (let i = 0; i < cap && out.length < MAX_LOG_LINES; i++) {
        const rawLine = lines[i];
        if (!rawLine || rawLine.length < 10 || rawLine.length > 16384) { continue; }
        const line = rawLine.trim();
        if (!line || line[0] === "#") { continue; }
        const hit = parseAccessLine(line, i + 1);
        if (hit) { out.push(hit); }
      }
    } catch { /* a log reader that throws is worse than one that returns less */ }
    return out;
  };

  // ------------------------------------------------------------------ export
  return Object.freeze({
    VERSION,
    // required API
    scanHeaders,
    scanAttachment,
    parseHttp,
    parseHar,
    parseAccessLog,
    scanCookies,
    scanLinkHeader,
    scanCsp,
    // building blocks shared with tests and the lead
    parseUrl,
    parseQueryPairs,
    readZip,
    readZipEntry,
    inflateRaw,
    unzlib,
    ungzip,
  });
})();
