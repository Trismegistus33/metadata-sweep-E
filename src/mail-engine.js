// ==========================================================================
// EVIL MAIL — the orchestrator
// Sniffs an archive, hands the bytes to the MIME reader, the URL extractors,
// the classifier and the attachment readers, then folds everything into one
// record shaped like the base engine's, with a mail wing added.
// Nothing here fetches, resolves or opens anything. Every loop has a ceiling.
// ==========================================================================
const EvilMail = (() => {
  "use strict";

  const L = EvilShared.LIMITS;

  // The four archive kinds this module owns. "email" is the public word for
  // an .eml; "eml" stays the internal word so the mail record reads plainly.
  const KIND = Object.freeze({
    eml: { detected: "email", label: "Email message", family: "document", word: "email message" },
    mhtml: { detected: "mhtml", label: "MIME web archive", family: "document", word: "MIME web archive" },
    http: { detected: "http", label: "HTTP exchange", family: "text", word: "HTTP exchange" },
    har: { detected: "har", label: "HAR archive", family: "text", word: "HAR archive" },
  });

  const BASE_RANK = { high: 0, note: 1, info: 2, ok: 3 };
  const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
  const CLOCK_MS = L.timeMs;

  // ---------------------------------------------------------------- namespaces
  // The modules before this one are consts in the same IIFE. Reading them
  // through typeof keeps a half-built test harness from throwing at load time.
  const mimeNs = () => (typeof EvilMime !== "undefined" ? EvilMime : null);
  const urlsNs = () => (typeof EvilUrls !== "undefined" ? EvilUrls : null);
  const classNs = () => (typeof EvilClassify !== "undefined" ? EvilClassify : null);
  const ingestNs = () => (typeof EvilIngest !== "undefined" ? EvilIngest : null);

  const isFn = (v) => typeof v === "function";
  const list = (v) => (Array.isArray(v) ? v : v === null || v === undefined ? [] : [v]);
  const str = (v, n = 400) => EvilShared.visible(v === null || v === undefined ? "" : String(v), n);
  const num = (v, fallback = 0) => (Number.isFinite(+v) ? +v : fallback);

  // Calls the first function that exists and does not throw. ran tells the
  // caller whether a namespace was actually there, which is how the fallback
  // readers know whether they are allowed to speak.
  const tryEach = (ns, names, args) => {
    if (!ns) { return { ran: false, value: null, error: null }; }
    let ran = false, error = null;
    for (const name of names) {
      if (!isFn(ns[name])) { continue; }
      ran = true;
      try { return { ran, value: ns[name](...args), error: null }; }
      catch (e) { error = e; }
    }
    return { ran, value: null, error };
  };

  // Calls every alias that exists and keeps the answers. Used where the
  // modules may expose the same idea under two names; duplicates are cheap
  // because findings and URLs are deduped later.
  const tryAll = (ns, names, args) => {
    if (!ns) { return { ran: false, values: [] }; }
    let ran = false;
    const values = [];
    for (const name of names) {
      if (!isFn(ns[name])) { continue; }
      ran = true;
      try { values.push(ns[name](...args)); } catch { /* one alias failing must not hide the others */ }
    }
    return { ran, values };
  };

  const findingsOf = (v) => {
    if (!v) { return []; }
    if (Array.isArray(v)) { return v.filter((x) => x && typeof x === "object" && !Array.isArray(x)); }
    if (typeof v === "object") {
      for (const key of ["findings", "items", "results"]) {
        if (Array.isArray(v[key])) { return v[key].filter((x) => x && typeof x === "object"); }
      }
      if (v.severity || v.rule || v.category) { return [v]; }
    }
    return [];
  };

  const urlsOf = (v) => {
    if (!v) { return []; }
    if (Array.isArray(v)) { return v; }
    if (typeof v === "object") {
      for (const key of ["urls", "hits", "links"]) { if (Array.isArray(v[key])) { return v[key]; } }
      if (v.url || v.href) { return [v]; }
    }
    return [];
  };

  // ---------------------------------------------------------------- sniffing
  const normalizeKind = (kind) => {
    const k = EvilShared.lower(kind || "").replace(/^\./, "");
    if (k === "eml" || k === "email" || k === "rfc822" || k === "message") { return "eml"; }
    if (k === "mhtml" || k === "mht" || k === "mime-html") { return "mhtml"; }
    if (k === "http" || k === "raw-http" || k === "http-dump") { return "http"; }
    if (k === "har" || k === "har-json") { return "har"; }
    return null;
  };

  // The last resort, used only when EvilMime has no opinion or is not loaded.
  // It reads signatures, not mail: enough to refuse a JPEG and to route an
  // archive to the right reader.
  const sniffFallback = (bytes, meta) => {
    if (!bytes || !bytes.length) { return null; }
    const head = EvilShared.latin1(bytes.subarray(0, Math.min(bytes.length, 8192)));
    if (/^\s*(?:HTTP\/\d(?:\.\d)?\s+\d{3}|(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP\/\d)/i.test(head)) { return "http"; }
    const trim = head.replace(/^\uFEFF/, "").replace(/^\s+/, "");
    if (trim[0] === "{" || trim[0] === "[") {
      const json = EvilShared.tryJson(EvilShared.decode(bytes.subarray(0, Math.min(bytes.length, L.partText)), "utf-8"));
      if (json && (json.log || json.entries || json.har)) { return "har"; }
    }
    const headerish = /^(?:From|Return-Path|Received|Date|Message-ID|MIME-Version|Subject|To|Cc|Bcc|Content-Type|Content-Transfer-Encoding|Content-Disposition|List-Unsubscribe|DKIM-Signature):/im.test(head);
    if (headerish) {
      const name = EvilShared.lower(meta && meta.name || "");
      if (/multipart\/related/i.test(head) || /content-location:/i.test(head) || /\.mhtml?$|\.mht$/i.test(name)) { return "mhtml"; }
      return "eml";
    }
    if (/^mime-version:/im.test(head) && /^content-type:\s*multipart\//im.test(head)) { return "mhtml"; }
    return null;
  };

  const sniffKind = (bytes, meta) => {
    const ns = mimeNs();
    if (ns) {
      const call = tryEach(ns, ["sniff", "detect", "kind"], [bytes, meta || {}]);
      if (call.ran && !call.error) {
        // The MIME reader's answer is final either way. A null from it means
        // "not one of ours", and this module's three regexes have no business
        // overruling that.
        if (call.value === null || call.value === undefined || call.value === false) { return null; }
        const k = typeof call.value === "string" ? call.value : call.value.kind || call.value.detected || call.value.type;
        return normalizeKind(k);
      }
      // It threw. Fall through to the signature reader rather than lose the file.
    }
    return sniffFallback(bytes, meta);
  };

  // ---------------------------------------------------------------- urls
  const pairOf = (p) => ({
    name: str(p && (p.name ?? p.key ?? p.param), 120),
    value: p ? String(p.value ?? p.val ?? "") : "",
    rawName: str(p && (p.rawName ?? p.name ?? p.key ?? p.param), 120),
    rawValue: p ? String(p.rawValue ?? p.value ?? p.val ?? "") : "",
  });

  const blankUrl = (href) => ({
    href: str(href, 2000), scheme: "", host: "", port: "", path: "", query: "", fragment: "",
    params: [], hashParams: [], valid: false,
  });

  const normalizeParsed = (p, fallbackHref) => {
    if (!p || typeof p !== "object") { return blankUrl(fallbackHref); }
    const href = str(p.href || p.url || fallbackHref, 2000);
    const params = list(p.params || p.queryParams || p.query).map(pairOf).filter((x) => x.name || x.value);
    const hashParams = list(p.hashParams || p.fragmentParams).map(pairOf).filter((x) => x.name || x.value);
    return {
      href,
      scheme: str(p.scheme || p.protocol || "", 20).replace(/:$/, ""),
      host: str(p.host || p.hostname || "", 200),
      port: str(p.port || "", 8),
      path: str(p.path || p.pathname || "", 500),
      query: str(p.query || p.search || "", 2000),
      fragment: str(p.fragment || p.hash || "", 500),
      params, hashParams,
      valid: p.valid !== false && !!href,
    };
  };

  const parseUrl = (href, base) => {
    const raw = String(href || "").trim();
    if (!raw) { return blankUrl(raw); }
    const ns = urlsNs();
    if (ns) {
      const call = tryEach(ns, ["parse", "parseUrl", "url"], [raw, base || null]);
      if (call.ran && call.value && typeof call.value === "object") {
        const parsed = normalizeParsed(call.value, raw);
        if (parsed.valid) { return parsed; }
      }
    }
    const u = EvilShared.urlOf(raw, base || null);
    if (!u) { return blankUrl(raw); }
    const params = [];
    try { for (const [name, value] of u.searchParams) { params.push({ name, value, rawName: name, rawValue: value }); } } catch { /* a broken query is still a URL */ }
    const hashParams = [];
    const hash = u.hash.replace(/^#/, "");
    if (hash && hash.includes("=")) {
      for (const bit of hash.split("&")) {
        const i = bit.indexOf("=");
        if (i > 0) { hashParams.push({ name: bit.slice(0, i), value: bit.slice(i + 1), rawName: bit.slice(0, i), rawValue: bit.slice(i + 1) }); }
      }
    }
    return {
      href: u.href,
      scheme: u.protocol.replace(/:$/, ""),
      host: u.hostname,
      port: u.port,
      path: u.pathname,
      query: u.search,
      fragment: u.hash,
      params, hashParams,
      valid: true,
    };
  };

  const urlKey = (parsed) => {
    if (!parsed || !parsed.valid) { return `raw:${EvilShared.lower(parsed && parsed.href || "")}`; }
    try {
      const u = new URL(parsed.href);
      u.hash = "";
      return EvilShared.canonicalUrl(u.href) || u.href;
    } catch { return parsed.href; }
  };

  // The local scrub is always applied, even after the base engine's
  // cleanAddress. A stub or an older base that passes the address through
  // unchanged must not be able to put a token back into the record.
  const localScrubUrl = (value) => {
    let s = String(value || "");
    s = s.replace(/^([a-z][a-z0-9+.-]*:\/\/)([^/@\s]+)@/i, (m, head, user) => {
      const i = user.indexOf(":");
      return `${head}${i >= 0 ? `${user.slice(0, i)}:[removed]` : "[removed]"}@`;
    });
    s = s.replace(/;([^/;?#=\s]+)=([^/;?#\s]*)/g, ";$1=[removed]");
    s = s.replace(/([?&][^=&#\s]+)=([^&#\s]*)/g, "$1=[removed]");
    s = s.replace(/#[\s\S]*$/, (m) => (m.length > 1 ? "#[removed]" : m));
    s = s.replace(/eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)*/g, "[removed]");
    s = s.replace(/(^|\/)([A-Za-z0-9_~-]{32,})(?=\/|$|[?#])/g, (m, lead, seg) => (EvilShared.opaqueShape(seg) ? `${lead}[removed]` : m));
    s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (m) => EvilShared.maskEmail(m));
    return s;
  };

  // What the record may keep: scheme, host and path. Values are gone.
  const redactUrl = (href) => {
    const s = String(href || "");
    if (/^mailto:/i.test(s)) {
      const q = s.indexOf("?"), address = q < 0 ? s.slice(7) : s.slice(7, q);
      return `mailto:${EvilShared.maskEmail(address)}${q < 0 ? "" : "?[removed]"}`;
    }
    let baseClean = s;
    try {
      if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.cleanAddress)) { baseClean = String(MetadataEngine.cleanAddress(s) || s); }
    } catch { /* use the local scrub alone */ }
    return str(localScrubUrl(baseClean), 500);
  };

  const redactTextUrls = (value) => String(value || "").replace(/https?:\/\/[^\s<>"']+/gi, (m) => redactUrl(m));

  const maskEmailText = (value) => String(value || "").replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (m) => EvilShared.maskEmail(m));

  // ---------------------------------------------------------------- findings
  const severityOf = (s) => {
    const v = EvilShared.lower(s || "");
    if (SEVERITIES.has(v)) { return v; }
    if (v === "note" || v === "warn" || v === "warning") { return "medium"; }
    return "info";
  };

  const sourceOf = (part, header = null, offset = null) => ({
    part: part ? str(part.id || part.part || "archive", 80) : "archive",
    header: header ? str(header.name || header, 80) : null,
    offset: Number.isFinite(offset) ? offset : (part && Number.isFinite(part.offset) ? part.offset : null),
    mimeDepth: part && Number.isFinite(part.depth) ? part.depth : 0,
    encoding: part ? str(part.transferEncoding || "", 40) : "",
  });

  // Builds the public finding by hand. The raw value never crosses this line:
  // only the mask, the hash and the length do.
  const normalizeFinding = (f, ctx = {}) => {
    if (!f) { return null; }
    if (Array.isArray(f)) {
      const [severity, rule, title, detail] = f;
      f = { severity, rule, title, detail };
    }
    if (typeof f !== "object") { return null; }
    const parsed = ctx.parsed || null;
    const raw = f.value ?? f.rawValue ?? f.secret ?? null;
    const valueMasked = f.valueMasked || f.masked || (raw !== null ? EvilShared.mask(raw) : "");
    const valueHash = f.valueHash || f.hash || (raw !== null ? EvilShared.hashSync(raw) : "");
    const rule = str(f.rule || f.code || f.id || "mail.finding", 120);
    const category = str(f.category || rule, 120);
    const source = { ...sourceOf(ctx.part, ctx.header, ctx.offset) };
    if (f.source && typeof f.source === "object") {
      for (const key of ["part", "header", "offset", "mimeDepth", "encoding"]) {
        const v = f.source[key];
        // The caller's part wins over a null the classifier did not know to fill.
        if (v !== undefined && v !== null && v !== "") { source[key] = v; }
      }
    }
    const rawText = raw === null || raw === undefined ? "" : String(raw);
    const maskedText = str(valueMasked, 120);
    // A future or swapped classifier rule could echo the raw value in its
    // title, detail or path. Replace it with the mask before it can reach the
    // record. Short values are left alone so ordinary words are not mangled.
    const safe = (value, n) => {
      let s = String(value === null || value === undefined ? "" : value);
      if (rawText.length >= 4) { s = s.split(rawText).join(maskedText || "••••"); }
      return str(s, n);
    };
    return {
      category,
      severity: severityOf(f.severity),
      rule,
      param: str(f.param || f.name || "", 120),
      valueMasked: maskedText,
      valueHash: str(valueHash, 100),
      valueLen: Number.isFinite(f.valueLen) ? f.valueLen : rawText.length,
      scheme: str(f.scheme || (parsed && parsed.scheme) || "", 20),
      host: str(f.host || (parsed && parsed.host) || "", 200),
      path: safe(f.path || (parsed && parsed.path) || "", 300),
      source: {
        part: str(source.part || "archive", 80),
        header: source.header ? str(source.header, 80) : null,
        offset: Number.isFinite(source.offset) ? source.offset : null,
        mimeDepth: Number.isFinite(source.mimeDepth) ? source.mimeDepth : 0,
        encoding: str(source.encoding || "", 40),
      },
      decodedFrom: list(f.decodedFrom).map((x) => str(x, 40)).slice(0, 6),
      confidence: Number.isFinite(f.confidence) ? EvilShared.clamp(f.confidence, 0, 1) : 0.6,
      capability: list(f.capability).map((x) => str(x, 80)).filter(Boolean).slice(0, 8),
      title: safe(f.title || "Sensitive value", 300),
      detail: safe(f.detail || "", 600),
    };
  };

  // ---------------------------------------------------------------- fallback classifier
  // EvilClassify owns the real rules. These fire only when that module is
  // absent or broken, so a half-built page still says something useful.
  const PARAM_RULES = [
    [/^(?:access[_-]?token|id[_-]?token|refresh[_-]?token|auth[_-]?token|bearer|jwt)$/i, "auth.token", "critical", "Login token in a parameter", "A one-click login token. Anyone with the archive can use it."],
    [/^(?:code|auth[_-]?code|otp|magic|login|signin|sign[_-]?in|sso|samlresponse|ticket)$/i, "auth.code", "critical", "One-time code in a parameter", "It may still open an account or finish a sign-in."],
    [/^(?:state|nonce|session|session[_-]?id|sessionid|sid|jsessionid|phpsessid|csrf|xsrf)$/i, "auth.session", "high", "Session or state value", "A session handle. It can stand in for a signed-in browser."],
    [/^(?:password|passwd|pwd|pass)$/i, "auth.password", "critical", "Password in a parameter", "A password should never be in a URL. Treat it as spent."],
    [/^(?:sig|signature|hmac|digest|checksum)$/i, "auth.signature", "high", "Signature in a parameter", "A signature that may still be accepted by the server."],
    [/^(?:x-amz-signature|x-amz-credential|x-amz-security-token|awsaccesskeyid|googleaccessid|signature|expires)$/i, "cloud.signed", "high", "Signed cloud link", "A pre-signed address. It can download or change something until it expires."],
    [/^(?:unsubscribe|unsub|optout|opt[_-]?out|list[_-]?unsubscribe)$/i, "unsubscribe", "medium", "Unsubscribe token", "One click changes this person's mail settings."],
    [/^(?:preference|preferences|prefs|manage|settings|notification)$/i, "preference", "medium", "Preference token", "It opens a settings page that may not ask for a password."],
    [/^(?:email|e-mail|mail|recipient|address)$/i, "pii.email", "low", "Email address in a parameter", "A real address, tied to the archive."],
    [/^(?:phone|mobile|tel)$/i, "pii.phone", "medium", "Phone number in a parameter", "Personal contact details."],
    [/^(?:redirect|return|return[_-]?to|returnto|next|continue|goto|target|dest|destination|url|u)$/i, "redirect", "medium", "Redirect parameter", "A redirect can carry the reader somewhere they did not choose."],
    [/^(?:utm_[a-z]+|fbclid|gclid|mc_eid|_hsenc|_hsmi|ref|referrer|source|campaign)$/i, "tracking", "info", "Tracking parameter", "It says where the click came from, not who clicked."],
    [/^(?:uid|user|userid|user[_-]?id|account|customer|member|subscriber|contact)$/i, "opaque.id", "low", "Account identifier", "It ties the archive to one person."],
    [/^(?:download|file|attachment|invoice|receipt)$/i, "download", "low", "Download parameter", "It names a file the link can fetch."],
    [/^(?:invite|invitation|reset|verify|confirm|activation)$/i, "auth.invite", "high", "Invite or reset token", "It may still let someone into the account."],
  ];

  const VALUE_RULES = [
    [/^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/, "auth.token", "critical", "JWT in a parameter", "A signed login token. Its payload is readable by anyone."],
    [/^AKIA[0-9A-Z]{16}$/, "secret.aws", "critical", "AWS access key", "A long-lived key, if it was not cancelled."],
    [/^AIza[0-9A-Za-z_-]{20,}$/, "secret.google", "high", "Google API key", "A key that may still be allowed to call something."],
    [/^xox[baprs]-/, "secret.slack", "critical", "Slack token", "A workspace token. Revoke it."],
    [/^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/, "secret.github", "critical", "GitHub token", "A code-host token. Revoke it."],
    [/^sk_live_/, "secret.stripe", "critical", "Stripe live key", "A payment key. Revoke it now."],
    [/^-----BEGIN [A-Z ]*PRIVATE KEY-----/, "secret.private-key", "critical", "Private key", "A private key in an archive is a key on the floor."],
    [/^[^@\s]+@[^@\s]+\.[^@\s]+$/, "pii.email", "low", "Email address in a parameter", "A real address, tied to the archive."],
  ];

  const fallbackFinding = (category, severity, rule, title, detail, param, value, parsed, ctx) => ({
    category, severity, rule, param,
    valueMasked: value === null || value === undefined ? "" : EvilShared.mask(value),
    valueHash: value === null || value === undefined ? "" : EvilShared.hashSync(value),
    valueLen: value === null || value === undefined ? 0 : String(value).length,
    scheme: parsed.scheme, host: parsed.host, path: parsed.path,
    source: ctx.source || null, decodedFrom: ctx.decodedFrom || [],
    title, detail,
  });

  const fallbackClassify = (parsed, ctx = {}) => {
    const out = [];
    const pairs = [...parsed.params, ...parsed.hashParams];
    for (const p of pairs) {
      const name = String(p.name || ""), value = String(p.value || "");
      if (!name && !value) { continue; }
      for (const [rx, category, severity, title, detail] of PARAM_RULES) {
        if (rx.test(name)) { out.push(fallbackFinding(category, severity, `param.${category}`, title, detail, name, value, parsed, ctx)); break; }
      }
      for (const [rx, category, severity, title, detail] of VALUE_RULES) {
        if (rx.test(value)) { out.push(fallbackFinding(category, severity, `value.${category}`, title, detail, name, value, parsed, ctx)); break; }
      }
      if (/amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net/i.test(parsed.host) && /signature|credential|token|expires/i.test(name)) {
        out.push(fallbackFinding("cloud.signed", "high", "url.cloud.signed", "Signed cloud link", "A pre-signed address. It can download or change something until it expires.", name, value, parsed, ctx));
      }
    }
    // A long opaque path segment is a token in disguise often enough to say so.
    for (const bit of String(parsed.path || "").split("/")) {
      if (bit.length >= 32 && EvilShared.opaqueShape(bit)) {
        out.push(fallbackFinding("opaque.id", "medium", "path.opaque", "Opaque identifier in the path", "A long random-looking piece. It may be a handle for one account or file.", "", bit, parsed, ctx));
        break;
      }
    }
    return out;
  };

  const HEADER_RULES = [
    [/^authorization$/i, "secret.header", "critical", "Authorization header", "A credential sent with the request. It is still readable here."],
    [/^(?:proxy-authorization|x-api-key|api-key)$/i, "secret.header", "critical", "API credential header", "A key sent with the request."],
    [/^cookie$/i, "auth.session", "high", "Cookie header", "Session handles and preferences, sent as one line."],
    [/^set-cookie$/i, "auth.session", "high", "Set-Cookie header", "The server handed out a session handle."],
    [/^list-unsubscribe$/i, "unsubscribe", "medium", "List-Unsubscribe header", "One-click unsubscribe addresses, with their tokens."],
    [/^list-unsubscribe-post$/i, "unsubscribe", "info", "One-click unsubscribe marker", "It says the unsubscribe link may be used without a page."],
  ];

  const fallbackHeader = (name, value, ctx = {}) => {
    for (const [rx, category, severity, title, detail] of HEADER_RULES) {
      if (rx.test(name)) {
        return [{
          category, severity, rule: `header.${category}`, param: str(name, 120),
          valueMasked: EvilShared.mask(value), valueHash: EvilShared.hashSync(value), valueLen: String(value || "").length,
          source: ctx.source || null, title, detail,
        }];
      }
    }
    return [];
  };

  // ---------------------------------------------------------------- extraction
  const decodeEntities = (value) => String(value || "")
    .replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, "\"").replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]{1,6});/gi, (_, h) => { try { return String.fromCodePoint(Math.min(parseInt(h, 16), 0x10ffff)); } catch { return ""; } })
    .replace(/&#(\d{1,7});/g, (_, d) => { try { return String.fromCodePoint(Math.min(parseInt(d, 10), 0x10ffff)); } catch { return ""; } });

  const schemeOf = (base) => {
    try { return new URL(base).protocol; } catch { return "https:"; }
  };

  const localHits = (text, how, base) => {
    const out = [], seen = new Set();
    const add = (raw, kind = how) => {
      let u = decodeEntities(String(raw || "").trim());
      if (!u || u[0] === "#") { return; }
      if (/^\/\//.test(u) && base) { u = `${schemeOf(base)}${u}`; }
      else if (base && !/^[a-z][a-z0-9+.-]*:/i.test(u) && !/^(?:data|blob|javascript):/i.test(u)) {
        const abs = EvilShared.urlOf(u, base);
        if (abs) { u = abs.href; }
      }
      if (!/^(?:https?:|mailto:)/i.test(u)) { return; }
      const key = `${u}\u0001${raw}`;
      if (seen.has(key)) { return; }
      seen.add(key);
      out.push({ url: u, raw: String(raw || u), how: kind, start: null, end: null, decodedFrom: [], base: base || null });
    };
    const s = String(text || "");
    if (how === "html") {
      for (const m of s.matchAll(/\b(?:href|src|action|poster|data|content)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)) { add(m[1] || m[2] || m[3]); }
      for (const m of s.matchAll(/\bsrcset\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)) {
        for (const bit of String(m[1] || m[2] || m[3] || "").split(",")) { add(bit.trim().split(/\s+/)[0]); }
      }
      for (const m of s.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\s*\)/gi)) { add(m[1] || m[2] || m[3], "css-url"); }
      for (const m of s.matchAll(/content\s*=\s*["'][^"']*?url\s*=\s*([^"';]+)/gi)) { add(m[1], "meta-refresh"); }
    } else if (how === "css") {
      for (const m of s.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\s*\)/gi)) { add(m[1] || m[2] || m[3], "css-url"); }
      for (const m of s.matchAll(/@import\s+(?:url\(\s*)?["']?([^"')\s]+)/gi)) { add(m[1], "css-url"); }
    }
    for (const m of s.matchAll(/https?:\/\/[^\s<>"'`]+/gi)) { add(m[0], how === "html" ? "plain" : how); }
    for (const m of s.matchAll(/mailto:[^\s<>"']+/gi)) { add(m[0], "header"); }
    return out;
  };

  const normalizeHits = (value, how) => {
    const out = [];
    const add = (x) => {
      if (!x) { return; }
      if (typeof x === "string") {
        const url = x.trim();
        if (url) { out.push({ url, raw: url, how, start: null, end: null, decodedFrom: [], base: null }); }
        return;
      }
      if (typeof x !== "object") { return; }
      const url = x.url || x.href || x.value || x.raw;
      if (typeof url !== "string" || !url.trim()) { return; }
      out.push({
        url: url.trim(),
        raw: typeof x.raw === "string" ? x.raw : url,
        how: str(x.how || how, 40),
        start: Number.isFinite(x.start) ? x.start : null,
        end: Number.isFinite(x.end) ? x.end : null,
        decodedFrom: list(x.decodedFrom).map((d) => str(d, 40)).slice(0, 6),
        base: x.base || null,
      });
    };
    if (typeof value === "string") { add(value); }
    else if (Array.isArray(value)) { value.forEach(add); }
    else if (value && typeof value === "object") {
      const many = value.urls || value.hits || value.items || value.matches;
      if (Array.isArray(many)) { many.forEach(add); } else { add(value); }
    }
    return out;
  };

  const dedupeHits = (hits) => {
    const seen = new Set(), out = [];
    for (const h of hits) {
      const key = `${h.url}\u0001${h.raw}`;
      if (seen.has(key)) { continue; }
      seen.add(key);
      out.push(h);
    }
    return out;
  };

  // The URL module grew three public readers with different second arguments:
  // extractHtml(html, base, opts), extractCss(css, base) and extract(text, ctx).
  // Each one has to be called in its own dialect; handing an options object to
  // the HTML reader turns it into a bogus base address. Older aliases are kept
  // as a fallback for a harness with stubs.
  const extractUrls = (text, how, opts = {}) => {
    const s = String(text || "");
    if (!s) { return []; }
    const ns = urlsNs();
    const base = opts.base || null;
    let ran = false, anyValue = false;
    let hits = [];
    const take = (value) => {
      anyValue = true;
      const got = normalizeHits(value, how);
      if (got.length) { hits.push(...got); }
    };
    if (ns) {
      if (how === "html") {
        if (isFn(ns.extractHtml)) { ran = true; try { take(ns.extractHtml(s, base, { depth: 0 })); } catch { /* next reader */ } }
        if (!hits.length && isFn(ns.extract)) { ran = true; try { take(ns.extract(s, { how: "html", base })); } catch { /* next reader */ } }
      } else if (how === "css") {
        if (isFn(ns.extractCss)) { ran = true; try { take(ns.extractCss(s, base)); } catch { /* next reader */ } }
        if (!hits.length && isFn(ns.extract)) { ran = true; try { take(ns.extract(s, { how: "css", base })); } catch { /* next reader */ } }
      } else if (how === "json") {
        if (isFn(ns.extractJson)) { ran = true; try { take(ns.extractJson(s, base)); } catch { /* next reader */ } }
        if (!hits.length && isFn(ns.extract)) { ran = true; try { take(ns.extract(s, { how: "json", base })); } catch { /* next reader */ } }
      } else {
        if (isFn(ns.extract)) { ran = true; try { take(ns.extract(s, { how: how === "nested" ? "nested" : how, base })); } catch { /* next reader */ } }
        if (!hits.length && isFn(ns.extractHeader) && (how === "header" || how === "nested")) { ran = true; try { take(ns.extractHeader(s, { how, base })); } catch { /* next reader */ } }
      }
    }
    if (hits.length) { return dedupeHits(hits); }
    // A module that ran and gave back an empty list is believed. A module that
    // threw, or was never loaded, gets the local reader as a second opinion.
    if (ran && anyValue) { return []; }
    return dedupeHits(localHits(s, how, base));
  };

  // ---------------------------------------------------------------- headers
  const normalizeHeaders = (headers) => {
    const out = [];
    if (!headers) { return out; }
    if (Array.isArray(headers)) {
      for (const h of headers) {
        if (!h) { continue; }
        if (typeof h === "string") {
          const m = /^([^:]+):\s*([\s\S]*)$/.exec(h);
          if (m) { out.push({ name: m[1].trim(), value: m[2], raw: h, offset: null }); }
          continue;
        }
        if (typeof h === "object") {
          out.push({
            name: str(h.name || h.key || h.header || "", 80),
            value: String(h.value ?? h.val ?? ""),
            raw: h.raw ?? null,
            offset: Number.isFinite(h.offset) ? h.offset : null,
          });
        }
      }
    } else if (typeof headers === "object") {
      for (const [name, value] of Object.entries(headers)) {
        if (Array.isArray(value)) { for (const x of value) { out.push({ name, value: String(x), raw: null, offset: null }); } }
        else { out.push({ name, value: String(value), raw: null, offset: null }); }
      }
    }
    return out.filter((h) => h.name).map((h) => ({ ...h, name: str(h.name, 80), value: str(h.value, L.headerValue) }));
  };

  const INTERESTING = /^(?:from|to|cc|bcc|reply-to|sender|return-path|subject|date|message-id|in-reply-to|references|list-unsubscribe|list-unsubscribe-post|list-id|list-help|list-owner|authentication-results|received-spf|dkim-signature|arc-seal|arc-message-signature|content-type|content-disposition|content-transfer-encoding|content-id|content-location|x-mailer|user-agent|x-originating-ip|x-forwarded-for|x-api-key|authorization|proxy-authorization|cookie|set-cookie)$/i;

  const redactHeaderValue = (name, value) => {
    let v = str(value, L.headerValue);
    if (/^(?:authorization|proxy-authorization)$/i.test(name)) {
      return EvilShared.ellipsis(v.replace(/^(\S+)\s+[\s\S]+$/, "$1 ••••"), 300);
    }
    if (/^(?:x-api-key|api-key|x-auth-token|x-access-token)$/i.test(name)) {
      return v ? "••••" : "";
    }
    if (/^(?:cookie|set-cookie)$/i.test(name)) {
      return EvilShared.ellipsis(v.replace(/(^|[;,\s])([^=;,\s]+)=([^;,\s]*)/g, (m, lead, key) => `${lead}${key}=••••`), 300);
    }
    if (/^(?:dkim-signature|arc-seal|arc-message-signature)$/i.test(name)) {
      return EvilShared.ellipsis(v.replace(/\b(b=)[^;]+/i, "$1••••"), 300);
    }
    // Every other header gets the same scrub as any display string: URLs lose
    // their parameter values, addresses lose their local part, and any
    // credential-shaped run is masked wherever it turned up.
    v = maskEmailText(redactTextUrls(v))
      .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 ••••")
      .replace(/\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b/g, "••••")
      .replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, "••••")
      .replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "••••")
      .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "••••")
      .replace(/\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g, "••••")
      .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, "••••");
    return EvilShared.ellipsis(v, 300);
  };

  const addHeader = (state, header, part) => {
    if (state.headers.length >= 200) {
      if (!state.headerCapWarned) { state.headerCapWarned = true; warn(state, "Only the first 200 headers worth reading are listed."); }
      return;
    }
    const name = str(header.name, 80), value = redactHeaderValue(name, header.value), partId = part ? str(part.id || "archive", 80) : "archive";
    const key = `${EvilShared.lower(name)}\u0001${value}\u0001${partId}`;
    if (state.headerSeen.has(key)) { return; }
    state.headerSeen.add(key);
    state.headers.push({
      name, value, part: partId,
      level: /^(?:authorization|proxy-authorization|cookie|set-cookie|list-unsubscribe)$/i.test(name) ? "high" : "info",
    });
  };

  // ---------------------------------------------------------------- classifier
  const classifyUrlFindings = (parsed, ctx = {}) => {
    const ns = classNs();
    let ran = false;
    const out = [];
    if (ns) {
      const whole = tryAll(ns, ["classifyUrl", "scanUrl", "inspectUrl"], [parsed, ctx]);
      ran = whole.ran;
      for (const v of whole.values) { out.push(...findingsOf(v)); }
      if (!ran) {
        for (const name of ["classifyParam", "param", "classifyValue", "value"]) {
          if (!isFn(ns[name])) { continue; }
          ran = true;
          for (const p of [...parsed.params, ...parsed.hashParams]) {
            try { out.push(...findingsOf(ns[name](p.name, p.value, parsed, ctx))); } catch { /* one bad param */ }
          }
          break;
        }
      }
    }
    if (!ran) { out.push(...fallbackClassify(parsed, ctx)); }
    return out.map((f) => normalizeFinding(f, { parsed, ...ctx })).filter(Boolean);
  };

  // A message header is not a query parameter. EvilClassify.scanHeader has its
  // own rules and deliberately ignores ordinary addresses in From/To/Message-ID
  // (they are in every message); running classifyParam over header text would
  // reintroduce that noise and flag every address as a leaked parameter.
  const classifyPair = (name, value, ctx = {}) => {
    const ns = classNs();
    let ran = false;
    const out = [];
    if (ns) {
      const head = tryHeadClassifier(ns, name, value, ctx);
      if (head.ran) { ran = true; for (const v of head.values) { out.push(...findingsOf(v)); } }
    }
    if (!ran) { out.push(...fallbackHeader(name, value, ctx)); }
    return out.map((f) => normalizeFinding(f, { ...ctx, header: name })).filter(Boolean);
  };

  // scanHeader(name, value, ctx) is the real signature, but a wrapper may
  // expose it as classifyHeader(header, ctx) or scanHeader(header, ctx). Note
  // that a defaulted third parameter makes Function.length report 2, so try
  // the documented three-argument form first instead of trusting arity.
  const tryHeadClassifier = (ns, name, value, ctx) => {
    let ran = false;
    const values = [];
    for (const key of ["scanHeader", "classifyHeader", "header"]) {
      if (!isFn(ns[key])) { continue; }
      const attempts = [[name, value, ctx], [{ name, value }, ctx], [name, value]];
      for (const args of attempts) {
        let got;
        try { got = ns[key](...args); } catch { continue; }
        if (got === undefined || got === null) { continue; }
        ran = true;
        values.push(got);
        break;
      }
      if (ran) { break; }
    }
    return { ran, values };
  };

  // A form field, cookie pair or JSON property is a parameter, not a header,
  // even if its name happens to look like one ("authorization" in a form is
  // still a credential value). Ask only the parameter classifier.
  const classifyParamPair = (name, value, ctx = {}) => {
    const ns = classNs();
    let ran = false;
    const out = [];
    if (ns) {
      const param = tryAll(ns, ["classifyParam", "param", "classifyValue", "value"], [name, value, ctx]);
      if (param.ran) { ran = true; for (const v of param.values) { out.push(...findingsOf(v)); } }
    }
    if (!ran) {
      const parsed = { href: "", scheme: ctx.scheme || "", host: ctx.host || "", path: ctx.path || "", params: [], hashParams: [], valid: false };
      out.push(...fallbackClassify({ ...parsed, params: [pairOf({ name, value })] }, ctx));
    }
    return out.map((f) => normalizeFinding(f, { ...ctx, param: name })).filter(Boolean);
  };

  // ---------------------------------------------------------------- state
  const makeState = (kind, bytes, totalBytes, meta) => ({
    kind, bytes, totalBytes, meta: meta || {},
    clock: EvilShared.budget(CLOCK_MS), started: Date.now(),
    parts: [], headers: [], headerSeen: new Set(), headerTotal: 0, headerCapWarned: false,
    urls: [], urlIndex: new Map(), urlSeen: new Set(),
    findings: [], findingKeys: new Set(), findingsTotal: 0, categories: new Map(),
    rules: new Map(), capKeys: new Map(),
    warnings: [], warningSeen: new Set(),
    limitsHit: new Set(),
    limits: { bytes: L.bytes, parts: L.parts, urls: L.urls, params: L.params, findings: L.findings, time_ms: L.timeMs },
    params: 0, attachments: 0, partsSeen: 0, urlCount: 0,
    urlQueue: [], queueHead: 0,
    stop: false, truncated: false,
  });

  // Warnings can come from another reader and might quote what they choked on.
  // Scrub them like any other display string before they become part of the record.
  const warn = (state, message) => {
    const text = str(maskEmailText(redactTextUrls(message)), 300);
    if (!text || state.warningSeen.has(text) || state.warnings.length >= 40) { return; }
    state.warningSeen.add(text);
    state.warnings.push(text);
  };

  const hitLimit = (state, name) => {
    state.truncated = true;
    if (state.limitsHit.has(name)) { return; }
    state.limitsHit.add(name);
    if (name !== "findings") { warn(state, `Stopped at the ${name} limit; the rest was not read.`); }
  };

  const checkStop = (state) => {
    if (state.stop) { return true; }
    if (state.clock.over()) {
      state.stop = true;
      hitLimit(state, "time");
      warn(state, "The 20 second budget ran out; the archive was only read in part.");
      return true;
    }
    return false;
  };

  const addFinding = (state, finding, ctx = {}) => {
    const f = normalizeFinding(finding, ctx);
    if (!f) { return null; }
    const key = EvilShared.findingKey(f);
    if (state.findingKeys.has(key)) { return null; }
    state.findingKeys.add(key);
    state.findingsTotal++;
    state.categories.set(f.category, (state.categories.get(f.category) || 0) + 1);
    state.rules.set(f.rule, (state.rules.get(f.rule) || 0) + 1);
    for (const cap of f.capability || []) {
      let set = state.capKeys.get(cap);
      if (!set) { set = new Set(); state.capKeys.set(cap, set); }
      set.add(key);
    }
    if (state.findings.length < L.findings) { state.findings.push(f); }
    else { hitLimit(state, "findings"); }
    return f;
  };

  const addFindings = (state, list, ctx = {}) => {
    for (const f of list) { addFinding(state, f, ctx); }
  };

  const enqueueUrl = (state, hit, source, depth = 0) => {
    if (!hit || !hit.url) { return; }
    if (state.urlQueue.length >= L.urls) { hitLimit(state, "urls"); return; }
    state.urlQueue.push({ hit, source: source || sourceOf(null), depth: num(depth) });
  };

  // ---------------------------------------------------------------- mime walk
  const partSummary = (part, index) => {
    const ct = part && part.contentType && typeof part.contentType === "object" ? part.contentType : {};
    const disp = part && part.disposition && typeof part.disposition === "object" ? part.disposition : {};
    const params = ct.params && typeof ct.params === "object" ? ct.params : {};
    const dparams = disp.params && typeof disp.params === "object" ? disp.params : {};
    // A Content-Location can carry a session or a reset token in its query.
    // The report only ever sees the scrubbed address.
    const rawLocation = part && (part.contentLocation || part.resolvedLocation) || "";
    const location = rawLocation ? str(redactUrl(rawLocation), 200) : "";
    let name = dparams.filename || dparams.name || params.name || part && part.filename || part && part.contentId || "";
    if (!name && rawLocation) { name = String(rawLocation).split(/[?#]/)[0].split("/").pop() || ""; }
    if (name && name.includes("@")) { name = maskEmailText(name); }
    const type = str(ct.mime || part && part.type || "application/octet-stream", 120);
    return {
      id: str(part && part.id || `part-${index + 1}`, 80),
      depth: num(part && part.depth),
      type,
      size: num(part && part.size, part && part.body ? part.body.length : 0),
      encoding: str(part && part.transferEncoding || "", 40),
      disposition: str(disp.type || "", 40),
      name: str(name, 120),
      location,
      is_attachment: !!(part && (part.isAttachment || /^attachment$/i.test(disp.type || ""))),
      is_message: !!(part && (part.isMessage || /^message\//i.test(type))),
      children: list(part && part.children).length,
    };
  };

  const flattenParts = (msg) => {
    const out = [], seen = new Set();
    const walk = (part) => {
      if (!part || typeof part !== "object" || seen.has(part)) { return; }
      seen.add(part);
      out.push(part);
      for (const child of list(part.children)) { walk(child); }
    };
    // EvilMime already returns a flat depth-first list, but walking children
    // as well costs little and keeps a plain harness tree from losing a part.
    if (Array.isArray(msg.parts) && msg.parts.length) {
      for (const part of msg.parts) {
        if (!part || typeof part !== "object" || seen.has(part)) { continue; }
        seen.add(part);
        out.push(part);
        for (const child of list(part.children)) { walk(child); }
      }
    } else { walk(msg.root); }
    return out;
  };

  const scanHeaderList = async (state, headers, part, extra = null) => {
    const headerRows = normalizeHeaders(headers);
    if (!headerRows.length) { return; }
    state.headerTotal += headerRows.length;
    const ns = ingestNs(), partId = part ? str(part.id || "archive", 80) : "archive";
    // EvilIngest.scanHeaders takes a part-like object (it reads .headers),
    // then falls back to the classifier's own header rules if the ingest
    // module is absent or threw.
    const pseudo = { id: partId, depth: part && Number.isFinite(part.depth) ? part.depth : 0, headers: headerRows };
    const warns = [];
    const ctx = { part: partId, warnings: warns, ...(extra || {}) };
    const call = tryEach(ns, ["scanHeaders"], [pseudo, ctx]);
    const ingestRan = call.ran && !call.error && call.value !== null && call.value !== undefined;
    if (ingestRan) {
      addFindings(state, findingsOf(call.value), { part, ...(extra || {}) });
      for (const u of urlsOf(call.value)) {
        const hit = normalizeHits(u, "header")[0];
        if (hit) { enqueueUrl(state, hit, sourceOf(part), 0); }
      }
      const ingestWarns = call.value && Array.isArray(call.value.warnings) ? call.value.warnings : [];
      for (const w of list(ingestWarns).concat(warns)) { warn(state, str(w, 200)); }
    }
    for (const h of headerRows) {
      if (INTERESTING.test(h.name)) { addHeader(state, h, part); }
      // Ingest already ran the classifier over every header. Running it again
      // here would only produce duplicate findings under different rule ids.
      if (!ingestRan) {
        const source = { part, header: h.name, offset: h.offset, ...(extra || {}) };
        addFindings(state, classifyPair(h.name, h.value, source), source);
      }
      if (/https?:|mailto:/i.test(h.value)) {
        for (const hit of extractUrls(h.value, "header", { base: null })) {
          enqueueUrl(state, hit, sourceOf(part, h.name, h.offset), 0);
        }
      }
    }
  };

  const scanPart = async (state, part) => {
    const source = sourceOf(part);
    await scanHeaderList(state, part.headers || [], part);

    // Attachments and nested messages go to EvilIngest first. It knows vCard,
    // iCalendar, PDF, Office XML and the small print inside a ZIP.
    const ns = ingestNs();
    if (part.isAttachment || part.isMessage || (part.body && part.body.length)) {
      let call = tryEach(ns, ["scanAttachment", "scanPart", "attachment"], [part, { part: source.part }]);
      if (!call.ran || call.error) { call = tryEach(ns, ["scanAttachment", "scanPart"], [part]); }
      if (call.ran && call.value) {
        addFindings(state, findingsOf(call.value), { part });
        for (const u of urlsOf(call.value)) {
          for (const hit of normalizeHits(u, "nested")) { enqueueUrl(state, hit, source, 0); }
        }
        for (const w of list(call.value.warnings)) { warn(state, str(w, 200)); }
      }
    }

    let text = typeof part.text === "string" ? part.text : "";
    if (!text && part.isText && part.body && part.body.length) {
      if (part.body.length > L.partText) {
        state.truncated = true;
        warn(state, "One text part was larger than 8 MB; only its start was read.");
      }
      text = EvilShared.decode(part.body.subarray(0, L.partText), part.charset || "utf-8");
    }
    if (!text) { return; }
    if (text.length > L.partText) {
      text = text.slice(0, L.partText);
      state.truncated = true;
      warn(state, "One text part was larger than 8 MB; only its start was read.");
    }
    const mime = EvilShared.lower(part.contentType && part.contentType.mime || "");
    const how = /html/.test(mime) ? "html" : /css/.test(mime) ? "css" : "plain";
    const call = tryEach(ns, ["scanText", "text", "scanBody"], [text, { part: source.part, type: mime }]);
    if (call.ran && call.value) {
      addFindings(state, findingsOf(call.value), { part });
      for (const u of urlsOf(call.value)) {
        for (const hit of normalizeHits(u, how)) { enqueueUrl(state, hit, source, 0); }
      }
    }
    // The MIME reader resolves Content-Location/Content-Base for each part.
    // Fall back to the raw fields when a harness supplies a plain part.
    const base = part.resolvedLocation || part.contentBase || part.contentLocation || null;
    for (const hit of extractUrls(text, how, { base })) { enqueueUrl(state, hit, source, 0); }
  };

  const walkMessage = async (state, msg) => {
    const parts = flattenParts(msg || {});
    for (const w of list(msg && msg.warnings)) { warn(state, str(w, 200)); }
    if (!parts.length) {
      warn(state, "The MIME reader found no parts in this archive.");
      return;
    }
    for (let i = 0; i < parts.length; i++) {
      if (checkStop(state)) { break; }
      if (state.partsSeen >= L.parts) { hitLimit(state, "parts"); break; }
      state.partsSeen++;
      const part = parts[i];
      const summary = partSummary(part, i);
      state.parts.push(summary);
      if (summary.is_attachment) { state.attachments++; }
      // A part whose header was malformed or whose body carried an unknown
      // transfer encoding is still walked. The MIME reader's note goes into
      // warnings rather than stopping the loop.
      if (part && Number.isFinite(part.malformedHeaders) && part.malformedHeaders > 0) {
        warn(state, `Part ${summary.id} had ${part.malformedHeaders} malformed header line(s); read as far as possible.`);
      }
      if (part && part.isPartial) { warn(state, `Part ${summary.id} is a message/partial fragment; it was read on its own.`); }
      if (part && part.isExternal) { warn(state, `Part ${summary.id} points at an external body; nothing was fetched.`); }
      await scanPart(state, part);
      if (state.partsSeen % L.yieldEvery === 0) { await EvilShared.breathe(); }
    }
    if (msg && msg.truncated) {
      state.truncated = true;
      warn(state, "The MIME reader stopped before the end of the archive.");
    }
  };

  // ---------------------------------------------------------------- url queue
  const sourceLabel = (source) => {
    if (!source) { return "archive"; }
    return `${source.part || "archive"}${source.header ? ` · ${source.header}` : ""}`;
  };

  const urlSummary = (parsed, item, findings) => {
    let severity = "";
    for (const f of findings) { severity = severity ? EvilShared.worse(severity, f.severity) : f.severity; }
    return {
      url: redactUrl(parsed.href),
      scheme: parsed.scheme,
      host: parsed.host,
      path: str(localScrubUrl(parsed.path), 200),
      params: parsed.params.length + parsed.hashParams.length,
      sources: [sourceLabel(item.source)],
      severity,
      findings: findings.length,
      how: str(item.hit.how || "plain", 40),
      decodedFrom: list(item.hit.decodedFrom).map((x) => str(x, 40)).slice(0, 6),
    };
  };

  const mergeUrl = (state, parsed, item, findings) => {
    const key = urlKey(parsed);
    if (state.urlSeen.has(key)) {
      const old = state.urlIndex.get(key);
      if (old) {
        const label = sourceLabel(item.source);
        if (!old.sources.includes(label) && old.sources.length < 8) { old.sources.push(label); }
        if (findings.length && !old.severity) {
          old.severity = findings[0].severity;
          old.findings = findings.length;
        }
      }
      return false;
    }
    state.urlSeen.add(key);
    state.urlCount++;
    const summary = urlSummary(parsed, item, findings);
    state.urls.push(summary);
    state.urlIndex.set(key, summary);
    return true;
  };

  const decodeMaybe = (value) => {
    const s = String(value || "");
    if (!/%[0-9a-f]{2}/i.test(s)) { return s; }
    try { return decodeURIComponent(s); } catch { return s; }
  };

  const drainUrls = async (state) => {
    let since = 0;
    while (state.queueHead < state.urlQueue.length) {
      if (checkStop(state)) { break; }
      if (state.urlCount >= L.urls) { hitLimit(state, "urls"); break; }
      if (state.params >= L.params) { hitLimit(state, "params"); break; }
      const item = state.urlQueue[state.queueHead++];
      const parsed = parseUrl(item.hit.url, item.hit.base);
      if (!parsed.valid || !/^(?:https?|mailto)$/i.test(parsed.scheme || "")) { continue; }
      // The same address turns up in the plain and HTML alternatives, in a
      // header and its body, or twice in a HAR. It is one leak, so classify
      // it once and let the extra sources attach to the one summary row.
      if (state.urlSeen.has(urlKey(parsed))) { mergeUrl(state, parsed, item, []); continue; }
      const ctx = { part: item.source && item.source.part, header: item.source && item.source.header, offset: item.hit.start };
      const findings = classifyUrlFindings(parsed, ctx);
      addFindings(state, findings, ctx);
      state.params += parsed.params.length + parsed.hashParams.length;
      mergeUrl(state, parsed, item, findings);
      if (state.params > L.params) { hitLimit(state, "params"); }

      if (item.depth < L.recurseDepth) {
        for (const p of [...parsed.params, ...parsed.hashParams]) {
          const value = String(p.value || "");
          if (!value || value.length > 4096 || !/https?(?:%3A|:)|%2F%2F/i.test(value)) { continue; }
          for (const hit of extractUrls(decodeMaybe(value), "nested", { base: parsed.href })) {
            enqueueUrl(state, hit, item.source, item.depth + 1);
          }
        }
      }
      if (++since % 200 === 0) { await EvilShared.breathe(); }
    }
    if (state.queueHead < state.urlQueue.length && !state.stop
        && !state.limitsHit.has("urls") && !state.limitsHit.has("params")) {
      hitLimit(state, "urls");
    }
  };

  // ---------------------------------------------------------------- pairs and bodies
  const pairsFrom = (value) => {
    const out = [];
    const add = (name, val) => {
      const key = String(name || "");
      if (!key) { return; }
      out.push([str(key, 120), val === null || val === undefined ? "" : String(val)]);
    };
    if (!value) { return out; }
    if (Array.isArray(value)) {
      for (const x of value) {
        if (Array.isArray(x)) { add(x[0], x[1]); }
        else if (x && typeof x === "object") { add(x.name || x.key || x.param, x.value ?? x.val ?? ""); }
        else if (typeof x === "string") { const i = x.indexOf("="); if (i > 0) { add(x.slice(0, i), x.slice(i + 1)); } }
      }
    } else if (typeof value === "string") {
      for (const bit of value.split(/[&;]/)) { const i = bit.indexOf("="); if (i > 0) { add(bit.slice(0, i), bit.slice(i + 1)); } }
    } else if (typeof value === "object") {
      for (const [k, v] of Object.entries(value)) {
        if (Array.isArray(v)) { for (const x of v) { add(k, x); } }
        else if (v && typeof v === "object") { add(k, JSON.stringify(v)); }
        else { add(k, v); }
      }
    }
    return out;
  };

  const jsonPairs = (value, depth = 0, out = []) => {
    if (!value || depth > 4 || out.length > 2000) { return out; }
    if (Array.isArray(value)) {
      for (const x of value) { jsonPairs(x, depth + 1, out); }
      return out;
    }
    if (typeof value !== "object") { return out; }
    for (const [k, v] of Object.entries(value)) {
      if (v === null || v === undefined) { continue; }
      if (typeof v === "object") { jsonPairs(v, depth + 1, out); }
      else if (String(v).length <= 4096) { out.push([str(k, 120), String(v)]); }
      if (out.length > 2000) { break; }
    }
    return out;
  };

  const scanPairs = async (state, pairs, source, extra = null) => {
    let n = 0;
    const loc = extra || {};
    for (const [name, value] of pairs) {
      if (checkStop(state)) { return; }
      if (state.params >= L.params) { hitLimit(state, "params"); return; }
      state.params++;
      const ctx = { part: source && source.part, header: source && source.header, offset: source && source.offset, ...loc };
      addFindings(state, classifyParamPair(name, value, ctx), ctx);
      if (/https?(?:%3A|:)|%2F%2F|mailto:/i.test(value)) {
        for (const hit of extractUrls(decodeMaybe(value), "nested", { base: loc.href || null })) { enqueueUrl(state, hit, source, 1); }
      }
      if (++n % 200 === 0) { await EvilShared.breathe(); }
    }
  };

  const scanBody = async (state, text, source, type = "", loc = null) => {
    if (typeof text !== "string" || !text) { return; }
    let body = text;
    if (body.length > L.partText) {
      body = body.slice(0, L.partText);
      state.truncated = true;
      warn(state, "One body was larger than 8 MB; only its start was read.");
    }
    const ns = ingestNs();
    const call = tryEach(ns, ["scanText", "text", "scanBody"], [body, { part: source && source.part, type }]);
    if (call.ran && call.value) { addFindings(state, findingsOf(call.value), { part: source && source.part }); }
    const how = /html/i.test(type) ? "html" : /css/i.test(type) ? "css" : "plain";
    const base = loc && loc.href || source && source.base || null;
    for (const hit of extractUrls(body, how, { base })) { enqueueUrl(state, hit, source, 0); }
    const trimmed = body.trim();
    if (!trimmed) { return; }
    if (/^[\[{]/.test(trimmed)) {
      const json = EvilShared.tryJson(trimmed);
      if (json) { await scanPairs(state, jsonPairs(json), source, loc); return; }
    }
    if (!/[<>]/.test(trimmed) && /(?:^|&)[^=&\s]+=/.test(trimmed)) {
      const pairs = pairsFrom(trimmed);
      if (pairs.length && pairs.length <= 2000) { await scanPairs(state, pairs, source, loc); }
    }
  };

  const pseudoPart = (source) => ({ id: source && source.part || "archive", depth: 0, headers: [], transferEncoding: "", contentType: { mime: "" } });

  // Walks whatever EvilIngest returns without assuming one exact shape. The
  // names below are the ones HAR and raw HTTP actually use, not guesses.
  const walkIngest = async (state, value, source, depth = 0, seen = null, inherited = null) => {
    if (value === null || value === undefined || depth > 8 || checkStop(state)) { return; }
    const guard = seen || new WeakSet();
    if (typeof value === "string") { await scanBody(state, value, source, "", inherited); return; }
    if (Array.isArray(value)) {
      for (const x of value) { await walkIngest(state, x, source, depth + 1, guard, inherited); }
      return;
    }
    if (typeof value !== "object") { return; }
    if (guard.has(value)) { return; }
    guard.add(value);
    // A request object, a response object and a HAR entry each may name the
    // address the parameters belong to. Carry scheme/host/path down to the
    // pair classifiers so a body field and its query twin collapse to one row.
    let loc = inherited;
    for (const key of ["url", "href", "uri", "redirectURL", "redirectUrl", "location"]) {
      const u = value[key];
      if (typeof u !== "string" || !u.trim()) { continue; }
      if (/^(?:https?:|mailto:|\/)/i.test(u.trim())) {
        const parsed = parseUrl(u, source && source.base || null);
        if (parsed.valid) { loc = { scheme: parsed.scheme, host: parsed.host, path: parsed.path, href: parsed.href }; }
        for (const hit of normalizeHits(u, "header")) { enqueueUrl(state, hit, source, 0); }
      }
    }
    if (value.headers) { await scanHeaderList(state, value.headers, pseudoPart(source), loc); }
    if (value.cookies) { await scanPairs(state, pairsFrom(value.cookies), source, loc); }
    for (const key of ["queryString", "query", "params", "parameters"]) {
      if (value[key]) { await scanPairs(state, pairsFrom(value[key]), source, loc); }
    }
    if (value.postData) {
      if (typeof value.postData === "string") { await scanBody(state, value.postData, source, "", loc); }
      else { await walkIngest(state, value.postData, source, depth + 1, guard, loc); }
    }
    for (const key of ["body", "text", "content"]) {
      const t = value[key];
      // HAR postData carries the same form body twice: structured params and
      // an encoded text copy. When params were already read, the text copy is
      // the same values again under a different encoding, so skip it.
      if (key === "text" && Array.isArray(value.params)) { continue; }
      if (typeof t === "string" && t.length) { await scanBody(state, t, source, value.mimeType || value.contentType || "", loc); }
      else if (t && typeof t === "object" && key === "content") { await walkIngest(state, t, source, depth + 1, guard, loc); }
    }
    for (const key of ["request", "response", "entries", "log", "entry"]) {
      if (value[key]) { await walkIngest(state, value[key], source, depth + 1, guard, loc); }
    }
  };

  // ---------------------------------------------------------------- fallback readers
  // These run only when EvilIngest is missing or returns nothing. They read
  // the obvious shapes; they do not pretend to replace the real module.
  const localHttp = (bytes) => {
    const text = EvilShared.latin1(bytes.subarray(0, Math.min(bytes.length, L.partText)));
    const cut = text.search(/\r?\n\r?\n/);
    const head = cut < 0 ? text : text.slice(0, cut);
    const body = cut < 0 ? "" : text.slice(cut).replace(/^\r?\n\r?\n/, "");
    const lines = head.split(/\r?\n/), start = lines.shift() || "", headers = [];
    for (const line of lines) {
      const m = /^([^:]+):\s*([\s\S]*)$/.exec(line);
      if (m) { headers.push({ name: m[1].trim(), value: m[2], offset: null }); }
    }
    const req = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(\S+)\s+HTTP\//i.exec(start);
    const res = /^HTTP\/\d(?:\.\d)?\s+(\d{3})/i.exec(start);
    // Keep the flat headers inside request/response, not beside them. The
    // walker visits both levels; a copy at the top would read every cookie
    // and query twice, once with the host and once without.
    if (req) {
      const request = { method: req[1].toUpperCase(), url: req[2], headers, body };
      const host = headers.find((h) => /^host$/i.test(h.name));
      if (host && !/^https?:/i.test(request.url)) { request.url = `http://${host.value}${request.url}`; }
      return { start, request, response: null, body: "", headers: [], warnings: [] };
    }
    if (res) {
      return { start, request: null, response: { status: +res[1], headers, body }, body: "", headers: [], warnings: [] };
    }
    return { start, headers, body, request: null, response: null, warnings: [] };
  };

  const localHar = (bytes) => {
    const text = EvilShared.decode(bytes.subarray(0, Math.min(bytes.length, L.partText * 4)), "utf-8");
    const json = EvilShared.tryJson(text);
    if (!json) { return null; }
    const entries = json.log && Array.isArray(json.log.entries) ? json.log.entries : Array.isArray(json.entries) ? json.entries : null;
    if (!entries) { return null; }
    return { entries, creator: json.log && json.log.creator || null, warnings: [] };
  };

  // ---------------------------------------------------------------- readers
  const analyzeMessage = async (state) => {
    const call = tryEach(mimeNs(), ["parse", "read", "message"], [state.bytes, { limits: L }]);
    if (!call.ran || !call.value || typeof call.value !== "object") {
      warn(state, call.error ? "The MIME reader gave up on this archive." : "No MIME reader was available for this archive.");
      return;
    }
    await walkMessage(state, call.value.message || call.value);
  };

  const analyzeHttp = async (state) => {
    const call = tryEach(ingestNs(), ["parseHttp", "http", "parseRequest"], [state.bytes, { limits: L }]);
    let parsed = call.ran && call.value ? call.value : null;
    if (!parsed) {
      parsed = localHttp(state.bytes);
      warn(state, "The HTTP reader was not available; a simple reader was used.");
    }
    if (!parsed) { warn(state, "The HTTP exchange could not be read."); return; }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (let i = 0; i < items.length; i++) {
      if (checkStop(state)) { break; }
      if (state.partsSeen >= L.parts) { hitLimit(state, "parts"); break; }
      const p = items[i] || {}, req = p.request || {}, res = p.response || {};
      const id = items.length > 1 ? `exchange ${i + 1}` : "exchange";
      const url = req.url || p.url || "";
      const status = res.status || res.statusCode || p.status || "";
      const type = req.method ? `${req.method} request` : "HTTP exchange";
      const source = { part: id, header: null, offset: null, mimeDepth: 0, encoding: "" };
      state.partsSeen++;
      state.parts.push({
        id, depth: 0,
        type: status ? `${type}, answered ${status}` : type,
        size: state.bytes.length, encoding: "", disposition: "",
        name: url ? redactUrl(url) : "HTTP exchange",
        location: url ? redactUrl(url) : "",
        is_attachment: false, is_message: false, children: 0,
      });
      await walkIngest(state, p, source, 0, new WeakSet());
      if ((i + 1) % 25 === 0) { await EvilShared.breathe(); }
    }
  };

  const analyzeHar = async (state) => {
    const call = tryEach(ingestNs(), ["parseHar", "har"], [state.bytes, { limits: L }]);
    let parsed = call.ran && call.value ? call.value : null;
    if (!parsed) {
      parsed = localHar(state.bytes);
      if (parsed) { warn(state, "The HAR reader was not available; a simple reader was used."); }
    }
    if (!parsed) { warn(state, "The HAR archive could not be read."); return; }
    const entries = Array.isArray(parsed) ? parsed
      : Array.isArray(parsed.entries) ? parsed.entries
      : parsed.log && Array.isArray(parsed.log.entries) ? parsed.log.entries : null;
    if (!entries) {
      await walkIngest(state, parsed, { part: "har", header: null, offset: null, mimeDepth: 0, encoding: "" }, 0, new WeakSet());
      return;
    }
    if (!entries.length) { warn(state, "The HAR archive has no entries."); return; }
    for (let i = 0; i < entries.length; i++) {
      if (checkStop(state)) { break; }
      if (state.partsSeen >= L.parts) { hitLimit(state, "parts"); break; }
      const entry = entries[i] || {}, req = entry.request || {}, res = entry.response || {};
      const parsedUrl = parseUrl(req.url || "", null);
      const status = res.status || "";
      const size = num(res.content && res.content.size, num(res.bodySize, 0));
      const source = { part: `entry ${i + 1}`, header: null, offset: null, mimeDepth: 0, encoding: "" };
      state.partsSeen++;
      state.parts.push({
        id: `entry/${i + 1}`, depth: 0,
        type: `HAR entry, ${req.method || "GET"}${status ? `, answered ${status}` : ""}`,
        size, encoding: "", disposition: "",
        name: parsedUrl.valid ? `${parsedUrl.host}${parsedUrl.path}` : "HAR entry",
        location: parsedUrl.valid ? redactUrl(parsedUrl.href) : "",
        is_attachment: false, is_message: false, children: 0,
      });
      await walkIngest(state, entry, source, 0, new WeakSet());
      if ((i + 1) % 25 === 0) { await EvilShared.breathe(); }
    }
  };

  // ---------------------------------------------------------------- record
  const minimalBase = (bytes, meta = {}) => {
    const first = bytes.subarray(0, Math.min(bytes.length, 4096));
    return {
      engine: { name: "metadata-engine", version: "4.0.0-evil", schema: 3, made_at: new Date().toISOString() },
      input: {
        name: meta.name || null, url: meta.url || null, content_type: meta.content_type || null,
        bytes: bytes.length, partial: !!meta.partial, total_bytes: meta.partial ? meta.total_bytes || null : bytes.length,
      },
      type: { detected: "unknown", label: "archive", family: "text", claims: [] },
      hashes: null, structure: null, encoder: null, trailing: null, end_of_file: null,
      exif: [], xmp: [], iptc: { items: [], total: 0 }, photoshop: [], icc: null, c2pa: null, svg: null,
      map: [],
      binary: {
        entropy: EvilShared.entropy(EvilShared.latin1(first)),
        first_bytes: EvilShared.hex(bytes, 64),
        last_bytes: EvilShared.hex(bytes.subarray(Math.max(0, bytes.length - 64))),
        embedded: [], strings: { items: [], total: 0 },
      },
      extractable: [], findings: [], findings_total: 0, summary: [], not_covered: [], counts: {},
      took_ms: 0,
    };
  };

  const buildBase = async (state, meta) => {
    try {
      if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.analyze)) {
        const rec = await MetadataEngine.analyze(state.bytes, {
          ...meta, quick: true, notes: [],
          pause: async () => { await EvilShared.breathe(); },
        });
        if (rec && typeof rec === "object") { return rec; }
      }
    } catch { warn(state, "The base reader gave up on this archive; only the mail checks ran."); }
    return minimalBase(state.bytes, meta);
  };

  const baseSeverityOf = (severity) => {
    if (severity === "critical" || severity === "high") { return "high"; }
    if (severity === "medium" || severity === "low") { return "note"; }
    return "info";
  };

  const toBaseFinding = (f) => ({
    severity: baseSeverityOf(f.severity),
    area: "mail",
    code: f.rule,
    title: f.title,
    detail: str(`${f.category} · ${f.host || ""}${f.path || ""} · ${f.valueMasked || ""}`, 600),
  });

  const scrubFinding = (f) => ({
    category: f.category, severity: f.severity, rule: f.rule, param: f.param,
    valueMasked: f.valueMasked, valueHash: f.valueHash, valueLen: f.valueLen,
    scheme: f.scheme, host: f.host, path: f.path,
    source: { ...f.source },
    decodedFrom: f.decodedFrom.slice(0, 6),
    confidence: f.confidence, title: f.title, detail: f.detail,
  });

  const mergeFindings = (base, mail) => {
    const seen = new Set(), out = [];
    for (const f of [...base, ...mail]) {
      if (!f || typeof f !== "object") { continue; }
      const key = `${f.severity}\u0001${f.area}\u0001${f.code}\u0001${f.title}\u0001${f.detail}`;
      if (seen.has(key)) { continue; }
      seen.add(key);
      out.push({ ...f });
      if (out.length >= L.findings) { break; }
    }
    out.sort((a, b) => (BASE_RANK[a.severity] ?? 9) - (BASE_RANK[b.severity] ?? 9));
    return out;
  };

  const countFindings = (list) => {
    const counts = { high: 0, note: 0, info: 0, ok: 0 };
    for (const f of list) {
      if (counts[f.severity] === undefined) { counts.info++; } else { counts[f.severity]++; }
    }
    return counts;
  };

  const categoryCount = (state, rx) => {
    let n = 0;
    for (const [category, count] of state.categories) { if (rx.test(category)) { n += count; } }
    return n;
  };

  // Counts a capability union when the classifier labels findings, with a
  // category/rule fallback for the local fallback classifier that does not.
  const capCount = (state, labels, categoryRx, ruleRx) => {
    const keys = new Set();
    for (const label of labels || []) {
      const set = state.capKeys.get(label);
      if (set) { for (const key of set) { keys.add(key); } }
    }
    if (keys.size) { return keys.size; }
    let n = categoryCount(state, categoryRx);
    if (!n && ruleRx) {
      for (const [rule, count] of state.rules) { if (ruleRx.test(rule)) { n += count; } }
    }
    return n;
  };

  const summarize = (state, kind) => {
    const label = KIND[kind].label;
    const shown = state.findingsTotal > state.findings.length ? `${L.findings}+` : String(state.findingsTotal);
    const lines = [`${label}, ${state.parts.length} ${state.parts.length === 1 ? "part" : "parts"}, ${state.urlCount} URL${state.urlCount === 1 ? "" : "s"}, ${shown} sensitive parameter${shown === "1" ? "" : "s"}.`];
    const login = capCount(state, ["can log in", "can act as the account", "can replay a request"], /^(?:auth\.|email\.action)/i, /^(?:param\.auth|header\.authorization|header\.auth-key)/i);
    if (login) { lines.push(`${login} can log in or change settings.`); }
    const spend = capCount(state, ["can spend", "can download files"], /^(?:cloud\.signed|download)/i, /^(?:param\.cloud|url\.cloud)/i);
    if (spend) { lines.push(`${spend} signed link${spend === 1 ? "" : "s"} can spend or download.`); }
    const unsub = capCount(state, ["can unsubscribe the recipient", "can change mail settings"], /^(?:email\.action|unsubscribe|preference)/i, /^(?:param\.email|header\.unsubscribe)/i);
    if (unsub) { lines.push(`${unsub} unsubscribe or preference token${unsub === 1 ? "" : "s"}.`); }
    if (!state.findingsTotal) { lines.push("Nothing sensitive stood out."); }
    if (state.truncated) { lines.push("The archive was only read in part."); }
    return lines;
  };

  const severityCounts = (findings) => {
    const out = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) { out[f.severity] = (out[f.severity] || 0) + 1; }
    return out;
  };

  const assemble = (state, base, meta, got) => {
    const minimal = minimalBase(state.bytes, meta);
    const rec = base && typeof base === "object" ? base : minimal;
    // The base reader normally returns every field in the schema. Fill any it
    // omitted from the minimal record so a partial or stubbed base cannot
    // break consumers of the extension record.
    for (const key of ["input", "type", "hashes", "structure", "encoder", "trailing", "end_of_file",
      "exif", "xmp", "iptc", "photoshop", "icc", "c2pa", "svg", "pixels", "thumbnails", "map", "binary",
      "extractable", "findings", "summary", "not_covered", "counts"]) {
      if (rec[key] === undefined) { rec[key] = minimal[key]; }
    }
    if (!rec.input || typeof rec.input !== "object") { rec.input = minimal.input; }
    if (!rec.binary || typeof rec.binary !== "object") { rec.binary = minimal.binary; }
    if (!rec.iptc || typeof rec.iptc !== "object") { rec.iptc = minimal.iptc; }
    for (const key of ["exif", "xmp", "photoshop", "map", "extractable", "findings", "not_covered"]) {
      if (!Array.isArray(rec[key])) { rec[key] = []; }
    }
    if (!Array.isArray(rec.summary)) { rec.summary = []; }
    if (!rec.counts || typeof rec.counts !== "object") { rec.counts = {}; }
    const k = KIND[state.kind];
    rec.engine = {
      ...(rec.engine || {}),
      name: "metadata-engine",
      version: "4.0.0-evil",
      schema: 3,
      made_at: rec.engine && rec.engine.made_at || new Date().toISOString(),
    };
    rec.type = { detected: k.detected, label: k.label, family: k.family, claims: [] };

    const mailFindings = state.findings.slice()
      .sort((a, b) => EvilShared.RANK(a.severity) - EvilShared.RANK(b.severity) || a.category.localeCompare(b.category) || a.param.localeCompare(b.param))
      .slice(0, L.findings)
      .map(scrubFinding);
    const mailBase = mailFindings.map(toBaseFinding);
    const baseFindings = Array.isArray(rec.findings) ? rec.findings : [];
    const merged = mergeFindings(baseFindings, mailBase);
    if (baseFindings.length + mailBase.length > merged.length && merged.length >= L.findings) {
      warn(state, `Only the first ${L.findings} findings are listed.`);
      state.truncated = true;
    }
    rec.findings = merged;
    rec.findings_total = num(rec.findings_total, baseFindings.length) + state.findingsTotal;
    rec.counts = countFindings(merged);
    rec.summary = summarize(state, state.kind);

    const sev = severityCounts(mailFindings);
    rec.mail = {
      kind: state.kind,
      label: k.label,
      parts: state.parts,
      headers: state.headers,
      urls: state.urls,
      params: state.params,
      findings: mailFindings,
      findings_total: state.findingsTotal,
      summary: rec.summary.slice(),
      warnings: state.warnings.slice(),
      truncated: state.truncated,
      limits: { ...state.limits, hit: [...state.limitsHit] },
      counts: {
        parts: state.parts.length,
        attachments: state.attachments,
        headers: state.headerTotal,
        header_rows: state.headers.length,
        urls: state.urlCount,
        params: state.params,
        findings: state.findingsTotal,
        critical: sev.critical, high: sev.high, medium: sev.medium, low: sev.low, info: sev.info,
      },
      took_ms: Date.now() - state.started,
      base: { version: base && base.engine && base.engine.version || null, findings: baseFindings.length },
    };

    const notes = Array.isArray(rec.not_covered) ? rec.not_covered.slice() : [];
    for (const line of [
      "whether a token still works, or where a link leads. Nothing here was fetched.",
      "the inside of encrypted or password-protected attachments.",
      "what a page's scripts would do with a token.",
    ]) { if (!notes.includes(line)) { notes.push(line); } }
    rec.not_covered = notes.slice(0, 12);

    // The base record's request block is the caller's; only fill it when the
    // caller handed us one and the base had nothing.
    if (!rec.request && got && got.request) { rec.request = { ...got.request }; }
    return rec;
  };

  const failedRecord = (kind, raw, meta, got, base = null) => {
    const bytes = raw.length > L.bytes ? raw.subarray(0, L.bytes) : raw;
    const state = makeState(kind, bytes, raw.length, meta);
    warn(state, `The ${KIND[kind].label.toLowerCase()} reader gave up on this archive.`);
    state.truncated = true;
    // If the base reader had already answered, keep what it found. Only a
    // failure before that point falls back to the minimal base record.
    return assemble(state, base && typeof base === "object" ? base : minimalBase(bytes, meta), meta, got);
  };

  // ---------------------------------------------------------------- public
  const analyze = async (got, meta = {}) => {
    const m = meta || {};
    let raw = null;
    try {
      const b = got && got.bytes;
      raw = b instanceof Uint8Array ? b : b instanceof ArrayBuffer ? new Uint8Array(b) : null;
    } catch { return null; }
    if (!raw || !raw.length) { return null; }

    const name = str(got.name || m.name || "", 200);
    const contentType = str(got.content_type || m.content_type || "", 200);
    let kind = null;
    try { kind = sniffKind(raw.length > L.bytes ? raw.subarray(0, L.bytes) : raw, { name, content_type: contentType, url: got.url || m.url || "" }); }
    catch { return null; }
    if (!kind) { return null; }

    let base = null;
    try {
      const over = raw.length > L.bytes;
      const bytes = over ? raw.subarray(0, L.bytes) : raw;
      const state = makeState(kind, bytes, raw.length, m);
      if (over) {
        hitLimit(state, "bytes");
        warn(state, "The archive is larger than 32 MB; only the first 32 MB was read.");
      }
      base = await buildBase(state, {
        ...m, name, content_type: contentType, url: got.url || m.url || null,
        partial: !!got.partial || over,
        total_bytes: got.total_bytes || m.total_bytes || (over ? raw.length : null),
      });
      if (kind === "eml" || kind === "mhtml") { await analyzeMessage(state); }
      else if (kind === "http") { await analyzeHttp(state); }
      else if (kind === "har") { await analyzeHar(state); }
      await drainUrls(state);
      return assemble(state, base, m, got);
    } catch (e) {
      try { return failedRecord(kind, raw, m, got, base); }
      catch {
        // Last resort: even the minimal record builder must not let an
        // exception escape the public entry point.
        try {
          const bytes = raw.length > L.bytes ? raw.subarray(0, L.bytes) : raw;
          const state = makeState(kind, bytes, raw.length, m);
          state.truncated = true;
          return assemble(state, base && typeof base === "object" ? base : minimalBase(bytes, m), m, got);
        } catch { return null; }
      }
    }
  };

  const analyzeBytes = async (bytes, meta = {}) => {
    const m = meta || {};
    let b;
    if (typeof bytes === "string") {
      try { b = new TextEncoder().encode(bytes); } catch {
        const s = unescape(encodeURIComponent(bytes));
        b = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) { b[i] = s.charCodeAt(i); }
      }
    } else { b = EvilShared.asBytes(bytes); }
    return analyze({
      bytes: b,
      name: m.name || "",
      content_type: m.content_type || "",
      request: m.request || null,
      url: m.url || "",
      partial: !!m.partial,
      total_bytes: m.total_bytes,
    }, m);
  };

  return Object.freeze({ analyze, analyzeBytes });
})();
