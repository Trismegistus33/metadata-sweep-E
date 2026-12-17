// ==========================================================================
// EVIL MAIL — the report and the sweep wing
// EvilReport turns a mail record into the same sections the base panel
// already knows how to draw. EvilSweep adds one group to the page sweep:
// links, forms and unsubscribe headers that carry parameters worth reading.
// No new CSS, no HTML markup built from strings, no fetching.
// ==========================================================================
const EvilReport = (() => {
  "use strict";

  const L = EvilShared.LIMITS;
  const isFn = (v) => typeof v === "function";
  const show = (value, n = 4000) => {
    try {
      if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.showHidden)) { return MetadataEngine.showHidden(value, n); }
    } catch { /* the base is allowed to be absent in a test harness */ }
    return EvilShared.visible(value, n);
  };
  const fmt = (n) => {
    try {
      if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.formatSize)) { return MetadataEngine.formatSize(n); }
    } catch { /* same */ }
    return EvilShared.bytesLabel(n);
  };
  const facts = (list) => list.map(([k, v]) => [show(k, 120), show(v, 4000)]).filter(([, v]) => v !== "");
  const rowsOf = (list) => list.map((row) => ({
    ...row,
    k: show(row.k, 120),
    v: show(row.v, 4000),
    ...(row.title !== undefined ? { title: show(row.title, 300) } : {}),
    ...(row.detail !== undefined ? { detail: show(row.detail, 600) } : {}),
  }));

  const kindWord = (kind) => ({
    eml: "email message", mhtml: "MIME web archive", http: "HTTP exchange", har: "HAR archive",
  }[kind] || "mail archive");

  const mailOf = (record) => (record && record.mail && typeof record.mail === "object" ? record.mail : null);

  const overview = (m, parts, urls, headers, findings) => {
    const counts = m.counts && typeof m.counts === "object" ? m.counts : {};
    const attachments = Number.isFinite(counts.attachments) ? counts.attachments : parts.filter((p) => p && p.is_attachment).length;
    const list = [
      ["kind", m.label || kindWord(m.kind)],
      ["parts", `${parts.length}${m.truncated ? " (stopped early)" : ""}`],
      ["attachments", String(attachments)],
      ["URLs", String(Number.isFinite(counts.urls) ? counts.urls : urls.length)],
      ["parameters", String(Number.isFinite(m.params) ? m.params : 0)],
      ["headers read", String(Number.isFinite(counts.headers) ? counts.headers : headers.length)],
      ["sensitive", `${Number.isFinite(m.findings_total) ? m.findings_total : findings.length}${m.truncated ? "+" : ""}`],
      ["truncated", m.truncated ? "yes" : "no"],
      ["took", `${Number.isFinite(m.took_ms) ? m.took_ms : 0} ms`],
    ];
    if (Array.isArray(m.warnings) && m.warnings.length) { list.push(["warnings", String(m.warnings.length)]); }
    return { id: "mail-overview", label: "Mail overview", hint: m.label || kindWord(m.kind), facts: facts(list), head: null, rows: [], groups: [] };
  };

  const paramsSection = (findings, total) => {
    const sorted = findings.slice().sort((a, b) => EvilShared.RANK(a.severity) - EvilShared.RANK(b.severity) || String(a.category).localeCompare(String(b.category)) || String(a.param).localeCompare(String(b.param)));
    const cap = 400;
    const rows = sorted.slice(0, cap).map((f) => {
      const where = `${f.host || "?"}${f.path || ""}`;
      const source = f.source ? `${f.source.part || "archive"}${f.source.header ? ` · ${f.source.header}` : ""}` : "archive";
      return {
        k: f.param || f.category || "value",
        v: `${f.title || "Sensitive value"} · ${f.valueMasked || "hidden"}`,
        level: f.severity,
        title: f.title || "Sensitive value",
        detail: `${f.category || "mail"} · ${where} · ${f.valueMasked || ""} · ${source}`,
      };
    });
    const all = Number.isFinite(total) ? Math.max(total, findings.length) : findings.length;
    const more = all > cap ? `Showing ${cap} of ${all}.` : "";
    return {
      id: "mail-params", label: "Sensitive parameters",
      hint: more || String(all),
      facts: findings.length ? [] : facts([["sensitive", "nothing stood out"]]),
      head: ["Parameter", "Value"], rows: rowsOf(rows), groups: [],
      ...(more ? { more } : {}),
    };
  };

  const headersSection = (headers, counts) => {
    const cap = 200;
    const rows = headers.slice(0, cap).map((h) => ({
      k: h.name || "header", v: h.value || "", detail: h.part ? `in ${h.part}` : "",
    }));
    const more = headers.length > cap ? `Showing ${cap} of ${headers.length}.` : "";
    return {
      id: "mail-headers", label: "Headers worth reading", hint: more || String(headers.length),
      facts: headers.length ? [] : facts([["headers read", String(Number.isFinite(counts.headers) ? counts.headers : 0)], ["selected", "none"]]),
      head: ["Header", "Value"], rows: rowsOf(rows), groups: [],
      ...(more ? { more } : {}),
    };
  };

  const partsSection = (parts) => {
    const rows = parts.slice(0, 400).map((p) => {
      const indent = "\u00a0\u00a0".repeat(Math.max(0, Math.min(10, Number(p.depth) || 0)));
      const bits = [p.type || "part", fmt(Number(p.size) || 0)];
      if (p.encoding) { bits.push(p.encoding); }
      if (p.location) { bits.push(p.location); }
      if (p.is_attachment) { bits.push("attachment"); }
      if (p.is_message) { bits.push("nested message"); }
      return { k: `${indent}${p.name || p.type || p.id || "part"}`, v: bits.join(" · ") };
    });
    const more = parts.length > 400 ? "Showing 400 of " + parts.length + "." : "";
    return {
      id: "mail-parts", label: "Parts", hint: more || String(parts.length),
      facts: parts.length ? [] : facts([["parts", "none read"]]),
      head: ["Part", "About"], rows: rowsOf(rows), groups: [],
      ...(more ? { more } : {}),
    };
  };

  const urlsSection = (urls) => {
    const cap = 200;
    const rows = urls.slice(0, cap).map((u) => ({
      k: u.url || `${u.host || "?"}${u.path || ""}`,
      v: `${u.host || "?"}${u.path || ""}`,
      detail: [u.how || "found", u.severity || "", ...(Array.isArray(u.sources) ? u.sources : [])].filter(Boolean).join(" · "),
    }));
    const more = urls.length > cap ? `Showing ${cap} of ${urls.length}.` : "";
    return {
      id: "mail-urls", label: "URLs found", hint: more || String(urls.length),
      facts: urls.length ? [] : facts([["URLs", "none found"]]),
      head: ["Address", "Where"], rows: rowsOf(rows), groups: [],
      ...(more ? { more } : {}),
    };
  };

  const notSection = (m) => {
    const notes = [];
    if (m.truncated) { notes.push("The archive was only read in part."); }
    for (const w of Array.isArray(m.warnings) ? m.warnings : []) { notes.push(String(w)); }
    const hit = m.limits && Array.isArray(m.limits.hit) ? m.limits.hit : [];
    for (const name of hit) { notes.push(`Stopped at the ${name} limit.`); }
    notes.push("whether a token still works, or where a link leads. Nothing here was fetched.");
    const seen = new Set(), rows = [];
    for (const note of notes) {
      const text = show(note, 600);
      if (!text || seen.has(text)) { continue; }
      seen.add(text);
      rows.push({ k: "", v: text });
    }
    return { id: "mail-not", label: "Not checked", hint: "", facts: [], head: null, rows: rowsOf(rows), groups: [] };
  };

  // The six sections that sit after the base ones. Plain data only, so the
  // pop-up, the text report and a JSON copy all tell the same story.
  const mailSections = (record) => {
    const m = mailOf(record);
    if (!m) { return []; }
    const parts = Array.isArray(m.parts) ? m.parts : [];
    const headers = Array.isArray(m.headers) ? m.headers : [];
    const urls = Array.isArray(m.urls) ? m.urls : [];
    const findings = Array.isArray(m.findings) ? m.findings : [];
    const counts = m.counts && typeof m.counts === "object" ? m.counts : {};
    // All six are always present, even when a section has nothing to show.
    // The panel and the text report both draw an empty section as a heading
    // with a short line saying so, which is clearer than silently dropping it.
    return [
      overview(m, parts, urls, headers, findings),
      paramsSection(findings, Number.isFinite(m.findings_total) ? m.findings_total : findings.length),
      headersSection(headers, counts),
      partsSection(parts),
      urlsSection(urls),
      notSection(m),
    ];
  };

  const layout = (record, bytes = null) => {
    let base = [];
    try {
      if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.layout)) { base = MetadataEngine.layout(record, bytes) || []; }
    } catch { base = []; }
    return [...base, ...mailSections(record)];
  };

  const renderText = (record, bytes = null) => {
    const m = mailOf(record);
    if (!m) {
      if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.renderText)) { return MetadataEngine.renderText(record, bytes); }
      return "";
    }
    const sections = layout(record, bytes);
    const name = `METADATA DUMP  ${show(record && record.input && record.input.name || record && record.type && record.type.label || "archive", 200)}`;
    const summary = Array.isArray(record.summary) ? record.summary.join(" ") : "";
    const engine = record.engine || {};
    const made = String(engine.made_at || "").slice(0, 19).replace("T", " ");
    const foot = `metadata dump ${engine.version || "4.0.0-evil"}, ${made} UTC${record.took_ms === undefined ? "" : `, read in ${record.took_ms} ms`}`;
    if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.textPage)) {
      try { return MetadataEngine.textPage(name, summary, sections, foot); } catch { /* fall through to the local page */ }
    }
    // The base always has textPage. This is only for a harness that loaded
    // the report module on its own; it keeps the output legible.
    const lines = [name, summary];
    for (const s of sections) {
      lines.push("", `${s.label.toUpperCase()}${s.hint ? `  ${s.hint}` : ""}`);
      for (const [k, v] of s.facts) { lines.push(`  ${k}: ${v}`); }
      if (s.rows.length && s.rows[0].level) {
        for (const row of s.rows) {
          lines.push(`  ${String(row.level).toUpperCase().padEnd(6)}${row.title || row.k}`);
          if (row.detail) { lines.push(`        ${row.detail}`); }
        }
      } else if (s.head && s.rows.length) {
        lines.push(`  ${s.head[0]}  ${s.head[1]}`);
        for (const row of s.rows) { lines.push(`  ${row.k}  ${row.v}${row.detail ? `  (${row.detail})` : ""}`); }
      } else {
        for (const row of s.rows) { lines.push(`  ${row.v || row.k}`); }
      }
      if (s.more) { lines.push(`  ${s.more}`); }
    }
    lines.push("", foot);
    return `${lines.join("\n")}\n`;
  };

  return Object.freeze({ layout, mailSections, renderText });
})();

const EvilSweep = (() => {
  "use strict";

  const CAP = 400;
  const isFn = (v) => typeof v === "function";
  const SEV = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const rank = (s) => (s in SEV ? SEV[s] : 9);
  const levelOf = (s) => (s === "critical" || s === "high" ? "high" : s === "medium" || s === "low" ? "note" : "info");
  const severityOf = (s) => {
    const v = EvilShared.lower(s || "");
    return v in SEV ? v : v === "note" ? "medium" : "info";
  };
  const show = (value, n = 400) => {
    try {
      if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.showHidden)) { return MetadataEngine.showHidden(value, n); }
    } catch { /* harness */ }
    return EvilShared.visible(value, n);
  };

  const baseOf = () => {
    try { return document.baseURI || location.href; } catch { return "https://example.invalid/"; }
  };

  // The base's own tail() lives in the same outer IIFE. Use it when it is
  // there, because the wording and the cap should match the rest of Sweep.
  const tailOf = (address) => {
    try { if (typeof tail === "function") { return tail(address); } } catch { /* not loaded */ }
    let clean = String(address || "");
    try { if (typeof MetadataEngine !== "undefined" && isFn(MetadataEngine.cleanAddress)) { clean = MetadataEngine.cleanAddress(clean); } } catch { /* local */ }
    return clean.length > 160 ? `${clean.slice(0, 70)}...${clean.slice(-80)}` : clean;
  };

  const pairOf = (p) => ({
    name: String(p && (p.name ?? p.key ?? p.param) || ""),
    value: String((p && (p.value ?? p.val)) ?? ""),
    rawName: String(p && (p.rawName ?? p.name ?? p.key ?? p.param) || ""),
    rawValue: String((p && (p.rawValue ?? p.value ?? p.val)) ?? ""),
  });

  const parseUrl = (href, base) => {
    const raw = String(href || "").trim();
    if (!raw) { return null; }
    const ns = typeof EvilUrls !== "undefined" ? EvilUrls : null;
    if (ns) {
      for (const name of ["parse", "parseUrl", "url"]) {
        if (!isFn(ns[name])) { continue; }
        try {
          const p = ns[name](raw, base || null);
          if (p && (p.href || p.url)) {
            return {
              href: String(p.href || p.url),
              scheme: String(p.scheme || p.protocol || "").replace(/:$/, ""),
              host: String(p.host || p.hostname || ""),
              port: String(p.port || ""),
              path: String(p.path || p.pathname || ""),
              query: String(p.query || p.search || ""),
              fragment: String(p.fragment || p.hash || ""),
              params: (Array.isArray(p.params) ? p.params : []).map(pairOf),
              hashParams: (Array.isArray(p.hashParams) ? p.hashParams : []).map(pairOf),
            };
          }
        } catch { /* try the next alias */ }
      }
    }
    const u = EvilShared.urlOf(raw, base || baseOf());
    if (!u) { return null; }
    const params = [], hashParams = [];
    try { for (const [name, value] of u.searchParams) { params.push({ name, value, rawName: name, rawValue: value }); } } catch { /* broken query */ }
    const hash = u.hash.replace(/^#/, "");
    if (hash.includes("=")) {
      for (const bit of hash.split("&")) {
        const i = bit.indexOf("=");
        if (i > 0) { hashParams.push({ name: bit.slice(0, i), value: bit.slice(i + 1), rawName: bit.slice(0, i), rawValue: bit.slice(i + 1) }); }
      }
    }
    return {
      href: u.href, scheme: u.protocol.replace(/:$/, ""), host: u.hostname, port: u.port,
      path: u.pathname, query: u.search, fragment: u.hash, params, hashParams,
    };
  };

  const normalize = (f, parsed) => {
    if (!f || typeof f !== "object") { return null; }
    const raw = f.value ?? f.rawValue ?? null;
    const rawText = raw === null || raw === undefined ? "" : String(raw);
    const mailto = parsed && parsed.scheme === "mailto";
    const masked = EvilShared.visible(f.valueMasked || (rawText ? EvilShared.mask(rawText) : ""), 120);
    // The classifier is not supposed to put a raw value in a title or detail,
    // but a swapped or future rule might. If it happens to echo the value,
    // replace it with the mask before the string reaches a row.
    const safe = (text, n) => {
      let s = String(text === null || text === undefined ? "" : text);
      if (rawText.length >= 4) { s = s.split(rawText).join(masked || "••••"); }
      return EvilShared.visible(s, n);
    };
    return {
      category: EvilShared.visible(f.category || f.rule || "mail.finding", 120),
      severity: severityOf(f.severity),
      rule: EvilShared.visible(f.rule || f.code || "sweep.finding", 120),
      param: EvilShared.visible(f.param || f.name || "", 120),
      valueMasked: masked,
      valueHash: EvilShared.visible(f.valueHash || (rawText ? EvilShared.hashSync(rawText) : ""), 100),
      host: EvilShared.visible(f.host || (parsed && parsed.host) || "", 200),
      path: EvilShared.visible(mailto
        ? EvilShared.maskEmail(f.path !== undefined ? f.path : (parsed && parsed.path) || "")
        : f.path || (parsed && parsed.path) || "", 300),
      title: safe(f.title || "Sensitive parameter", 300),
      detail: safe(f.detail || "", 600),
      source: { part: "page", header: null, offset: null, mimeDepth: 0, encoding: "" },
    };
  };

  const isUnsub = (f) => {
    if (!f) { return false; }
    return f.category === "email.action" || /unsub|prefer|opt.?out/i.test(`${f.rule || ""} ${f.param || ""} ${f.title || ""}`);
  };

  // The categories and rules below mirror EvilClassify so a page looks the
  // same when the classifier module is missing or threw on one link.
  const fallback = (parsed) => {
    const out = [];
    const rules = [
      [/token|tkn|jwt|bearer|auth|code|state|session|sig|signature|key|secret|password|passwd/i, "auth.token", "high", "param.auth.token", "Token in a link", "Anyone with this page can follow the link with the token."],
      [/unsubscribe|unsub|opt.?out|preference|prefs/i, "email.action", "medium", "param.email.action", "Unsubscribe or preference token", "One click changes this person's mail settings."],
      [/email|e-mail|mail|recipient|address/i, "pii", "low", "param.pii", "Email address in a link", "A real address, tied to this page."],
      [/redirect|return|next|continue|goto|target|dest/i, "redirect", "medium", "param.redirect", "Redirect parameter", "It can send the reader somewhere they did not choose."],
      [/utm_|fbclid|gclid|mc_eid|ref/i, "tracking", "info", "param.tracking", "Tracking parameter", "It says where the click came from."],
      [/uid|user|account|customer|member|subscriber/i, "id.opaque", "low", "param.id.opaque", "Account identifier", "It ties the page to one person."],
    ];
    const valueRules = [
      [/^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./, "auth.token", "critical", "value.auth.token", "JWT in a link", "A signed login token. Its payload is readable."],
      [/^AKIA[0-9A-Z]{16}$/, "secret.literal", "critical", "value.secret.aws", "AWS access key", "A long-lived key, if it was not cancelled."],
      [/^[^@\s]+@[^@\s]+\.[^@\s]+$/, "pii", "low", "value.pii.email", "Email address in a link", "A real address, tied to this page."],
    ];
    const make = (category, severity, rule, title, detail, param, value) => ({
      category, severity, rule, param,
      valueMasked: EvilShared.mask(value), valueHash: EvilShared.hashSync(value),
      host: parsed.host, path: parsed.path, title, detail,
    });
    for (const p of [...parsed.params, ...parsed.hashParams]) {
      const name = String(p.name || ""), value = String(p.value || "");
      if (!name && !value) { continue; }
      for (const [rx, category, severity, rule, title, detail] of rules) {
        if (rx.test(name)) { out.push(make(category, severity, rule, title, detail, name, value)); break; }
      }
      for (const [rx, category, severity, rule, title, detail] of valueRules) {
        if (rx.test(value)) { out.push(make(category, severity, rule, title, detail, name, value)); break; }
      }
    }
    for (const bit of String(parsed.path || "").split("/")) {
      if (bit.length >= 32 && EvilShared.opaqueShape(bit)) {
        out.push(make("id.opaque", "medium", "path.opaque", "Opaque identifier in the path", "A long random-looking piece. It may be a handle for one account or file.", "", bit));
        break;
      }
    }
    return out;
  };

  const classifyOne = (parsed) => {
    const ns = typeof EvilClassify !== "undefined" ? EvilClassify : null;
    let ran = false;
    const out = [];
    if (ns) {
      for (const name of ["classifyUrl", "scanUrl", "inspectUrl"]) {
        if (!isFn(ns[name])) { continue; }
        ran = true;
        try { const r = ns[name](parsed, { source: "sweep" }); if (Array.isArray(r)) { out.push(...r); } else if (r && Array.isArray(r.findings)) { out.push(...r.findings); } } catch { /* try params */ }
        break;
      }
      if (!ran) {
        for (const name of ["classifyParam", "param", "classifyValue", "value"]) {
          if (!isFn(ns[name])) { continue; }
          ran = true;
          for (const p of [...parsed.params, ...parsed.hashParams]) {
            try {
              const r = ns[name](p.name, p.value, parsed, { source: "sweep" });
              if (Array.isArray(r)) { out.push(...r); } else if (r && Array.isArray(r.findings)) { out.push(...r.findings); } else if (r && typeof r === "object") { out.push(r); }
            } catch { /* one bad param */ }
          }
          break;
        }
      }
    }
    // EvilClassify.classifyUrl reads parameters. A token that sits in a long
    // opaque path segment with no query string returns nothing there, so fall
    // back to the local rules when the classifier found nothing at all.
    if (!ran || !out.length) { out.push(...fallback(parsed)); }
    return out.map((f) => normalize(f, parsed)).filter(Boolean);
  };

  const urlsIn = (text) => {
    const out = [];
    const s = String(text || "");
    for (const m of s.matchAll(/https?:\/\/[^\s<>"']+/gi)) { out.push(m[0]); }
    for (const m of s.matchAll(/mailto:[^\s<>"']+/gi)) { out.push(m[0]); }
    return out;
  };

  const pageRoots = () => {
    const roots = [document];
    try {
      let seen = 0;
      for (let i = 0; i < roots.length && roots.length < 40; i++) {
        const walk = document.createTreeWalker(roots[i], NodeFilter.SHOW_ELEMENT);
        for (let n = walk.nextNode(); n && seen < 20000; n = walk.nextNode()) {
          seen++;
          if (n.shadowRoot) { roots.push(n.shadowRoot); }
        }
      }
    } catch { /* a page without a DOM is allowed */ }
    return roots;
  };

  // Reads the page and returns one Sweep-shaped group. It never fetches and
  // never writes to the page.
  const scanDocument = () => {
    const group = { id: "mail-links", name: "Sensitive links", about: "", total: 0, rows: [] };
    const findings = [], seen = new Map();
    let scanned = 0;

    const add = (el, href, parsed, list, why) => {
      if (!parsed || !list.length) { return; }
      const key = parsed.href || href;
      if (seen.has(key)) { return; }
      const worst = list.slice().sort((a, b) => rank(a.severity) - rank(b.severity))[0];
      const where = `${worst.host || "?"}${worst.path || ""}`;
      // The base sweep expects exactly these row fields. The classifier's
      // detail is merged into the masked summary, never the raw value.
      const row = {
        el,
        url: /^https?:/i.test(parsed.href || "") ? parsed.href : null,
        level: levelOf(worst.severity),
        title: show(list.length > 1 ? `${worst.title} (+${list.length - 1} more)` : worst.title, 220),
        detail: show(`${worst.category} · ${where} · ${worst.valueMasked || ""}${why ? ` · ${why}` : ""}`, 320),
      };
      seen.set(key, row);
      group.total++;
      if (group.rows.length < CAP) { group.rows.push(row); }
      findings.push(...list);
    };

    try {
      const roots = pageRoots();
      const all = (selector) => {
        const out = [];
        for (const root of roots) {
          try { out.push(...root.querySelectorAll(selector)); } catch { /* a bad selector is not a page fault */ }
        }
        return out;
      };

      // Links and areas. A query string is the usual place for a token, but a
      // long opaque path segment is just as good, so every link is classified.
      for (const el of all("a[href],area[href]")) {
        if (++scanned > 4000) { break; }
        const href = String(el.getAttribute("href") || "").replace(/[\t\n\r]/g, "").trim();
        if (!href || href[0] === "#" || /^(?:javascript|vbscript|data|blob):/i.test(href)) { continue; }
        if (/^mailto:/i.test(href)) {
          const parsed = parseUrl(href, null);
          if (!parsed) { continue; }
          let list = classifyOne(parsed);
          const words = `${href} ${el.textContent || ""} ${el.getAttribute("aria-label") || ""} ${el.getAttribute("title") || ""}`;
          if (/unsubscribe|opt.?out|preference/i.test(words) && !list.some(isUnsub)) {
            const address = href.slice(7).split("?")[0];
            const domain = address.includes("@") ? address.slice(address.lastIndexOf("@") + 1) : "";
            list = [...list, {
              category: "email.action", severity: "medium", rule: "mailto.unsubscribe", param: "mailto",
              valueMasked: EvilShared.maskEmail(address), valueHash: EvilShared.hashSync(address),
              host: domain, path: "", title: "Unsubscribe address",
              detail: "A mailto link that changes mail settings. The address itself is a handle.",
            }].map((f) => normalize(f, parsed)).filter(Boolean);
          }
          add(el, href, parsed, list, "mailto");
          continue;
        }
        const parsed = parseUrl(href, baseOf());
        if (!parsed || !/^https?$/i.test(parsed.scheme || "")) { continue; }
        const list = classifyOne(parsed);
        if (list.length) { add(el, href, parsed, list, ""); }
      }

      // Forms. The action's own query and the named fields both count: a
      // hidden CSRF field is a token even when the method is POST.
      for (const form of all("form")) {
        if (++scanned > 4000) { break; }
        const action = String(form.getAttribute("action") || "").trim() || baseOf();
        const parsed = parseUrl(action, baseOf());
        if (!parsed) { continue; }
        const method = EvilShared.lower(form.getAttribute("method") || "get");
        const fields = [];
        try {
          for (const input of form.querySelectorAll("input[name],select[name],textarea[name]")) {
            const name = input.getAttribute("name");
            if (!name) { continue; }
            const type = EvilShared.lower(input.getAttribute("type") || "");
            if (/^(?:submit|button|file|image|reset)$/.test(type)) { continue; }
            fields.push({ name, value: String(input.value ?? input.getAttribute("value") ?? ""), rawName: name, rawValue: String(input.value ?? "") });
          }
        } catch { /* a form without fields */ }
        const combined = { ...parsed, params: [...parsed.params, ...fields] };
        const list = classifyOne(combined);
        if (list.length) { add(form, parsed.href, combined, list, method === "post" ? "form, sent by POST" : "form"); }
      }

      // The DOM's own unsubscribe hints: link rel, meta names, and anchors
      // whose words say unsubscribe even when the classifier saw nothing.
      const unsubEls = all("link[rel~='unsubscribe' i],a[rel~='unsubscribe' i],meta[name='list-unsubscribe' i],meta[name='List-Unsubscribe' i]");
      for (const el of unsubEls) {
        const raw = String(el.getAttribute("href") || el.getAttribute("content") || "");
        for (const hit of urlsIn(raw)) {
          const parsed = parseUrl(hit, baseOf());
          if (!parsed) { continue; }
          let list = classifyOne(parsed);
          if (!list.some(isUnsub)) {
            list = [...list, {
              category: "email.action", severity: "medium", rule: "header.unsubscribe", param: "list-unsubscribe",
              valueMasked: EvilShared.mask(hit), valueHash: EvilShared.hashSync(hit),
              host: parsed.host, path: parsed.path, title: "Unsubscribe link in the page",
              detail: "A link the page sets aside for changing mail settings.",
            }].map((f) => normalize(f, parsed)).filter(Boolean);
          }
          add(el, parsed.href, parsed, list, "unsubscribe hint");
        }
      }
    } catch { /* a broken page still gets the group it has */ }

    group.about = group.total
      ? `${group.total} link${group.total === 1 ? "" : "s"} with parameters worth a look. Nothing was fetched.`
      : "No links with sensitive parameters were found.";
    if (group.total > group.rows.length) { group.about += ` Showing ${group.rows.length} of ${group.total}.`; }
    // The public shape is the group itself. The findings behind it are kept
    // as a non-enumerable extra for callers that want them, so JSON and the
    // sweep view see exactly the base group shape.
    try { Object.defineProperty(group, "findings", { value: findings.slice(0, 2000), enumerable: false }); } catch { /* frozen is fine */ }
    return group;
  };

  // Replaces sweep.run once. The original still does all the work; this only
  // adds one group and recomputes the two counts the badge reads.
  const wrap = (sweep) => {
    if (!sweep || !isFn(sweep.run) || sweep.run.__evilMailSweep) { return; }
    const original = sweep.run;
    const wrapped = async function (...args) {
      const began = EvilShared.now();
      const result = await original.apply(this, args);
      try {
        if (result && Array.isArray(result.groups)) {
          const group = scanDocument();
          const at = result.groups.findIndex((g) => g && g.id === group.id);
          if (at >= 0) { result.groups[at] = group; } else { result.groups.push(group); }
          const rows = result.groups.flatMap((g) => Array.isArray(g.rows) ? g.rows : []);
          result.high = rows.filter((x) => x && x.level === "high").length;
          result.note = rows.filter((x) => x && x.level === "note").length;
          if (!Array.isArray(result.failed)) { result.failed = []; }
          if (!result.skipped || typeof result.skipped !== "object") { result.skipped = {}; }
          result.took_ms = Math.max(0, Math.round((Number.isFinite(result.took_ms) ? result.took_ms : 0) + (EvilShared.now() - began)));
        }
      } catch (e) {
        if (result && Array.isArray(result.failed)) { result.failed.push(`sensitive links: ${e && e.name || "failed"}`); }
      }
      return result;
    };
    wrapped.__evilMailSweep = true;
    sweep.run = wrapped;
  };

  return Object.freeze({ wrap, scanDocument });
})();
