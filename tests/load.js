// Loads the evil modules the way the built userscript does: one lexical scope,
// inside the base script's outer IIFE. Used by the Node test harness.
"use strict";
const fs = require("fs");
const path = require("path");

const SRC = path.resolve(__dirname, "..", "src");
const ORDER = [
  ["shared.js", "EvilShared"],
  ["mail-mime.js", "EvilMime"],
  ["mail-urls.js", "EvilUrls"],
  ["mail-classify.js", "EvilClassify"],
  ["mail-ingest.js", "EvilIngest"],
  ["mail-engine.js", "EvilMail"],
  ["mail-ui.js", "EvilReport"],
];
const NAMES = ["EvilShared", "EvilMime", "EvilUrls", "EvilClassify", "EvilIngest", "EvilMail", "EvilReport", "EvilSweep"];

function stubEngine() {
  const rec = () => ({
    engine: { name: "metadata-engine", version: "4.0.0", schema: 2, made_at: new Date().toISOString() },
    input: { name: null, url: null, content_type: null, bytes: 0, partial: false, total_bytes: 0 },
    type: { detected: "text", label: "plain text", family: "text", claims: [] },
    hashes: null, structure: null, encoder: null, trailing: null, end_of_file: null,
    exif: [], xmp: [], iptc: { items: [], total: 0 }, photoshop: [], icc: null, c2pa: null, svg: null,
    pixels: null, thumbnails: null,
    map: [], binary: { entropy: 0, first_bytes: "", last_bytes: "", embedded: { items: [], total: 0 }, strings: { items: [], total: 0 } },
    extractable: [], findings: [], findings_total: 0, summary: [], not_covered: [], counts: { high: 0, note: 0, info: 0, ok: 0 },
    request: null, took_ms: 0,
  });
  return {
    VERSION: "4.0.0",
    analyze: async (input, meta = {}) => {
      const r = rec();
      r.input.bytes = input && input.length || 0;
      r.input.total_bytes = r.input.bytes;
      r.input.name = meta.name || null;
      r.input.url = meta.url || null;
      r.findings = (meta.notes || []).map((n) => ({ ...n }));
      return r;
    },
    layout: (r) => [{ id: "findings", label: "Findings", hint: "", facts: [], head: ["Field", "Value"], rows: [], groups: [] }],
    renderText: () => "BASE RENDER\n",
    textPage: (name, summary, sections, foot) => `${name}\n${summary}\n${sections.length} sections\n${foot}\n`,
    showHidden: (s, n = 4000) => String(s == null ? "" : s).slice(0, n),
    formatSize: (n) => `${n} bytes`,
    cleanAddress: (s) => String(s || ""),
    detect: () => "unknown",
  };
}

function loadModules(options = {}) {
  const missing = [];
  const parts = [];
  const only = options.only ? new Set(options.only) : null;
  for (const [file] of ORDER) {
    if (only && !only.has(file)) { continue; }
    const p = path.join(SRC, file);
    if (!fs.existsSync(p)) { missing.push(file); continue; }
    parts.push(`\n// ---- ${file} ----\n` + fs.readFileSync(p, "utf8"));
  }
  const exportExpr = NAMES.map((n) => `${n}: typeof ${n} === "undefined" ? null : ${n}`).join(", ");
  const code = `"use strict";\n${parts.join("\n")}\nreturn { ${exportExpr} };`;
  const MetadataEngine = options.MetadataEngine || stubEngine();
  const document = options.document || { querySelectorAll: () => [], baseURI: "https://page.example/" };
  const window = options.window || { location: { href: "https://page.example/" }, addEventListener() {} };
  const factory = new Function("MetadataEngine", "document", "window", "location", code);
  const mods = factory(MetadataEngine, document, window, window.location);
  mods.__missing = missing;
  mods.__MetadataEngine = MetadataEngine;
  return mods;
}

module.exports = { loadModules, stubEngine, SRC, ORDER, NAMES };
