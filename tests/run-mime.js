// Runs the EvilMime fixtures. Each fixture directory holds one input file and
// an expected.json. Checks are deliberately explicit so a failure names the
// field that disagreed.
"use strict";
const fs = require("fs");
const path = require("path");
const { loadModules } = require("./load");

const DIR = path.resolve(__dirname, "..", "fixtures", "mime");
const mods = loadModules({ only: ["shared.js", "mail-mime.js"] });
const M = mods.EvilMime;
if (!M) { console.error("EvilMime missing"); process.exit(2); }

const norm = (s) => String(s == null ? "" : s).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
const trim = (s) => norm(s).replace(/[ \t]+/g, " ").trim();
const allText = (msg) => msg.parts.map((p) => (p.text || "") + "\n" + (p.contentLocation || "") + "\n" + (p.resolvedLocation || "") + "\n" + p.headers.map((h) => h.name + ": " + h.value).join("\n")).join("\n") + "\n" + (msg.snapshot ? Object.values(msg.snapshot).join("\n") : "") + "\n" + (msg.meta ? Object.values(msg.meta).join("\n") : "");

function extractUrls(hay) {
  const out = new Set();
  for (const m of hay.matchAll(/\b(?:https?|file):\/\/[^\s"'<>]+/gi)) {
    let u = m[0].replace(/[.,;:!?\]}\\"']+$/g, "");
    out.add(u);
  }
  // Relative links inside attributes are still URLs; the fixtures include one
  // in an HTTP response body.
  for (const m of hay.matchAll(/(?:href|src|action|content)\s*=\s*["']([^"']+)["']/gi)) {
    const u = m[1];
    if (u.startsWith("/") && !u.startsWith("//")) { out.add(u); }
    else if (/^(?:https?|file):\/\//i.test(u)) { out.add(u); }
  }
  return out;
}

let checks = 0, failures = 0;
const fail = (name, field, detail) => { failures++; console.log(`  FAIL ${name} ${field}: ${detail}`); };
const eq = (name, field, got, want) => {
  checks++;
  if (JSON.stringify(got) !== JSON.stringify(want)) { fail(name, field, `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); }
};
const has = (name, field, got, needle) => {
  checks++;
  if (!String(got).includes(needle)) { fail(name, field, `missing ${JSON.stringify(needle)} in ${JSON.stringify(String(got).slice(0, 200))}`); }
};
const hasNot = (name, field, got, needle) => {
  checks++;
  if (String(got).includes(needle)) { fail(name, field, `unexpected ${JSON.stringify(needle)}`); }
};

for (const dir of fs.readdirSync(DIR).sort()) {
  const d = path.join(DIR, dir);
  if (!fs.statSync(d).isDirectory()) { continue; }
  const expPath = path.join(d, "expected.json");
  if (!fs.existsSync(expPath)) { continue; }
  const exp = JSON.parse(fs.readFileSync(expPath, "utf8"));
  const file = path.join(d, exp.file);
  if (!fs.existsSync(file)) { fail(dir, "file", `missing ${exp.file}`); continue; }
  const bytes = new Uint8Array(fs.readFileSync(file));
  let sniff = null, msg = null;
  try { sniff = M.sniff(bytes, { name: exp.file }); } catch (e) { fail(dir, "sniff threw", e.stack || e); }
  if (exp.sniff) {
    checks++;
    if (!sniff || sniff.kind !== exp.sniff.kind) { fail(dir, "sniff.kind", `got ${sniff && sniff.kind} want ${exp.sniff.kind}`); }
    if (exp.sniff.minConfidence !== undefined && sniff) {
      checks++;
      if (!(sniff.confidence >= exp.sniff.minConfidence)) { fail(dir, "sniff.confidence", `got ${sniff.confidence} want >= ${exp.sniff.minConfidence}`); }
    }
  }
  try { msg = M.parse(bytes, { name: exp.file }); } catch (e) { fail(dir, "parse threw", e.stack || e); continue; }
  if (!msg) { fail(dir, "parse", "returned null"); continue; }
  const text = allText(msg);
  if ("kind" in exp) { eq(dir, "kind", msg.kind, exp.kind); }
  if ("parts" in exp) { eq(dir, "parts", msg.parts.length, exp.parts); }
  if ("truncated" in exp) { eq(dir, "truncated", !!msg.truncated, !!exp.truncated); }
  if ("subject" in exp) { eq(dir, "subject", msg.meta.subject, exp.subject); }
  if ("from" in exp) { eq(dir, "from", msg.meta.from, exp.from); }
  if ("envelopeFrom" in exp) { eq(dir, "envelopeFrom", msg.meta.envelopeFrom, exp.envelopeFrom); }
  if ("snapshotContentLocation" in exp) { eq(dir, "snapshotContentLocation", msg.snapshot.snapshotContentLocation, exp.snapshotContentLocation); }
  if ("charset" in exp) { eq(dir, "charset", msg.root.charset, exp.charset); }
  if ("transferEncoding" in exp) { eq(dir, "transferEncoding", msg.root.transferEncoding, exp.transferEncoding); }
  if ("partMimes" in exp) { eq(dir, "partMimes", msg.parts.map((p) => p.contentType.mime), exp.partMimes); }
  if ("partIds" in exp) { eq(dir, "partIds", msg.parts.map((p) => p.id), exp.partIds); }
  if ("contentLocations" in exp) { eq(dir, "contentLocations", msg.parts.map((p) => p.contentLocation).filter(Boolean), exp.contentLocations); }
  if ("contentIds" in exp) { eq(dir, "contentIds", msg.parts.map((p) => p.contentId).filter(Boolean), exp.contentIds); }
  if ("resolvedLocations" in exp) {
    for (const [id, want] of Object.entries(exp.resolvedLocations)) {
      const p = msg.parts.find((x) => x.id === id);
      eq(dir, `resolvedLocations[${id}]`, p && p.resolvedLocation, want);
    }
  }
  if ("isMessageById" in exp) {
    for (const [id, want] of Object.entries(exp.isMessageById)) {
      const p = msg.parts.find((x) => x.id === id);
      eq(dir, `isMessageById[${id}]`, !!(p && p.isMessage), want);
    }
  }
  if ("headers" in exp) {
    for (const [k, want] of Object.entries(exp.headers)) {
      const vals = msg.root.headers.filter((h) => h.name.toLowerCase() === k.toLowerCase()).map((h) => M.decodedHeader ? M.decodedHeader(msg.root.headers, k, "") : h.value);
      eq(dir, `header ${k}`, trim(vals[0] || ""), trim(want));
    }
  }
  if ("nestedSubject" in exp) {
    const found = msg.parts.some((p) => p.id !== "root" && trim(M.decodedHeader ? M.decodedHeader(p.headers, "subject", "") : p.headers.filter((h) => h.name.toLowerCase() === "subject").map((h) => h.value)[0]) === trim(exp.nestedSubject));
    checks++;
    if (!found) { fail(dir, "nestedSubject", `not found ${JSON.stringify(exp.nestedSubject)}`); }
  }
  if ("byLocationCounts" in exp) {
    for (const [loc, want] of Object.entries(exp.byLocationCounts)) {
      const got = msg.byLocation && msg.byLocation.get ? (msg.byLocation.get(loc) || []).length : -1;
      eq(dir, `byLocationCounts[${loc}]`, got, want);
    }
  }
  if ("partTextContains" in exp) {
    for (const [id, needle] of Object.entries(exp.partTextContains)) {
      const p = msg.parts.find((x) => x.id === id);
      has(dir, `partTextContains[${id}]`, p && p.text || "", needle);
    }
  }
  for (const needle of exp.textContains || []) { has(dir, "textContains", text, needle); }
  for (const needle of exp.textExcludes || []) { hasNot(dir, "textExcludes", text, needle); }
  for (const needle of exp.warningsInclude || []) { has(dir, "warningsInclude", (msg.warnings || []).join(" | "), needle); }
  if (Array.isArray(exp.urls)) {
    const got = extractUrls(text);
    for (const u of exp.urls) {
      checks++;
      if (!got.has(u)) { fail(dir, "urls", `missing ${u} (got ${[...got].join(", ")})`); }
    }
  }
}

console.log(`\nmime fixtures: ${checks} checks, ${failures} failure(s)`);
process.exitCode = failures ? 1 : 0;
