// Quick load check: every module parses, every namespace exists, and a tiny
// inline email is classified end to end when the orchestrator is present.
"use strict";
const { loadModules } = require("./load");

const mods = loadModules();
console.log("missing modules:", mods.__missing.length ? mods.__missing.join(", ") : "none");
for (const name of ["EvilShared", "EvilMime", "EvilUrls", "EvilClassify", "EvilIngest", "EvilMail", "EvilReport", "EvilSweep"]) {
  const m = mods[name];
  console.log(`${name}: ${m ? `${Object.keys(m).length} exports [${Object.keys(m).slice(0, 12).join(", ")}${Object.keys(m).length > 12 ? ", ..." : ""}]` : "MISSING"}`);
}

(async () => {
  if (!mods.EvilMail || !mods.EvilMail.analyze) { return; }
  const eml = [
    "From: Sender <sender@example.com>",
    "To: reader@example.com",
    "Subject: =?utf-8?Q?Your_magic_link?=",
    "MIME-Version: 1.0",
    "List-Unsubscribe: <https://esp.example.com/u?u=12345&t=deadbeefdeadbeefdeadbeef>",
    "Content-Type: text/plain; charset=utf-8",
    "",
    "Sign in: https://app.example.com/login?token=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789&next=https%3A%2F%2Fevil.example%2F%3Faccess_token%3Dzzzz",
    "",
  ].join("\r\n");
  const bytes = new TextEncoder().encode(eml);
  try {
    const record = await mods.EvilMail.analyze({ bytes, name: "smoke.eml", content_type: "message/rfc822", request: {} }, { what: "smoke" });
    if (!record) { console.log("EvilMail.analyze returned null for smoke.eml"); return; }
    console.log("smoke record:", record.type && record.type.detected, "findings:", record.findings && record.findings.length);
    console.log("mail findings:", (record.mail && record.mail.findings || []).map((f) => `${f.severity}:${f.category}:${f.param}:${f.valueMasked}`).join(" | "));
  } catch (e) {
    console.error("smoke test threw:", e && e.stack || e);
    process.exitCode = 1;
  }
})();
