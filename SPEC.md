# EVIL METADATA DUMP — EXTENSION SPEC

## Goal

Extend the v4.0.0 userscript at `../metadata-dump.user.js` with a wide-open
mail and archive leak scanner. The result is one drop-in userscript:
`out/metadata-dump-evil.user.js`. No new permissions, no network calls, no page
access for parsing, no eval. The final file should be at least 6,000 lines and
500,000 characters; each module below is expected to be substantial and
production-grade, not a sketch.

The scanner looks for sensitive query parameters and related secrets in:

- `.eml`, raw RFC 822 messages
- `.mht`, `.mhtml`, MIME HTML archives
- raw HTTP request/response dumps
- HAR exports
- attachments: vCard, iCalendar, PDF, Office relationships, nested ZIP/HTML

It reports auth tokens, magic links, session/state values, unsubscribe and
preference tokens, PII, pre-signed cloud URLs, tracking IDs, opaque IDs,
redirect parameters, and literal secrets. It never fetches anything.

## Paths

- Base (read-only): `../metadata-dump.user.js`
- Source: `src/*.js`
- Build: `build.py` (owned by the lead, not the agents)
- Output: `out/metadata-dump-evil.user.js`
- Fixtures: `fixtures/<area>/...`
- Notes: `NOTES-<area>.md`

## Module order and namespaces

Files are concatenated in this order inside the base script's outer IIFE,
immediately before the `listening` section:

1. `shared.js`      -> `const EvilShared = (() => { ... })();`
2. `mail-mime.js`   -> `const EvilMime = (() => { ... })();`
3. `mail-urls.js`   -> `const EvilUrls = (() => { ... })();`
4. `mail-classify.js` -> `const EvilClassify = (() => { ... })();`
5. `mail-ingest.js` -> `const EvilIngest = (() => { ... })();`
6. `mail-engine.js` -> `const EvilMail = (() => { ... })();`
7. `mail-ui.js`     -> `const EvilReport = (() => { ... })();`
                       `const EvilSweep = (() => { ... })();`

Rules:

- Plain scripts, no ESM `import`/`export`, no CommonJS.
- Each module is one IIFE assigned to its namespace. Nothing else may leak
  into the shared scope.
- No top-level DOM access except `mail-ui.js`. No `window`, `document`, or
  `location` in the parser/classifier modules.
- No network, no `fetch`, no `XMLHttpRequest`, no `GM_xmlhttpRequest`.
- No `eval`, no `new Function`, no `innerHTML` with untrusted content.
- Use `EvilShared` for limits, text decoding, hashing, masking, and byte
  helpers. Do not duplicate those.
- Modules may reference earlier namespaces at call time. Do not execute another
  namespace at module-definition time.
- Comments explain why, in the base script's voice. No placeholders, no TODOs,
  no "omitted for brevity".

## Shared data shapes

### Part (from EvilMime)

```js
{
  id: "root/1/0",          // stable path
  depth: 2,
  headers: [{ name, value, raw, offset }],
  headerMap: { "content-type": ["..."], ... },
  contentType: { mime: "text/html", type: "text", subtype: "html", params: {...} },
  disposition: { type: "attachment", params: {...} } | null,
  transferEncoding: "base64" | "quoted-printable" | "7bit" | ...,
  charset: "utf-8" | null,
  body: Uint8Array,         // transfer-decoded bytes
  text: string | null,      // charset-decoded text for text/* and message/*
  children: [Part],
  contentLocation: string | null,
  contentBase: string | null,
  contentId: string | null,
  isMultipart: boolean,
  isMessage: boolean,
  isText: boolean,
  isAttachment: boolean,
  size: number,             // decoded body bytes
  offset: number            // byte offset of this part in the source, if known
}
```

### Message (from EvilMime.parse)

```js
{
  kind: "eml" | "mhtml",
  root: Part,
  parts: [Part],            // flattened depth-first, root first
  byId: Map<string, Part>,  // Content-ID without angle brackets
  warnings: [string],
  truncated: boolean,
  bytes: number
}
```

### URL hit (from EvilUrls)

```js
{
  url: "https://host/path?a=1&token=x",
  raw: "...",               // as found, before decoding
  start: 123,               // offset in the scanned text
  end: 456,
  how: "href" | "src" | "css-url" | "srcset" | "meta-refresh" |
       "plain" | "json" | "header" | "svg" | "nested" | "jwt",
  decodedFrom: ["&amp;", "%3D"], // chain, empty if none
  base: "https://host/path" // resolution base, if any
}
```

### Parsed URL (from EvilUrls.parse)

```js
{
  href, scheme, host, port, path, query, fragment,
  params: [{ name, value, rawName, rawValue }],
  hashParams: [{ name, value, rawName, rawValue }],
  valid: boolean
}
```

### Finding (from EvilClassify)

```js
{
  category: "auth.token",
  severity: "critical" | "high" | "medium" | "low" | "info",
  rule: "param.auth.token",
  param: "token",
  valueMasked: "ab••••••yz",
  valueHash: "sha256:1f3c...",
  valueLen: 42,
  scheme: "https",
  host: "app.example.com",
  path: "/login",
  source: { part: "root/1", header: null, offset: 812, mimeDepth: 2,
            encoding: "qp>utf-8" },
  decodedFrom: ["&amp;"],
  confidence: 0.98,
  title: "Login token in the query string",
  detail: "A one-click login token. Anyone with the archive can use it."
}
```

### Mail record (from EvilMail)

A base-schema-compatible record with all normal fields plus:

```js
record.engine.schema = 3
record.type = { detected: "email" | "mhtml" | "http" | "har", label, family: "document" | "text", claims: [] }
record.mail = {
  kind, parts, headers, urls, params, findings, findings_total,
  summary: [string], warnings: [string], truncated: boolean,
  limits: { ... }, took_ms
}
```

`record.findings` also carries the mail findings in base format:
`{ severity, area: "mail", code, title, detail }`.

## Integration contract (lead-owned edits)

- `analyse()` calls `EvilMail.analyze(got, meta)` first. A null result falls
  back to the untouched `MetadataEngine.analyze`.
- `show()` uses `EvilReport.layout(shared, bytes)`.
- The report button uses `EvilReport.renderText(shared, bytes)`.
- `EvilSweep.wrap(sweep)` runs once after `sweep` is defined and before
  `sweep.start()`. It may replace `sweep.run` with a wrapper that calls the
  original and augments the result. It must never fetch.
- The base engine stays frozen and untouched.

## Limits

Use `EvilShared.LIMITS`:

- input 32 MB, parts 600, MIME depth 10
- URLs 12,000, params 60,000, findings 6,000
- decode rounds 3, recursion depth 3
- part text 8 MB, header value 64 KB
- time budget 20 s, yield every 25 parts or 200 URLs

Malformed input is normal. Record a warning and continue. Never throw out of
`EvilMail.analyze`; the caller must always get a record or null.

## Security and redaction

- Treat every byte and string from the archive as hostile.
- Strip C0/C1 controls from display strings; cap lengths.
- Mask values by default. Show scheme/host/path only.
- Hash values for correlation; never store the raw value in the record.
- `reveal` is a UI-only, per-row opt-in with a confirm. Exports stay redacted.
- Do not expand shorteners, do not fetch signed URLs, do not resolve DNS.
- Attachment scanners are read-only: no unzip to disk, no macro execution, no
  PDF rendering.

## Fixtures

Each agent owns `fixtures/<area>/`. Keep fixtures small (under 64 KB unless a
larger one is essential). Include an `expected.json` per fixture with the
minimum findings (category, severity, param, host). Prefer many small cases
over one giant file.

## Definition of done

- Module loads without syntax errors in a browser userscript context.
- API matches this spec.
- No cross-module edits.
- Notes file lists exports, limits, fixtures, and known gaps.
- Report files, line count, and character count.
