# Engine, report and sweep — implementation notes

Owner: Agent 5 (orchestrator, report UI, live sweep, engine fixtures).
Files owned here:

- `src/mail-engine.js` — `EvilMail` (synchronous-ish async orchestrator).
- `src/mail-ui.js` — `EvilReport` and `EvilSweep`.
- `fixtures/engine/*` — nine archive fixtures plus `.expected.json`.
- `NOTES-engine.md` — this file.

Nothing outside those paths was edited. The base userscript, `SPEC.md`,
`src/shared.js`, `tests/`, `build.py` and every other agent's module are
untouched.

## Public API

```js
// src/mail-engine.js
const EvilMail = (() => { ... })();
EvilMail.analyze(got, meta)         // -> Promise<record | null>
EvilMail.analyzeBytes(bytes, meta)  // -> Promise<record | null>

// src/mail-ui.js
const EvilReport = (() => { ... })();
EvilReport.mailSections(record)     // -> Section[] (six sections, or [] without record.mail)
EvilReport.layout(record, bytes)    // -> base layout sections + the six mail sections
EvilReport.renderText(record, bytes)// -> string (base renderText if record has no .mail)

const EvilSweep = (() => { ... })();
EvilSweep.scanDocument()            // -> { id, name, about, total, rows } (one Sweep group)
EvilSweep.wrap(sweep)               // replaces sweep.run once; returns undefined
```

Namespaces are plain `const` IIFEs in the assembled scope. Module references
(`EvilMime`, `EvilUrls`, `EvilClassify`, `EvilIngest`, `MetadataEngine`) are
read at call time through `typeof`, so load order and partial harnesses never
throw at definition time.

## `EvilMail.analyze(got, meta)`

1. `got.bytes` must be a `Uint8Array` or `ArrayBuffer` and non-empty; otherwise
   `null`. `evilMail.analyze` never throws: the whole body is wrapped and the
   outer catch falls back to the minimal-record builder and finally to `null`.
2. Sniff with `EvilMime.sniff(bytes, { name, content_type, url })`. A `null`
   answer from `EvilMime` is final (the module owns the decision); local regex
   sniffing is used only when `EvilMime` is missing or threw. Kinds accepted:
   `eml`, `mhtml`, `http`, `har`. Anything else returns `null`.
3. Call `MetadataEngine.analyze(bytes, { ...meta, quick: true, notes: [],
   pause })` exactly once. A throw or non-object answer falls back to a
   minimal schema-3 record (`hashes: null`, `structure: null`, `exif/xmp/...`
   arrays, empty `iptc`, `binary` etc.). If the base succeeded and a later
   step throws, the successful base record is preserved.
4. Parse by kind:
   - `eml` / `mhtml`: `EvilMime.parse(bytes, { limits: EvilShared.LIMITS })`,
     then walk every flattened part (children depth-first; parts are never
     visited twice).
   - `http`: `EvilIngest.parseHttp(bytes, { limits })`; if absent or null,
     the local HTTP exchange reader.
   - `har`: `EvilIngest.parseHar(bytes, { limits })`; if absent or null, the
     local HAR reader. Entries are walked generically.
5. Per part: header classification, attachment/nested-message scan,
   text/HTML/CSS body scan, URL extraction. Ingest hooks:
   - `EvilIngest.scanHeaders(partLike, ctx)` where `partLike` is
     `{ id, depth, headers }`; if ingest ran it owns header findings and the
     classifier is not re-run over the same headers. Ingest warnings from
     `ctx.warnings` and `result.warnings` are carried into `mail.warnings`.
   - `EvilIngest.scanAttachment(part, ctx)` (aliases `scanPart`,
     `attachment`); returned findings and URLs (`findings`, `urls`, `hits`,
     `links`) are adopted.
   - `EvilIngest.scanText` / `text` / `scanBody` on decoded bodies when present.
   - `EvilIngest.parseHttp` / `parseHar` walks the returned object graph
     generically (request/response/entries/headers/queryString/postData/
     params/cookies/content/text), carrying the entry URL down as context so
     the same parameter in a query and a form body collapses.
6. URL extraction: `EvilUrls.extract(text, ctx)` / `extractHtml(html, base,
   opts)` / `extractCss(css, base)` / `extractJson(text, base)` / header
   extraction, with the engine's local extractor as fallback. URLs are queued
   and classified through `EvilClassify.classifyUrl(parsed, ctx)` (plus
   `classifyParam` on query/hash/form/cookie/JSON pairs). Nested URLs inside
   values are expanded up to the shared recursion ceiling.
7. Assemble the record, overriding: `engine.schema = 3`,
   `engine.version = "4.0.0-evil"`, `engine.name = "metadata-engine"`,
   `type = { detected, label, family, claims }` (`email`/`Email message`,
   `mhtml`/`MIME web archive`, `http`/`HTTP exchange`,
   `har`/`HAR archive`), merged `findings`, recomputed `counts`,
   `summary`, `not_covered`, and `mail`. `input` and any caller `request`
   block are kept.

### Mail record shape

`record.mail`:

- `kind`: `"eml" | "mhtml" | "http" | "har"`
- `label`, `parts[]`, `headers[]`, `urls[]` (all display-safe summaries)
- `params`: number of inspected parameters (also the count used in the summary)
- `findings[]`: display-safe mail findings, sorted by severity rank
- `findings_total`, `summary[]`, `warnings[]`, `truncated`
- `limits`: `{ bytes, parts, urls, params, findings, time_ms, hit: [...] }`
- `counts`: `{ parts, attachments, headers, header_rows, urls, params,
  findings, critical, high, medium, low, info }`
- `took_ms`
- `base`: `{ version, findings }` (what the base reader contributed)

`mail.findings[]` entries: `{ category, severity, rule, param, valueMasked,
valueHash, valueLen, scheme, host, path, source: { part, header, offset,
mimeDepth, encoding }, decodedFrom, confidence, capability, title, detail }`.
There is never a raw `value`/`rawValue`/`secret` field. `normalizeFinding`
recomputes masking from the raw value if a module omitted it, and scrubs any
echo of the raw value (length ≥ 4) out of `title`, `detail` and `path`.

### Summary wording

`mail.summary` / `record.summary` is one array of sentences:

- `<Label>, <N> part(s), <N> URL(s), <N> sensitive parameter(s).`
- `<N> can log in or change settings.` (from capability tags on findings:
  auth/session/state/email.action/secret/etc.)
- `<N> signed links can spend or download.` (from `cloud.signed` capability)
- `<N> unsubscribe or preference token(s).` (from unsubscribe/preference)
- `Nothing sensitive stood out.` when there are no findings;
  `The archive was only read in part.` when `truncated`.

## Findings mapping

`mail.findings` keeps the original severity returned by `EvilClassify`/ingest
(`critical`, `high`, `medium`, `low`, `info`). The base-shaped findings list is:

```js
{ severity: baseSeverity, area: "mail", code: finding.rule,
  title: finding.title,
  detail: `${category} · ${host}${path} · ${valueMasked}` }
```

with `critical|high -> high`, `medium|low -> note`, `info -> info`. Base
findings are merged with the mapped mail findings, deduplicated by
`severity|area|code|title|detail`, sorted by base rank
(`high, note, info, ok`), and capped at 6000. `record.counts` is recomputed
from that merged list.

## Limits and yielding

Shared `EvilShared.LIMITS` values are used throughout, with no private copies:

| limit | value | behaviour |
| --- | --- | --- |
| bytes | 32 MB | larger input is sliced to the limit; `limits.hit` gets `bytes` |
| parts | 600 | stop walking parts; `parts` |
| urls | 12000 | URL queue refusal/stop; `urls` |
| params | 60000 | parameter inspection stops; `params` |
| findings | 6000 | extra findings counted in `findings_total`, not stored; `findings` |
| time | 20000 ms soft budget | `checkStop()` stops loops and records `time` |
| yieldEvery | 25 parts | `await EvilShared.breathe()` every 25 parts |
| URL loop | — | `await EvilShared.breathe()` every 200 URLs/params |

Any limit hit sets `mail.truncated = true`, adds the name to
`mail.limits.hit`, and records a warning (`Stopped at the <name> limit; the
rest was not read.`) except for `findings`. Warnings are scrubbed of raw URL
query values, email addresses and token-like strings, deduplicated and capped
at 200. Oversized header values and text parts are clamped and reported.

## `EvilReport`

Section objects follow the base shape `{ id, label, hint, facts, head, rows,
groups }`, with optional `more`. Rows are `{ k, v }` pairs, or finding-style
`{ k, v, level?, title?, detail?, at? }` where used. All display strings pass
through `MetadataEngine.showHidden` (falling back to `EvilShared.visible`);
part sizes use `MetadataEngine.formatSize` (falling back to
`EvilShared.bytesLabel`). No DOM is touched and no CSS is added.

All six sections are always present when `record.mail` exists, in order:

1. `mail-overview` — **Mail overview** (kind, parts, URLs, params, findings,
   attachments, truncated flag, where the bytes came from).
2. `mail-params` — **Sensitive parameters**: findings rows (title, detail,
   category/severity, source); hint shows `"Showing 400 of N."` when the
   report's row cap applies.
3. `mail-headers` — **Headers worth reading**: redacted header name/value
   rows, cap 200 with `"Showing 200 of N."` in `hint` and `more`.
4. `mail-parts` — **Parts**: id, depth, type, size, encoding, name,
   disposition, flags, cap 400 with `"Showing 400 of N."`.
5. `mail-urls` — **URLs found**: scrubbed URLs with worst severity and
   sources, cap 200 with `"Showing 200 of N."` in `hint`/`more`.
6. `mail-not` — **Not checked**: truncated note, warnings, limits hit, and
   the standard "Nothing here was fetched." line.

`layout(record, bytes)` calls `MetadataEngine.layout(record, bytes)` and
appends `mailSections(record)`. `renderText(record, bytes)` uses the base
`MetadataEngine.textPage(name, summary, sections, foot)` with the base header
wording (`METADATA DUMP  <name>`) and footer wording
(`metadata dump <version>, <YYYY-MM-DD HH:MM:SS> UTC, read in <n> ms`). A
record without `.mail` falls through to `MetadataEngine.renderText(record,
bytes)`. The panel ignores `s.more`, so the "Showing X of Y." text is also
placed in `hint` where relevant; the text renderer prints both.

### Known base-panel note

The base panel ignores `s.more` and renders `s.hint` in the tab strip, while
`textPage` renders `s.more`. Both are populated for capped lists. The base
panel renders finding-style rows when the first row has `.title`/`.detail`
and table-style rows otherwise, matching what the six sections emit.

## `EvilSweep`

`scanDocument()` reads the current document (including open shadow roots via
`createTreeWalker`, up to 40 roots / 20 000 nodes) and returns one group:

```js
{ id: "mail-links", name: "Sensitive links", about, total, rows }
```

Rows are strictly `{ el, url, level, title, detail }`:

- `el` — the DOM element the base sweep's Dump/Reveal actions use.
- `url` — the resolved full address for `http(s)` rows (the base "Dump"
  action uses it); `null` for `mailto`/non-http rows.
- `level` — `critical|high -> high`, `medium|low -> note`, `info|info`.
- `title` — worst finding title (`+N more` when several).
- `detail` — `category · host/path · masked value [· why]`, scrubbed by
  `showHidden`; raw query values never appear.

Sources scanned:

- `a[href]` and `area[href]` with query/hash parameters or long opaque path
  segments (cap 4000 elements examined). `#…`, `javascript:`, `vbscript:`,
  `data:` and `blob:` are ignored.
- `form` elements: action query plus named `input/select/textarea` fields
  (skipping submit/button/file/image/reset); POST forms are labelled
  `form, sent by POST`.
- `mailto:` anchors; an unsubscribe/preference word in the link text, `href`,
  `aria-label` or `title` adds an `email.action` row with the address masked.
- DOM unsubscribe hints: `link[rel~="unsubscribe"]`, `a[rel~="unsubscribe"]`,
  `meta[name="list-unsubscribe"]` (case-insensitive).
- Duplicate URLs are reported once. Classification uses
  `EvilClassify.classifyUrl(parsed, { source: "sweep" })`; if the classifier
  returns nothing for a URL (for example an opaque path token outside the
  query string) local fallback rules mirroring `EvilClassify` categories run.
- Up to 400 links are kept in `rows`; `total` counts all found and `about`
  ends with `"Showing 400 of N."` when capped. The full findings list is
  attached as a non-enumerable `findings` property so JSON/`Object.keys` see
  only the base group shape.

`wrap(sweep)` is idempotent (`__evilMailSweep` marker). It keeps the original
`sweep.run`, awaits it with the same `this`/arguments, and on an object result
with `groups` appends (or replaces) the `"Sensitive links"` group, recomputes
`high`/`note` from all rows (the two counts the badge reads), ensures
`skipped` is an object and `failed` is an array, and adds the wrapper's
elapsed time to `took_ms`. `when`, `page`, and the original result object
identity are preserved. Errors in the added scan are recorded in
`result.failed` with a name only — never a raw value.

## Interop and fallbacks

The orchestrator and UI modules tolerate absent or evolving sibling modules:

- `EvilMime`: `sniff`, `parse` (tried as `parse`/`read`/`message`).
- `EvilUrls`: `extract`, `extractHtml`, `extractCss`, `extractJson`,
  `extractHeader`; falls back to a local URL regex/HTML-attribute extractor
  with entity/percent decoding when absent.
- `EvilClassify`: `classifyUrl`, `classifyParam`, `classifyHeader`/
  `scanHeader` (`scanHeader(name, value, ctx)` tried with the real 3-argument
  call first; header classification only — headers are never fed to
  `classifyParam`). Local fallback rules mirror the real category/rule names.
- `EvilIngest`: `scanHeaders`, `scanAttachment`/`scanPart`, `scanText`/
  `scanBody`, `parseHttp`/`http`/`parseRequest`, `parseHar`/`har`. Local
  HTTP and HAR readers parse the raw text/JSON when ingest is missing or
  returns nothing. Ingest returning `{ findings, urls, warnings }` or a bare
  array (with optional `.warnings`) is accepted; `findingsOf`/`urlsOf`
  normalize shapes.
- `MetadataEngine`: `analyze`, `layout`, `renderText`, `textPage`,
  `showHidden`/`visible`, `formatSize`, `cleanAddress` — every call is
  guarded and has a local fallback.

A mock-ingest harness verified the ingest adapter path: header/attachment
findings carry original severity, are masked/hashed, query/body/cookie/JSON
secrets are classified and redacted, ingest warnings survive, and a base
analyze failure still yields a schema-3 minimal record with the mail wing.

## Fixtures (`fixtures/engine/`)

Each fixture has a matching `<name>.expected.json` with `kind`, minimum
counts, required `categories`, `examples` (category/severity/param/host
substrings that must match a finding), optional `forbidden_categories`,
`max_severity`, `min_warnings` and a plain-English `notes` field.

| fixture | kind | what it checks |
| --- | --- | --- |
| `simple.eml` | eml | multipart/alternative (plain + HTML + root), same login link counted once, redirect + tracking + PII |
| `archive.mhtml` | mhtml | quoted-printable HTML, CSS, base64 PDF attachment, Content-Location URL, unsubscribe link |
| `session.har` | har | three entries: bearer token, form post with nested redirect, pre-signed S3 link |
| `raw-http.txt` | http | bearer JWT header, session cookies, password in body, percent-encoded nested URL, auth token |
| `nested-forward.eml` | eml | `message/rfc822` inside `multipart/mixed`; inner HTML part walked |
| `unsubscribe.eml` | eml | `List-Unsubscribe` https + mailto, body preference link |
| `tracking-only.eml` | eml | tracking-only campaign; From/To/Message-ID addresses must not be reported as PII params; max severity low |
| `malformed.mhtml` | mhtml | missing closing boundary + broken base64 part; warns and keeps parsed parts |
| `signed-links.eml` | eml | pre-signed S3 link plus literal-looking AWS key (`secret.literal`) |

Last fixture run (`shared`, `mime`, `urls`, `classify`, `engine` loaded; see
"Known gaps" for `mail-ingest`): all nine pass, no raw-token leaks, `EvilMail`
returns `null` for JPEG/empty/plain-text/plain-JSON inputs, `analyzeBytes`
accepts a string email, and `EvilReport` emits the six sections and ledger
footer.

## Known gaps / notes for the lead

1. **`src/mail-ingest.js` was still unfinished during this work** (it ended
   mid-`scanAttachment`, failed `node --check` with `Unexpected end of
   input`, and had no `EvilIngest` export / `parseHttp` / `parseHar`). All
   engine/UI tests therefore exercise the local HTTP/HAR/header fallbacks,
   plus a mock `EvilIngest` for the adapter path. When the real module lands,
   rerun `tests/smoke.js` and the engine fixtures; the adapter reads the
   documented shapes (`scanHeaders(part, ctx)`, `scanAttachment(part, ctx)`,
   `parseHttp(bytes, { limits })`, `parseHar(bytes, { limits })`).
2. **`build.py` appends `HOOKS` twice** in the non-partial path:
   `combined += HOOKS` and then `+ ("" if partial else HOOKS)`. That inserts
   the hook source twice and would redeclare its consts. It is lead-owned and
   was not edited here.
3. **Sweep badge timing**: the base `sweep.run` calls the badge inside its own
   body before `wrap` adds the "Sensitive links" group and recomputes
   `high`/`note`. The returned result and the sweep view are correct (the
   view reads `result()`), but the badge shown during that run reflects the
   base groups only.
4. **Base panel `s.more`**: the panel does not render `s.more`; capped
   sections therefore carry `"Showing X of Y."` in `hint` as well. The text
   report prints both.
5. **Test harness location**: the fixture/UI/mock harnesses used here live in
   `/tmp/opencode/` (not committed under `evil/tests/`) so no other agent's
   test files were modified. `tests/smoke.js` is the intended shared entry
   point once all modules parse.
