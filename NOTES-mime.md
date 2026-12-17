# NOTES — `src/mail-mime.js` (EvilMime)

Byte-level MIME, MHTML, raw HTTP and HAR parser. No DOM, no network, no eval,
no external libraries. Uses `EvilShared` for limits, bytes, text decoding,
`b64ToBytes`, `urlOf`, `oneLine`, `visible`, `ellipsis`, etc.

## Exports

Required API:

| Export | Shape |
| --- | --- |
| `sniff(bytes, meta)` | `{ kind: "eml" \| "mhtml" \| "http" \| "har", confidence, reason }` or `null` |
| `parse(bytes, opts)` | `Message` (`kind, root, parts, byId, warnings, truncated, bytes` + extras) |
| `decodeTransfer(body, encoding)` | `Uint8Array` |
| `decodeWords(text)` | RFC 2047 decoded `string` |
| `parseHeaders(bytesOrText)` | `[{ name, value, raw, offset, malformed?, truncated? }]` |
| `parseContentType(value)` | `{ mime, type, subtype, params }` |
| `splitMultipart(body, boundary, opts)` | `[Uint8Array]` (preamble/epilogue removed) |
| `walk(message, fn)` | calls `fn(part, parent, index)` root-first depth-first |
| `cidMap(message)` | `Map<contentId, Part>` with angle brackets removed |

Header map helpers and extras also exported:

- `headerMap(headers)` → lowercase name → array of values (safe for a header
  literally named `__proto__`, built with `defineProperty`).
- `headerValues(source, name)`, `firstHeader(source, name, fallback)`,
  `decodedHeader(source, name, fallback)` — accept either a header array or a
  header map.
- `parseDisposition(value)` → `{ type, params }` or `null`.
- `parseParams(value)`, `decodeCharset(bytes, charset, opts)`,
  `detectCharset(bytes)`, `normalizeCharset(label)`, `validUtf8(bytes)`,
  `decodeBase64Bytes`, `decodeQuotedPrintable`, `decodeUuencode`,
  `decodeChunked`, `decodeTransferEx`, `readHeaders`, `splitMultipartRanges`,
  `resolveLocation`, `findHeaderSplit`, `metaHints`, `VERSION`.

## `parse(bytes, opts)` options

- `bytes`: `Uint8Array`, `ArrayBuffer`, any ArrayBuffer view, or a string
  (UTF-8 encoded).
- `opts.kind`: optional `"eml" | "mhtml" | "http" | "har"` to skip sniffing.
  For `eml`/`mhtml` the parser still upgrades `eml` to `mhtml` when the archive
  has `Content-Location` parts, a `.mht`/`.mhtml` hint, or snapshot headers.
- `opts.name` / `opts.filename`: file name hint (extension is only a hint).
- `opts.meta`: `{ name, filename, path, mime, mimeType, contentType, type,
  kind, format, ext, extension }` merged in as hints. `type: "mhtml"` or
  `type: "email"` works even without an extension.
- `opts.url`: unused hint kept on the meta object for sniffer callers.

`parse()` never throws. Any internal failure becomes a warning and returns a
fallback Part containing the raw bytes.

## Message extras beyond SPEC

- `snapshot`: `{ from, subject, date, snapshotContentLocation, mimeVersion }`
  decoded with RFC 2047 and capped. Also attached as `root.snapshot`.
- `meta`: friendly decoded headers `{ subject, from, to, cc, replyTo, date,
  messageId, mimeVersion, envelopeFrom, snapshotContentLocation }`.
- `byLocation`: `Map<string, Part[]>` keyed by `contentLocation` and
  `resolvedLocation`. Duplicate locations keep every part and add a warning.
- `http` / `httpMessages` (kind `http`): first message summary and all parsed
  messages. Summary fields: `startLine, kind ("request"|"response"|"unknown"),
  protocol, version, method, target, url, status, statusText, headers,
  contentLength, chunked, contentEncoding, transferEncoding, contentType,
  bodyBytes, decodedBytes, complete`.
- `har` (kind `har`): `{ version, creator, browser, pages, entries,
  entriesKept }`. Each entry child part carries `part.har` with request URL,
  method, queryString, postData `{ mimeType, text, params }`, response status,
  redirectURL, content mimeType/encoding/size. Entry URL is also stored in
  `contentLocation` and `resolvedLocation`.
- Root `har` info at `root.har`. Root `text` is the full HAR JSON (capped at
  8 MB) so nothing hidden in escaping is missed.

## Part extras beyond SPEC

- `filename` (disposition filename/name or Content-Type name, RFC 2231 and
  RFC 2047 decoded, controls stripped), `resolvedLocation` (Content-Location
  resolved against Content-Base, inherited down the tree).
- `preamble` / `epilogue` on multipart parts (short decoded strings, capped
  16 KB; epilogue scanned for stray boundary lines up to 1 MB / 50k lines).
- `isExternal` + `external` + `externalBody` on `message/external-body`
  (never fetched; warning added). `isAttachment` is true for it.
- `isPartial` + `partial: { id, number, total, complete, got, expected,
  reassembledInto? }` on `message/partial`.
- Reassembled `message/partial` container (lowest part id):
  `reassembled: true`, `reassembledFrom: [partId]`, `reassembledBytes`,
  `isMessage: true`, `body` = combined bytes, `children` = `[nestedRoot]`
  with id `<containerId>/0`. Other fragments get `partial.complete = true`
  and `partial.reassembledInto = container.id`.
- `httpMessage` on the root part of an HTTP dump when it is message 0.
- `envelopeFrom` on the root part when an mbox `From ` line was skipped.
- `malformedHeaders` count on a part when header lines lacked colons.

## Part ids

- Root: `root`.
- Multipart children: `<parent>/<index>` (`root/0`, `root/1`, `root/1/0`).
- Nested `message/rfc822` / `message/global`: one child `<partId>/0` that is
  the nested message root; its own body/children live under that.
- Reassembled `message/partial`: nested root at `<firstFragmentId>/0`.
- HAR entries: `root/<entryIndex>`.
- Extra HTTP messages after the first: `root/http<index>` (children of root).

## Behaviour notes

- Header/body split at byte level: CRLFCRLF, LFLF, plus tolerant CRLF LF and
  LF CRLF. Header block beyond 2 MB is cut with a warning.
- Headers are unfolded while parsing (leading WSP on continuation is kept).
  Values and raw text capped at `EvilShared.LIMITS.headerValue` (64 KB);
  duplicate names preserved; malformed lines kept with `name: ""` and
  `malformed: true`. A leading mbox `From sender date` line becomes
  `envelopeFrom`, not a header.
- Charset decoding order: BOM (UTF-8/UTF-16LE/BE) → declared label → UTF-8
  when valid → Windows-1252. Unknown labels and invalid UTF-8 fall back to
  Windows-1252; C1 bytes are repaired to cp1252 punctuation when a
  TextDecoder leaves them as controls. UTF-7 is deliberately unsupported.
- RFC 2047: B/Q words, adjacent-word whitespace swallowed, same-charset
  adjacent words merged at the byte level before decoding (split multi-byte
  characters survive), `_` → space in Q, language tags after `*` tolerated.
  Literal high bytes are decoded as UTF-8 when valid, else Windows-1252.
- Content-Type/Disposition params: quoted strings with `\` escapes, semicolons
  inside quotes, comments stripped, parameter names lowercased, RFC 2231
  single `name*=` and continuations `name*0*=` / mixed `name*0=` supported.
  Dangerous keys (`__proto__`, `prototype`, `constructor`) are refused.
- Transfer decoding: manual tolerant base64 (whitespace, missing padding,
  URL-safe `-`/`_`, junk skipped, padding resets the quantum), quoted-printable
  (soft breaks including `=` + WSP + EOL, `=XX`, broken `=` kept, transport
  padding before EOL dropped), 7bit/8bit/binary passthrough, x-uuencode and
  `begin-base64`. Unknown encodings pass through with a warning. Output capped
  at `LIMITS.bytes` (32 MB).
- Multipart: delimiter only at line start; optional transport padding; closing
  `--boundary--`; part range ends before the CRLF/LF preceding the next
  delimiter. Missing boundary → warning + whole body kept as one part; missing
  closing boundary → warning + final part to EOF; delimiter after closing →
  warning (epilogue ignored); empty parts counted and warned. Depth cap 10,
  total parts cap 600, decoded body cap 32 MB.
- `truncated` is true when the input, parts, depth, multipart range, transfer
  decode, header value, or part text ceiling was hit, or a malformed boundary
  forced a fallback. Incomplete `message/partial` alone does not set it.
- HTTP framing: Content-Length respected (short body warned), chunked decoded
  (chunk extensions, trailers skipped, malformed/short chunks warned), chunked
  wins over Content-Length. Content-Encoding (gzip/br) is noted in
  `http.contentEncoding` but not decompressed. Up to 16 concatenated HTTP
  messages parsed. Multipart and message/rfc822 HTTP bodies recurse into the
  MIME parser.
- Sniffing: magic first (`HTTP/` or request line; JSON with `"log"` + `"entries"`),
  then mail/MHTML header signals (`From`, `MIME-Version`, `Content-Type:
  multipart/`, `Return-Path`, `Received`, `Snapshot-Content-Location`,
  Content-Location + multipart, >=2 known mail headers, mbox `From ` shape).
  Extension/type hints only produce low-confidence results (0.28–0.42) and
  never override HTTP/HAR/binary magic. A plain text file with `@` returns
  null, as does a prose file starting "From the desk of…".
- Warnings are capped at 240 (+ one summary line) and consecutive duplicates
  collapse.

## Fixtures (`fixtures/mime/`)

Each directory holds the message plus `expected.json` with `file`, optional
`sniff` expectations, `kind`, `parts`, key `headers` / decoded headers,
`urls`, `textContains`, `warningsInclude`, and shape checks. All files are
under 4 KB. 294 assertions pass against a Node harness loading `shared.js` +
`mail-mime.js`.

| Fixture | Covers |
| --- | --- |
| `01-simple-text/plain.eml` | plain text/plain CRLF `.eml`, headers, URL, sniff |
| `02-multipart-alternative/alt.eml` | multipart/alternative, preamble ignored, 2 children |
| `03-base64-body/base64.eml` | wrapped base64 body, decoded text/URL, size |
| `04-quoted-printable-softbreak/qp.eml` | QP soft break inside URL, `=3D`, trailing-space strip |
| `05-rfc2047-subject/encoded.eml` | B+Q adjacent subject, iso-8859-1/UTF-8 headers, underscore |
| `06-folded-header/folded.eml` | obs-fold To/Subject/Content-Type, RFC 2231 continuation filename |
| `07-nested-rfc822/nested.eml` | multipart/mixed + message/rfc822 nested full message |
| `08-message-partial-lone/partial-lone.eml` | incomplete message/partial (1 of 2) warning |
| `09-message-partial-combined/partial-combined.eml` | two message/partial pieces reassembled and parsed |
| `10-mhtml-archive/saved.mhtml` | MHTML snapshot headers, QP HTML, Content-Location, Content-ID, file://, duplicate location |
| `11-malformed-boundary/broken.eml` | declared boundary absent, best-effort single child, hidden URL |
| `12-lf-only/lf.eml` | LF-only headers + LF multipart delimiters |
| `13-http-response/dump.http` | HTTP response, Content-Length, headers, HTML body |
| `14-http-chunked/chunked.http` | chunked response split across 2 chunks, JSON body |
| `15-har-export/traffic.har` | HAR log.entries, request URL, postData, response text/headers |
| `16-mhtml-content-base/base.mhtml` | Content-Base inheritance, relative Content-Location resolution |
| `17-mbox-from/mbox.eml` | mbox `From ` envelope line sniff + envelopeFrom |
| `18-external-body/external.eml` | message/external-body marked, warning, URL evidence, not fetched |

`expected.json` evidence URLs are checked against the union of part header
values/raw, part text, Content-Location/Base/resolvedLocation, HAR postData
and URL fields, and HTTP start lines/URLs.

## Known gaps

- No S/MIME / PGP decryption or signature verification; encrypted parts are
  parsed as opaque `application/*` bodies.
- No HTTP `Content-Encoding` decompression (gzip/deflate/br); bytes are kept
  and `contentEncoding` is reported. Compressed bodies are not scanned as text.
- No charset detection beyond BOM, UTF-8 validity and Windows-1252 fallback;
  exotic labels rely on the host `TextDecoder` being present.
- `multipart/digest` does not apply the RFC default `message/rfc822` to
  children without a Content-Type (they default to `text/plain`).
- `message/partial` reassembly only joins fragments present in the same
  archive; fragments across separate files need the caller to concatenate or
  pass them together. `total` is capped at 4096.
- Boundaries longer than 256 bytes are rejected (RFC says 70 max).
- Malformed multiparts without a usable boundary cannot be guessed back into
  parts; the whole body is kept as one child with a warning.
- Offsets into transfer-decoded (base64/QP/chunked) bodies are approximate
  (anchored to the containing part) because decoded bytes have no source map.
- HAR `pages`, `cookies`, `cache` and `timings` are not expanded into parts;
  HAR response body text is limited to `LIMITS.partText` for scanning while
  the full JSON root text is also capped at 8 MB.
- HTTP/2 frames and TLS records are not parsed; only HTTP/1.x start lines are
  sniffed.
- `x-uuencode` without a `begin` line passes through untouched.
