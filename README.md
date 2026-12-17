# metadata dump (evil)

An extension of the v4.0.0 `metadata-dump.user.js` userscript that reads email
and HTTP archives for sensitive query parameters and related secrets.

The base userscript at `../metadata-dump.user.js` is never modified. The build
inserts the modules from `src/` inside the base's outer IIFE, wraps the few
call sites that need a mail branch, and writes a single drop-in file:

```
out/metadata-dump-evil.user.js
```

## What it reads

- `.eml` / RFC 822 messages, including nested `message/rfc822` forwards,
  `multipart/*`, `message/partial`, base64 and quoted-printable bodies
- `.mht` / `.mhtml` archives, including `Content-Location`, `Content-Base`
  and `Content-ID` references
- raw HTTP requests and responses, including form/JSON/multipart bodies,
  cookies and redirect headers
- HAR exports: entries, query strings, headers, cookies, post bodies,
  redirect targets
- attachments scanned read-only: vCard, iCalendar, PDF URI actions, Office
  relationships, nested ZIP text entries, HTML attachments
- `mailto:` links: the subject and body are turned into a synthetic message
  in memory; nothing is sent

## What it looks for

Auth and magic-link tokens, OAuth/SAML `code`/`state`/`RelayState` values,
unsubscribe and preference tokens, pre-signed cloud URLs, PII in parameters,
tracking IDs, redirect parameters, opaque high-entropy IDs, literal API keys
and JWTs, and leaky mail headers (`List-Unsubscribe`, ESP `X-*` headers,
DKIM/ARC identities, envelope addresses). Values are masked and hashed by
default; raw values are never stored in the record and nothing is fetched.

## Build and test

```
python3 build.py                 # full build
python3 build.py --partial       # include only modules that exist yet
node --check out/metadata-dump-evil.user.js
/tmp/opencode/node/bin/node tests/smoke.js
```

`build.py` fails if a module is missing, a namespace is missing, or a call-site
replacement does not match exactly once. `SPEC.md` records the module contract
and data shapes. `fixtures/` holds small inputs plus `expected.json` files per
area.

## Install

Paste `out/metadata-dump-evil.user.js` into the userscript manager as a new
script. It has the same `@match` and `@grant` set as the base plus no new
permissions. Open the panel menu and choose "Dump an email archive...", drop a
file on the page, or Alt+click a link to an archive. Remove or disable the
original v4.0.0 script if you do not want two panels.
