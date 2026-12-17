#!/usr/bin/env python3
"""Build metadata-dump-evil.user.js from the v4.0.0 base plus evil/src modules.

The base userscript is never modified. Modules are inserted inside the outer
IIFE immediately before the "listening" section, where every UI binding exists
and before sweep.start() runs.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent / "metadata-dump.user.js"
SRC = ROOT / "src"
OUT = ROOT / "out" / "metadata-dump-evil.user.js"

MODULES = [
    ("shared.js", "EvilShared"),
    ("mail-mime.js", "EvilMime"),
    ("mail-urls.js", "EvilUrls"),
    ("mail-classify.js", "EvilClassify"),
    ("mail-ingest.js", "EvilIngest"),
    ("mail-engine.js", "EvilMail"),
    ("mail-ui.js", "EvilReport"),
]

MARKER = "  // ------------------------------------------------------------- listening"

HOOKS = r"""
  // ==========================================================================
  // EVIL MAIL — lead-owned hooks (inserted by build.py)
  // ==========================================================================
  EvilSweep.wrap(sweep);
  // The base sweep draws the badge inside its own run(), before the wrapper
  // has added the Sensitive links group. Redraw once after augmentation so
  // the tab's counts include the new group.
  {
    const evilWrappedRun = sweep.run;
    sweep.run = async function (...args) {
      const R = await evilWrappedRun.apply(this, args);
      try { if (R && typeof badge !== "undefined") { badge.show(R); } } catch { /* badge is optional */ }
      return R;
    };
  }

  // A menu entry for archives that are already on disk. The panel's drop
  // target and the address box keep working; this is just a quiet way in.
  const evilPickArchive = () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".eml,.mht,.mhtml,.har,.http,.txt,.log,message/rfc822,application/json,text/plain";
    input.style.position = "fixed";
    input.style.left = "-9999px";
    input.addEventListener("change", () => {
      const f = input.files && input.files[0];
      if (f) { dump({ file: f, what: "email archive" }); }
      input.remove();
    }, { once: true });
    document.documentElement.append(input);
    input.click();
  };
  if (typeof GM_registerMenuCommand === "function") {
    try { GM_registerMenuCommand("Dump an email archive (.eml, .mht, .har)...", evilPickArchive); } catch { /* the manager said no */ }
  }
"""


def fail(message: str) -> None:
    print(f"build: {message}", file=sys.stderr)
    raise SystemExit(1)


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        fail(f"{label}: expected 1 occurrence, found {count}")
    return text.replace(old, new, 1)


def build(partial: bool = False) -> tuple[int, int]:
    if not BASE.exists():
        fail(f"base script not found: {BASE}")
    base = BASE.read_text(encoding="utf-8")

    chunks = []
    missing = []
    for name, namespace in MODULES:
        path = SRC / name
        if not path.exists() or not path.read_text(encoding="utf-8").strip():
            if partial:
                missing.append(name)
                continue
            fail(f"missing module: {path}")
        code = path.read_text(encoding="utf-8").strip()
        if f"const {namespace}" not in code:
            fail(f"{name}: does not define const {namespace}")
        chunks.append(
            "\n  // ==========================================================================\n"
            f"  // EVIL MAIL MODULE — {name} ({namespace})\n"
            "  // ==========================================================================\n"
            + code
            + "\n"
        )

    if MARKER not in base:
        fail("insertion marker not found in base script")

    combined = "\n".join(chunks)

    # Modules are inserted exactly as written. Do not re-indent them: a single
    # leading space inside a template literal would change a string value.
    insertion = (
        "\n  // ==========================================================================\n"
        "  // EVIL MAIL — mail and archive leak scanner (extension, schema 3)\n"
        "  // ==========================================================================\n"
        + combined
        + ("" if partial else HOOKS)
        + "\n"
    )
    out = base.replace(MARKER, insertion + MARKER, 1)

    # ---- surgical call-site updates -------------------------------------
    if not partial:
        out = replace_once(
            out,
            "// @version      4.0.0",
            "// @version      4.0.0-evil.1",
            "version",
        )
        out = replace_once(
            out,
            "// @name         metadata dump\n",
            "// @name         metadata dump (evil)\n",
            "name",
        )
        out = replace_once(
            out,
            "// @description  Dump: Alt+click a picture, link, video or canvas to see what the file really is and what it carries. Alt+Shift+click takes the link behind a picture. Sweep: a small tab lists what the page already holds, without asking any server for anything.",
            "// @description  Dump: Alt+click a picture, link, video or canvas to see what the file really is and what it carries. Alt+Shift+click takes the link behind a picture. Sweep: a small tab lists what the page already holds, without asking any server for anything. Evil: also reads .eml, .mht/.mhtml, raw HTTP and HAR archives for sensitive query parameters, and never fetches anything it finds.",
            "description",
        )
        out = replace_once(
            out,
            "    const record = await MetadataEngine.analyze(got.bytes, { redrawn: !!got.redrawn, pause: () => new Promise((ok) => setTimeout(ok)), name: got.name, url: got.url || null, content_type: got.content_type, expected_family: meta.family, partial: got.partial, total_bytes: got.total_bytes, notes });",
            "    const record = (await EvilMail.analyze(got, { ...meta, notes })) || await MetadataEngine.analyze(got.bytes, { redrawn: !!got.redrawn, pause: () => new Promise((ok) => setTimeout(ok)), name: got.name, url: got.url || null, content_type: got.content_type, expected_family: meta.family, partial: got.partial, total_bytes: got.total_bytes, notes });",
            "analyse hook",
        )
        out = replace_once(
            out,
            "      sections = MetadataEngine.layout(shared, bytes);",
            "      sections = EvilReport.layout(shared, bytes);",
            "layout hook",
        )
        out = replace_once(
            out,
            "const report = () => MetadataEngine.renderText(shared, bytes);",
            "const report = () => EvilReport.renderText(shared, bytes);",
            "renderText hook",
        )
        # mailto: links already carry subject/body query parameters. Read them
        # as a synthetic message instead of refusing them as "not a file".
        out = replace_once(
            out,
            "      } else { throw new Error(`This link isn't a file. It is: ${showHidden(target.url, 500)}`); }",
            "      } else if (/^mailto:/i.test(target.url)) {\n"
            "        let m = null;\n"
            "        try { m = new URL(target.url); } catch { throw new Error(\"The mailto: address on this link is broken.\"); }\n"
            "        const to = decodeURIComponent(m.pathname), q = m.searchParams;\n"
            "        const text = `To: ${to}\\r\\nSubject: ${q.get(\"subject\") || \"\"}\\r\\nMIME-Version: 1.0\\r\\nContent-Type: text/plain; charset=utf-8\\r\\n\\r\\n${q.get(\"body\") || \"\"}\\r\\n`;\n"
            "        got = { bytes: new TextEncoder().encode(text), name: \"mailto.eml\", content_type: \"message/rfc822\", request: { sent: \"nothing, this mailto link was already on the page\", note: \"Built from the mailto: link. Nothing was sent.\" } };\n"
            "      } else { throw new Error(`This link isn't a file. It is: ${showHidden(target.url, 500)}`); }",
            "mailto hook",
        )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(out, encoding="utf-8")
    return len(out.splitlines()), len(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--partial", action="store_true", help="build with whatever modules exist, without hooks")
    args = ap.parse_args()
    lines, chars = build(partial=args.partial)
    print(f"wrote {OUT}")
    print(f"lines: {lines:,}  chars: {chars:,}")


if __name__ == "__main__":
    main()
