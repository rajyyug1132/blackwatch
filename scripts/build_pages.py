"""Build the static GitHub Pages files in docs/ (zero JS, no CDN).

  python scripts/build_pages.py

Writes docs/index.html (landing page) and docs/executive-brief.html (the Pass 1
brief rendered from docs/executive-brief.md). The markdown stays the source of truth.
Requires: pip install markdown
"""
from __future__ import annotations

import json
import re
from html import escape
from pathlib import Path

import markdown

DOCS = Path(__file__).resolve().parents[1] / "docs"

CSS = """
:root{color-scheme:light;--page:#f3eee3;--surface:#fbf8f1;--ink:#222;--ink2:#5e5a52;--line:#d8cdb8;--accent:#c2531b;--teal:#3e6e73}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#141311;--surface:#1c1b18;--ink:#efece6;--ink2:#a39e94;--line:#3a362f;--accent:#e2733a;--teal:#7fb0b5}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:880px;margin:0 auto;padding:40px 22px 64px}a{color:var(--teal)}
.kicker{font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.12em;color:var(--accent);text-transform:uppercase}
h1{font-size:34px;line-height:1.1;margin:10px 0 6px}h2{font-size:19px;margin:30px 0 8px}
.sub{color:var(--ink2)}img{max-width:100%;height:auto;border:1px solid var(--line);border-radius:8px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin:20px 0}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px;text-decoration:none;color:var(--ink)}
.card b{display:block;margin-bottom:4px}.card span{color:var(--ink2);font-size:14px}
table{border-collapse:collapse;width:100%;font-size:14px;margin:10px 0}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{color:var(--ink2);font-weight:500}code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.88em}
blockquote{margin:0;padding:8px 14px;border-left:3px solid var(--accent);background:var(--surface);color:var(--ink2)}
footer{margin-top:36px;color:var(--ink2);font-size:13px}
"""


def page(title: str, body: str) -> str:
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(title)}</title>'
            f"<style>{CSS}</style></head><body><main>{body}</main></body></html>")


def main() -> None:
    brief_md = (DOCS / "executive-brief.md").read_text()
    # GitHub renders 2-space nested bullets; Python-Markdown needs 4. Normalize so both agree.
    brief_md = re.sub(r"^ {2}(?=[-*] |\d+\. )", "    ", brief_md, flags=re.M)
    brief_html = markdown.markdown(brief_md, extensions=["tables"], output_format="html")
    (DOCS / "executive-brief.html").write_text(page(
        "BlackWatch: executive brief (Pass 1)",
        '<div class="kicker">Pass 1 · Cowork triage</div>' + brief_html
        + '<footer><a href="index.html">← BlackWatch</a> · source: <code>docs/executive-brief.md</code></footer>'))

    b = json.loads((DOCS / "incidents.json").read_text())
    s = b["summary"]
    inv = b["invariants"]
    cards = [
        ("dashboard.html", "SOC dashboard", "Pass 0 · incidents, containment lanes, invariants"),
        ("executive-brief.html", "Executive brief", "Pass 1 · one page for leadership"),
        ("incidents.json", "Bundle (JSON)", "Pass 0 → Pass 1 contract, schema blackwatch.bundle/v1"),
        ("sample_report.md", "Markdown report", "Pass 0 · for tickets and chat"),
    ]
    body = (
        '<div class="kicker">BlackWatch · Black October defense</div>'
        "<h1>Deterministic first. Judgment second.</h1>"
        '<p class="sub">A rules-only CLI detects the four Black October attack chains and plans ordered containment. '
        "A Claude skill triages the verified bundle. A named human approves every action. "
        "Demo data: fictional retailer Kestrel Mart.</p>"
        '<div class="cards">' + "".join(
            f'<a class="card" href="{h}"><b>{escape(t)}</b><span>{escape(d)}</span></a>' for h, t, d in cards)
        + "</div>"
        f'<p><b>{s["incidents"]}</b> incidents ({s["by_severity"]["critical"]} critical) · '
        f'<b>{s["actions_total"]}</b> actions ({s["actions_ready"]} ready) · '
        f'<b>{s["confirmed_links"]}</b> confirmed lateral link · invariants '
        f'<b>{sum(x["ok"] for x in inv)}/{len(inv)}</b> · bundle generated {escape(b["generated_at"])} · mode '
        f'<code>{escape(b["mode"])}</code></p>'
        '<h2>Architecture</h2><img src="architecture.png" alt="BlackWatch architecture diagram">'
        '<footer>Static site, zero JavaScript, no third-party requests. Source: '
        '<a href="https://github.com/rajyyug1132/blackwatch">github.com/rajyyug1132/blackwatch</a>. '
        "Rebuild with <code>python scripts/build_pages.py</code>.</footer>"
    )
    (DOCS / "index.html").write_text(page("BlackWatch: Black October defense", body))
    (DOCS / ".nojekyll").write_text("")
    print("wrote docs/index.html, docs/executive-brief.html, docs/.nojekyll")


if __name__ == "__main__":
    main()
