#!/usr/bin/env python3
"""Render text evidence files as dark "terminal" PNG screenshots.

Usage: scripts/render_terminal.py docs/evidence/p3_05_metrics_401.txt [...]
Each PNG is written to docs/screenshots/ under the same name.
"""
import html
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
PAGE = """<!doctype html><meta charset="utf-8"><style>
body {{ margin:0; background:#0d1117; display:inline-block; min-width:900px }}
.bar {{ background:#161b22; color:#8b949e; padding:8px 14px; font:13px sans-serif }}
.dot {{ display:inline-block; width:11px; height:11px; border-radius:50%; margin-right:6px }}
pre {{ margin:0; padding:16px; color:#e6edf3; font:13px/1.45 'DejaVu Sans Mono',monospace;
      white-space:pre-wrap; max-width:1500px }}
</style><div class="bar"><span class="dot" style="background:#ff5f56"></span><span class="dot"
style="background:#ffbd2e"></span><span class="dot" style="background:#27c93f"></span> {title}</div>
<pre>{body}</pre>"""


def main(paths: list[str]) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 900, "height": 100}, device_scale_factor=1.5)
        for path in map(Path, paths):
            page.set_content(PAGE.format(title=html.escape(path.stem), body=html.escape(path.read_text())))
            page.locator("body").screenshot(path=OUT / f"{path.stem}.png")
            print(f"{path.stem}.png")
        browser.close()


if __name__ == "__main__":
    main(sys.argv[1:])
