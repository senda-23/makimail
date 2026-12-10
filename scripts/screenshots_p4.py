#!/usr/bin/env python3
"""Browser screenshots for Phase 4 (public GitHub pages need no login).

Usage: screenshots_p4.py RED_RUN_ID GREEN_RUN_ID RED_PR_NUMBER ZAP_HTML
"""
import sys
from pathlib import Path
from urllib.parse import quote

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
REPO = "https://github.com/senda-23/makimail"


def main(red_run: str, green_run: str, red_pr: str, zap_html: str) -> None:
    query = quote('{__name__=~"makimail_ci_gate_status|makimail_ci_findings",severity=~"|critical|high"}')
    pages = [
        ("p4_01_actions_red_run", f"{REPO}/actions/runs/{red_run}"),
        ("p4_02_gate_summary_red", f"{REPO}/actions/runs/{red_run}"),
        ("p4_03_pr_checks_blocked", f"{REPO}/pull/{red_pr}/checks"),
        ("p4_05_actions_green_run", f"{REPO}/actions/runs/{green_run}"),
        ("p4_06_artifacts", f"{REPO}/actions/runs/{green_run}"),
        ("p4_07_zap_report", Path(zap_html).resolve().as_uri()),
        ("p4_08_pushgateway_metrics", f"http://127.0.0.1:9090/query?g0.expr={query}&g0.tab=table"),
    ]
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1500, "height": 1000})
        for name, url in pages:
            page.goto(url, wait_until="load")
            page.wait_for_timeout(5000)
            target = None
            if name == "p4_02_gate_summary_red":
                target = page.get_by_text("Security gate: ❌ BLOCKED").first
            elif name == "p4_06_artifacts":
                target = page.get_by_text("security-reports").first
            if target is not None and target.count():
                target.evaluate("e => e.scrollIntoView({block: 'start'})")
                page.wait_for_timeout(500)
            page.screenshot(path=OUT / f"{name}.png")
            print(f"{name}.png")
        browser.close()


if __name__ == "__main__":
    main(*sys.argv[1:5])
