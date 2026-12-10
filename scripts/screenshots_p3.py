#!/usr/bin/env python3
"""Browser screenshots for Phase 3. The Grafana password is read from .env and never printed."""
import json
import sys
from pathlib import Path
from urllib.parse import quote

from dotenv import dotenv_values
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
GRAFANA = "http://127.0.0.1:3000"
LOKI_QUERY = '{container=~".*app.*"} | json | event="login_failed"'


def shot(page, name: str, wait_ms: int = 3000) -> None:
    page.wait_for_timeout(wait_ms)
    page.screenshot(path=OUT / f"{name}.png")
    print(f"{name}.png")


def grafana_login(page) -> None:
    page.goto(f"{GRAFANA}/login")
    page.fill('input[name="user"]', "admin")
    page.fill('input[name="password"]', dotenv_values(ROOT / ".env")["GRAFANA_ADMIN_PASSWORD"])
    page.click('button[type="submit"]')
    page.wait_for_url(lambda url: "/login" not in url)


def main(wanted: list[str]) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1500, "height": 900})
        if "targets" in wanted:
            page.set_viewport_size({"width": 1500, "height": 1100})
            page.goto("http://127.0.0.1:9090/targets")
            shot(page, "p3_02_prometheus_targets")
            page.set_viewport_size({"width": 1500, "height": 900})
        if "alert" in wanted:
            page.goto("http://127.0.0.1:9093/#/alerts")
            page.wait_for_timeout(2000)
            expand = page.get_by_role("button", name="+").first
            if expand.is_enabled():  # disabled when the group is already expanded
                expand.click()
            shot(page, "p3_09_alertmanager_alert", 1500)
        if "grafana" in wanted:
            grafana_login(page)
            page.goto(f"{GRAFANA}/connections/datasources")
            shot(page, "p3_03_grafana_datasources")
            panes = {"a": {"datasource": "loki", "range": {"from": "now-15m", "to": "now"},
                           "queries": [{"refId": "A", "expr": LOKI_QUERY, "queryType": "range",
                                        "datasource": {"type": "loki", "uid": "loki"}}]}}
            page.goto(f"{GRAFANA}/explore?schemaVersion=1&orgId=1&panes={quote(json.dumps(panes))}")
            shot(page, "p3_04_loki_explore", 6000)
        browser.close()


if __name__ == "__main__":
    main(sys.argv[1:] or ["targets", "grafana"])
