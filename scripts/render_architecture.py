"""Render docs/diagram/architecture.html to docs/architecture.png (needs the .[video] extra).

Usage: python scripts/render_architecture.py
"""

from __future__ import annotations

from pathlib import Path

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "diagram" / "architecture.html"
TARGET = ROOT / "docs" / "architecture.png"


def main() -> None:
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1600, "height": 900}, device_scale_factor=2)
        page.goto(SOURCE.as_uri())
        page.wait_for_timeout(300)
        page.screenshot(path=str(TARGET))
        browser.close()
    print(f"wrote {TARGET} ({TARGET.stat().st_size / 1e3:.0f} KB)")


if __name__ == "__main__":
    main()
