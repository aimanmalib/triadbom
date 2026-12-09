"""Render the README images from the committed example reports (Playwright).

  python3 docs/shoot_readme.py

Writes docs/images/report-desktop.png (Chromium, 1440x900) and docs/images/report-mobile.png
(WebKit, iPhone 13), and records the commit the reports came from in docs/images/images.json,
so a later change to the report can be detected and the images regenerated.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "safeiot" / "4_analysis_output" / "triadbom" / "example"
OUT = ROOT / "docs" / "images"
SHOTS = [
    {"file": "report-desktop.png", "report": "openwrt-25.12.6-archer-c7-v5/report.html", "browser": "chromium",
     "viewport": [1440, 900], "scale": 1, "open": "#h-find"},
    {"file": "report-mobile.png", "report": "voice-pe-26.11.0/report.html", "browser": "webkit",
     "device": "iPhone 13", "open": "#h-find", "scroll": "#h-find"},
]


def last_commit(path: Path) -> str:
    return subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%H", "--", str(path)],
                          capture_output=True, text=True, check=True).stdout.strip()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    record = {}
    with sync_playwright() as p:
        for shot in SHOTS:
            browser = getattr(p, shot["browser"]).launch()
            if "device" in shot:
                ctx = browser.new_context(**p.devices[shot["device"]])
            else:
                w, h = shot["viewport"]
                ctx = browser.new_context(viewport={"width": w, "height": h}, device_scale_factor=shot["scale"])
            page = ctx.new_page()
            report = EXAMPLE / shot["report"]
            page.goto(report.as_uri())
            if shot["open"]:
                # open the first rule group of the findings so the evidence rows show
                page.evaluate("""(sel) => { const h = document.querySelector(sel);
                    const d = h && h.closest('section').querySelector('details'); if (d) d.open = true; }""", shot["open"])
            if shot.get("scroll"):
                page.evaluate("(sel) => document.querySelector(sel).scrollIntoView()", shot["scroll"])
            overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
            page.screenshot(path=str(OUT / shot["file"]))
            browser.close()
            record[shot["file"]] = {"report": str(report.relative_to(ROOT)), "from_commit": last_commit(report),
                                    "browser": shot["browser"], "horizontal_overflow_px": overflow}
            print(shot["file"], "overflow", overflow)
    (OUT / "images.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
