"""The capture browser of a machine without Chrome: Playwright's Chromium, from the optional [manual] extra."""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

from playwright.sync_api import BrowserContext, sync_playwright
from playwright_stealth import Stealth

from .noise_filter import filter_har_entries, is_noise_from_entry
from .stealth import STEALTH_JS


def _wait(context: BrowserContext, stop: threading.Event) -> None:
    """Until every tab is closed, or ``stop`` is set."""
    while context.pages and not stop.is_set():
        try:
            context.pages[-1].wait_for_timeout(100)
        except Exception:  # this tab was closed: the others go on
            if context.browser is None or not context.browser.is_connected():
                return


def record(start_url: str | None, har: Path, stop: threading.Event, *, filter_noise: bool = True) -> bool:
    """Whether it ended by ``stop``.

    Args:
        start_url: URL to navigate to initially
        har: Path where the HAR file should be saved
        stop: Event to signal recording should stop
        filter_noise: If True, filter out static assets, analytics, and tracking requests
    """
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            headless=False,
            args=["--start-maximized", "--disable-blink-features=AutomationControlled"],
            ignore_default_args=["--enable-automation", "--force-color-profile=srgb"],
        )
        context = browser.new_context(record_har_path=str(har), record_har_content="embed", no_viewport=True, color_scheme="null")
        Stealth().apply_stealth_sync(context)
        context.add_init_script(STEALTH_JS)
        page = context.new_page()
        try:
            page.goto(start_url or "https://www.google.com", wait_until="commit")
        except Exception:
            pass  # the page is slow or down, or the user already left it: the browser is theirs from here
        _wait(context, stop)
        stopped = stop.is_set() and bool(context.pages)
        context.close()

        # Filter noise from Playwright HAR if enabled
        # Playwright saves HAR with all content embedded, so we need to read and re-write it
        if filter_noise and har.exists():
            try:
                _filter_har_playwright(har)
            except Exception as e:
                logging.getLogger(__name__).warning(f"Could not filter HAR noise: {e}")

    return stopped


def _filter_har_playwright(har_path: Path) -> None:
    """Filter out noise from a Playwright-generated HAR file.

    Playwright saves HAR with all content embedded, so we need to read and re-write it.
    """
    if not har_path.exists():
        return

    try:
        data = json.loads(har_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return

    log = data.get("log", {})
    entries = log.get("entries", [])

    # Filter entries using the shared noise filter
    filtered_entries, removed_count = filter_har_entries(entries)

    if removed_count > 0:
        logging.getLogger(__name__).info(
            f"HAR noise filtering: removed {removed_count} of {len(entries)} "
            f"entries ({removed_count * 100 // len(entries)}% noise)"
        )

    # Update the HAR file
    log["entries"] = filtered_entries
    data["log"] = log

    # Write back
    har_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")