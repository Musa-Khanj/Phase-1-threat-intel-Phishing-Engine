"""
dom_sandbox.py
---------------
Renders a suspicious URL inside an isolated, locked-down headless browser
(Playwright/Chromium) so we can inspect the *resulting page* — e.g. does it
present a fake login form impersonating a known brand — without ever
exposing a real user, real cookies, or a real OS environment to the page.

Safety properties enforced here (read these before changing anything):
  - Runs in a fresh, throwaway browser context per check (no shared
    cookies/storage between checks, no logged-in sessions).
  - JavaScript dialogs (alert/confirm/prompt) are auto-dismissed so a page
    can't stall the sandbox or social-engineer the operator.
  - File downloads are blocked outright.
  - Navigation is time-boxed; we never wait indefinitely on a hostile page.
  - We only ever *observe* the DOM (read structure/text); we never type
    real credentials into any form, even in the sandbox.
  - Intended to run in an isolated container/VM with no access to your
    internal network — treat the host running this script as exposed.
"""

from __future__ import annotations
import asyncio
from dataclasses import dataclass, field
from typing import List

from playwright.async_api import async_playwright, TimeoutError as PlaywrightTimeout

NAVIGATION_TIMEOUT_MS = 15000
CREDENTIAL_FIELD_HINTS = ("password", "passwd", "pwd", "pin", "ssn", "credit", "card", "cvv")


@dataclass
class SandboxReport:
    url: str
    final_url: str = ""
    title: str = ""
    has_password_field: bool = False
    has_credential_keywords: bool = False
    suspicious_form_targets: List[str] = field(default_factory=list)
    screenshot_path: str = ""
    error: str = ""


async def inspect_url(url: str, screenshot_path: str = "") -> SandboxReport:
    report = SandboxReport(url=url)

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-gpu"])
        # Fresh, isolated context: no shared cookies/local-storage across runs.
        context = await browser.new_context(accept_downloads=False)
        page = await context.new_page()

        # Auto-dismiss any JS dialog instead of letting it block the sandbox.
        page.on("dialog", lambda dialog: asyncio.create_task(dialog.dismiss()))
        # Block downloads outright — we only want to *observe* the DOM.
        page.on("download", lambda download: asyncio.create_task(download.cancel()))

        try:
            await page.goto(url, timeout=NAVIGATION_TIMEOUT_MS, wait_until="domcontentloaded")
            report.final_url = page.url
            report.title = await page.title()

            # Look for password inputs — the single strongest signal of a
            # credential-harvesting page.
            password_fields = await page.query_selector_all("input[type='password']")
            report.has_password_field = len(password_fields) > 0

            # Scan visible text + input names/placeholders for credential-related
            # keywords (covers PIN/SSN/card-harvesting pages that don't use
            # type="password", e.g. fake bank verification forms).
            inputs = await page.query_selector_all("input")
            for inp in inputs:
                name = (await inp.get_attribute("name")) or ""
                placeholder = (await inp.get_attribute("placeholder")) or ""
                combined = f"{name} {placeholder}".lower()
                if any(hint in combined for hint in CREDENTIAL_FIELD_HINTS):
                    report.has_credential_keywords = True
                    break

            # Forms that submit to a domain different from the page itself are
            # a classic exfiltration pattern (page looks legit, form posts
            # elsewhere).
            forms = await page.query_selector_all("form")
            page_domain = page.url.split("/")[2] if "//" in page.url else ""
            for form in forms:
                action = (await form.get_attribute("action")) or ""
                if action and page_domain and page_domain not in action and action.startswith("http"):
                    report.suspicious_form_targets.append(action)

            if screenshot_path:
                await page.screenshot(path=screenshot_path, full_page=True)
                report.screenshot_path = screenshot_path

        except PlaywrightTimeout:
            report.error = "Navigation timed out — page may be unreachable or stalling deliberately."
        except Exception as e:  # noqa: BLE001 — sandbox must never crash the caller
            report.error = f"Sandbox error: {e}"
        finally:
            await context.close()
            await browser.close()

    return report


def inspect_url_sync(url: str, screenshot_path: str = "") -> SandboxReport:
    """Synchronous convenience wrapper for non-async callers (e.g. a CLI)."""
    return asyncio.run(inspect_url(url, screenshot_path))
