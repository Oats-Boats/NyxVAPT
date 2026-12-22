from __future__ import annotations
import hashlib
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urldefrag, urlsplit
from bs4 import BeautifulSoup
from playwright.async_api import async_playwright

CSRF_FIELD_HINTS = (
    "csrf", "xsrf", "_token", "authenticity_token",
    "__requestverificationtoken", "nonce", "antiforgery",
)


def url_hash(url: str) -> str:
    clean, _ = urldefrag(url)
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def extract_links_and_js(base_url: str, html: str, allowed_hosts: set[str]) -> list[str]:
    soup = BeautifulSoup(html, "lxml")
    discovered: list[str] = []
    for tag, attr in (("a", "href"), ("script", "src"), ("form", "action"), ("link", "href")):
        for el in soup.find_all(tag):
            raw = el.get(attr)
            if not raw or not isinstance(raw, str):
                continue
            joined, _ = urldefrag(urljoin(base_url, raw.strip()))
            parts = urlsplit(joined)
            if parts.scheme in ("http", "https") and parts.netloc.lower() in allowed_hosts:
                discovered.append(joined)
    return list(dict.fromkeys(discovered))


def extract_forms(base_url: str, html: str) -> list[dict[str, Any]]:
    """Extract HTML forms, methods, action URLs, input names, password fields, and CSRF token indicators."""
    soup = BeautifulSoup(html, "lxml")
    forms: list[dict[str, Any]] = []
    for form in soup.find_all("form"):
        raw_action = form.get("action")
        action = urldefrag(urljoin(base_url, raw_action.strip()))[0] if isinstance(raw_action, str) and raw_action.strip() else base_url
        method = str(form.get("method") or "GET").strip().upper()
        inputs: list[dict[str, str]] = []
        has_password = False
        has_csrf = False
        for inp in form.find_all(["input", "textarea", "select"]):
            name = str(inp.get("name") or "").strip()
            itype = str(inp.get("type") or inp.name or "text").strip().lower()
            if itype == "password":
                has_password = True
            if name and any(h in name.lower() for h in CSRF_FIELD_HINTS):
                has_csrf = True
            inputs.append({"name": name, "type": itype})
        forms.append({
            "action": action,
            "method": method,
            "inputs": inputs,
            "has_password": has_password,
            "has_csrf": has_csrf,
        })
    return forms


async def render_js_html(url: str, timeout_ms: int = 12000, user_agent: str | None = None) -> str | None:
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            try:
                context = await browser.new_context(user_agent=user_agent, ignore_https_errors=True)
                page = await context.new_page()
                await page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                return await page.content()
            finally:
                await browser.close()
    except Exception:
        return None


async def capture_screenshot(
    url: str,
    dest_path: Path,
    timeout_ms: int = 12000,
    user_agent: str | None = None,
    extra_headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    proxy_url: str | None = None,
) -> Path | None:
    """Capture a full-page PNG screenshot of a visited URL using headless Chromium."""
    try:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        launch_kwargs: dict[str, Any] = {"headless": True}
        if proxy_url:
            launch_kwargs["proxy"] = {"server": proxy_url}

        context_kwargs: dict[str, Any] = {
            "viewport": {"width": 1280, "height": 800},
            "ignore_https_errors": True,
        }
        if user_agent:
            context_kwargs["user_agent"] = user_agent
        if extra_headers:
            filtered = {k: v for k, v in extra_headers.items() if k.lower() != "user-agent"}
            if filtered:
                context_kwargs["extra_http_headers"] = filtered

        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kwargs)
            try:
                context = await browser.new_context(**context_kwargs)
                if cookies:
                    pw_cookies = [{"name": k, "value": v, "url": url} for k, v in cookies.items() if k]
                    if pw_cookies:
                        await context.add_cookies(pw_cookies)
                page = await context.new_page()
                await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    await page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 4000))
                except Exception:
                    pass
                await page.screenshot(path=str(dest_path), full_page=True)
            finally:
                await browser.close()

        if dest_path.is_file() and dest_path.stat().st_size > 0:
            return dest_path
        return None
    except Exception:
        return None
