from __future__ import annotations
import base64
from core.models import AuthConfig


def build_auth_headers_and_cookies(auth: AuthConfig) -> tuple[dict[str, str], dict[str, str]]:
    if auth.mode == "none":
        return {}, {}

    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}

    if auth.mode == "cookie":
        cookies.update(auth.cookies)
    elif auth.mode == "header":
        headers.update(auth.headers)
    elif auth.mode == "basic":
        raw = f"{auth.username}:{auth.password}".encode("utf-8")
        headers["Authorization"] = f"Basic {base64.b64encode(raw).decode('ascii')}"
    elif auth.mode == "bearer":
        headers["Authorization"] = f"Bearer {auth.token}"

    return headers, cookies
