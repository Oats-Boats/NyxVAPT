from __future__ import annotations
import re
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from checks.base import BaseCheck, CheckContext
from core.models import FindingRecord, FindingStatus, Severity, utc_now_iso


def _inject_param(url: str, param: str, payload: str) -> str:
    parts = urlsplit(url)
    qs = dict(parse_qsl(parts.query, keep_blank_values=True))
    qs[param] = payload
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(qs), parts.fragment))


def _finding(check: BaseCheck, ctx: CheckContext, title: str, sev: Severity, param: str, desc: str, rem: str, req_txt: str, resp_txt: str) -> FindingRecord:
    return FindingRecord(
        id=str(uuid.uuid4()),
        scan_id=ctx.scan_id,
        fingerprint=f"{check.check_id}|{urlsplit(ctx.url).path}|{param}|{title}",
        title=title,
        check_id=check.check_id,
        owasp_category=check.owasp_category,
        cwe_id=check.cwe_id,
        severity=sev,
        status=FindingStatus.OPEN,
        url=ctx.url,
        parameter=param,
        description=desc,
        remediation=rem,
        request_raw=req_txt,
        response_raw=resp_txt[:2500],
        created_at=utc_now_iso(),
    )


class ReflectedXssCheck(BaseCheck):
    check_id = "reflected_xss"
    name = "Reflected Cross-Site Scripting (XSS)"
    owasp_category = "A03:2021 - Injection"
    cwe_id = "CWE-79"
    is_active = True

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        params = list(dict(parse_qsl(urlsplit(ctx.url).query)).keys())
        markers = ["nyxxss739", "nyxxss740"]
        payloads = [
            f"<svg onload={markers[0]}(1)>",
            '"><img src=x onerror=' + markers[1] + '(1)>',
            f"javascript:{markers[0]}(1)",
        ]
        out: list[FindingRecord] = []
        for p in params:
            for payload in payloads:
                test_url = _inject_param(ctx.url, p, payload)
                resp = await ctx.client.get(test_url)
                if payload in resp.text:
                    out.append(
                        _finding(
                            self, ctx, f"Reflected XSS payload echoed in parameter '{p}'", Severity.HIGH, p,
                            "Unencoded user input from the query parameter was reflected verbatim in the HTTP response body, enabling arbitrary JavaScript execution in a victim's browser (session theft, DOM manipulation, unauthorized actions).",
                            "Apply context-aware output encoding (HTML entity, attribute, JS, or URL encoding), validate/allowlist expected input formats, set HttpOnly on session cookies, and enforce a strict nonce-based Content-Security-Policy.",
                            f"GET {test_url} HTTP/1.1", resp.text,
                        )
                    )
                    break
        return out


class SqlInjectionErrorCheck(BaseCheck):
    check_id = "sqli_error"
    name = "SQL Injection (Error-Based Indicator)"
    owasp_category = "A03:2021 - Injection"
    cwe_id = "CWE-89"
    is_active = True
    SQL_ERRORS = re.compile(
        r"(sql syntax.*?mysql|warning.*?\Wmysqli?_|postgresql.*?error|driver.*?sql server|ora-\d{5}|sqlite3::)",
        re.IGNORECASE,
    )

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        params = list(dict(parse_qsl(urlsplit(ctx.url).query)).keys())
        out: list[FindingRecord] = []
        for p in params:
            test_url = _inject_param(ctx.url, p, "'\"`")
            resp = await ctx.client.get(test_url)
            if self.SQL_ERRORS.search(resp.text):
                out.append(
                    _finding(
                        self, ctx, f"Database error indicator triggered via parameter '{p}'", Severity.CRITICAL, p,
                        "A quote/delimiter probe triggered a database parser or driver error message in the response, strongly indicating unsanitized user input is concatenated into a SQL statement (risk of full database read/write or RCE).",
                        "Replace dynamic SQL string concatenation with parameterized queries / prepared statements or a safe ORM query builder, apply least-privilege DB accounts, and suppress verbose database error messages in production.",
                        f"GET {test_url} HTTP/1.1", resp.text,
                    )
                )
        return out


class OpenRedirectCheck(BaseCheck):
    check_id = "open_redirect"
    name = "Open Redirect"
    owasp_category = "A01:2021 - Broken Access Control"
    cwe_id = "CWE-601"
    is_active = True

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        params = list(dict(parse_qsl(urlsplit(ctx.url).query)).keys())
        target_host = "example-nyx-redirect.invalid"
        out: list[FindingRecord] = []
        for p in params:
            test_url = _inject_param(ctx.url, p, f"https://{target_host}/")
            resp = await ctx.client.get(test_url, follow_redirects=False)
            loc = resp.headers.get("location", "")
            if resp.status_code in (301, 302, 303, 307, 308) and target_host in loc:
                out.append(
                    _finding(
                        self, ctx, f"Open redirect via parameter '{p}'", Severity.MEDIUM, p,
                        f"Parameter redirected user agent externally to {loc}.",
                        "Validate redirect targets against an explicit allowlist of relative paths or approved hosts.",
                        f"GET {test_url} HTTP/1.1", f"Location: {loc}",
                    )
                )
        return out


class PathTraversalCheck(BaseCheck):
    check_id = "path_traversal"
    name = "Directory / Path Traversal"
    owasp_category = "A01:2021 - Broken Access Control"
    cwe_id = "CWE-22"
    is_active = True

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        params = list(dict(parse_qsl(urlsplit(ctx.url).query)).keys())
        out: list[FindingRecord] = []
        for p in params:
            test_url = _inject_param(ctx.url, p, "../../../../etc/passwd")
            resp = await ctx.client.get(test_url)
            if "root:x:0:0:" in resp.text or "[extensions]" in resp.text.lower():
                out.append(
                    _finding(
                        self, ctx, f"Path traversal file disclosure in parameter '{p}'", Severity.HIGH, p,
                        "Traversal sequence returned local system file contents.",
                        "Canonicalize paths against a strict base directory and reject sequences escaping the root.",
                        f"GET {test_url} HTTP/1.1", resp.text,
                    )
                )
        return out


class SsrfIndicatorCheck(BaseCheck):
    check_id = "ssrf_probe"
    name = "Server-Side Request Forgery (SSRF) Indicator"
    owasp_category = "A10:2021 - Server-Side Request Forgery"
    cwe_id = "CWE-918"
    is_active = True

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        params = [k for k in dict(parse_qsl(urlsplit(ctx.url).query)).keys() if any(w in k.lower() for w in ("url", "uri", "dest", "feed", "host", "callback", "next"))]
        out: list[FindingRecord] = []
        for p in params:
            test_url = _inject_param(ctx.url, p, "http://127.0.0.1:1")
            try:
                resp = await ctx.client.get(test_url)
                if "connection refused" in resp.text.lower() or "econnrefused" in resp.text.lower():
                    out.append(
                        _finding(
                            self, ctx, f"Potential SSRF connection error leaked via '{p}'", Severity.HIGH, p,
                            "Backend request error indicates server-side socket attempt to loopback.",
                            "Block loopback/link-local/private IP ranges and validate outbound URLs server-side.",
                            f"GET {test_url} HTTP/1.1", resp.text,
                        )
                    )
            except Exception:
                pass
        return out
