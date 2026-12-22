from __future__ import annotations
import re
import uuid
from urllib.parse import urljoin, urlsplit
from bs4 import BeautifulSoup
from checks.base import BaseCheck, CheckContext
from core.models import FindingRecord, FindingStatus, Severity, utc_now_iso


class ServerVersionDisclosureCheck(BaseCheck):
    check_id = "server_disclosure"
    name = "Server / Technology Version Disclosure"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-200"
    is_active = False

    VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
    VERSION_RE = re.compile(r"\d+\.\d+")

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if not ctx.response_headers:
            return []
        lower_h = {k.lower(): v for k, v in ctx.response_headers.items()}
        disclosed: list[str] = []
        for hdr in self.VERSION_HEADERS:
            val = lower_h.get(hdr, "").strip()
            if val and (self.VERSION_RE.search(val) or hdr in ("x-powered-by", "x-aspnet-version")):
                disclosed.append(f"{hdr}: {val}")
        if not disclosed:
            return []
        parsed = urlsplit(ctx.url)
        return [
            FindingRecord(
                id=str(uuid.uuid4()),
                scan_id=ctx.scan_id,
                fingerprint=f"{self.check_id}|{parsed.netloc}|{'|'.join(sorted(disclosed))}",
                title="HTTP headers disclose server or framework technology",
                check_id=self.check_id,
                owasp_category=self.owasp_category,
                cwe_id=self.cwe_id,
                severity=Severity.INFO,
                status=FindingStatus.OPEN,
                url=ctx.url,
                description=f"Response headers reveal backend stack details: {'; '.join(disclosed)}.",
                remediation="Suppress or strip Server version banners, X-Powered-By, and framework version headers at the web server or reverse proxy.",
                request_raw=f"{ctx.method} {ctx.url} HTTP/1.1",
                response_raw="\r\n".join(disclosed),
                created_at=utc_now_iso(),
            )
        ]


class SriCheck(BaseCheck):
    check_id = "missing_sri"
    name = "Missing Subresource Integrity (SRI)"
    owasp_category = "A08:2021 - Software and Data Integrity Failures"
    cwe_id = "CWE-353"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if not ctx.response_body or "<" not in ctx.response_body:
            return []
        page_host = urlsplit(ctx.url).netloc.lower()
        soup = BeautifulSoup(ctx.response_body, "lxml")
        missing_urls: list[str] = []

        for tag, attr in (("script", "src"), ("link", "href")):
            for el in soup.find_all(tag):
                if tag == "link" and "stylesheet" not in [r.lower() for r in (el.get("rel") or [])]:
                    continue
                src = el.get(attr)
                if not isinstance(src, str) or not src.strip():
                    continue
                full = urljoin(ctx.url, src.strip())
                parts = urlsplit(full)
                if parts.scheme in ("http", "https") and parts.netloc.lower() != page_host:
                    if not el.get("integrity"):
                        missing_urls.append(full)

        if not missing_urls:
            return []
        unique = list(dict.fromkeys(missing_urls))[:10]
        return [
            FindingRecord(
                id=str(uuid.uuid4()),
                scan_id=ctx.scan_id,
                fingerprint=f"{self.check_id}|{ctx.url}",
                title=f"Third-party resources loaded without Subresource Integrity ({len(unique)})",
                check_id=self.check_id,
                owasp_category=self.owasp_category,
                cwe_id=self.cwe_id,
                severity=Severity.LOW,
                status=FindingStatus.OPEN,
                url=ctx.url,
                description=f"External scripts/stylesheets lack SRI 'integrity' hashes: {', '.join(unique[:4])}.",
                remediation="Add SHA-384/SHA-512 integrity attributes and crossorigin='anonymous' to all third-party script and stylesheet tags.",
                request_raw=f"{ctx.method} {ctx.url} HTTP/1.1",
                response_raw="\n".join(unique),
                created_at=utc_now_iso(),
            )
        ]


class MixedContentCheck(BaseCheck):
    check_id = "mixed_content"
    name = "Mixed Content on HTTPS Page"
    owasp_category = "A02:2021 - Cryptographic Failures"
    cwe_id = "CWE-319"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if urlsplit(ctx.url).scheme != "https" or not ctx.response_body or "http://" not in ctx.response_body:
            return []
        soup = BeautifulSoup(ctx.response_body, "lxml")
        insecure: list[str] = []
        for tag, attr in (("script", "src"), ("iframe", "src"), ("link", "href"), ("img", "src")):
            for el in soup.find_all(tag):
                val = el.get(attr)
                if isinstance(val, str) and val.strip().lower().startswith("http://"):
                    insecure.append(f"<{tag}> {val.strip()}")
        if not insecure:
            return []
        unique = list(dict.fromkeys(insecure))[:10]
        return [
            FindingRecord(
                id=str(uuid.uuid4()),
                scan_id=ctx.scan_id,
                fingerprint=f"{self.check_id}|{ctx.url}",
                title=f"HTTPS page references plaintext HTTP resources ({len(unique)})",
                check_id=self.check_id,
                owasp_category=self.owasp_category,
                cwe_id=self.cwe_id,
                severity=Severity.MEDIUM,
                status=FindingStatus.OPEN,
                url=ctx.url,
                description=f"Mixed content detected: {', '.join(unique[:4])}.",
                remediation="Serve all scripts, stylesheets, frames, and images over HTTPS and enforce upgrade-insecure-requests in CSP.",
                request_raw=f"{ctx.method} {ctx.url} HTTP/1.1",
                response_raw="\n".join(unique),
                created_at=utc_now_iso(),
            )
        ]


class FormSecurityCheck(BaseCheck):
    check_id = "form_security"
    name = "Form Transport & Anti-CSRF Hygiene"
    owasp_category = "A01:2021 - Broken Access Control"
    cwe_id = "CWE-352"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        forms = ctx.extra.get("forms") or []
        if not forms:
            return []
        findings: list[FindingRecord] = []
        page_scheme = urlsplit(ctx.url).scheme

        for form in forms:
            action = form.get("action") or ctx.url
            method = form.get("method") or "GET"
            action_scheme = urlsplit(action).scheme

            if form.get("has_password") and (page_scheme == "http" or action_scheme == "http"):
                findings.append(
                    FindingRecord(
                        id=str(uuid.uuid4()),
                        scan_id=ctx.scan_id,
                        fingerprint=f"{self.check_id}|insecure_pw|{action}",
                        title="Password form served or submitted over plaintext HTTP",
                        check_id=self.check_id,
                        owasp_category="A02:2021 - Cryptographic Failures",
                        cwe_id="CWE-319",
                        severity=Severity.HIGH,
                        status=FindingStatus.OPEN,
                        url=ctx.url,
                        parameter=action,
                        description=f"Form with password input on {ctx.url} submits via {method} to {action} without HTTPS.",
                        remediation="Serve all authentication forms over HTTPS and ensure form action URLs use https://.",
                        request_raw=f"{method} {action} HTTP/1.1",
                        response_raw=f"Inputs: {[i.get('name') for i in form.get('inputs', [])]}",
                        created_at=utc_now_iso(),
                    )
                )

            if method == "POST" and not form.get("has_csrf"):
                findings.append(
                    FindingRecord(
                        id=str(uuid.uuid4()),
                        scan_id=ctx.scan_id,
                        fingerprint=f"{self.check_id}|csrf|{action}",
                        title="POST form lacks visible anti-CSRF token field",
                        check_id=self.check_id,
                        owasp_category=self.owasp_category,
                        cwe_id="CWE-352",
                        severity=Severity.MEDIUM,
                        status=FindingStatus.OPEN,
                        url=ctx.url,
                        parameter=action,
                        description=f"POST form targeting {action} does not include a recognizable anti-CSRF token input.",
                        remediation="Implement synchronizer token pattern or SameSite=Strict/Lax cookies with Origin/Referer verification for state-changing POST endpoints.",
                        request_raw=f"POST {action} HTTP/1.1",
                        response_raw=f"Inputs: {[i.get('name') for i in form.get('inputs', [])]}",
                        created_at=utc_now_iso(),
                    )
                )

        return findings


class WellKnownReconCheck(BaseCheck):
    check_id = "well_known_recon"
    name = "Standard Metadata Recon (robots.txt & security.txt)"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-200"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        parsed = urlsplit(ctx.url)
        if parsed.path not in ("", "/"):
            return []
        base = f"{parsed.scheme}://{parsed.netloc}/"
        findings: list[FindingRecord] = []

        # 1. Inspect robots.txt for disallowed paths
        try:
            r_url = urljoin(base, "robots.txt")
            r_resp = await ctx.client.get(r_url)
            if r_resp.status_code == 200 and "disallow:" in r_resp.text.lower():
                disallowed = [
                    line.split(":", 1)[1].strip()
                    for line in r_resp.text.splitlines()
                    if line.strip().lower().startswith("disallow:") and line.split(":", 1)[1].strip() not in ("", "/")
                ]
                if disallowed:
                    findings.append(
                        FindingRecord(
                            id=str(uuid.uuid4()),
                            scan_id=ctx.scan_id,
                            fingerprint=f"{self.check_id}|{parsed.netloc}|robots_disallow",
                            title=f"robots.txt lists {len(disallowed)} disallowed path(s)",
                            check_id=self.check_id,
                            owasp_category=self.owasp_category,
                            cwe_id=self.cwe_id,
                            severity=Severity.INFO,
                            status=FindingStatus.OPEN,
                            url=r_url,
                            description=f"Disallowed paths advertised in robots.txt: {', '.join(disallowed[:8])}.",
                            remediation="Do not rely on robots.txt for access control; enforce authentication and authorization on sensitive routes.",
                            request_raw=f"GET {r_url} HTTP/1.1",
                            response_raw=r_resp.text[:1500],
                            created_at=utc_now_iso(),
                        )
                    )
        except Exception:
            pass

        # 2. Check RFC 9116 /.well-known/security.txt (required for all root domains)
        try:
            s_url = urljoin(base, ".well-known/security.txt")
            s_resp = await ctx.client.get(s_url)
            text_lower = s_resp.text.lower() if s_resp.status_code == 200 else ""
            has_contact = "contact:" in text_lower
            has_expires = "expires:" in text_lower
            has_policy = "policy:" in text_lower
            if s_resp.status_code != 200 or not has_contact:
                findings.append(
                    FindingRecord(
                        id=str(uuid.uuid4()),
                        scan_id=ctx.scan_id,
                        fingerprint=f"{self.check_id}|{parsed.netloc}|missing_security_txt",
                        title="Missing or incomplete /.well-known/security.txt",
                        check_id=self.check_id,
                        owasp_category=self.owasp_category,
                        cwe_id="CWE-1059",
                        severity=Severity.LOW,
                        status=FindingStatus.OPEN,
                        url=s_url,
                        description="Target does not publish a valid /.well-known/security.txt vulnerability disclosure policy (missing Contact field or non-200 response).",
                        remediation="Publish /.well-known/security.txt containing at minimum a Contact field, plus Expires and Policy fields, per RFC 9116. Place it at the root domain.",
                        request_raw=f"GET {s_url} HTTP/1.1",
                        response_raw=f"HTTP {s_resp.status_code}\n{s_resp.text[:800]}",
                        created_at=utc_now_iso(),
                    )
                )
            elif not has_expires or not has_policy:
                findings.append(
                    FindingRecord(
                        id=str(uuid.uuid4()),
                        scan_id=ctx.scan_id,
                        fingerprint=f"{self.check_id}|{parsed.netloc}|incomplete_security_txt",
                        title="Incomplete security.txt (missing Expires or Policy)",
                        check_id=self.check_id,
                        owasp_category=self.owasp_category,
                        cwe_id="CWE-1059",
                        severity=Severity.LOW,
                        status=FindingStatus.OPEN,
                        url=s_url,
                        description="security.txt is present but missing recommended Expires and/or Policy fields.",
                        remediation="Add Expires (future date) and Policy (URL to full disclosure policy) fields to /.well-known/security.txt.",
                        request_raw=f"GET {s_url} HTTP/1.1",
                        response_raw=s_resp.text[:800],
                        created_at=utc_now_iso(),
                    )
                )
        except Exception:
            pass

        return findings
