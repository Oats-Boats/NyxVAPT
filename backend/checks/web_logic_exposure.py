from __future__ import annotations
import re
import uuid
from urllib.parse import urljoin, urlsplit
from checks.base import BaseCheck, CheckContext
from core.models import FindingRecord, FindingStatus, Severity, utc_now_iso


class HttpMethodsCheck(BaseCheck):
    check_id = "http_methods"
    name = "Dangerous HTTP Methods Enabled"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-749"
    is_active = True

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        resp = await ctx.client.options(ctx.url)
        allow = resp.headers.get("allow", "")
        risky = [m for m in ("PUT", "DELETE", "TRACE", "PROPFIND") if m in allow.upper()]
        if not risky:
            return []
        return [
            FindingRecord(
                id=str(uuid.uuid4()),
                scan_id=ctx.scan_id,
                fingerprint=f"{self.check_id}|{urlsplit(ctx.url).netloc}|{','.join(risky)}",
                title=f"Potentially risky HTTP methods allowed: {', '.join(risky)}",
                check_id=self.check_id,
                owasp_category=self.owasp_category,
                cwe_id=self.cwe_id,
                severity=Severity.MEDIUM,
                status=FindingStatus.OPEN,
                url=ctx.url,
                description=f"OPTIONS Allow header advertises {allow}.",
                remediation="Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public endpoints.",
                request_raw=f"OPTIONS {ctx.url} HTTP/1.1",
                response_raw=f"Allow: {allow}",
                created_at=utc_now_iso(),
            )
        ]


class JsSecretScannerCheck(BaseCheck):
    check_id = "js_secrets"
    name = "Hardcoded Secret in JavaScript"
    owasp_category = "A02:2021 - Cryptographic Failures"
    cwe_id = "CWE-798"
    is_active = False
    PATTERNS = [
        ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
        ("Generic API Key Assignment", re.compile(r"""(?:api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]""", re.IGNORECASE)),
    ]

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if ".js" not in urlsplit(ctx.url).path.lower() and "javascript" not in ctx.response_headers.get("content-type", "").lower():
            return []
        findings: list[FindingRecord] = []
        for label, pat in self.PATTERNS:
            m = pat.search(ctx.response_body)
            if m:
                findings.append(
                    FindingRecord(
                        id=str(uuid.uuid4()),
                        scan_id=ctx.scan_id,
                        fingerprint=f"{self.check_id}|{ctx.url}|{label}",
                        title=f"Potential {label} found in JavaScript bundle",
                        check_id=self.check_id,
                        owasp_category=self.owasp_category,
                        cwe_id=self.cwe_id,
                        severity=Severity.HIGH,
                        status=FindingStatus.OPEN,
                        url=ctx.url,
                        parameter=label,
                        description=f"Pattern '{label}' matched snippet '{m.group(0)[:24]}...'.",
                        remediation="Rotate exposed credentials immediately and move secrets to server-side environment configuration.",
                        request_raw=f"GET {ctx.url} HTTP/1.1",
                        response_raw=ctx.response_body[:1500],
                        created_at=utc_now_iso(),
                    )
                )
        return findings


class SensitiveFileExposureCheck(BaseCheck):
    check_id = "sensitive_files"
    name = "Sensitive File / Backup Exposure"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-538"
    is_active = True
    PATHS = [".env", ".git/HEAD", "backup.zip", "config.php.bak", "robots.txt"]

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        parsed = urlsplit(ctx.url)
        if parsed.path not in ("", "/"):
            return []
        base = f"{parsed.scheme}://{parsed.netloc}/"
        found: list[FindingRecord] = []
        for p in self.PATHS[:4]:
            probe = urljoin(base, p)
            resp = await ctx.client.get(probe)
            if resp.status_code == 200 and len(resp.text) > 0 and "<html" not in resp.text.lower()[:200]:
                found.append(
                    FindingRecord(
                        id=str(uuid.uuid4()),
                        scan_id=ctx.scan_id,
                        fingerprint=f"{self.check_id}|{parsed.netloc}|{p}",
                        title=f"Exposed sensitive path: /{p}",
                        check_id=self.check_id,
                        owasp_category=self.owasp_category,
                        cwe_id=self.cwe_id,
                        severity=Severity.HIGH if p != "robots.txt" else Severity.INFO,
                        status=FindingStatus.OPEN,
                        url=probe,
                        description=f"GET /{p} returned HTTP 200 without HTML fallback.",
                        remediation=f"Block external access to /{p} and remove backup or source control artifacts from web roots.",
                        request_raw=f"GET {probe} HTTP/1.1",
                        response_raw=resp.text[:1500],
                        created_at=utc_now_iso(),
                    )
                )
        return found
