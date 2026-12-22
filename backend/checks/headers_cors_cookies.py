from __future__ import annotations
import uuid
from checks.base import BaseCheck, CheckContext
from core.models import FindingRecord, FindingStatus, Severity, utc_now_iso


def _make_finding(ctx: CheckContext, check: BaseCheck, title: str, severity: Severity, desc: str, rem: str, param: str | None = None) -> FindingRecord:
    fp_seed = f"{check.check_id}|{ctx.url}|{param or ''}|{title}"
    return FindingRecord(
        id=str(uuid.uuid4()),
        scan_id=ctx.scan_id,
        fingerprint=fp_seed,
        title=title,
        check_id=check.check_id,
        owasp_category=check.owasp_category,
        cwe_id=check.cwe_id,
        severity=severity,
        status=FindingStatus.OPEN,
        url=ctx.url,
        parameter=param,
        description=desc,
        remediation=rem,
        request_raw=f"{ctx.method} {ctx.url} HTTP/1.1",
        response_raw="\r\n".join(f"{k}: {v}" for k, v in ctx.response_headers.items())[:2500],
        created_at=utc_now_iso(),
    )


class SecurityHeadersCheck(BaseCheck):
    check_id = "security_headers"
    name = "Missing Security Headers"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-693"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if not ctx.response_headers:
            return []
        lower_h = {k.lower(): v for k, v in ctx.response_headers.items()}
        # Core recommended headers matching the security posture requirements
        required = (
            "content-security-policy",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
        )
        missing = [h for h in required if h not in lower_h]
        if not missing:
            return []
        return [
            _make_finding(
                ctx,
                self,
                f"Missing HTTP security headers: {', '.join(missing)}",
                Severity.LOW,
                f"Response omits recommended defense-in-depth HTTP security headers ({', '.join(missing)}). "
                "Without these headers, browsers fall back to permissive defaults that increase exposure to XSS, MIME-type sniffing, cross-origin data leaks, and unauthorized browser API access across all routes including the root domain.",
                "Set these headers globally at the reverse proxy or application middleware on every response: "
                "Content-Security-Policy (restrict script/object/frame sources), X-Content-Type-Options: nosniff, "
                "Referrer-Policy: strict-origin-when-cross-origin, Permissions-Policy: geolocation=(), microphone=(), camera=(), "
                "Cross-Origin-Opener-Policy: same-origin, and Cross-Origin-Resource-Policy: same-origin. See docs/02-security-headers-technical-guide.md and docs/03-configuration-guides.md.",
            )
        ]


class CspAnalysisCheck(BaseCheck):
    """Deep analysis of Content-Security-Policy quality (not just presence)."""
    check_id = "csp_analysis"
    name = "Weak or Incomplete Content-Security-Policy"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-693"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if not ctx.response_headers:
            return []
        lower_h = {k.lower(): v for k, v in ctx.response_headers.items()}
        csp = lower_h.get("content-security-policy", "")
        if not csp:
            return []  # presence is handled by SecurityHeadersCheck

        findings: list[FindingRecord] = []
        csp_lower = csp.lower()

        # Flag dangerous directives
        if "unsafe-inline" in csp_lower or "unsafe-eval" in csp_lower:
            findings.append(
                _make_finding(
                    ctx,
                    self,
                    "CSP contains unsafe-inline or unsafe-eval",
                    Severity.MEDIUM,
                    "Content-Security-Policy permits 'unsafe-inline' or 'unsafe-eval', allowing attacker-injected inline scripts or dynamic code evaluation (eval/Function) to execute in the victim's browser session and neutralizing CSP as an XSS mitigation.",
                    "Remove 'unsafe-inline' and 'unsafe-eval' from script-src/default-src. Externalize scripts, use per-request cryptographic nonces ('nonce-<random>') or SHA-256/SHA-384 hashes, and validate changes using Content-Security-Policy-Report-Only before enforcing.",
                )
            )
        if "*" in csp and ("script-src" in csp_lower or "default-src" in csp_lower):
            findings.append(
                _make_finding(
                    ctx,
                    self,
                    "CSP uses wildcard (*) source",
                    Severity.MEDIUM,
                    "Content-Security-Policy includes a wildcard (*) source in script-src or default-src, permitting arbitrary external domains to serve executable scripts or resources if an injection or supply-chain vector is present.",
                    "Replace * with 'self' and an explicit allowlist of vetted HTTPS origins (e.g., script-src 'self' https://cdn.example.com).",
                )
            )
        if "frame-ancestors" not in csp_lower:
            findings.append(
                _make_finding(
                    ctx,
                    self,
                    "CSP missing frame-ancestors directive",
                    Severity.LOW,
                    "Content-Security-Policy omits the frame-ancestors directive, which is the modern standard superseding X-Frame-Options for controlling which origins may embed this page in <iframe>, <frame>, or <object> elements.",
                    "Add frame-ancestors 'none' (or frame-ancestors 'self' if same-origin framing is required) to Content-Security-Policy alongside X-Frame-Options: DENY for legacy browsers.",
                )
            )
        # Basic structure check
        if "default-src" not in csp_lower and "script-src" not in csp_lower:
            findings.append(
                _make_finding(
                    ctx,
                    self,
                    "CSP lacks default-src or script-src",
                    Severity.LOW,
                    "Content-Security-Policy does not define a fallback or script source restriction.",
                    "Define at least default-src 'self' and an explicit script-src policy.",
                )
            )
        return findings


class HpkpCheck(BaseCheck):
    """Detect deprecated HTTP Public Key Pinning (HPKP)."""
    check_id = "hpkp_check"
    name = "Deprecated HTTP Public Key Pinning (HPKP)"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-295"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if not ctx.response_headers:
            return []
        lower_h = {k.lower(): v for k, v in ctx.response_headers.items()}
        hpkp = lower_h.get("public-key-pins") or lower_h.get("public-key-pins-report-only")
        if not hpkp:
            return []
        return [
            _make_finding(
                ctx,
                self,
                "Deprecated HPKP header detected",
                Severity.LOW,
                "HTTP Public Key Pinning (HPKP) is deprecated and can cause permanent lockout if misconfigured. "
                "Modern alternatives include Certificate Transparency and HSTS preload.",
                "Remove Public-Key-Pins and Public-Key-Pins-Report-Only headers. Use HSTS with preload and Certificate Transparency instead.",
            )
        ]


class CorsMisconfigCheck(BaseCheck):
    check_id = "cors_misconfig"
    name = "Permissive CORS Policy"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-942"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        lower_h = {k.lower(): v for k, v in ctx.response_headers.items()}
        acao = lower_h.get("access-control-allow-origin", "")
        acac = lower_h.get("access-control-allow-credentials", "").lower()
        if acao == "*" or (acao and acac == "true" and acao != "null"):
            findings = []
            if acao == "*":
                findings.append(
                    _make_finding(
                        ctx,
                        self,
                        "Wildcard CORS Access-Control-Allow-Origin",
                        Severity.MEDIUM,
                        "Access-Control-Allow-Origin: * permits any third-party website to issue cross-origin reads against this endpoint. If the endpoint returns non-public or internal data, malicious sites can exfiltrate it from a user's browser.",
                        "Restrict Access-Control-Allow-Origin to an explicit, server-validated allowlist of trusted origins and send Vary: Origin. Only use * for strictly public, unauthenticated assets, and never pair wildcards with Access-Control-Allow-Credentials: true.",
                    )
                )
            if acao and acac == "true" and acao not in ("*", "null"):
                findings.append(
                    _make_finding(
                        ctx,
                        self,
                        "CORS credentials enabled with specific origin",
                        Severity.MEDIUM,
                        f"Access-Control-Allow-Credentials is true and Access-Control-Allow-Origin is '{acao}'.",
                        "Ensure the origin is fully trusted and consider using a strict allowlist with credential support only when necessary.",
                    )
                )
            return findings
        return []


class CookieSecurityCheck(BaseCheck):
    check_id = "cookie_security"
    name = "Insecure Cookie Attributes"
    owasp_category = "A07:2021 - Identification and Authentication Failures"
    cwe_id = "CWE-614"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        findings: list[FindingRecord] = []
        raw_cookies = [v for k, v in ctx.response_headers.items() if k.lower() == "set-cookie"]
        for cookie_str in raw_cookies:
            parts = [p.strip().lower() for p in cookie_str.split(";")]
            cookie_name = cookie_str.split("=", 1)[0].strip()
            has_httponly = "httponly" in parts
            has_secure = "secure" in parts
            has_samesite = any(p.startswith("samesite") for p in parts)
            if not has_httponly or not has_secure or not has_samesite:
                findings.append(
                    _make_finding(
                        ctx,
                        self,
                        f"Cookie '{cookie_name}' missing recommended security flags",
                        Severity.MEDIUM,
                        f"Set-Cookie '{cookie_name}' has incomplete browser protections (HttpOnly={has_httponly}, Secure={has_secure}, SameSite={has_samesite}). Missing HttpOnly exposes cookies to XSS via document.cookie; missing Secure allows plaintext transmission over HTTP; missing SameSite increases CSRF risk.",
                        "Configure all session and sensitive cookies with Secure; HttpOnly; SameSite=Lax (or SameSite=Strict for high-privilege sessions) and scope Path/Domain as narrowly as possible.",
                        param=cookie_name,
                    )
                )
        return findings


class ClickjackingCheck(BaseCheck):
    check_id = "clickjacking"
    name = "Missing Framing Protection"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-1021"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        lower_h = {k.lower(): v for k, v in ctx.response_headers.items()}
        xfo = lower_h.get("x-frame-options", "").lower()
        csp = lower_h.get("content-security-policy", "").lower()
        protected = ("frame-ancestors" in csp) or (xfo in ("deny", "sameorigin"))
        if not protected:
            return [
                _make_finding(
                    ctx,
                    self,
                    "Page lacks X-Frame-Options or CSP frame-ancestors protection",
                    Severity.MEDIUM,
                    "Response lacks both X-Frame-Options and CSP frame-ancestors, allowing an attacker to overlay transparent iframes of this page on a malicious site (UI redressing / clickjacking) to trick authenticated users into unintended clicks or form submissions.",
                    "Emit both X-Frame-Options: DENY (or SAMEORIGIN) and Content-Security-Policy: frame-ancestors 'none' (or 'self') on every HTTP response, including the root domain and error pages. See docs/03-configuration-guides.md for server-specific examples.",
                )
            ]
        return []
