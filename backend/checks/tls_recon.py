from __future__ import annotations
import asyncio
import datetime
import re
import socket
import ssl
import uuid
from urllib.parse import urlsplit
from checks.base import BaseCheck, CheckContext
from core.models import FindingRecord, FindingStatus, Severity, utc_now_iso

WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON")


def _probe_tls_sync(host: str, port: int, timeout: float = 6.0) -> dict:
    """Inspect TLS protocol version, cipher suite, and certificate validity/expiry."""
    result: dict = {
        "connected": False,
        "verified": False,
        "verify_error": None,
        "tls_version": None,
        "cipher": None,
        "days_until_expiry": None,
        "not_after": None,
    }

    # 1. Try verified handshake first
    try:
        v_ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with v_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["connected"] = True
                result["verified"] = True
                result["tls_version"] = ssock.version()
                cipher_info = ssock.cipher()
                result["cipher"] = cipher_info[0] if cipher_info else None
                cert = ssock.getpeercert()
                if cert and cert.get("notAfter"):
                    not_after_str = cert["notAfter"]
                    result["not_after"] = not_after_str
                    exp_dt = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=datetime.timezone.utc
                    )
                    delta = exp_dt - datetime.datetime.now(datetime.timezone.utc)
                    result["days_until_expiry"] = delta.days
                return result
    except ssl.SSLCertVerificationError as exc:
        result["verify_error"] = str(exc)
    except Exception:
        pass

    # 2. Fallback unverified handshake to still inspect protocol & cipher
    try:
        u_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        u_ctx.check_hostname = False
        u_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with u_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["connected"] = True
                result["tls_version"] = ssock.version()
                cipher_info = ssock.cipher()
                result["cipher"] = cipher_info[0] if cipher_info else None
    except Exception:
        pass

    return result


class TlsAuditCheck(BaseCheck):
    check_id = "tls_audit"
    name = "TLS/SSL Configuration & Certificate Audit"
    owasp_category = "A02:2021 - Cryptographic Failures"
    cwe_id = "CWE-295"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if not ctx.extra.get("enable_tls_audit", True):
            return []
        parsed = urlsplit(ctx.url)
        if parsed.scheme != "https" or parsed.path not in ("", "/"):
            return []
        host = parsed.hostname
        if not host:
            return []
        port = parsed.port or 443

        info = await asyncio.to_thread(_probe_tls_sync, host, port)
        if not info.get("connected"):
            return []

        findings: list[FindingRecord] = []

        def _mk(title: str, sev: Severity, cwe: str, desc: str, rem: str) -> FindingRecord:
            return FindingRecord(
                id=str(uuid.uuid4()),
                scan_id=ctx.scan_id,
                fingerprint=f"{self.check_id}|{host}:{port}|{title}",
                title=title,
                check_id=self.check_id,
                owasp_category=self.owasp_category,
                cwe_id=cwe,
                severity=sev,
                status=FindingStatus.OPEN,
                url=f"https://{host}:{port}",
                description=desc,
                remediation=rem,
                request_raw=f"TLS Handshake {host}:{port}",
                response_raw=f"Version: {info.get('tls_version')}, Cipher: {info.get('cipher')}, Verified: {info.get('verified')}",
                created_at=utc_now_iso(),
            )

        tls_ver = str(info.get("tls_version") or "")
        if tls_ver in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
            findings.append(
                _mk(
                    f"Deprecated TLS protocol negotiated ({tls_ver})",
                    Severity.HIGH,
                    "CWE-326",
                    f"Server negotiated deprecated protocol {tls_ver} on {host}:{port}.",
                    "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
                )
            )

        cipher = str(info.get("cipher") or "")
        if any(tok in cipher.upper() for tok in WEAK_CIPHER_TOKENS):
            findings.append(
                _mk(
                    f"Weak TLS cipher suite negotiated ({cipher})",
                    Severity.HIGH,
                    "CWE-327",
                    f"Server negotiated weak cipher suite '{cipher}' on {host}:{port}.",
                    "Configure modern AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) with ECDHE forward secrecy.",
                )
            )

        if not info.get("verified") and info.get("verify_error"):
            findings.append(
                _mk(
                    "TLS certificate verification failed",
                    Severity.MEDIUM,
                    "CWE-295",
                    f"Certificate validation error on {host}:{port}: {info['verify_error']}",
                    "Install a valid certificate signed by a trusted CA matching the target hostname with a complete intermediate chain.",
                )
            )

        days = info.get("days_until_expiry")
        if isinstance(days, int):
            if days < 0:
                findings.append(
                    _mk(
                        "TLS certificate is expired",
                        Severity.HIGH,
                        "CWE-295",
                        f"Certificate expired {abs(days)} day(s) ago (notAfter: {info.get('not_after')}).",
                        "Renew and deploy a valid TLS certificate immediately.",
                    )
                )
            elif days <= 30:
                findings.append(
                    _mk(
                        f"TLS certificate expiring soon ({days} days remaining)",
                        Severity.MEDIUM,
                        "CWE-295",
                        f"Certificate expires on {info.get('not_after')} ({days} days remaining).",
                        "Renew the TLS certificate and enable automated renewal (e.g., ACME/Let's Encrypt).",
                    )
                )

        # SNI is used by the probe (server_hostname). Report if handshake succeeded.
        if info.get("connected"):
            findings.append(
                _mk(
                    "SNI (Server Name Indication) supported",
                    Severity.INFO,
                    "CWE-295",
                    f"TLS handshake with SNI (server_hostname={host}) succeeded on {host}:{port}.",
                    "SNI is correctly enabled, allowing multiple certificates on the same IP. No action required.",
                )
            )

        return findings


class HstsCheck(BaseCheck):
    check_id = "hsts_check"
    name = "Missing or Weak HSTS Header"
    owasp_category = "A02:2021 - Cryptographic Failures"
    cwe_id = "CWE-319"
    is_active = False

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        parsed = urlsplit(ctx.url)
        if parsed.scheme != "https" or not ctx.response_headers:
            return []
        lower_h = {k.lower(): v for k, v in ctx.response_headers.items()}
        hsts = lower_h.get("strict-transport-security", "")
        if not hsts:
            return [
                FindingRecord(
                    id=str(uuid.uuid4()),
                    scan_id=ctx.scan_id,
                    fingerprint=f"{self.check_id}|{parsed.netloc}|missing",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    check_id=self.check_id,
                    owasp_category=self.owasp_category,
                    cwe_id=self.cwe_id,
                    severity=Severity.LOW,
                    status=FindingStatus.OPEN,
                    url=ctx.url,
                    description="HTTPS response omits Strict-Transport-Security (HSTS). Without HSTS, browsers may initially connect over plaintext HTTP, exposing users to SSL-stripping and active Man-in-the-Middle downgrade attacks.",
                    remediation="Serve 'Strict-Transport-Security: max-age=31536000; includeSubDomains' (and optionally '; preload' after verifying all subdomains support HTTPS) on all HTTPS responses, and redirect HTTP (80) to HTTPS (443) via 301.",
                    request_raw=f"{ctx.method} {ctx.url} HTTP/1.1",
                    response_raw="\r\n".join(f"{k}: {v}" for k, v in ctx.response_headers.items())[:1500],
                    created_at=utc_now_iso(),
                )
            ]
        findings: list[FindingRecord] = []
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if m and int(m.group(1)) < 15768000:
            findings.append(
                FindingRecord(
                    id=str(uuid.uuid4()),
                    scan_id=ctx.scan_id,
                    fingerprint=f"{self.check_id}|{parsed.netloc}|weak_max_age",
                    title=f"Weak HSTS max-age ({m.group(1)}s)",
                    check_id=self.check_id,
                    owasp_category=self.owasp_category,
                    cwe_id=self.cwe_id,
                    severity=Severity.INFO,
                    status=FindingStatus.OPEN,
                    url=ctx.url,
                    description=f"Strict-Transport-Security sets max-age={m.group(1)}s, which is below the recommended 6-month minimum (15768000s). Short HSTS windows expire quickly for returning visitors, re-exposing them to downgrade attacks.",
                    remediation="Increase HSTS max-age to at least 31536000 (1 year) and include the includeSubDomains directive once all subdomains serve valid HTTPS.",
                    request_raw=f"{ctx.method} {ctx.url} HTTP/1.1",
                    response_raw=f"Strict-Transport-Security: {hsts}",
                    created_at=utc_now_iso(),
                )
            )
        if "includesubdomains" not in hsts.lower():
            findings.append(
                FindingRecord(
                    id=str(uuid.uuid4()),
                    scan_id=ctx.scan_id,
                    fingerprint=f"{self.check_id}|{parsed.netloc}|missing_include_subdomains",
                    title="HSTS missing includeSubDomains directive",
                    check_id=self.check_id,
                    owasp_category=self.owasp_category,
                    cwe_id=self.cwe_id,
                    severity=Severity.INFO,
                    status=FindingStatus.OPEN,
                    url=ctx.url,
                    description="Strict-Transport-Security header does not include the includeSubDomains directive.",
                    remediation="Add includeSubDomains to the HSTS header so the policy applies to all subdomains as well.",
                    request_raw=f"{ctx.method} {ctx.url} HTTP/1.1",
                    response_raw=f"Strict-Transport-Security: {hsts}",
                    created_at=utc_now_iso(),
                )
            )
        return findings
