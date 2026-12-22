from __future__ import annotations
from checks.base import BaseCheck
from checks.headers_cors_cookies import (
    ClickjackingCheck,
    CookieSecurityCheck,
    CorsMisconfigCheck,
    CspAnalysisCheck,
    HpkpCheck,
    SecurityHeadersCheck,
)
from checks.injection_traversal import (
    OpenRedirectCheck,
    PathTraversalCheck,
    ReflectedXssCheck,
    SqlInjectionErrorCheck,
    SsrfIndicatorCheck,
)
from checks.passive_hygiene import (
    FormSecurityCheck,
    MixedContentCheck,
    ServerVersionDisclosureCheck,
    SriCheck,
    WellKnownReconCheck,
)
from checks.template_loader import load_template_checks
from checks.tls_recon import HstsCheck, TlsAuditCheck
from checks.web_logic_exposure import (
    HttpMethodsCheck,
    JsSecretScannerCheck,
    SensitiveFileExposureCheck,
)


def get_all_checks() -> list[BaseCheck]:
    builtin: list[BaseCheck] = [
        SecurityHeadersCheck(),
        CspAnalysisCheck(),
        HpkpCheck(),
        HstsCheck(),
        TlsAuditCheck(),
        CorsMisconfigCheck(),
        CookieSecurityCheck(),
        ClickjackingCheck(),
        ServerVersionDisclosureCheck(),
        SriCheck(),
        MixedContentCheck(),
        FormSecurityCheck(),
        WellKnownReconCheck(),
        ReflectedXssCheck(),
        SqlInjectionErrorCheck(),
        OpenRedirectCheck(),
        PathTraversalCheck(),
        SsrfIndicatorCheck(),
        HttpMethodsCheck(),
        JsSecretScannerCheck(),
        SensitiveFileExposureCheck(),
    ]
    seen = {c.check_id for c in builtin}
    for tpl_chk in load_template_checks():
        if tpl_chk.check_id not in seen:
            builtin.append(tpl_chk)
            seen.add(tpl_chk.check_id)
    return builtin


def select_checks(profile: str, enabled_ids: list[str]) -> list[BaseCheck]:
    all_checks = get_all_checks()
    if profile == "custom" and enabled_ids:
        id_set = set(enabled_ids)
        return [c for c in all_checks if c.check_id in id_set]
    if profile == "quick":
        quick_ids = {
            "security_headers",
            "csp_analysis",
            "hsts_check",
            "tls_audit",
            "cors_misconfig",
            "cookie_security",
            "clickjacking",
            "server_disclosure",
            "http_methods",
        }
        return [c for c in all_checks if c.check_id in quick_ids]
    return all_checks
