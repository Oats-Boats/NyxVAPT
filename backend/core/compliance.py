"""Compliance mapping and risk scoring helpers."""
from __future__ import annotations

OWASP_TO_PCI = {
    "A01:2021": ["PCI-DSS 6.5.1", "PCI-DSS 6.5.10"],
    "A02:2021": ["PCI-DSS 6.5.3", "PCI-DSS 4.1"],
    "A03:2021": ["PCI-DSS 6.5.1", "PCI-DSS 6.5.7"],
    "A05:2021": ["PCI-DSS 6.5.5", "PCI-DSS 6.5.9"],
    "A07:2021": ["PCI-DSS 8.2", "PCI-DSS 8.3"],
    "A08:2021": ["PCI-DSS 6.5.6", "PCI-DSS 11.5"],
    "A10:2021": ["PCI-DSS 6.5.1", "PCI-DSS 1.3"],
}

OWASP_TO_ISO = {
    "A01:2021": ["ISO 27001 A.9.4.1", "ISO 27001 A.14.2.1"],
    "A02:2021": ["ISO 27001 A.10.1.1", "ISO 27001 A.14.1.3"],
    "A03:2021": ["ISO 27001 A.14.2.5", "ISO 27001 A.12.6.1"],
    "A05:2021": ["ISO 27001 A.14.1.2", "ISO 27001 A.13.1.1"],
    "A07:2021": ["ISO 27001 A.9.2.1", "ISO 27001 A.9.4.2"],
    "A08:2021": ["ISO 27001 A.14.2.1", "ISO 27001 A.12.2.1"],
    "A10:2021": ["ISO 27001 A.13.1.1", "ISO 27001 A.14.2.5"],
}

SEV_SCORE = {"Critical": 40, "High": 25, "Medium": 12, "Low": 5, "Info": 1}


def compliance_tags_for(owasp: str, cwe: str) -> list[str]:
    owasp_code = owasp.split(" ")[0].strip() if owasp else ""
    tags = [owasp] if owasp else []
    tags.extend(OWASP_TO_PCI.get(owasp_code, []))
    tags.extend(OWASP_TO_ISO.get(owasp_code, []))
    if cwe:
        tags.append(cwe)
    return list(dict.fromkeys(tags))


def compute_risk_score(severity: str, criticality: int, has_param: bool) -> int:
    base = SEV_SCORE.get(severity, 5)
    crit_mod = max(1, min(10, criticality)) / 5.0
    exploit = 1.3 if has_param else 1.0
    score = int(base * crit_mod * exploit)
    return min(100, max(0, score))
