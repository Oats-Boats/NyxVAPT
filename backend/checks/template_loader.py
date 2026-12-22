from __future__ import annotations
import json
import logging
import re
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from checks.base import BaseCheck, CheckContext
from core.models import FindingRecord, FindingStatus, Severity, utc_now_iso

logger = logging.getLogger(__name__)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

_SEV_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def _inject_query(url: str, param: str, payload: str) -> str:
    parts = urlsplit(url)
    qs = dict(parse_qsl(parts.query, keep_blank_values=True))
    qs[param] = payload
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(qs), parts.fragment))


def _evaluate_match(
    match: dict[str, Any],
    status_code: int | None,
    headers: dict[str, str],
    body: str,
) -> bool:
    if not match:
        return False
    lower_h = {k.lower(): v for k, v in headers.items()}

    status_codes = match.get("status_codes")
    if isinstance(status_codes, list) and status_codes:
        if status_code not in status_codes:
            return False

    header_present = match.get("header_present")
    if isinstance(header_present, list) and header_present:
        if not any(str(h).lower() in lower_h for h in header_present):
            return False

    header_missing = match.get("header_missing")
    if isinstance(header_missing, list) and header_missing:
        if not lower_h:
            return False
        if not any(str(h).lower() not in lower_h for h in header_missing):
            return False

    header_regex = match.get("header_regex")
    if isinstance(header_regex, dict) and header_regex:
        matched_any = False
        for h_name, pattern in header_regex.items():
            val = lower_h.get(str(h_name).lower(), "")
            if val and re.search(str(pattern), val, re.IGNORECASE):
                matched_any = True
                break
        if not matched_any:
            return False

    body_contains = match.get("body_contains")
    if isinstance(body_contains, list) and body_contains:
        body_lower = body.lower()
        if not any(str(tok).lower() in body_lower for tok in body_contains):
            return False

    body_regex = match.get("body_regex")
    if isinstance(body_regex, str) and body_regex:
        if not re.search(body_regex, body, re.IGNORECASE):
            return False

    exclude_body = match.get("exclude_body_contains")
    if isinstance(exclude_body, list) and exclude_body:
        body_lower = body.lower()[:2000]
        if any(str(tok).lower() in body_lower for tok in exclude_body):
            return False

    return True


def _build_template_finding(
    check: BaseCheck,
    ctx: CheckContext,
    tpl: dict[str, Any],
    url: str,
    req_raw: str,
    resp_raw: str,
    param: str | None = None,
) -> FindingRecord:
    sev = _SEV_MAP.get(str(tpl.get("severity", "Medium")).lower(), Severity.MEDIUM)
    title = str(tpl.get("name") or check.name)
    desc = str(tpl.get("description") or f"Template check '{check.check_id}' matched on {url}.")
    rem = str(tpl.get("remediation") or "Review and harden the affected endpoint or header configuration.")
    return FindingRecord(
        id=str(uuid.uuid4()),
        scan_id=ctx.scan_id,
        fingerprint=f"{check.check_id}|{url}|{param or ''}",
        title=title,
        check_id=check.check_id,
        owasp_category=check.owasp_category,
        cwe_id=check.cwe_id,
        severity=sev,
        status=FindingStatus.OPEN,
        url=url,
        parameter=param,
        description=desc,
        remediation=rem,
        request_raw=req_raw,
        response_raw=resp_raw[:2500],
        created_at=utc_now_iso(),
    )


class PassiveTemplateCheck(BaseCheck):
    check_id = "template_passive"
    name = "Passive Template Check"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-200"
    is_active = False

    def __init__(self, tpl: dict[str, Any]):
        self._tpl = tpl
        self.check_id = str(tpl["id"])
        self.name = str(tpl["name"])
        self.owasp_category = str(tpl.get("owasp_category") or self.owasp_category)
        self.cwe_id = str(tpl.get("cwe_id") or self.cwe_id)

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        if ctx.response_status is None:
            return []
        match = self._tpl.get("match") or {}
        if not _evaluate_match(match, ctx.response_status, ctx.response_headers, ctx.response_body):
            return []
        resp_summary = "\r\n".join(f"{k}: {v}" for k, v in ctx.response_headers.items())
        return [
            _build_template_finding(
                self,
                ctx,
                self._tpl,
                ctx.url,
                f"{ctx.method} {ctx.url} HTTP/1.1",
                resp_summary or ctx.response_body[:1500],
            )
        ]


class ActiveTemplateCheck(BaseCheck):
    check_id = "template_active"
    name = "Active Template Check"
    owasp_category = "A05:2021 - Security Misconfiguration"
    cwe_id = "CWE-200"
    is_active = True

    def __init__(self, tpl: dict[str, Any]):
        self._tpl = tpl
        self.check_id = str(tpl["id"])
        self.name = str(tpl["name"])
        self.owasp_category = str(tpl.get("owasp_category") or self.owasp_category)
        self.cwe_id = str(tpl.get("cwe_id") or self.cwe_id)

    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        probe = self._tpl.get("active_probe") or {}
        match = self._tpl.get("match") or {}
        method = str(probe.get("method") or "GET").upper()
        if method not in ("GET", "HEAD", "OPTIONS"):
            return []

        findings: list[FindingRecord] = []
        path = probe.get("path")
        if isinstance(path, str) and path.strip():
            parsed = urlsplit(ctx.url)
            if parsed.path not in ("", "/"):
                return []
            target_url = urljoin(f"{parsed.scheme}://{parsed.netloc}/", path.lstrip("/"))
            try:
                resp = await ctx.client.request(method, target_url)
                if _evaluate_match(match, resp.status_code, dict(resp.headers), resp.text):
                    findings.append(
                        _build_template_finding(
                            self,
                            ctx,
                            self._tpl,
                            target_url,
                            f"{method} {target_url} HTTP/1.1",
                            resp.text[:1500],
                        )
                    )
            except Exception as exc:
                logger.debug("Active template probe failed for %s: %s", target_url, exc)
            return findings

        query_payload = probe.get("query_payload")
        if isinstance(query_payload, str) and query_payload:
            params = list(dict(parse_qsl(urlsplit(ctx.url).query)).keys())
            for p in params:
                target_url = _inject_query(ctx.url, p, query_payload)
                try:
                    resp = await ctx.client.request(method, target_url)
                    if _evaluate_match(match, resp.status_code, dict(resp.headers), resp.text):
                        findings.append(
                            _build_template_finding(
                                self,
                                ctx,
                                self._tpl,
                                ctx.url,
                                f"{method} {target_url} HTTP/1.1",
                                resp.text[:1500],
                                param=p,
                            )
                        )
                except Exception as exc:
                    logger.debug("Active template query probe failed for %s: %s", target_url, exc)
        return findings


def load_template_checks(templates_dir: Path | None = None) -> list[BaseCheck]:
    """Load JSON check templates from backend/checks/templates/ safely."""
    folder = templates_dir or TEMPLATES_DIR
    if not folder.is_dir():
        return []
    loaded: list[BaseCheck] = []
    seen: set[str] = set()
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            cid = str(data.get("id") or "").strip()
            name = str(data.get("name") or "").strip()
            ctype = str(data.get("type") or "passive").strip().lower()
            if not cid or not name or cid in seen:
                continue
            if ctype == "active":
                loaded.append(ActiveTemplateCheck(data))
            elif ctype == "passive":
                loaded.append(PassiveTemplateCheck(data))
            else:
                continue
            seen.add(cid)
        except Exception as exc:
            logger.warning("Failed to load template %s: %s", path.name, exc)
            continue
    return loaded
