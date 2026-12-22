from __future__ import annotations
import json
import logging
from typing import Any
import httpx
from core.models import OllamaConfig

logger = logging.getLogger(__name__)


def _fallback_summary(scan_name: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    active = [f for f in findings if f.get("status") != "False Positive"]
    sev_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    prioritized = sorted(active, key=lambda x: sev_order.get(x.get("severity", "Info"), 0), reverse=True)
    return {
        "source": "deterministic_fallback",
        "executive_summary": (
            f"Assessment '{scan_name}' recorded {len(active)} active findings across inspected targets. "
            "Address Critical and High issues first to reduce exposure to injection, data disclosure, and session compromise."
        ),
        "prioritized_narrative": [
            f"[{f.get('severity')}] {f.get('title')} ({f.get('owasp_category')}) at {f.get('url')}"
            for f in prioritized[:10]
        ],
        "business_impact": "Unremediated findings may allow unauthorized data access, session hijacking, or service disruption.",
        "remediation_guidance": list(dict.fromkeys(f.get("remediation", "") for f in prioritized if f.get("remediation"))),
    }


def _normalize_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str) and val.strip():
        return [val.strip()]
    return []


async def generate_ollama_report(cfg: OllamaConfig, scan_name: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    fallback = _fallback_summary(scan_name, findings)
    if not cfg.enabled:
        return fallback

    compact = [
        {
            "title": f.get("title"),
            "severity": f.get("severity"),
            "owasp": f.get("owasp_category"),
            "cwe": f.get("cwe_id"),
            "url": f.get("url"),
            "remediation": f.get("remediation"),
        }
        for f in findings if f.get("status") != "False Positive"
    ][:25]

    prompt = (
        f"You are a senior application security consultant analyzing Web VAPT results for '{scan_name}'. "
        "Provide concise JSON with keys: executive_summary (string), prioritized_narrative (list of strings), "
        "business_impact (string), remediation_guidance (list of strings). "
        "Ensure executive_summary is a 2-3 sentence paragraph, not just a title.\n"
        f"Findings: {compact}"
    )

    try:
        async with httpx.AsyncClient(timeout=cfg.timeout_seconds) as client:
            health = await client.get(f"{cfg.host.rstrip('/')}/api/tags")
            health.raise_for_status()
            resp = await client.post(
                f"{cfg.host.rstrip('/')}/api/generate",
                json={"model": cfg.model, "prompt": prompt, "stream": False, "format": "json"},
            )
            resp.raise_for_status()
            data = resp.json()
            raw_text = data.get("response", "")
            parsed = json.loads(raw_text)
            if not isinstance(parsed, dict):
                return fallback
            return {
                "source": f"ollama:{cfg.model}",
                "executive_summary": str(parsed.get("executive_summary") or fallback["executive_summary"]),
                "business_impact": str(parsed.get("business_impact") or fallback["business_impact"]),
                "prioritized_narrative": _normalize_list(parsed.get("prioritized_narrative")) or fallback["prioritized_narrative"],
                "remediation_guidance": _normalize_list(parsed.get("remediation_guidance")) or fallback["remediation_guidance"],
            }
    except Exception as exc:
        logger.warning("Ollama report generation failed: %s", exc)
        return fallback
