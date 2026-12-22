from __future__ import annotations
import asyncio
import logging
from contextlib import asynccontextmanager
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit
import httpx
from pydantic import BaseModel, ConfigDict, Field
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response as StarletteResponse
from core.models import FindingUpdateRequest, OllamaConfig, ScanCreateRequest, utc_now_iso
from core.engine import ScanEngine
from db.store import ScanStore
from reporting.exporters import to_csv_report, to_html_report, to_json_report, to_pdf_report, to_sarif_report
from integrations.ollama_client import generate_ollama_report

logger = logging.getLogger(__name__)

# Basic logging for enterprise observability when run via uvicorn
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
store = ScanStore(DATA_DIR / "aegis_vapt.db", BASE_DIR / "db" / "schema.sql")
DOWNLOADS_DIR = Path.home() / "Downloads"
engine = ScanEngine(store, DATA_DIR / "evidence", DOWNLOADS_DIR)


def _validate_http_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Invalid Ollama host URL; must start with http:// or https://")
    return cleaned


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await store.init()
    yield


app = FastAPI(title="NyxVAPT Engine", version="1.0.0", lifespan=lifespan)

# Restrict CORS to local origins only (desktop app talks to 127.0.0.1)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:1420",
        "http://localhost:1420",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "tauri://localhost",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=False,
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: StarletteResponse = await call_next(request)
        # Framing protection (all responses, including root)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self' http://127.0.0.1:8765 ws://127.0.0.1:8765 http://localhost:11434; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        # Additional recommended headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), payment=(), usb=(), "
            "magnetometer=(), gyroscope=(), accelerometer=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        # HSTS (harmless on local HTTP; effective if ever served over HTTPS)
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


app.add_middleware(SecurityHeadersMiddleware)


@app.get("/.well-known/security.txt", include_in_schema=False)
async def security_txt():
    """RFC 9116 vulnerability disclosure policy for the local engine."""
    body = """Contact: mailto:security@local.nyxvapt
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en
Policy: https://local.nyxvapt/.well-known/security-policy
"""
    return Response(content=body, media_type="text/plain; charset=utf-8")


subscribers: dict[str, set[asyncio.Queue[dict]]] = {}


def _broadcast(scan_id: str, event: dict) -> None:
    for q in subscribers.get(scan_id, set()):
        q.put_nowait(event)


engine.set_event_callback(_broadcast)


@app.get("/health")
async def health() -> dict:
    """Enterprise health check: reports engine status and loaded template count."""
    from checks.registry import get_all_checks
    template_count = 0
    total_checks = 0
    try:
        checks = get_all_checks()
        template_count = sum(1 for c in checks if c.check_id.startswith("tpl_"))
        total_checks = len(checks)
    except Exception as exc:
        logger.warning("Health check failed to load checks: %s", exc)
    return {
        "status": "ok",
        "version": "1.0.0",
        "checks_loaded": total_checks,
        "templates_loaded": template_count,
        "traffic_buffered": len(_recorded),
    }


@app.post("/scans")
async def create_scan(req: ScanCreateRequest):
    scan_id = str(uuid.uuid4())
    rec = await store.create_scan(scan_id, req)
    started = await engine.start_or_resume(scan_id)
    return started or rec


@app.get("/scans")
async def list_scans():
    return await store.list_scans()


@app.get("/scans/{scan_id}")
async def get_scan(scan_id: str):
    rec = await store.get_scan(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan not found")
    return rec


@app.post("/scans/{scan_id}/resume")
async def resume_scan(scan_id: str):
    rec = await engine.start_or_resume(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan not found")
    return rec


@app.post("/scans/{scan_id}/pause")
async def pause_scan(scan_id: str):
    rec = await store.get_scan(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan not found")
    await engine.pause(scan_id)
    return await store.get_scan(scan_id)


@app.post("/scans/{scan_id}/stop")
async def stop_scan(scan_id: str):
    rec = await store.get_scan(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan not found")
    await engine.stop(scan_id)
    return await store.get_scan(scan_id)


@app.delete("/scans/{scan_id}")
async def delete_scan(scan_id: str):
    await engine.stop(scan_id)
    await store.discard_scan(scan_id)
    return {"deleted": scan_id}


@app.get("/scans/{scan_id}/findings")
async def get_findings(scan_id: str):
    return await store.list_findings(scan_id)


@app.patch("/findings/{finding_id}")
async def patch_finding(finding_id: str, patch: FindingUpdateRequest):
    updated = await store.update_finding(finding_id, patch.model_dump(exclude_none=True))
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    return updated


@app.get("/findings/{finding_id}/screenshot")
async def get_finding_screenshot(finding_id: str):
    finding = await store.get_finding(finding_id)
    if not finding or not finding.screenshot_path:
        raise HTTPException(status_code=404, detail="Screenshot not found")
    try:
        resolved = Path(finding.screenshot_path).resolve()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid screenshot path")
    allowed_roots = [DOWNLOADS_DIR.resolve(), (DATA_DIR / "evidence").resolve()]
    if (
        resolved.suffix.lower() != ".png"
        or not resolved.is_file()
        or not any(resolved.is_relative_to(r) for r in allowed_roots)
    ):
        raise HTTPException(status_code=404, detail="Screenshot file unavailable")
    return Response(
        content=resolved.read_bytes(),
        media_type="image/png",
        headers={"Content-Disposition": f'inline; filename="{resolved.name}"'},
    )


@app.get("/compare/{base_id}/{target_id}")
async def compare_scans(base_id: str, target_id: str):
    return await store.compare_scans(base_id, target_id)


@app.get("/scans/{scan_id}/export/{fmt}")
async def export_scan(scan_id: str, fmt: str):
    scan = await store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = [f.model_dump() for f in await store.list_findings(scan_id)]
    s_dict = scan.model_dump()

    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in scan.name)[:60] or "scan"

    if fmt == "json":
        content = to_json_report(s_dict, findings)
        media = "application/json"
        filename = f"NyxVAPT_{safe_name}.json"
    elif fmt == "csv":
        content = to_csv_report(findings)
        media = "text/csv"
        filename = f"NyxVAPT_{safe_name}.csv"
    elif fmt == "sarif":
        content = to_sarif_report(scan.name, findings)
        media = "application/json"
        filename = f"NyxVAPT_{safe_name}.sarif.json"
    elif fmt == "html":
        content = to_html_report(s_dict, findings)
        media = "text/html"
        filename = f"NyxVAPT_{safe_name}.html"
    elif fmt == "pdf":
        content = to_pdf_report(s_dict, findings)
        media = "application/pdf"
        filename = f"NyxVAPT_{safe_name}.pdf"
    else:
        raise HTTPException(status_code=400, detail="Unsupported format")

    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )



class OpenApiImportRequest(BaseModel):
    spec: dict[str, Any] = Field(default_factory=dict)
    base_url: str = ""


@app.post("/openapi/import")
async def import_openapi(payload: OpenApiImportRequest):
    """Parse OpenAPI/Swagger JSON and return seed URLs for the crawler.

    Limits the number of paths processed to keep the endpoint safe for large specs.
    """
    spec = payload.spec
    if not isinstance(spec, dict):
        raise HTTPException(status_code=400, detail="OpenAPI spec must be a JSON object")
    # Soft size guard: reject extremely large specs
    if len(str(spec)) > 5_000_000:
        raise HTTPException(status_code=413, detail="OpenAPI spec exceeds 5MB limit")

    base = payload.base_url.strip()
    if not base:
        servers = spec.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            base = str(servers[0].get("url") or "").strip()
        elif isinstance(spec.get("host"), str) and spec["host"].strip():
            schemes = spec.get("schemes") or ["https"]
            scheme = "https" if "https" in schemes else str(schemes[0])
            bp = str(spec.get("basePath") or "/").strip()
            base = f"{scheme}://{spec['host'].strip().rstrip('/')}/{bp.lstrip('/')}"
    if base and not base.startswith(("http://", "https://")):
        base = f"https://{base}"
    base_norm = base.rstrip("/") + "/" if base else ""
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        raise HTTPException(status_code=400, detail="OpenAPI spec 'paths' must be an object")
    seeds: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    path_count = 0
    for path, methods in paths.items():
        if path_count >= 1000:
            break
        if not isinstance(path, str) or not isinstance(methods, dict):
            continue
        path_count += 1
        for method in methods:
            if str(method).lower() in ("get", "post", "put", "delete", "patch", "head", "options"):
                url = urljoin(base_norm, path.lstrip("/")) if base_norm else path
                key = (str(method).upper(), url)
                if key not in seen:
                    seen.add(key)
                    seeds.append({"method": key[0], "url": key[1]})
    return {"seeds": seeds[:500], "count": len(seeds)}


# --- Lightweight traffic recording (in-memory for the session) ---
class TrafficRecordRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    method: str = "GET"
    url: str
    status: int | None = None
    size: int | None = None
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: str = ""
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: str = ""


_recorded: list[dict[str, Any]] = []


@app.post("/traffic/record")
async def record_traffic(item: TrafficRecordRequest):
    """Accept a recorded request/response pair (used by external proxy or scripts).

    Enforces basic size limits to keep the in-memory buffer safe for enterprise use.
    """
    body = item.response_body or ""
    if len(body) > 2_000_000:
        raise HTTPException(status_code=413, detail="Response body exceeds 2MB limit")
    if len(item.request_body or "") > 1_000_000:
        raise HTTPException(status_code=413, detail="Request body exceeds 1MB limit")
    entry = item.model_dump()
    entry["id"] = str(uuid.uuid4())
    entry["method"] = (entry.get("method") or "GET").upper()
    entry["created_at"] = utc_now_iso()
    if entry.get("size") is None:
        entry["size"] = len(body.encode("utf-8"))
    _recorded.append(entry)
    if len(_recorded) > 500:
        del _recorded[:-500]
    return {"ok": True, "id": entry["id"], "buffered": len(_recorded)}


@app.get("/traffic")
async def list_traffic():
    return {"items": list(reversed(_recorded[-100:])), "count": len(_recorded)}


@app.post("/traffic/clear")
async def clear_traffic():
    _recorded.clear()
    return {"ok": True}

@app.websocket("/ws/scans/{scan_id}")
async def scan_ws(websocket: WebSocket, scan_id: str):
    await websocket.accept()
    q: asyncio.Queue[dict] = asyncio.Queue()
    subscribers.setdefault(scan_id, set()).add(q)
    try:
        while True:
            ev = await q.get()
            await websocket.send_json(ev)
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        bucket = subscribers.get(scan_id)
        if bucket is not None:
            bucket.discard(q)
            if not bucket:
                subscribers.pop(scan_id, None)


class OllamaTestRequest(BaseModel):
    host: str = "http://localhost:11434"
    model: str = "llama3.2:latest"


class AiChatRequest(BaseModel):
    scan_id: str = ""
    prompt: str = ""
    host: str = "http://localhost:11434"
    model: str = "llama3.2:latest"


@app.post("/ai/chat")
async def ai_chat(payload: AiChatRequest):
    base_url = _validate_http_url(payload.host)
    findings = await store.list_findings(payload.scan_id) if payload.scan_id else []
    context = "\n".join(
        f"- [{f.severity.value}] {f.title} at {f.url}: {f.description[:200]}"
        for f in findings[:15]
    )
    full = f"You are a security consultant. Findings:\n{context}\n\nUser: {payload.prompt}\nRespond concisely."
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                f"{base_url}/api/generate",
                json={"model": payload.model, "prompt": full, "stream": False},
            )
            resp.raise_for_status()
            return {"reply": resp.json().get("response", "No response.")}
    except Exception as exc:
        return {"reply": f"Ollama error: {exc}"}


@app.post("/ollama/test")
async def test_ollama_connection(payload: OllamaTestRequest):
    base_url = _validate_http_url(payload.host)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{base_url}/api/tags")
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        return {
            "ok": False,
            "message": f"Could not reach Ollama at {base_url}: {exc}",
        }

    installed = [m.get("name", "") for m in data.get("models", [])]
    target = payload.model.strip()
    model_found = any(
        m == target or m.split(":")[0] == target
        for m in installed
    )

    if not model_found:
        return {
            "ok": False,
            "message": f"Connected to Ollama, but model '{target}' was not found. Installed: {', '.join(installed) or 'none'}",
        }

    return {
        "ok": True,
        "message": f"Connection successful — Ollama is running at {base_url} with model '{target}'.",
    }


class OllamaSummaryRequest(BaseModel):
    host: str = "http://localhost:11434"
    model: str = "llama3.2:latest"
    enabled: bool = True


@app.post("/scans/{scan_id}/ollama-summary")
async def regenerate_ollama_summary(scan_id: str, payload: OllamaSummaryRequest):
    base_url = _validate_http_url(payload.host)
    scan = await store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = [f.model_dump() for f in await store.list_findings(scan_id)]
    cfg = OllamaConfig(enabled=payload.enabled, host=base_url, model=payload.model)
    summary = await generate_ollama_report(cfg, scan.name, findings)
    await store.save_ollama_summary(scan_id, summary)
    return await store.get_scan(scan_id)
