from __future__ import annotations
import asyncio
import logging
from pathlib import Path
from typing import Callable
from urllib.parse import urldefrag, urlsplit
import httpx
from checks.base import CheckContext
from checks.registry import select_checks
from core.auth import build_auth_headers_and_cookies
from core.crawler import capture_screenshot, extract_forms, extract_links_and_js, render_js_html, url_hash
from core.models import FindingRecord, ScanConfig, ScanRecord
from core.rate_limiter import PoliteRateLimiter
from db.store import ScanStore
from core.compliance import compliance_tags_for, compute_risk_score
from integrations.ollama_client import generate_ollama_report

logger = logging.getLogger(__name__)

_NON_HTML_EXTS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip",
    ".gz", ".tar", ".json", ".xml", ".map", ".mp4", ".mp3",
)


def _normalize_seed(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"https://{raw}"
    clean, _ = urldefrag(raw)
    return clean


def _is_html_response(url: str, headers: dict[str, str]) -> bool:
    ct = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ct = v.lower()
            break
    if ct:
        return ("html" in ct) or ("xhtml" in ct)
    path = urlsplit(url).path.lower()
    return not any(path.endswith(ext) for ext in _NON_HTML_EXTS)


def _build_screenshot_filename(scan_name: str, scan_id: str, u_hash: str) -> str:
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in scan_name)[:48] or "scan"
    return f"NyxVAPT_{safe_name}_{scan_id[:8]}_{u_hash[:8]}.png"


class ScanEngine:
    def __init__(self, store: ScanStore, evidence_dir: Path, screenshots_dir: Path | None = None):
        self.store = store
        self.evidence_dir = evidence_dir
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.screenshots_dir = screenshots_dir
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._pause_flags: dict[str, asyncio.Event] = {}
        self._stop_flags: dict[str, bool] = {}
        self._event_cb: Callable[[str, dict], None] | None = None

    def _resolve_screenshots_dir(self) -> Path:
        preferred = self.screenshots_dir or (Path.home() / "Downloads")
        try:
            preferred.mkdir(parents=True, exist_ok=True)
            return preferred
        except Exception:
            self.evidence_dir.mkdir(parents=True, exist_ok=True)
            return self.evidence_dir

    def set_event_callback(self, cb: Callable[[str, dict], None]) -> None:
        self._event_cb = cb

    def _emit(self, scan_id: str, payload: dict) -> None:
        if self._event_cb:
            self._event_cb(scan_id, payload)

    async def start_or_resume(self, scan_id: str) -> ScanRecord | None:
        rec = await self.store.get_scan(scan_id)
        if not rec:
            return None
        if scan_id in self._tasks and not self._tasks[scan_id].done():
            pause_ev = self._pause_flags.get(scan_id)
            if pause_ev and not pause_ev.is_set():
                pause_ev.set()
                await self.store.set_scan_status(scan_id, "running", "crawling_and_checking")
                self._emit(scan_id, {"type": "status", "status": "running"})
            return await self.store.get_scan(scan_id)

        self._stop_flags[scan_id] = False
        pause_ev = asyncio.Event()
        pause_ev.set()
        self._pause_flags[scan_id] = pause_ev

        batch = await self.store.pop_pending_batch(scan_id, 1)
        if not batch:
            seeds = []
            for t in rec.targets:
                u = _normalize_seed(t)
                seeds.append((u, url_hash(u), "GET", 0, None))
            await self.store.enqueue_urls(scan_id, seeds)
        else:
            await self.store.mark_frontier_done(scan_id, batch[0]["url_hash"], batch[0]["method"], "pending", None, None)

        await self.store.set_scan_status(scan_id, "running", "crawling_and_checking")
        task = asyncio.create_task(self._run_loop(scan_id, rec.config))
        self._tasks[scan_id] = task
        return await self.store.get_scan(scan_id)

    async def pause(self, scan_id: str) -> None:
        ev = self._pause_flags.get(scan_id)
        if ev:
            ev.clear()
        await self.store.set_scan_status(scan_id, "paused", "paused_by_user")
        self._emit(scan_id, {"type": "status", "status": "paused"})

    async def stop(self, scan_id: str) -> None:
        self._stop_flags[scan_id] = True
        ev = self._pause_flags.get(scan_id)
        if ev:
            ev.set()
        await self.store.set_scan_status(scan_id, "stopped", "stopped_by_user")
        self._emit(scan_id, {"type": "status", "status": "stopped"})

    async def _run_loop(self, scan_id: str, cfg: ScanConfig) -> None:
        scan_rec = await self.store.get_scan(scan_id)
        if not scan_rec:
            return

        allowed_hosts = {urlsplit(_normalize_seed(t)).netloc.lower() for t in scan_rec.targets}
        checks = select_checks(scan_rec.profile.value, cfg.enabled_checks)
        limiter = PoliteRateLimiter(cfg.requests_per_second, cfg.polite_delay_ms)
        auth_headers, auth_cookies = build_auth_headers_and_cookies(cfg.auth)
        headers = {"User-Agent": cfg.user_agent, **auth_headers}

        client_kwargs: dict = {
            "headers": headers,
            "cookies": auth_cookies,
            "timeout": cfg.request_timeout_s,
            "follow_redirects": True,
            "verify": False,
        }
        if cfg.proxy_url:
            client_kwargs["proxy"] = cfg.proxy_url

        visited_total = scan_rec.counts.get("visited", 0)

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                while not self._stop_flags.get(scan_id, False):
                    pause_ev = self._pause_flags.get(scan_id)
                    if pause_ev:
                        await pause_ev.wait()
                    if self._stop_flags.get(scan_id, False):
                        break
                    if visited_total >= cfg.max_urls:
                        break

                    batch = await self.store.pop_pending_batch(scan_id, cfg.concurrency)
                    if not batch:
                        break

                    for idx, item in enumerate(batch):
                        if self._stop_flags.get(scan_id, False) or visited_total >= cfg.max_urls:
                            for rem in batch[idx:]:
                                await self.store.mark_frontier_done(scan_id, rem["url_hash"], rem["method"], "pending", None, None)
                            break
                        if pause_ev and not pause_ev.is_set():
                            await self.store.mark_frontier_done(scan_id, item["url_hash"], item["method"], "pending", None, None)
                            await pause_ev.wait()
                            if self._stop_flags.get(scan_id, False):
                                for rem in batch[idx + 1:]:
                                    await self.store.mark_frontier_done(scan_id, rem["url_hash"], rem["method"], "pending", None, None)
                                break

                        await limiter.acquire()
                        url = item["url"]
                        u_hash = item["url_hash"]
                        depth = item["depth"]

                        resp_status: int | None = None
                        resp_headers: dict[str, str] = {}
                        resp_body = ""
                        final_state = "visited"

                        try:
                            resp = await client.get(url)
                            resp_status = resp.status_code
                            resp_headers = dict(resp.headers)
                            resp_body = resp.text[:250_000]
                        except httpx.RequestError:
                            final_state = "failed"

                        if cfg.enable_js_rendering and final_state == "visited":
                            rendered = await render_js_html(url, int(cfg.request_timeout_s * 1000), cfg.user_agent)
                            if rendered:
                                resp_body = rendered[:250_000]

                        new_links: list[str] = []
                        if final_state == "visited" and depth < cfg.max_depth and resp_body:
                            extracted = extract_links_and_js(url, resp_body, allowed_hosts)
                            entries = []
                            for link in extracted:
                                lh = url_hash(link)
                                entries.append((link, lh, "GET", depth + 1, url))
                                new_links.append(link)
                            await self.store.enqueue_urls(scan_id, entries)

                        discovered_forms = extract_forms(url, resp_body) if (final_state == "visited" and resp_body) else []

                        ctx = CheckContext(
                            scan_id=scan_id,
                            url=url,
                            method=item["method"],
                            client=client,
                            response_status=resp_status,
                            response_headers=resp_headers,
                            response_body=resp_body,
                            discovered_links=new_links,
                            extra={
                                "forms": discovered_forms,
                                "enable_tls_audit": cfg.enable_tls_audit,
                            },
                        )

                        url_findings: list[FindingRecord] = []
                        for chk in checks:
                            if self._stop_flags.get(scan_id, False):
                                break
                            if cfg.passive_only and getattr(chk, "is_active", False):
                                continue
                            if await self.store.is_check_completed(scan_id, u_hash, chk.check_id):
                                continue
                            try:
                                self._emit(scan_id, {"type": "check", "check_id": chk.check_id, "url": url})
                                found = await chk.run(ctx)
                                for f in found:
                                    f.compliance_tags = compliance_tags_for(f.owasp_category, f.cwe_id)
                                    f.risk_score = compute_risk_score(
                                        f.severity.value, cfg.asset_criticality, bool(f.parameter)
                                    )
                                    url_findings.append(f)
                                await self.store.mark_check_completed(scan_id, u_hash, chk.check_id)
                            except Exception as exc:
                                logger.warning(
                                    "Check %s failed on %s: %s",
                                    chk.check_id,
                                    url,
                                    exc,
                                    exc_info=False,
                                )

                        screenshot_saved: str | None = None
                        if (
                            cfg.enable_screenshots
                            and final_state == "visited"
                            and not self._stop_flags.get(scan_id, False)
                            and _is_html_response(url, resp_headers)
                            and (depth == 0 or len(url_findings) > 0)
                        ):
                            dest = self._resolve_screenshots_dir() / _build_screenshot_filename(
                                scan_rec.name, scan_id, u_hash
                            )
                            captured = await capture_screenshot(
                                url=url,
                                dest_path=dest,
                                timeout_ms=int(cfg.request_timeout_s * 1000),
                                user_agent=cfg.user_agent,
                                extra_headers=auth_headers,
                                cookies=auth_cookies,
                                proxy_url=cfg.proxy_url,
                            )
                            if captured is not None:
                                screenshot_saved = str(captured)
                                self._emit(
                                    scan_id,
                                    {"type": "timeline", "event": "screenshot", "url": url, "status": "saved"},
                                )

                        for f in url_findings:
                            if screenshot_saved and not f.screenshot_path:
                                f.screenshot_path = screenshot_saved
                            inserted = await self.store.add_finding(f)
                            if inserted:
                                self._emit(scan_id, {"type": "finding", "finding": f.model_dump()})

                        await self.store.mark_frontier_done(
                            scan_id, u_hash, item["method"], final_state, resp_status, resp_headers.get("content-type")
                        )
                        visited_total += 1
                        self._emit(scan_id, {"type": "timeline", "event": "visited", "url": url, "status": resp_status})
                        self._emit(scan_id, {"type": "progress", "url": url, "visited": visited_total})

            if self._stop_flags.get(scan_id, False):
                await self.store.set_scan_status(scan_id, "stopped", "stopped")
                return

            # Keep status valid ("running") while generating the post-scan analysis/report
            await self.store.set_scan_status(scan_id, "running", "analyzing")
            findings = await self.store.list_findings(scan_id)
            if cfg.ollama.enabled:
                summary = await generate_ollama_report(cfg.ollama, scan_rec.name, [f.model_dump() for f in findings])
                await self.store.save_ollama_summary(scan_id, summary)

            await self.store.set_scan_status(scan_id, "completed", "completed")
            self._emit(scan_id, {"type": "status", "status": "completed"})
        except asyncio.CancelledError:
            await self.store.set_scan_status(scan_id, "paused", "cancelled")
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            logger.exception("Scan %s failed: %s", scan_id, err)
            await self.store.set_scan_status(scan_id, "failed", "error", error_message=err)
            self._emit(scan_id, {"type": "status", "status": "failed", "error": err})
        finally:
            self._tasks.pop(scan_id, None)
            self._pause_flags.pop(scan_id, None)
            self._stop_flags.pop(scan_id, None)
