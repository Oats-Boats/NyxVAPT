from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScanProfile(str, Enum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    CUSTOM = "custom"


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class FindingStatus(str, Enum):
    OPEN = "Open"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"
    MITIGATED = "Mitigated"


class AuthConfig(BaseModel):
    mode: Literal["none", "cookie", "header", "basic", "bearer"] = "none"
    cookies: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    username: str = ""
    password: str = ""
    token: str = ""


class OllamaConfig(BaseModel):
    enabled: bool = False
    host: str = "http://localhost:11434"
    model: str = "llama3.2:latest"
    timeout_seconds: int = 90


class ScanConfig(BaseModel):
    max_depth: int = 3
    max_urls: int = 250
    concurrency: int = 8
    requests_per_second: float = 5.0
    polite_delay_ms: int = 100
    request_timeout_s: float = 12.0
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NyxVAPT/1.0"
    proxy_url: str | None = None
    enable_js_rendering: bool = False
    enable_port_scan: bool = False
    enable_subdomain_enum: bool = True
    enable_tls_audit: bool = True
    enabled_checks: list[str] = Field(default_factory=list)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    ollama: OllamaConfig = Field(default_factory=OllamaConfig)
    passive_only: bool = False
    asset_criticality: int = 5  # 1-10
    enable_screenshots: bool = True
    enable_oob: bool = False


class ScanCreateRequest(BaseModel):
    name: str
    targets: list[str] = Field(..., min_length=1)
    profile: ScanProfile = ScanProfile.STANDARD
    config: ScanConfig = Field(default_factory=ScanConfig)


class FindingUpdateRequest(BaseModel):
    severity: Severity | None = None
    status: FindingStatus | None = None
    notes: str | None = None


class FindingRecord(BaseModel):
    id: str
    scan_id: str
    fingerprint: str
    title: str
    check_id: str
    owasp_category: str
    cwe_id: str
    severity: Severity
    status: FindingStatus
    url: str
    parameter: str | None = None
    description: str
    remediation: str
    request_raw: str | None = None
    response_raw: str | None = None
    screenshot_path: str | None = None
    notes: str = ""
    created_at: str
    compliance_tags: list[str] = Field(default_factory=list)
    risk_score: int = 0


class ScanRecord(BaseModel):
    id: str
    name: str
    targets: list[str]
    profile: ScanProfile
    config: ScanConfig
    status: str
    phase: str
    created_at: str
    updated_at: str
    completed_at: str | None = None
    resumable: bool = False
    counts: dict[str, int] = Field(default_factory=dict)
    ollama_summary: dict[str, Any] | None = None
    error_message: str | None = None
