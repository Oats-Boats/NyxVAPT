from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
import httpx
from core.models import FindingRecord


@dataclass
class CheckContext:
    scan_id: str
    url: str
    method: str
    client: httpx.AsyncClient
    response_status: int | None
    response_headers: dict[str, str]
    response_body: str
    discovered_links: list[str]
    extra: dict[str, Any]


class BaseCheck(ABC):
    check_id: str
    name: str
    owasp_category: str
    cwe_id: str
    default_profiles: tuple[str, ...] = ("quick", "standard", "deep", "custom")
    is_active: bool = False

    @abstractmethod
    async def run(self, ctx: CheckContext) -> list[FindingRecord]:
        """Execute passive or active check and return normalized FindingRecord instances."""
