from __future__ import annotations
import asyncio
import time


class PoliteRateLimiter:
    """Async token-bucket rate limiter with optional polite per-request pacing."""

    def __init__(self, rate_per_sec: float = 5.0, polite_delay_ms: int = 100):
        self.rate = max(0.2, rate_per_sec)
        self.capacity = max(1.0, self.rate * 2.0)
        self.tokens = self.capacity
        self.polite_delay = max(0.0, polite_delay_ms / 1000.0)
        self._last = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._last = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            if self.tokens < 1.0:
                wait_for = (1.0 - self.tokens) / self.rate
                await asyncio.sleep(wait_for)
                self.tokens = 0.0
            else:
                self.tokens -= 1.0
        if self.polite_delay > 0:
            await asyncio.sleep(self.polite_delay)
