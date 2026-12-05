"""Per-target cooldown, per-IP daily rate limiting, and chat preview rate limiting."""
from __future__ import annotations

import time
from collections import defaultdict
from datetime import date

from app.config import get_settings


class RateLimitError(Exception):
    """Raised when a scan or chat request exceeds rate limits."""


class InMemoryRateLimiter:
    """Thread/async-safe in-memory rate limiter for target cooldowns, IP daily caps, and chat.

    Note: In Vercel serverless mode, in-memory state is not shared across instances and
    may reset on cold starts, so serverless rate limits are best-effort per instance.
    """

    def __init__(self) -> None:
        self._target_last_scan: dict[str, float] = {}
        self._ip_daily_counts: dict[tuple[str, date], int] = defaultdict(int)
        self._chat_timestamps: dict[str, list[float]] = defaultdict(list)

    def check_and_record(
        self,
        *,
        client_ip: str,
        target_key: str,
        is_sample: bool = False,
    ) -> None:
        settings = get_settings()
        now = time.monotonic()
        today = date.today()

        ip_key = (client_ip or "unknown", today)
        if self._ip_daily_counts[ip_key] >= settings.rate_limit_per_ip_daily:
            raise RateLimitError(
                f"Daily scan limit ({settings.rate_limit_per_ip_daily}) reached for this IP."
            )

        if not is_sample and target_key:
            last = self._target_last_scan.get(target_key)
            if last is not None and (now - last) < settings.scan_cooldown_seconds:
                remaining = int(settings.scan_cooldown_seconds - (now - last)) + 1
                raise RateLimitError(
                    f"Target cooldown active. Please wait {remaining}s before rescanning this target."
                )
            self._target_last_scan[target_key] = now

        self._ip_daily_counts[ip_key] += 1

    def check_chat_rate_limit(self, client_ip: str, max_per_minute: int = 20) -> None:
        """Allow up to max_per_minute chat requests per IP per 60s."""
        now = time.monotonic()
        ip = client_ip or "unknown"
        recent = [t for t in self._chat_timestamps[ip] if now - t < 60.0]
        if len(recent) >= max_per_minute:
            raise RateLimitError("Too many chat messages. Please wait a minute and try again.")
        recent.append(now)
        self._chat_timestamps[ip] = recent

    def reset(self) -> None:
        self._target_last_scan.clear()
        self._ip_daily_counts.clear()
        self._chat_timestamps.clear()


_rate_limiter = InMemoryRateLimiter()


def get_rate_limiter() -> InMemoryRateLimiter:
    return _rate_limiter
