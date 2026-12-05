"""Server-Sent Events (SSE) broadcaster with Last-Event-ID replay and capped Scan console log."""
from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict
from typing import Any, AsyncGenerator, Optional

from app.llm import mask_secrets


class SSEManager:
    """Manages per-scan event queues, sequential IDs, Last-Event-ID replay, and console logs."""

    def __init__(self) -> None:
        self._queues: dict[str, list[asyncio.Queue[dict[str, Any]]]] = defaultdict(list)
        self._history: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._seq: dict[str, int] = defaultdict(int)
        self._start_ts: dict[str, float] = {}
        self._console_logs: dict[str, list[dict[str, str]]] = defaultdict(list)

    def _elapsed_label(self, scan_id: str) -> str:
        if scan_id not in self._start_ts:
            self._start_ts[scan_id] = time.monotonic()
        elapsed = time.monotonic() - self._start_ts[scan_id]
        mins = int(elapsed // 60)
        secs = elapsed % 60
        return f"{mins:02d}:{secs:04.1f}"

    def record_console(
        self, scan_id: str, *, reviewer: str, level: str, message: str
    ) -> dict[str, str]:
        entry = {
            "ts": self._elapsed_label(scan_id),
            "reviewer": reviewer[:28],
            "level": level,  # progress | success | warn | high | critical | ai
            "message": mask_secrets(message)[:240],
        }
        logs = self._console_logs[scan_id]
        if len(logs) < 500:
            logs.append(entry)
        return entry

    def get_console_logs(self, scan_id: str) -> list[dict[str, str]]:
        return list(self._console_logs.get(scan_id, []))

    async def emit(self, scan_id: str, event_type: str, data: dict[str, Any]) -> None:
        self._seq[scan_id] += 1
        eid = self._seq[scan_id]
        payload = {
            "id": eid,
            "event": event_type,
            "ts": self._elapsed_label(scan_id),
            "data": data,
        }
        self._history[scan_id].append(payload)
        for q in list(self._queues.get(scan_id, [])):
            await q.put(payload)

    async def emit_console(
        self, scan_id: str, *, reviewer: str, level: str, message: str
    ) -> None:
        entry = self.record_console(scan_id, reviewer=reviewer, level=level, message=message)
        await self.emit(scan_id, "console_line", entry)

    async def subscribe(
        self, scan_id: str, *, last_event_id: Optional[int] = None
    ) -> AsyncGenerator[str, None]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._queues[scan_id].append(q)
        try:
            for item in list(self._history.get(scan_id, [])):
                if last_event_id is not None and item["id"] <= last_event_id:
                    continue
                yield f"id: {item['id']}\nevent: {item['event']}\ndata: {json.dumps(item)}\n\n"
                if item["event"] in {"scan_complete", "scan_error"}:
                    return

            while True:
                try:
                    item = await asyncio.wait_for(q.get(), timeout=20.0)
                    yield f"id: {item['id']}\nevent: {item['event']}\ndata: {json.dumps(item)}\n\n"
                    if item["event"] in {"scan_complete", "scan_error"}:
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            if q in self._queues.get(scan_id, []):
                self._queues[scan_id].remove(q)


_sse_manager = SSEManager()


def get_sse_manager() -> SSEManager:
    return _sse_manager
