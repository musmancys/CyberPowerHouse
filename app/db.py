"""Short-lived SQLite storage for session-scoped scan metadata, notifications, and LLM cache."""
from __future__ import annotations

import hashlib
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from app.config import get_settings
from app.models import ScanResult


def _get_conn() -> sqlite3.Connection:
    settings = get_settings()
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.db_path, check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            target_label TEXT NOT NULL,
            score INTEGER NOT NULL,
            grade TEXT NOT NULL,
            result_json TEXT NOT NULL
        )
        """
    )
    # Migrate existing table if session_id column was absent
    cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
    if "session_id" not in cols:
        conn.execute("ALTER TABLE scans ADD COLUMN session_id TEXT NOT NULL DEFAULT ''")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS llm_cache (
            cache_key TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            model TEXT NOT NULL,
            response_text TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS notifications (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            kind TEXT NOT NULL,
            message TEXT NOT NULL,
            scan_id TEXT NOT NULL DEFAULT '',
            read INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.commit()
    return conn


def purge_expired_scans() -> None:
    """Delete expired scan records, notifications, and LLM cache entries."""
    settings = get_settings()
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=settings.scan_history_ttl_hours)
    ).isoformat()
    conn = _get_conn()
    try:
        conn.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,))
        conn.execute("DELETE FROM llm_cache WHERE created_at < ?", (cutoff,))
        conn.execute("DELETE FROM notifications WHERE created_at < ?", (cutoff,))
        conn.commit()
    finally:
        conn.close()


def make_llm_cache_key(
    *,
    rule_id: str,
    evidence: str,
    language: str,
    purpose: str,
    model: str,
) -> str:
    normalized = " ".join((evidence or "").lower().split())[:200]
    raw = f"{rule_id}|{normalized}|{language}|{purpose}|{model}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def get_cached_llm(cache_key: str) -> Optional[str]:
    purge_expired_scans()
    conn = _get_conn()
    try:
        row = conn.execute(
            "SELECT response_text FROM llm_cache WHERE cache_key = ?", (cache_key,)
        ).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def set_cached_llm(cache_key: str, response_text: str, model: str) -> None:
    if not response_text:
        return
    conn = _get_conn()
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO llm_cache (cache_key, created_at, model, response_text)
            VALUES (?, ?, ?, ?)
            """,
            (cache_key, datetime.now(timezone.utc).isoformat(), model, response_text),
        )
        conn.commit()
    finally:
        conn.close()


def save_scan_result(result: ScanResult, session_id: str = "") -> None:
    """Persist a sanitized ScanResult scoped to session_id."""
    purge_expired_scans()
    conn = _get_conn()
    try:
        existing = conn.execute(
            "SELECT session_id FROM scans WHERE scan_id = ?", (result.scan_id,)
        ).fetchone()
        effective_sid = session_id or (existing[0] if existing else "")
        conn.execute(
            """
            INSERT OR REPLACE INTO scans (scan_id, session_id, created_at, target_label, score, grade, result_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.scan_id,
                effective_sid,
                result.created_at,
                result.target_label,
                result.score,
                result.grade,
                result.model_dump_json(),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_scan_result(scan_id: str, session_id: Optional[str] = None) -> Optional[ScanResult]:
    """Retrieve a ScanResult; if session_id is given, enforce session ownership."""
    purge_expired_scans()
    conn = _get_conn()
    try:
        if session_id is not None:
            row = conn.execute(
                "SELECT result_json FROM scans WHERE scan_id = ? AND session_id = ?",
                (scan_id, session_id),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        if not row:
            return None
        return ScanResult.model_validate_json(row[0])
    finally:
        conn.close()


def list_recent_scans(limit: int = 20, session_id: Optional[str] = None) -> list[dict[str, object]]:
    """Return lightweight session scan summaries (no source code or secrets)."""
    purge_expired_scans()
    conn = _get_conn()
    try:
        if session_id is not None:
            rows = conn.execute(
                "SELECT scan_id, created_at, target_label, score, grade, result_json "
                "FROM scans WHERE session_id = ? ORDER BY created_at DESC LIMIT ?",
                (session_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT scan_id, created_at, target_label, score, grade, result_json "
                "FROM scans ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            parsed = ScanResult.model_validate_json(r[5])
            out.append(
                {
                    "scan_id": r[0],
                    "created_at": r[1],
                    "target_label": r[2],
                    "score": r[3],
                    "grade": r[4],
                    "mode": parsed.mode.value,
                    "verified_owner": parsed.verified_owner,
                    "findings_count": len(parsed.findings),
                    "tokens_used": parsed.tokens_used,
                }
            )
        return out
    finally:
        conn.close()


def delete_single_scan(scan_id: str, session_id: str) -> bool:
    conn = _get_conn()
    try:
        cur = conn.execute(
            "DELETE FROM scans WHERE scan_id = ? AND session_id = ?",
            (scan_id, session_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_session_scans(session_id: str) -> int:
    """Wipe all scans & notifications for this session and clear LLM cache."""
    conn = _get_conn()
    try:
        cur = conn.execute("DELETE FROM scans WHERE session_id = ?", (session_id,))
        conn.execute("DELETE FROM notifications WHERE session_id = ?", (session_id,))
        conn.execute("DELETE FROM llm_cache")
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def add_notification(session_id: str, kind: str, message: str, scan_id: str = "") -> None:
    if not session_id:
        return
    conn = _get_conn()
    try:
        conn.execute(
            """
            INSERT INTO notifications (id, session_id, created_at, kind, message, scan_id, read)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (
                f"ntf_{uuid.uuid4().hex[:10]}",
                session_id,
                datetime.now(timezone.utc).isoformat(),
                kind,
                message[:240],
                scan_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_notifications(session_id: str) -> dict[str, object]:
    purge_expired_scans()
    conn = _get_conn()
    try:
        rows = conn.execute(
            "SELECT id, created_at, kind, message, scan_id, read FROM notifications "
            "WHERE session_id = ? ORDER BY created_at DESC LIMIT 30",
            (session_id,),
        ).fetchall()
        items = [
            {
                "id": r[0],
                "created_at": r[1],
                "kind": r[2],
                "message": r[3],
                "scan_id": r[4],
                "read": bool(r[5]),
            }
            for r in rows
        ]
        unread = sum(1 for i in items if not i["read"])
        return {"items": items, "unread_count": unread}
    finally:
        conn.close()


def mark_notifications_read(session_id: str) -> None:
    conn = _get_conn()
    try:
        conn.execute("UPDATE notifications SET read = 1 WHERE session_id = ?", (session_id,))
        conn.commit()
    finally:
        conn.close()
