# CyberPowerHouse Session-Scoped API Endpoints

All scan and notification endpoints are scoped to the anonymous `cph_session` (`HttpOnly`, `SameSite=Lax`) cookie so visitors never see another session's scans.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/scans` | List scans for the current session |
| `GET` | `/api/scans/{id}` | Fetch a single session-owned scan report |
| `DELETE` | `/api/scans` | Clear all scans, notifications, and LLM cache for the session |
| `DELETE` | `/api/scans/{id}` | Delete one scan from the session |
| `POST` | `/api/scans/{id}/rescan` | Re-score a scan after marking findings fixed |
| `GET` | `/api/status` | App version, AI provider/model names, `key_configured`, `ai_connected`, budgets, and token usage (never returns the API key) |
| `POST` | `/api/status/test-llm` | Run a 5-token live AI connection check |
| `GET` | `/api/notifications` | List session notifications and unread count |
| `POST` | `/api/notifications/read` | Mark all session notifications as read |
