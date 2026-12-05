"""Smoke tests for all routes, new API endpoints, session isolation, secret non-disclosure, and clear-history."""
from __future__ import annotations

from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.config import SAMPLES_DIR, get_settings
from app.db import save_scan_result
from app.main import app
from app.models import ScanMode, ScanResult


def test_frontend_routes_and_assets_return_200():
    client = TestClient(app)
    for route in [
        "/",
        "/security",
        "/static/css/styles.css",
        "/static/js/app.js",
        "/static/js/renderers.js",
        "/static/js/utils.js",
        "/static/assets/favicon.svg",
    ]:
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"


def test_status_never_contains_api_key_and_test_llm_works(monkeypatch):
    settings = get_settings()
    secret_key = "sk-super-secret-do-not-leak-99999"
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", secret_key)
    monkeypatch.setattr(settings, "llm_model", "gpt-4o-mini")

    client = TestClient(app)
    with patch("app.llm.LLMClient.validate_key_live", new=AsyncMock(return_value=(True, ""))):
        st = client.get("/api/status")
        assert st.status_code == 200
        assert secret_key not in st.text
        data = st.json()
        assert data["key_configured"] is True
        assert data["ai_connected"] is True

        tst = client.post("/api/status/test-llm")
        assert tst.status_code == 200
        assert tst.json()["ok"] is True
        assert secret_key not in tst.text


def test_session_scoping_and_clear_history():
    client_a = TestClient(app)
    client_b = TestClient(app)

    # Establish distinct anonymous session cookies
    client_a.get("/api/scans")
    client_b.get("/api/scans")
    sid_a = client_a.cookies.get("cph_session")
    sid_b = client_b.cookies.get("cph_session")
    assert sid_a and sid_b and sid_a != sid_b

    # Save a scan owned by session A
    scan = ScanResult(
        scan_id="cph_sess_test_1",
        mode=ScanMode.CODE,
        target_label="session_a_project",
        score=85,
        grade="B",
    )
    save_scan_result(scan, session_id=sid_a)

    # Session A can list & read it
    list_a = client_a.get("/api/scans").json()["scans"]
    assert any(s["scan_id"] == "cph_sess_test_1" for s in list_a)
    assert client_a.get("/api/scans/cph_sess_test_1").status_code == 200

    # Session B CANNOT list or read Session A's scan
    list_b = client_b.get("/api/scans").json()["scans"]
    assert not any(s["scan_id"] == "cph_sess_test_1" for s in list_b)
    assert client_b.get("/api/scans/cph_sess_test_1").status_code == 404

    # Notifications endpoints work
    assert client_a.get("/api/notifications").status_code == 200
    assert client_a.post("/api/notifications/read").status_code == 200

    # Clear history really deletes Session A's scan
    del_resp = client_a.delete("/api/scans")
    assert del_resp.status_code == 200
    assert client_a.get("/api/scans/cph_sess_test_1").status_code == 404


def test_session_cookie_secure_flag_over_https():
    # Plain HTTP: no Secure flag (so localhost works)
    http_client = TestClient(app, base_url="http://localhost")
    r_http = http_client.get("/api/scans")
    sc_http = r_http.headers.get("set-cookie", "")
    assert "cph_session=" in sc_http
    assert "HttpOnly" in sc_http
    assert "SameSite=lax" in sc_http
    assert "Secure" not in sc_http

    # Direct HTTPS: Secure flag present
    https_client = TestClient(app, base_url="https://cyberpowerhouse.example")
    r_https = https_client.get("/api/scans")
    sc_https = r_https.headers.get("set-cookie", "")
    assert "cph_session=" in sc_https
    assert "Secure" in sc_https

    # Reverse-proxied HTTPS (X-Forwarded-Proto: https): Secure flag present
    proxied_client = TestClient(app, base_url="http://internal-backend")
    r_proxied = proxied_client.get("/api/scans", headers={"X-Forwarded-Proto": "https"})
    sc_proxied = r_proxied.headers.get("set-cookie", "")
    assert "cph_session=" in sc_proxied
    assert "Secure" in sc_proxied
