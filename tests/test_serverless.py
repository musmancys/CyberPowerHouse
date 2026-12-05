"""Tests for Vercel serverless mode (VERCEL=1): paths, streaming scan, stateless follow-ups, in-process demo site, upload limits, and IP/cookies."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from starlette.requests import Request

from app.config import BASE_DIR, get_settings
from app.main import app, get_client_ip
from app.models import Confidence, Finding, ScanMode, ScanResult, Severity
from app.safety.ssrf import SSRFError, validate_url_ssrf
from app.safety.upload import cleanup_scan_temp_dir, create_scan_temp_dir


def _enable_serverless(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_API_KEY", "sk-testkey1234567890abcdef")
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    get_settings.cache_clear()
    return get_settings()


def _disable_serverless(monkeypatch):
    monkeypatch.delenv("VERCEL", raising=False)
    get_settings.cache_clear()


def _parse_sse_events(body_text: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    cur_event = "message"
    for line in body_text.splitlines():
        if line.startswith("event: "):
            cur_event = line[7:].strip()
        elif line.startswith("data: "):
            events.append((cur_event, json.loads(line[6:])))
    return events


def test_serverless_config_paths_and_read_only_base_dir(monkeypatch):
    try:
        settings = _enable_serverless(monkeypatch)
        assert settings.serverless is True
        assert settings.max_upload_mb == 4
        assert settings.allow_local_sample_targets is False
        assert not str(settings.db_path).startswith(str(BASE_DIR))
        assert settings.temp_base_dir is not None
        assert not str(settings.temp_base_dir).startswith(str(BASE_DIR))

        # Ensure temp scan dir is created lazily outside BASE_DIR
        tdir = create_scan_temp_dir()
        try:
            assert tdir.exists()
            assert not str(tdir.resolve()).startswith(str(BASE_DIR.resolve()))
        finally:
            cleanup_scan_temp_dir(tdir)
    finally:
        _disable_serverless(monkeypatch)


def test_health_and_entrypoint_in_serverless_mode(monkeypatch):
    try:
        _enable_serverless(monkeypatch)
        import index as vercel_index

        assert vercel_index.app is app
        client = TestClient(app)
        with patch("app.llm.LLMClient.validate_key_live", new=AsyncMock(return_value=(True, ""))):
            resp = client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["serverless"] is True
        assert data["max_upload_mb"] == 4
        assert data["sample_site_url"] == "/demo-site/"
    finally:
        _disable_serverless(monkeypatch)


def test_scan_stream_end_to_end_vulnerable_app(monkeypatch):
    try:
        _enable_serverless(monkeypatch)
        client = TestClient(app)

        async def _fake_complete_json(*args, **kwargs):
            schema = kwargs["schema"]
            return schema()

        with patch("app.llm.LLMClient.complete_json", new=_fake_complete_json):
            resp = client.post(
                "/api/scan/stream",
                data={
                    "mode": "code",
                    "consent": "true",
                    "sample_target": "vulnerable_app",
                },
            )
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("content-type", "")

        events = _parse_sse_events(resp.text)
        event_names = [e[0] for e in events]
        assert "scan_started" in event_names
        assert "agent_update" in event_names
        assert "console_line" in event_names
        assert "scan_complete" in event_names
        assert event_names[-1] == "result"

        final_payload = events[-1][1]["data"]
        result = ScanResult.model_validate(final_payload)
        assert result.mode == ScanMode.CODE
        assert len(result.findings) > 0
        assert "sk-proj-" not in json.dumps(final_payload)
    finally:
        _disable_serverless(monkeypatch)


def test_inprocess_sample_website_scan_and_ssrf_preserved(monkeypatch):
    try:
        _enable_serverless(monkeypatch)
        # SSRF rules must still reject demo-site.local for untrusted user URLs
        try:
            validate_url_ssrf("http://demo-site.local/demo-site/", allow_local_sample=False)
            assert False, "Expected SSRFError when allow_local_sample=False"
        except SSRFError:
            pass

        client = TestClient(app)

        async def _fake_complete_json(*args, **kwargs):
            schema = kwargs["schema"]
            return schema()

        with patch("app.llm.LLMClient.complete_json", new=_fake_complete_json):
            resp = client.post(
                "/api/scan/stream",
                data={
                    "mode": "website",
                    "consent": "true",
                    "sample_target": "vulnerable_site",
                },
            )
        assert resp.status_code == 200
        events = _parse_sse_events(resp.text)
        assert events[-1][0] == "result"
        result = ScanResult.model_validate(events[-1][1]["data"])
        assert result.mode == ScanMode.WEBSITE
        assert len(result.findings) > 0
        assert len(result.cookies) >= 2
    finally:
        _disable_serverless(monkeypatch)


def test_stateless_exports_rescan_and_chat(monkeypatch):
    try:
        _enable_serverless(monkeypatch)
        client = TestClient(app)
        raw_secret = "sk-unmasked-secret-1234567890abcdef"
        sample_result = ScanResult(
            scan_id="cph_stateless_1",
            mode=ScanMode.CODE,
            target_label="stateless-app",
            score=70,
            grade="C",
            findings=[
                Finding(
                    id="f_1",
                    agent="SecretsAndSupplyChain",
                    title="Hardcoded Key",
                    severity=Severity.CRITICAL,
                    cvss=9.1,
                    confidence=Confidence.HIGH,
                    location="app.py:1",
                    evidence=f"API_KEY = '{raw_secret}'",
                    description="Hardcoded key",
                    impact="Account takeover",
                    remediation="Use env vars",
                )
            ],
        )
        payload = sample_result.model_dump(mode="json")

        for path, ctype in [
            ("/api/scan/export/json", "application/json"),
            ("/api/scan/export/markdown", "text/markdown"),
            ("/api/scan/export/sarif", "application/sarif+json"),
            ("/api/scan/export/sbom", "application/vnd.cyclonedx+json"),
            ("/api/scan/export/pdf?variant=expert", "application/pdf"),
            ("/api/scan/badge.svg", "image/svg+xml"),
        ]:
            r = client.post(path, json=payload)
            assert r.status_code == 200, f"{path} failed: {r.text}"
            assert ctype in r.headers.get("content-type", "")
            if ctype != "application/pdf":
                assert raw_secret not in r.text

        # Toggle fix & rescan
        r_fix = client.post("/api/scan/findings/f_1/toggle-fix", json=payload)
        assert r_fix.status_code == 200
        fixed_res = r_fix.json()
        assert fixed_res["previous_score"] == 70
        assert "f_1" in fixed_res["fixed_finding_ids"]

        r_rescan = client.post("/api/scan/rescan", json=payload)
        assert r_rescan.status_code == 200
        assert r_rescan.json()["previous_score"] == 70

        # 1 MB body cap enforcement
        huge_payload = {"scan_id": "x", "mode": "code", "target_label": "A" * 1_100_000}
        r_huge = client.post("/api/scan/export/json", json=huge_payload)
        assert r_huge.status_code == 413

        # Stateless Ask the analyst chat
        with patch("app.llm.LLMClient.complete_text", new=AsyncMock(return_value="Rotate the key immediately.")):
            r_chat = client.post(
                "/api/guide/chat",
                json={
                    "scan_id": "cph_stateless_1",
                    "scan_result": payload,
                    "message": "How do I fix f_1?",
                    "finding_id": "f_1",
                },
            )
        assert r_chat.status_code == 200
        assert "Rotate the key" in r_chat.json()["reply"]
    finally:
        _disable_serverless(monkeypatch)


def test_serverless_upload_limit_4mb(monkeypatch):
    try:
        _enable_serverless(monkeypatch)
        client = TestClient(app)
        oversized = b"a" * (4 * 1024 * 1024 + 1024)
        resp = client.post(
            "/api/scan/stream",
            data={"mode": "code", "consent": "true"},
            files={"file": ("big.py", oversized, "text/x-python")},
        )
        assert resp.status_code == 400
        assert "4 MB" in resp.json()["detail"]
    finally:
        _disable_serverless(monkeypatch)


def test_serverless_client_ip_and_secure_cookie(monkeypatch):
    try:
        _enable_serverless(monkeypatch)
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/api/health",
            "headers": [(b"x-forwarded-for", b"203.0.113.5, 10.0.0.1")],
            "client": ("10.0.0.1", 12345),
        }
        req = Request(scope)
        assert get_client_ip(req) == "203.0.113.5"

        client = TestClient(app, base_url="http://internal-proxy")
        r = client.get("/api/scans", headers={"X-Forwarded-Proto": "https"})
        sc = r.headers.get("set-cookie", "")
        assert "cph_session=" in sc
        assert "Secure" in sc
        assert "HttpOnly" in sc
        assert "SameSite=lax" in sc
    finally:
        _disable_serverless(monkeypatch)
