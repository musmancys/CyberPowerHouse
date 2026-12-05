"""Tests for SSRF, upload safety, consent gate, startup API key check, chat context, and AI failure notices."""
from __future__ import annotations

import io
import zipfile
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.config import SAMPLES_DIR, get_settings
from app.llm import LLMError
from app.main import app
from app.models import ScanMode, ScanTarget
from app.orchestrator import execute_scan
from app.safety.ssrf import SSRFError, validate_url_ssrf
from app.safety.upload import UploadSafetyError, cleanup_scan_temp_dir, create_scan_temp_dir, extract_zip_safely


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8000/",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
    ],
)
def test_ssrf_blocks_restricted_targets(bad_url: str):
    with pytest.raises(SSRFError):
        validate_url_ssrf(bad_url, allow_local_sample=False)


def test_zip_slip_rejected():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.py", "print('pwn')")
    dest = create_scan_temp_dir()
    try:
        with pytest.raises(UploadSafetyError, match="Zip-slip"):
            extract_zip_safely(buf.getvalue(), dest)
    finally:
        cleanup_scan_temp_dir(dest)


def test_zip_bomb_compression_ratio_rejected():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", "A" * (5 * 1024 * 1024))
    dest = create_scan_temp_dir()
    try:
        with pytest.raises(UploadSafetyError, match="compression ratio|zip-bomb"):
            extract_zip_safely(buf.getvalue(), dest)
    finally:
        cleanup_scan_temp_dir(dest)


def test_startup_key_check_blocks_scans_when_missing(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "")
    monkeypatch.setattr(settings, "llm_api_key", "")
    monkeypatch.setattr(settings, "llm_model", "")

    client = TestClient(app)
    h = client.get("/api/health").json()
    assert h["ai_configured"] is False
    assert "LLM_PROVIDER" in h["ai_config_error"]

    resp = client.post(
        "/api/scan/start",
        data={"mode": "code", "consent": "true", "pasted_code": "print(1)"},
    )
    assert resp.status_code == 503
    assert "Add your API key to the .env file, then restart" in resp.json()["detail"]


def test_oversize_upload_rejected(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-key-1234567890")
    monkeypatch.setattr(settings, "llm_model", "gpt-4o-mini")

    client = TestClient(app)
    big_bytes = b"x" * (11 * 1024 * 1024)
    resp = client.post(
        "/api/scan/start",
        data={"mode": "code", "consent": "true"},
        files={"file": ("big.py", big_bytes, "text/plain")},
    )
    assert resp.status_code == 400
    assert "limit" in resp.json()["detail"].lower()


def test_consent_gate_blocks_unconsented_scan(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-key-1234567890")
    monkeypatch.setattr(settings, "llm_model", "gpt-4o-mini")

    client = TestClient(app)
    resp = client.post(
        "/api/scan/start",
        data={"mode": "code", "consent": "false", "pasted_code": "print(1)"},
    )
    assert resp.status_code == 400
    assert "consent" in resp.json()["detail"].lower()


def test_security_headers_present_on_app():
    client = TestClient(app)
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in resp.headers


@pytest.mark.asyncio
async def test_ai_failure_preserves_findings_and_surfaces_retry_notice(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-key-1234567890")
    monkeypatch.setattr(settings, "llm_model", "gpt-4o-mini")

    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )
    with patch("app.llm.LLMClient.complete_text", new=AsyncMock(side_effect=LLMError("Upstream 401"))):
        result = await execute_scan(target, cleanup_temp=False)

    assert len(result.findings) >= 25
    assert result.ai_summary == ""
    assert result.ai_error is not None
    assert "The AI explanation failed:" in result.ai_error
    assert "Retry" in result.ai_error
