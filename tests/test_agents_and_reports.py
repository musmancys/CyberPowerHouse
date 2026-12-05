"""Tests for all 6 reviewers against sample targets, reports, and Ask the analyst chat context."""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.config import SAMPLES_DIR, get_settings
from app.guide.assistant import answer_guide_question
from app.llm import LLMError
from app.main import app
from app.models import GuideChatRequest, ScanMode, ScanTarget
from app.orchestrator import execute_scan
from app.reports.badge import generate_grade_badge_svg
from app.reports.pdf import generate_pdf_bytes
from app.reports.sarif import export_sarif
from app.reports.sbom import export_sbom_json
from app.reports.simple import render_markdown_report
from samples.vulnerable_site.server import start_sample_site_in_background


@pytest.mark.asyncio
async def test_code_agents_detect_vulnerable_app_issues():
    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )
    result = await execute_scan(target, cleanup_temp=False, skip_ai_summary=True)

    titles = " | ".join(f.title for f in result.findings)
    expected_markers = [
        "SQL Injection",
        "Command Injection",
        "pickle.loads",
        "eval()",
        "Prompt Injection",
        "OpenAI / LLM API Key",
        "AWS Access Key ID",
        ".env",
        "pyyaml",
        "Dockerfile",
        "Privileged Container",
        "OpenAPI",
        "Plaintext Password",
        "JWT Signature",
    ]
    hits = sum(1 for m in expected_markers if m.lower() in titles.lower())
    assert hits / len(expected_markers) >= 0.90
    assert result.grade in {"D", "F"}
    assert len(result.sbom.get("components", [])) >= 4


@pytest.mark.asyncio
async def test_website_agents_detect_vulnerable_site_issues():
    start_sample_site_in_background(8011)
    await asyncio.sleep(0.6)

    target = ScanTarget(
        mode=ScanMode.WEBSITE,
        target_url="http://127.0.0.1:8011/",
        is_sample=True,
        target_label="vulnerable_site",
    )
    result = await execute_scan(target, cleanup_temp=False, skip_ai_summary=True)

    titles = " | ".join(f.title for f in result.findings)
    expected_markers = [
        "Unencrypted HTTP",
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "Insecure Cookie",
        "Source Map",
        "Mixed Content",
        "HTML Comment",
        "Missing Subresource Integrity",
        "Google / Gemini API Key",
        "Anti-CSRF",
    ]
    hits = sum(1 for m in expected_markers if m.lower() in titles.lower())
    assert hits / len(expected_markers) >= 0.90
    assert len(result.cookies) >= 2
    assert any(c.jwt_issues for c in result.cookies)


@pytest.mark.asyncio
async def test_reports_and_chat_context_handling(monkeypatch):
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
    result = await execute_scan(target, cleanup_temp=False, skip_ai_summary=True)

    assert generate_pdf_bytes(result, variant="simple").startswith(b"%PDF")
    assert generate_pdf_bytes(result, variant="expert").startswith(b"%PDF")
    assert json.loads(export_sarif(result))["version"] == "2.1.0"
    assert json.loads(export_sbom_json(result))["bomFormat"] == "CycloneDX"
    assert "CyberPowerHouse Security Report" in render_markdown_report(result)
    assert "<svg" in generate_grade_badge_svg(result.grade, result.score)

    sqli = next(f for f in result.findings if "SQL Injection" in f.title)
    mock_complete = AsyncMock(return_value="Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (uid,))")
    with patch("app.llm.LLMClient.complete_text", new=mock_complete):
        resp = await answer_guide_question(
            result,
            GuideChatRequest(scan_id=result.scan_id, message="Show fix", finding_id=sqli.id, language="en"),
        )
    assert "parameterized" in resp.reply
    assert sqli.id in resp.referenced_finding_ids
    assert sqli.title in mock_complete.call_args.kwargs["user_prompt"]

    # General security question (no scan) works and passes general system prompt
    with patch("app.llm.LLMClient.complete_text", new=AsyncMock(return_value="Use Code mode for Flask.")):
        gen_resp = await answer_guide_question(
            None,
            GuideChatRequest(scan_id=None, message="Which scan mode for Flask?"),
        )
    assert "Flask" in gen_resp.reply

    # Chat endpoint returns explicit failure notice when AI call fails (no canned text)
    client = TestClient(app)
    with patch("app.llm.LLMClient.complete_text", new=AsyncMock(side_effect=LLMError("Quota exceeded"))):
        err_resp = client.post(
            "/api/guide/chat",
            json={"scan_id": None, "message": "Hello"},
        )
    assert err_resp.status_code == 502
    assert "The AI explanation failed:" in err_resp.json()["detail"]
