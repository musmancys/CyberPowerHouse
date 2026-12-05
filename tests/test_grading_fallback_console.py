"""Tests for diminishing-returns grading, fallback models, and Scan console SSE events."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.config import SAMPLES_DIR, get_settings
from app.llm import SECRET_MASK_PATTERNS, LLMError, LLMNonRetryableError, get_llm_client, reset_token_budgets
from app.models import Finding, ScanMode, ScanTarget, Severity
from app.orchestrator import execute_scan
from app.sse import get_sse_manager
from app.synthesis.scoring import build_grade_breakdown, compute_score_and_grade


def _make_finding(title: str, sev: Severity, fid: str = "F1") -> Finding:
    return Finding(
        id=fid,
        agent="CodeInspector",
        title=title,
        severity=sev,
        location="app.py:1",
        description="desc",
        impact="impact",
        remediation="fix",
    )


def test_grading_four_targets_and_monotonicity():
    # 1. Clean project -> 95-100 (A)
    s_clean, g_clean, _ = compute_score_and_grade([])
    assert 95 <= s_clean <= 100 and g_clean == "A"

    # 2. One Critical alone -> 70-80 (C)
    s_crit, g_crit, _ = compute_score_and_grade([_make_finding("SQL Injection", Severity.CRITICAL)])
    assert 70 <= s_crit <= 80 and g_crit == "C"

    # 3. Three Medium issues -> 80-90 (B)
    meds = [
        _make_finding("Missing HSTS", Severity.MEDIUM, "M1"),
        _make_finding("Weak CSP", Severity.MEDIUM, "M2"),
        _make_finding("Missing SRI", Severity.MEDIUM, "M3"),
    ]
    s_med, g_med, _ = compute_score_and_grade(meds)
    assert 80 <= s_med <= 90 and g_med == "B"

    # Monotonicity: fixing a finding never lowers the score
    meds[0].fixed = True
    s_med_after, _, _ = compute_score_and_grade(meds)
    assert s_med_after >= s_med

    bd = build_grade_breakdown({"Critical": 2, "High": 5, "Medium": 0, "Low": 0}, 40)
    assert "2 Critical, 5 High lowered the score by 60 points." == bd


@pytest.mark.asyncio
async def test_sample_project_score_5_to_25_and_survives_llm_failure(monkeypatch):
    reset_token_budgets()
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-1234567890")
    monkeypatch.setattr(settings, "llm_model", "gpt-4o-mini")

    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )
    with patch("app.llm.LLMClient.complete_text", new=AsyncMock(side_effect=LLMError("Down"))):
        res = await execute_scan(target, cleanup_temp=False)

    assert 5 <= res.score <= 25 and res.grade == "F"
    assert res.ai_error is not None
    assert "lowered the score by" in res.grade_breakdown
    assert len(res.findings) == 33

    # Fixing one Critical increases the score visibly
    crit = next(f for f in res.findings if f.severity == Severity.CRITICAL)
    crit.fixed = True
    new_score, _, _ = compute_score_and_grade(res.findings)
    assert new_score > res.score


@pytest.mark.asyncio
async def test_fallback_on_503_and_no_fallback_on_401(monkeypatch):
    reset_token_budgets()
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-1234567890")
    monkeypatch.setattr(settings, "llm_model", "main-model")
    monkeypatch.setattr(settings, "llm_fallback_model", "fallback-model")
    monkeypatch.setattr(settings, "llm_fallback_provider", "")

    models_called: list[str] = []

    async def fake_post_503(self, url, **kwargs):
        model = kwargs["json"]["model"]
        models_called.append(model)
        req = httpx.Request("POST", url)
        if model == "main-model":
            return httpx.Response(503, request=req, text="Busy")
        return httpx.Response(
            200,
            request=req,
            json={"choices": [{"message": {"content": "ok from fallback"}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}},
        )

    with patch("httpx.AsyncClient.post", new=fake_post_503):
        out = await get_llm_client().complete_text(
            system_prompt="hi", user_prompt="ping", scan_id="s_fb"
        )
    assert out == "ok from fallback"
    assert "fallback-model" in models_called

    # 401: must NOT fall back
    models_called.clear()

    async def fake_post_401(self, url, **kwargs):
        models_called.append(kwargs["json"]["model"])
        req = httpx.Request("POST", url)
        return httpx.Response(401, request=req, text="Invalid API key")

    with patch("httpx.AsyncClient.post", new=fake_post_401):
        with pytest.raises(LLMNonRetryableError, match="401"):
            await get_llm_client().complete_text(system_prompt="hi", user_prompt="ping")
    assert models_called == ["main-model"]


@pytest.mark.asyncio
async def test_scan_console_sse_events_and_xss_safety():
    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )
    res = await execute_scan(target, cleanup_temp=False, skip_ai_summary=True)
    logs = res.console_logs
    assert len(logs) >= 10
    messages = "\n".join(l["message"] for l in logs)
    assert "Scan started:" in messages
    assert "Scan finished:" in messages
    assert "[Critical]" in messages

    # Ensure no unmasked secrets in console logs
    for pat in SECRET_MASK_PATTERNS:
        assert not pat.findall(messages)

    # Ensure frontend renders console lines via textContent, not innerHTML
    app_js = Path("static/js/app.js").read_text(encoding="utf-8")
    assert "appendConsoleLineTo" in app_js
    assert "msgSpan.textContent" in app_js
