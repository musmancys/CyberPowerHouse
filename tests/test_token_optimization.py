"""Tests for token optimization, 2-call scan cap, secret masking, SQLite cache, retrieval, budget, and JSON retry."""
from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.config import SAMPLES_DIR, get_settings
from app.db import purge_expired_scans
from app.guide.assistant import _build_prompts, answer_guide_question
from app.llm import (
    SECRET_MASK_PATTERNS,
    LLMClient,
    get_llm_client,
    reset_token_budgets,
)
from app.models import GuideChatRequest, ScanMode, ScanTarget
from app.orchestrator import SynthesisOutput, TriageOutput, execute_scan


@pytest.fixture(autouse=True)
def _setup_ai_env(monkeypatch):
    reset_token_budgets()
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-key-1234567890")
    monkeypatch.setattr(settings, "llm_model", "gpt-4o-mini")
    monkeypatch.setattr(settings, "llm_model_fast", "gpt-4o-mini")
    monkeypatch.setattr(settings, "llm_scan_token_budget", 25000)
    monkeypatch.setattr(settings, "llm_session_token_budget", 100000)


@pytest.mark.asyncio
async def test_a_and_b_scan_makes_at_most_2_calls_and_masks_prompts():
    captured_prompts: list[str] = []

    async def fake_complete_text(self, *, system_prompt, user_prompt, **kwargs):
        captured_prompts.append(system_prompt + "\n" + user_prompt)
        if kwargs.get("purpose") == "triage":
            return TriageOutput(false_positive_ids=[]).model_dump_json()
        return SynthesisOutput(
            plain_summary="I found critical SQL injection and leaked keys.",
            business_impact_note="High risk of breach.",
            top_3_actions=["Fix SQLi", "Rotate keys", "Remove .env"],
        ).model_dump_json()

    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )

    with patch.object(LLMClient, "complete_text", new=fake_complete_text):
        result = await execute_scan(target, cleanup_temp=False)

    # (a) At most 2 LLM calls at scan time
    assert 1 <= len(captured_prompts) <= 2
    assert len(result.findings) == 33

    # (b) No full source file and no unmasked secret in any captured prompt
    for p in captured_prompts:
        assert "def verify_user_login" not in p
        for pat in SECRET_MASK_PATTERNS:
            matches = pat.findall(p)
            assert not matches, f"Unmasked secret leaked into prompt: {matches}"


@pytest.mark.asyncio
async def test_c_cache_hit_on_second_identical_explain():
    calls = 0

    class FakeResp:
        status_code = 200
        headers = {}

        def json(self):
            return {
                "choices": [{"message": {"content": "SQLi lets attackers run their own queries."}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 25},
            }

    async def fake_post(self, url, **kwargs):
        nonlocal calls
        calls += 1
        return FakeResp()

    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )
    scan = await execute_scan(target, cleanup_temp=False, skip_ai_summary=True)
    sqli = next(f for f in scan.findings if "SQL Injection" in f.title)

    req = GuideChatRequest(
        scan_id=scan.scan_id,
        finding_id=sqli.id,
        message="Explain like I'm new",
        explain_simple=True,
        language="en",
    )

    from app.db import _get_conn
    conn = _get_conn()
    conn.execute("DELETE FROM llm_cache")
    conn.commit()
    conn.close()

    with patch("httpx.AsyncClient.post", new=fake_post):
        r1 = await answer_guide_question(scan, req)
        r2 = await answer_guide_question(scan, req)

    assert r1.reply == r2.reply
    assert calls == 1  # Second identical explain hit SQLite cache


@pytest.mark.asyncio
async def test_d_chat_context_contains_index_plus_at_most_3_full_findings():
    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )
    scan = await execute_scan(target, cleanup_temp=False, skip_ai_summary=True)

    req = GuideChatRequest(
        scan_id=scan.scan_id,
        message="How do I fix injection, secrets, and dockerfile issues?",
        language="en",
    )
    _sys, user_prompt, matched = _build_prompts(scan, req)
    assert len(matched) <= 3
    assert "Index:" in user_prompt
    assert user_prompt.count("Rule fix:") <= 3


@pytest.mark.asyncio
async def test_e_budget_exhaustion_produces_notice_and_keeps_findings(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_scan_token_budget", 1000)

    # Pre-exhaust scan budget via a large usage report
    class FakeResp:
        status_code = 200
        headers = {}

        def json(self):
            return {
                "choices": [{"message": {"content": '{"false_positive_ids": []}'}}],
                "usage": {"prompt_tokens": 900, "completion_tokens": 200},
            }

    target = ScanTarget(
        mode=ScanMode.CODE,
        code_dir=str(SAMPLES_DIR / "vulnerable_app"),
        is_sample=True,
        target_label="vulnerable_app",
    )
    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=FakeResp())):
        result = await execute_scan(target, cleanup_temp=False)

    assert len(result.findings) == 33
    assert result.ai_error is not None
    assert "The daily or scan AI limit was reached:" in result.ai_error


@pytest.mark.asyncio
async def test_f_invalid_json_retry_sends_only_error_and_last_output():
    prompts_sent: list[str] = []

    async def fake_complete_text(self, *, system_prompt, user_prompt, **kwargs):
        prompts_sent.append(user_prompt)
        if len(prompts_sent) == 1:
            return "{bad json"
        return SynthesisOutput(plain_summary="Recovered cleanly.").model_dump_json()

    llm = get_llm_client()
    with patch.object(LLMClient, "complete_text", new=fake_complete_text):
        out = await llm.complete_json(
            system_prompt="Return JSON.",
            user_prompt="ORIGINAL_LONG_SCAN_PAYLOAD_MARKER",
            schema=SynthesisOutput,
            purpose="synthesis",
        )

    assert len(prompts_sent) == 2
    assert "ORIGINAL_LONG_SCAN_PAYLOAD_MARKER" in prompts_sent[0]
    assert "ORIGINAL_LONG_SCAN_PAYLOAD_MARKER" not in prompts_sent[1]
    assert "Validation error:" in prompts_sent[1]
    assert "{bad json" in prompts_sent[1]
    assert out.plain_summary == "Recovered cleanly."
