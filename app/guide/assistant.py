"""Ask the analyst: token-disciplined conversational security fixer with retrieval, caching, and SSE streaming."""
from __future__ import annotations

import json
import re
from typing import AsyncGenerator, Optional

from app.config import get_settings
from app.db import get_cached_llm, make_llm_cache_key, save_scan_result, set_cached_llm
from app.llm import (
    LLMBudgetError,
    LLMError,
    get_llm_client,
    get_scan_tokens,
    log_token_usage,
    mask_secrets,
    wrap_untrusted,
)
from app.models import Finding, GuideChatRequest, GuideChatResponse, ScanResult
from app.synthesis.dedupe import build_compact_index


def retrieve_matching_findings(
    scan: Optional[ScanResult], req: GuideChatRequest, *, limit: int = 3
) -> list[Finding]:
    """Retrieve at most `limit` findings matching the attached finding_id or query keywords."""
    if not scan or not scan.findings:
        return []

    selected: list[Finding] = []
    seen_ids: set[str] = set()

    if req.finding_id:
        for f in scan.findings:
            if f.id == req.finding_id:
                selected.append(f)
                seen_ids.add(f.id)
                break

    tokens = [w for w in re.findall(r"[a-z0-9_.-]+", req.message.lower()) if len(w) >= 3]
    scored: list[tuple[int, Finding]] = []
    for f in scan.findings:
        if f.id in seen_ids:
            continue
        haystack = f"{f.id} {f.title} {f.location} {f.cwe} {f.category}".lower()
        hits = sum(1 for t in tokens if t in haystack)
        if hits > 0:
            scored.append((hits, f))

    scored.sort(key=lambda x: x[0], reverse=True)
    for _, f in scored:
        if len(selected) >= limit:
            break
        selected.append(f)
        seen_ids.add(f.id)

    return selected[:limit]


def _format_full_finding(f: Finding) -> str:
    """Format a single finding with a strict 400-char cap on masked evidence/snippet."""
    ev = mask_secrets(f.evidence)[:400]
    return (
        f"[{f.id}] {f.severity.value} | {f.title} | {f.location} | CWE:{f.cwe or 'N/A'}\n"
        f"Evidence: {ev}\n"
        f"Rule fix: {f.remediation[:240]}"
    )


async def _prepare_history(req: GuideChatRequest, scan_id: Optional[str]) -> list[dict[str, str]]:
    """Keep last 4 turns verbatim; if > 6 turns, summarize older ones in <= 120 tokens."""
    hist = [{"role": t.role, "content": mask_secrets(t.content)[:600]} for t in req.history]
    if not scan_id:
        return hist[-2:]  # landing preview: max 2 turns
    if len(hist) <= 6:
        return hist[-4:]

    older = hist[:-4]
    recent = hist[-4:]
    older_text = "\n".join(f"{t['role']}: {t['content'][:160]}" for t in older)[:1200]
    try:
        summary = await get_llm_client().complete_text(
            system_prompt="Summarize prior security chat turns in <=80 words.",
            user_prompt=older_text,
            purpose="summary",
            scan_id=scan_id,
            use_fast=True,
            max_tokens=120,
            timeout=8.0,
        )
        return [{"role": "user", "content": f"Prior summary: {summary[:400]}"}] + recent
    except Exception:
        # Heuristic truncation fallback (no fake AI text)
        return [{"role": "user", "content": f"Prior context: {older_text[:280]}"}] + recent


def _build_prompts(scan: Optional[ScanResult], req: GuideChatRequest) -> tuple[str, str, list[Finding]]:
    lang_note = "Reply in Urdu." if req.language == "ur" else "Reply in plain English."
    simple_note = "Explain simply with zero jargon." if req.explain_simple else "Give concise fixes."

    if not scan:
        # Keep system prompt well under 250 tokens
        system_prompt = (
            "You are CyberPowerHouse's Lead security analyst. "
            "Answer general app-security questions and help pick a scan mode (Code, Website, or Both). "
            f"{lang_note} {simple_note}"
        )
        return system_prompt, req.message[:1000], []

    matched = retrieve_matching_findings(scan, req, limit=3)

    system_prompt = (
        "You are CyberPowerHouse's Lead security analyst. "
        "Stay strictly scoped to the current scan data plus general security knowledge. "
        f"{lang_note} {simple_note}"
    )

    # On-demand single-finding explanation needs only that finding, not the full index
    if req.explain_simple and req.finding_id and matched:
        data_block = f"Target: {scan.target_label} ({scan.grade})\n{_format_full_finding(matched[0])}"
        user_prompt = f"{wrap_untrusted(data_block, 'SCAN_FINDINGS')}\n\nQuestion: {req.message[:400]}"
        return system_prompt, user_prompt, matched

    index_str = build_compact_index(scan.findings, max_items=15)
    matched_str = "\n---\n".join(_format_full_finding(f) for f in matched)
    data_block = f"Target: {scan.target_label} ({scan.grade}, {scan.score}/100)\nIndex:\n{index_str}"
    if matched_str:
        data_block += f"\n\nMatched Details:\n{matched_str}"

    user_prompt = f"{wrap_untrusted(data_block, 'SCAN_FINDINGS')}\n\nQuestion: {req.message[:1000]}"
    return system_prompt, user_prompt, matched


async def answer_guide_question(scan: Optional[ScanResult], req: GuideChatRequest) -> GuideChatResponse:
    """Non-streaming Ask the analyst response with SQLite caching for explain/preview."""
    llm = get_llm_client()
    sys_prompt, user_prompt, matched = _build_prompts(scan, req)

    if not scan:
        purpose = "preview"
        use_fast = True
        cache_rule = "preview_q"
        cache_ev = req.message.strip().lower()[:180]
    elif req.explain_simple and matched:
        purpose = "explain"
        use_fast = False
        cache_rule = matched[0].title
        cache_ev = matched[0].evidence or matched[0].location
    else:
        purpose = "chat"
        use_fast = False
        cache_rule = None
        cache_ev = None

    reply = await llm.complete_text(
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
        purpose=purpose,
        scan_id=scan.scan_id if scan else None,
        use_fast=use_fast,
        cache_rule_id=cache_rule,
        cache_evidence=cache_ev,
        cache_lang=req.language,
    )

    if scan and not get_settings().serverless:
        scan.tokens_used = get_scan_tokens(scan.scan_id)
        save_scan_result(scan)
    elif scan:
        scan.tokens_used = get_scan_tokens(scan.scan_id)

    primary = matched[0] if matched else None
    diff_snippet = primary.fix_diff if primary else ""
    pr_desc = ""
    if primary:
        pr_desc = (
            f"### Fix: {primary.title}\n"
            f"- **ID:** `{primary.id}` ({primary.severity.value})\n"
            f"- **Location:** `{primary.location}`\n"
            f"- **Change:** {primary.remediation}\n"
        )

    return GuideChatResponse(
        reply=reply,
        diff_snippet=diff_snippet,
        pr_description=pr_desc,
        referenced_finding_ids=[f.id for f in matched],
    )


async def stream_guide_question(
    scan: Optional[ScanResult], req: GuideChatRequest
) -> AsyncGenerator[str, None]:
    """Stream Ask the analyst response over SSE with caching, retrieval, and token caps."""
    llm = get_llm_client()
    settings = get_settings()
    sys_prompt, user_prompt, matched = _build_prompts(scan, req)

    if not scan:
        purpose = "preview"
        use_fast = True
        model = settings.effective_fast_model
        cache_key = make_llm_cache_key(
            rule_id="preview_q",
            evidence=req.message.strip().lower()[:180],
            language=req.language,
            purpose=purpose,
            model=model,
        )
    elif req.explain_simple and matched:
        purpose = "explain"
        use_fast = False
        model = settings.llm_model
        cache_key = make_llm_cache_key(
            rule_id=matched[0].title,
            evidence=matched[0].evidence or matched[0].location,
            language=req.language,
            purpose=purpose,
            model=model,
        )
    else:
        purpose = "chat"
        use_fast = False
        model = settings.llm_model
        cache_key = None

    if matched:
        meta = {
            "finding_id": matched[0].id,
            "diff_snippet": matched[0].fix_diff,
            "title": matched[0].title,
        }
        yield f"event: meta\ndata: {json.dumps(meta)}\n\n"

    # Serve cached response immediately with 0 tokens burned
    if cache_key:
        cached = get_cached_llm(cache_key)
        if cached:
            log_token_usage(
                purpose=purpose,
                input_tokens=0,
                output_tokens=0,
                latency_ms=0,
                model=model,
                cache_hit=True,
            )
            yield f"event: token\ndata: {json.dumps({'text': cached})}\n\n"
            yield f"event: done\ndata: {json.dumps({'ok': True, 'cached': True})}\n\n"
            return

    history = await _prepare_history(req, scan.scan_id if scan else None)
    collected: list[str] = []
    try:
        async for chunk in llm.stream_text(
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
            history=history,
            purpose=purpose,
            scan_id=scan.scan_id if scan else None,
            use_fast=use_fast,
        ):
            collected.append(chunk)
            yield f"event: token\ndata: {json.dumps({'text': chunk})}\n\n"

        if cache_key and collected:
            set_cached_llm(cache_key, "".join(collected), model)

        if scan:
            scan.tokens_used = get_scan_tokens(scan.scan_id)
            if not settings.serverless:
                save_scan_result(scan)

        yield f"event: done\ndata: {json.dumps({'ok': True, 'tokens_used': scan.tokens_used if scan else 0})}\n\n"
    except LLMBudgetError as exc:
        yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"
    except LLMError as exc:
        yield f"event: error\ndata: {json.dumps({'error': f'The AI explanation failed: {exc}. Retry'})}\n\n"
