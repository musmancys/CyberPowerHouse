"""Async parallel orchestrator for the 6 reviewers, SSE streaming, and 2-call Lead analyst synthesis."""
from __future__ import annotations

import asyncio
import json
import time
import uuid

from pydantic import BaseModel, Field

from app.agents.auth_privacy import AuthPrivacyComplianceAgent
from app.agents.base import BaseAgent
from app.agents.code_inspector import CodeInspectorAgent
from app.agents.infra_threat import InfraAndThreatHunterAgent
from app.agents.recon_mapper import ReconMapperAgent
from app.agents.secrets_supply_chain import SecretsAndSupplyChainAgent
from app.agents.transport_cookie import TransportAndCookieAnalystAgent
from app.config import get_settings
from app.db import add_notification, save_scan_result
from app.llm import (
    LLMBudgetError,
    LLMError,
    get_llm_client,
    get_scan_model_info,
    get_scan_tokens,
    mask_secrets,
    wrap_untrusted,
)
from app.models import AgentStatus, Confidence, Finding, ScanResult, ScanTarget, Severity
from app.reports.simple import build_compliance_summary, build_simple_report
from app.safety.upload import cleanup_scan_temp_dir
from app.sse import get_sse_manager
from app.synthesis.business_impact import estimate_business_impact
from app.synthesis.chains import build_attack_chains
from app.synthesis.dedupe import build_compact_index, deduplicate_and_correlate
from app.synthesis.scoring import (
    build_grade_breakdown,
    build_roadmap,
    compute_score_and_grade,
)
from app.synthesis.threat_model import build_threat_model

REVIEWER_LABELS = {
    "ReconMapper": ("Surface mapper", "Mapping pages, forms, scripts, and exposed files..."),
    "TransportAndCookieAnalyst": ("Cookie and TLS reviewer", "Checking TLS, security headers, and every cookie..."),
    "CodeInspector": ("Code reviewer", "Inspecting source code, DOM sinks, and AI prompt paths..."),
    "SecretsAndSupplyChain": ("Secrets and dependencies", "Scanning for leaked keys and vulnerable dependencies..."),
    "InfraAndThreatHunter": ("Infrastructure and malware", "Reviewing containers, IaC, DNS, and threat signatures..."),
    "AuthPrivacyCompliance": ("Login and privacy reviewer", "Checking login forms, CSRF, PII logs, and privacy..."),
}


class TriageOutput(BaseModel):
    false_positive_ids: list[str] = Field(default_factory=list)


class SynthesisOutput(BaseModel):
    plain_summary: str = ""
    business_impact_note: str = ""
    top_3_actions: list[str] = Field(default_factory=list)
    chain_narrative: str = ""
    roadmap_note: str = ""


def get_all_agents() -> list[BaseAgent]:
    return [
        ReconMapperAgent(),
        TransportAndCookieAnalystAgent(),
        CodeInspectorAgent(),
        SecretsAndSupplyChainAgent(),
        InfraAndThreatHunterAgent(),
        AuthPrivacyComplianceAgent(),
    ]


async def _run_triage_call(findings: list[Finding], scan_id: str) -> set[str]:
    """Call 1 (optional): fast-model triage ONLY for findings with confidence < High."""
    uncertain = [f for f in findings if f.confidence != Confidence.HIGH]
    if not uncertain:
        return set()

    llm = get_llm_client()
    compact = build_compact_index(uncertain, max_items=25)
    sys_prompt = (
        "Review low-confidence security findings for obvious false positives. "
        "Return ONLY JSON: {\"false_positive_ids\": [\"id\", ...]}."
    )
    user_prompt = wrap_untrusted(compact, "SCAN_FINDINGS")
    res = await llm.complete_json(
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
        schema=TriageOutput,
        purpose="triage",
        scan_id=scan_id,
        use_fast=True,
        max_tokens=600,
    )
    return set(res.false_positive_ids)


async def generate_lead_analyst_summary(result: ScanResult) -> tuple[str, str | None]:
    """Call 2: Single strict-JSON synthesis call using compact clustered index (<=40 items)."""
    llm = get_llm_client()
    compact = build_compact_index(result.findings, max_items=40)
    schema_hint = json.dumps(SynthesisOutput.model_json_schema(), separators=(",", ":"))

    # Static instructions & schema first for prompt caching; changing scan data last
    system_prompt = (
        "You are CyberPowerHouse Lead analyst. Write calm, plain, first-person prose. "
        f"Return ONLY valid JSON matching: {schema_hint}"
    )
    user_prompt = (
        f"Target: {result.target_label} | Score: {result.score}/100 ({result.grade}) | Counts: {result.severity_counts}\n"
        f"{wrap_untrusted(compact, 'SCAN_FINDINGS')}"
    )
    try:
        out = await llm.complete_json(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            schema=SynthesisOutput,
            purpose="synthesis",
            scan_id=result.scan_id,
            use_fast=False,
            max_tokens=1200,
        )
        if out.business_impact_note:
            result.business_impact.plain_summary = out.business_impact_note
        if out.chain_narrative and result.attack_chains:
            result.attack_chains[0].narrative = out.chain_narrative
        return out.plain_summary.strip(), None
    except LLMBudgetError as exc:
        return "", str(exc)
    except LLMError as exc:
        return "", f"The AI explanation failed: {exc}. Retry"


def sanitize_scan_result(res: ScanResult) -> ScanResult:
    """Re-mask any secret-like tokens in a ScanResult (for untrusted or streamed payloads)."""
    res.target_label = mask_secrets(res.target_label)
    res.ai_summary = mask_secrets(res.ai_summary)
    if res.ai_error:
        res.ai_error = mask_secrets(res.ai_error)
    for f in res.findings:
        f.title = mask_secrets(f.title)
        f.location = mask_secrets(f.location)
        f.evidence = mask_secrets(f.evidence)
        f.description = mask_secrets(f.description)
        f.impact = mask_secrets(f.impact)
        f.exploit_scenario = mask_secrets(f.exploit_scenario)
        f.remediation = mask_secrets(f.remediation)
        f.fix_diff = mask_secrets(f.fix_diff)
    for entry in res.console_logs:
        if "message" in entry:
            entry["message"] = mask_secrets(entry["message"])
    return res


async def _run_single_agent(
    agent: BaseAgent,
    target: ScanTarget,
    scan_id: str,
    status_obj: AgentStatus,
    timeout_override: float | None = None,
) -> list[Finding]:
    sse = get_sse_manager()
    settings = get_settings()
    display_name, running_msg = REVIEWER_LABELS.get(
        agent.name, (agent.display_name, f"{agent.display_name} working...")
    )
    status_obj.display_name = display_name

    if not agent.is_relevant(target):
        status_obj.status = "skipped"
        status_obj.message = "Not needed for this scan mode."
        await sse.emit(
            scan_id,
            "agent_update",
            {
                "agent": agent.name,
                "display_name": display_name,
                "status": "skipped",
                "findings_count": 0,
                "message": status_obj.message,
            },
        )
        return []

    status_obj.status = "running"
    status_obj.message = running_msg
    await sse.emit_console(scan_id, reviewer=display_name, level="progress", message=running_msg)
    await sse.emit(
        scan_id,
        "agent_update",
        {
            "agent": agent.name,
            "display_name": display_name,
            "status": "running",
            "findings_count": 0,
            "message": running_msg,
        },
    )

    t0 = time.perf_counter()
    eff_timeout = (
        min(float(settings.agent_timeout_seconds), timeout_override)
        if timeout_override is not None
        else float(settings.agent_timeout_seconds)
    )
    try:
        findings = await asyncio.wait_for(
            agent.run(target), timeout=max(0.1, eff_timeout)
        )
        status_obj.status = "completed"
        status_obj.findings_count = len(findings)
        status_obj.duration_ms = int((time.perf_counter() - t0) * 1000)
        status_obj.message = (
            f"Found {len(findings)} issue(s)." if findings else "No issues found here."
        )
        for f in findings:
            lvl = (
                "critical"
                if f.severity == Severity.CRITICAL
                else "high"
                if f.severity == Severity.HIGH
                else "warn"
                if f.severity == Severity.MEDIUM
                else "progress"
            )
            await sse.emit_console(
                scan_id,
                reviewer=display_name,
                level=lvl,
                message=f"[{f.severity.value}] {f.title} ({f.location})",
            )
        await sse.emit_console(
            scan_id,
            reviewer=display_name,
            level="success",
            message=f"Finished in {status_obj.duration_ms}ms ({len(findings)} finding(s))",
        )
        await sse.emit(
            scan_id,
            "agent_update",
            {
                "agent": agent.name,
                "display_name": display_name,
                "status": "completed",
                "findings_count": len(findings),
                "duration_ms": status_obj.duration_ms,
                "message": status_obj.message,
                "sample_titles": [f.title for f in findings[:3]],
            },
        )
        return findings
    except asyncio.TimeoutError:
        status_obj.status = "failed"
        status_obj.duration_ms = int((time.perf_counter() - t0) * 1000)
        status_obj.message = "Timed out before finishing."
    except Exception as exc:
        status_obj.status = "failed"
        status_obj.duration_ms = int((time.perf_counter() - t0) * 1000)
        status_obj.message = f"Stopped with error: {type(exc).__name__}"

    await sse.emit(
        scan_id,
        "agent_update",
        {
            "agent": agent.name,
            "display_name": display_name,
            "status": "failed",
            "findings_count": 0,
            "message": status_obj.message,
        },
    )
    return []


async def execute_scan(
    target: ScanTarget,
    *,
    scan_id: str | None = None,
    session_id: str = "",
    cleanup_temp: bool = True,
    previous_score: int | None = None,
    previous_grade: str | None = None,
    skip_ai_summary: bool = False,
    time_budget_seconds: float | None = None,
    persist: bool = True,
) -> ScanResult:
    """Run all 6 reviewers with error isolation, make <=2 AI calls, synthesize, and persist."""
    scan_id = scan_id or f"cph_{uuid.uuid4().hex[:10]}"
    sse = get_sse_manager()

    agents = get_all_agents()
    statuses = [
        AgentStatus(
            name=a.name,
            display_name=REVIEWER_LABELS.get(a.name, (a.display_name, ""))[0],
            status="pending",
        )
        for a in agents
    ]

    t_scan0 = time.perf_counter()
    deadline = (t_scan0 + time_budget_seconds) if time_budget_seconds is not None else None

    def _remaining() -> float | None:
        if deadline is None:
            return None
        return max(0.0, deadline - time.perf_counter())

    budget_exceeded = False
    mode_desc = "code-only" if target.mode.value == "code" else ("verified-owner" if target.verified_owner else "passive")
    await sse.emit_console(
        scan_id,
        reviewer="orchestrator",
        level="progress",
        message=f"Scan started: {target.target_label} ({mode_desc})",
    )
    await sse.emit(
        scan_id,
        "scan_started",
        {"scan_id": scan_id, "target": target.target_label, "mode": target.mode.value},
    )

    all_findings: list[Finding] = []
    try:
        rem = _remaining()
        recon_findings = await _run_single_agent(
            agents[0], target, scan_id, statuses[0], timeout_override=rem
        )
        all_findings.extend(recon_findings)

        rem = _remaining()
        if rem is not None and rem <= 0.5:
            budget_exceeded = True
            for ag, st in zip(agents[1:], statuses[1:]):
                st.status = "failed"
                st.message = "Skipped due to scan time budget."
                await sse.emit(
                    scan_id,
                    "agent_update",
                    {
                        "agent": ag.name,
                        "display_name": st.display_name,
                        "status": "failed",
                        "findings_count": 0,
                        "message": st.message,
                    },
                )
        else:
            task_map = {
                asyncio.create_task(
                    _run_single_agent(ag, target, scan_id, st, timeout_override=rem)
                ): (ag, st)
                for ag, st in zip(agents[1:], statuses[1:])
            }
            done, pending = await asyncio.wait(task_map.keys(), timeout=rem)
            for t in done:
                try:
                    all_findings.extend(t.result())
                except Exception:
                    pass
            if pending:
                budget_exceeded = True
                for t in pending:
                    t.cancel()
                    ag, st = task_map[t]
                    st.status = "failed"
                    st.message = "Stopped due to scan time budget."
                    await sse.emit(
                        scan_id,
                        "agent_update",
                        {
                            "agent": ag.name,
                            "display_name": st.display_name,
                            "status": "failed",
                            "findings_count": 0,
                            "message": st.message,
                        },
                    )
                await asyncio.gather(*pending, return_exceptions=True)

        await sse.emit(
            scan_id,
            "synthesis_started",
            {"message": "Lead analyst is organizing findings and writing the report..."},
        )

        deduped = deduplicate_and_correlate(all_findings, target.mode)
        ai_error: str | None = None

        # Call 1 (only if uncertain findings exist & AI is enabled)
        uncertain_cnt = sum(1 for f in deduped if f.confidence != Confidence.HIGH)
        rem_ai = _remaining()
        if rem_ai is not None and rem_ai < 12.0:
            budget_exceeded = True
        elif not skip_ai_summary and get_settings().ai_configured and uncertain_cnt > 0:
            await sse.emit_console(
                scan_id,
                reviewer="lead-analyst",
                level="ai",
                message=f"Asking the AI to review {uncertain_cnt} uncertain finding(s)...",
            )
            try:
                fp_ids = await _run_triage_call(deduped, scan_id)
                if fp_ids:
                    deduped = [f for f in deduped if f.id not in fp_ids]
            except LLMError as exc:
                ai_error = f"The AI explanation failed: {exc}. Retry"
                await sse.emit_console(scan_id, reviewer="lead-analyst", level="warn", message=ai_error)

        score, grade, sev_counts = compute_score_and_grade(deduped)
        breakdown = build_grade_breakdown(sev_counts, score)
        chains = build_attack_chains(deduped)
        threat_model = build_threat_model(target, deduped)
        roadmap = build_roadmap(deduped)
        biz_impact = estimate_business_impact(deduped, score)
        simple_rep = build_simple_report(
            score=score, grade=grade, findings=deduped, business_impact=biz_impact
        )
        compliance = build_compliance_summary(deduped)

        scan_result = ScanResult(
            scan_id=scan_id,
            mode=target.mode,
            target_label=target.target_label,
            verified_owner=target.verified_owner,
            score=score,
            grade=grade,
            grade_breakdown=breakdown,
            severity_counts=sev_counts,
            agents=statuses,
            findings=deduped,
            cookies=target.collected_cookies,
            header_scorecard=target.header_scorecard,
            headers_grade=target.headers_grade,
            tls_info=target.tls_info,
            tech_stack=target.tech_stack,
            attack_chains=chains,
            threat_model=threat_model,
            roadmap=roadmap,
            business_impact=biz_impact,
            simple_report=simple_rep,
            compliance_summary=compliance,
            sbom=target.sbom,
            previous_score=previous_score,
            previous_grade=previous_grade,
        )

        # Call 2: single synthesis call
        rem_synth = _remaining()
        if rem_synth is not None and rem_synth < 12.0:
            budget_exceeded = True
        elif not skip_ai_summary and get_settings().ai_configured and not ai_error:
            await sse.emit_console(
                scan_id,
                reviewer="lead-analyst",
                level="ai",
                message="Writing plain-language summary and fix roadmap...",
            )
            ai_summary, synth_err = await generate_lead_analyst_summary(scan_result)
            scan_result.ai_summary = ai_summary
            scan_result.ai_error = synth_err
            if synth_err:
                await sse.emit_console(scan_id, reviewer="lead-analyst", level="warn", message=synth_err)
            else:
                await sse.emit_console(scan_id, reviewer="lead-analyst", level="ai", message="AI review done.")
        elif ai_error:
            scan_result.ai_error = ai_error

        if budget_exceeded:
            budget_note = "Scan reached the time budget; returning findings gathered so far."
            await sse.emit_console(
                scan_id, reviewer="orchestrator", level="warn", message=budget_note
            )
            if not scan_result.ai_error:
                scan_result.ai_error = budget_note

        elapsed_s = time.perf_counter() - t_scan0
        await sse.emit_console(
            scan_id,
            reviewer="orchestrator",
            level="success",
            message=f"Scan finished: Grade {grade} ({score}/100), {len(deduped)} findings in {elapsed_s:.1f}s",
        )

        ans_model, fb_note = get_scan_model_info(scan_id)
        scan_result.answered_by_model = ans_model
        scan_result.fallback_note = fb_note
        scan_result.tokens_used = get_scan_tokens(scan_id)
        scan_result.console_logs = sse.get_console_logs(scan_id)
        sanitize_scan_result(scan_result)
        if persist:
            save_scan_result(scan_result, session_id=session_id)
        if session_id and persist:
            if scan_result.ai_error:
                add_notification(
                    session_id,
                    "ai_error",
                    f"AI summary failed for {target.target_label}: {scan_result.ai_error}",
                    scan_id=scan_id,
                )
            else:
                add_notification(
                    session_id,
                    "scan_complete",
                    f"Scan finished for {target.target_label}: Grade {grade} ({score}/100), {len(deduped)} findings.",
                    scan_id=scan_id,
                )
        await sse.emit(
            scan_id,
            "scan_complete",
            {"scan_id": scan_id, "score": score, "grade": grade, "findings_count": len(deduped)},
        )
        return scan_result
    finally:
        if cleanup_temp and target.code_dir and not target.is_sample:
            cleanup_scan_temp_dir(target.code_dir)
