"""CyberPowerHouse FastAPI application with security headers, SSE, scan APIs, exports, and Ask the analyst."""
from __future__ import annotations

import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import (
    FileResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles

from app.config import SAMPLES_DIR, STATIC_DIR, get_settings
from app.db import (
    add_notification,
    delete_session_scans,
    delete_single_scan,
    get_notifications,
    get_scan_result,
    list_recent_scans,
    mark_notifications_read,
    save_scan_result,
)
from app.guide.assistant import answer_guide_question, stream_guide_question
from app.llm import LLMBudgetError, LLMError, LLMTarget, get_llm_client, get_scan_tokens, get_session_tokens
from app.models import GuideChatRequest, GuideChatResponse, ScanMode, ScanResult, ScanTarget
from app.orchestrator import execute_scan, generate_lead_analyst_summary, sanitize_scan_result
from app.reports.badge import generate_grade_badge_svg
from app.reports.expert import export_expert_json
from app.reports.pdf import generate_pdf_bytes
from app.reports.sarif import export_sarif
from app.reports.sbom import export_sbom_json
from app.reports.simple import build_compliance_summary, build_simple_report, render_markdown_report
from app.safety.consent import ConsentError, validate_and_log_consent
from app.safety.ownership import generate_verification_token, verify_site_ownership
from app.safety.ratelimit import RateLimitError, get_rate_limiter
from app.safety.ssrf import SSRFError, validate_url_ssrf
from app.safety.upload import (
    UploadSafetyError,
    cleanup_scan_temp_dir,
    create_scan_temp_dir,
    extract_zip_safely,
    fetch_github_repo_safely,
    is_allowed_filename,
    save_pasted_code,
)
from app.sse import get_sse_manager
from app.synthesis.business_impact import estimate_business_impact
from app.synthesis.chains import build_attack_chains
from app.synthesis.scoring import build_grade_breakdown, build_roadmap, compute_score_and_grade
from samples.vulnerable_site.server import start_sample_site_in_background, vuln_site

SAMPLE_SITE_PORT = 8001
MAX_STATELESS_RESULT_BYTES = 1_048_576  # 1 MB


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    if settings.allow_local_sample_targets:
        start_sample_site_in_background(SAMPLE_SITE_PORT)
    yield


app = FastAPI(
    title="CyberPowerHouse",
    description="AI Security Team in Your Browser — 6 Specialist Reviewers",
    version="1.1.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def session_and_security_headers(request: Request, call_next):
    if request.url.path.startswith("/demo-site"):
        return await call_next(request)

    sid = request.cookies.get("cph_session")
    new_cookie = False
    if not sid or len(sid) < 12:
        sid = f"sess_{uuid.uuid4().hex}"
        new_cookie = True
    request.state.session_id = sid

    response = await call_next(request)
    if new_cookie:
        forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        is_https = request.url.scheme == "https" or forwarded_proto == "https"
        response.set_cookie(
            key="cph_session",
            value=sid,
            httponly=True,
            secure=is_https,
            samesite="lax",
            path="/",
        )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(self), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none';"
    )
    return response


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.mount("/demo-site", vuln_site)


def get_client_ip(request: Request) -> str:
    """Return client IP; on Vercel trust the first X-Forwarded-For hop, locally use request.client.host."""
    if get_settings().serverless:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            first_ip = xff.split(",")[0].strip()
            if first_ip:
                return first_ip
    return request.client.host if request.client else "unknown"


async def _enforce_1mb_body(request: Request) -> None:
    raw = await request.body()
    if len(raw) > MAX_STATELESS_RESULT_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Request payload exceeds the 1 MB limit.",
        )


async def _parse_stateless_scan_result(request: Request) -> ScanResult:
    raw = await request.body()
    if len(raw) > MAX_STATELESS_RESULT_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Scan result payload exceeds the 1 MB limit.",
        )
    try:
        res = ScanResult.model_validate_json(raw)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid scan result payload: {exc}") from exc
    return sanitize_scan_result(res)


def _require_ai_configured() -> None:
    ok, reason = get_settings().validate_llm_config()
    if not ok:
        raise HTTPException(
            status_code=503,
            detail=f"Add your API key to the .env file, then restart. ({reason})",
        )


@app.get("/", include_in_schema=False)
async def serve_index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/security", include_in_schema=False)
async def serve_security_page():
    sec_page = STATIC_DIR / "security.html"
    if sec_page.exists():
        return FileResponse(sec_page)
    return FileResponse(STATIC_DIR / "index.html")


_live_key_cache: dict[tuple[str, str, str, str], tuple[bool, str]] = {}


@app.get("/api/health")
async def health():
    settings = get_settings()
    ok, reason = settings.validate_llm_config()
    if ok:
        sig = (settings.llm_provider, settings.llm_model, settings.llm_base_url, settings.llm_api_key[:8])
        if sig not in _live_key_cache:
            _live_key_cache[sig] = await get_llm_client().validate_key_live()
        ok, reason = _live_key_cache[sig]
    return {
        "status": "ok",
        "version": "1.2.0",
        "serverless": settings.serverless,
        "max_upload_mb": settings.max_upload_mb,
        "ai_configured": ok,
        "ai_config_error": reason if not ok else "",
        "llm_provider": settings.llm_provider if ok else "",
        "llm_model": settings.llm_model if ok else "",
        "session_tokens_used": get_session_tokens(),
        "sample_site_url": "/demo-site/" if settings.serverless else f"http://127.0.0.1:{SAMPLE_SITE_PORT}",
    }


@app.get("/api/status")
async def get_status(request: Request):
    settings = get_settings()
    ok, reason = settings.validate_llm_config()
    if ok:
        sig = (settings.llm_provider, settings.llm_model, settings.llm_base_url, settings.llm_api_key[:8])
        if sig not in _live_key_cache:
            _live_key_cache[sig] = await get_llm_client().validate_key_live()
        ok, reason = _live_key_cache[sig]
    sid = getattr(request.state, "session_id", "")
    recent = list_recent_scans(limit=1, session_id=sid)
    return {
        "version": "1.4.0",
        "serverless": settings.serverless,
        "max_upload_mb": settings.max_upload_mb,
        "ai_provider": settings.llm_provider or "not set",
        "ai_model": settings.llm_model or "not set",
        "ai_model_fast": settings.effective_fast_model or "not set",
        "fallback_model": settings.llm_fallback_model or "not set",
        "second_provider": settings.llm_fallback_provider or "not configured",
        "second_model": settings.llm_fallback_model_name or "not configured",
        "second_key_configured": settings.second_provider_configured,
        "key_configured": settings.ai_configured,
        "ai_connected": ok,
        "ai_error": reason if not ok else "",
        "scan_token_budget": settings.llm_scan_token_budget,
        "session_token_budget": settings.llm_session_token_budget,
        "max_concurrency": settings.llm_max_concurrency,
        "session_tokens_used": get_session_tokens(),
        "last_scan_tokens": recent[0]["tokens_used"] if recent else 0,
    }


@app.post("/api/status/test-llm")
async def test_llm_connection(tier: str = Form("main")):
    settings = get_settings()
    llm = get_llm_client()
    if tier == "fallback":
        if not settings.llm_fallback_model:
            return {"ok": False, "error": "LLM_FALLBACK_MODEL is not set in .env.", "provider": settings.llm_provider, "model": ""}
        t = LLMTarget(
            provider=settings.llm_provider,
            api_key=settings.llm_api_key,
            model=settings.llm_fallback_model,
            base_url=settings.llm_base_url or "https://api.openai.com/v1",
        )
        ok, err = await llm.validate_target_live(t)
        return {"ok": ok, "error": err, "provider": t.provider, "model": t.model}
    if tier == "second":
        if not settings.second_provider_configured:
            return {"ok": False, "error": "Second fallback provider is not configured in .env.", "provider": settings.llm_fallback_provider, "model": settings.llm_fallback_model_name}
        t = LLMTarget(
            provider=settings.llm_fallback_provider,
            api_key=settings.llm_fallback_api_key,
            model=settings.llm_fallback_model_name,
            base_url=settings.llm_fallback_base_url or "https://api.openai.com/v1",
        )
        ok, err = await llm.validate_target_live(t)
        return {"ok": ok, "error": err, "provider": t.provider, "model": t.model}

    ok_cfg, reason_cfg = settings.validate_llm_config()
    if not ok_cfg:
        return {"ok": False, "error": reason_cfg, "provider": settings.llm_provider, "model": settings.llm_model}
    ok_live, err_live = await llm.validate_key_live()
    sig = (settings.llm_provider, settings.llm_model, settings.llm_base_url, settings.llm_api_key[:8])
    _live_key_cache[sig] = (ok_live, err_live)
    return {"ok": ok_live, "error": err_live, "provider": settings.llm_provider, "model": settings.llm_model}


@app.get("/api/notifications")
async def list_notifications(request: Request):
    sid = getattr(request.state, "session_id", "")
    return get_notifications(sid)


@app.post("/api/notifications/read")
async def mark_all_notifications_read(request: Request):
    sid = getattr(request.state, "session_id", "")
    mark_notifications_read(sid)
    return {"ok": True}


@app.get("/api/scans")
@app.get("/api/history")
async def scan_history(request: Request):
    sid = getattr(request.state, "session_id", "")
    return {"scans": list_recent_scans(limit=20, session_id=sid)}


@app.delete("/api/scans")
async def clear_scans(request: Request):
    sid = getattr(request.state, "session_id", "")
    deleted = delete_session_scans(sid)
    return {"deleted": deleted}


@app.delete("/api/scans/{scan_id}")
async def delete_scan(request: Request, scan_id: str):
    sid = getattr(request.state, "session_id", "")
    if not delete_single_scan(scan_id, sid):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True}


@app.post("/api/ownership/token")
async def get_ownership_token(target_url: str = Form(...)):
    try:
        normalized = validate_url_ssrf(target_url, allow_local_sample=False)
    except SSRFError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    token = generate_verification_token(normalized)
    return {
        "token": token,
        "meta_tag": f'<meta name="cyberpowerhouse-verify" content="{token}">',
        "well_known_path": "/.well-known/cyberpowerhouse-verify.txt",
        "dns_txt": f"cyberpowerhouse-verify={token}",
    }


@app.post("/api/ownership/verify")
async def check_ownership(target_url: str = Form(...)):
    try:
        verified, method, token = await verify_site_ownership(target_url, allow_local_sample=False)
        return {"verified": verified, "method": method, "token": token}
    except SSRFError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


async def _prepare_scan_request(
    request: Request,
    *,
    mode: ScanMode,
    consent: bool,
    target_url: Optional[str],
    github_url: Optional[str],
    pasted_code: Optional[str],
    pasted_filename: Optional[str],
    sample_target: Optional[str],
    verified_owner: bool,
    file: Optional[UploadFile],
) -> tuple[ScanTarget, str, str]:
    _require_ai_configured()
    settings = get_settings()
    client_ip = get_client_ip(request)
    is_sample = bool(sample_target)

    label = sample_target or target_url or github_url or (file.filename if file else "pasted-code")
    try:
        validate_and_log_consent(
            consent_given=consent,
            client_ip=client_ip,
            mode=mode.value,
            target_label=label,
        )
    except ConsentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        get_rate_limiter().check_and_record(
            client_ip=client_ip,
            target_key=(target_url or github_url or "").strip().lower(),
            is_sample=is_sample,
        )
    except RateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    temp_dir: Optional[Path] = None
    code_dir_str: Optional[str] = None
    resolved_url: Optional[str] = None
    files_count = 0
    actually_verified = False
    ver_method: Optional[str] = None
    demo_site_url = (
        "http://demo-site.local/demo-site/"
        if settings.serverless
        else f"http://127.0.0.1:{SAMPLE_SITE_PORT}/"
    )

    try:
        if sample_target == "vulnerable_app":
            code_dir_str = str(SAMPLES_DIR / "vulnerable_app")
            mode = ScanMode.CODE
            label = "Sample project: vulnerable_app"
        elif sample_target == "vulnerable_site":
            resolved_url = demo_site_url
            mode = ScanMode.WEBSITE
            label = "Sample website: vulnerable_site"
        elif sample_target == "full_sample":
            code_dir_str = str(SAMPLES_DIR / "vulnerable_app")
            resolved_url = demo_site_url
            mode = ScanMode.FULL
            label = "Sample project + website"
        else:
            if mode in {ScanMode.CODE, ScanMode.FULL}:
                temp_dir = create_scan_temp_dir()
                if file and file.filename:
                    raw = await file.read()
                    if len(raw) > settings.max_upload_bytes:
                        raise UploadSafetyError(
                            f"File exceeds {settings.max_upload_mb} MB limit."
                        )
                    if file.filename.lower().endswith(".zip"):
                        files_count = extract_zip_safely(raw, temp_dir)
                    elif is_allowed_filename(file.filename):
                        safe_name = Path(file.filename).name
                        (temp_dir / safe_name).write_bytes(raw)
                        files_count = 1
                    else:
                        raise UploadSafetyError(
                            f"Unsupported file type: {file.filename}"
                        )
                    label = file.filename
                elif github_url and github_url.strip():
                    files_count = await fetch_github_repo_safely(github_url.strip(), temp_dir)
                    label = github_url.strip()
                elif pasted_code and pasted_code.strip():
                    files_count = save_pasted_code(
                        pasted_code, pasted_filename or "pasted_code.py", temp_dir
                    )
                    label = f"Pasted: {pasted_filename or 'pasted_code.py'}"
                else:
                    raise UploadSafetyError("Provide a file/.zip, GitHub URL, or pasted code.")
                code_dir_str = str(temp_dir)

            if mode in {ScanMode.WEBSITE, ScanMode.FULL}:
                if not target_url or not target_url.strip():
                    raise SSRFError("Website URL is required for Website/Full mode.")
                resolved_url = validate_url_ssrf(target_url.strip(), allow_local_sample=False)
                if mode == ScanMode.WEBSITE:
                    label = resolved_url

                if verified_owner:
                    ok, ver_method, _ = await verify_site_ownership(resolved_url)
                    actually_verified = ok

    except (UploadSafetyError, SSRFError) as exc:
        if temp_dir:
            cleanup_scan_temp_dir(temp_dir)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        if temp_dir:
            cleanup_scan_temp_dir(temp_dir)
        raise HTTPException(status_code=500, detail="Failed to prepare scan target.") from exc

    scan_id = f"cph_{uuid.uuid4().hex[:10]}"
    scan_target = ScanTarget(
        mode=mode,
        code_dir=code_dir_str,
        target_url=resolved_url,
        verified_owner=actually_verified,
        verification_method=ver_method,
        is_sample=is_sample,
        target_label=label,
        files_count=files_count,
    )
    return scan_target, scan_id, label


@app.post("/api/scan/start")
async def start_scan(
    request: Request,
    mode: ScanMode = Form(ScanMode.CODE),
    consent: bool = Form(False),
    target_url: Optional[str] = Form(None),
    github_url: Optional[str] = Form(None),
    pasted_code: Optional[str] = Form(None),
    pasted_filename: Optional[str] = Form("app.py"),
    sample_target: Optional[str] = Form(None),
    verified_owner: bool = Form(False),
    file: Optional[UploadFile] = File(None),
):
    scan_target, scan_id, label = await _prepare_scan_request(
        request,
        mode=mode,
        consent=consent,
        target_url=target_url,
        github_url=github_url,
        pasted_code=pasted_code,
        pasted_filename=pasted_filename,
        sample_target=sample_target,
        verified_owner=verified_owner,
        file=file,
    )
    sid = getattr(request.state, "session_id", "")
    asyncio.create_task(
        execute_scan(
            scan_target,
            scan_id=scan_id,
            session_id=sid,
            cleanup_temp=not scan_target.is_sample,
        )
    )
    return {"scan_id": scan_id, "target_label": label, "mode": scan_target.mode.value}


@app.post("/api/scan/stream")
async def stream_scan_inline(
    request: Request,
    mode: ScanMode = Form(ScanMode.CODE),
    consent: bool = Form(False),
    target_url: Optional[str] = Form(None),
    github_url: Optional[str] = Form(None),
    pasted_code: Optional[str] = Form(None),
    pasted_filename: Optional[str] = Form("app.py"),
    sample_target: Optional[str] = Form(None),
    verified_owner: bool = Form(False),
    file: Optional[UploadFile] = File(None),
):
    """Run the entire scan inside a single streaming SSE response (serverless-friendly)."""
    settings = get_settings()
    scan_target, scan_id, _ = await _prepare_scan_request(
        request,
        mode=mode,
        consent=consent,
        target_url=target_url,
        github_url=github_url,
        pasted_code=pasted_code,
        pasted_filename=pasted_filename,
        sample_target=sample_target,
        verified_owner=verified_owner,
        file=file,
    )
    sid = getattr(request.state, "session_id", "")
    sse = get_sse_manager()

    async def _event_stream():
        sub = sse.subscribe(scan_id)
        scan_task = asyncio.create_task(
            execute_scan(
                scan_target,
                scan_id=scan_id,
                session_id=sid,
                cleanup_temp=not scan_target.is_sample,
                time_budget_seconds=settings.serverless_time_budget_seconds,
                persist=not settings.serverless,
            )
        )
        try:
            async for chunk in sub:
                yield chunk
            scan_result = await scan_task
            scan_result = sanitize_scan_result(scan_result)
            payload = {
                "id": 999999,
                "event": "result",
                "data": scan_result.model_dump(mode="json"),
            }
            yield f"event: result\ndata: {json.dumps(payload)}\n\n"
        except Exception as exc:
            if not scan_task.done():
                scan_task.cancel()
            err_payload = {"event": "scan_error", "data": {"error": str(exc)}}
            yield f"event: scan_error\ndata: {json.dumps(err_payload)}\n\n"

    return StreamingResponse(
        _event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/scan/{scan_id}/stream")
async def stream_scan_events(request: Request, scan_id: str, last_event_id: Optional[int] = None):
    sse = get_sse_manager()
    hdr_id = request.headers.get("last-event-id")
    eff_id = last_event_id if last_event_id is not None else (int(hdr_id) if hdr_id and hdr_id.isdigit() else None)
    return StreamingResponse(
        sse.subscribe(scan_id, last_event_id=eff_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/scans/{scan_id}", response_model=ScanResult)
@app.get("/api/scan/{scan_id}", response_model=ScanResult)
async def get_scan(request: Request, scan_id: str):
    sid = getattr(request.state, "session_id", "")
    res = get_scan_result(scan_id, session_id=sid)
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found or expired.")
    return res


@app.post("/api/scan/{scan_id}/retry-ai", response_model=ScanResult)
async def retry_scan_ai(request: Request, scan_id: str):
    _require_ai_configured()
    sid = getattr(request.state, "session_id", "")
    res = get_scan_result(scan_id, session_id=sid)
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    ai_summary, ai_error = await generate_lead_analyst_summary(res)
    res.ai_summary = ai_summary
    res.ai_error = ai_error
    res.tokens_used = get_scan_tokens(scan_id)
    save_scan_result(res, session_id=sid)
    return res


def _recompute_scan_metrics(res: ScanResult, *, persist: bool = True) -> ScanResult:
    score, grade, counts = compute_score_and_grade(res.findings)
    res.score = score
    res.grade = grade
    res.grade_breakdown = build_grade_breakdown(counts, score)
    res.severity_counts = counts
    res.attack_chains = build_attack_chains(res.findings)
    res.roadmap = build_roadmap(res.findings)
    res.business_impact = estimate_business_impact(res.findings, score)
    res.simple_report = build_simple_report(
        score=score, grade=grade, findings=res.findings, business_impact=res.business_impact
    )
    res.compliance_summary = build_compliance_summary(res.findings)
    res.fixed_finding_ids = [f.id for f in res.findings if f.fixed]
    if persist:
        save_scan_result(res)
    return res


@app.post("/api/scan/retry-ai", response_model=ScanResult)
async def stateless_retry_scan_ai(request: Request):
    _require_ai_configured()
    res = await _parse_stateless_scan_result(request)
    ai_summary, ai_error = await generate_lead_analyst_summary(res)
    res.ai_summary = ai_summary
    res.ai_error = ai_error
    res.tokens_used = get_scan_tokens(res.scan_id)
    return sanitize_scan_result(res)


@app.post("/api/scan/findings/{finding_id}/toggle-fix", response_model=ScanResult)
async def stateless_toggle_finding_fix(request: Request, finding_id: str):
    res = await _parse_stateless_scan_result(request)
    if res.previous_score is None:
        res.previous_score = res.score
        res.previous_grade = res.grade
    found = False
    for f in res.findings:
        if f.id == finding_id:
            f.fixed = not f.fixed
            found = True
            break
    if not found:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return _recompute_scan_metrics(res, persist=False)


@app.post("/api/scan/rescan", response_model=ScanResult)
async def stateless_rescan_with_fixes(request: Request):
    res = await _parse_stateless_scan_result(request)
    if res.previous_score is None:
        res.previous_score = res.score
        res.previous_grade = res.grade
    return _recompute_scan_metrics(res, persist=False)


@app.post("/api/scan/{scan_id}/findings/{finding_id}/toggle-fix", response_model=ScanResult)
async def toggle_finding_fix(request: Request, scan_id: str, finding_id: str):
    sid = getattr(request.state, "session_id", "")
    res = get_scan_result(scan_id, session_id=sid)
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if res.previous_score is None:
        res.previous_score = res.score
        res.previous_grade = res.grade
    found = False
    for f in res.findings:
        if f.id == finding_id:
            f.fixed = not f.fixed
            found = True
            break
    if not found:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return _recompute_scan_metrics(res)


@app.post("/api/scans/{scan_id}/rescan", response_model=ScanResult)
@app.post("/api/scan/{scan_id}/rescan", response_model=ScanResult)
async def rescan_with_fixes(request: Request, scan_id: str):
    sid = getattr(request.state, "session_id", "")
    res = get_scan_result(scan_id, session_id=sid)
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if res.previous_score is None:
        res.previous_score = res.score
        res.previous_grade = res.grade
    return _recompute_scan_metrics(res)


@app.post("/api/guide/chat", response_model=GuideChatResponse, dependencies=[Depends(_enforce_1mb_body)])
async def guide_chat(request: Request, req: GuideChatRequest):
    _require_ai_configured()
    sid = getattr(request.state, "session_id", "")
    client_ip = get_client_ip(request)
    try:
        get_rate_limiter().check_chat_rate_limit(client_ip)
    except RateLimitError as exc:
        if not get_settings().serverless:
            add_notification(sid, "rate_limit", str(exc))
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    if req.scan_result is not None:
        scan = sanitize_scan_result(req.scan_result)
    elif req.scan_id:
        scan = get_scan_result(req.scan_id, session_id=sid)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found.")
    else:
        scan = None

    try:
        return await answer_guide_question(scan, req)
    except LLMBudgetError as exc:
        if not get_settings().serverless:
            add_notification(sid, "budget", str(exc), scan_id=req.scan_id or "")
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except LLMError as exc:
        if not get_settings().serverless:
            add_notification(sid, "ai_error", f"AI explanation failed: {exc}", scan_id=req.scan_id or "")
        raise HTTPException(
            status_code=502,
            detail=f"The AI explanation failed: {exc}. Retry",
        ) from exc


@app.post("/api/guide/chat/stream", dependencies=[Depends(_enforce_1mb_body)])
async def guide_chat_stream(request: Request, req: GuideChatRequest):
    _require_ai_configured()
    sid = getattr(request.state, "session_id", "")
    client_ip = get_client_ip(request)
    try:
        get_rate_limiter().check_chat_rate_limit(client_ip)
    except RateLimitError as exc:
        if not get_settings().serverless:
            add_notification(sid, "rate_limit", str(exc))
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    if req.scan_result is not None:
        scan = sanitize_scan_result(req.scan_result)
    elif req.scan_id:
        scan = get_scan_result(req.scan_id, session_id=sid)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found.")
    else:
        scan = None

    return StreamingResponse(
        stream_guide_question(scan, req),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _build_export_response(res: ScanResult, fmt: str, variant: str = "expert") -> Response:
    scan_id = res.scan_id
    if fmt == "json":
        return Response(
            content=export_expert_json(res),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="cyberpowerhouse-{scan_id}.json"'},
        )
    if fmt == "markdown":
        return PlainTextResponse(
            content=render_markdown_report(res),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="cyberpowerhouse-{scan_id}.md"'},
        )
    if fmt == "sarif":
        return Response(
            content=export_sarif(res),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="cyberpowerhouse-{scan_id}.sarif"'},
        )
    if fmt == "sbom":
        return Response(
            content=export_sbom_json(res),
            media_type="application/vnd.cyclonedx+json",
            headers={"Content-Disposition": f'attachment; filename="cyberpowerhouse-{scan_id}-sbom.json"'},
        )
    if fmt == "pdf":
        eff_variant = "simple" if variant == "simple" else "expert"
        pdf_bytes = generate_pdf_bytes(res, variant=eff_variant)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="cyberpowerhouse-{eff_variant}-{scan_id}.pdf"'},
        )
    if fmt == "badge":
        svg = generate_grade_badge_svg(res.grade, res.score)
        return Response(content=svg, media_type="image/svg+xml")
    raise HTTPException(status_code=400, detail=f"Unsupported export format: {fmt}")


@app.post("/api/scan/export/json")
async def stateless_export_json(request: Request):
    return _build_export_response(await _parse_stateless_scan_result(request), "json")


@app.post("/api/scan/export/markdown")
async def stateless_export_md(request: Request):
    return _build_export_response(await _parse_stateless_scan_result(request), "markdown")


@app.post("/api/scan/export/sarif")
async def stateless_export_sarif(request: Request):
    return _build_export_response(await _parse_stateless_scan_result(request), "sarif")


@app.post("/api/scan/export/sbom")
async def stateless_export_sbom(request: Request):
    return _build_export_response(await _parse_stateless_scan_result(request), "sbom")


@app.post("/api/scan/export/pdf")
async def stateless_export_pdf(request: Request, variant: str = "expert"):
    return _build_export_response(await _parse_stateless_scan_result(request), "pdf", variant=variant)


@app.post("/api/scan/badge.svg")
async def stateless_get_badge(request: Request):
    return _build_export_response(await _parse_stateless_scan_result(request), "badge")


@app.get("/api/scan/{scan_id}/export/json")
async def export_json(request: Request, scan_id: str):
    res = get_scan_result(scan_id, session_id=getattr(request.state, "session_id", ""))
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _build_export_response(res, "json")


@app.get("/api/scan/{scan_id}/export/markdown")
async def export_md(request: Request, scan_id: str):
    res = get_scan_result(scan_id, session_id=getattr(request.state, "session_id", ""))
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _build_export_response(res, "markdown")


@app.get("/api/scan/{scan_id}/export/sarif")
async def export_sarif_report(request: Request, scan_id: str):
    res = get_scan_result(scan_id, session_id=getattr(request.state, "session_id", ""))
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _build_export_response(res, "sarif")


@app.get("/api/scan/{scan_id}/export/sbom")
async def export_sbom(request: Request, scan_id: str):
    res = get_scan_result(scan_id, session_id=getattr(request.state, "session_id", ""))
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _build_export_response(res, "sbom")


@app.get("/api/scan/{scan_id}/export/pdf")
async def export_pdf(request: Request, scan_id: str, variant: str = "expert"):
    res = get_scan_result(scan_id, session_id=getattr(request.state, "session_id", ""))
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _build_export_response(res, "pdf", variant=variant)


@app.get("/api/scan/{scan_id}/badge.svg")
async def get_badge(request: Request, scan_id: str):
    res = get_scan_result(scan_id, session_id=getattr(request.state, "session_id", ""))
    if not res:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _build_export_response(res, "badge")
