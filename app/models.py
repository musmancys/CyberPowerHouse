"""Core Pydantic data models for CyberPowerHouse."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class ScanMode(str, Enum):
    CODE = "code"
    WEBSITE = "website"
    FULL = "full"


class Finding(BaseModel):
    id: str
    agent: str
    title: str
    severity: Severity
    cvss: float = Field(ge=0.0, le=10.0, default=5.0)
    confidence: Confidence = Confidence.HIGH
    cwe: str = ""
    cve: str = ""
    owasp: str = ""
    asvs: str = ""
    location: str
    evidence: str = ""  # Always masked before storage/display
    description: str
    impact: str
    exploit_scenario: str = ""
    remediation: str
    fix_diff: str = ""
    references: list[str] = Field(default_factory=list)
    category: str = "General"
    fixed: bool = False


class CookieInfo(BaseModel):
    name: str
    domain: str = ""
    path: str = "/"
    secure: bool = False
    httponly: bool = False
    samesite: str = "None/Unset"
    prefix: str = ""
    expires: str = "Session"
    persistent: bool = False
    size: int = 0
    classification: str = "Unknown"  # Session/Auth, JWT, Tracking, Preference
    jwt_issues: list[str] = Field(default_factory=list)
    third_party: bool = False
    risk: Severity = Severity.INFO
    issues: list[str] = Field(default_factory=list)
    fix: str = ""


class HeaderScoreItem(BaseModel):
    name: str
    present: bool
    value: str = ""
    grade: str = "F"  # A-F
    status: str = "Missing"  # Good, Weak, Missing
    explanation: str = ""
    recommendation: str = ""


class AttackChainStep(BaseModel):
    step: int
    phase: Literal["Entry", "Foothold", "Pivot", "Impact"]
    title: str
    detail: str
    finding_ids: list[str] = Field(default_factory=list)


class AttackChain(BaseModel):
    id: str
    title: str
    severity: Severity
    narrative: str
    steps: list[AttackChainStep] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)


class StrideRow(BaseModel):
    category: str
    threat: str
    affected_assets: str
    mitigation: str
    severity: Severity


class ThreatModel(BaseModel):
    stride: list[StrideRow] = Field(default_factory=list)
    dfd_mermaid: str = ""
    trust_boundaries: list[str] = Field(default_factory=list)


class RoadmapItem(BaseModel):
    bucket: Literal["Fix Now", "This Week", "Later"]
    finding_id: str
    title: str
    severity: Severity
    effort: str = "Low"
    reason: str = ""


class BusinessImpact(BaseModel):
    disclaimer: str = (
        "Rough educational estimate based on common industry incident patterns, "
        "not a financial audit or guarantee."
    )
    estimated_exposure_usd: str = "$0 - $5,000"
    risk_level: str = "Low"
    plain_summary: str = ""
    plain_summary_ur: str = ""
    consequences: list[str] = Field(default_factory=list)


class AgentStatus(BaseModel):
    name: str
    display_name: str
    status: Literal["pending", "running", "completed", "skipped", "failed"] = "pending"
    findings_count: int = 0
    duration_ms: int = 0
    message: str = ""


class ScanTarget(BaseModel):
    mode: ScanMode
    code_dir: Optional[str] = None
    target_url: Optional[str] = None
    verified_owner: bool = False
    verification_method: Optional[str] = None
    is_sample: bool = False
    target_label: str = ""
    files_count: int = 0
    # Artifacts populated during scan for cross-agent & report use
    crawled_pages: list[dict[str, Any]] = Field(default_factory=list)
    collected_cookies: list[CookieInfo] = Field(default_factory=list)
    header_scorecard: list[HeaderScoreItem] = Field(default_factory=list)
    headers_grade: str = "N/A"
    tls_info: dict[str, Any] = Field(default_factory=dict)
    tech_stack: list[str] = Field(default_factory=list)
    sbom: dict[str, Any] = Field(default_factory=dict)
    live_js_snippets: list[dict[str, str]] = Field(default_factory=list)


class ScanResult(BaseModel):
    scan_id: str
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    mode: ScanMode
    target_label: str
    verified_owner: bool = False
    score: int = 100
    grade: str = "A"
    severity_counts: dict[str, int] = Field(default_factory=dict)
    agents: list[AgentStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    cookies: list[CookieInfo] = Field(default_factory=list)
    header_scorecard: list[HeaderScoreItem] = Field(default_factory=list)
    headers_grade: str = "N/A"
    tls_info: dict[str, Any] = Field(default_factory=dict)
    tech_stack: list[str] = Field(default_factory=list)
    attack_chains: list[AttackChain] = Field(default_factory=list)
    threat_model: ThreatModel = Field(default_factory=ThreatModel)
    roadmap: list[RoadmapItem] = Field(default_factory=list)
    business_impact: BusinessImpact = Field(default_factory=BusinessImpact)
    simple_report: dict[str, Any] = Field(default_factory=dict)
    compliance_summary: dict[str, Any] = Field(default_factory=dict)
    sbom: dict[str, Any] = Field(default_factory=dict)
    ai_summary: str = ""
    ai_error: Optional[str] = None
    tokens_used: int = 0
    answered_by_model: str = ""
    fallback_note: str = ""
    grade_breakdown: str = ""
    console_logs: list[dict[str, str]] = Field(default_factory=list)
    previous_score: Optional[int] = None
    previous_grade: Optional[str] = None
    fixed_finding_ids: list[str] = Field(default_factory=list)


class ChatTurn(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class GuideChatRequest(BaseModel):
    scan_id: Optional[str] = None
    scan_result: Optional[ScanResult] = None
    message: str = Field(min_length=1, max_length=2000)
    finding_id: Optional[str] = None
    language: Literal["en", "ur"] = "en"
    explain_simple: bool = False
    history: list[ChatTurn] = Field(default_factory=list)


class GuideChatResponse(BaseModel):
    reply: str
    diff_snippet: str = ""
    pr_description: str = ""
    referenced_finding_ids: list[str] = Field(default_factory=list)
