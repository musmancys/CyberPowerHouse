"""STRIDE threat model and Mermaid Data-Flow Diagram generator."""
from __future__ import annotations

from app.models import Finding, ScanTarget, Severity, StrideRow, ThreatModel


def build_threat_model(target: ScanTarget, findings: list[Finding]) -> ThreatModel:
    """Generate a STRIDE threat model table and Mermaid DFD based on target and findings."""
    has_web = bool(target.target_url)
    has_code = bool(target.code_dir)

    stride = [
        StrideRow(
            category="Spoofing",
            threat="Session/JWT hijacking or missing auth on endpoints",
            affected_assets="Login forms, session cookies, API auth",
            mitigation="Enforce HTTPS, HttpOnly/Secure/SameSite cookies, and strict JWT signature verification.",
            severity=Severity.HIGH if any(f.category in {"Cookies & Sessions", "Authentication"} for f in findings) else Severity.LOW,
        ),
        StrideRow(
            category="Tampering",
            threat="SQL/Command injection or third-party script tampering",
            affected_assets="Database queries, subprocess calls, external CDN scripts",
            mitigation="Use parameterized queries, safe subprocess args, and SRI hashes on external scripts.",
            severity=Severity.CRITICAL if any("Injection" in f.title for f in findings) else Severity.LOW,
        ),
        StrideRow(
            category="Repudiation",
            threat="Insufficient audit logging or sensitive PII leaked into logs",
            affected_assets="Application logs, auth events",
            mitigation="Log security events with user IDs/timestamps while redacting passwords and tokens.",
            severity=Severity.MEDIUM if any(f.category == "Privacy & Logging" for f in findings) else Severity.LOW,
        ),
        StrideRow(
            category="Information Disclosure",
            threat="Hardcoded API keys, exposed .env/.git, source maps, or HTTP cleartext",
            affected_assets="Source repo, .env, JS bundles, HTTP traffic",
            mitigation="Move secrets to environment variables, disable prod source maps, enforce TLS 1.2+.",
            severity=Severity.CRITICAL if any(f.category == "Secrets" for f in findings) else Severity.MEDIUM,
        ),
        StrideRow(
            category="Denial of Service",
            threat="Missing rate limits, vulnerable dependencies, or unvalidated uploads",
            affected_assets="Public endpoints, file uploaders, third-party libs",
            mitigation="Enforce per-IP rate limits, file size caps, and patch outdated dependencies.",
            severity=Severity.MEDIUM,
        ),
        StrideRow(
            category="Elevation of Privilege",
            threat="Privileged containers, root Dockerfile user, or AI prompt injection",
            affected_assets="Containers, CI/CD workflows, LLM agent tools",
            mitigation="Run containers as non-root, isolate untrusted LLM input, and restrict IAM/agent scopes.",
            severity=Severity.HIGH if any(f.category in {"Infrastructure", "AI/LLM Security"} for f in findings) else Severity.LOW,
        ),
    ]

    if has_web and has_code:
        dfd = (
            "flowchart LR\n"
            "  User[Browser / User] -->|HTTPS + Cookies| WebApp[Web Frontend & API]\n"
            "  WebApp -->|Parameterized Queries| DB[(Database)]\n"
            "  WebApp -->|Env Secrets| ExtAPI[External / AI APIs]\n"
            "  Repo[Source Code & IaC] -->|CI/CD Build| WebApp"
        )
    elif has_web:
        dfd = (
            "flowchart LR\n"
            "  User[Browser / User] -->|HTTP/HTTPS + Cookies| WebApp[Target Website]\n"
            "  WebApp -->|Third-Party Scripts| CDN[External CDNs]\n"
            "  WebApp -->|Auth & Forms| Backend[Origin Server]"
        )
    else:
        dfd = (
            "flowchart LR\n"
            "  Input[User Input / Files] -->|Validation Boundary| App[Application Code]\n"
            "  App -->|Queries| DB[(Data Store)]\n"
            "  App -->|Env Vars| Secrets[External APIs / LLMs]"
        )

    return ThreatModel(
        stride=stride,
        dfd_mermaid=dfd,
        trust_boundaries=[
            "Browser <-> Web Server (TLS, CSP, Cookies)",
            "User Input <-> Application Logic / LLM Prompt",
            "Application <-> Database / OS Subprocess",
            "Source Repository <-> Production Environment Secrets",
        ],
    )
