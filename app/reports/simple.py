"""Simple Report (zero-jargon English/Urdu) and Compliance View builder."""
from __future__ import annotations

from collections import Counter
from typing import Any

from app.models import BusinessImpact, Finding, ScanResult, Severity


def build_simple_report(
    *,
    score: int,
    grade: str,
    findings: list[Finding],
    business_impact: BusinessImpact,
) -> dict[str, Any]:
    """Generate a plain-language report with top 3 actions in English & Urdu."""
    active = [f for f in findings if not f.fixed]
    top3 = active[:3]

    top_actions_en = []
    top_actions_ur = []
    for idx, f in enumerate(top3, start=1):
        top_actions_en.append(
            {
                "rank": idx,
                "finding_id": f.id,
                "title": f.title,
                "what_happens": f.impact,
                "what_to_do": f.remediation.splitlines()[0],
            }
        )
        top_actions_ur.append(
            {
                "rank": idx,
                "finding_id": f.id,
                "title": f.title,
                "what_happens": f"خطرہ: {f.severity.value} — {f.impact}",
                "what_to_do": f"حل: {f.remediation.splitlines()[0]}",
            }
        )

    if grade in {"A", "B"}:
        headline_en = "Looking solid! Just a few items to polish."
        headline_ur = "بہت اچھا! صرف چند چھوٹی چیزیں بہتر کرنی ہیں۔"
    elif grade == "C":
        headline_en = "Needs attention before you launch to real users."
        headline_ur = "حقیقی صارفین تک لانچ کرنے سے پہلے توجہ کی ضرورت ہے۔"
    else:
        headline_en = "Action needed now: critical or high-risk gaps were found."
        headline_ur = "فوری کارروائی ضروری ہے: سنگین سیکیورٹی خطرات پائے گئے ہیں۔"

    return {
        "score": score,
        "grade": grade,
        "headline_en": headline_en,
        "headline_ur": headline_ur,
        "what_this_means_en": business_impact.plain_summary,
        "what_this_means_ur": business_impact.plain_summary_ur,
        "estimated_exposure_usd": business_impact.estimated_exposure_usd,
        "disclaimer": business_impact.disclaimer,
        "top_actions_en": top_actions_en,
        "top_actions_ur": top_actions_ur,
        "total_issues": len(active),
    }


def build_compliance_summary(findings: list[Finding]) -> dict[str, Any]:
    """Map findings to OWASP Top 10, CWE Top 25, ASVS, and ISO 27001 / PCI-DSS / GDPR relevance."""
    active = [f for f in findings if not f.fixed]
    owasp_counts = Counter(f.owasp for f in active if f.owasp)
    cwe_counts = Counter(f.cwe for f in active if f.cwe)

    gdpr_hits = [f.id for f in active if f.category in {"Privacy & GDPR", "Privacy & Logging", "Secrets"}]
    pci_hits = [f.id for f in active if f.category in {"Transport Security", "Cookies & Sessions", "Secrets", "Code Security"}]
    iso_hits = [f.id for f in active if f.severity in {Severity.CRITICAL, Severity.HIGH}]

    return {
        "owasp_breakdown": dict(owasp_counts.most_common(10)),
        "cwe_breakdown": dict(cwe_counts.most_common(12)),
        "frameworks": {
            "GDPR": {
                "status": "Review Needed" if gdpr_hits else "Aligned",
                "related_count": len(gdpr_hits),
                "note": "Focuses on PII logging, cookie consent, and credential protection (Art. 32).",
            },
            "PCI-DSS": {
                "status": "Action Needed" if pci_hits else "Aligned",
                "related_count": len(pci_hits),
                "note": "Requires strong TLS, secure cookies, secret hygiene, and injection prevention (Req. 4, 6).",
            },
            "ISO 27001": {
                "status": "Action Needed" if iso_hits else "Aligned",
                "related_count": len(iso_hits),
                "note": "Annex A.8/A.14 secure coding, vulnerability management, and access control.",
            },
        },
    }


def render_markdown_report(result: ScanResult) -> str:
    """Export a clean Markdown report for GitHub PRs or docs."""
    lines = [
        f"# CyberPowerHouse Security Report — `{result.target_label}`",
        "",
        f"- **Scan ID:** `{result.scan_id}`",
        f"- **Timestamp:** `{result.created_at}`",
        f"- **Grade:** **{result.grade}** ({result.score}/100)",
        f"- **Mode:** `{result.mode.value}` | Verified Owner: `{result.verified_owner}`",
        "",
        "## Summary",
        result.simple_report.get("what_this_means_en", ""),
        "",
        "## Findings",
    ]
    for f in result.findings:
        status = "FIXED" if f.fixed else f.severity.value
        lines.append(f"### [{status}] {f.title} (`{f.id}`)")
        lines.append(f"- **Agent:** {f.agent} | **Location:** `{f.location}` | **CWE:** `{f.cwe or 'N/A'}` | **OWASP:** `{f.owasp or 'N/A'}`")
        if f.evidence:
            lines.append(f"- **Evidence (masked):** `{f.evidence}`")
        lines.append(f"- **Impact:** {f.impact}")
        lines.append(f"- **Remediation:** {f.remediation}")
        lines.append("")
    return "\n".join(lines)
