"""Deterministic diminishing-returns risk scoring, A-F grading, and Fix Roadmap prioritization."""
from __future__ import annotations

import math
from collections import defaultdict

from app.models import Finding, RoadmapItem, Severity

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}


def compute_score_and_grade(findings: list[Finding]) -> tuple[int, str, dict[str, int]]:
    """Compute 0-100 security score using diminishing returns per rule and exponential saturation.

    Purely deterministic: never depends on or waits for any LLM call.
    """
    counts = {s.value: 0 for s in Severity}
    active = [f for f in findings if not f.fixed]
    rule_seen: dict[str, int] = defaultdict(int)
    weighted_sum = 0.0

    for f in active:
        counts[f.severity.value] += 1
        rule_key = f.title.lower().strip()
        idx = rule_seen[rule_key]
        rule_seen[rule_key] += 1
        # Each additional finding of the same rule counts at 50% of the previous one
        weighted_sum += SEVERITY_WEIGHTS[f.severity] * (0.5 ** idx)

    if weighted_sum <= 0:
        score = 100
    else:
        penalty = 88.0 * (1.0 - math.exp(-(weighted_sum ** 0.68) / 22.0))
        score = max(1, min(100, round(100.0 - penalty)))

    if score >= 90 and counts["Critical"] == 0:
        grade = "A"
    elif score >= 80 and counts["Critical"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    return score, grade, counts


def build_grade_breakdown(counts: dict[str, int], score: int) -> str:
    """Return a single plain sentence explaining how findings lowered the score."""
    parts = [
        f"{counts[sev]} {sev}"
        for sev in ("Critical", "High", "Medium", "Low")
        if counts.get(sev, 0) > 0
    ]
    lost = 100 - score
    if not parts or lost <= 0:
        return "No active security issues lowered the score."
    return f"{', '.join(parts)} lowered the score by {lost} points."


def build_roadmap(findings: list[Finding]) -> list[RoadmapItem]:
    """Group active findings into Fix Now / This Week / Later."""
    roadmap: list[RoadmapItem] = []
    for f in findings:
        if f.fixed:
            continue
        if f.severity in {Severity.CRITICAL, Severity.HIGH}:
            bucket = "Fix Now"
            reason = "High exploitability or direct data/account compromise risk."
            effort = "15-45 min"
        elif f.severity == Severity.MEDIUM:
            bucket = "This Week"
            reason = "Reduces attack surface and blocks common chaining paths."
            effort = "30-90 min"
        else:
            bucket = "Later"
            reason = "Defense-in-depth hardening and best-practice hygiene."
            effort = "15-30 min"

        roadmap.append(
            RoadmapItem(
                bucket=bucket,
                finding_id=f.id,
                title=f.title,
                severity=f.severity,
                effort=effort,
                reason=reason,
            )
        )
    return roadmap
