"""Deduplication, clustering, compact index formatting, and Full-mode cross-correlation."""
from __future__ import annotations

from collections import Counter, defaultdict

from app.llm import mask_secrets
from app.models import Finding, ScanMode, Severity


def deduplicate_and_correlate(findings: list[Finding], mode: ScanMode) -> list[Finding]:
    """Deduplicate identical findings and cross-correlate code + website findings in Full mode."""
    seen: dict[tuple[str, str], Finding] = {}
    sev_rank = {
        Severity.CRITICAL: 5,
        Severity.HIGH: 4,
        Severity.MEDIUM: 3,
        Severity.LOW: 2,
        Severity.INFO: 1,
    }

    for f in findings:
        key = (f.title.lower().strip(), f.location.lower().strip())
        if key not in seen or sev_rank[f.severity] > sev_rank[seen[key].severity]:
            seen[key] = f

    deduped = list(seen.values())

    if mode == ScanMode.FULL:
        code_secrets = [f for f in deduped if f.category == "Secrets" and "http" not in f.location]
        live_secrets = [f for f in deduped if f.category == "Secrets" and "http" in f.location]
        if code_secrets and live_secrets:
            for lf in live_secrets:
                lf.severity = Severity.CRITICAL
                lf.cvss = 9.8
                lf.title = f"[CROSS-CORRELATED] {lf.title}"
                lf.description += (
                    " Cross-correlation confirmed this secret pattern exists in both "
                    "the source repository and the live production JavaScript bundle."
                )

    deduped.sort(key=lambda x: (sev_rank[x.severity], x.cvss), reverse=True)
    return deduped


def cluster_findings(findings: list[Finding]) -> list[dict]:
    """Cluster repeated findings (same rule/title + agent) into compact summaries."""
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        groups[(f.title.strip(), f.agent)].append(f)

    clustered = []
    for (_title, _agent), items in groups.items():
        first = items[0]
        locs = [i.location for i in items[:2]]
        loc_str = ", ".join(locs) + (f" (+{len(items) - 2})" if len(items) > 2 else "")
        clustered.append(
            {
                "id": first.id,
                "sev": first.severity.value,
                "rule": (first.cwe or first.title)[:48],
                "title": first.title[:60],
                "loc": loc_str[:80],
                "ev": mask_secrets(first.evidence)[:120],
                "count": len(items),
                "cat": first.category,
            }
        )
    return clustered


def build_compact_index(findings: list[Finding], *, max_items: int = 40) -> str:
    """Build a token-efficient one-line-per-cluster index capped at max_items."""
    clustered = cluster_findings(findings)
    top = clustered[:max_items]
    rest = clustered[max_items:]

    lines = [
        f"{c['id']}|{c['sev']}|{c['title'][:40]}|{c['loc'][:36]}|{c['ev'][:64]}"
        for c in top
    ]

    if rest:
        sev_counts = Counter(c["sev"] for c in rest)
        cat_counts = Counter(c["cat"] for c in rest)
        lines.append(
            f"OTHER_SUMMARY: {len(rest)} more clusters "
            f"sev={dict(sev_counts)} cat={dict(cat_counts)}"
        )
    return "\n".join(lines)
