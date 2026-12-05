"""BaseAgent interface and shared finding helpers."""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator

from app.llm import mask_secrets
from app.models import Confidence, Finding, ScanTarget, Severity


class BaseAgent(ABC):
    """Shared interface for all 6 CyberPowerHouse specialist agents."""

    name: str = "BaseAgent"
    display_name: str = "Base Agent"
    description: str = ""
    supports_code: bool = True
    supports_website: bool = True

    def is_relevant(self, target: ScanTarget) -> bool:
        has_code = bool(target.code_dir)
        has_web = bool(target.target_url)
        return (self.supports_code and has_code) or (self.supports_website and has_web)

    @abstractmethod
    async def run(self, target: ScanTarget) -> list[Finding]:
        """Run analysis on relevant parts of ScanTarget and return Findings."""
        raise NotImplementedError

    def make_finding(
        self,
        *,
        title: str,
        severity: Severity,
        location: str,
        description: str,
        impact: str,
        remediation: str,
        evidence: str = "",
        cvss: float | None = None,
        confidence: Confidence = Confidence.HIGH,
        cwe: str = "",
        cve: str = "",
        owasp: str = "",
        asvs: str = "",
        exploit_scenario: str = "",
        fix_diff: str = "",
        references: list[str] | None = None,
        category: str = "General",
    ) -> Finding:
        default_cvss = {
            Severity.CRITICAL: 9.4,
            Severity.HIGH: 7.8,
            Severity.MEDIUM: 5.5,
            Severity.LOW: 3.1,
            Severity.INFO: 0.0,
        }[severity]
        raw_key = f"{self.name}:{title}:{location}"
        fid = f"{self.name[:3].upper()}-{hashlib.sha1(raw_key.encode('utf-8')).hexdigest()[:8]}"
        return Finding(
            id=fid,
            agent=self.name,
            title=title,
            severity=severity,
            cvss=cvss if cvss is not None else default_cvss,
            confidence=confidence,
            cwe=cwe,
            cve=cve,
            owasp=owasp,
            asvs=asvs,
            location=location,
            evidence=mask_secrets(evidence)[:400],
            description=description,
            impact=impact,
            exploit_scenario=exploit_scenario,
            remediation=remediation,
            fix_diff=fix_diff,
            references=references or [],
            category=category,
        )


def iter_code_files(code_dir: str | None) -> Iterator[tuple[Path, str]]:
    """Safely iterate over text files in code_dir without following symlinks."""
    if not code_dir:
        return
    root = Path(code_dir)
    if not root.exists():
        return
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            rel = path.relative_to(root).as_posix()
            # Skip binary/large files > 512KB
            if path.stat().st_size > 512 * 1024:
                continue
            yield path, rel
        except Exception:
            continue
