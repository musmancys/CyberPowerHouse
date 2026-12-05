"""CLI / CI scanner for CyberPowerHouse."""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from app.models import ScanMode, ScanTarget, Severity
from app.orchestrator import execute_scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cyberpowerhouse",
        description="CyberPowerHouse CLI / CI security scanner",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan_p = sub.add_parser("scan", help="Scan a local directory or file")
    scan_p.add_argument("path", help="Path to source code directory")
    scan_p.add_argument(
        "--fail-on",
        default="High",
        choices=["Critical", "High", "Medium", "Low"],
        help="Exit non-zero if findings at or above this severity exist (default: High)",
    )

    args = parser.parse_args(argv)
    if args.command == "scan":
        target_path = Path(args.path).resolve()
        if not target_path.exists():
            print(f"Error: path not found: {target_path}", file=sys.stderr)
            return 2

        target = ScanTarget(
            mode=ScanMode.CODE,
            code_dir=str(target_path),
            is_sample=True,  # do not delete user's local directory
            target_label=target_path.name,
        )
        result = asyncio.run(execute_scan(target, cleanup_temp=False))

        print(f"\n=== CyberPowerHouse Scan Summary: {result.target_label} ===")
        print(f"Grade: {result.grade} | Score: {result.score}/100 | Findings: {len(result.findings)}")
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            print(f"  {sev:8s}: {result.severity_counts.get(sev, 0)}")

        print("\nTop Findings:")
        for f in result.findings[:10]:
            print(f"  [{f.severity.value}] {f.title} ({f.location})")

        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        threshold = order[Severity(args.fail_on)]
        has_fail = any(order[f.severity] >= threshold for f in result.findings)
        return 1 if has_fail else 0

    return 0
