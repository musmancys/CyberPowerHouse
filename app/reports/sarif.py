"""SARIF 2.1.0 report exporter for GitHub Code Scanning & CI integration."""
from __future__ import annotations

import json

from app.models import ScanResult, Severity


def export_sarif(result: ScanResult) -> str:
    """Convert ScanResult into SARIF 2.1.0 JSON."""
    level_map = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }

    rules = []
    seen_rules = set()
    results_list = []

    for f in result.findings:
        rule_id = f.cwe or f.id
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                }
            )

        loc_parts = f.location.split(":")
        uri = loc_parts[0]
        line = int(loc_parts[1]) if len(loc_parts) > 1 and loc_parts[1].isdigit() else 1

        results_list.append(
            {
                "ruleId": rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.title} — {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, line)},
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CyberPowerHouse",
                        "version": "1.0.0",
                        "rules": rules,
                    }
                },
                "results": results_list,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
