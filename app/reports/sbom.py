"""CycloneDX SBOM JSON exporter."""
from __future__ import annotations

import json

from app.models import ScanResult


def export_sbom_json(result: ScanResult) -> str:
    """Return formatted CycloneDX JSON SBOM."""
    return json.dumps(result.sbom or {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}, indent=2)
