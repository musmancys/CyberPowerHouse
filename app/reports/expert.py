"""Expert JSON report helper."""
from __future__ import annotations

from app.models import ScanResult


def export_expert_json(result: ScanResult) -> str:
    """Return formatted JSON of the full ScanResult."""
    return result.model_dump_json(indent=2)
