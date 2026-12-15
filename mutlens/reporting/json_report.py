"""JSON report serializer for MutLens."""

from __future__ import annotations

import json

from mutlens.models import AnalysisReport


def format_json(report: AnalysisReport, indent: int = 2) -> str:
    """Serialize AnalysisReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent)
