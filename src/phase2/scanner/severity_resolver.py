"""Resolve finding severity from configured base severity and evidence quality."""

from __future__ import annotations

from typing import Optional

from src.phase2.models.test_result import Severity

_SEVERITY_ORDER = [
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]
_EVIDENCE_ADJUSTMENT = {
    "confirmed": 0,
    "likely": -1,
    "inconclusive": -2,
    "none": None,
}


def resolve_severity(
    base_severity: Severity, evidence_strength: str
) -> Optional[Severity]:
    adjustment = _EVIDENCE_ADJUSTMENT.get(evidence_strength)
    if adjustment is None:
        return None
    final_index = max(0, _SEVERITY_ORDER.index(base_severity) + adjustment)
    return _SEVERITY_ORDER[final_index]
