from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    score: int
    evidence: str
    recommendation: str
    fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    record_id: str
    risk: str
    score: int
    action: str
    findings: tuple[Finding, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)


SEVERITY_WEIGHTS = {
    "low": 10,
    "medium": 25,
    "high": 45,
    "critical": 65,
}
