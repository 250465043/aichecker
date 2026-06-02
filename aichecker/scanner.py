from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .models import Finding, ScanResult
from .rules import evaluate_record


RISK_ACTIONS = {
    "none": "allow",
    "low": "allow_with_log",
    "medium": "review",
    "high": "require_approval",
    "critical": "block",
}


def load_jsonl(path: str | Path) -> Iterable[dict[str, Any]]:
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"{path}:{line_no}: expected a JSON object")
            record.setdefault("_line", line_no)
            yield record


def scan_records(records: Iterable[dict[str, Any]]) -> list[ScanResult]:
    return [scan_record(record) for record in records]


def scan_record(record: dict[str, Any]) -> ScanResult:
    findings = tuple(evaluate_record(record))
    score = _score_findings(findings)
    risk = _risk_from_score(score, findings)
    return ScanResult(
        record_id=_record_id(record),
        risk=risk,
        score=score,
        action=RISK_ACTIONS[risk],
        findings=findings,
        raw=record,
    )


def results_to_dict(results: Iterable[ScanResult]) -> list[dict[str, Any]]:
    return [
        {
            "id": result.record_id,
            "risk": result.risk,
            "score": result.score,
            "action": result.action,
            "findings": [
                {
                    "rule_id": finding.rule_id,
                    "category": finding.category,
                    "severity": finding.severity,
                    "score": finding.score,
                    "evidence": finding.evidence,
                    "recommendation": finding.recommendation,
                    "fields": list(finding.fields),
                }
                for finding in result.findings
            ],
        }
        for result in results
    ]


def _score_findings(findings: tuple[Finding, ...]) -> int:
    if not findings:
        return 0
    total = sum(finding.score for finding in findings)
    return min(100, total)


def _risk_from_score(score: int, findings: tuple[Finding, ...]) -> str:
    if any(finding.severity == "critical" for finding in findings):
        return "critical"
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _record_id(record: dict[str, Any]) -> str:
    for key in ("id", "request_id", "trace_id", "event_id"):
        if record.get(key):
            return str(record[key])
    if record.get("_line"):
        return f"line-{record['_line']}"
    return "unknown"
