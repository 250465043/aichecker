from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from .scanner import load_jsonl, results_to_dict, scan_records


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            results = scan_records(load_jsonl(args.path))
            if args.format == "json":
                print(json.dumps(results_to_dict(results), ensure_ascii=False, indent=2))
            else:
                print(format_text_report(results))
            if args.fail_on and any(_risk_at_least(result.risk, args.fail_on) for result in results):
                return 2
            return 0
        parser.print_help()
        return 1
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aichecker",
        description="Scan AI API JSONL logs for risky behavior.",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="scan a JSONL log file")
    scan.add_argument("path", help="JSONL file containing AI API events")
    scan.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="report format",
    )
    scan.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        help="exit with code 2 when any record reaches this risk level",
    )
    return parser


def format_text_report(results) -> str:
    rows = list(results)
    if not rows:
        return "No records found."

    lines = ["AI API Risk Scan", "================", ""]
    for result in rows:
        lines.append(f"[{result.risk.upper():8}] score={result.score:3} action={result.action:16} id={result.record_id}")
        if not result.findings:
            lines.append("  - no findings")
        for finding in result.findings:
            lines.append(f"  - {finding.rule_id} ({finding.severity}, {finding.category})")
            lines.append(f"    evidence: {finding.evidence}")
            lines.append(f"    next: {finding.recommendation}")
        lines.append("")
    return "\n".join(lines).rstrip()


def _risk_at_least(actual: str, threshold: str) -> bool:
    order = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    return order[actual] >= order[threshold]
