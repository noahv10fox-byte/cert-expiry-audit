"""Command line interface for cert-expiry-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import Any

from cert_expiry_audit import __version__
from cert_expiry_audit.analyzer import analyze
from cert_expiry_audit.parser import ParsedInventory, merge, parse_text


def iso_date(value: str) -> date:
    """Parse an ISO calendar date for argparse."""

    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid date: {value!r}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cert-expiry-audit",
        description="Audit TLS certificate inventory CSV files for expiry and self-signed certs.",
    )
    parser.add_argument("files", nargs="+", help="Certificate inventory CSV files to audit.")
    parser.add_argument(
        "--as-of",
        type=iso_date,
        default=None,
        help="Reference date in YYYY-MM-DD format (default: today, UTC).",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="low",
        help="Only report findings at or above this severity (default: low).",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status 1 when at least one finding is reported.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['certificates']} certificate(s), "
        f"{summary['malformed_lines']} malformed line(s), as of {summary['as_of']}."
    ]
    if not result["findings"]:
        lines.append("No certificate issues found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        examples = f" examples={' | '.join(item['examples'])}" if item["examples"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['rule']} ({item['count']}): "
            f"{item['message']}{examples}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    parsed = ParsedInventory()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        merge(parsed, parse_text(text, source=raw_path))
    result = analyze(parsed.certificates, as_of=args.as_of, min_severity=args.min_severity)
    result["summary"]["files_scanned"] = scanned
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    result["errors"] = errors
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render_text(result))
    if scanned == 0 and errors:
        return 2
    if args.fail_on_findings and result["findings"]:
        return 1
    return 0
