"""Heuristic expiry checks for TLS certificate inventories."""

from __future__ import annotations

from datetime import date
from typing import Any

from cert_expiry_audit.parser import Certificate

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
SOON_DAYS = 30
WATCH_DAYS = 90


def analyze(
    certificates: list[Certificate],
    as_of: date | None = None,
    min_severity: str = "low",
) -> dict[str, Any]:
    """Analyze certificate expiry relative to a reference date."""

    reference = as_of or date.today()
    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    expired = 0
    within_90 = 0

    def hit(rule: str, item: Certificate, detail: str) -> None:
        counts[rule] = counts.get(rule, 0) + 1
        bucket = examples.setdefault(rule, [])
        if len(bucket) < 3:
            bucket.append(f"line {item.line}: {item.name} {detail}")

    for item in certificates:
        days = (item.not_after - reference).days
        detail = f"(not_after={item.not_after.isoformat()}, days={days})"
        if days < 0:
            expired += 1
            hit("expired", item, detail)
        elif days <= SOON_DAYS:
            within_90 += 1
            hit("expiring_soon", item, detail)
        elif days <= WATCH_DAYS:
            within_90 += 1
            hit("expiring_within_90_days", item, detail)
        if item.issuer and item.issuer.lower() == item.subject.lower():
            hit("self_signed", item, f"(subject={item.subject})")
        if not item.issuer:
            hit("missing_issuer", item, "(issuer is empty)")

    meta = {
        "expired": ("high", "certificate has expired"),
        "expiring_soon": ("medium", "certificate expires within 30 days"),
        "self_signed": ("medium", "certificate subject equals issuer"),
        "expiring_within_90_days": ("low", "certificate expires within 90 days"),
        "missing_issuer": ("low", "certificate issuer is empty"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule_name, count in counts.items():
        severity, message = meta[rule_name]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule_name,
                "severity": severity,
                "count": count,
                "examples": examples[rule_name],
                "message": message,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding["severity"]] += 1
        by_rule[finding["rule"]] = finding["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "certificates": len(certificates),
            "as_of": reference.isoformat(),
            "expired": expired,
            "within_90_days": within_90,
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
