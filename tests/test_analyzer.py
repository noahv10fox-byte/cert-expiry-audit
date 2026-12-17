from datetime import date
from typing import Any

from cert_expiry_audit.analyzer import analyze
from cert_expiry_audit.parser import parse_text

AS_OF = date(2026, 12, 17)
HEADER = "name,subject,issuer,not_after\n"


def run(rows: list[str], min_severity: str = "low", as_of: date | None = AS_OF) -> dict[str, Any]:
    parsed = parse_text(HEADER + "\n".join(rows) + "\n")
    return analyze(parsed.certificates, as_of=as_of, min_severity=min_severity)


def test_expiry_boundaries_and_self_signed() -> None:
    rows = [
        "expired,CN=expired,CN=CA,2026-12-16",
        "today,CN=today,CN=CA,2026-12-17",
        "soon30,CN=soon30,CN=CA,2027-01-16",
        "watch31,CN=watch31,CN=CA,2027-01-17",
        "watch90,CN=watch90,CN=CA,2027-03-17",
        "ok91,CN=ok91,CN=CA,2027-03-18",
        "self,CN=self,CN=self,2028-01-01",
        "noissuer,CN=noissuer,,2028-01-01",
    ]
    result = run(rows)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["expired"]["count"] == 1
    assert rules["expired"]["severity"] == "high"
    assert rules["expiring_soon"]["count"] == 2
    assert rules["expiring_within_90_days"]["count"] == 2
    assert rules["self_signed"]["count"] == 1
    assert rules["missing_issuer"]["count"] == 1
    assert result["summary"]["certificates"] == 8
    assert result["summary"]["as_of"] == "2026-12-17"
    assert result["summary"]["expired"] == 1
    assert result["summary"]["within_90_days"] == 4
    assert result["findings"][0]["severity"] == "high"
    assert "days=-1" in rules["expired"]["examples"][0]


def test_clean_inventory_and_severity_filter() -> None:
    clean = ["ok,CN=ok,CN=CA,2028-01-01"]
    result = run(clean)
    assert result["findings"] == []
    assert result["summary"]["by_severity"] == {"high": 0, "medium": 0, "low": 0}

    mixed = [
        "expired,CN=expired,CN=CA,2026-12-01",
        "soon,CN=soon,CN=CA,2026-12-20",
        "self,CN=self,CN=self,2028-01-01",
        "watch,CN=watch,CN=CA,2027-02-01",
    ]
    high = run(mixed, "high")
    assert [item["rule"] for item in high["findings"]] == ["expired"]
    medium = run(mixed, "medium")
    assert [item["rule"] for item in medium["findings"]] == [
        "expired",
        "expiring_soon",
        "self_signed",
    ]
    low = run(mixed)
    assert [item["rule"] for item in low["findings"]] == [
        "expired",
        "expiring_soon",
        "self_signed",
        "expiring_within_90_days",
    ]


def test_default_reference_date_case_insensitive_self_signed_and_fallback() -> None:
    result = run(["x,CN=Same,CN=SAME,2028-01-01"], as_of=None)
    assert result["summary"]["as_of"] == date.today().isoformat()
    rules = {item["rule"]: item for item in result["findings"]}
    assert "self_signed" in rules
    assert analyze([])["findings"] == []
    fallback = run(["x,CN=x,CN=CA,2027-01-01"], min_severity="unknown")
    assert [item["rule"] for item in fallback["findings"]] == ["expiring_soon"]
