"""Parse TLS certificate inventory CSV files."""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import date

REQUIRED_COLUMNS = ("name", "subject", "issuer", "not_after")


@dataclass(frozen=True)
class Certificate:
    """One certificate inventory row."""

    source: str
    line: int
    name: str
    subject: str
    issuer: str
    not_after: date


@dataclass
class ParsedInventory:
    """Certificates and malformed rows from one or more files."""

    certificates: list[Certificate] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def _parse_date(value: str) -> date | None:
    text = value.strip()
    if len(text) < 10:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def parse_text(text: str, source: str = "<stdin>") -> ParsedInventory:
    """Parse CSV text with name, subject, issuer and not_after columns."""

    parsed = ParsedInventory()
    reader = csv.reader(text.splitlines())
    header: list[str] | None = None
    indexes: dict[str, int] = {}
    line_offset = 0
    for row in reader:
        line_no = reader.line_num + line_offset
        if not row or not any(cell.strip() for cell in row):
            continue
        if header is None:
            header = [cell.strip().lower() for cell in row]
            missing = [name for name in REQUIRED_COLUMNS if name not in header]
            if missing:
                parsed.malformed_lines.append(
                    (source, line_no, f"missing columns: {', '.join(missing)}")
                )
                return parsed
            indexes = {name: header.index(name) for name in REQUIRED_COLUMNS}
            continue
        if len(row) != len(header):
            parsed.malformed_lines.append((source, line_no, ",".join(row)[:200]))
            continue
        name = row[indexes["name"]].strip()
        subject = row[indexes["subject"]].strip()
        issuer = row[indexes["issuer"]].strip()
        not_after = _parse_date(row[indexes["not_after"]])
        if not name or not subject or not_after is None:
            parsed.malformed_lines.append((source, line_no, ",".join(row)[:200]))
            continue
        parsed.certificates.append(
            Certificate(
                source=source,
                line=line_no,
                name=name,
                subject=subject,
                issuer=issuer,
                not_after=not_after,
            )
        )
    if header is None:
        parsed.malformed_lines.append((source, 1, "empty document"))
    return parsed


def merge(parsed: ParsedInventory, other: ParsedInventory) -> None:
    """Append certificates and malformed rows from another parsed file."""

    parsed.certificates.extend(other.certificates)
    parsed.malformed_lines.extend(other.malformed_lines)
