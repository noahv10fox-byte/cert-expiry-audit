from datetime import date

from cert_expiry_audit.parser import ParsedInventory, merge, parse_text

CSV = """name,subject,issuer,not_after
prod.example.com,CN=prod.example.com,CN=Example CA,2027-01-15
api.example.com,CN=api.example.com,CN=Example CA,2027-02-20T12:30:00Z
"""


def test_parse_valid_rows_dates_and_blank_lines() -> None:
    parsed = parse_text("\n" + CSV + "\n\n", source="certs.csv")
    assert [(c.line, c.name, c.subject, c.issuer, c.not_after) for c in parsed.certificates] == [
        (3, "prod.example.com", "CN=prod.example.com", "CN=Example CA", date(2027, 1, 15)),
        (4, "api.example.com", "CN=api.example.com", "CN=Example CA", date(2027, 2, 20)),
    ]
    assert parsed.malformed_lines == []


def test_parse_reordered_case_insensitive_header_and_extra_columns() -> None:
    text = " NOT_AFTER , Issuer ,Name,subject,comment\n2027-03-01,CA,one,CN=one,note\n"
    parsed = parse_text(text, source="certs.csv")
    assert len(parsed.certificates) == 1
    assert parsed.certificates[0].name == "one"
    assert parsed.certificates[0].not_after == date(2027, 3, 1)
    assert parsed.malformed_lines == []


def test_parse_missing_columns_and_malformed_rows() -> None:
    missing = parse_text("name,subject\none,CN=one\n", source="bad.csv")
    assert missing.certificates == []
    assert missing.malformed_lines == [("bad.csv", 1, "missing columns: issuer, not_after")]

    text = "\n".join(
        [
            "name,subject,issuer,not_after",
            "too,few,columns",
            ",CN=no-name,CA,2027-01-01",
            "no-subject,,CA,2027-01-01",
            "bad-date,CN=x,CA,01/02/2027",
            "short-date,CN=x,CA,2027-1",
            "good,CN=good,,2027-01-01",
            "bad-month,CN=x,CA,2027-13-01",
        ]
    )
    parsed = parse_text(text, source="mixed.csv")
    assert [c.name for c in parsed.certificates] == ["good"]
    assert parsed.certificates[0].issuer == ""
    assert [item[1] for item in parsed.malformed_lines] == [2, 3, 4, 5, 6, 8]


def test_empty_document_and_merge() -> None:
    assert parse_text("", "empty").malformed_lines == [("empty", 1, "empty document")]
    assert parse_text("\n\n", "empty").malformed_lines == [("empty", 1, "empty document")]
    only_header = parse_text("name,subject,issuer,not_after\n", "h")
    assert only_header.certificates == []
    assert only_header.malformed_lines == []
    target = ParsedInventory()
    merge(target, parse_text(CSV, source="a"))
    merge(target, parse_text("bad\n", source="b"))
    assert len(target.certificates) == 2
    assert target.malformed_lines[0][0] == "b"
