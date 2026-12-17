import json
from pathlib import Path
from typing import Any

from cert_expiry_audit import __version__
from cert_expiry_audit.cli import iso_date, main, render_text

SAMPLE = "\n".join(
    [
        "name,subject,issuer,not_after",
        "expired.example.com,CN=expired.example.com,CN=Example CA,2026-11-01",
        "soon.example.com,CN=soon.example.com,CN=Example CA,2026-12-30",
        "ok.example.com,CN=ok.example.com,CN=Example CA,2027-06-01",
        "bad row",
    ]
)


def test_cli_json_as_of_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    inv = tmp_path / "certs.csv"
    inv.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(inv), "--as-of", "2026-12-17", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["certificates"] == 3
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["summary"]["as_of"] == "2026-12-17"
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 1

    assert main([str(inv), "--as-of", "2026-12-17", "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert [item["rule"] for item in high["findings"]] == ["expired"]


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    inv = tmp_path / "certs.csv"
    inv.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(inv), "--as-of", "2026-12-17"]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 3 certificate(s), 1 malformed line(s), as of 2026-12-17." in text
    assert "Findings (2):" in text
    assert "[HIGH] expired" in text
    assert "examples=line 2: expired.example.com (not_after=2026-11-01, days=-46)" in text

    assert main([str(inv), "--as-of", "2026-12-17", "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_missing_file_and_default_date(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.csv"
    clean.write_text(
        "name,subject,issuer,not_after\nok.example.com,CN=ok,CN=Example CA,2099-01-01\n",
        encoding="utf-8",
    )
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No certificate issues found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.csv"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.csv")


def test_cli_version_and_bad_inputs(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err

    try:
        main([str(tmp_path / "x"), "--as-of", "17-12-2026"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid date" in capsys.readouterr().err
    try:
        iso_date("not-a-date")
    except Exception as exc:
        assert "invalid date" in str(exc)


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "certificates": 0,
            "as_of": "2026-12-17",
            "expired": 0,
            "within_90_days": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No certificate issues found." in render_text(result)
