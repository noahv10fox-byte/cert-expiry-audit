# cert-expiry-audit

`cert-expiry-audit` is an offline Python CLI that audits TLS certificate
inventory CSV files. It reports expired certificates, certificates expiring
within 30 or 90 days, self-signed certificates, and rows with an empty issuer.
Version **0.1.0**.

It reads local CSV files only. It does not connect to hosts, parse X.509
binaries, or call `openssl`.

## Input format

The input is CSV with a header row. Column names are case-insensitive and
trimmed. Required columns are:

| Column | Meaning |
| --- | --- |
| `name` | Certificate or host label |
| `subject` | Subject distinguished name |
| `issuer` | Issuer distinguished name |
| `not_after` | Expiry date in `YYYY-MM-DD` form, optionally followed by a time |

Extra columns are ignored. Column order does not matter. Blank lines are
skipped. A missing required column, a row with a different cell count than the
header, an empty `name` or `subject`, an unparseable date, or an empty document
is counted as malformed.

## Checks

All expiry checks use the reference date from `--as-of` (default: today, UTC).

- **high – `expired`:** `not_after` is before the reference date.
- **medium – `expiring_soon`:** days remaining are 0 to 30 inclusive.
- **medium – `self_signed`:** issuer equals subject, ignoring case. An empty
  issuer is not treated as self-signed.
- **low – `expiring_within_90_days`:** days remaining are 31 to 90 inclusive.
- **low – `missing_issuer`:** issuer is empty.

Findings are grouped per rule. Each finding has a count and up to three
examples with line numbers.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
cert-expiry-audit certs.csv --as-of 2026-12-17
cert-expiry-audit certs.csv --json
cert-expiry-audit certs.csv --min-severity high
cert-expiry-audit certs.csv --fail-on-findings
python -m cert_expiry_audit certs.csv
```

Options:

| Option | Meaning |
| --- | --- |
| `--as-of YYYY-MM-DD` | Reference date (default: today, UTC) |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read.

### Real output example

Input `certs.csv` had four certificates: `expired.example.com` expired on
2026-11-01, `soon.example.com` expires on 2026-12-30, `self.example.com` is
self-signed and expires on 2027-03-01, and `ok.example.com` expires on
2027-06-01.

Command:

```bash
cert-expiry-audit certs.csv --as-of 2026-12-17
```

Real output:

```text
Scanned 1 file(s): 4 certificate(s), 0 malformed line(s), as of 2026-12-17.
Findings (4):
  [HIGH] expired (1): certificate has expired examples=line 2: expired.example.com (not_after=2026-11-01, days=-46)
  [MEDIUM] expiring_soon (1): certificate expires within 30 days examples=line 3: soon.example.com (not_after=2026-12-30, days=13)
  [MEDIUM] self_signed (1): certificate subject equals issuer examples=line 4: self.example.com (subject=CN=self.example.com)
  [LOW] expiring_within_90_days (1): certificate expires within 90 days examples=line 4: self.example.com (not_after=2027-03-01, days=74)
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=cert_expiry_audit --cov-branch --cov-fail-under=85
```

These checks run on Python 3.10, 3.11, and 3.12. A `v*` tag runs the release
workflow, checks the tag against `pyproject.toml`, builds the wheel and source
distribution, and uploads both to a GitHub release.

## Honest limits

- The tool reads inventory dates only. It does not parse PEM, DER, or PKCS#12
  files, does not open TLS connections, and does not verify certificate chains,
  hostnames, key strength, signature algorithms, or revocation.
- `self_signed` is a subject/issuer string comparison. It does not verify a
  signature, and a misconfigured internal CA with matching strings would be
  reported.
- Only the date part of `not_after` is used. Time zones and times of day are
  ignored, and date-only values are compared with the reference date at day
  granularity.
- The reference date defaults to the local system date. Use `--as-of` for
  reproducible output and CI checks.
- Row-level line numbers are CSV record numbers. Quoted fields that span
  multiple physical lines can make the reported line number differ from the
  file line.
- Thresholds of 30 and 90 days are fixed. There are no per-host thresholds,
  no wildcard or SAN checks, no deduplication, and no baseline or allowlist.
