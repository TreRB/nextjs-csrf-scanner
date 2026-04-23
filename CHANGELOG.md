# Changelog

## [0.2.0] - 2026-04-23

Major upgrade: severity classification, differential probing, CORS +
SameSite analysis, SARIF output, PoC HTML generation. Test count 9 → 71.

### Added

- **Severity classification per endpoint category.** Findings are now
  classified as `critical` (account/credential destruction, password /
  email / MFA changes), `high` (settings + billing changes), `medium`
  (logout), or `low` (mark-read style low-impact state changes).
- **Differential probing.** Each endpoint is hit twice — once with a
  cross-origin (`Origin: evil.example`) header and once same-origin —
  and the responses are compared. Matching 2xx across both is the clear
  CSRF signal.
- **CORS preflight analysis.** The scanner issues an OPTIONS preflight
  with an attacker origin and parses back the server's
  `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`.
  Emits a separate finding (`NJS-CSRF-002`) when the server echoes the
  attacker origin with credentials=true.
- **SameSite cookie mode detection.** Parses `Set-Cookie` response
  headers and reports the weakest observed `SameSite` value
  (`Strict`/`Lax`/`None`).
- **Expanded endpoint library.** 50+ default endpoints covering account
  destruction, credential destruction, password/email/MFA changes,
  billing, logout, and low-impact state changes, each tagged with a
  category for severity routing. Supports `PATH:METHOD:CATEGORY` on the
  `--endpoint` flag for user-supplied routes.
- **SARIF 2.1.0 output** with two rules (`NJS-CSRF-001` for
  cross-origin state mutation, `NJS-CSRF-002` for CORS reflect-with-
  credentials). Includes TypeScript remediation snippets in
  `help.markdown`. Ready for GitHub Code Scanning upload.
- **JSON output** with summary counts, per-probe severity,
  approximate CVSS, CORS and SameSite fields, differential probe flag.
- **Markdown output** with CORS section, SameSite mode line,
  severity-ordered tables of findings.
- **PoC HTML generator.** `--generate-poc PATH:METHOD` writes a
  standalone HTML exploit to `--poc-out` (form-based for POST,
  fetch-based for DELETE/PATCH/PUT).
- **`--verbose`** mode logs per-endpoint verdict to stderr.
- **`--ci` flag** for non-zero exit on vulnerable findings in any format.
- **`--evil-origin`** flag to override the default attacker origin
  (useful when the target's allow-list rejects `evil.example`).
- **GitHub Actions workflow templates** at
  `.github/workflows/test.yml` (CI for this repo) and
  `example-scan.yml` (drop-in for user repos).

### Fixed

- Classifier now treats 5xx response from cross-origin probe as
  `PROTECTED` when the same-origin baseline was 2xx — that's
  crash-on-invalid-input, not a successful attack.
- Regex for CSRF-block body-text now matches word-stem variants
  (`unauthoriz*`, `forbid*`) rather than requiring a word-boundary
  match that failed on `unauthorized`.
- Endpoint tuples now carry a third `category` field that maps to
  severity. Legacy `(path, method)` tuples still accepted.

### Changed

- `Probe` dataclass now includes `category`, `severity`,
  `baseline_status`, `baseline_body_preview`, `differential_match`,
  plus CORS fields.
- `scan()` returns a `ScanResult` with new `cors_preflight` and
  `samesite_mode` fields.
- Test count: 9 → 71 tests across three files (`test_scanner.py`
  classifier + severity + PoC, `test_reporter.py` formatters including
  SARIF schema compliance, `test_scanner_integration.py` differential
  probe / CORS preflight / SameSite detection with mocked HTTP).

### Previously in 0.1.0

- Core classifier with 4 verdicts.
- Text and JSON output.
- 22 default endpoints.
- Cookie jar support via Netscape format or raw header.
