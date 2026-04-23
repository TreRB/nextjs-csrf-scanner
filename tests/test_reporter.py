"""Tests for output formatters."""
from __future__ import annotations

import json

from nextjs_csrf_scanner.reporter import (
    SARIF_SCHEMA_URL,
    json_report,
    markdown_report,
    sarif_report,
    text_report,
)
from nextjs_csrf_scanner.scanner import (
    CorsPreflightResult,
    Probe,
    ScanResult,
    Verdict,
)


def _critical_probe() -> Probe:
    return Probe(
        path="/api/me", method="DELETE", category="account_destroy",
        status=204, verdict=Verdict.VULNERABLE, severity="critical",
        body_preview="",
        baseline_status=204,
        differential_match=True,
    )


def _high_probe() -> Probe:
    return Probe(
        path="/api/settings", method="PATCH", category="settings_change",
        status=200, verdict=Verdict.VULNERABLE, severity="high",
        body_preview='{"ok":true}',
    )


def _medium_probe() -> Probe:
    return Probe(
        path="/api/logout", method="POST", category="logout",
        status=200, verdict=Verdict.VULNERABLE, severity="medium",
    )


def _protected_probe() -> Probe:
    return Probe(
        path="/api/password", method="PATCH", category="password_change",
        status=403, verdict=Verdict.PROTECTED, severity="info",
        body_preview='{"error":"forbidden"}',
    )


def _not_exposed_probe() -> Probe:
    return Probe(
        path="/api/admin", method="DELETE", category="",
        status=404, verdict=Verdict.NOT_EXPOSED, severity="info",
    )


def _result_with_many() -> ScanResult:
    return ScanResult(
        target="https://app.example.com",
        probes=[_critical_probe(), _high_probe(), _medium_probe(),
                _protected_probe(), _not_exposed_probe()],
        cors_preflight=CorsPreflightResult(
            allow_origin="https://evil.example",
            allow_methods="DELETE,PATCH,PUT,POST",
            allow_headers="content-type",
            allow_credentials=True,
            echoes_origin=True,
            wildcard=False,
        ),
        samesite_mode="lax",
    )


# ────────────── text ──────────────


def test_text_report_headers_and_samesite():
    r = text_report(_result_with_many())
    assert "nextjs-csrf-scanner v" in r
    assert "target: app.example.com" in r
    assert "samesite cookie mode: lax" in r


def test_text_report_flags_cors_echoes_origin():
    r = text_report(_result_with_many())
    assert "cors: echoes origin + credentials=true" in r
    assert "CRITICAL" in r


def test_text_report_lists_critical_findings():
    r = text_report(_result_with_many())
    assert "── CRITICAL findings ──" in r
    assert "/api/me" in r
    assert "HTTP 204" in r


def test_text_report_lists_high_findings():
    r = text_report(_result_with_many())
    assert "── HIGH findings ──" in r
    assert "/api/settings" in r


def test_text_report_only_vulnerable_hides_other_counts():
    r = text_report(_result_with_many(), only_vulnerable=True)
    assert "PROTECTED" not in r
    assert "NOT_EXPOSED" not in r


def test_text_report_empty_scan():
    r = text_report(ScanResult(target="https://x.com", probes=[]))
    assert "0 vulnerable" in r


# ────────────── JSON ──────────────


def test_json_report_valid_json():
    r = json_report(_result_with_many())
    data = json.loads(r)
    assert data["tool"] == "nextjs-csrf-scanner"
    assert data["target"] == "app.example.com"
    assert data["samesite_mode"] == "lax"
    assert data["cors_preflight"]["echoes_origin"] is True
    assert data["cors_preflight"]["allow_credentials"] is True


def test_json_report_severity_counts():
    r = json_report(_result_with_many())
    data = json.loads(r)
    summary = data["summary"]
    assert summary["vulnerable"] == 3  # critical + high + medium
    assert summary["by_severity"]["critical"] == 1
    assert summary["by_severity"]["high"] == 1
    assert summary["by_severity"]["medium"] == 1


def test_json_report_approx_cvss_values():
    r = json_report(_result_with_many())
    data = json.loads(r)
    probes_by_cat = {p["category"]: p for p in data["probes"] if p["category"]}
    assert probes_by_cat["account_destroy"]["approx_cvss"] == 9.1
    assert probes_by_cat["settings_change"]["approx_cvss"] == 7.5
    assert probes_by_cat["logout"]["approx_cvss"] == 5.3


def test_json_report_includes_differential_match():
    r = json_report(_result_with_many())
    data = json.loads(r)
    me_probe = [p for p in data["probes"] if p["path"] == "/api/me"][0]
    assert me_probe["differential_match"] is True
    assert me_probe["baseline_status"] == 204


# ────────────── SARIF ──────────────


def test_sarif_valid_schema():
    r = sarif_report(_result_with_many())
    data = json.loads(r)
    assert data["$schema"] == SARIF_SCHEMA_URL
    assert data["version"] == "2.1.0"
    assert len(data["runs"]) == 1


def test_sarif_rules_include_both_rule_ids():
    r = sarif_report(_result_with_many())
    data = json.loads(r)
    rule_ids = [r["id"] for r in data["runs"][0]["tool"]["driver"]["rules"]]
    assert "NJS-CSRF-001" in rule_ids
    assert "NJS-CSRF-002" in rule_ids


def test_sarif_results_contain_vulnerable_and_cors():
    r = sarif_report(_result_with_many())
    data = json.loads(r)
    results = data["runs"][0]["results"]
    rule_ids = {res["ruleId"] for res in results}
    # 3 CSRF findings + 1 CORS misconfig
    assert "NJS-CSRF-001" in rule_ids
    assert "NJS-CSRF-002" in rule_ids
    assert len(results) == 4


def test_sarif_critical_has_error_level():
    r = sarif_report(_result_with_many())
    data = json.loads(r)
    me_result = next(
        res for res in data["runs"][0]["results"]
        if res.get("locations", [{}])[0]
          .get("logicalLocations", [{}])[0]
          .get("name", "").endswith("/api/me")
    )
    assert me_result["level"] == "error"
    assert me_result["properties"]["severity"] == "critical"


def test_sarif_skips_protected_results():
    """Protected + not-exposed probes shouldn't appear as results."""
    r = sarif_report(_result_with_many())
    data = json.loads(r)
    for res in data["runs"][0]["results"]:
        loc = res.get("locations", [{}])[0].get("logicalLocations", [{}])[0].get("name", "")
        assert "/api/password" not in loc
        assert "/api/admin" not in loc


def test_sarif_rule_has_help_with_markdown():
    r = sarif_report(_result_with_many())
    data = json.loads(r)
    rule = next(r for r in data["runs"][0]["tool"]["driver"]["rules"]
                if r["id"] == "NJS-CSRF-001")
    assert "help" in rule
    assert "markdown" in rule["help"]
    assert "originAllowed" in rule["help"]["markdown"]


# ────────────── Markdown ──────────────


def test_markdown_report_headers():
    r = markdown_report(_result_with_many())
    assert r.startswith("# nextjs-csrf-scanner v")
    assert "**Target:** app.example.com" in r


def test_markdown_report_severity_sections():
    r = markdown_report(_result_with_many())
    assert "## Critical findings" in r
    assert "## High findings" in r
    assert "## Medium findings" in r


def test_markdown_report_cors_section_when_present():
    r = markdown_report(_result_with_many())
    assert "## CORS preflight" in r
    assert "echoes attacker origin" in r


def test_markdown_report_tables_valid():
    r = markdown_report(_result_with_many())
    assert "| Method | Path | Category | HTTP |" in r
    assert "| `DELETE` | `/api/me` | account_destroy |" in r


def test_markdown_report_samesite_lax_noted():
    r = markdown_report(_result_with_many())
    assert "SameSite cookie mode" in r
    assert "`lax`" in r
