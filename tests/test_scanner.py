"""Unit tests for the CSRF scanner classifier.

Covers:
- Response classification matrix
- Severity-by-category routing
- Verdict rules (2xx + error body → protected, 404/405 → not_exposed, etc.)
- DEFAULT_ENDPOINTS coverage
- Evil origin / referer config
- PoC HTML generation shape
"""
from __future__ import annotations

from nextjs_csrf_scanner.scanner import (
    DEFAULT_ENDPOINTS,
    EVIL_ORIGIN,
    EVIL_REFERER,
    SEVERITY_BY_CATEGORY,
    Scanner,
    Verdict,
    _CSRF_BLOCK_TERMS,
    generate_poc_html,
)


# ──────────── classifier ────────────


def test_classify_vulnerable_2xx():
    v = Scanner._classify(200, "{}", baseline_status=200)
    assert v == Verdict.VULNERABLE


def test_classify_vulnerable_204():
    v = Scanner._classify(204, "", baseline_status=204)
    assert v == Verdict.VULNERABLE


def test_classify_protected_401():
    assert Scanner._classify(401, "", 200) == Verdict.PROTECTED


def test_classify_protected_403():
    assert Scanner._classify(403, "", 200) == Verdict.PROTECTED


def test_classify_protected_419():
    assert Scanner._classify(419, "", 200) == Verdict.PROTECTED


def test_classify_protected_on_csrf_body_with_2xx():
    """2xx with a body that says 'csrf' should be treated as protected."""
    body = '{"error":"CSRF token missing"}'
    assert Scanner._classify(200, body, 200) == Verdict.PROTECTED


def test_classify_protected_on_origin_rejection():
    body = '{"error":"invalid origin check"}'
    assert Scanner._classify(200, body, 200) == Verdict.PROTECTED


def test_classify_not_exposed_404():
    assert Scanner._classify(404, "", 200) == Verdict.NOT_EXPOSED


def test_classify_not_exposed_405():
    assert Scanner._classify(405, "", 200) == Verdict.NOT_EXPOSED


def test_classify_unknown_on_timeout():
    assert Scanner._classify(None, "", None) == Verdict.UNKNOWN


def test_classify_5xx_protected_if_baseline_ok():
    """500 on attack, 200 on baseline → likely crash-on-invalid-input, protected."""
    assert Scanner._classify(500, "", 200) == Verdict.PROTECTED


def test_classify_5xx_unknown_if_baseline_also_failed():
    assert Scanner._classify(500, "", 500) == Verdict.UNKNOWN


def test_classify_body_mentioning_xsrf_protected():
    body = '{"detail":"invalid xsrf"}'
    assert Scanner._classify(200, body, 200) == Verdict.PROTECTED


# ──────────── severity-by-category ────────────


def test_severity_critical_account_destroy():
    assert SEVERITY_BY_CATEGORY["account_destroy"] == "critical"
    assert SEVERITY_BY_CATEGORY["credential_destroy"] == "critical"


def test_severity_critical_mfa_disable():
    assert SEVERITY_BY_CATEGORY["mfa_change"] == "critical"
    assert SEVERITY_BY_CATEGORY["password_change"] == "critical"


def test_severity_high_settings():
    assert SEVERITY_BY_CATEGORY["settings_change"] == "high"
    assert SEVERITY_BY_CATEGORY["billing_change"] == "high"


def test_severity_medium_logout():
    assert SEVERITY_BY_CATEGORY["logout"] == "medium"


def test_severity_low_mark_read():
    assert SEVERITY_BY_CATEGORY["low_impact"] == "low"


# ──────────── endpoint coverage ────────────


def test_default_endpoints_not_empty_and_shape():
    assert len(DEFAULT_ENDPOINTS) >= 30
    for ep in DEFAULT_ENDPOINTS:
        assert len(ep) == 3, f"{ep!r} should be (path, method, category)"
        path, method, cat = ep
        assert path.startswith("/api/")
        assert method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
        assert cat in SEVERITY_BY_CATEGORY, f"unknown category: {cat}"


def test_default_endpoints_cover_critical_categories():
    cats = {ep[2] for ep in DEFAULT_ENDPOINTS}
    for required in ("account_destroy", "credential_destroy",
                     "settings_change", "logout"):
        assert required in cats, f"missing category in defaults: {required}"


def test_default_endpoints_healthcare_or_mfa():
    """There's a 2FA/MFA endpoint in defaults."""
    matches = [ep for ep in DEFAULT_ENDPOINTS
               if ep[2] == "mfa_change" or "2fa" in ep[0]]
    assert matches


# ──────────── csrf block regex ────────────


def test_csrf_block_regex_matches_csrf():
    assert _CSRF_BLOCK_TERMS.search("csrf token missing")


def test_csrf_block_regex_matches_xsrf():
    assert _CSRF_BLOCK_TERMS.search("invalid xsrf")


def test_csrf_block_regex_matches_unauthor():
    assert _CSRF_BLOCK_TERMS.search("unauthorized request")


def test_csrf_block_regex_no_match_plain_text():
    assert not _CSRF_BLOCK_TERMS.search('{"user": {"id": 1}}')


def test_csrf_block_regex_origin_check():
    assert _CSRF_BLOCK_TERMS.search("origin check failed")


# ──────────── Scanner config ────────────


def test_scanner_default_evil_origin():
    s = Scanner("https://app.example.com")
    assert s.evil_origin == EVIL_ORIGIN
    assert s.evil_referer == EVIL_REFERER


def test_scanner_custom_evil_origin():
    s = Scanner("https://app.example.com", evil_origin="https://attacker.xyz")
    assert s.evil_origin == "https://attacker.xyz"
    assert s.evil_referer == "https://attacker.xyz/csrf.html"


def test_scanner_strips_trailing_slash():
    assert Scanner("https://app.example.com/").url == "https://app.example.com"


def test_scanner_cookie_header_propagation():
    s = Scanner("https://app.example.com", cookie_header="sid=abc")
    assert s._cookie_headers() == {"Cookie": "sid=abc"}


def test_scanner_no_cookie_header_when_not_set():
    s = Scanner("https://app.example.com")
    assert s._cookie_headers() == {}


# ──────────── PoC HTML ────────────


def test_poc_html_post_form_based():
    html = generate_poc_html("https://app.example.com", "/api/logout", "POST")
    assert "form" in html.lower()
    assert "action=\"https://app.example.com/api/logout\"" in html
    assert "method=\"POST\"" in html
    assert "submit()" in html or "auto-submit" in html.lower()


def test_poc_html_delete_uses_fetch():
    html = generate_poc_html("https://app.example.com", "/api/me", "DELETE")
    assert "fetch(" in html
    assert '"DELETE"' in html
    assert '"include"' in html  # credentials


def test_poc_html_patch_uses_fetch():
    html = generate_poc_html("https://app.example.com", "/api/settings", "PATCH")
    assert "fetch(" in html
    assert '"PATCH"' in html


def test_poc_html_includes_target_url():
    html = generate_poc_html("https://app.example.com", "/api/subscription", "DELETE")
    assert "https://app.example.com/api/subscription" in html
