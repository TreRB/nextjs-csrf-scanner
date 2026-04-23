"""Integration tests with mocked HTTP layer."""
from __future__ import annotations

import io
from unittest.mock import MagicMock, patch

from nextjs_csrf_scanner.scanner import (
    CorsPreflightResult,
    Scanner,
    Verdict,
)


class _FakeResp:
    def __init__(self, status: int, body: bytes = b"",
                 headers: list[tuple[str, str]] | None = None):
        self.status = status
        self._body = body
        self._cursor = 0
        self._headers = headers or []

    def read(self, n=None):
        if n is None:
            data = self._body[self._cursor:]
            self._cursor = len(self._body)
            return data
        data = self._body[self._cursor:self._cursor + n]
        self._cursor += n
        return data

    def getheaders(self):
        return self._headers

    def getheader(self, name):
        for (k, v) in self._headers:
            if k.lower() == name.lower():
                return v
        return None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


# ─────────────── probe differential ───────────────


def test_probe_calls_both_origins():
    s = Scanner("https://app.example.com")
    open_calls = {"count": 0, "origins": []}

    def fake_open(req, timeout=None):
        open_calls["count"] += 1
        origin = req.get_header("Origin") or req.headers.get("Origin")
        open_calls["origins"].append(origin)
        return _FakeResp(204, b"")

    with patch.object(s._opener, "open", side_effect=fake_open):
        probe = s.probe("/api/me", "DELETE", category="account_destroy")

    assert open_calls["count"] == 2  # cross + same origin
    assert "https://evil.example" in open_calls["origins"]
    assert "https://app.example.com" in open_calls["origins"]
    assert probe.verdict == Verdict.VULNERABLE
    assert probe.severity == "critical"


def test_probe_protected_on_403():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        from urllib.error import HTTPError
        raise HTTPError(
            req.full_url, 403, "Forbidden",
            hdrs=None, fp=io.BytesIO(b'{"error":"csrf"}'),
        )

    with patch.object(s._opener, "open", side_effect=fake_open):
        probe = s.probe("/api/settings", "PATCH", category="settings_change")

    # Both cross-origin and baseline get 403 → PROTECTED
    assert probe.verdict == Verdict.PROTECTED
    assert probe.severity == "info"


def test_probe_dry_run():
    s = Scanner("https://app.example.com")
    probe = s.probe("/api/me", "DELETE", dry_run=True)
    assert probe.dry_run is True
    assert probe.verdict == Verdict.UNKNOWN


def test_probe_unknown_on_network_error():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        raise ConnectionError("connection refused")

    with patch.object(s._opener, "open", side_effect=fake_open):
        probe = s.probe("/api/me", "DELETE")
    assert probe.verdict == Verdict.UNKNOWN
    assert probe.error == "connection refused"


# ─────────────── CORS preflight ───────────────


def test_cors_preflight_detects_echo_with_credentials():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        return _FakeResp(204, b"", headers=[
            ("Access-Control-Allow-Origin", "https://evil.example"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", "DELETE,GET,POST"),
        ])

    with patch.object(s._opener, "open", side_effect=fake_open):
        cors = s.cors_preflight()
    assert cors is not None
    assert cors.echoes_origin is True
    assert cors.allow_credentials is True
    assert cors.wildcard is False


def test_cors_preflight_detects_wildcard():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        return _FakeResp(204, b"", headers=[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "false"),
        ])

    with patch.object(s._opener, "open", side_effect=fake_open):
        cors = s.cors_preflight()
    assert cors.wildcard is True
    assert cors.echoes_origin is False


def test_cors_preflight_network_error_returns_none():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        raise ConnectionError("timeout")

    with patch.object(s._opener, "open", side_effect=fake_open):
        cors = s.cors_preflight()
    assert cors is None


# ─────────────── SameSite detection ───────────────


def test_samesite_detects_lax():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        return _FakeResp(200, b"{}", headers=[
            ("Set-Cookie",
             "sb-access-token=abc; Path=/; HttpOnly; Secure; SameSite=Lax"),
        ])

    with patch.object(s._opener, "open", side_effect=fake_open):
        mode = s.detect_samesite()
    assert mode == "lax"


def test_samesite_detects_strict():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        return _FakeResp(200, b"{}", headers=[
            ("Set-Cookie", "sid=abc; Path=/; HttpOnly; Secure; SameSite=Strict"),
        ])

    with patch.object(s._opener, "open", side_effect=fake_open):
        mode = s.detect_samesite()
    assert mode == "strict"


def test_samesite_detects_none():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        return _FakeResp(200, b"{}", headers=[
            ("Set-Cookie", "sid=abc; Path=/; Secure; SameSite=None"),
        ])

    with patch.object(s._opener, "open", side_effect=fake_open):
        mode = s.detect_samesite()
    assert mode == "none"


def test_samesite_weakest_mode_wins():
    """If multiple cookies set different SameSite modes, report weakest."""
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        return _FakeResp(200, b"{}", headers=[
            ("Set-Cookie", "a=1; SameSite=Strict"),
            ("Set-Cookie", "b=2; SameSite=None"),
        ])

    with patch.object(s._opener, "open", side_effect=fake_open):
        mode = s.detect_samesite()
    assert mode == "none"  # weakest


def test_samesite_returns_none_when_no_cookies():
    s = Scanner("https://app.example.com")

    def fake_open(req, timeout=None):
        return _FakeResp(200, b"{}", headers=[])

    with patch.object(s._opener, "open", side_effect=fake_open):
        mode = s.detect_samesite()
    assert mode is None


# ─────────────── full scan ───────────────


def test_scan_dry_run_no_network():
    s = Scanner("https://app.example.com")
    result = s.scan(dry_run=True, check_cors=False, check_samesite=False)
    assert len(result.probes) > 0
    for p in result.probes:
        assert p.dry_run is True


def test_scan_custom_endpoints_only():
    s = Scanner("https://app.example.com")
    result = s.scan(
        endpoints=[("/api/custom", "POST", "logout")],
        dry_run=True,
        check_cors=False,
        check_samesite=False,
    )
    assert len(result.probes) == 1
    assert result.probes[0].path == "/api/custom"
    assert result.probes[0].category == "logout"


def test_scan_skip_set():
    s = Scanner("https://app.example.com")
    skip = {("/api/me", "DELETE")}
    result = s.scan(
        endpoints=[("/api/me", "DELETE", "account_destroy"),
                   ("/api/logout", "POST", "logout")],
        dry_run=True,
        skip=skip,
        check_cors=False,
        check_samesite=False,
    )
    # Both should be in probes but /api/me is marked skipped
    probes_by_path = {p.path: p for p in result.probes}
    assert probes_by_path["/api/me"].error == "skipped by user"
