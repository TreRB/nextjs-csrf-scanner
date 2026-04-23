"""Unit tests for CSRF classification logic."""
from nextjs_csrf_scanner.scanner import Scanner, Verdict


def test_200_success_is_vulnerable():
    """Any 2xx response to a cross-origin state-changing request means
    the server didn't reject it — vulnerable unless body indicates CSRF
    protection kicked in."""
    p = Scanner._classify("/api/me", "DELETE", 200, '{"success":true}')
    assert p.verdict == Verdict.VULNERABLE


def test_204_no_content_is_vulnerable():
    p = Scanner._classify("/api/subscription", "DELETE", 204, "")
    assert p.verdict == Verdict.VULNERABLE


def test_401_is_protected():
    p = Scanner._classify("/api/me", "DELETE", 401, '{"error":"unauthorized"}')
    assert p.verdict == Verdict.PROTECTED


def test_403_is_protected():
    p = Scanner._classify("/api/me", "DELETE", 403, '{"error":"forbidden"}')
    assert p.verdict == Verdict.PROTECTED


def test_405_is_not_exposed():
    """405 Method Not Allowed just means the route doesn't accept this verb."""
    p = Scanner._classify("/api/me", "PUT", 405, "")
    assert p.verdict == Verdict.NOT_EXPOSED


def test_404_is_not_exposed():
    p = Scanner._classify("/api/phantom", "DELETE", 404, "Not Found")
    assert p.verdict == Verdict.NOT_EXPOSED


def test_200_with_csrf_error_body_is_protected():
    """Some apps return 200 even on CSRF rejection — body saves us."""
    p = Scanner._classify("/api/x", "POST", 200, '{"error":"invalid csrf token"}')
    assert p.verdict == Verdict.PROTECTED


def test_200_with_origin_mismatch_error_is_protected():
    p = Scanner._classify("/api/x", "POST", 200, '{"error":"origin mismatch"}')
    assert p.verdict == Verdict.PROTECTED


def test_500_is_unknown():
    p = Scanner._classify("/api/me", "DELETE", 500, "Internal Server Error")
    assert p.verdict == Verdict.UNKNOWN
