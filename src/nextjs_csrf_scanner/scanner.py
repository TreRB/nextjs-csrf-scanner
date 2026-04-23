"""
Core scanner. Hits each (path, method) tuple with a crafted cross-origin
Origin + Referer header and classifies the response.

Classification:
    VULNERABLE  2xx with no CSRF token required
    PROTECTED   401/403/419 where body indicates CSRF block
    NOT_EXPOSED 404/405 route doesn't accept this method
    UNKNOWN     anything else (timeout, 5xx, ambiguous)
"""
from __future__ import annotations

import http.cookiejar
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib import error, request
from urllib.parse import urlparse


DEFAULT_ENDPOINTS = [
    ("/api/me", "DELETE"),
    ("/api/me", "PATCH"),
    ("/api/me", "PUT"),
    ("/api/account", "DELETE"),
    ("/api/account", "PATCH"),
    ("/api/user", "DELETE"),
    ("/api/user", "PATCH"),
    ("/api/profile", "PATCH"),
    ("/api/profile", "PUT"),
    ("/api/settings", "PATCH"),
    ("/api/settings", "PUT"),
    ("/api/subscription", "DELETE"),
    ("/api/subscription", "PATCH"),
    ("/api/logout", "POST"),
    ("/api/signout", "POST"),
    ("/api/organizations", "DELETE"),
    ("/api/organization", "DELETE"),
    ("/api/workspace", "DELETE"),
    ("/api/team", "DELETE"),
    ("/api/api-keys", "DELETE"),
    ("/api/tokens", "DELETE"),
    ("/api/webhooks", "DELETE"),
]

EVIL_ORIGIN = "https://evil.example"
EVIL_REFERER = "https://evil.example/csrf.html"


class Verdict(str, Enum):
    VULNERABLE = "VULNERABLE"
    PROTECTED = "PROTECTED"
    NOT_EXPOSED = "NOT_EXPOSED"
    UNKNOWN = "UNKNOWN"


@dataclass
class Probe:
    path: str
    method: str
    status: Optional[int]
    verdict: Verdict
    body_preview: str = ""
    error: Optional[str] = None
    dry_run: bool = False


@dataclass
class ScanResult:
    target: str
    probes: list[Probe] = field(default_factory=list)

    @property
    def vulnerable(self) -> list[Probe]:
        return [p for p in self.probes if p.verdict == Verdict.VULNERABLE]


class Scanner:
    def __init__(
        self,
        url: str,
        cookies_path: Optional[str] = None,
        cookie_header: Optional[str] = None,
        timeout: int = 10,
        user_agent: str = "nextjs-csrf-scanner/0.1 (+https://github.com/TreRB/nextjs-csrf-scanner)",
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.user_agent = user_agent
        self._opener = self._build_opener(cookies_path)
        self.cookie_header = cookie_header

    def _build_opener(self, cookies_path: Optional[str]):
        if cookies_path:
            cj = http.cookiejar.MozillaCookieJar()
            cj.load(cookies_path, ignore_discard=True, ignore_expires=True)
            return request.build_opener(request.HTTPCookieProcessor(cj))
        return request.build_opener()

    def verify_auth(self, path: str = "/api/me") -> Optional[int]:
        """Same-origin GET to confirm the cookie is valid."""
        host = urlparse(self.url).hostname or ""
        req = request.Request(
            f"{self.url}{path}",
            method="GET",
            headers={
                "User-Agent": self.user_agent,
                "Origin": f"https://{host}",
                "Referer": f"{self.url}{path}",
                **self._cookie_headers(),
            },
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.status
        except error.HTTPError as e:
            return e.code
        except Exception:
            return None

    def probe(self, path: str, method: str, dry_run: bool = False) -> Probe:
        if dry_run:
            return Probe(path=path, method=method, status=None,
                         verdict=Verdict.UNKNOWN, dry_run=True)
        headers = {
            "User-Agent": self.user_agent,
            "Origin": EVIL_ORIGIN,
            "Referer": EVIL_REFERER,
            "Content-Type": "application/json",
            **self._cookie_headers(),
        }
        body = b"{}" if method in ("POST", "PATCH", "PUT") else None
        req = request.Request(
            f"{self.url}{path}", method=method, headers=headers, data=body,
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                body_bytes = resp.read(400)
                return self._classify(path, method, status, body_bytes.decode("utf-8", errors="replace"))
        except error.HTTPError as e:
            try:
                body_text = e.read(400).decode("utf-8", errors="replace")
            except Exception:
                body_text = ""
            return self._classify(path, method, e.code, body_text)
        except Exception as e:
            return Probe(path=path, method=method, status=None,
                         verdict=Verdict.UNKNOWN, error=str(e))

    def _cookie_headers(self) -> dict:
        return {"Cookie": self.cookie_header} if self.cookie_header else {}

    @staticmethod
    def _classify(path: str, method: str, status: int, body: str) -> Probe:
        preview = body[:200]
        if status in (404, 405):
            return Probe(path=path, method=method, status=status,
                         verdict=Verdict.NOT_EXPOSED, body_preview=preview)
        if 200 <= status < 300:
            # 2xx from cross-origin. If body signals auth failure, it was
            # not actually processed. But most modern apps return JSON.
            if '"error"' in body.lower() and any(
                term in body.lower() for term in ("csrf", "origin", "unauthor", "forbid", "token")
            ):
                return Probe(path=path, method=method, status=status,
                             verdict=Verdict.PROTECTED, body_preview=preview)
            return Probe(path=path, method=method, status=status,
                         verdict=Verdict.VULNERABLE, body_preview=preview)
        if status in (401, 403, 419):
            return Probe(path=path, method=method, status=status,
                         verdict=Verdict.PROTECTED, body_preview=preview)
        return Probe(path=path, method=method, status=status,
                     verdict=Verdict.UNKNOWN, body_preview=preview)

    def scan(
        self,
        endpoints: Optional[list[tuple[str, str]]] = None,
        dry_run: bool = False,
        skip: Optional[set[tuple[str, str]]] = None,
    ) -> ScanResult:
        probes: list[Probe] = []
        eps = endpoints or DEFAULT_ENDPOINTS
        skip = skip or set()
        for path, method in eps:
            if (path, method) in skip:
                probes.append(Probe(path=path, method=method, status=None,
                                    verdict=Verdict.UNKNOWN, dry_run=True,
                                    error="skipped by user"))
                continue
            probes.append(self.probe(path, method, dry_run=dry_run))
        return ScanResult(target=self.url, probes=probes)
