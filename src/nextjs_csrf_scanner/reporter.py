"""Output formatters: text, JSON, SARIF 2.1.0, Markdown."""
from __future__ import annotations

import datetime
import json
from urllib.parse import urlparse

from .scanner import (
    CorsPreflightResult,
    Probe,
    ScanResult,
    Verdict,
)


SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"

_APPROX_CVSS = {
    "critical": 9.1,
    "high": 7.5,
    "medium": 5.3,
    "low": 3.5,
    "info": 0.0,
}

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


_SARIF_RULES = [
    {
        "id": "NJS-CSRF-001",
        "name": "CrossOriginStateMutation",
        "shortDescription": {
            "text": "Next.js API route accepts cross-origin state-changing requests"
        },
        "fullDescription": {
            "text": (
                "The /api route handler processed a state-changing HTTP method "
                "(DELETE, PATCH, PUT, or POST) from a foreign Origin/Referer "
                "without requiring a CSRF token. An attacker who gets a victim "
                "to visit their page can perform the same action as the victim "
                "(classical CSRF)."
            )
        },
        "help": {
            "text": (
                "Add a CSRF token check to the route handler. Options: "
                "(1) Double-submit cookie pattern. (2) Origin/Referer validation "
                "middleware that rejects any non-same-site origin. "
                "(3) next-safe-action or @edge-runtime/cookies with a CSRF guard. "
                "Do NOT rely on SameSite=Lax alone — it does not protect against "
                "same-site XSS or compromised subdomains."
            ),
            "markdown": (
                "### Remediation\n\n"
                "Add CSRF protection to your `/api/*` route handlers. Minimal example using the Origin header:\n\n"
                "```ts\n"
                "// lib/csrf.ts\n"
                "export function originAllowed(req: Request): boolean {\n"
                "  const origin = req.headers.get('origin');\n"
                "  const referer = req.headers.get('referer');\n"
                "  const allowed = [\n"
                "    process.env.NEXT_PUBLIC_SITE_URL,\n"
                "    'https://yourdomain.com',\n"
                "  ].filter(Boolean);\n"
                "  if (origin && allowed.some(a => origin === a)) return true;\n"
                "  if (referer && allowed.some(a => referer.startsWith(a!))) return true;\n"
                "  return false;\n"
                "}\n"
                "```\n\n"
                "In your route handler:\n\n"
                "```ts\n"
                "// app/api/me/route.ts\n"
                "import { originAllowed } from '@/lib/csrf';\n\n"
                "export async function DELETE(req: Request) {\n"
                "  if (!originAllowed(req)) {\n"
                "    return new Response('invalid origin', { status: 403 });\n"
                "  }\n"
                "  // ... normal logic ...\n"
                "}\n"
                "```\n\n"
                "Note: Origin-only validation is fine for simple CSRF defence. "
                "For public-internet apps needing defence-in-depth, layer "
                "double-submit-cookie on top."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "security-severity": "7.5",
            "tags": ["security", "csrf", "authorization", "next.js",
                     "app-router", "same-origin-policy"],
        },
    },
    {
        "id": "NJS-CSRF-002",
        "name": "CorsReflectsAnyOrigin",
        "shortDescription": {
            "text": "CORS configuration reflects arbitrary origins with credentials"
        },
        "fullDescription": {
            "text": (
                "The CORS preflight (OPTIONS request) responded by echoing "
                "the attacker-supplied Origin in Access-Control-Allow-Origin "
                "AND setting Access-Control-Allow-Credentials: true. Any "
                "origin can now make authenticated cross-origin fetch()."
            )
        },
        "help": {
            "text": (
                "Remove any cors() middleware that echoes the request Origin. "
                "Use an explicit allow-list of origins, and set "
                "Access-Control-Allow-Credentials only for those origins."
            ),
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "security-severity": "9.1",
            "tags": ["security", "cors", "misconfiguration", "next.js"],
        },
    },
]


# ────────────────────────── text ──────────────────────────


def text_report(result: ScanResult, only_vulnerable: bool = False,
                version: str = "0.2.0") -> str:
    host = urlparse(result.target).hostname or result.target
    lines = [
        f"nextjs-csrf-scanner v{version}",
        f"target: {host}",
    ]
    if result.samesite_mode:
        lines.append(f"samesite cookie mode: {result.samesite_mode}")
    if result.cors_preflight:
        cors = result.cors_preflight
        if cors.echoes_origin and cors.allow_credentials:
            lines.append(
                f"cors: echoes origin + credentials=true  [CRITICAL — "
                f"any origin can fetch with credentials]"
            )
        elif cors.wildcard and cors.allow_credentials:
            lines.append("cors: '*' with credentials=true  [invalid configuration]")
        elif cors.allow_origin:
            lines.append(f"cors: allow-origin={cors.allow_origin}")
    lines.append("")

    # Group by severity
    groups: dict[str, list[Probe]] = {}
    for p in result.probes:
        if p.verdict == Verdict.VULNERABLE:
            groups.setdefault(p.severity, []).append(p)

    for sev in ("critical", "high", "medium", "low"):
        items = groups.get(sev, [])
        if not items:
            continue
        lines.append(f"── {sev.upper()} findings ──")
        for p in items:
            lines.append(f"  [{p.method:7}] {p.path}")
            lines.append(f"            -> HTTP {p.status} (cross-origin accepted)")
            if p.differential_match is True:
                lines.append("            -> same-origin + cross-origin responses match "
                             "(classic CSRF)")
            if p.body_preview:
                lines.append(f"            -> {p.body_preview[:120].strip()}")
        lines.append("")

    if not only_vulnerable:
        by_verdict = {}
        for p in result.probes:
            if p.verdict != Verdict.VULNERABLE:
                by_verdict.setdefault(p.verdict.value, 0)
                by_verdict[p.verdict.value] += 1
        summary = ", ".join(f"{v}:{c}" for v, c in sorted(by_verdict.items()))
        lines.append(f"other: {summary}")
        lines.append("")

    v_count = sum(len(v) for v in groups.values())
    p_count = sum(1 for p in result.probes if p.verdict == Verdict.PROTECTED)
    n_count = sum(1 for p in result.probes if p.verdict == Verdict.NOT_EXPOSED)
    lines.append(
        f"summary: {v_count} vulnerable · {p_count} protected · "
        f"{n_count} not-exposed · {len(result.probes)} total"
    )
    return "\n".join(lines)


# ────────────────────────── JSON ──────────────────────────


def json_report(result: ScanResult, version: str = "0.2.0") -> str:
    host = urlparse(result.target).hostname or result.target
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for p in result.probes:
        if p.verdict == Verdict.VULNERABLE:
            by_sev[p.severity] += 1
    out = {
        "tool": "nextjs-csrf-scanner",
        "version": version,
        "target": host,
        "scanned_at": _now_iso(),
        "samesite_mode": result.samesite_mode,
        "cors_preflight": (
            {
                "allow_origin": result.cors_preflight.allow_origin,
                "allow_methods": result.cors_preflight.allow_methods,
                "allow_headers": result.cors_preflight.allow_headers,
                "allow_credentials": result.cors_preflight.allow_credentials,
                "echoes_origin": result.cors_preflight.echoes_origin,
                "wildcard": result.cors_preflight.wildcard,
            } if result.cors_preflight else None
        ),
        "summary": {
            "total": len(result.probes),
            "vulnerable": len(result.vulnerable),
            "by_severity": by_sev,
            "protected": sum(1 for p in result.probes if p.verdict == Verdict.PROTECTED),
            "not_exposed": sum(1 for p in result.probes if p.verdict == Verdict.NOT_EXPOSED),
        },
        "probes": [
            {
                "path": p.path,
                "method": p.method,
                "category": p.category,
                "status": p.status,
                "verdict": p.verdict.value,
                "severity": p.severity,
                "approx_cvss": _APPROX_CVSS.get(p.severity, 0.0),
                "baseline_status": p.baseline_status,
                "differential_match": p.differential_match,
                "body_preview": p.body_preview[:300] if p.body_preview else "",
                "error": p.error,
            }
            for p in result.probes
        ],
    }
    return json.dumps(out, indent=2)


# ────────────────────────── SARIF 2.1.0 ──────────────────────────


def sarif_report(result: ScanResult, version: str = "0.2.0") -> str:
    host = urlparse(result.target).hostname or result.target
    results = []
    for p in result.probes:
        if p.verdict != Verdict.VULNERABLE:
            continue
        results.append({
            "ruleId": "NJS-CSRF-001",
            "level": _SARIF_LEVEL.get(p.severity, "note"),
            "message": {
                "text": (
                    f"{p.method} {p.path} returned HTTP {p.status} to a "
                    f"cross-origin (Origin: evil.example) request. The route "
                    f"does not enforce CSRF protection. Category: {p.category}."
                )
            },
            "locations": [{
                "logicalLocations": [{
                    "name": f"{p.method} {p.path}",
                    "kind": "function",
                    "fullyQualifiedName": f"next.api.{p.method}.{p.path}",
                }],
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f"app{p.path}/route.ts"
                    },
                },
            }],
            "properties": {
                "severity": p.severity,
                "approx_cvss": _APPROX_CVSS.get(p.severity, 0.0),
                "category": p.category,
                "target_host": host,
                "differential_match": p.differential_match,
            },
        })
    # Add a CORS-misconfig result when detected
    cors = result.cors_preflight
    if cors and cors.echoes_origin and cors.allow_credentials:
        results.append({
            "ruleId": "NJS-CSRF-002",
            "level": "error",
            "message": {
                "text": (
                    f"CORS preflight on the target echoed the attacker-supplied "
                    f"Origin and returned Access-Control-Allow-Credentials: true. "
                    f"Any origin can now perform authenticated fetch()."
                )
            },
            "locations": [{
                "logicalLocations": [{
                    "name": "CORS preflight",
                    "kind": "middleware",
                    "fullyQualifiedName": "next.middleware.cors",
                }],
            }],
            "properties": {
                "severity": "critical",
                "approx_cvss": 9.1,
                "target_host": host,
                "allow_origin": cors.allow_origin,
                "allow_credentials": cors.allow_credentials,
            },
        })
    out = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "nextjs-csrf-scanner",
                    "version": version,
                    "informationUri":
                        "https://github.com/TreRB/nextjs-csrf-scanner",
                    "rules": _SARIF_RULES,
                }
            },
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": _now_iso(),
            }],
            "properties": {"target_host": host},
            "results": results,
        }],
    }
    return json.dumps(out, indent=2)


# ────────────────────────── Markdown ──────────────────────────


def markdown_report(result: ScanResult, version: str = "0.2.0") -> str:
    host = urlparse(result.target).hostname or result.target
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low")}
    for p in result.probes:
        if p.verdict == Verdict.VULNERABLE:
            by_sev[p.severity] += 1

    lines = [
        f"# nextjs-csrf-scanner v{version}",
        "",
        f"- **Target:** {host}",
        f"- **Scanned:** {_now_iso()}",
    ]
    if result.samesite_mode:
        lines.append(f"- **SameSite cookie mode:** `{result.samesite_mode}`")
    lines.append("")

    if result.cors_preflight:
        cors = result.cors_preflight
        lines.append("## CORS preflight")
        lines.append("")
        if cors.echoes_origin and cors.allow_credentials:
            lines.append("**CRITICAL:** server echoes attacker Origin AND sets credentials=true.")
        lines.append(f"- `Access-Control-Allow-Origin: {cors.allow_origin}`")
        lines.append(f"- `Access-Control-Allow-Credentials: {cors.allow_credentials}`")
        lines.append(f"- echoes attacker origin: **{cors.echoes_origin}**")
        lines.append(f"- wildcard `*`: **{cors.wildcard}**")
        lines.append("")

    lines.append("## Summary")
    lines.append("")
    for sev in ("critical", "high", "medium", "low"):
        if by_sev[sev]:
            lines.append(f"- **{sev.capitalize()}:** {by_sev[sev]}")
    lines.append("")

    # Findings by severity
    for sev in ("critical", "high", "medium", "low"):
        items = [p for p in result.probes
                 if p.verdict == Verdict.VULNERABLE and p.severity == sev]
        if not items:
            continue
        lines.append(f"## {sev.capitalize()} findings")
        lines.append("")
        lines.append("| Method | Path | Category | HTTP |")
        lines.append("|--------|------|----------|------|")
        for p in items:
            lines.append(f"| `{p.method}` | `{p.path}` | {p.category} | {p.status} |")
        lines.append("")
    return "\n".join(lines)


# ────────────────────────── helpers ──────────────────────────


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
