"""CLI entry point."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .scanner import DEFAULT_ENDPOINTS, Scanner, ScanResult, Verdict


def _parse_endpoint(s: str) -> tuple[str, str]:
    if ":" not in s:
        raise argparse.ArgumentTypeError(f"endpoint must be 'PATH:METHOD' (got {s!r})")
    path, method = s.rsplit(":", 1)
    method = method.upper().strip()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
        raise argparse.ArgumentTypeError(f"unsupported method: {method}")
    return path, method


def _text_report(result: ScanResult, show_protected: bool) -> str:
    lines = []
    lines.append(f"nextjs-csrf-scanner v{__version__}")
    lines.append(f"target: {result.target}")
    lines.append("")
    icon = {
        Verdict.VULNERABLE: "[!]",
        Verdict.PROTECTED: "[ok]",
        Verdict.NOT_EXPOSED: "[~]",
        Verdict.UNKNOWN: "[?]",
    }
    for p in result.probes:
        if not show_protected and p.verdict in (Verdict.PROTECTED, Verdict.NOT_EXPOSED):
            continue
        lines.append(f"{icon[p.verdict]} {p.method} {p.path}")
        if p.dry_run and not p.error:
            lines.append("    dry-run: would send request.")
        elif p.error and not p.status:
            lines.append(f"    {p.error}")
        else:
            lines.append(f"    status: {p.status}")
            if p.verdict == Verdict.VULNERABLE:
                lines.append("    cross-origin Origin+Referer were accepted. Endpoint is likely")
                lines.append("    vulnerable to CSRF, OR relies on SameSite=Lax alone.")
                if p.body_preview.strip():
                    lines.append(f"    body: {p.body_preview[:120]}")
            elif p.verdict == Verdict.PROTECTED:
                lines.append("    cross-origin request was rejected. Looks protected.")
            elif p.verdict == Verdict.NOT_EXPOSED:
                lines.append("    method not accepted on this route.")
            else:
                lines.append(f"    ambiguous status. body: {p.body_preview[:120]}")
        lines.append("")

    vuln = result.vulnerable
    lines.append(f"{len(vuln)} likely-vulnerable, "
                 f"{sum(1 for p in result.probes if p.verdict == Verdict.PROTECTED)} protected, "
                 f"{sum(1 for p in result.probes if p.verdict == Verdict.NOT_EXPOSED)} not exposed, "
                 f"{sum(1 for p in result.probes if p.verdict == Verdict.UNKNOWN)} unknown.")
    return "\n".join(lines)


def _json_report(result: ScanResult) -> str:
    out = {
        "tool": "nextjs-csrf-scanner",
        "version": __version__,
        "target": result.target,
        "probes": [
            {
                "path": p.path,
                "method": p.method,
                "status": p.status,
                "verdict": p.verdict.value,
                "body_preview": p.body_preview,
                "error": p.error,
                "dry_run": p.dry_run,
            }
            for p in result.probes
        ],
    }
    return json.dumps(out, indent=2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="nextjs-csrf-scanner",
        description=(
            "Probe Next.js App Router /api routes for cross-site CSRF. "
            "Finds state-changing endpoints that accept a request from an evil Origin."
        ),
    )
    ap.add_argument("--url", required=True, help="App base URL (https://app.example.com)")
    ap.add_argument("--cookies", help="Netscape-format cookies file for the logged-in user")
    ap.add_argument("--cookie-header", help="Raw Cookie header value (alternative to --cookies)")
    ap.add_argument("--endpoint", action="append", type=_parse_endpoint, default=[],
                    help="Probe this 'PATH:METHOD' in addition to defaults. Repeatable.")
    ap.add_argument("--only-endpoints", action="store_true",
                    help="Only probe endpoints given via --endpoint (ignore defaults)")
    ap.add_argument("--skip", action="append", type=_parse_endpoint, default=[],
                    help="Skip this 'PATH:METHOD' (don't actually send). Repeatable.")
    ap.add_argument("--dry-run", action="store_true",
                    help="Don't actually send requests, just print what would be probed")
    ap.add_argument("--show-protected", action="store_true",
                    help="Include protected / not-exposed endpoints in the text report")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON")
    ap.add_argument("--out", help="Write report to a file")
    ap.add_argument("--timeout", type=int, default=10, help="HTTP timeout (default 10)")
    ap.add_argument("--no-auth-check", action="store_true",
                    help="Skip the initial /api/me auth probe")
    ap.add_argument("-V", "--version", action="version", version=f"nextjs-csrf-scanner {__version__}")
    args = ap.parse_args(argv)

    scanner = Scanner(
        url=args.url,
        cookies_path=args.cookies,
        cookie_header=args.cookie_header,
        timeout=args.timeout,
    )

    if not args.no_auth_check and not args.dry_run:
        code = scanner.verify_auth()
        if code not in (200, 201, 204):
            print(
                f"warning: /api/me same-origin GET returned {code}. "
                f"The session cookie may be invalid; probes can still run but "
                f"results will be noisy. Use --no-auth-check to silence.",
                file=sys.stderr,
            )

    endpoints = args.endpoint if args.only_endpoints else (list(DEFAULT_ENDPOINTS) + list(args.endpoint))
    skip = set(args.skip)
    result = scanner.scan(endpoints=endpoints, dry_run=args.dry_run, skip=skip)

    if args.as_json:
        report = _json_report(result)
    else:
        report = _text_report(result, show_protected=args.show_protected)

    if args.out:
        with open(args.out, "w") as f:
            f.write(report)
            if not report.endswith("\n"):
                f.write("\n")
    else:
        print(report)

    # CI-friendly exit code
    return 1 if result.vulnerable else 0


if __name__ == "__main__":
    sys.exit(main())
