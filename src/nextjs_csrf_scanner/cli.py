"""CLI entry point."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .reporter import (
    json_report,
    markdown_report,
    sarif_report,
    text_report,
)
from .scanner import (
    DEFAULT_ENDPOINTS,
    Scanner,
    Verdict,
    generate_poc_html,
)


FORMATS = ("text", "json", "sarif", "markdown")


def _parse_endpoint(s: str) -> tuple[str, str, str]:
    """Accept PATH:METHOD or PATH:METHOD:CATEGORY."""
    parts = s.split(":")
    if len(parts) < 2:
        raise argparse.ArgumentTypeError(
            f"endpoint must be 'PATH:METHOD' or 'PATH:METHOD:CATEGORY' (got {s!r})"
        )
    path = parts[0]
    method = parts[1].upper().strip()
    category = parts[2] if len(parts) >= 3 else ""
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
        raise argparse.ArgumentTypeError(f"unsupported method: {method}")
    return path, method, category


def _parse_skip(s: str) -> tuple[str, str]:
    if ":" not in s:
        raise argparse.ArgumentTypeError("skip must be 'PATH:METHOD'")
    path, method = s.rsplit(":", 1)
    return path, method.upper()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="nextjs-csrf-scanner",
        description=(
            "Probe Next.js App Router /api routes for cross-site CSRF. "
            "Finds state-changing endpoints that accept a request from a "
            "foreign Origin/Referer with the victim's session cookie."
        ),
        epilog=(
            "Example:\n"
            "  nextjs-csrf-scanner \\\n"
            "      --url https://app.example.com \\\n"
            "      --cookies cookies.txt \\\n"
            "      --format sarif --out findings.sarif --ci"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    target = ap.add_argument_group("target")
    target.add_argument("--url", required=True,
                        help="App base URL (https://app.example.com)")
    target.add_argument("--cookies",
                        help="Netscape-format cookies file for the logged-in user")
    target.add_argument("--cookie-header",
                        help="Raw Cookie header value (alternative to --cookies)")
    target.add_argument("--evil-origin", default="https://evil.example",
                        help="Origin to use for cross-origin probes "
                             "(default: https://evil.example)")

    scan = ap.add_argument_group("scan")
    scan.add_argument("--endpoint", action="append", type=_parse_endpoint,
                      default=[],
                      help="Probe PATH:METHOD or PATH:METHOD:CATEGORY in "
                           "addition to defaults. Repeatable.")
    scan.add_argument("--only-endpoints", action="store_true",
                      help="Only probe endpoints given via --endpoint")
    scan.add_argument("--skip", action="append", type=_parse_skip, default=[],
                      help="Skip PATH:METHOD. Repeatable.")
    scan.add_argument("--dry-run", action="store_true",
                      help="Don't actually send requests")
    scan.add_argument("--no-cors-check", action="store_true",
                      help="Skip the CORS preflight check")
    scan.add_argument("--no-samesite-check", action="store_true",
                      help="Skip the SameSite cookie detection")
    scan.add_argument("--no-auth-check", action="store_true",
                      help="Skip the initial /api/me auth probe")
    scan.add_argument("--timeout", type=int, default=10,
                      help="HTTP timeout seconds (default 10)")
    scan.add_argument("--verbose", action="store_true",
                      help="Print per-endpoint classification to stderr")

    output = ap.add_argument_group("output")
    output.add_argument("--format", choices=FORMATS, default="text",
                        help="Output format (default: text)")
    output.add_argument("--out",
                        help="Write report to a file instead of stdout")
    output.add_argument("--only-vulnerable", action="store_true",
                        help="Text format: omit protected/not-exposed endpoints")
    output.add_argument("--generate-poc", metavar="PATH:METHOD",
                        help="Write an HTML CSRF PoC exploit for this "
                             "(path,method) to the path given by --poc-out")
    output.add_argument("--poc-out", default="poc.html",
                        help="Where to write the PoC HTML (default: poc.html)")
    output.add_argument("--ci", action="store_true",
                        help="CI mode: exit non-zero on any vulnerable finding")

    ap.add_argument("-V", "--version", action="version",
                    version=f"nextjs-csrf-scanner {__version__}")

    args = ap.parse_args(argv)

    scanner = Scanner(
        url=args.url,
        cookies_path=args.cookies,
        cookie_header=args.cookie_header,
        timeout=args.timeout,
        evil_origin=args.evil_origin,
        verbose=args.verbose,
    )

    if not args.no_auth_check and not args.dry_run:
        code = scanner.verify_auth()
        if code not in (200, 201, 204):
            print(
                f"warning: /api/me same-origin GET returned {code}. "
                f"Session cookie may be invalid — probes can still run but "
                f"results will be noisy. Use --no-auth-check to silence.",
                file=sys.stderr,
            )

    endpoints = args.endpoint if args.only_endpoints \
        else (list(DEFAULT_ENDPOINTS) + list(args.endpoint))
    skip = set(args.skip)

    result = scanner.scan(
        endpoints=endpoints,
        dry_run=args.dry_run,
        skip=skip,
        check_cors=not args.no_cors_check,
        check_samesite=not args.no_samesite_check,
    )

    # Optional PoC generation
    if args.generate_poc:
        path, method, *_ = args.generate_poc.split(":", 2) + ["", "", ""]
        poc_html = generate_poc_html(args.url, path, method.upper())
        Path(args.poc_out).write_text(poc_html)
        print(f"PoC written to {args.poc_out}", file=sys.stderr)

    # Format the report
    if args.format == "json":
        report = json_report(result, version=__version__)
    elif args.format == "sarif":
        report = sarif_report(result, version=__version__)
    elif args.format == "markdown":
        report = markdown_report(result, version=__version__)
    else:
        report = text_report(result, only_vulnerable=args.only_vulnerable,
                             version=__version__)

    if args.out:
        with open(args.out, "w") as f:
            f.write(report)
            if not report.endswith("\n"):
                f.write("\n")
    else:
        print(report)

    # CI-friendly exit code
    if args.ci or args.format == "text":
        return 1 if result.vulnerable else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
