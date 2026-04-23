# nextjs-csrf-scanner

Probe a Next.js App Router application for `/api/*` route handlers that
accept state-changing HTTP verbs (`DELETE`, `PATCH`, `PUT`, `POST`) with
only a session cookie — no CSRF token, no Origin check, no SameSite
header. Finds the classic class of flaw where `DELETE /api/me` wipes an
account from one cross-origin request.

Built by [Valtik Studios](https://valtikstudios.com). MIT licensed.

- **Severity-classified findings** (critical / high / medium / low)
- **Differential probing** — same-origin + cross-origin requests compared side-by-side
- **50+ default endpoints** across account destroy, credential destroy,
  password/email/MFA, billing, logout, and low-impact state changes
- **CORS preflight analysis** — detects `Access-Control-Allow-Origin` reflection
- **SameSite cookie detection** — reports cookie mode from live response
- **SARIF 2.1.0 + JSON + Markdown + text** output
- **PoC HTML generation** — emits a working exploit file
- **71 tests**, pure stdlib, zero external dependencies

## Why this exists

Next.js App Router does not enable CSRF protection by default on its
`/api/*` route handlers. A typical Supabase SSR setup stores the auth
token in a cookie (`SameSite=Lax`), so top-level form POSTs from a
third-party site are blocked — but:

- Any stored XSS on the app domain trivially hits the endpoint.
- A compromised subdomain (e.g., a marketing blog under the apex) can
  issue the cross-site request with full cookie access.
- Browser extension compromises. Malicious PWAs. Other same-site but
  attacker-controlled code paths.

None of those are defended by SameSite=Lax. Developers regularly ship
`DELETE /api/me` and `PATCH /api/settings` handlers that accept any
request as long as the cookie is present, and never realize the gap.

This scanner finds them automatically.

## Install

```bash
pipx install valtik-nextjs-csrf-scanner
# or
pip install valtik-nextjs-csrf-scanner
# or from source
git clone https://github.com/TreRB/nextjs-csrf-scanner
cd nextjs-csrf-scanner
pip install -e ".[dev]"
```

## Use

Basic scan (text output, 50 default endpoints, CORS + SameSite checks):

```bash
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookies cookies.txt
```

Get cookies from your browser's logged-in session. Firefox and Chrome
both export Netscape-format cookies via extensions like "cookies.txt".

Same, but pass cookie as a raw header:

```bash
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookie-header "sb-access-token=...; sb-refresh-token=..."
```

Emit SARIF for GitHub Code Scanning:

```bash
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookie-header "$COOKIE" \
    --format sarif --out findings.sarif --ci
```

Generate a PoC HTML exploit for one finding:

```bash
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookie-header "$COOKIE" \
    --generate-poc /api/me:DELETE \
    --poc-out exploit.html
```

Scan only your custom endpoints (skip defaults):

```bash
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookies cookies.txt \
    --endpoint /api/workspaces/delete:POST:account_destroy \
    --endpoint /api/admin/users:DELETE:account_destroy \
    --only-endpoints
```

### CLI flags

| Group | Flag | Effect |
|-------|------|--------|
| target | `--url` | App base URL (required) |
| target | `--cookies` | Netscape-format cookies file |
| target | `--cookie-header` | Raw Cookie header value (alternative to `--cookies`) |
| target | `--evil-origin` | Attacker origin for cross-origin probes (default: `https://evil.example`) |
| scan | `--endpoint PATH:METHOD[:CATEGORY]` | Add custom endpoint(s) to probe. Repeatable. |
| scan | `--only-endpoints` | Skip defaults, only probe user-supplied endpoints |
| scan | `--skip PATH:METHOD` | Skip one of the defaults. Repeatable. |
| scan | `--dry-run` | Don't actually send requests |
| scan | `--no-cors-check` | Skip the CORS preflight |
| scan | `--no-samesite-check` | Skip SameSite detection |
| scan | `--no-auth-check` | Skip the initial `/api/me` auth probe |
| scan | `--timeout N` | HTTP timeout seconds (default 10) |
| scan | `--verbose` | Per-endpoint classification log |
| output | `--format FMT` | `text` \| `json` \| `sarif` \| `markdown` |
| output | `--out PATH` | Write report to file instead of stdout |
| output | `--only-vulnerable` | Text output: omit protected/not-exposed |
| output | `--generate-poc PATH:METHOD` | Write a working HTML exploit |
| output | `--poc-out PATH` | Where to write the PoC (default `poc.html`) |
| output | `--ci` | Non-zero exit on vulnerable findings (any format) |

## Severity rubric

Each vulnerable finding is classified by the category of the endpoint:

| Severity | Categories | Example |
|----------|-----------|---------|
| `critical` | `account_destroy`, `credential_destroy`, `password_change`, `email_change`, `mfa_change` | `DELETE /api/me`, `DELETE /api/api-keys`, `PATCH /api/password` |
| `high` | `settings_change`, `billing_change`, `upload` | `PATCH /api/settings`, `DELETE /api/subscription` |
| `medium` | `logout`, `session_destroy` | `POST /api/logout` |
| `low` | `low_impact` | `POST /api/notifications/mark-read` |

## Example report

### Text

```
nextjs-csrf-scanner v0.2.0
target: app.example.com
samesite cookie mode: lax
cors: echoes origin + credentials=true  [CRITICAL — any origin can fetch with credentials]

── CRITICAL findings ──
  [DELETE ] /api/me
            -> HTTP 204 (cross-origin accepted)
            -> same-origin + cross-origin responses match (classic CSRF)
  [DELETE ] /api/api-keys
            -> HTTP 200 (cross-origin accepted)

── HIGH findings ──
  [PATCH  ] /api/settings
            -> HTTP 200 (cross-origin accepted)

── MEDIUM findings ──
  [POST   ] /api/logout
            -> HTTP 204 (cross-origin accepted)

summary: 4 vulnerable · 28 protected · 18 not-exposed · 50 total
```

### SARIF 2.1.0

Drop-in for GitHub Code Scanning. Each finding emits:

- `ruleId`: `NJS-CSRF-001` (cross-origin state mutation) or `NJS-CSRF-002` (CORS reflects-with-credentials)
- `level`: `error` (critical/high) / `warning` (medium) / `note` (low)
- `properties.security-severity`: approximate CVSS-3.1 score
- `help.markdown`: TypeScript remediation code snippet

Feed to GitHub via `github/codeql-action/upload-sarif@v3` — see the
drop-in workflow at
[`.github/workflows/example-scan.yml`](.github/workflows/example-scan.yml).

## Remediation

The minimum acceptable defence for a Next.js App Router API route is
Origin header validation:

```ts
// lib/csrf.ts
const ALLOWED = [
  process.env.NEXT_PUBLIC_SITE_URL!,
  'https://yourdomain.com',
].filter(Boolean);

export function originAllowed(req: Request): boolean {
  const origin = req.headers.get('origin');
  const referer = req.headers.get('referer');
  if (origin && ALLOWED.some((a) => origin === a)) return true;
  if (referer && ALLOWED.some((a) => referer.startsWith(a))) return true;
  return false;
}

export function csrfGuard(req: Request) {
  if (!originAllowed(req)) {
    return new Response('invalid origin', { status: 403 });
  }
  return null;
}
```

Then in your route handler:

```ts
// app/api/me/route.ts
import { csrfGuard } from '@/lib/csrf';

export async function DELETE(req: Request) {
  const blocked = csrfGuard(req);
  if (blocked) return blocked;
  // ... normal logic ...
}
```

For public-internet apps, layer double-submit-cookie on top of Origin
validation for defence-in-depth.

## What it will NOT do

- Authenticate you. You bring a valid session cookie for a test user.
  The scanner does not try to log in.
- Exploit the finding. Active probes send empty JSON bodies and do not
  contain malicious payloads — the method itself (DELETE, PATCH) is the
  test. Use `--generate-poc` to produce a separate HTML exploit file
  you can then analyze under your org's security process.
- Crawl undiscovered endpoints. The default list is hand-curated. Bring
  your app-specific routes via `--endpoint`.

## Development

```bash
git clone https://github.com/TreRB/nextjs-csrf-scanner
cd nextjs-csrf-scanner
pip install -e ".[dev]"
pytest tests/ -v
```

71 tests. Test coverage includes:

- Verdict classification across the HTTP status matrix
- Severity-by-category mapping
- CSRF-block body-text regex
- PoC HTML shape verification
- Integration tests with mocked HTTP for differential probing, CORS
  preflight parsing, SameSite cookie detection
- SARIF schema compliance

## Scope and ethics

Only run this against apps you own or have explicit written permission
to test. Active probing does not exploit anything, but unsolicited
probes against third-party production systems are still not okay.

## Author

Built by Phillip (Tre) Bucchi at [Valtik Studios](https://valtikstudios.com).
We do cybersecurity consulting for SaaS and platform teams — penetration
testing, SOC 2 / PCI DSS 4.0 / HIPAA / CMMC 2.0 / NYDFS 500 readiness,
Supabase + Next.js security reviews. Based in Connecticut, serving
Dallas-Fort Worth and nationwide.

Reach us at tre@valtikstudios.com.

## License

MIT. See [LICENSE](LICENSE).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
