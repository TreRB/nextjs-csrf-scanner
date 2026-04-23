# nextjs-csrf-scanner

Probe a Next.js App Router application for `/api/*` route handlers that
accept state-changing HTTP verbs (`DELETE`, `PATCH`, `PUT`, `POST`) with
only a session cookie — no CSRF token, no Origin check, no same-site
header. Finds the classic class of flaw where `DELETE /api/me` wipes an
account with one cross-origin request.

Built by [Valtik Studios](https://valtikstudios.com). MIT licensed.

## Why this exists

Next.js App Router does not enable CSRF protection by default on its
`/api/*` route handlers. A typical Supabase-SSR setup stores the auth
token in a cookie (`SameSite=Lax`), so top-level form POSTs from a
third-party site are blocked — but:

- Any stored XSS on the app domain trivially hits the endpoint.
- A compromised subdomain (e.g., a marketing blog under the apex) can
  issue the cross-site request with full cookie access.
- A malicious browser extension with host permission sees the session.
- `SameSite=Lax` does **not** protect against same-site requests from
  cached anchor navigations, iframes, or navigations initiated by a Lax-
  tolerating request method.

Cookies alone are not a CSRF defense. Apps that expose `DELETE /api/me` or
`PATCH /api/account` to a session-cookie-authenticated user without any
additional origin check are one XSS or one subdomain compromise away from
cross-tenant account deletion.

This tool finds those endpoints.

## What it probes

Default endpoint list (configurable):

```
/api/me                  DELETE, PATCH, PUT
/api/account             DELETE, PATCH, PUT
/api/user                DELETE, PATCH, PUT
/api/profile             DELETE, PATCH, PUT
/api/settings            PATCH, PUT
/api/subscription        DELETE, PATCH
/api/logout              POST
/api/organizations       DELETE, PATCH
/api/workspace           DELETE, PATCH
```

For each, the scanner:

1. Verifies the session cookie is accepted (same-origin `GET` should
   return 200).
2. Sends the state-changing verb with `Origin: https://evil.example`
   and `Referer: https://evil.example/csrf.html`.
3. If the server returns a 2xx (not 400/401/403 blocking the cross-origin
   request) without requiring a CSRF token or `x-requested-with`, the
   endpoint is vulnerable to CSRF.

## Install

```bash
pip install valtik-nextjs-csrf-scanner
# or
git clone https://github.com/TreRB/nextjs-csrf-scanner
cd nextjs-csrf-scanner
pip install -e .
```

## Use

```bash
# Against a known app (your own) — cookie file in Netscape format
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookies ./cookies.txt
```

With custom endpoints:

```bash
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookies ./cookies.txt \
    --endpoint "/api/me:DELETE" \
    --endpoint "/api/me:PATCH" \
    --endpoint "/api/account/delete:POST"
```

Destructive endpoints (the ones where a 2xx response actually mutates
state) can be listed in a skip-list if you don't want to exercise them
in production:

```bash
nextjs-csrf-scanner \
    --url https://app.example.com \
    --cookies ./cookies.txt \
    --skip "/api/me:DELETE"   # probe only, don't actually send
```

Use `--dry-run` to see what would be sent without sending anything.

### How to get the cookie file

Use the browser dev-tools cookie export (EditThisCookie extension), or
with curl from a freshly-logged-in session:

```bash
# Pseudo-example — actual auth flow is app-specific
curl -c cookies.txt -H 'Content-Type: application/json' \
    -d '{"email":"test@you.com","password":"..."}' \
    https://app.example.com/api/auth/login
```

## What it will not do

- Exploit the vulnerability. Probes send HTTP requests that the app would
  process; the tool flags the response code but doesn't, for example,
  re-confirm by actually deleting the account.
- Bypass actual CSRF protection. If the app requires a token in a custom
  header (`x-csrf-token`, `x-requested-with`, etc.), the probe will
  correctly get a 403 and the endpoint will be reported as protected.
- Work without authentication. You need a valid session cookie for the
  target user.

## What a report looks like

```
nextjs-csrf-scanner v0.1.0
target: https://app.example.com

[!] DELETE /api/me
    status: 200 OK
    body: {"success":true}
    cross-origin Origin+Referer were accepted. Endpoint likely vulnerable.

[~] PATCH /api/me
    status: 405 Method Not Allowed
    method is not exposed on this route.

[ok] DELETE /api/account
    status: 403 Forbidden
    cross-origin request was rejected.

[skip] /api/stripe/portal:POST  (not in probe list; pass --endpoint to check)
```

## Fixes (for developers)

- Require re-authentication at the moment of deletion (re-prompt password,
  call the auth server, then perform DELETE).
- Send a one-time email-linked confirmation before any hard-delete.
- Add an explicit CSRF header check: reject any state-changing method
  that lacks `x-valtik-csrf` (or similar) matching a server-issued token.
- Use a same-origin check helper that rejects any request with an Origin
  or Referer outside the app host.
- Soft-delete with a 30-day cancellation window.

## Scope / ethics

Only run against applications you own or have written permission to test.
Even though the tool does not exploit anything, issuing DELETE/PATCH
requests against someone else's running app is not OK.

## License

MIT.
