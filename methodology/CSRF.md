# CSRF — Cross-Site Request Forgery

## Overview
CSRF tricks an authenticated user's browser into making an unintended state-changing request to the target application, using the user's existing session credentials.

---

## Why It Happens
- No CSRF token on state-changing endpoints
- CSRF token present but not validated server-side
- CSRF token tied to session but not to the specific request
- Token validated by length/format only, not by value
- SameSite cookie attribute not set (or set to `Lax` which still allows top-level navigation POSTs in some browsers)
- CORS misconfiguration allows cross-origin requests with credentials

---

## Testing Mindset
- Focus on state-changing actions: email change, password change, profile update, payment, account deletion, settings
- CSRF tokens that exist but are never validated server-side = vulnerable
- Modern browsers default to `SameSite=Lax` which mitigates many CSRF attacks — always verify actual browser behavior
- JSON content-type POSTs are not CSRF-exploitable from HTML forms, but sometimes the server accepts `text/plain` or `application/x-www-form-urlencoded` with JSON-structured body

---

## Where To Test
- Email / username change
- Password change (especially without requiring current password)
- Two-factor auth enable/disable
- Connected app authorization (OAuth)
- Payment method add/remove
- Account deletion
- API key generation / revocation
- Notification preferences
- Admin actions (ban, promote)
- File deletion
- Subscription changes

---

## Testing Methodology

### Step 1 — Identify State-Changing Requests
- Use Burp Proxy to catalog all non-GET requests
- Focus on: POST, PUT, PATCH, DELETE requests that change user state

### Step 2 — Check for CSRF Token
- Is a CSRF token present in the request?
- Where is it: request body, custom header (`X-CSRF-Token`), cookie?

### Step 3 — Test Token Validation
If a token exists:
1. **Remove it entirely** — does the request succeed?
2. **Submit an empty token** (`csrf_token=`) — success?
3. **Submit a random value** (`csrf_token=aaaaaaaaaa`) — success?
4. **Submit another user's valid token** — success? (token not tied to session)
5. **Reuse an old token** — does it expire?
6. **Change the request method**: if `POST` is protected, try `GET /api/email/change?email=attacker@evil.com`

### Step 4 — Test SameSite / Origin Header
- Check if `Origin` or `Referer` header is validated
- Remove the `Referer` header — does the request succeed?
- Set `Referer: https://evil.com` — blocked?
- Set `Origin: null` — sometimes accepted for "privacy-sensitive" contexts

### Step 5 — Build a PoC
```html
<!-- Simple POST CSRF PoC -->
<html>
<body>
  <form action="https://target.com/account/email" method="POST">
    <input name="email" value="attacker@evil.com">
    <input name="csrf_token" value="STOLEN_OR_REMOVED">
  </form>
  <script>document.forms[0].submit();</script>
</body>
</html>
```

**JSON endpoint CSRF (content-type bypass):**
```html
<!-- Try text/plain if server doesn't validate Content-Type -->
<form action="https://target.com/api/email" method="POST" enctype="text/plain">
  <input name='{"email":"attacker@evil.com","ignore":"' value='"}'>
</form>
```

**GET-based CSRF:**
```html
<img src="https://target.com/account/delete?confirm=true">
```

### Step 6 — CSRF via XSS
If XSS exists, CSRF protection is irrelevant — JS can read the CSRF token from the DOM:
```javascript
// Read CSRF token from page, use it in a forged request
const token = document.querySelector('meta[name="csrf-token"]').content;
fetch('/api/email', {
  method: 'POST',
  headers: {'Content-Type': 'application/json', 'X-CSRF-Token': token},
  body: JSON.stringify({email: 'attacker@evil.com'})
});
```

---

## Filter / WAF / Validation Bypass

Most CSRF defenses can be probed for weak validation before concluding they are solid.

- **Token removal / emptying**: delete the token param entirely, send it empty, or send a token of the correct length but wrong value — many apps "fail open".
- **Method swap**: if `POST` requires a token, retry as `GET` or with `X-HTTP-Method-Override: POST`.
- **Token not tied to session**: use a valid token minted in *your* session against the victim's session.
- **Content-Type trick**: switch `application/json` to `text/plain` or `application/x-www-form-urlencoded` so a simple (no-preflight) cross-site form can be used.
- **SameSite gaps**: `SameSite=Lax` still allows top-level `GET` navigations and has a ~2-minute "Lax+POST" window after cookie set in some engines; look for state-changing `GET`s.
- **Double-submit weakness**: if the token is only compared cookie-vs-body, set the cookie via a sibling-subdomain XSS or a `Set-Cookie`-injecting endpoint.
- **Referer/Origin checks**: suppress `Referer` with `<meta name="referrer" content="no-referrer">`, or satisfy a loose check with `attacker.com/target.com`.

---

## Practical Test Cases

- Remove CSRF token field entirely — does action succeed?
- Replace token with `null`, `0`, `""`, `false`
- Replace with a token from a different user's session
- Change `POST` to `GET` and move body params to query string
- Set `Content-Type: text/plain` on a JSON endpoint
- Remove `Referer` header
- Set `Origin: null`
- Test actions on API subdomains (`api.target.com`) that may have looser CORS
- Test mobile API endpoints — they often skip CSRF protection
- Test logout CSRF (can attacker log victim out?)
- Test email change CSRF without confirmation step

---

## Burp Suite Testing

- **CSRF PoC Generator**: right-click any request → Engagement Tools → Generate CSRF PoC
- **Repeater**: remove/modify token and replay
- **Scanner**: basic CSRF detection
- **Logger**: filter state-changing requests for manual review

---

## Automation Ideas

- Burp Scanner for basic detection
- Manual PoC generation for all sensitive endpoints
- `csrf-poc-generator` tools (Burp built-in is usually sufficient)

---

## Common Developer Mistakes

- Generating a CSRF token in the form but never validating it server-side
- Validating that the token *exists* (not empty) but not validating the *value*
- CSRF protection on the web app but not the mobile API
- Using the same token across multiple sessions (static CSRF token)
- Checking `Referer` but allowing requests with no `Referer` header

---

## Real Bug Bounty Scenarios

- **Token not validated**: CSRF token in form, but deleting it from the request → action still succeeds → email change CSRF
- **Mobile API no CSRF**: web endpoint has CSRF protection, but `api.target.com/v1/email/change` (used by mobile app) has none
- **Method change**: `POST /settings/email` protected, `GET /settings/email?email=attacker@evil.com` not protected
- **Logout CSRF**: `<img src="https://target.com/logout">` logs users out, combined with phishing for ATO

---

## Chaining Opportunities

- **CSRF + XSS → ATO**: XSS reads CSRF token, triggers CSRF action
- **CSRF + Open Redirect**: CSRF on OAuth authorization = token theft
- **CSRF + IDOR**: CSRF triggers action on victim's behalf that exploits IDOR
- **CSRF + Account Takeover**: CSRF email change + password reset to attacker's email

---

## Reporting Notes

- **Impact**: always tie to a specific action and its consequence (email change → ATO, delete account, payment change)
- **Evidence**: working PoC HTML file; video demonstration recommended
- **Severity**: P2 if email change without re-auth; P3 for lower-impact state changes; P4 for logout/preference changes
