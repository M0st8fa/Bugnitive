# Broken Access Control

## Overview
Access control enforces that users can only perform actions and access resources within their intended permissions. Broken access control allows attackers to act as other users, access unauthorized functions, or escalate privileges.

---

## Why It Happens
- Authorization logic implemented inconsistently across endpoints
- Middleware applied to UI routes but not API routes
- Role checks based on client-supplied values instead of server session
- Feature flags or admin parameters not stripped from user requests
- New API versions or mobile APIs deployed without access control middleware
- Developers rely on "security by obscurity" (hidden URLs, GUIDs)

---

## Testing Mindset
- Authorization is checked at the front door but often not at inner doors
- Every endpoint that a privileged user hits should be tested with a lower-privilege session
- Think in terms of *functions* not just *data*: can I call an admin action? Can I read a restricted report?
- Role boundaries are the most interesting attack surface: user → moderator → admin → super-admin

---

## Where To Test
- Admin panels and management consoles
- User management endpoints
- Billing and subscription management
- API endpoints under `/api/v1/admin/`, `/internal/`, `/management/`
- Export and reporting functions
- Configuration endpoints
- Audit log access
- Impersonation or "act as" features
- Webhook configuration
- API key management

---

## Testing Methodology

### Step 1 — Map the Application
- Log in as admin, browse all features, capture all requests in Burp
- Log in as regular user, do the same
- Compare the two request lists — identify admin-only endpoints

### Step 2 — Test Unauthenticated Access
- Log out, replay every captured request
- Remove session cookies and tokens
- Test API endpoints directly without any auth headers

### Step 3 — Test Horizontal Access (Same Role)
- Use two accounts with the same role
- Attempt to access or modify the other account's resources (see IDOR.md for detail)

### Step 4 — Test Vertical Access (Privilege Escalation)
- From a low-privilege account, replay admin-captured requests
- Replace your session token with the low-privilege token in admin requests
- Test parameter-based role escalation: add `"role": "admin"` to request body
- Test `admin=true`, `is_admin=1`, `privilege=superuser` parameters

### Step 5 — Test HTTP Method Switching
- If `DELETE /api/users/123` returns 403, try `POST /api/users/123?_method=DELETE`
- Try `X-HTTP-Method-Override: DELETE` header
- Try all methods: GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD

### Step 6 — Test Path/URL Manipulation
- Bypass path-based access control with casing: `/Admin/users` vs `/admin/users`
- Path traversal: `/api/users/../admin/users`
- Add path suffix: `/api/admin/users.json`, `/api/admin/users;foo`
- Double-encode: `/api/%61dmin/users`

### Step 7 — Test Feature-Level Access
- Attempt to invoke admin actions (ban user, delete post, change config) from user session
- Look for hidden UI elements in page source that reveal admin endpoints
- Test API versioning: if `/api/v2/admin/X` is protected, try `/api/v1/admin/X`

---

## Filter / WAF / Validation Bypass

Access-control enforcement often lives in one layer (a gateway, a middleware, a UI guard) that can be sidestepped by changing *how* the request is shaped rather than *what* it asks for.

- **HTTP method override**: if `GET /admin` is blocked, try `POST`, `PUT`, `PATCH`, `HEAD`, or spoof via `X-HTTP-Method-Override: GET`, `X-HTTP-Method`, `X-Method-Override`.
- **Path normalization / casing**: `/Admin`, `/ADMIN`, `/admin/`, `/admin/.`, `/./admin`, `/admin%2f`, `/%61dmin`, `/admin..;/`, `/admin;/`, trailing `%00`, `%20`, `%09`, `.json`, `.css` appended.
- **URL-vs-router discrepancy**: front-end proxy blocks a path but the back-end router normalizes differently — `/public/../admin`, `/..%2fadmin`, double-encoded `%252e%252e%252f`.
- **Header-based trust spoofing**: `X-Original-URL: /admin`, `X-Rewrite-URL: /admin`, `X-Forwarded-For: 127.0.0.1`, `X-Forwarded-Host`, `Referer`-gated panels.
- **Role/flag spoofing in the request**: hidden params like `admin=true`, `role=admin`, `debug=1`, `isAdmin=1`, or JSON body fields the front-end never sends.
- **Direct back-end / API access**: skip the UI guard entirely by calling the API host, the internal hostname, or the un-gated versioned route (`/api/v1/` vs `/api/v2/`).

---

## Practical Test Cases

- `GET /api/admin/users` with user-level cookie
- `POST /api/users/123/promote` with `{"role": "admin"}` from a user account
- `DELETE /api/users/victim` with another user's session
- Add `X-Original-URL: /admin` header to a normal request
- `GET /dashboard` while unauthenticated (no redirect to login)
- Change `role=user` to `role=admin` in JWT payload (see JWT.md)
- Add `?debug=true` or `?admin=1` to any endpoint
- Access `/api/v1/internal/config` without auth
- Test all endpoints captured from admin session using user session via Autorize

---

## Burp Suite Testing

- **Autorize**: configure admin and user sessions; it auto-tests every request at both privilege levels
- **AuthMatrix**: build a matrix of roles × endpoints; identify which cells are incorrectly open
- **Repeater**: manually replay admin requests with user-level session cookies
- **Match & Replace**: auto-replace admin session cookie with user cookie in all requests
- **Logger**: filter requests by response code to find unexpected `200 OK` on admin paths

---

## Automation Ideas

- Autorize (Burp) — primary tool for BAC testing
- AuthMatrix (Burp) — multi-role scenarios
- `ffuf -w admin-wordlist.txt -u https://target.com/FUZZ` — discover admin endpoints
- Nuclei: `nuclei -t exposures/panels/` — detect admin panels
- Custom script: replay all admin requests logged from Burp with user-level cookies

---

## Common Developer Mistakes

- Checking `isAdmin` on the frontend and hiding the button, but not enforcing on the backend
- Using URL patterns for access control (`/admin/*`) but missing some paths
- Trusting `X-Forwarded-For: 127.0.0.1` to grant local/admin access
- Role stored in the JWT and not re-validated server-side
- Permissions only checked on parent resource, not on nested child resources

---

## Real Bug Bounty Scenarios

- **Admin panel accessible without login**: `/admin` returns 200 with no session; discovered via JS file endpoint leak
- **Role parameter in request body**: `POST /api/settings` with `{"user_id": 123, "role": "admin"}` — server updates the role without checking current session's privilege
- **API v1 bypass**: `/api/v2/admin/export` is restricted, `/api/v1/admin/export` is not
- **Method override**: `POST /api/users/123` with `X-HTTP-Method-Override: DELETE` successfully deletes another user's account
- **Path casing bypass**: WAF blocks `/Admin` but `/aDmIn` reaches the backend

---

## Chaining Opportunities

- **BAC + IDOR**: access another user's data, then escalate to admin actions
- **BAC + CSRF**: force privileged action via victim's browser
- **BAC + JWT manipulation**: modify role claim to gain admin access
- **BAC + Mass Assignment**: set `role=admin` via unprotected object property
- **BAC + Cache Poisoning**: cache an admin response and serve it to users

---

## Reporting Notes

- **Impact**: unauthorized data access, privilege escalation, account takeover
- **Evidence**: request/response showing low-privilege session accessing privileged resource
- **Severity**: P1 for admin access or data breach; P2 for cross-user data access

---

## References

- [OWASP Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [PortSwigger Access Control](https://portswigger.net/web-security/access-control)
