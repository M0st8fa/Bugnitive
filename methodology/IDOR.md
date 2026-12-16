# IDOR — Insecure Direct Object Reference

## Overview
IDOR occurs when an application exposes internal object references (IDs, filenames, hashes) that an attacker can manipulate to access resources belonging to other users without authorization.

---

## Why It Happens
- Authorization checks performed only at the UI layer, not the API layer
- Backend trusts user-supplied IDs without verifying ownership
- Sequential or predictable identifiers make enumeration trivial
- APIs designed for internal use exposed publicly without access controls
- Object references embedded in client-controlled parameters (JSON body, headers, cookies)

---

## Testing Mindset
- Developers assume that *knowing* an ID implies *owning* it
- Authorization is often added to UI routes but forgotten on underlying API endpoints
- Features added late (mobile API, v2 endpoints, export functions) frequently skip auth checks
- Look for *any* parameter that references a resource: numeric IDs, GUIDs, emails, usernames, filenames, hashes
- Think: "If I replace this value with another user's value, what happens?"

---

## Where To Test
- User profile endpoints (`/api/users/{id}`)
- Account settings, email preferences
- Order history and order details (`/orders/{id}`)
- Invoice and receipt downloads
- File upload/download endpoints
- Ticket/support systems
- Admin APIs (vertical IDOR)
- Password reset flows (token/user ID in body)
- Notification preferences
- Invite/share links
- Export and report generation
- Messaging/inbox systems

---

## Testing Methodology

### Step 1 — Identify Object References
- Intercept all requests with Burp Proxy
- Tag every parameter that looks like a reference: numeric IDs, UUIDs, emails, hashes, filenames
- Note parameters in: URL path, query string, JSON body, form data, cookies, headers

### Step 2 — Create Two Accounts
- Account A (attacker) and Account B (victim)
- Generate resources with Account B (order, file, ticket, etc.)
- From Account A, replace your own ID with Account B's ID

### Step 3 — Test Horizontal IDOR
- Replace your resource ID with another user's ID
- Compare response: does it return the other user's data?
- Test all HTTP methods: GET, POST, PUT, PATCH, DELETE

### Step 4 — Test Vertical IDOR
- Replace your user ID with an admin user ID
- Modify role/permission parameters in the request body
- Access admin-only endpoints using a regular user session

### Step 5 — Test Parameter Locations
- Move the ID from query string to body and vice versa
- Add the ID as a header (e.g., `X-User-ID`)
- Try adding a second `id` parameter (duplicate keys)
- Test nested JSON: `{"user": {"id": "victim_id"}}`

### Step 6 — Indirect IDOR
- Actions that reference objects without a direct ID:
  - "Delete last uploaded file" — does it delete *your* file or another user's?
  - "Get my notifications" — are results scoped to the authenticated user?

### Step 7 — State-Dependent IDOR
- Access resources in states you shouldn't reach (e.g., another user's pending order)
- Modify completed/closed tickets
- Read private messages after conversation is archived

### Step 8 — GUID / UUID Prediction & Leakage
"Unguessable" IDs are only safe if they're both unguessable AND unleaked:
- **Version check**: UUIDv1 is time+MAC based → partially predictable; UUIDv4 is random. Decode the version nibble (`xxxxxxxx-xxxx-Vxxx-...`). v1/v2 → attempt prediction around a known timestamp
- **Leakage sources — harvest, don't guess**: list/search endpoints returning others' IDs, JS bundles, HTML `data-` attributes, email headers/links, error messages, logs, `Location` redirects, autocomplete, exported files, public profiles, sitemap, GraphQL/`__typename` responses, webhooks
- Once you have a victim's GUID from any source, the IDOR is the same as a numeric one
- Sequential-ish GUIDs (COMB/ordered UUIDs) leak creation order → neighbor enumeration

### Step 9 — Encoded / Hashed / Obfuscated IDs
The ID may be wrapped, not protected:
```
Base64:   MTMzNw==      → decode → 1337 → increment → re-encode
Hex:      0x539         → 1337
MD5/SHA:  of a sequential int or email → precompute & match
URL-safe b64 / double-encoding
JWT segment carrying the id → decode, change, (if unsigned/weak) re-sign
```
- Try decoding every opaque token; if it's reversible, the underlying value is often sequential
- Hashed IDs: if the hash is of a known field (email, incrementing id) with no salt, compute the victim's hash yourself

### Step 10 — Type Juggling & Array Wrapping
Break the ownership check with the ID's *shape*:
```
id=123          vs   id="123"        # string/int confusion
{"id":123}      vs   {"id":"123"}
{"id":[123]}                          # array wrapping — loop/ORM may skip the owner filter
{"id":{"id":123}}                     # nested object
id[]=myID&id[]=victimID               # mixed array: owner check passes on first, data pulled for all
{"id":"123,124"}                      # comma list
{"id":"*"}      {"id":"%"}            # wildcard/SQL-wildcard — return all?
{"id":null}     {"id":0}  {"id":-1}
```
- Array/wildcard forms sometimes bypass a `WHERE owner = me` that's applied only to scalar input

### Step 11 — HTTP Parameter Pollution (Two IDs)
Send both your ID and the victim's and let the layers disagree:
```
GET /api/record?id=MY_ID&id=VICTIM_ID
POST body: id=MY_ID    query: ?id=VICTIM_ID     # auth checks body, data layer reads query
{"id":"MY_ID","id":"VICTIM_ID"}                 # duplicate JSON key — last wins in many parsers
```
- The authorization middleware validates one occurrence; the data fetch uses the other

### Step 12 — Second-Order IDOR
The dangerous read/write happens on an ID *stored earlier*, not in the current request:
- Set a reference in step A (e.g., `profileId`, `defaultAddressId`, `reportTarget`) to a victim's value; it's used later by a different endpoint with no re-check
- Example: update your "export target" to victim's resource ID, then trigger export → victim's data in your export
- Look for flows where an ID is saved to your account/session and consumed by a downstream job, email, or report

---

## Filter / WAF / Validation Bypass

When a direct ID swap is rejected, the ownership/authorization check is often bypassable by changing the request shape.

- **Encoding / wrapping the ID**: base64, URL-encoding, hashing you can reproduce (`md5(id)`), or wrapping in an array `id[]=123` / object `{"id":{"id":123}}` to dodge a type-strict check.
- **HTTP Parameter Pollution**: `?id=self&id=victim`, `id=victim&id=self` — front-end validates the first, back-end uses the last (or vice-versa).
- **Method / content-type swap**: `GET`→`POST`, form→JSON, or `X-HTTP-Method-Override` to hit a less-guarded handler.
- **Path vs body**: move the ID between URL path, query, JSON body, and headers — guards often cover only one location.
- **Sibling/bulk endpoints**: `/export`, `/batch`, `/graphql`, `/api/v1` (older, un-patched) frequently skip the per-object check.
- **Wildcard / predictable alternates**: `me`, `0`, `*`, `null`, negative IDs, or sequential UUIDs leaked elsewhere.

---

## Practical Test Cases

- `GET /api/users/1337` — change `1337` to `1338`
- `GET /api/orders?user_id=me` — replace `me` with numeric ID
- `DELETE /api/files/abc123` — replace hash with another file hash
- `POST /api/invoices/download` body: `{"invoice_id": 999}` — try neighbor IDs
- Add `X-User-ID: victim_id` header to requests
- Change `{"owner": "my_id"}` to `{"owner": "victim_id"}` in PUT requests
- Try `0`, `-1`, `null`, `""` as ID values
- Test GUID-based endpoints: harvest GUIDs from public sources (email metadata, error messages, logs)
- Try replacing your UUID with `00000000-0000-0000-0000-000000000000`
- On file download: `GET /files/report.pdf` — guess other filenames
- Replace integer IDs with very large numbers (integer overflow boundary)
- Decode a Base64/hex ID (`MTMzNw==`→`1337`), increment, re-encode, resend
- Check UUID version nibble — v1 → attempt time-based prediction around a known create time
- Harvest victim GUIDs from JS bundles, email links, error messages, list endpoints
- `{"id":[victim_id]}` array wrapping — does the owner filter get skipped?
- `id=my_id&id=victim_id` and duplicate JSON key `{"id":"x","id":"y"}` — parameter pollution
- `{"id":"*"}` / `{"id":"%"}` wildcard — all records returned?
- Second-order: set `profileId`/`exportTarget` to victim's ID, then trigger the downstream action
- `id` as string vs int (`"123"` vs `123`) where the check casts loosely

---

## Burp Suite Testing

- **Proxy**: capture baseline requests with your own IDs
- **Repeater**: manually replace IDs and compare responses; use Comparer to diff responses
- **Intruder**: enumerate numeric IDs (Sniper, number payload `1` to `9999`)
- **Logger**: filter by endpoint to identify all ID-bearing requests
- **Autorize extension**: automatically replaces session cookies and tests every request with a lower-privilege session — ideal for bulk IDOR detection
- **AuthMatrix**: test multiple roles across multiple endpoints in a matrix view
- **Match & Replace**: auto-swap your ID for a victim ID on every request

---

## Automation Ideas

- **Autorize** (Burp extension) — most efficient; configure with two sessions
- **AuthMatrix** — for multi-role applications
- Custom Python script: iterate IDs `1..10000`, flag responses with `200` and different user data
- `ffuf -w ids.txt -u https://target.com/api/orders/FUZZ -H "Cookie: session=your_token"`
- Harvest UUIDs from JS files, error messages, email headers, then test each

---

## Common Developer Mistakes

- Validating ownership in the UI controller but not in the service/repository layer
- Using the user ID from the request body instead of from the authenticated session
- Not re-validating ownership when updating nested resources
- Forgetting to scope bulk operations (`/api/export?user_id=X`) to the session user
- Returning full objects (including other users' fields) in list endpoints

---

## Real Bug Bounty Scenarios

- **Order history**: `GET /api/orders/{id}` — numeric IDs, increment by 1, access other users' order details including name, address, items
- **Invoice PDF**: `POST /download` with `{"document_id": 1042}` — sequential IDs, download competitor invoices
- **Email preferences**: `GET /preferences/{email}` — replace email with another user's, toggle their notification settings (P3 on some programs, P2 if PII exposed)
- **Admin user list**: regular user hits `/api/v2/admin/users` which was added without middleware — vertical IDOR returning all user emails and roles
- **File sharing**: shared link tokens derived from username + timestamp — predictable, allows accessing private files
- **UUID leaked in list endpoint**: `/api/projects` returns every project's UUID across tenants; feeding a foreign UUID to `/api/projects/{uuid}` returns full data — "random" ID defeated by leakage
- **Base64 IDOR**: `document=MTA0Mg==` decodes to `1042`; decrementing and re-encoding walks every user's document
- **Array-wrap bypass**: `{"userId":["victim"]}` bypasses an ownership filter that only guards a scalar `userId`, returning the victim's record
- **Second-order IDOR**: setting the account's "billing contact" to a victim's user ID causes the next invoice email/export to include the victim's details
- **Parameter pollution**: auth middleware validates the `id` in the JSON body, the ORM reads the duplicate `id` from the query string → victim data returned

---

## Chaining Opportunities

- **IDOR + CSRF**: force victim's browser to trigger IDOR action
- **IDOR + Race Condition**: two concurrent requests to claim the same resource
- **IDOR + Information Disclosure**: ID reveals internal data (paths, emails, API keys)
- **IDOR → Account Takeover**: accessing password reset tokens or email change confirmations via IDOR
- **IDOR + Mass Assignment**: modify another user's object properties via IDOR

---

## Reporting Notes

- **Impact**: access to PII, financial data, or ability to modify/delete other users' resources
- **Evidence**: two accounts, two requests, proof that Account A accessed Account B's data
- **Screenshots**: request with attacker session + response showing victim data; highlight the differing user identifier
- **PoC**: step-by-step reproduction with specific IDs (redact sensitive PII in public reports)
- **Severity**: P1 if account takeover or financial data; P2 if PII; P3 if low-sensitivity data

---

## References

- [PortSwigger IDOR](https://portswigger.net/web-security/access-control/idor)
- [HackerOne Hacktivity — IDOR reports](https://hackerone.com/hacktivity?querystring=IDOR)
- [Autorize Burp Extension](https://github.com/Quitten/Autorize)
