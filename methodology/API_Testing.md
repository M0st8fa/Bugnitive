# API Security Testing

## Overview
API testing focuses on REST and mobile API endpoints that often have weaker security controls than web interfaces — missing auth, excessive data exposure, no rate limiting, and logic bypasses.

---

## Why It Happens
- APIs designed for internal use exposed publicly
- Mobile APIs created with less security focus than web APIs
- Versioned APIs where old versions have fewer controls
- API documentation reveals attack surface
- APIs assume trusted clients (mobile apps) and skip validation

---

## Testing Mindset
- APIs trust their clients more than web apps trust browsers
- Every field returned in an API response might be settable (mass assignment)
- Mobile APIs often have no CSRF protection and weaker rate limits
- API versioning creates shadow attack surface (`/v1/` vs `/v2/`)
- The Swagger/OpenAPI spec is your roadmap if you can find it

---

## Where To Test
- REST API endpoints discovered from JS files, Burp history, Swagger docs
- Mobile API endpoints (intercept mobile app traffic)
- Internal APIs exposed via misconfigured proxies
- Deprecated API versions
- Webhook endpoints
- Public API documentation (Swagger UI, Postman collections)

---

## Testing Methodology

### Step 1 — Discover API Endpoints
```bash
# From JS files
python3 linkfinder.py -i https://target.com/app.js -o cli | grep "/api"

# From Burp history — filter by /api/
# From Wayback Machine
waybackurls target.com | grep "/api/" | sort -u

# Brute-force API paths
ffuf -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt \
  -u https://target.com/FUZZ -mc 200,201,401,403

# Common API discovery paths
/api/swagger.json
/api/openapi.json
/api/v1/swagger.json
/swagger-ui.html
/api-docs
/v1/api-docs
```

### Step 2 — Find API Documentation
- `/swagger.json`, `/openapi.yaml`, `/api/docs`, `/swagger-ui.html`
- If found, import into Burp or Postman
- Every endpoint in the docs is a test target; also test undocumented endpoints

### Step 3 — Test HTTP Methods
For every endpoint, try all HTTP methods:
```
GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD, TRACE
```
Example: `GET /api/users/123` is read-only, but `DELETE /api/users/123` might work.

### Step 4 — Test API Versioning
If you find `/api/v2/users`, also test:
```
/api/v1/users
/api/v3/users
/api/beta/users
/api/internal/users
/v1/users (without /api/)
```
Older versions often have weaker security.

### Step 5 — Test Content Type Manipulation
APIs often have different behaviors based on `Content-Type`:
```
Content-Type: application/json      # normal
Content-Type: application/xml       # may trigger XXE
Content-Type: text/plain            # may bypass CSRF
Content-Type: application/x-www-form-urlencoded  # may bypass JSON validation
```
Also try removing the Content-Type header entirely.

### Step 6 — Test for Excessive Data Exposure
- Note every field in the API response
- Compare to what the UI actually displays
- Extra fields like `passwordHash`, `internalId`, `adminNotes`, `secretKey` = vulnerability
- Filter endpoints: does `GET /api/users` return all users to non-admin?

### Step 7 — Test Object-Level Authorization (IDOR)
For every endpoint with an ID parameter:
```
GET /api/orders/1001 → try /api/orders/1002, 1003, etc.
GET /api/files/abc123 → try other hash values
```

### Step 8 — Test Function-Level Authorization
Test admin/privileged operations with a regular user token:
```
DELETE /api/users/123   # Should be admin-only
POST /api/admin/config  # Admin endpoint
GET /api/users          # All users list — admin only?
```

### Step 9 — Test Parameter Pollution
```
GET /api/users?id=1&id=2    # Which ID does the API use?
POST /api/order             
body: {"product_id": 1, "product_id": 2}  # Duplicate key in JSON
```

### Step 10 — Test API Key Security
If API keys are used:
- Is the key in query string? (`?api_key=xxx`) — logged in server logs
- Is the key in the response? (exposed to frontend)
- Is the key rotatable?
- Does the key have overly broad permissions?
- Test: use the key from an unrelated endpoint to access a protected endpoint

---

## Practical Test Cases

- `/api/v1/admin/users` with regular user token
- `DELETE /api/orders/123` instead of `GET`
- `/api/v1/users` instead of `/api/v2/users` — weaker auth?
- `Content-Type: application/xml` with XXE payload
- `GET /api/users?id=1&id=2` — which user returned?
- Add `"role": "admin"` to profile update body
- `GET /api/users` — returns all users or just yours?
- Change `Authorization: Bearer YOUR_TOKEN` to `Authorization: Bearer VICTIM_TOKEN`
- `/swagger.json` — full API spec?
- TRACE method: `TRACE /api/users/me`

---

## Burp Suite Testing

- **Scanner**: active scan all discovered API endpoints
- **Repeater**: test each endpoint with different methods and auth states
- **Param Miner**: discover hidden API parameters
- **Autorize**: test all endpoints with reduced privileges
- **OpenAPI/Swagger Parser**: import API spec, Burp auto-generates requests for all endpoints

---

## Automation Ideas

```bash
# API endpoint discovery
ffuf -w api-wordlist.txt -u https://target.com/api/FUZZ

# Import Swagger spec and test with nuclei
nuclei -u https://target.com/swagger.json -t exposures/apis/

# kiterunner — API endpoint brute force with common API paths
kr scan https://target.com -w routes-large.kite

# Test all methods on discovered endpoints
for method in GET POST PUT DELETE PATCH; do
  curl -X $method https://target.com/api/users/123 -H "Cookie: session=YOUR"
done
```

---

## Common Developer Mistakes

- Returning full database objects in API responses (excessive data exposure)
- Not applying the same auth middleware to mobile/internal API versions
- Trusting client-supplied IDs without verifying ownership
- No rate limiting on public API endpoints
- Swagger/OpenAPI docs accessible without auth in production

---

## Real Bug Bounty Scenarios

- **Old API version**: `/api/v1/user/profile` returns `passwordHash` field; `/api/v2/` strips it
- **HTTP method bypass**: `GET /api/admin/users` returns 403; `POST /api/admin/users` with no body returns 200 with user list
- **Swagger exposure**: `/api/swagger.json` reveals 12 admin endpoints not visible in UI — all accessible with regular user token
- **Excessive data**: `GET /api/users/me` returns JSON with `apiSecret`, `internalUserId`, `stripeCustomerId`

---

## Chaining Opportunities

- **API Testing + IDOR**: systematic ID enumeration across all endpoints
- **API Testing + Mass Assignment**: add undocumented fields to POST/PUT bodies
- **API Testing + BAC**: test all admin endpoints with regular user token
- **API Testing + Information Disclosure**: Swagger exposure → hidden endpoints → attack surface

---

## Reporting Notes

- **Impact**: depends on finding — unauthorized data access, privilege escalation, function abuse
- **Evidence**: request/response demonstrating the issue; highlight the specific unauthorized access
- **Severity**: varies by finding; document each issue separately
