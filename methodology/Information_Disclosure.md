# Information Disclosure

## Overview
Information disclosure occurs when an application unintentionally exposes sensitive data — source code, stack traces, internal paths, credentials, API keys, PII, or system information.

---

## Why It Happens
- Debug mode left enabled in production
- Verbose error handling that exposes implementation details
- Backup files, `.git` directories, or config files accessible via web
- JavaScript source maps deployed to production
- HTTP response headers revealing software versions
- API responses returning more fields than the UI displays
- Log files accessible to unauthenticated users

---

## Testing Mindset
- Information disclosure is often a stepping stone — leaked credentials or internal paths enable bigger attacks
- Always look beyond what the UI shows — check raw HTTP responses for hidden fields
- Error messages are a goldmine: trigger them by sending malformed input
- Developers leave debug/dev artifacts behind constantly — check for them systematically

---

## Where To Test
- Error pages (404, 500, 403)
- JavaScript files and source maps
- HTTP response headers
- API responses (extra fields not shown in UI)
- Backup files (`.bak`, `.old`, `.swp`)
- Git/SVN repositories
- Configuration files (`.env`, `config.yml`)
- Comment fields in HTML source
- EXIF data in uploaded images
- Robots.txt and sitemap
- TRACE HTTP method
- Directory listings
- API documentation endpoints

---

## Testing Methodology

### Step 1 — Trigger Error States
Generate various error conditions and examine responses:
```
- Submit negative IDs: ?id=-1
- Submit string where number expected: ?id=abc
- Submit null: ?id=null
- Submit extremely long strings
- Submit SQL characters: ?id=1'
- Submit special chars: ?id=<>{}[]
- Request non-existent endpoints: /api/v1/notexist
- Send malformed JSON body
- Omit required headers
- Wrong Content-Type header
```
Look for: stack traces, class names, file paths, framework versions, database error messages.

### Step 2 — Check JavaScript Files
- List all JS files from Burp Proxy history
- Download and search for:
  - API keys, tokens, secrets
  - Internal IP addresses
  - Hardcoded credentials
  - Endpoint URLs not visible in UI
  - Comments with debug info
- Check for source maps: if `app.js` exists, try `app.js.map`

```bash
# Extract endpoints from JS
python3 linkfinder.py -i https://target.com/app.js -o cli

# Scan for secrets
trufflehog filesystem ./js_files/ --no-verification
semgrep --config auto ./js_files/
```

### Step 3 — Check HTTP Response Headers
```
X-Powered-By: PHP/7.2.1       (version disclosure)
Server: Apache/2.4.46         (version disclosure)
X-AspNet-Version: 4.0.30319
X-Debug-Token: ...
X-Debug-Token-Link: ...        (Symfony debug bar)
X-Generator: ...
```
Note all version-revealing headers → search CVEs.

### Step 4 — Common Sensitive File Paths
```
/.git/config
/.git/HEAD
/.env
/.env.local
/.env.production
/config.php
/config.yml
/web.config
/phpinfo.php
/info.php
/server-info
/server-status (Apache)
/actuator       (Spring Boot)
/actuator/env
/actuator/beans
/actuator/mappings
/actuator/health
/debug
/console (Django/Rails)
/_profiler  (Symfony)
/trace
/robots.txt
/sitemap.xml
/.DS_Store
/backup.zip
/backup.sql
/db.sql
/dump.sql
/.svn/entries
```

Use `ffuf` or `nuclei` to automate checking:
```bash
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u https://target.com/FUZZ -mc 200,301,302,403

nuclei -u https://target.com -t exposures/
```

### Step 5 — Git Exposure
If `/.git/` is accessible:
```bash
git-dumper https://target.com/.git/ ./dumped_repo
cd dumped_repo
git log --oneline
git show HEAD
grep -r "password\|secret\|key\|token" .
```

### Step 6 — TRACE Method
```
TRACE / HTTP/1.1
Host: target.com
X-Custom-Header: test
```
If TRACE is enabled, the response echoes all headers — can reveal internal proxy headers, authentication tokens, or internal IPs.

### Step 7 — API Response Over-Fetching
Compare what the API returns vs. what the UI displays:
- Extra fields in JSON response: `internalId`, `adminNotes`, `passwordHash`, `apiKey`, `secret`
- User list endpoint returns other users' email, phone, internal IDs
- GET /api/users/me returns sensitive fields hidden in UI but present in response

### Step 8 — Image EXIF Data
Download profile pictures, document images, and check for EXIF:
```bash
exiftool uploaded_image.jpg
```
Look for: GPS coordinates, device info, author name, internal software names.

### Step 9 — Spring Boot Actuator
If Spring Boot app is detected:
```
/actuator/env         → environment variables (DB passwords, API keys)
/actuator/beans       → all Spring beans
/actuator/mappings    → all URL routes
/actuator/configprops → configuration properties
/actuator/httptrace   → recent HTTP requests
/actuator/dump        → thread dump
/actuator/heapdump    → heap dump (contains secrets in memory)
```

---

## Filter / WAF / Validation Bypass

Sensitive files and verbose responses are often blocked by a path rule that normalization defeats.

- **Path normalization**: `/.git/config` blocked → `/.git/..%2f.git/config`, `//.git/config`, `/./.git/config`, encoded `%2e%67it`, casing on case-insensitive stores.
- **Static-handler confusion**: append `?.css`, `/.json`, `;.js` so the file is served by an un-authenticated static route.
- **Header spoofing for "internal only" data**: `X-Forwarded-For: 127.0.0.1`, `Host: localhost` to reach status/metrics pages.
- **Content-negotiation**: `Accept: application/json`, `.xml`, or format params that return un-redacted fields the HTML view hides.
- **Over-fetch via API shape**: request fewer filters, add `?fields=*`, `?expand=all`, or query GraphQL introspection to pull fields the UI masks.
- **Error provocation**: invalid types/oversized input to force stack traces, SQL errors, or framework debug pages.

---

## Practical Test Cases

- `GET /.git/config` — Git config with remote URL?
- `GET /.env` — environment variables?
- `GET /phpinfo.php` — full PHP configuration?
- `GET /actuator/env` — Spring Boot environment vars?
- `TRACE / HTTP/1.1` — echoes internal headers?
- 500 error page — stack trace with file paths?
- `GET /api/users/me` — extra fields in JSON response?
- JS source map: `GET /static/app.js.map` — source code?
- Search HTML source for API keys, tokens, hardcoded URLs
- `GET /server-status` — Apache server status page?
- `GET /backup.sql` — database dump?

---

## Burp Suite Testing

- **Scanner**: checks for common exposed files and version disclosure
- **JS Miner extension**: scans JS files for secrets and endpoints
- **Proxy → HTTP History**: review all responses for info leak indicators
- **Logger**: search response bodies for keywords: `password`, `secret`, `key`, `token`, `internal`

---

## Automation Ideas

```bash
# Directory/file discovery
ffuf -w common.txt -u https://target.com/FUZZ -mc 200,301

# Secret scanning in JS
trufflehog filesystem ./js_files/

# Nuclei exposures
nuclei -u https://target.com -t exposures/ -t misconfiguration/

# Git exposure
git-dumper https://target.com/.git/ ./repo

# Spring Boot actuator
nuclei -u https://target.com -t exposures/apis/springboot-actuator.yaml
```

---

## Common Developer Mistakes

- Deploying with `DEBUG=True` in production (Django/Flask)
- Committing `.env` files to public repos
- Leaving `phpinfo.php` on the server
- Spring Boot actuator endpoints accessible without auth
- Not stripping source maps (`*.js.map`) from production builds
- Apache/Nginx serving `.git` directory as static files
- Not rotating secrets after they've been in error logs

---

## Real Bug Bounty Scenarios

- **`.env` file exposed**: `GET /.env` returns database password, AWS credentials — critical
- **Source map disclosure**: `app.js.map` exposes full unminified source code including hardcoded API key
- **Stack trace in 500 error**: malformed JSON body triggers Django debug page with full stack trace and settings — reveals `SECRET_KEY`
- **Spring Boot `/actuator/env`**: accessible without auth, returns complete environment including AWS credentials
- **EXIF geolocation**: user-uploaded images not stripped of EXIF data — GPS coordinates reveal employee home addresses
- **Git dump**: `.git/` directory accessible, `git-dumper` extracts full repository history including past API keys

---

## Chaining Opportunities

- **Info Disclosure + SSRF**: internal IP/hostname → target for SSRF
- **Info Disclosure + SQLi**: DB credentials → direct DB access
- **Info Disclosure + ATO**: API keys, session tokens
- **Info Disclosure → RCE**: framework version → known CVE
- **JS Endpoint Disclosure + BAC**: hidden admin endpoints found in JS

---

## Reporting Notes

- **Impact**: depends on what's disclosed — credentials = P1; PII = P2; version info = P4
- **Evidence**: screenshot of the sensitive data in the response; redact actual secrets in public reports
- **Severity**: P1 for credentials/API keys; P2 for PII or session tokens; P3 for internal paths/tech stack; P4 for version headers only
