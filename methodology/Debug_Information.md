# CWE-215: Information Exposure Through Debug Information

## Overview
Debug information exposure occurs when applications unintentionally leak internal implementation details through error messages, debug endpoints, stack traces, source maps, or development artifacts left in production.

---

## Why It Happens
- Debug mode enabled in production environments
- Development configuration deployed without review
- Verbose error handlers not replaced with user-friendly ones
- Build artifacts (source maps, `.git`, backup files) not excluded from production deployment
- Logging endpoints accessible without authentication
- Version control files accessible via the web server

---

## Testing Mindset
- Debug information is almost always a stepping stone to bigger findings
- Every stack trace reveals: language, framework, file paths, library versions → CVE research
- Leaked credentials or API keys in debug output = immediate P1
- Source maps expose unminified source code → manual review for deeper bugs
- Spring Boot actuators and Django debug pages are high-value targets

---

## Where To Test
- All error states (400, 404, 500)
- Common debug/admin paths
- JavaScript source map files
- HTTP response headers
- API error response bodies
- Mobile app debug builds
- Development/staging endpoints accessible from production

---

## Testing Methodology

### Step 1 — Trigger Error States
Systematically trigger different error conditions and examine responses:

**Malformed input errors:**
```
?id=abc          (string where int expected)
?id=-1           (negative ID)
?id=null         (null literal)
?id=             (empty string)
?id=99999999999  (overflow)
```

**Malformed request errors:**
```
Send invalid JSON body: {"key": "value"
Send wrong Content-Type: binary data with application/json
Send empty body to endpoint expecting data
Send unexpected HTTP method: TRACE, PROPFIND
Omit required headers
Send extremely large values
```

**Path manipulation:**
```
/api/v1/..;/admin
/api/v1/users.bak
/api/v1/users~
/api/v1/users.orig
/non-existent-endpoint-xyz
```

In each response, look for:
- Stack traces with file paths and line numbers
- Class/method names
- Database error messages
- Framework-specific error pages
- Internal hostnames or IPs

### Step 2 — Probe Debug Endpoints
```bash
# Common debug/status paths — automate with ffuf
/debug
/debug/vars
/debug/pprof          # Go pprof
/console              # Grails, Play, Webrick
/h2-console           # H2 database console
/phpinfo.php
/info.php
/test.php
/admin.php
/_profiler            # Symfony
/_profiler/phpinfo
/__debugbar           # Laravel DebugBar
/telescope            # Laravel Telescope
/horizon              # Laravel Horizon
/actuator             # Spring Boot
/actuator/env
/actuator/beans
/actuator/mappings
/actuator/health
/actuator/logfile
/actuator/httptrace
/actuator/heapdump
/metrics              # Prometheus metrics
/status
/server-status        # Apache
/server-info          # Apache
/nginx_status         # Nginx
/api/debug
/api/status
/diagnostics
/.well-known/security.txt   # Not debug, but often reveals contacts/program info
```

```bash
# Automate with ffuf
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ -mc 200,301,302,401,403
```

### Step 3 — Check JavaScript Source Maps
Source maps (`.js.map`) allow reconstruction of original unminified source:

```bash
# If you find app.js, check:
curl https://target.com/static/js/app.js | grep "sourceMappingURL"
# → //# sourceMappingURL=app.js.map

# Download the map
curl https://target.com/static/js/app.js.map -o app.js.map

# Reconstruct source
npm install -g source-map-explorer
source-map-explorer app.js app.js.map
# or
npm install -g @nicolo-ribaudo/sourcemap-to-files
```

Search reconstructed source for:
- API keys, tokens, secrets
- Hardcoded credentials
- Internal API endpoint URLs
- Comments with sensitive information
- Business logic details useful for further testing

### Step 4 — Enumerate HTTP Response Headers
Every response headers-check:
```
Server: Apache/2.4.46 (Ubuntu)      → version disclosure
X-Powered-By: PHP/7.4.3             → version disclosure
X-AspNet-Version: 4.0.30319         → version disclosure
X-Debug-Token: abc123               → Symfony debug token
X-Debug-Token-Link: /_profiler/abc  → direct link to Symfony profiler
X-Generator: Drupal 8               → CMS version
X-CF-Powered-By: CF-Workers         → Cloudflare Workers
Via: 1.1 internal-proxy.corp.com    → internal hostname disclosure
X-Forwarded-Server: backend01.internal  → internal hostname
```

### Step 5 — Test Framework-Specific Debug Pages

**Django:**
- Enable debug mode exposure: try causing a template error or URL not found
- `DEBUG=True` pages expose full settings, installed apps, SQL queries

**Symfony:**
- `/_profiler` — full request/response history with SQL queries, events, logs
- `/_wdt/` — web debug toolbar data

**Laravel:**
- `/telescope` — full request, exception, query, event, mail logging
- `/horizon` — queue worker dashboard
- Ignition error pages expose source code

**Spring Boot:**
```bash
# Most valuable Spring Boot actuators
/actuator/env          → all environment variables (DB passwords, API keys)
/actuator/beans        → all Spring beans
/actuator/mappings     → all URL routes/controllers
/actuator/configprops  → all config properties
/actuator/logfile      → application log file
/actuator/heapdump     → JVM heap dump (contains all in-memory data including secrets)
/actuator/threaddump   → thread dump
/actuator/httptrace    → recent HTTP requests with headers
/actuator/shutdown     → POST here to shut down the application
```

**Node.js:**
- `?debug=true` query parameter
- `DEBUG=*` environment exposed via `/env` endpoint

### Step 6 — Check for Exposed Version Control
```bash
# .git directory
curl https://target.com/.git/config
curl https://target.com/.git/HEAD

# If accessible, dump with:
git-dumper https://target.com/.git/ ./dumped_repo

# .svn
curl https://target.com/.svn/entries
curl https://target.com/.svn/wc.db

# .hg (Mercurial)
curl https://target.com/.hg/
```

### Step 7 — Check Backup and Config Files
```bash
# Common backup file patterns
/config.php.bak
/config.php.old
/config.php~
/config.php.swp     # Vim swap file
/wp-config.php.bak
/.env.backup
/.env.production
/database.yml
/application.properties
/appsettings.json   # ASP.NET Core
/appsettings.Development.json
/secrets.json
/credentials.json
```

### Step 8 — Mobile App Debug Information
- Decompile APK with `apktool` or `jadx`
- Look for debug flags: `BuildConfig.DEBUG = true`
- Find debug endpoints in strings: `https://debug.api.target.com`
- Check `android:debuggable="true"` in AndroidManifest.xml
- Find logging calls that expose sensitive data: `Log.d("TAG", "Token: " + token)`

### Step 9 — API Error Response Analysis
Send malformed requests to every API endpoint and catalog error responses:
```python
import requests

# Test each endpoint with various bad inputs
bad_inputs = [
    {"id": "'; DROP TABLE--"},
    {"id": None},
    {"id": {"$gt": 0}},   # NoSQL injection probe
    {},                    # Empty body
]

for bad in bad_inputs:
    r = requests.post("https://target.com/api/endpoint", json=bad,
                      cookies={"session": "YOUR_SESSION"})
    if any(keyword in r.text.lower() for keyword in
           ["exception", "stack", "trace", "error", "mysql", "postgres", "mongo"]):
        print(f"Interesting response for input {bad}: {r.text[:500]}")
```

---

## Filter / WAF / Validation Bypass

Debug endpoints are often "protected" only by an easily-evaded front-end rule.

- **Internal-only guards**: spoof `X-Forwarded-For: 127.0.0.1`, `X-Real-IP: 127.0.0.1`, `X-Forwarded-Host: localhost`, `Host: localhost` to satisfy "LAN only" checks on actuator/console paths.
- **Path tricks to reach blocked paths**: `/actuator%2fenv`, `/actuator/..;/env`, casing, trailing slash, `;jsessionid=`, double-encoding `%252e`.
- **Extension / content-negotiation**: request `.json`, `.xml`, `;.css` to dodge a rule that only matches the bare path.
- **Verb switch**: `OPTIONS`/`TRACE`/`DEBUG` sometimes return verbose diagnostics a blocked `GET` would not.
- **Error-forcing to leak stack traces**: malformed JSON, wrong content-type, oversized values, type confusion — bypass input validation specifically to *provoke* a verbose error.
- **Source-map / backup recovery**: `.map`, `.bak`, `~`, `.old`, `.git/config` often sit outside the auth layer entirely.

---

## Practical Test Cases

- `GET /actuator/env` — Spring Boot environment variables?
- `GET /_profiler` — Symfony profiler accessible?
- `GET /telescope` — Laravel Telescope accessible?
- `GET /.git/config` — Git config exposed?
- `GET /.env` — environment file exposed?
- `GET /app.js.map` — source map available?
- Send invalid JSON body → stack trace in response?
- `GET /phpinfo.php` — PHP configuration exposed?
- `TRACE / HTTP/1.1` — TRACE method enabled?
- `GET /server-status` — Apache mod_status exposed?
- Response headers: `X-Powered-By`, `Server`, `X-Debug-Token`?
- `GET /actuator/heapdump` → download, search for passwords/tokens in heap dump

---

## Burp Suite Testing

- **Scanner**: active scanning detects many common debug exposures
- **Proxy → HTTP History**: check all response headers systematically
- **Target → Site map → right-click → Active Scan** on content discovery
- **JS Miner extension**: finds sensitive info in JS files automatically
- **Retire.js extension**: identifies outdated/vulnerable JS libraries

---

## Automation Ideas

```bash
# Nuclei — best for this category
nuclei -u https://target.com \
  -t exposures/ \
  -t misconfiguration/ \
  -t technologies/ \
  -t vulnerabilities/ \
  -severity medium,high,critical

# ffuf for path discovery
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ -mc 200,301,302

# trufflehog for secret scanning in JS
trufflehog filesystem ./downloaded_js_files/

# git-dumper for exposed .git
git-dumper https://target.com/.git/ ./repo
```

---

## Common Developer Mistakes

- `DEBUG=True` or `APP_ENV=development` in production `.env`
- Not adding `.git/` to server configuration deny rules
- Deploying source maps alongside minified JS
- Spring Boot actuators not secured behind authentication
- Verbose exception handling middleware returning full stack traces
- Logging sensitive data (tokens, passwords) and exposing log endpoints
- Not stripping development/debug middleware before production deploy

---

## Real Bug Bounty Scenarios

- **Spring Boot `/actuator/env`**: accessible without auth, returns DB password and AWS secret key → critical
- **Source map disclosure**: `app.js.map` reveals full React source with hardcoded Stripe secret key and internal API endpoint documentation
- **Symfony profiler**: `/_profiler` accessible, shows all SQL queries including one that contains hashed passwords in a `WHERE` clause
- **Django DEBUG=True**: sending an invalid URL parameter triggers Django debug page with full `settings.py` including `SECRET_KEY` and `DATABASES` credentials
- **`.git` exposure**: `git-dumper` extracts entire repository history, finds a commit where DB credentials were stored before being "removed" from current code

---

## Chaining Opportunities

- **Debug Info → Credentials → RCE or DB Access**
- **Stack Trace → Framework Version → Known CVE Exploit**
- **Source Map → Hidden Endpoints → BAC/IDOR**
- **Internal Hostname Disclosure → SSRF Target**
- **Debug Token (Symfony) → Full Request History → Session Token Theft**
- **Heap Dump → In-Memory Secrets → API Key/ATO**

---

## Reporting Notes

- **Impact**: graduated by what's exposed — credentials = P1; source code = P2; version info = P4
- **Evidence**: screenshot of the exposed data; redact any actual secrets in public reports
- **Severity**: P1 for credentials/API keys in debug output; P2 for source code or PII; P3 for stack traces/paths; P4 for version headers only
