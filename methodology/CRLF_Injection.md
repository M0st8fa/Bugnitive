# CRLF Injection & HTTP Response Splitting

## Overview
CRLF injection abuses unsanitized carriage-return/line-feed (`\r\n`) characters that reach HTTP headers. By injecting `%0d%0a`, an attacker can add headers, split the response, set cookies, poison caches, or escalate to XSS via an injected body.

---

## Why It Happens
- User input reflected into a response header (redirect `Location`, `Set-Cookie`, custom headers, CORS origin echo)
- Trusting URL parameters, path segments, or header values when building outgoing headers/requests
- Logging or proxy layers that forward raw input into headers
- Frameworks that don't strip CR/LF from header-setting APIs

---

## Testing Mindset
- Find any input that lands in a **response header**, then try to break out of it with `\r\n`.
- One injected CRLF = header injection (add a header). Two CRLFs = response splitting (inject a body → XSS).
- Modern servers block raw `\r\n` in many sinks; the win is often in redirects, cookies, and upstream request construction (SSRF/smuggling-adjacent).
- Also test CR/LF into **outgoing** requests the server makes (log injection, internal header injection).

---

## Where To Test
- Redirect parameters that echo into `Location:`
- Anything reflected into `Set-Cookie`, `Content-Type`, custom `X-` headers
- `Host`/`X-Forwarded-*` handling
- Language/locale params reflected into headers
- URL path reflected into headers (some frameworks)
- Email / notification fields that build SMTP headers (header injection cousin)

---

## Testing Methodology

### Step 1 — Find Header Reflection
- Inject a unique marker and search response **headers** (not just body): `?param=marker123`
- Note the exact header it appears in and whether encoding is applied.

### Step 2 — Inject a Single CRLF (header injection)
```
?param=test%0d%0aX-Injected:%20true
?param=test%0d%0aSet-Cookie:%20session=attacker
```
- Confirm the injected header appears in the response.

### Step 3 — Response Splitting (→ body/XSS)
```
?param=test%0d%0a%0d%0a<script>alert(document.domain)</script>
?param=test%0d%0aContent-Type:%20text/html%0d%0a%0d%0a<svg onload=alert(1)>
```

### Step 4 — Session Fixation / Cookie Injection
```
?param=x%0d%0aSet-Cookie:%20sessionid=attacker-controlled
```

### Step 5 — Encoding Variations
- Test `%0d%0a`, `%0D%0A`, `%0d`, `%0a`, `%E5%98%8A%E5%98%8D` (unicode CRLF), and raw bytes.

### Step 6 — CRLF in Outgoing Requests
- Where the app uses your input to build a request to another service (webhooks, SSRF-prone fetchers), inject CRLF to add headers to **that** request.

---

## Filter / WAF / Validation Bypass

When literal `%0d%0a` is stripped, reach the parser with an encoding it decodes later, or use a sink that normalizes differently.

- **Encoding layers**: double-encode (`%250d%250a`), mixed case (`%0D%0a`), overlong/unicode CRLF (`%E5%98%8A%E5%98%8D` = fullwidth CR/LF that some stacks normalize to `\r\n`).
- **Single-char variants**: some servers act on a lone `%0a` (LF) or `%0d` (CR); try each alone.
- **UTF-8 / fullwidth**: `%u560a`/`%u560d`, ` `/` ` line separators in JS-reflected contexts.
- **Path vs query**: inject via the URL path or a header value if the query param is filtered.
- **Header-folding tricks**: leading spaces/tabs after the CRLF to satisfy lenient parsers.
- **Chained decode**: a value decoded twice (gateway + app) lets `%252e`-style payloads survive the first filter.
- **Downstream-only sinks**: if the response is sanitized but an upstream request isn't, target the upstream header construction.

---

## Practical Test Cases
- `?redirect=/%0d%0aSet-Cookie:%20x=1` — injected cookie?
- `?lang=en%0d%0aX-Test:%20pwned` — injected header?
- `?next=%0d%0a%0d%0a<svg onload=alert(1)>` — body/XSS via splitting
- Double-encoded `%250d%250a` behind a WAF
- Unicode CRLF `%E5%98%8A%E5%98%8D` where the stack down-normalizes
- CRLF into a webhook URL field → header added to the server's outbound request

---

## Burp Suite Testing
- **Repeater**: inject CRLF variants; inspect the **raw** response headers.
- **Intruder**: fuzz with a CRLF payload list across reflected params.
- **Scanner**: active scan flags header injection candidates.
- Always view the response in "raw" mode to see injected headers before the body.

---

## Automation Ideas
- `crlfuzz` — fast CRLF scanner across URL lists.
- `nuclei` CRLF templates.
- Pipe recon URLs (`redirect_ssrf`, header-reflecting params) into `crlfuzz`.
- Grep for params that reflect into headers from proxy logs.

---

## Common Developer Mistakes
- Building `Location`/`Set-Cookie` with raw user input
- Relying on client-side validation for redirect targets
- Not stripping `\r`/`\n` before calling header-setting APIs
- Forwarding user input into upstream request headers

---

## Real Bug Bounty Scenarios
- **Response splitting → reflected XSS** where the body is otherwise encoded.
- **Session fixation** via injected `Set-Cookie`.
- **Cache poisoning** by injecting cache-control/content headers that get stored.
- **Open redirect + header injection** combined from one redirect param.
- **Internal header injection** into an SSRF-style outbound request (auth header smuggling).

---

## Chaining Opportunities
- **CRLF + XSS**: splitting injects an HTML body → script execution.
- **CRLF + cache poisoning**: injected headers cached for all users.
- **CRLF + open redirect**: same sink, bigger impact.
- **CRLF + SSRF/smuggling**: header injection into upstream requests.

---

## Reporting Notes
- **Impact**: show the concrete result — injected `Set-Cookie`, a split response rendering script, or a poisoned cache entry.
- **Evidence**: raw response showing the attacker-controlled header/body.
- **Severity**: P2–P3 for header injection; P1–P2 when it yields XSS, session fixation, or cache poisoning affecting other users.
- **Remediation**: strip/reject CR/LF in all values used to build headers; use framework header APIs that enforce this; allowlist redirect targets.

---

## References
- [OWASP — CRLF Injection](https://owasp.org/www-community/vulnerabilities/CRLF_Injection)
- [PortSwigger — HTTP response header injection](https://portswigger.net/kb/issues/00200200_http-response-header-injection)
- [PayloadsAllTheThings — CRLF Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CRLF%20Injection)
- [crlfuzz](https://github.com/dwisiswant0/crlfuzz)
