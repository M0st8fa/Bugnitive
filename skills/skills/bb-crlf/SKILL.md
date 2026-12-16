---
name: bb-crlf
description: Hunt CRLF injection, HTTP response splitting and header injection — unsanitized %0d%0a reaching response headers (Location, Set-Cookie, custom headers) or upstream request headers. Escalates to header injection, session fixation, cache poisoning, and response-splitting XSS. Use whenever the user mentions CRLF, carriage return line feed, %0d%0a, response splitting, header injection, Set-Cookie injection, or input reflected into HTTP headers.
---

# CRLF Injection / Response Splitting Hunter

Goal: get a `\r\n` into an HTTP header the server emits (or an upstream request it makes). One CRLF = add a header; two CRLFs = inject a body (→ XSS). Modern servers strip raw CR/LF in many sinks, so the wins are in redirects, cookies, and upstream request construction.

## Find header reflection
- Inject a unique marker and search the RESPONSE HEADERS (raw view), not just the body.
- Prime sinks: redirect `Location`, reflected `Set-Cookie`, custom `X-*`, `Content-Type`, CORS origin echo, language/locale params.

## Core payloads
```
?p=test%0d%0aX-Injected:%20true            # header injection
?p=test%0d%0aSet-Cookie:%20sid=attacker    # cookie/session fixation
?p=test%0d%0a%0d%0a<svg onload=alert(1)>   # response splitting → XSS
```

## Filter / WAF bypass
- Encoding: `%0D%0A`, double-encode `%250d%250a`, lone `%0a` or `%0d`, unicode/fullwidth CRLF `%E5%98%8A%E5%98%8D` (down-normalized by some stacks), ` `/` ` in JS-reflected contexts.
- Inject via the URL path or a header value if the query param is filtered.
- Header-folding: leading space/tab after the CRLF for lenient parsers.
- Chained decode (gateway + app decode twice) revives a stripped payload.
- If the response is sanitized but an upstream request isn't, target the upstream header construction (webhooks, fetchers) — add an auth/host header to the server's outbound request.

## Workflow
1. Enumerate params/paths/headers that reflect into response headers (recon `redirect_ssrf` + header-reflecting params).
2. Inject CRLF variants; confirm an injected header in the raw response.
3. Escalate: `Set-Cookie` (fixation), split body (XSS), cache-poisoning headers (affects other users), or upstream header injection.
4. Prove impact with a minimal PoC.

## Tooling
- `crlfuzz` for bulk scanning; `nuclei` CRLF templates.
- Burp Repeater (raw response view) + Intruder with a CRLF payload list.

## Verdict + evidence
- Deliverable: request + raw response showing the attacker-controlled header/body (or the poisoned cache entry / upstream request).
- Severity: P2–P3 for header injection; P1–P2 when it yields XSS, session fixation, or cross-user cache poisoning.
- Remediation: strip/reject CR/LF in all header-bound values; use framework header APIs; allowlist redirect targets.
