---
name: bb-redirect
description: Hunt open redirects and their escalations — redirect/return/next/callback params that send users to attacker origins, with the full filter-bypass set (scheme-relative //, backslash, missing-slash, whitelisted-prefix, @-host, null-byte, encoded). Prioritizes impact chains: OAuth code/token theft, SSRF pivots, and CRLF. Use whenever the user mentions open redirect, URL redirection, redirect_uri, next/return/callback params, or "redirects to any domain".
---

# Open Redirect Hunter

Open redirect alone is often Low — its value is the **chain**: OAuth `code`/token theft, SSRF allowlist bypass, phishing with a trusted domain. Always ask "what does redirecting this flow give me?"

## Find candidates
- Params: `redirect`, `url`, `next`, `return`, `returnUrl`, `continue`, `dest`, `destination`, `callback`, `redir`, `r`, `u`, `goto`, `out`, `target`, `view`, `page`, `file`.
- Also path-based redirects and `Location`-emitting endpoints (login, logout, SSO callbacks).

## Payloads + bypasses (test the full set per param)
```
https://evil.tld/                 whitelisted-prefix:  https://target.com.evil.tld/
//evil.tld/                       missing slash:       https:/evil.tld/
/\evil.tld/                       backslash mix:       /\/evil.tld/
https://target.com@evil.tld/      null byte:           https://evil.tld%00.target.com/
%2f%2fevil.tld   %5c%5cevil.tld   double-encode:       %252f%252fevil.tld
```
- Confirm via the `Location` header AND meta-refresh / `location.href=` JS redirects (not just 3xx).

## Filter / WAF bypass
- Allowlist that checks "starts with target.com" → `target.com.evil.tld`, `target.com@evil.tld`.
- "contains target.com" → `evil.tld/target.com`, `evil.tld?x=target.com`.
- Scheme filters → `//`, `https:/`, backslashes, CR/LF, data:/javascript: for DOM-based sinks.
- Decoding gaps → single/double URL-encode, unicode dot/slash.

## Escalation chains (where the points are)
- **OAuth**: bend `redirect_uri` / the post-login redirect so the `code`/token lands on your origin (see bb-oauth) → account takeover.
- **SSRF**: an open redirect on an allowlisted host lets an SSRF follow the 3xx to an internal target (see bb-ssrf).
- **CRLF**: same param sometimes injects headers (see bb-crlf).
- **DOM open redirect**: `location`/`location.href`/`window.open` fed by `location.hash`/param → client-side redirect, often XSS-adjacent (`javascript:`).

## Workflow
1. Collect redirect params (recon `redirect_ssrf.txt`).
2. Fire the bypass set; confirm external navigation via Location or JS/meta.
3. Immediately test the chain: OAuth callback, SSRF allowlist, CRLF.
4. PoC the highest-impact chain, not the bare redirect.

## Tooling
- `qsreplace` + curl / `httpx` to fire payloads; the recon script `--test-redirects` module (multi-payload) for bulk triage.

## Verdict + evidence
- Deliverable: the request + evidence of navigation to the attacker origin, and the chain outcome if any.
- Severity: Low for a bare redirect; High when chained to OAuth token theft / ATO or SSRF.
- Remediation: allowlist redirect targets (exact host match), avoid user-controlled absolute URLs, map tokens to a fixed callback.
