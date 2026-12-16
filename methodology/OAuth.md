# OAuth 2.0 Vulnerabilities

## Overview
OAuth 2.0 is an authorization framework widely used for "Login with Google/Facebook/GitHub". Misimplementations allow account takeover, token theft, and CSRF attacks.

---

## Why It Happens
- Missing or improperly validated `state` parameter (CSRF on OAuth flow)
- Overly broad `redirect_uri` validation (open redirect → token theft)
- Authorization code reuse not prevented
- Implicit flow exposing tokens in URL fragments
- Improper scope validation on the resource server
- Mixing up authentication vs. authorization

---

## Testing Mindset
- The `state` parameter is the CSRF token — its absence = CSRF on login
- The `redirect_uri` is the most impactful parameter to manipulate
- Think about what happens if the attacker can steal the `code` or `token`
- Every "Login with X" button is worth testing
- Cross-tenant token reuse: does token issued for App A work on App B from the same provider?

---

## Where To Test
- "Login with Google/Facebook/GitHub/Apple" flows
- Third-party OAuth integrations (Slack, Salesforce, etc.)
- API OAuth flows in mobile apps
- "Connect account" / account linking features
- Internal SSO flows

---

## Testing Methodology

### Step 1 — Map the Flow
Capture the full flow:
1. Authorization request (app → OAuth provider)
2. User consent
3. Callback with `code` (provider → app)
4. Token exchange (app backend → provider)
5. API calls with `access_token`

### Step 2 — Test Missing/Broken State Parameter
- Check if `state` is present in the authorization URL
- If absent: CSRF — attacker can force victim to link their account to attacker's identity
- If present: replay the same `state` multiple times — is it single-use?
- If present: use a predictable or static `state` value — is it validated?

**CSRF PoC:**
```html
<img src="https://target.com/oauth/callback?code=ATTACKER_CODE&state=missing">
```

### Step 3 — redirect_uri Manipulation
The callback URL is the most critical parameter.

**Tests:**
```
# Exact bypass
redirect_uri=https://attacker.com

# Path traversal
redirect_uri=https://legitimate.com/../attacker.com
redirect_uri=https://legitimate.com/callback/../../../

# Subdomain wildcard abuse
redirect_uri=https://evil.legitimate.com/callback
redirect_uri=https://legitimate.com.attacker.com/callback

# Open redirect chain
redirect_uri=https://legitimate.com/redirect?url=https://attacker.com

# Adding extra path
redirect_uri=https://legitimate.com/callback/extra/path

# Query parameter addition
redirect_uri=https://legitimate.com/callback?extra=attacker.com

# Fragment injection
redirect_uri=https://legitimate.com/callback#https://attacker.com
```

### Step 4 — Authorization Code Reuse
- Complete a legitimate authorization flow, capture the `code`
- Replay the same `code` in a second token exchange request
- Code should be single-use — if not, it can be stolen from Referer headers and replayed

### Step 5 — Token Leakage via Referer
- After the callback with `code`, navigate to an external link on the page
- Check if `Referer` header includes the `code` parameter
- If yes: code theft via Referer is possible if the page loads external resources

### Step 6 — Scope Escalation
- Complete a flow requesting minimal scopes (e.g., `read:email`)
- In the token exchange, add additional scopes to the request body: `scope=read:email admin:org`
- Check if the returned token has the elevated scopes

### Step 7 — Account Linking CSRF
- The "Connect your Google account" feature links a social account to an existing app account
- If `state` is missing or not validated in this flow, an attacker can link their Google account to a victim's app account
- Subsequent "Login with Google" using attacker's Google → victim's app account = ATO

### Step 8 — Cross-App Token Reuse
- If multiple apps use the same OAuth provider with client_id validation
- Does App B accept access tokens issued to App A?
- Test: get token for App A, use it in App B's API

### Step 9 — redirect_uri Parameter Pollution & Deep Traversal
Beyond simple swaps, attack the validator's parsing:
```
# Duplicate param — validator checks the first, provider uses the last (or vice-versa)
redirect_uri=https://legit.com/cb&redirect_uri=https://attacker.com

# Path traversal normalized after validation
redirect_uri=https://legit.com/cb/../../attacker
redirect_uri=https://legit.com/%2e%2e/%2e%2e/@attacker.com
redirect_uri=https://legit.com/cb%2f%2e%2e%2f%2e%2e

# Backslash / userinfo confusion (parser discrepancy between validator and browser)
redirect_uri=https://legit.com\@attacker.com
redirect_uri=https://attacker.com\.legit.com
redirect_uri=https://legit.com%252f@attacker.com

# localhost / loopback allowances sometimes left in prod
redirect_uri=http://localhost.attacker.com/cb
```
If the authorization server validates a normalized string but the redirect uses the raw value (or the browser resolves `\`/`@` differently), the code lands on attacker infra.

### Step 10 — response_type / response_mode Confusion
Flip the flow to put the token where it leaks more easily:
```
# code → token (downgrade to implicit): token now in URL fragment
response_type=token
response_type=code%20token          # hybrid — issues both
response_type=id_token%20token

# response_mode controls how the response is delivered
response_mode=query                 # moves fragment data into query → logged/Referer-leaked
response_mode=form_post
response_mode=web_message            # postMessage delivery — test origin checks
response_mode=fragment
```
If the server honors an unexpected `response_type`/`response_mode` that the client wasn't built for, tokens surface in the query string (logs, Referer, history) or in a `postMessage` with a weak target origin.

### Step 11 — prompt=none Silent Token Theft
With an authenticated victim session at the IdP, `prompt=none` returns a code/token **without any user interaction**:
```
GET /authorize?client_id=...&redirect_uri=<attacker-controlled-or-chained>&response_type=token&prompt=none
```
- If combined with a weak `redirect_uri` (Step 9) or an open redirect on the client domain, the victim silently hands over a code/token just by loading the page — zero-click ATO
- Also test `prompt=none` to detect whether the session can be silently re-used across clients

### Step 12 — Pre-Account-Linking (Deauth / Pre-ATO)
Takeover *before* the victim registers, or by pre-linking:
- Register the victim's email at the app with password login, leave it; when the victim later "Logs in with Google" using the same email, the accounts merge → you share the account
- Or: start the "Connect Google" linking flow as the attacker, capture the linking request, and (with missing `state`) deliver it to the victim so **your** Google identity links to **their** account → log in as them later
- Test whether email verification is required before an OAuth identity is bound to an existing local account

### Step 13 — Leaking code via Open-Redirect / Referer Chain
Chain a benign open redirect on the *client's own* domain so the strict `redirect_uri` allowlist is satisfied but the code still escapes:
```
redirect_uri=https://legit.com/callback?next=https://attacker.com
redirect_uri=https://legit.com/out?url=https://attacker.com
```
- After the callback, the code rides the 3xx/Referer to attacker.com
- Also check: does the callback page load any third-party script/image? The `code` in the URL leaks via `Referer` to those origins

### Step 14 — Cookie Tossing / Cookie-Sandwich OAuth Hijack
A 2024 Top-10 technique: abuse the browser's cookie model to hijack the OAuth flow.
- **Cookie tossing**: from a sibling/parent domain you control (e.g. a dangling or user-content subdomain), set a cookie scoped to the parent domain (`Domain=.target.com`) that overrides the victim's OAuth `state`/session cookie on the main app — forcing the victim's callback to complete into the **attacker's** linked account (or vice-versa for ATO).
- **Cookie sandwich**: use legacy cookie-parsing quirks (special characters / duplicate cookies) to smuggle or shadow a security cookie so the server reads the attacker-controlled value.
- Test when: the app trusts a cookie-stored `state`/PKCE verifier, any subdomain is attacker-influenced (takeover, user content, CDN), or cookies aren't `__Host-` prefixed.
- Confirm impact: victim's OAuth login binds to attacker-controlled data, or the attacker's code/token is accepted in the victim's session → account takeover.

---

## Practical Test Cases

- Remove `state` param from authorization request — is CSRF possible?
- Change `redirect_uri` to `https://attacker.com` — does provider redirect with code?
- Add `&redirect_uri=https://attacker.com` as duplicate parameter
- Replay used authorization code — does server exchange it again?
- Add Burp Collaborator domain as `redirect_uri` — observe if code arrives
- Change `response_type=code` to `response_type=token` (implicit flow — token in URL)
- Remove `nonce` from OpenID Connect request — is replay attack possible?
- Test `prompt=none` — does it silently authenticate without user consent?
- On account linking: complete step 1 of linking, then send victim the authorization request URL with your `state`
- Duplicate `redirect_uri` params (one legit, one attacker) — which does the provider honor?
- `redirect_uri=https://legit.com\@attacker.com` — backslash/userinfo parser confusion
- `response_type=token` where app expects `code` — token delivered in fragment?
- `response_mode=query` — does fragment data move into the logged query string?
- `prompt=none` with authenticated victim + weak redirect_uri — silent code/token issuance
- Pre-register victim's email locally, then victim logs in with Google same email → account merge
- `redirect_uri=https://legit.com/out?url=https://attacker.com` — open-redirect chain leaks code

---

## Burp Suite Testing

- **Proxy**: capture complete OAuth flow
- **Repeater**: test redirect_uri variants, code replay, state manipulation
- **Logger**: filter by OAuth provider domain to map all requests
- **Collaborator**: use as redirect_uri to capture codes

---

## Automation Ideas

- Manual testing is most effective for OAuth
- `oauthscan` (Burp extension) — identifies OAuth misconfigurations
- Check authorization server metadata: `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`
- Burp Scanner detects some OAuth issues automatically

---

## Common Developer Mistakes

- Not validating `state` server-side (only checking it exists)
- `redirect_uri` validated with `startsWith()` instead of exact match
- Not rotating `state` per-request (static `state` = CSRF forever)
- Implementing OAuth token validation on frontend (JS) only
- Logging access tokens or authorization codes in server logs
- Not checking `aud` (audience) claim on received tokens

---

## Real Bug Bounty Scenarios

- **Missing state → ATO**: OAuth login flow with no `state` — force victim to complete attacker's login flow, attacker's social account linked to victim's app account
- **redirect_uri open redirect**: `redirect_uri` validated with `contains("legitimate.com")` — use `https://evil.com/?x=legitimate.com` → code delivered to attacker
- **Code reuse**: authorization code valid for 10 minutes and can be used multiple times — steal from Referer and replay
- **Account linking CSRF**: "Connect GitHub" feature has no `state` — send victim a crafted URL → victim links attacker's GitHub to their account → attacker logs in with GitHub → victim account
- **prompt=none zero-click ATO**: `prompt=none` + a lax `redirect_uri` that allows a subdomain/open-redirect → victim loading an attacker page silently issues a token delivered to attacker
- **response_type downgrade**: client built for `code`, provider also honors `response_type=token` → token lands in the fragment and leaks via history/Referer
- **Pre-account-linking**: attacker pre-registers the victim's email; victim's later "Login with Google" merges into the attacker-known account
- **redirect_uri parameter pollution**: validator checks the first `redirect_uri`, provider redirects to the second (attacker's) → code theft despite an allowlist

---

## Chaining Opportunities

- **OAuth + Open Redirect**: use open redirect on target domain as `redirect_uri`
- **OAuth + XSS**: steal authorization code/token via XSS on the callback page
- **OAuth + CSRF**: missing state = forced account linking
- **OAuth + SSRF**: `redirect_uri` pointing to internal service

---

## Reporting Notes

- **Impact**: account takeover is the headline; also note scope escalation or data exposure
- **Evidence**: full request/response chain; show code/token delivered to attacker URL
- **Severity**: P1 for ATO; P2 for token leakage; P3 for CSRF without immediate ATO

---

## References

- [PortSwigger OAuth](https://portswigger.net/web-security/oauth)
- [OAuth 2.0 Threat Model (RFC 6819)](https://datatracker.ietf.org/doc/html/rfc6819)
- [PayloadsAllTheThings OAuth](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/OAuth)
