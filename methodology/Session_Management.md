# Session Management Vulnerabilities

## Overview
Session management vulnerabilities allow attackers to obtain, predict, or reuse session tokens — leading to unauthorized access or account takeover without knowing a user's credentials.

---

## Why It Happens
- Session tokens that are predictable or have insufficient entropy
- Tokens not invalidated after logout or password change
- Session fixation: server accepts attacker-supplied session IDs
- Tokens transmitted insecurely (HTTP, logs, Referer header)
- Insecure cookie attributes (missing HttpOnly, Secure, SameSite)
- Long session lifetimes with no idle timeout

---

## Testing Mindset
- A session token is as good as a password — protect it the same way
- Always test: does logout actually invalidate the token server-side?
- Test token entropy with a large sample (100+ tokens) before concluding predictability
- Check where tokens appear beyond cookies: URL parameters, request bodies, logs

---

## Where To Test
- Login response (where is the session token set?)
- Logout flow (is the token invalidated?)
- Password change (are other sessions invalidated?)
- "Remember me" functionality
- Cookie attributes on all auth cookies
- Token placement (cookie vs URL vs header)
- Session timeout behavior

---

## Testing Methodology

### Step 1 — Capture and Analyze Session Tokens
- Log in, capture the session cookie/token
- Note: name, value, domain, path, HttpOnly, Secure, SameSite, Expires
- Collect 20-50 tokens and analyze for patterns

```bash
# Analyze token randomness
echo -n "SESSION_TOKEN_VALUE" | base64 -d | xxd
# Check if it contains timestamps, user IDs, or predictable components
```

### Step 2 — Test Cookie Security Attributes
Missing attributes = vulnerabilities:
```
HttpOnly missing → XSS can steal cookie via document.cookie
Secure missing   → cookie sent over HTTP → interception
SameSite missing → cookie sent in cross-site requests → CSRF
```

Check in Burp: Proxy → HTTP History → Response → Set-Cookie header.

### Step 3 — Test Session Invalidation on Logout
```
1. Log in → capture session token A
2. Log out
3. Replay a request with token A
4. Does it return authenticated content or 401?
```
If authenticated content returns → session not invalidated server-side.

### Step 4 — Test Session Invalidation on Password Change
```
1. Log in from "device A" → capture token A
2. From another browser, change the password
3. Try to use token A → should be invalidated
```

### Step 5 — Test Session Fixation
```
1. Obtain a session ID without logging in (pre-auth session)
2. Send the victim a URL with the pre-auth session: /login?PHPSESSID=known_value
3. Victim logs in using that link
4. Try to access authenticated endpoints using known_value
```
If the session ID remains unchanged after login → session fixation.

### Step 6 — Test Concurrent Sessions
```
1. Log in from browser A → token A
2. Log in from browser B → token B
3. Use token A → still valid?
```
Some apps should invalidate previous sessions on new login (for high-security apps).

### Step 7 — Test Token Transmission Security
- Is the token ever in a URL? (logged by servers, leaked in Referer header)
- Is the token ever in a request body instead of a cookie?
- Is the token ever reflected in a response body?
- Check Referer header when navigating to external links — does it include session info?

### Step 7b — Developer Cookie Tampering
Apps often set non-session cookies that carry business/authorization state:
- List every cookie; separate framework session cookies from developer-set ones
- Look for guessable/incrementing values: `user_id`, `role`, `is_admin`, `account_type`, `premium`
- Tamper them: flip `role=user` → `role=admin`, `premium=0` → `premium=1`, `verified=N` → `Y`
- Decode encoded cookies (base64/hex/JSON) → modify → re-encode → replay
- A cookie that controls access but isn't signed/validated server-side = logical bypass

### Step 7c — Guessable Identity / Profile Tokens
- Profile or identity tokens based on a sequential number or a predictable username are forgeable
- Collect several tokens; look for sequential, timestamp, or username-derived patterns
- If the token can be reverse-engineered or guessed, you can impersonate other users — reproduce one for another user and confirm access

### Step 8 — Test "Remember Me" Token
- Decode the remember-me cookie
- Is it just the session token? A user ID? A hash?
- Does it expire?
- Is it invalidated on logout or password change?
- Collect multiple remember-me tokens — are they predictable?

### Step 9 — Test Idle Timeout
- Log in, wait 30+ minutes without activity
- Attempt to use the session
- Is there an idle timeout? What is it?

---

## Filter / WAF / Validation Bypass

Session protections are often inconsistently applied — probe for the gap rather than assuming enforcement.

- **Cookie-flag gaps**: find an endpoint or subdomain that sets the session cookie without `HttpOnly`/`Secure`/`SameSite`, then reuse that cookie app-wide.
- **Fixation**: if a pre-auth token survives login unchanged, plant it in the victim's browser.
- **Incomplete invalidation**: old token still valid after logout / password change / email change — test every token (web, mobile, API, "remember me") independently.
- **Scope / path tricks**: a cookie scoped to a parent domain or loose `Path` leaks to attacker-controlled sibling subdomains (chain with subdomain takeover).
- **Predictable or developer tokens**: sequential IDs, base64 of `username`, "impersonate"/"debug" cookies toggled by a client-set flag.
- **Transmission leaks**: token in URL, `Referer`, logs, or sent over `http://` on a mixed-content path.

---

## Practical Test Cases

- Log out, replay previous authenticated request — still works?
- Change password from another browser — does old session become invalid?
- Session cookie missing `HttpOnly` → `document.cookie` accessible to JS?
- Session cookie missing `Secure` → sent over HTTP?
- Session cookie missing `SameSite` → CSRF possible?
- Pass `?PHPSESSID=attacker_known_id` to login page → session fixed after login?
- Check URL for session token: `/app?token=xxx&session=xxx`
- Collect 100 tokens and look for patterns (sequential, timestamp-based)
- Test token after account deletion — does it still work?
- Test JWT as session token (see JWT.md for JWT-specific attacks)

---

## Burp Suite Testing

- **Proxy → HTTP History**: check Set-Cookie headers for missing attributes
- **Sequencer**: capture session tokens at scale and test entropy
  - Proxy → right-click a Set-Cookie response → "Send to Sequencer"
  - Feed 100+ tokens → Analyze → check FIPS test results
- **Repeater**: replay old tokens post-logout

---

## Automation Ideas

- Burp Sequencer — token entropy analysis
- Custom script to collect 100 tokens and calculate entropy/uniqueness
- `curl` loop to collect tokens for analysis:
  ```bash
  for i in {1..50}; do
    curl -s -c /dev/null -D - https://target.com/login \
      -d "user=test&pass=Test1234" | grep "Set-Cookie"
  done
  ```

---

## Common Developer Mistakes

- Not calling `session.invalidate()` on the server-side during logout (just deleting client-side cookie)
- Using predictable session IDs: `MD5(username + timestamp)`
- Session ID in URL parameters for "convenience" (shareable links)
- Long-lived tokens with no expiry (indefinite sessions)
- Not rotating the session ID after privilege escalation (login, role change)
- `remember_me` tokens stored as plaintext in database

---

## Real Bug Bounty Scenarios

- **Logout doesn't invalidate**: after logout, captured session cookie still authenticates for 7 days — P2
- **Session fixation**: `/login?sid=ATTACKER_KNOWN_ID` → login succeeds with same SID → attacker pre-knows the SID, gains access
- **Session in URL**: file download URL contains session token in query string → leaked in server access logs and Referer header → P2
- **No idle timeout**: session tokens valid indefinitely after login with no expiry — P3 for most programs
- **Remember-me predictability**: token = base64(userId + ":" + MD5(userId + secret)) — cracked after secret discovered via info disclosure

---

## Chaining Opportunities

- **Session Fixation + Social Engineering**: send victim a login link with your known SID
- **Missing HttpOnly + XSS → Session Theft**
- **Missing Secure + Network Attack → Cookie Interception**
- **Session not invalidated + ATO**: old session valid after password change
- **Session in URL + SSRF/Log Injection → Token Theft**

---

## Reporting Notes

- **Impact**: depends on severity — session theft = ATO; fixation = conditional ATO; poor entropy = theoretical ATO
- **Evidence**: for invalidation bugs — show request with old token returning 200 post-logout; for attribute bugs — show Set-Cookie header
- **Severity**: P2 for logout/password-change invalidation failures; P3 for missing cookie attributes; P2 for session fixation
