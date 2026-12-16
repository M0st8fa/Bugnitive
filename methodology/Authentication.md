# Authentication Vulnerabilities

## Overview
Authentication vulnerabilities allow attackers to bypass login mechanisms, enumerate users, brute-force credentials, exploit password reset flaws, or abuse multi-factor authentication weaknesses.

---

## Why It Happens
- Weak account lockout policies (no lockout after N failures)
- Password reset tokens that are predictable, reusable, or long-lived
- Username enumeration via different error messages or response times
- MFA implementation flaws (skippable, bypassable, replayable)
- Insecure "remember me" token implementation
- Password reset link reusable after use
- OAuth login not tied to account ownership properly

---

## Testing Mindset
- Authentication is often "almost right" — one small flaw enables full bypass
- Password reset flows are the most bug-prone area in auth
- MFA is frequently implemented as a UI step that can be skipped at the API level
- Timing attacks can confirm valid usernames even when error messages look identical
- Social login (OAuth) introduces its own auth bypass vectors

---

## Where To Test
- Login endpoint
- Password reset (request + reset pages)
- Registration
- MFA verification step
- "Remember me" / persistent session
- Account unlock flow
- Magic link authentication
- SSO / OAuth login
- API authentication
- Password change (authenticated)

---

## Testing Methodology

### Step 1 — Username Enumeration
Test each of the following for behavioral differences (response body, HTTP status, or timing):
```
POST /login  {"user": "valid@test.com", "pass": "wrong"}
POST /login  {"user": "invalid@test.com", "pass": "wrong"}
```
- Different error messages = enumeration
- Different response times (valid users may trigger additional DB lookups) = timing-based enumeration
- Different status codes (200 vs 401 vs 403)
- Also test registration, password reset request, and "check email availability" endpoints

### Step 2 — Password Brute Force / Rate Limiting
```
POST /login {"user": "admin@target.com", "pass": "FUZZ"}
```
- Is there lockout after N attempts?
- Does the lockout lock the IP, the account, or both?
- Can you bypass IP lockout with `X-Forwarded-For: 1.2.3.{i}` rotation?
- Can you bypass per-account lockout by targeting many accounts with one password (password spray)?

### Step 3 — Password Reset Flow
This is the highest-value auth test area:

**Token analysis:**
- Request a reset link and inspect the token structure
- Is it JWT? (see JWT.md) Random? Hash-based?
- Request two reset tokens in quick succession — are they sequential?
- Is it based on timestamp + username? (predictable)

**Token reuse:**
- Use the reset link, complete the reset
- Try to use the same link again — still valid?

**Token expiry:**
- Wait 1 hour, try the token — still valid?

**Token for another user:**
- Request reset for your account, capture the token
- Change the `email` or `user_id` parameter in the reset form to another user's
- Does the token reset the other user's password?

**Host header injection:**
```
POST /reset-password
Host: evil.com

email=victim@target.com
```
If the reset email includes the full URL from the Host header, the link points to `evil.com` — the victim's click sends the token to the attacker.

**Email parameter pollution:**
```
email=victim@target.com&email=attacker@evil.com
email=victim@target.com,attacker@evil.com
email=victim@target.com%20attacker@evil.com
```

### Step 4 — MFA Bypass
```
# Skip MFA step entirely — go from step 1 (login) to step 3 (post-auth) 
POST /login → POST /api/dashboard (skip /mfa/verify)
```
- After successful username/password, does the session token grant access before MFA verification?
- Can you replay a previously used TOTP code?
- Is the MFA code rate-limited? (brute-force 000000–999999 = 1M attempts)
- Can you use a backup code after already having used it?
- Does `mfaRequired: false` in the JSON body bypass MFA?

### Step 5 — Remember Me / Persistent Sessions
- Decode the "remember me" cookie — is it predictable?
- Does the cookie expire? Is it invalidated on logout?
- Does the cookie change after password change?

### Step 6 — OAuth Login Bypass
- See OAuth.md for full methodology
- Key check: can you log in with an OAuth provider using any email, even if that email is already registered with password auth?

### Step 7 — Registration Abuse
- Register with existing email using different case: `Admin@target.com` vs `admin@target.com`
- Register with spaces: `admin @target.com`
- Unicode normalization: `admın@target.com` (dotless i)
- Does registration with existing email reveal that the email exists?

### Step 8 — Password Storage vs Comparison Mismatch
A password stored on write but normalized differently on read makes the account unusable:
- Set a new password containing a raw Unicode null byte `\u0000` (in Burp, strip the frontend's `\\u0000` escaping so the raw byte reaches the server)
- If the change returns `200 OK` but login then fails with the same value → the stored hash can't be matched → account locked, no recovery (destructive/DoS)
- Also test `﻿`, `​`, and NFC vs NFD forms of the same password
- See Business_Logic.md → "Unicode / Null-Byte Write-vs-Read Inconsistency" for the full vector
- **Test only on your own accounts** — this bricks them

---

## Practical Test Cases

- Login with valid email + wrong password vs. invalid email + wrong password — response diff?
- 100 failed login attempts — lockout triggered?
- Add `X-Forwarded-For: 127.0.0.1` to bypass IP-based lockout
- Password spray: `admin@target.com` with top 10 passwords
- Reset token: request twice — sequential?
- Reset token: reuse after successful reset
- Reset token: wait 24h — still valid?
- Host header injection on reset: `Host: attacker.com`
- MFA: after password step, directly call authenticated endpoint without MFA token
- MFA brute force: is the 6-digit code rate limited?
- `mfa_required: false` in login response body
- Register `ADMIN@target.com` — same account as `admin@target.com`?

---

## Burp Suite Testing

- **Intruder**: brute-force login with credential list; fuzz MFA codes
- **Comparer**: diff responses between valid and invalid usernames
- **Repeater**: manually test each password reset bypass
- **Logger**: track auth flow request sequence for step-skipping

---

## Automation Ideas

- `ffuf` for credential stuffing / brute force
- `hydra` for login brute force: `hydra -L users.txt -P passwords.txt target.com http-post-form`
- Custom Python to test password reset token randomness over 100 samples

---

## Common Developer Mistakes

- Reset tokens stored as MD5(timestamp + email) — predictable
- No expiry on reset tokens (valid forever)
- Same token generated for the same email repeatedly (deterministic)
- Returning 200 with different body for valid/invalid users (enumerable)
- MFA state stored client-side in a cookie that can be set to "verified"
- Not invalidating all sessions on password change

---

## Real Bug Bounty Scenarios

- **Host header reset poisoning**: `Host: attacker.com` in reset request → victim's reset email contains `https://attacker.com/reset?token=XYZ` → attacker captures token
- **Reset token reuse**: token remains valid after password change, can be used again to change password back
- **MFA step skip**: POST `/api/login` returns a session token immediately after username/password step; MFA endpoint is `/api/mfa/verify` but the session works without hitting it
- **Email case normalization**: `Admin@target.com` creates a second account that shares resources with `admin@target.com` — privilege confusion
- **Username enumeration timing**: valid usernames take 120ms (bcrypt hash), invalid usernames take 2ms (fail fast) — detectable at scale

---

## Chaining Opportunities

- **Auth Bypass + Account Takeover**
- **Username Enum + Credential Stuffing**
- **Password Reset + CSRF**: force password reset on victim's account
- **Auth Bypass + BAC**: access admin panel after bypassing auth
- **Host Header + Password Reset → ATO**

---

## Reporting Notes

- **Impact**: unauthorized access, account takeover
- **Evidence**: step-by-step PoC; for timing attacks, include statistical evidence (100 samples)
- **Severity**: P1 for auth bypass or ATO; P2 for MFA bypass; P3 for enumeration or lockout bypass
