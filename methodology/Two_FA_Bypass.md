# 2FA / MFA Bypass

## Overview
Two-factor authentication is a second gate after the password. Bypasses let an attacker who has (or guesses) the first factor skip, brute, or neutralize the second — turning a credential leak into full account takeover. Most bypasses are logic flaws in *how* the second factor is enforced, not in the OTP algorithm itself.

---

## Why It Happens
- The 2FA check is enforced client-side or on one path but not others
- The "verify OTP" and "complete login" steps are decoupled — reaching the second never checks the first succeeded
- No rate limiting on the OTP endpoint → brute force of a 4–6 digit space
- OTP not bound to the user/session that requested it
- Backup codes, "remember device", and recovery flows bypass the OTP entirely
- 2FA enrollment / disable actions don't require the current factor
- Status driven by a client-visible response field the attacker can flip

---

## Testing Mindset
- 2FA is a *state machine*: password-ok → otp-required → authenticated. Attack every transition
- The question is never "is the OTP strong" — it's "what else gets me into the authenticated state"
- Enumerate **all** login paths: web, mobile API, legacy endpoint, OAuth, SSO, SDK — 2FA often guards only the main one
- Anything the client can see (a JSON field, a status code, a redirect) is something you can try to forge
- Test both *bypassing* 2FA at login and *neutralizing* it (disable without the code, enroll attacker's device)

---

## Where To Test
- Login second-step (OTP / TOTP / SMS / email code prompt)
- 2FA enrollment ("set up authenticator")
- 2FA disable / remove flow
- Backup / recovery codes
- "Remember this device" / trusted-device
- Step-up auth on sensitive actions (change email, payout)
- Mobile app login API (often a different endpoint than web)
- OAuth / SSO login paths
- Legacy or v1 API endpoints that predate 2FA

---

## Testing Methodology

### Step 1 — Map the Two-Step Flow
Capture both requests:
1. `POST /login` (username + password) → returns "2FA required", often with a session/transaction token
2. `POST /verify-2fa` (code) → returns authenticated session
Note exactly what the first step issues (cookie, `mfa_token`, `txid`) and what the second trusts.

### Step 2 — Response Manipulation
Flip the server's answer to the OTP check:
```
# Original 2FA response
HTTP/1.1 200 OK
{"success":false,"verified":false,"mfa":"required"}

# Tamper to:
{"success":true,"verified":true,"mfa":"passed"}
```
- Also swap status codes: `4xx`/`403` → `200`, `302` to the dashboard
- Works when the client decides "logged in?" from the response rather than the server enforcing it
- Use Burp → Proxy → Response interception, or a Match & Replace rule

### Step 3 — Flow / Forced Browsing Bypass
Complete step 1, then **skip step 2 entirely**:
- After `POST /login` succeeds, request a post-auth endpoint directly (`/dashboard`, `/api/me`, `/account`)
- Is the session already fully authenticated before the OTP is submitted?
- Try the authenticated action's API endpoint straight after password, ignoring the 2FA UI
- Replay a known-good post-login request from a prior session with the half-authenticated cookie

### Step 4 — Missing 2FA on Alternate Paths
Same credentials, different door:
- Mobile API endpoint (`/api/v1/login`, `/mobile/auth`) — often no 2FA
- Legacy / deprecated endpoint still live
- OAuth / "Login with Google" — does linking skip the app's 2FA?
- Basic-auth or token endpoints
- Password-reset → auto-login that lands you in without a code

### Step 5 — No Rate Limit → OTP Brute Force
6-digit numeric = 000000–999999 (1M), 4-digit = 0000–9999 (10K):
```
# Burp Intruder / Turbo Intruder on the verify endpoint
POST /verify-2fa
{"code":"§000000§"}
```
- Check for: no lockout, no OTP rotation on failure, long OTP validity window, no per-session attempt cap
- If the OTP doesn't change between attempts and the window is long, 10K/1M is very brute-able
- Turbo Intruder for speed; watch for a `200` / different length / redirect among the misses

### Step 6 — OTP Reuse / Binding Flaws
- **Reuse**: submit the same previously-used code again — accepted?
- **No expiry**: use a code requested 30+ minutes ago
- **Cross-account**: request OTP for your account, then submit *your* valid code against the *victim's* verify request (code not bound to the user)
- **Cross-session**: use a code issued to session A inside session B

### Step 7 — Null / Empty / Type-Juggling Codes
Send the verify request with degenerate values:
```
{"code":""}            # empty
{"code":null}          # null
{"code":"000000"}      # all zeros
{"code":"0"}           # leading-zero collapse
{"code":0}             # integer vs string
{"code":true}          # boolean
{"code":["000000"]}    # array wrapping
{"code":{"code":"x"}}  # nested object (type confusion)
```
- Leading-zero tricks: if the server casts `"012345"` → int `12345` and compares loosely, `12345` may pass
- Remove the `code` parameter entirely — does verification pass as "no mismatch"?

### Step 8 — Backup Code & Remember-Device Abuse
- Backup codes: are they rate-limited? Same brute math as OTP, often weaker format
- "Remember this device" cookie/token: predictable, signed with a weak/leaked key, or transferable to another session/user?
- Does setting the trusted-device cookie manually skip 2FA on next login?

### Step 9 — Disable / Enroll Without Current Factor
Neutralize 2FA instead of passing it:
- **Disable without OTP**: `POST /2fa/disable` — does it require the current code/password? Strip the `code` field
- **Enroll attacker device**: can you add your authenticator to the victim's account (via another bug / session) without confirming the existing factor?
- **Overwrite**: re-run enrollment to replace the victim's secret with yours

### Step 10 — Race Conditions on Enrollment / Verification
- Fire parallel requests to enable 2FA and perform a sensitive action → action slips through the window where 2FA isn't yet enforced
- Parallel OTP submissions may bypass a single-use/lockout counter (see Race_Conditions.md)
- Enroll + verify race: submit multiple verify attempts simultaneously to beat the attempt limiter

---

## Practical Test Cases
- Intercept 2FA response, change `"success":false` → `true` → logged in?
- After password step, GET `/dashboard` / `/api/me` directly → authenticated already?
- Login via mobile API endpoint → is 2FA skipped?
- Brute `000000`–`999999` on `/verify-2fa` with no lockout
- Submit a used OTP again → accepted?
- Request OTP for your account, submit your code against victim's verify request → cross-account acceptance
- `{"code":""}`, `{"code":null}`, remove `code` field → bypass?
- Leading-zero / int-vs-string: `12345` for `"012345"`
- `POST /2fa/disable` without supplying the current code
- Replay "remember device" cookie from one account on another
- Race: 20 parallel verify requests to bypass the attempt counter
- OAuth login path → does it land post-auth without the app's own 2FA?

---

## Burp Suite Testing
- **Proxy → Response interception / Match & Replace**: flip `success`/`verified` fields and status codes automatically
- **Repeater**: test null/empty/type-juggled codes, code reuse, cross-account binding
- **Intruder / Turbo Intruder**: brute the OTP space; grep for the one response that differs
- **Logger**: map every login path (web/mobile/legacy/OAuth) to spot the one missing 2FA
- **Turbo Intruder**: race-condition PoC (single-packet / parallel verify)

---

## Automation Ideas
- Turbo Intruder script to brute 000000–999999 at high concurrency and flag the odd response
- `ffuf` against the verify endpoint if it's a simple GET/POST:
  ```bash
  ffuf -w <(seq -w 0 999999) -u https://target.com/verify -X POST \
    -d 'code=FUZZ' -H 'Content-Type: application/x-www-form-urlencoded' \
    -b 'session=<half_auth>' -fr 'Invalid'
  ```
- Burp Match & Replace rule set for the response-flip bypass during normal browsing
- Custom script to replay a captured OTP across N sessions/accounts (binding test)

---

## Common Developer Mistakes
- Deciding "authenticated" from a client-visible response field instead of server session state
- Marking the session fully authenticated after the password step, before OTP
- Enforcing 2FA only on the web login, not mobile/legacy/OAuth paths
- No rate limit, no single-use, and a long validity window on OTPs
- OTP not bound to the requesting user/session
- Disable/enroll endpoints that don't re-verify the current factor
- Loose comparison (`==`) that allows type juggling or leading-zero collapse
- Trusting a "remember device" token that is predictable or not bound to the user

---

## Real Bug Bounty Scenarios
- **Response flip**: OTP endpoint returns `{"error":"invalid"}`; changing it to `{"status":"success"}` in Burp completes login — client trusted the body
- **Forced browsing**: after the password step the session cookie is already valid; requesting `/account` directly skips the OTP prompt entirely → ATO with just credentials
- **No rate limit**: `/verify` accepts unlimited guesses with a static 6-digit code valid for 10 min → Turbo Intruder brute in minutes
- **Cross-account OTP**: code generated for the attacker's own account is accepted against the victim's verify request because it isn't bound to a user
- **Disable without code**: `POST /settings/2fa/disable` with only a session cookie turns off the victim's 2FA; chained with a leaked session = permanent takeover
- **Mobile path gap**: web enforces TOTP but `/api/v1/mobile/login` returns a full token on password alone

---

## Chaining Opportunities
- **Credential stuffing + 2FA bypass → ATO**: leaked password + any bypass above = full takeover
- **2FA Bypass + Session Fixation / XSS**: half-auth session elevated past the second factor
- **Response-flip 2FA Bypass + Password Reset**: reach reset/confirm flows that assume 2FA passed
- **Race Condition + OTP attempt limiter**: parallel submissions defeat single-use/lockout (see Race_Conditions.md)
- **Disable-2FA + leaked session → persistent ATO**

---

## Reporting Notes
- **Impact**: full account takeover when combined with known/guessable credentials; MFA is the last line, so a bypass is high severity even without the password in hand for the PoC
- **Evidence**: both requests (password step + verify step), the tamper, and proof of landing in the authenticated state (dashboard, `/api/me` returning victim data). For brute force, show the attempt count and the accepted guess
- **Note the enforcement gap precisely**: client-trusted field / missing path / no rate limit / no binding
- **Severity**: P1 for a reliable login bypass or disable-without-code leading to ATO; P2 for OTP brute force (no rate limit) or alternate-path gap; P3 for weaker issues like reusable backup codes or a remember-device flaw requiring extra conditions

---

## References
- [PortSwigger 2FA / Authentication vulnerabilities](https://portswigger.net/web-security/authentication/multi-factor)
- [PayloadsAllTheThings — 2FA Bypass](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Account%20Takeover/README.md)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
