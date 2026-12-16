# Rate Limiting Vulnerabilities

## Overview
Missing or bypassable rate limits allow attackers to brute-force credentials, enumerate data, abuse free tiers, spam notifications, or perform resource exhaustion via excessive API calls.

---

## Why It Happens
- Rate limiting applied at the application layer but only per IP (trivially bypassed)
- No rate limit at all on sensitive endpoints
- Rate limits applied to the wrong identifier (IP instead of account)
- Different API versions / endpoints have inconsistent limits
- Limits implemented client-side
- GraphQL batch queries bypass per-request limits

---

## Testing Mindset
- Rate limits must be on *all* sensitive endpoints: login, reset, OTP, registration, search, export
- IP-based rate limits are almost always bypassable via header injection
- The real question: "Can I do this X times when the intent is once?"
- Focus on high-value targets: OTP codes, login, password reset, referral codes

---

## Where To Test
- Login endpoint
- OTP / MFA verification
- Password reset request
- Email/phone verification
- Coupon/voucher redemption
- Referral code claims
- Search and filter endpoints
- Export / report generation
- Email/SMS sending (notification spam)
- Account registration
- File upload
- Payment / checkout

---

## Testing Methodology

### Step 1 — Identify Rate-Limited Endpoints
Test how many requests can be made before a limit triggers:
```bash
# Quick test with ffuf
ffuf -u https://target.com/api/login -X POST -d '{"email":"test@test.com","pass":"FUZZ"}' \
  -w /usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt \
  -mc 200,401 -rate 50
```

### Step 2 — Bypass IP-Based Rate Limits

**Header injection (most common bypass):**
Add headers to rotate the apparent source IP:
```
X-Forwarded-For: 1.2.3.4
X-Real-IP: 1.2.3.4
X-Originating-IP: 1.2.3.4
X-Remote-IP: 1.2.3.4
X-Remote-Addr: 1.2.3.4
X-Client-IP: 1.2.3.4
True-Client-IP: 1.2.3.4
CF-Connecting-IP: 1.2.3.4
```

In Burp Intruder, use a pitchfork attack: fuzz both the password AND the IP header simultaneously.

**Other bypasses:**
- Rotate User-Agent strings
- Use different HTTP versions (HTTP/1.1 vs HTTP/2)
- Slow down to just below the rate limit threshold
- Distribute across multiple accounts (per-account limit doesn't stop testing multiple targets)

### Step 3 — Bypass Account-Based Rate Limits

- Null byte in username: `test@test.com%00`, `test@test.com+padding`
- Plus addressing: `test+1@gmail.com`, `test+2@gmail.com` (same inbox, different identifiers)
- Case variations: `TEST@test.com`, `Test@test.com`
- Unicode normalization: change characters that normalize to the same value

### Step 4 — Brute-Force OTP/MFA
6-digit OTP has only 1,000,000 combinations. With no rate limit:
```bash
# Generate all 6-digit codes
seq -w 000000 999999 > otp_codes.txt

# Test them all
ffuf -u https://target.com/api/mfa/verify -X POST \
  -d '{"otp": "FUZZ"}' \
  -H "Cookie: session=YOUR_SESSION" \
  -w otp_codes.txt -mc 200
```

### Step 5 — Test Notification Spam
If no rate limit on notification triggers:
- Repeat "send verification email" 1000 times → email inbox flooding
- Repeat "send OTP SMS" 1000 times → SMS spam (potential financial cost to company)
- Repeat "invite user" 1000 times → spam target's inbox

### Step 6 — Test at API vs UI Level
- UI may have CAPTCHA or visible rate limiting
- Directly call the API endpoint — is rate limiting only in the UI layer?

### Step 7 — Test Across Endpoints
- Rate limit on `/api/v2/login` but not `/api/v1/login` or `/api/mobile/login`
- Rate limit on POST but not PUT (method switching)

---

## Practical Test Cases

- 100 rapid login attempts — lockout triggered?
- Add `X-Forwarded-For: 1.2.3.{i}` rotating IP — does rate limit reset?
- OTP: 100 guesses without lockout?
- Password reset: 50 requests in 1 minute — limited?
- SMS: send OTP request 50 times — spam triggered?
- Coupon: apply code 20 times in parallel (see Race Conditions)
- Export endpoint: trigger 50 simultaneous report generation jobs
- GraphQL: batch 100 login mutations in one request
- Register 100 accounts — registration rate limited?
- Search: send 1000 complex search queries rapidly

---

## Burp Suite Testing

- **Intruder**: fuzz with rotating `X-Forwarded-For` header (Pitchfork attack)
- **Turbo Intruder**: high-speed request sending for OTP brute force
- **Repeater**: test manual rate limit bypass headers
- **Logger**: count response codes to confirm rate limit triggering

---

## Automation Ideas

```bash
# Rate limit bypass with rotating IPs
ffuf -u https://target.com/api/otp -X POST \
  -d '{"code": "FUZZ"}' \
  -H "X-Forwarded-For: FUZZ2" \
  -w otp_codes.txt:FUZZ \
  -w ips.txt:FUZZ2 \
  -mode pitchfork

# Generate IP list
python3 -c "print('\n'.join([f'1.2.3.{i}' for i in range(1,255)]))" > ips.txt
```

---

## Common Developer Mistakes

- Rate limiting by IP only, not by user account (IP bypass trivial)
- Rate limit applied to the load balancer IP, not the client IP
- Trusting `X-Forwarded-For` header for rate limiting (attacker-controlled)
- Rate limit resets too quickly (e.g., 100 per minute = 100 attempts every 60 seconds forever)
- No rate limit on password reset or OTP endpoints
- GraphQL resolvers not rate-limited separately from HTTP endpoints

---

## Real Bug Bounty Scenarios

- **OTP brute force**: `/api/verify-otp` had no rate limit → 1,000,000 combinations possible → account takeover
- **IP header bypass**: login rate limited to 10/min per IP; adding `X-Forwarded-For: {rotating_ip}` bypasses entirely → credential stuffing
- **SMS bomb**: `/api/send-otp` not rate limited → attacker sends 10,000 SMS to victim's number (company cost + harassment)
- **Password reset spam**: `/api/reset-password` allows unlimited email sending → flood victim's inbox, potentially triggering password change
- **GraphQL batch login**: 500 `login` mutations in one request → per-request rate limit bypassed

---

## Chaining Opportunities

- **Rate Limit Bypass + Brute Force → ATO**
- **No Rate Limit + OTP → MFA Bypass → ATO**
- **No Rate Limit + SMS → Financial DoS to company**
- **Rate Limit Bypass + Enumeration → Username Harvest**

---

## Reporting Notes

- **Impact**: credential brute force, MFA bypass, notification spam, enumeration
- **Evidence**: response showing successful guesses past the supposed limit; or request count log
- **Severity**: P2 if OTP/MFA brute force; P2 for login brute force; P3 for notification spam; P4 for informational rate limit absence
