# JWT — JSON Web Token Attacks

## Overview
JWTs are used for stateless authentication. Vulnerabilities arise from weak signing, algorithm confusion, missing validation, or improper secret management — allowing token forgery or privilege escalation.

---

## Why It Happens
- Libraries that accept `alg: none` without enforcement
- Symmetric/asymmetric algorithm confusion (RS256 public key used as HS256 secret)
- Weak or guessable secrets
- Missing `exp` / `nbf` / `iss` / `aud` validation
- Accepting tokens signed with deprecated algorithms
- JWKs/JWKS endpoint not validated (attacker-controlled key injection)

---

## Testing Mindset
- The JWT header tells you what algorithm to attack
- Always check if `alg: none` is accepted — the most common misconfiguration
- If RS256 is used, the public key might be obtainable from a JWKS endpoint
- Expired tokens might still be accepted if `exp` validation is skipped
- The payload is only Base64-encoded — read it for juicy claims

---

## Where To Test
- Authorization headers (`Bearer <token>`)
- Cookies (`session=`, `auth=`, `token=`)
- Request bodies with `token` or `jwt` fields
- API authentication on mobile apps
- Password reset links (JWT-based reset tokens)
- Email verification links
- SSO flows

---

## Testing Methodology

### Step 1 — Decode and Analyze
- Paste JWT at [jwt.io](https://jwt.io) or use `jwt_tool`
- Check: algorithm, claims (`sub`, `role`, `exp`, `iss`), any interesting custom claims
- Note the algorithm: `HS256`, `RS256`, `ES256`, `none`

### Step 2 — None Algorithm Attack
```
# Change alg to "none", remove signature
header = {"alg": "none", "typ": "JWT"}
# Modify payload: {"sub": "admin", "role": "admin"}
# Append empty signature: header.payload.
```
- Try variations: `"none"`, `"None"`, `"NONE"`, `"nOnE"`

### Step 3 — HS256 Brute Force (Weak Secret)
```bash
hashcat -a 0 -m 16500 jwt_token.txt /usr/share/wordlists/rockyou.txt
# or
python jwt_tool.py <token> -C -d /usr/share/wordlists/rockyou.txt
```

### Step 4 — RS256 → HS256 Algorithm Confusion
- If the app uses RS256, obtain the public key (from `/jwks.json`, `/api/.well-known/jwks.json`, or cert disclosure)
- Re-sign the token using the public key as the HS256 secret
```bash
python jwt_tool.py <token> -X k -pk public_key.pem
```

### Step 5 — JWKS Injection (JKU/X5U Header Injection)
- Check if token header contains `jku` or `x5u` pointing to a JWKS URL
- Host your own JWKS with a forged key pair
- Modify `jku` to point to your server, re-sign with your private key

### Step 6 — Kid Header Injection
- `kid` (key ID) parameter in header used to select which key to use for verification
- Inject SQL: `kid: "' OR 1=1--"` (SQLi in key lookup)
- Path traversal: `kid: "../../dev/null"` → empty key → HS256 with empty secret

### Step 7 — Claim Manipulation
- Change `"role": "user"` to `"role": "admin"`
- Change `"sub"` to another user's ID or email
- Set `"exp"` to a far-future timestamp
- Remove `"exp"` entirely
- Change `"iss"` to a trusted issuer string

### Step 8 — Test Expired Token Acceptance
- Use a legitimate token after its `exp` timestamp
- Some systems only check expiry on certain endpoints

---

## Filter / WAF / Validation Bypass

JWT "validation" bypasses target the library's algorithm and signature handling.

- **`alg: none`** (and `None`, `nOnE`, `NONE` casing) with the signature stripped — library trusts the header.
- **Algorithm confusion `RS256 → HS256`**: re-sign with the public key (PEM) as the HMAC secret so the server verifies an attacker-controlled token.
- **Weak HMAC secret**: brute-force `HS256` with `hashcat -m 16500` / `jwt_tool` against wordlists.
- **`kid` injection**: path traversal (`kid: ../../dev/null` → empty key), SQLi, or command injection via the `kid` header.
- **`jku` / `x5u` header injection**: point to an attacker-hosted JWKS the server fetches and trusts (chain with open-redirect/SSRF on an allowlisted host).
- **Signature stripping / truncation**: send `header.payload.` (empty sig) or mismatched-length sigs to find fail-open verifiers.
- **Claim confusion**: duplicate claims, `exp` as string, nested `kid`, or JSON that parses differently in two libraries.

---

## Practical Test Cases

- `alg: none` with modified `role: admin` claim
- Brute-force HS256 token with `rockyou.txt`
- Algorithm confusion: re-sign RS256 token as HS256 using public key
- Set `exp: 9999999999` (year 2286)
- Inject `kid: "../../dev/null"` and sign with empty string as secret
- Set `jku` to your Burp collaborator URL and check if it's fetched
- Remove the signature entirely (keep trailing dot)
- Change `sub` from your user ID to `admin` or `0`
- Replay a JWT from a deleted/banned account

---

## Burp Suite Testing

- **JWT Editor extension**: modify claims, change algorithms, sign with custom keys, all in-UI
- **Repeater**: modify and replay with changed tokens
- **Logger**: identify all JWT-bearing requests
- `python-jwt` / `jwt_tool` for command-line attacks

---

## Automation Ideas

- `jwt_tool.py` — comprehensive JWT attack toolkit
  ```bash
  python jwt_tool.py <token> -t https://target.com/api/profile -rh "Authorization: Bearer" -M at
  ```
- `hashcat -m 16500` for HS256 secret cracking
- Burp JWT Editor extension for visual attacks
- `jose` CLI for custom token generation

---

## Common Developer Mistakes

- Using `jwt.decode(token, verify=False)` in development, left in production
- Not specifying allowed algorithms in the JWT library (library accepts all)
- Storing the JWT secret in client-accessible JS or config files
- Using the same secret across environments (dev secret leaked = prod compromise)
- Not validating `iss` and `aud` claims — accepting tokens from other services

---

## Real Bug Bounty Scenarios

- **None algorithm**: app built on an old `python-jwt` version that accepts `alg: none` — change role to admin
- **Weak secret**: HS256 token signed with `secret123` — cracked in seconds, forge admin token
- **Algorithm confusion**: RS256 app with `/jwks.json` exposed — re-sign with public key as HS256 secret → admin access
- **Kid path traversal**: `kid: "../../../../dev/null"` → sign token with empty string → accepted as valid
- **Expired token**: `/api/v1/reset-password` endpoint doesn't validate `exp` — replay week-old password reset token

---

## Chaining Opportunities

- **JWT + BAC**: forge admin role, access admin endpoints
- **JWT + IDOR**: change `sub` to another user's ID
- **JWT + Account Takeover**: forge password reset token
- **JWT SQLi in kid**: extract database contents via `kid` injection
- **JWT + SSRF**: `jku` header causes server to fetch attacker URL

---

## Reporting Notes

- **Impact**: authentication bypass, privilege escalation, account takeover
- **Evidence**: original token, modified token, response showing elevated access
- **PoC**: exact `jwt_tool` command or step-by-step with JWT.io screenshots

---

## References

- [PortSwigger JWT Attacks](https://portswigger.net/web-security/jwt)
- [jwt_tool](https://github.com/ticarpi/jwt_tool)
- [Burp JWT Editor](https://portswigger.net/bappstore/26aaa5ded2f74beea19e2ed8345a93dd)
