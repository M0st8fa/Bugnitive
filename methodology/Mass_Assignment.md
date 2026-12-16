# Mass Assignment

## Overview
Mass assignment occurs when a framework automatically binds request parameters to object properties, allowing attackers to set internal fields (role, balance, isAdmin, verified) that were never meant to be user-controlled.

---

## Why It Happens
- Frameworks like Rails, Laravel, Django, Spring, and Express auto-map request body to model objects
- Developers forget to whitelist allowed fields (strong parameters / fillable list)
- APIs accept full JSON objects and bind them to database models without field filtering
- Different API versions have different filtering — v1 might be loose while v2 is strict

---

## Testing Mindset
- Any endpoint that accepts a JSON object and creates/updates a record is a candidate
- The goal: find fields that exist in the data model but aren't in the API documentation
- Read the API response carefully — every field in the response *exists* in the model and might be writable
- Registration and profile update endpoints are the most common locations
- Look for: `role`, `isAdmin`, `verified`, `balance`, `credits`, `plan`, `status`, `approved`

---

## Where To Test
- User registration (`/api/register`, `/api/signup`)
- Profile update (`/api/user/profile`, `PUT /api/users/me`)
- Account settings
- Object creation endpoints (create post, create order, create ticket)
- Admin-facing endpoints exposed to regular users
- Invitation acceptance
- Password reset completion

---

## Testing Methodology

### Step 1 — Baseline Request
Capture the normal request. Example registration:
```json
POST /api/register
{"username": "test", "email": "test@test.com", "password": "Test1234"}
```

### Step 2 — Analyze the Response for Hidden Fields
The response reveals model properties:
```json
{
  "id": 1042,
  "username": "test",
  "email": "test@test.com",
  "role": "user",
  "isVerified": false,
  "balance": 0,
  "plan": "free",
  "createdAt": "2024-01-01"
}
```
Any field in this response is a *candidate* to try adding to the request.

### Step 3 — Add Interesting Fields to the Request
```json
POST /api/register
{
  "username": "test",
  "email": "test@test.com",
  "password": "Test1234",
  "role": "admin",
  "isVerified": true,
  "balance": 9999,
  "plan": "enterprise",
  "isAdmin": true
}
```
Check if the response or subsequent behavior reflects the injected values.

### Step 4 — Test on Update Endpoints
```json
PUT /api/users/me
{
  "displayName": "Test User",
  "role": "admin",
  "verified": true
}
```

### Step 5 — Use Param Miner / Source Code Hints
- Check JS files for model field names
- Look at API documentation (Swagger/OpenAPI) for all defined fields
- Check error messages — they sometimes reveal property names
- Fuzz the body with field names from a wordlist

### Step 6 — Test Nested Objects
```json
{
  "user": {
    "name": "test",
    "role": "admin"
  }
}
```

### Step 7 — Test for Type Juggling
- `"role": 1` vs `"role": "admin"`
- `"isAdmin": 1` vs `"isAdmin": true`
- `"balance": "9999"` (string) vs `"balance": 9999` (int)

---

## Filter / WAF / Validation Bypass

When an allowlist/blocklist filters incoming fields, attack *how* the field is named and nested.

- **Case / separator variants**: `isAdmin`, `is_admin`, `IsAdmin`, `is-admin`, `admin` — binders are often case-insensitive while filters are not.
- **Nested / dotted paths**: `user.role=admin`, `user[role]=admin`, `profile.permissions[]=admin` to slip past a top-level filter.
- **Array / object wrapping**: `role[]=admin`, `{"role":{"value":"admin"}}` to dodge a string-type blocklist.
- **Parameter pollution**: send the field twice (clean + malicious) so the filter sees one and the binder uses the other.
- **Content-type swap**: switch form↔JSON↔multipart — validation middleware often only parses one format.
- **Alternate endpoints**: PATCH/PUT update routes, bulk/import endpoints, or GraphQL mutations that reuse the model without the UI's field guard.

---

## Practical Test Cases

- Registration body: add `"role": "admin"`, `"isAdmin": true`, `"verified": true`
- Profile update: add `"plan": "enterprise"`, `"credits": 99999`
- Create post: add `"published": true`, `"featured": true`, `"approved": true`
- Create order: add `"discount": 100`, `"total": 0`
- User invite: add `"role": "owner"` to invitation acceptance
- Add `"emailVerified": true` to bypass email verification
- Add `"twoFactorEnabled": false` to disable 2FA
- `"balance": -99999` to check if negative balance is possible
- Try adding fields from API documentation that aren't in the form UI

---

## Burp Suite Testing

- **Repeater**: modify JSON bodies, compare before/after responses
- **Param Miner**: discover hidden JSON body parameters
- **Logger**: monitor responses for newly set field values
- **Intruder**: fuzz JSON keys with a field name wordlist

---

## Automation Ideas

- **Param Miner** (Burp) — discovers hidden parameters including JSON body fields
- Custom Python script: try each field from a wordlist in the JSON body
- `arjun` — HTTP parameter discovery for JSON bodies
  ```bash
  arjun -u https://target.com/api/register --method POST --json
  ```

---

## Common Developer Mistakes

- Rails: forgetting `permit()` — `User.new(params)` instead of `User.new(params.require(:user).permit(:name, :email))`
- Laravel: missing `$fillable` whitelist, or using `$guarded = []`
- Express/Node: `Object.assign(user, req.body)` without filtering
- Django: `ModelForm` without `fields` list — all model fields become writable
- Returning the full model object in the response (reveals all writable field names)

---

## Real Bug Bounty Scenarios

- **Registration role escalation**: add `"role": "admin"` to registration body → admin account created
- **Email verification bypass**: add `"emailVerified": true` to registration → skip verification step, access all features
- **Plan upgrade**: add `"plan": "pro"` to profile update → full pro features without payment
- **Balance manipulation**: `"walletBalance": 9999` in profile update → credits added to account
- **Approval bypass**: create a pending listing with `"status": "approved"` → published immediately without moderation

---

## Chaining Opportunities

- **Mass Assignment + BAC**: set role to admin, then access admin endpoints
- **Mass Assignment + IDOR**: modify another user's object with elevated fields
- **Mass Assignment + Business Logic**: set price/discount fields directly

---

## Reporting Notes

- **Impact**: privilege escalation, feature access without payment, financial fraud
- **Evidence**: before/after screenshots showing field value change; e.g., response showing `"role": "admin"` after injection
- **Severity**: P1 if admin access; P2 if premium bypass or financial manipulation; P3 for minor field overwrites
