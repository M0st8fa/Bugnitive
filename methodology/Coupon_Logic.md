# Coupon & Discount Logic

## Overview
Coupon and discount logic vulnerabilities allow attackers to apply discounts beyond their intended limits — reusing single-use codes, stacking incompatible coupons, bypassing minimum order requirements, or claiming discounts via race conditions. (See also Payment_Logic.md for broader payment testing.)

---

## Why It Happens
- Coupon validity checked at application time but not re-validated at checkout
- One-time codes tracked with a non-atomic check-then-mark pattern (race condition)
- Client-side discount calculation trusted server-side
- Coupon codes follow guessable patterns

---

## Testing Mindset
- Every coupon operation should be tested for: reuse, race conditions, and stacking
- Minimum order requirements often only checked at coupon application, not at final checkout
- The server should *always* recalculate the final discount at checkout time, not trust the client-stored discount

---

## Testing Methodology

### Step 1 — Identify Coupon Endpoints
- Request containing coupon/promo code application
- Watch for: `coupon_code`, `promo_code`, `discount_code`, `voucher`

### Step 2 — Test Single-Use Code Reuse
- Apply a coupon
- Remove item, re-add item → is coupon still applied?
- Apply the same coupon on a second order
- Log out, log back in → is the coupon still "used"?

### Step 3 — Race Condition on Coupon Redemption
```python
# Turbo Intruder — 30 parallel redemption requests
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                          concurrentConnections=30,
                          requestsPerConnection=1)
    for i in range(30):
        engine.queue(target.req)
```
Check if more than one redemption succeeds.

### Step 4 — Minimum Order Bypass
1. Add items worth $200 (meets $100 minimum)
2. Apply 50% off coupon
3. Remove $150 of items (cart now $50 — below minimum)
4. Proceed to checkout → is coupon still applied despite cart being below minimum?

### Step 5 — Coupon Stacking
- Apply coupon A
- Apply coupon B — are both applied simultaneously?
- Check terms: are they supposed to be exclusive?

### Step 6 — Enumerate Coupon Codes
```bash
# Pattern-based wordlist
SAVE10, SAVE20, SAVE30, SAVE50
PROMO2024, PROMO2025
WELCOME10, WELCOME20
SUMMER10, WINTER20
VIP50, VIP100
FRIEND10, REFER20

# Sequential codes
DISC001, DISC002, DISC003 ...

ffuf -u https://target.com/api/coupon/apply -X POST \
  -d '{"code": "FUZZ"}' \
  -H "Cookie: session=YOUR" \
  -w coupon_wordlist.txt \
  -mc 200 -fr "invalid"
```

### Step 7 — Expired Coupon Reuse
- Find or generate a coupon with an expiry date
- Attempt to use it after expiry
- Modify the request to remove the expiry field or set a future date

### Step 8 — Cross-Account Coupon Abuse
- Apply a coupon intended for user A from user B's session
- Test referral coupons: apply your own referral code to your own account

---

## Practical Test Cases

- Apply `SAVE50`, complete order, place second order, apply `SAVE50` again — accepted?
- Apply coupon on cart meeting minimum, reduce cart below minimum, checkout — discount still applied?
- 20 parallel requests to `/api/coupon/apply` with same code — any succeed more than once?
- Enumerate `DISC001` through `DISC100`
- Coupon expiry: change `expiresAt` in request to future date
- Add `"discountPercent": 100` directly to cart request
- Apply `EMPLOYEE50` — employee discount accessible to regular users?
- Apply your own referral code to your account (self-referral)

---

## Burp Suite Testing

- **Turbo Intruder**: race condition testing on coupon apply endpoint
- **Intruder**: coupon code enumeration with wordlist
- **Repeater**: test reuse and minimum order bypass scenarios

---

## Chaining Opportunities

- **Coupon + Race Condition**: double-redemption
- **Coupon + Business Logic**: minimum order bypass
- **Coupon + IDOR**: apply another user's personal coupon
- **Coupon + Payment**: combine with price manipulation for zero-cost purchase

---

## Reporting Notes

- **Impact**: financial loss to company
- **Evidence**: full request/response showing coupon applied beyond intended limits; bank/order total showing discounted amount
- **Severity**: P2 for significant discount bypasses; P3 for minor stacking or enumeration
