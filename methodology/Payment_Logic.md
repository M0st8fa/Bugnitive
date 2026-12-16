# Payment & Coupon Logic Vulnerabilities

## Overview
Payment and coupon logic flaws allow attackers to purchase items for free or at unintended discounts, apply coupons repeatedly, or manipulate financial transactions through price/quantity/currency manipulation.

---

## Why It Happens
- Price or total calculated client-side and trusted server-side
- Coupon validity not re-checked at final checkout
- No atomic coupon redemption (race condition)
- Negative quantities or prices not validated
- Currency conversion done without rate verification
- Integer rounding exploits (e.g., fractions of cents accumulate)
- Payment gateway and application have inconsistent order states

---

## Testing Mindset
- Every number in a checkout flow is a target: price, quantity, discount, total, tax, shipping
- The key question: "Is this value recalculated server-side or trusted from the client?"
- Think about state between steps: coupon applied in step 1 but not re-validated in step 3
- Payment processor (Stripe, PayPal) is separate from the app — look for state mismatches
- Race conditions are extremely common on coupon endpoints

---

## Where To Test
- Shopping cart (add/update/remove items)
- Checkout flow (each step)
- Coupon / promo code input
- Subscription plan selection
- Trial activation
- Refund requests
- Quantity update
- Currency selection
- Referral rewards
- Flash sale / limited pricing

---

## Testing Methodology

### Step 1 — Map the Full Payment Flow
- Identify every request from "add to cart" to "payment confirmation"
- Note which fields are client-supplied: price, quantity, discount, total, currency, product_id
- Identify where the final charge amount is calculated

### Step 2 — Price/Total Manipulation
Intercept the checkout request and modify:
```json
{"product_id": 123, "price": 0.01, "quantity": 1, "total": 0.01}
{"product_id": 123, "price": -100, "quantity": 1}
{"items": [{"id": 1, "price": 0, "qty": 1}], "total": 0}
```
Does the order complete at the modified price?

### Step 3 — Quantity Manipulation
```json
{"product_id": 123, "quantity": 0}      // free item
{"product_id": 123, "quantity": -1}     // negative = credit?
{"product_id": 123, "quantity": 0.001}  // fraction
{"product_id": 123, "quantity": 99999999} // overflow
```

### Step 4 — Coupon Logic Abuse

**Apply same coupon multiple times (sequential):**
- Apply coupon, note discount
- Attempt to apply the same coupon again on the same cart

**Apply same coupon multiple times (race condition):**
- Use Turbo Intruder to send 20 parallel redemption requests
- Check if the coupon's discount applies more than once

**Coupon not re-validated at checkout:**
- Apply coupon in step 1
- Add/remove items to change cart
- Complete checkout in final step — is coupon still applied even if it shouldn't be (min order value no longer met)?

**Coupon stacking:**
- Apply multiple different coupons to the same cart

**Coupon code enumeration:**
- Coupons often follow patterns: `SAVE10`, `SAVE20`, `PROMO2024`
- Brute-force sequential codes: `DISC001`, `DISC002`, `DISC003`

### Step 5 — Currency Manipulation
```json
{"currency": "USD", "amount": 100}
// Change to:
{"currency": "JPY", "amount": 100}   // $100 → ¥100 = ~$0.68
{"currency": "IDR", "amount": 100}   // $100 → 100 IDR = ~$0.006
```

### Step 6 — Payment Gateway vs App State Mismatch
- Start a payment, let it reach the payment processor
- Cancel the payment at the gateway level
- Check if the application has already fulfilled the order (race between gateway webhook and fulfillment)

**Payment callback replay:**
- Capture the payment success webhook/callback
- Replay it — does the app fulfill the order again?

**Partial payment:**
- Pay $1 for a $100 item by modifying the amount in the initial payment intent creation

### Step 7 — Free Trial Abuse
- Register multiple free trials with different emails on the same credit card
- Register a free trial, cancel before charge, re-register
- Modify `trialEnd` date in the API request

### Step 8 — Refund Manipulation
- Request a refund for an order
- After refund, check if the item/subscription is still active (feature still usable = monetary impact)
- Refund for an amount greater than the original purchase
- Refund an already-refunded order
- Multiple parallel cancellation/refund requests (race) → multiple refunds for one order?

### Step 9 — Currency Arbitrage on Refund
Pay in one currency, get refunded in another — exchange-rate difference becomes profit:
- Pay in a weak currency, request refund in a strong currency
- Pay $100 USD, trigger refund processed as €100 EUR → gain the conversion difference
- Check if the refund endpoint accepts a `currency` parameter independent of the original payment

### Step 10 — Delivery / Shipping Charge Abuse
- Tamper `shipping`, `delivery_fee`, `shippingCost` to negative → reduces order total?
- Set `shipping: 0` or `freeShipping: true` to bypass the delivery fee
- Change shipping method ID to a cheaper/free tier while keeping express delivery
- Combine negative shipping with positive item price to zero out or credit the total

### Step 11 — Cart / Wishlist Cross-User & Balancing
- Add one item at negative quantity alongside positive-quantity items to balance/reduce the total
- Add a product in a quantity greater than available stock → oversell, or price glitch
- Move an item from your wishlist to **another user's** cart (IDOR on cart ID)
- Delete items from another user's cart/wishlist
- Add items to another user's cart to manipulate their order

### Step 12 — Premium Feature Response Manipulation
- Many apps gate premium features on a client-side `true/false` flag in the response
- Use Burp **Match & Replace** to flip `"isPremium": false` → `true`, `"hasAccess": false` → `true` on every response
- Check cookies and `localStorage` for a feature-gate variable you can set
- Pay for premium, cancel subscription — is the feature still usable? (refund + retained access = monetary impact)
- Forcefully browse premium-only endpoints directly with a free account

---

## Filter / WAF / Validation Bypass

Payment validation is usually server-side arithmetic you can desync from the client view.

- **Negative / zero values**: `quantity=-1`, `amount=0`, `price=0.00` to invert or void a charge.
- **Rounding & precision**: sub-cent values (`0.001`), long decimals, or `1e2` scientific notation that truncates on one side.
- **Currency swap**: pay in a weaker currency while the item is priced in a stronger one, or mismatch `currency` between cart and gateway.
- **Integer overflow / type juggling**: huge quantities that wrap, or string-vs-int coercion (`"1"+"1"` = `"11"`).
- **Step desync**: tamper price/total on the request the gateway doesn't re-verify (confirm step reads cached server total — or doesn't).
- **Coupon stacking / replay**: apply the same code twice, race parallel applies, or combine mutually-exclusive codes.
- **Client-trusted fields**: `paid=true`, `status=completed`, `discount=100` injected into the state-change request.

Only ever use the provider's **test mode / sandbox** — never move real money while testing.

---

## Practical Test Cases

- Change `price: 99.99` to `price: 0.01` in checkout body
- Change `quantity: 1` to `quantity: -1` — negative total?
- Apply coupon 20 times in parallel via Turbo Intruder
- Change `currency: USD` to `currency: VND` on checkout
- Submit checkout without any payment method in the request
- Replay payment success webhook twice
- Add item with `price: 0` by modifying the add-to-cart request
- Set `discount: 100` (100%) in order creation request
- Apply coupon, change cart to below minimum, complete checkout anyway
- `total: 0` in final checkout submit
- Price mult tricks: `price * 0.5`, add negative value `100 + (-120)`
- `shipping: -50` or `freeShipping: true` to reduce total
- Pay in USD, trigger refund in EUR (currency arbitrage)
- Negative-quantity item to balance out positive-quantity items
- Add item at quantity above available stock
- IDOR: move wishlist item to victim's cart / delete victim's cart item
- Match & Replace `"isPremium":false` → `true` across all responses
- Refund an order, verify premium feature still works

---

## Burp Suite Testing

- **Repeater**: modify every numeric field in checkout flow
- **Turbo Intruder**: race condition on coupon redemption
- **Proxy**: intercept payment callback/webhook and replay
- **Intruder**: enumerate coupon codes with a pattern wordlist

---

## Automation Ideas

- Turbo Intruder for race conditions on coupon endpoints
- Custom script to enumerate coupon code patterns
- `ffuf` for coupon brute force:
  ```bash
  ffuf -u https://target.com/api/coupon/apply -X POST \
    -d '{"code": "FUZZ"}' -w coupon_patterns.txt -mc 200
  ```

---

## Common Developer Mistakes

- Trusting `price` and `total` fields from the client request
- Using the cart's stored subtotal for payment without recalculating server-side at checkout time
- Not checking coupon eligibility at the final payment step (only at application step)
- Coupon redemption counter incremented after payment, not atomically with payment processing
- Payment fulfillment triggered by receiving any webhook, not verifying the webhook signature

---

## Real Bug Bounty Scenarios

- **Price parameter**: `{"plan": "enterprise", "price": 0}` in subscription upgrade → enterprise plan for free
- **Coupon race**: Turbo Intruder with 50 parallel requests applying a 50% coupon → coupon applied 3 times → 150% discount → negative balance
- **Currency swap**: change `currency: USD` to `currency: KRW` on a $500 annual subscription → charged ₩500 (~$0.38)
- **Payment webhook replay**: capture Stripe webhook, replay after order → second shipment dispatched
- **Negative quantity**: `-1` item at $50 → cart total is -$50 → balance credited

---

## Chaining Opportunities

- **Payment Logic + Race Condition**: coupon double-redemption
- **Payment Logic + Business Logic**: skip payment step entirely
- **Payment Logic + IDOR**: apply another user's coupon/store credit
- **Payment Logic + Mass Assignment**: set `isPaid: true` or `discount: 100` in object

---

## Reporting Notes

- **Impact**: direct financial loss to the business
- **Evidence**: complete request/response chain showing price charged vs. item received; bank charge screenshot if tested on real endpoint (use sandbox/test mode)
- **Severity**: P1 for free items or negative balance; P2 for significant discount manipulation; P3 for coupon stacking minor impact
