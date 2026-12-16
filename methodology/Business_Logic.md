# Business Logic Vulnerabilities

## Overview
Business logic vulnerabilities arise when an application's intended workflows can be abused to achieve unintended outcomes — not through technical exploits but by manipulating valid application features in ways developers didn't anticipate.

---

## Why It Happens
- Developers test the happy path but not adversarial paths
- Security is bolted on per-feature rather than enforced at the workflow level
- Complex multi-step processes have implicit assumptions about step ordering
- Different components (frontend, API, payment processor) have inconsistent validation
- Business rules encoded only in UI, not enforced server-side

---

## Testing Mindset
- Ask: "What assumptions is this workflow making about user behavior?"
- Every validation that exists client-side probably has a server-side blind spot
- Multi-step processes are goldmines: skip steps, repeat steps, reorder steps
- Think about *states*: what if the object is in state X when the action expects state Y?
- Think about *trust boundaries*: what data comes from the client that shouldn't?

---

## Where To Test
- Checkout and payment flows
- Subscription / upgrade / downgrade flows
- Invite and referral systems
- Discount and coupon application
- Password reset multi-step flow
- Account deletion (can you undo it after triggering it?)
- Content approval workflows
- Verification steps (email, phone, identity)
- Free trial activation
- Points / rewards / loyalty systems
- File export and report generation
- Role change or permission grant workflows

---

## Testing Methodology

### Step 1 — Map the Workflow
- Walk through the complete legitimate workflow once, capturing every request
- Identify all steps, state transitions, and server-side validations
- Note what data is sent at each step

### Step 2 — Skip Steps
- Jump directly to the final step (e.g., checkout confirmation) without completing earlier steps
- Skip validation steps (email verification, phone verification, payment)
- What happens if you skip the payment step and jump to order confirmation?

### Step 3 — Repeat Steps
- Replay a completed step (e.g., apply coupon code twice)
- Replay a "use once" token multiple times
- Submit a checkout confirmation twice in quick succession

### Step 4 — Reorder Steps
- Complete step 3 before step 2
- Return to step 1 after completing step 3 (does it reset state or allow re-entry?)

### Step 5 — Manipulate Client-Supplied Business Logic Data
- Change price/quantity/discount values in request bodies
- Replace product IDs in cart items
- Modify the `total` field in checkout requests
- Change `currency` to a lower-value currency
- Submit negative quantities (credit instead of charge?)

### Step 6 — Test Boundary Conditions
- Quantity: `0`, `-1`, `0.001`, `99999999`, `null`, `""`
- Price: `0.00`, `-0.01`, `0.001` (rounding tricks)
- Dates: past dates, far-future dates, leap day edge cases
- Strings where numbers expected, numbers where strings expected

### Step 7 — Abuse Completion States
- After completing a workflow (e.g., purchase), replay earlier requests from that workflow
- Try to re-apply a one-time discount after an order is completed
- Access "in progress" state of another user's workflow

### Step 8 — Result / Score Manipulation (Exams, Quizzes, Verifications)
When the app validates a result server-side from a client-submitted body:
- Finish the flow (exam, quiz, KYC check) with any answers, then intercept the **final submit**
- Replace the submitted answers with the correct set and resend → instant pass / certificate
- Watch for truthy/falsy encoding: a body where `"1"` = correct and `""` = blank lets you flip every answer to `1`
- Retake → capture the last request → replay it with a modified answer map
- Same pattern applies to: scoring, eligibility checks, "verified" badges, progress gates

### Step 9 — Business Flow Bypass via Hidden/JS-Injected Fields
- Multi-step flows (cart, wire transfer) carry hidden fields or JS-set params between steps
- List every hidden `<input>` and JS-injected parameter, then tamper them mid-flow through the proxy
- Look for hidden business-constraint fields: `maxLimit`, `transferCap`, `isApproved`, `priceLocked`
- Disrupting the expected flow often skips a server-side constraint check

### Step 10 — Change-Password / Sensitive-Action Parameter Stripping
- On change-password: **delete the `currentPassword` / `oldPassword` field** entirely → does it still change?
- Strip the `otp`, `confirmation`, or `2fa_code` field from a sensitive request → bypassed?
- Response manipulation: flip a `"verified": false` / `"2faRequired": true` response value to bypass a gate

### Step 11 — Unicode / Null-Byte Write-vs-Read Inconsistency (Account Lockout DoS)
When a value is **stored** on write but **normalized differently** (or rejected) on read, the account or record can enter an unrecoverable state. Highest-value target: the password field.
- In Burp, inject a raw Unicode null byte `\u0000` into the new-password field.
  - The frontend usually escapes it to `\\u0000` before sending — **intercept and strip the extra backslash** so the raw `\u0000` reaches the server.
- Server returns `200 OK`, password "updated". Now log in with that password → login fails even with the identical raw value.
  - If it fails both with the escaped and the raw form, the stored hash matches nothing the user can send → **account permanently locked, no admin recovery** (self-DoS; higher impact if you can trigger it on *another* account).
- Root cause to describe: storage layer accepts the value as-is; auth layer normalizes/handles it differently during comparison.
- Test the same vector on other persisted fields — profile name, project/workspace name, display name:
  - Null bytes render inconsistently across UI surfaces, can truncate downstream, or break pages that display the value.
- Payloads to try beyond null: `\u0000`, `﻿` (BOM), `​` (zero-width space), overlong/combining sequences, and mixed NFC/NFD forms of the same string.
- What indicates a bug: write succeeds but read/login/display fails or differs; the record becomes unusable; the value corrupts another view.
- What should happen: input is validated/normalized **consistently** on both write and read, or rejected outright.

**Safety:** this can brick accounts — only test on **your own** accounts/records, and note in the report that it is a destructive/DoS-class issue.

### Step 12 — Dynamic / Shared-State Pricing Abuse
When a price, rate, limit, or availability is computed from **shared** state that one user can influence, your action moves the number for *others* (or for a future-you in a cheaper state):
- **Inventory/price coupling**: adding items to a cart, placing then abandoning large orders, or holding reservations can inflate/deflate a demand-based price or exhaust a "first N at this price" tier for everyone
- **Rate/FX/points windows**: lock a favorable exchange rate, loyalty multiplier, or quoted price in one request, then redeem it later after the underlying value changed in your favor (quote not re-validated at settlement)
- **Market/auction manipulation**: self-bidding, wash trades, or placing-and-cancelling to move a displayed market price, then transacting against the moved price
- **Shared discount pools**: a group/referral discount whose "X spots left" is global — claim or cycle spots to deny or capture them
- Test: capture the quote/price-lock request, change the surrounding state (cart, time, other account), then settle and check which value the server honors — the locked one or the live one. Either direction can be a bug (stale cheap lock, or your action taxing other users)

### Step 13 — Secondary-Interface / Side-Channel Sync Bypass
The main flow is hardened, but a *secondary* interface writes to the same backend object with weaker (or no) validation, and the two sync:
- **Email-preference / notification portals**, unsubscribe centers, SMS-settings pages — often a separate app that updates the shared user record but skips the main app's checks
- **Legacy/admin/partner portals, mobile API, CSV import, public API, Zapier/webhook integrations** — all alternate writers to the same object
- Classic pattern: main app blocks changing a verified email or a role directly, but a side portal updates `email`/`phone`/`plan` and the main app trusts the synced value → ATO or privilege gain
- Test: enumerate every interface that can touch a sensitive field (profile email, phone, role, plan, address, verified flag). Change it via the *weakest* interface and confirm the change propagates to the main app without the validation the main app enforces
- Also check ordering/race: update via side portal while the main app re-reads, to land an unvalidated value during a trusted operation

---

## Practical Test Cases

- Set `quantity: -1` in cart — does the total become negative (credit)?
- Set `price: 0` in checkout body — does order complete for free?
- Apply coupon, remove item, re-add item — is coupon still applied?
- Skip email verification — can you log in anyway?
- Set `"isPremium": true` in profile update request
- Change `"plan": "free"` to `"plan": "enterprise"` in upgrade request
- Complete step 1 of password reset, then reuse the token from step 1 to directly hit step 3
- Set a past expiry date on a trial period: `trialEnd: "2020-01-01"`
- Change `currency: "USD"` to `currency: "JPY"` on a $100 charge
- Bulk-apply a referral code multiple times using parallel sessions
- On a subscription downgrade, downgrade to a tier *below* free
- Transfer credits to yourself using two accounts — send and receive simultaneously
- Exam/quiz: retake, capture final submit, replace answers with correct set → certificate
- Change password: delete `currentPassword` field → still succeeds?
- Strip `otp`/`2fa_code` from a sensitive request → bypassed?
- Tamper hidden business fields: `maxLimit`, `transferCap`, `isApproved`
- Flip `"verified": false` → `true` in a response to bypass a gate
- Set new password to raw `\u0000` (strip Burp's extra backslash) → 200 OK but login fails = account lockout
- Inject `\u0000`/`﻿`/`​` into profile/project name → inconsistent render or corruption
- Lock a favorable price/FX/points quote, settle later after the value moved → honored at the stale rate?
- Fill/abandon a large cart or reservation → does a demand-based price or "N left at this price" shift for others?
- Change a verified email/phone/role via an email-preference or legacy portal → does it sync to the main app unvalidated?
- Update a sensitive field through the mobile API / CSV import / public API that the web UI blocks
- Self-bid or place-and-cancel to move a displayed market price, then transact against it

---

## Burp Suite Testing

- **Repeater**: replay individual steps with modifications; compare responses carefully
- **Intruder**: fuzz numeric fields (price, quantity, discount) with boundary values
- **Logger**: track state-changing requests to identify workflow steps
- **Proxy**: intercept and modify every step before forwarding

---

## Automation Ideas

- Custom Python scripts to automate multi-step workflow testing
- Burp macros for multi-step session handling
- Test quantity/price fields with a number boundary wordlist: `-9999,-1,0,0.001,0.99,1,99999`

---

## Common Developer Mistakes

- Recalculating price from item IDs but trusting the quantity from the request
- Applying coupon server-side but not re-validating on final checkout
- State machine transitions enforced by UI buttons, not server-side state checks
- Assuming users always reach endpoints in the documented order
- Not locking objects during multi-step workflows (race condition susceptibility)
- Storing a value raw on write but normalizing/escaping it differently on read (null bytes, Unicode forms) → data that can't be matched or displayed
- Trusting the frontend to sanitize special characters instead of validating server-side on both write and read

---

## Real Bug Bounty Scenarios

- **Negative quantity order**: `quantity: -1` on a $100 item → `total: -$100` → balance credited to account
- **Coupon reuse via cart manipulation**: apply 50% off coupon, empty cart, re-add items — discount persists
- **Skip email verification**: register, immediately use `/api/complete-registration` endpoint without clicking email link
- **Price manipulation**: price field sent in checkout body; changing `199.99` to `0.01` results in successful order at $0.01
- **Plan upgrade without payment**: intercepting plan upgrade, removing payment method ID from body — plan upgraded anyway because payment wasn't re-validated
- **Exam result manipulation**: finish an exam with any answers, retake, then resend the final answer-submission request with the correct answer map (body used `"1"` = correct, `""` = blank) → certificate issued without passing legitimately
- **Change password without old password**: deleting the `currentPassword` parameter from the change-password request lets the password change go through — chains to full ATO when combined with any session access
- **Unicode null-byte account lockout**: setting a new password to a raw `\u0000` (frontend escapes it to `\\u0000`; the backslash is stripped in Burp) is stored and returns `200 OK`, but the auth layer normalizes it differently on login, so the password matches nothing the user can send → account permanently locked with no admin recovery. The same raw-value-on-write / normalized-on-read mismatch corrupted profile and project name fields, rendering inconsistently across the UI
- **Stale price-lock**: a "lock this quote for 15 min" feature doesn't re-validate at settlement — lock a token/FX/points rate, wait for the market to move, then settle at the old favorable number
- **Demand-pricing griefing**: repeatedly reserving then releasing high-demand inventory inflates the dynamic price shown to all other shoppers
- **Email-preference sync bypass → ATO**: the main app forbids changing a verified email without re-verification, but the separate notification-settings portal writes the new email straight to the shared user record; the main app then trusts it, enabling a password-reset takeover
- **Mobile-API validation gap**: the web upgrade flow enforces payment, but the mobile API's plan-change endpoint updates the same subscription object without it

---

## Chaining Opportunities

- **Business Logic + Race Condition**: apply a one-time coupon simultaneously from two threads
- **Business Logic + Mass Assignment**: set premium flags in user object
- **Business Logic + IDOR**: modify another user's order state
- **Business Logic + Auth Bypass**: reach checkout without authentication
- **Secondary-interface sync + Account Takeover**: change a verified email via a weaker side portal, then reset the password
- **Dynamic pricing + Race Condition**: move a shared price/limit, then transact in the window before it recomputes

---

## Reporting Notes

- **Impact**: financial loss, unauthorized feature access, unfair competitive advantage
- **Evidence**: full request/response chain showing the bypass; highlight exact parameter changed
- **Severity**: P1 if financial; P2 if premium feature access; P3 if minor logic inconsistency
