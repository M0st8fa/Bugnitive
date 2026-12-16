# Violation of Secure Design Principles (CWE-657)

## Overview
Secure design principle violations are architectural flaws where the application's *design* — not just its implementation — is fundamentally insecure. These bugs exist because the threat model was incomplete or security was not considered during design. They often can't be fixed with a one-line patch.

---

## Why It Happens
- Security treated as a feature to add later, not a design constraint
- Trust boundaries not explicitly defined between components
- Implicit assumptions about user behavior baked into the design
- Cross-feature interactions not analyzed for security implications
- Multi-tenant isolation designed for functionality, not adversarial contexts

---

## Testing Mindset
- Ask: "What assumptions did the developer make about who would use this and how?"
- Look for implicit trust: "only admins will know this URL," "users can't guess this ID"
- Think about features interacting with each other, not just each feature in isolation
- State machines are particularly fragile — map every state and every transition

---

## Categories and Testing Approach

---

### 1. Missing Trust Boundaries

**What to look for:**
- Front-end validation of security decisions (role, price, discount) not enforced server-side
- Internal API accessible from the internet
- Admin actions available to regular users via direct API call
- Service A trusts requests from Service B without authentication (just because it's "internal")

**Test:**
- Call every admin/internal endpoint directly with a regular user session
- Remove auth tokens — does anything still work?
- Add `"is_internal": true` or `"source": "internal"` to request bodies
- Try `X-Forwarded-For: 127.0.0.1` or `X-Internal: true` headers

---

### 2. Client-Side Trust

**What to look for:**
- Business rules enforced only in JavaScript
- Hidden form fields containing prices, discounts, user roles
- Security decisions based on client-supplied values (`isAdmin`, `role`, `verified`)
- Feature access determined by UI flags in cookies or local storage

**Test:**
- Modify every hidden field in forms
- Add `"verified": true`, `"isAdmin": true` to JSON request bodies
- Manipulate cookies: decode → modify → re-encode
- Disable JavaScript and test what still functions
- Observe what changes in response when you toggle feature flags client-side

**ACL / permission flag fuzzing** — a systematic approach for any parameter that looks like an authorization flag:
- Identify params whose *name* suggests ACL/permission (`perm`, `role`, `acl`, `access`, `level`, `priv`, `canEdit`, `allow`)
- The value may be encoded (hex, binary, string, bitmask) — decode it first
- Fuzz logically, not randomly: flip `1`↔`0`, `Y`↔`N`, `true`↔`false`, `user`↔`admin`, bump a numeric level up
- For bitmask/flag values, flip individual bits to toggle discrete permissions
- Combine brute force + logical deduction to decipher the scheme, then set the value that grants more access

---

### 3. Business Rule Bypasses

**What to look for:**
- Business constraints enforced only in one code path
- Different API versions with different validation
- Admin bypass of rules that also bypass security checks
- "Emergency" or "override" parameters that skip validation

**Test:**
- Access business logic via alternate API paths (mobile API, v1, internal)
- Add `?override=true`, `?admin=1`, `?debug=true`, `?force=true`
- Test actions that admins can do — do they bypass security checks too?
- Change `?skipValidation=false` to `?skipValidation=true`

---

### 4. Multi-Step Workflow Abuse

**What to look for:**
- Steps that can be skipped, repeated, or reordered
- State not validated at each step (only at entry and exit)
- Workflow assumes linear progression but API allows direct access to any step

**Test:**
- Jump directly to the final step endpoint
- Repeat a "completed" step
- Complete step 3, go back to step 1 — what state is the system in?
- Complete a workflow, then immediately start it again — can you trigger duplicate effects?
- Access workflow state from another user's session (IDOR on workflow state)

---

### 5. Privilege Boundary Failures

**What to look for:**
- Features that "cross" privilege levels without explicit authorization
- Actions that should require elevated privileges but are accessible at lower levels
- Privilege downgrade path not validated (can you go from admin back to user, but keep admin data?)

**Test:**
- Test all admin actions with regular user session
- Test role change: can a user grant themselves a higher role?
- Can a lower-privileged user view data owned by a higher-privileged resource?
- After privilege downgrade (e.g., subscription cancellation), can you still access premium features?

---

### 6. Missing Ownership Validation

**What to look for:**
- Operations that reference resources by ID without checking the requesting user owns them
- Bulk operations that don't validate each item belongs to the requester
- Nested resources where child ownership isn't checked separately

**Test:**
- Classic IDOR testing on every resource endpoint (see IDOR.md)
- Bulk operations: `DELETE /api/files` with `{"ids": [1, 2, 3, victim_id]}` — does victim_id get deleted?
- Create a nested resource (comment on a post) under someone else's parent resource (their post)

---

### 7. Multi-Tenant Isolation Failures

**What to look for:**
- Data from one tenant visible to another tenant
- Tenant isolation based on user-supplied tenant ID
- Shared resources (reports, templates) leaking between tenants
- Cross-tenant actions via API parameter manipulation

**Test:**
- Change tenant ID in requests: `?org_id=`, `?tenant=`, `?workspace=`, `?team_id=`
- Access reports/exports from another tenant
- Create a resource and check if it's visible to other tenants
- Check if search/filter endpoints scope results to the authenticated tenant

---

### 8. Role Confusion

**What to look for:**
- A single user with multiple roles — can they use one role's capabilities when acting as another?
- API doesn't check which role the user is *currently acting as*
- Switch context (e.g., "act as client" feature) without proper re-authorization

**Test:**
- Have a user that is both admin and regular user on different resources
- When acting as "regular user", try admin actions — are they blocked?
- Switch between roles rapidly (race condition on role context)

---

### 9. Time-of-Check vs Time-of-Use (TOCTOU)

**What to look for:**
- Permission check at validation time, action performed later
- Objects that can be modified between validation and use
- Async operations that validate then act later (webhooks, background jobs)

**Test:**
- Permission check, then delay before action (race condition window)
- Validate access to resource, then delete/modify the resource before action is executed
- Change resource permissions between validation and use:
  1. Start a long operation that validates permissions
  2. During operation, remove the permission
  3. Does the operation complete despite removed permission?

---

### 10. Abuse of Intended Functionality

**What to look for:**
- Features working as designed but enabling unintended security outcomes
- Export features leaking data they shouldn't
- Search features revealing existence of private resources
- Invite features as a user enumeration vector

**Test:**
- Invite a non-existent vs existing user — different responses? (enumeration)
- Search for a private resource by exact name — does it appear in "no results" differently?
- Export your data — does it include references to or data from other users?
- Use the "report" feature to trigger server-side actions on resources you don't own
- Use the "share" feature to gain access to a resource after your access is revoked

---

### 11. State Machine Flaws

**What to look for:**
- Invalid state transitions allowed by the API
- State that can be manipulated by the user directly (via parameter)
- States with different security contexts (e.g., "published" vs "draft" — are both equally protected?)

**Test:**
- Change `status=pending` to `status=approved` in a request body
- Move an object from "completed" back to "in_progress" to re-trigger rewards
- Create a resource in a "privileged" state directly (e.g., `"status": "verified"` on creation)
- Test transitions: can you go from `cancelled` → `completed`? `expired` → `active`?

---

## Practical Test Cases (Cross-Category)

- Add `"role": "admin"` to any POST/PUT body
- Change `"status": "pending"` to `"status": "approved"` in any object
- Add `X-Internal: true` header to requests
- Access step 5 of a checkout flow without completing steps 1-4
- Change `?tenant_id=your_org` to another org's ID
- Repeat the final step of a completed workflow (buy twice, redeem twice)
- Modify `"verified": false` to `"verified": true` during registration
- After downgrading subscription, access premium endpoint
- Share a resource, have the sharer revoke access, check if shareable link still works
- Transfer an asset, then try to act on it from the original owner's session

---

## Burp Suite Testing

- **Proxy**: capture all state-changing requests for systematic review
- **Repeater**: test state transitions and workflow skip attacks
- **Autorize**: test authorization across all role levels
- **Match & Replace**: auto-inject trust-bypass headers (`X-Internal`, `X-Admin`)

---

## Common Developer Mistakes

- "Checking" permissions only once at the beginning of a multi-step flow
- Relying on client not knowing an endpoint URL (security through obscurity)
- Implementing authorization as UI-layer feature flags
- Not defining what state transitions are *illegal* — only defining the happy path
- Multi-tenant: scoping by joining on user.org_id but forgetting to include it in a query

---

## Real Bug Bounty Scenarios

- **Workflow skip ATO**: `/api/reset/step3` accessible without completing steps 1-2 → reset anyone's password by knowing only their email
- **Multi-tenant IDOR**: `GET /api/reports?org_id=victim_org` returns victim org's financial reports
- **State machine abuse**: order status changeable to `refunded` via API parameter → trigger refund without going through payment processor
- **Shared resource leak**: template shared across "demo" tenant visible via API to all tenants

---

## Chaining Opportunities

- **Design Flaws + Race Conditions**: TOCTOU exploits
- **Design Flaws + IDOR**: missing ownership validation
- **Design Flaws + BAC**: privilege boundary failures
- **Design Flaws + Business Logic**: workflow and state machine abuse

---

## Reporting Notes

- **Impact**: explain the design assumption that was violated and the resulting security impact
- **Evidence**: show the unintended state or action that was achieved
- **Severity**: highly contextual — P1 if leads to data breach or ATO; P2 for privilege boundary failures; P3 for lesser design gaps
