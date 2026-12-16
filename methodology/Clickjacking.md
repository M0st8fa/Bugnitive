# Clickjacking (UI Redress)

## Overview
Clickjacking tricks a victim into clicking something different from what they perceive, by framing the target site invisibly over attacker-controlled bait. It escalates when the framed action is state-changing (change email, delete account, transfer, grant permission). Modern variants include **double-clickjacking** and drag-and-drop data theft.

---

## Why It Happens
- Missing `X-Frame-Options` and/or missing CSP `frame-ancestors`
- `frame-ancestors`/XFO set on the main page but not on sensitive sub-pages or legacy endpoints
- Over-permissive `frame-ancestors` (too-broad allowlist, `*`)
- Reliance on JS frame-busting that is easily defeated
- Sensitive one-click actions with no re-authentication or confirmation

---

## Testing Mindset
- First question: **can the page be framed?** Then: **is there a valuable one-click action to steal?**
- No framing protection + sensitive action = clickjacking. No sensitive action = usually informational.
- Check *each* sensitive endpoint — protection is often inconsistent across the app.
- Consider drag-drop (fill forms with attacker data) and double-click (defeat simple confirmations) variants.

---

## Where To Test
- Account settings: change email/password, add recovery, delete account
- OAuth/consent and permission-grant screens
- Money/transfer/purchase confirmations
- Admin toggles and role changes
- "Connect app" / API-key creation flows
- Any single-click state change

---

## Testing Methodology

### Step 1 — Check Framing Protection
```
curl -sI https://target.com/settings | grep -iE 'x-frame-options|content-security-policy'
```
- Look for `X-Frame-Options: DENY/SAMEORIGIN` and CSP `frame-ancestors`. Absence (or only one, weakly set) = candidate.

### Step 2 — Build a Framing PoC
```html
<style>
  iframe { opacity: 0.1; position: absolute; top: 0; left: 0; width: 1000px; height: 800px; z-index: 2; }
  .bait { position: absolute; top: 420px; left: 360px; z-index: 1; }
</style>
<div class="bait">Click to win!</div>
<iframe src="https://target.com/settings/delete-account"></iframe>
```
- Confirm the page renders in the frame (not blocked). Lower `opacity` to 0 for the real test, keep it visible while aligning the bait.

### Step 3 — Align the Target Control
- Position the bait button exactly over the real action; test the click lands on the framed control.

### Step 4 — Test Double-Clickjacking
- For actions guarded by a confirmation dialog, use the double-click technique: the first click moves/triggers a window, the second lands on the (now-framed) confirm — defeating simple one-dialog guards.

### Step 5 — Drag-and-Drop / Data Theft Variants
- Where the target has editable fields, use cross-origin drag-drop to fill attacker-chosen values, or to exfiltrate selected text/tokens.

### Step 6 — Confirm Real Impact
- Demonstrate the state change (email changed, account deleted in a test account) resulting purely from the framed click.

---

## Filter / WAF / Validation Bypass

The "filter" here is framing protection and frame-busting JS — both have well-known evasions.

- **JS frame-buster bypass**: `sandbox="allow-forms allow-scripts"` on the iframe (omit `allow-top-navigation`) neutralizes `top.location` frame-busting.
- **XFO gaps**: `X-Frame-Options` is ignored by some engines for `ALLOW-FROM`; rely on whether CSP `frame-ancestors` is present — target pages that set XFO but no `frame-ancestors`.
- **Per-page inconsistency**: main page is protected but a legacy/sensitive sub-path isn't — enumerate and frame the weak one.
- **Allowlist abuse**: if `frame-ancestors` allows a subdomain you can control (XSS/subdomain takeover), frame from there.
- **`204`/redirect tricks** and partial-framing to position only the vulnerable control.
- **Double-click** to defeat confirm dialogs; **drag-drop** to bypass "you must type" guards.

---

## Practical Test Cases
- `curl -I` each sensitive page for XFO + `frame-ancestors`
- Frame `/settings/email`, `/delete-account`, `/oauth/consent` and align bait
- `sandbox`-based frame-buster bypass PoC
- Double-click PoC against a confirm-dialog-guarded action
- Enumerate legacy paths for inconsistent protection

---

## Burp Suite Testing
- **Clickbandit** (Burp's built-in clickjacking PoC generator) — point it at the target and record a click.
- Check response headers in Proxy history across many endpoints at once.
- Use the browser to verify the frame actually renders.

---

## Automation Ideas
- `nuclei` misconfiguration templates for missing XFO / `frame-ancestors`.
- Header grep across `httpx` output: flag live hosts lacking framing protection.
- Script to screenshot framed pages at low opacity for quick triage.

---

## Common Developer Mistakes
- Setting framing protection on the login page but not on settings/consent pages
- Using only JS frame-busting (bypassable) instead of headers
- Over-broad `frame-ancestors` allowlists
- One-click irreversible actions without re-auth/confirmation

---

## Real Bug Bounty Scenarios
- **Account takeover**: framed "change email" → attacker email → password reset.
- **One-click account deletion** of the victim.
- **OAuth consent hijack**: framed consent grants an attacker app access.
- **Admin privilege toggle** via a framed settings control.

---

## Chaining Opportunities
- **Clickjacking + CSRF**: framing bypasses the "user intent" assumption behind some anti-CSRF UX.
- **Clickjacking + OAuth**: consent-screen framing → token grant.
- **Clickjacking + self-XSS**: trick the victim into pasting/submitting a payload.
- **Drag-drop + form injection**: pre-fill sensitive fields with attacker values.

---

## Reporting Notes
- **Impact**: show the resulting state change, not just "page is frameable" — unframed-but-harmless pages are low value.
- **Evidence**: a working HTML PoC + video/screenshots of the framed click causing the action in a test account.
- **Severity**: P2–P3 for sensitive one-click actions (ATO-grade can be P1); informational for non-sensitive pages.
- **Remediation**: `Content-Security-Policy: frame-ancestors 'self'` (or explicit allowlist) + `X-Frame-Options: DENY`, on **every** sensitive page; add confirmation/re-auth for critical actions.

---

## References
- [PortSwigger — Clickjacking](https://portswigger.net/web-security/clickjacking)
- [OWASP — Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [PayloadsAllTheThings — Clickjacking](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Clickjacking)
