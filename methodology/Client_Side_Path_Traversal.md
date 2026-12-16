# Client-Side Path Traversal (CSPT)

## Overview
Client-Side Path Traversal happens when **front-end** JavaScript builds an API path from user-controlled input without sanitizing `../`. The attacker redirects a legitimate, authenticated front-end request to a *different* backend endpoint. Alone it's often low impact, but chained it becomes **CSPT2CSRF** (forcing privileged POST/DELETE actions) or a DOM XSS / data-exfil primitive — a rising class as SPAs proliferate.

---

## Why It Happens
- Front-end code concatenates user input into a fetch path: `fetch('/api/users/' + id + '/profile')`
- `id` (or a path segment from the URL/hash/params) can contain `../`
- No client-side normalization; the browser collapses `../` before sending, hitting an unintended endpoint
- The app trusts that the front end only ever calls "safe" endpoints with the session cookie

---

## Testing Mindset
- The traversal is in the **browser**, not the server — you're bending the front end's own authenticated request to a new path.
- Look for user input that becomes part of a request path, then inject `../` to reach another endpoint.
- Impact comes from *what* you can redirect the request to: a state-changing POST (CSPT2CSRF), a JSON that gets rendered (DOM XSS via attacker-controlled response), or a sensitive GET whose response leaks.
- GET-based CSPT reads; combine a GET-controlled sink with a POST action for CSPT2CSRF.

---

## Where To Test
- SPA routes where a path segment (id, slug, filename) is user-controlled
- `fetch`/`axios`/`XMLHttpRequest` calls built from `location.*`, params, or stored values
- "View/download/export" features that build an API path from input
- Features that fetch a JSON/template by name and render it
- Anywhere the URL fragment/query flows into a request path

---

## Testing Methodology

### Step 1 — Map Input → Request Path
- In DevTools, change a user-controlled value (id, name, tab) and watch Network to see which request path it builds.

### Step 2 — Inject Traversal
- Put `../` (and encoded forms) into the controllable segment and observe the resulting request:
```
/api/users/..%2f..%2fadmin/config
/app#/view/..%2f..%2fapi%2fme
```
- Confirm the browser sends the request to the traversed endpoint (with the session cookie).

### Step 3 — GET CSPT (read / exfil / DOM XSS)
- Redirect the front end to fetch attacker-influenced or sensitive JSON:
  - If the response is rendered, point it at an endpoint returning attacker-controlled content → DOM XSS.
  - If it's sensitive, the SPA may display/leak it.

### Step 4 — CSPT2CSRF (state change)
- Chain a GET that you control the response of + a POST/DELETE the front end performs based on it, so a victim visiting your link triggers a privileged action in their session.
- Classic pattern: control the path of a GET whose JSON drives a subsequent POST (e.g. CSRF token fetched from a traversed endpoint, or action target chosen from traversed data).

### Step 5 — Confirm Impact
- Demonstrate the unintended endpoint being hit with the victim's session and the resulting read or action.

---

## Filter / WAF / Validation Bypass

Client-side normalization and server path checks are evaded with encoding and alternate separators, same as server-side traversal but resolved in the browser/router.

- **Encoding**: `%2e%2e%2f`, double-encoding `%252e%252e%252f`, `..%2f`, `%2e%2e/`, backslash `..\` where routers normalize it.
- **Over-normalization reliance**: mix `./` and `../` (`....//`, `..;/`) to survive a single-pass filter.
- **Fragment vs path**: route traversal via the hash (`#/..%2f`) where the SPA router — not the server — resolves it, dodging server WAFs entirely.
- **Segment confusion**: matrix params (`;`), trailing dots, or extra slashes that the client collapses differently than the server expects.
- **Unicode slashes**: fullwidth/encoded separators the sanitizer misses.
- **Chained decode**: a value decoded by the framework before the fetch lets an encoded `../` re-appear.

---

## Practical Test Cases
- `id` param = `..%2f..%2fadmin` → request hits `/admin`?
- Hash route `#/view/..%2fapi%2fme` → front end fetches `/api/me`?
- Download feature path = `../../api/keys` → sensitive JSON fetched?
- CSPT2CSRF: traversed GET controls the target of a follow-up POST
- Double-encoded `%252e%252e` behind a gateway

---

## Burp Suite Testing
- **Proxy + browser**: watch the outgoing request change as you inject `../` client-side.
- **DOM Invader**: trace sources (`location.*`, params) into `fetch`/`XHR` path sinks.
- **Repeater** to confirm the traversed endpoint's behaviour with the session cookie.
- Review JS in **Sources** to find path-building concatenations.

---

## Automation Ideas
- Grep JS bundles for `fetch(`/`axios`/`XMLHttpRequest` with string concatenation of user input.
- DOM Invader for source→path-sink mapping.
- Custom crawler that mutates path segments with `../` and diffs the resulting requests.

---

## Common Developer Mistakes
- Building API paths by concatenating raw user input
- Assuming the front end can only call intended endpoints
- No client-side normalization/allowlist of path segments
- Server endpoints trusting "same-origin, cookie-authenticated" requests as intentional

---

## Real Bug Bounty Scenarios
- **CSPT2CSRF**: a crafted link makes the victim's SPA issue a privileged POST/DELETE in their session.
- **DOM XSS via CSPT**: traversed GET returns attacker-controlled JSON that the SPA renders into the DOM.
- **Sensitive data read**: front end fetches and displays a traversed admin/me endpoint.
- **Privilege action**: redirecting an action's target endpoint to a higher-privileged one.

---

## Chaining Opportunities
- **CSPT + CSRF (CSPT2CSRF)**: the headline escalation — state change without a classic CSRF token.
- **CSPT + DOM XSS**: attacker-controlled response rendered unsafely.
- **CSPT + IDOR**: traversal reaches another user's object endpoint.
- **CSPT + info disclosure**: read sensitive endpoints with the victim's session.

---

## Reporting Notes
- **Impact**: show the unintended endpoint hit with the victim's session and the concrete read/action (CSPT2CSRF is the strong case).
- **Evidence**: the request the browser sent after traversal + the privileged response/action, plus a victim-triggerable PoC link.
- **Severity**: P2–P1 for CSPT2CSRF or DOM XSS; lower for read-only with limited data.
- **Remediation**: validate/allowlist path segments client-side, encode inputs, and have the server authorize every action independently of request origin.

---

## References
- [Doyensec — CSPT (Client-Side Path Traversal)](https://blog.doyensec.com/2023/11/23/cspt.html)
- [PortSwigger Top 10 2024 — CSPT2CSRF](https://portswigger.net/research/top-10-web-hacking-techniques-of-2024)
- [Intigriti — new web attack vectors (CSPT)](https://www.intigriti.com/researchers/blog/hacking-tools/top-4-new-attack-vectors-in-web-application-targets)
- [PayloadsAllTheThings — Directory Traversal](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Directory%20Traversal)
