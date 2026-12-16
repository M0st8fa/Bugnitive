---
name: bb-cspt
description: Hunt Client-Side Path Traversal (CSPT) and CSPT2CSRF — front-end JavaScript building API request paths from user input without sanitizing ../, letting an attacker redirect the app's own authenticated fetch to another endpoint. Escalates to CSPT2CSRF (forced privileged POST/DELETE), DOM XSS via attacker-controlled response, and sensitive data read. Use whenever the user mentions CSPT, client-side path traversal, CSPT2CSRF, front-end ../ in fetch paths, or SPA request-path manipulation.
---

# Client-Side Path Traversal (CSPT) Hunter

The traversal happens in the **browser**: front-end JS concatenates user input into a request path (`fetch('/api/users/'+id+'/profile')`), and `../` bends that authenticated request to a different endpoint. Low alone; strong when chained (CSPT2CSRF, DOM XSS).

## Map input → request path
- In DevTools Network, change a user-controlled value (id, slug, tab, filename, hash route) and see which request path it builds.
- Grep JS bundles for `fetch(`/`axios`/`XMLHttpRequest` with string concatenation of `location.*`/params/stored values.

## Inject traversal
```
/api/users/..%2f..%2fadmin/config
/app#/view/..%2f..%2fapi%2fme
```
- Confirm the BROWSER sends the request to the traversed endpoint with the session cookie.

## Escalate
- **GET CSPT (read / DOM XSS)**: redirect the fetch to a sensitive endpoint the SPA displays, or to one returning attacker-controlled JSON that gets rendered → DOM XSS.
- **CSPT2CSRF (state change)**: chain a GET whose response you control the path of + a POST/DELETE the front end performs based on it — e.g. the action target or anti-CSRF value is read from a traversable GET. A victim visiting your link triggers a privileged action in their session (2024 Top-10 technique).

## Filter / bypass
- Encoding: `%2e%2e%2f`, double `%252e%252e%252f`, `..%2f`, backslash `..\`, `....//`, `..;/`.
- **Fragment routing**: traverse via the hash (`#/..%2f`) so the SPA router (not the server) resolves it — dodges server WAFs entirely.
- Matrix params (`;`), trailing dots, extra slashes, unicode separators; chained decode where the framework decodes before the fetch.

## Workflow
1. Enumerate user-controlled path segments feeding client-built requests.
2. Inject `../`; confirm the traversed, cookie-authenticated request.
3. Find the escalation: sensitive GET read, renderable response (DOM XSS), or a GET→POST chain (CSPT2CSRF).
4. Build a victim-triggerable PoC link.

## Tooling
- Burp **DOM Invader** (source→fetch-path sink tracing); manual Repeater to confirm the traversed endpoint; grep JS for path concatenation.

## Verdict + evidence
- Deliverable: the request the browser issued after traversal + the privileged read/action, plus a PoC link that works in a victim's session.
- Severity: P1–P2 for CSPT2CSRF / DOM XSS; lower for limited read-only.
- Remediation: validate/allowlist path segments client-side, encode inputs, and authorize every action server-side independently of request origin.
