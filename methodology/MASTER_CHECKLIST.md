# Bugnitive — Master Web Application Pentest Checklist

A complete, phase-by-phase checklist for **web application** security testing and bug-bounty hunting. Each vulnerability category links to its detailed methodology file. Work top-to-bottom per target, or jump to a phase.

> **Authorized testing only.** Only test assets you are explicitly permitted to test (bug-bounty scope, signed engagement, or your own systems). Respect program rules, rate limits, and out-of-scope lists. Use provider **sandbox/test modes** for anything involving payments.

**Legend:** `[ ]` = to do · `[~]` = in progress · `[x]` = done/confirmed · `[-]` = N/A for this target

Cross-cutting reference: **[Secure Design Principles](Secure_Design_Principles.md)** — read before you start; it frames what "should" happen so deviations stand out.

---

## Phase 0 — Scope & Preparation

- [ ] Confirm the target is in scope and read the program/engagement rules
- [ ] Record allowed domains, excluded paths, and testing constraints (rate limits, no-DoS, PII handling)
- [ ] Set up proxy (Burp/ZAP), interception, and logging to an evidence folder
- [ ] Create at least **two** low-privilege accounts + (if possible) one higher-privilege account for access-control testing
- [ ] Establish an out-of-band callback host (Burp Collaborator / interactsh) for blind findings

---

## Phase 1 — Reconnaissance & Attack-Surface Mapping

Automate this phase with the bundled **[recon script](../recon/README.md)**.

- [ ] **[Subdomain Takeover](Subdomain_Takeover.md)** — enumerate subdomains, flag dangling CNAMEs / unclaimed services
  - [ ] Enumerate subdomains (passive + active) and resolve DNS
  - [ ] Check each CNAME target for `NXDOMAIN` / unclaimed-service fingerprints
  - [ ] Confirm claimability without abusing in-scope assets
- [ ] Map all hosts, ports, technologies, and virtual hosts
- [ ] Crawl + spider the app; capture every endpoint, parameter, and state-changing action
- [ ] Harvest endpoints and secrets from JavaScript bundles and source maps
- [ ] Catalog authentication surfaces, upload points, redirects, and admin areas for later phases

---

## Phase 2 — Configuration, Deployment & Infrastructure

- [ ] **[Host Header Injection](Host_Header_Injection.md)** — password-reset poisoning, cache, routing abuse
  - [ ] Test `Host`, `X-Forwarded-Host`, and duplicate Host headers
  - [ ] Check password-reset / absolute-URL generation for host reflection
- [ ] **[HTTP Request Smuggling](Request_Smuggling.md)** — front-end/back-end desync
  - [ ] Probe CL.TE / TE.CL / H2.CL / H2.TE with differential confirmation
- [ ] **[Web Cache Poisoning & Deception](Caching.md)** — unkeyed inputs, cache-key discrepancies
  - [ ] Identify cached responses and unkeyed headers (Param Miner)
  - [ ] Test cache-key normalization and static-extension deception
- [ ] **[Debug Information Exposure](Debug_Information.md)** — stack traces, actuators, source maps, `.git`
  - [ ] Probe framework debug/actuator endpoints and backup/VCS files
- [ ] **[CORS Misconfiguration](CORS.md)** — origin-reflection + credentials
  - [ ] Test origin reflection, `null` origin, and subdomain trust (only report credentialed reflection)

---

## Phase 3 — Authentication

- [ ] **[Authentication](Authentication.md)** — login, password policy, enumeration, reset flows
  - [ ] Test username enumeration (timing + message differences)
  - [ ] Test password reset token strength, reuse, and leakage
- [ ] **[Two-Factor / MFA Bypass](Two_FA_Bypass.md)** — OTP reuse, response tampering, backup-code abuse
  - [ ] Brute-force / reuse OTP; test "remember device" and flow skipping
- [ ] **[OAuth](OAuth.md)** — `redirect_uri`, `state`, token leakage, account linking
  - [ ] Test `redirect_uri` validation and `state`/CSRF on the callback
- [ ] **[JWT Attacks](JWT.md)** — `alg:none`, algorithm confusion, weak secrets, `kid`/`jku`
  - [ ] Decode and test signature-validation bypasses
- [ ] **[Account Takeover](Account_Takeover.md)** — end-to-end ATO chains
  - [ ] Combine reset/OAuth/IDOR/2FA findings into a full ATO proof
- [ ] **[Rate Limiting](Rate_Limit.md)** — brute-force protection on auth endpoints
  - [ ] Test login/OTP/reset endpoints for missing or bypassable limits

---

## Phase 4 — Session Management

- [ ] **[Session Management](Session_Management.md)** — token strength, cookie flags, invalidation
  - [ ] Verify `HttpOnly` / `Secure` / `SameSite` on every session-setting endpoint
  - [ ] Test invalidation on logout, password change, and email change
  - [ ] Test session fixation and concurrent-session handling
- [ ] **[CSRF](CSRF.md)** — token presence, validation, SameSite gaps
  - [ ] Remove/replace token; test method and content-type swaps

---

## Phase 5 — Authorization & Access Control

- [ ] **[Broken Access Control](Broken_Access_Control.md)** — horizontal + vertical, method/path tricks
  - [ ] Test unauthenticated, horizontal, and vertical access to every function
  - [ ] Test HTTP-method switching and path/URL manipulation
- [ ] **[IDOR](IDOR.md)** — object-reference swapping across all locations
  - [ ] Swap IDs (path, query, body, header); test encoding/HPP/array-wrapping
  - [ ] Test older API versions and bulk/export endpoints
- [ ] **[Mass Assignment](Mass_Assignment.md)** — privilege/field injection
  - [ ] Add `role`/`isAdmin`/nested fields to create & update requests

---

## Phase 6 — Input Validation & Injection

- [ ] **[SQL Injection](SQL_Injection.md)** — error/boolean/time/UNION/OOB
  - [ ] Probe every parameter; confirm with error, boolean, or time differentials
- [ ] **[NoSQL Injection](NoSQL_Injection.md)** — operator injection (`$ne`/`$regex`/`$where`)
  - [ ] Flip string params to operator objects; test auth bypass + blind extraction
- [ ] **[CRLF Injection](CRLF_Injection.md)** — header injection / response splitting
  - [ ] Inject `%0d%0a` into header-reflecting params; test cookie/XSS/cache impact
- [ ] **[Prototype Pollution](Prototype_Pollution.md)** — `__proto__`/`constructor` → gadget
  - [ ] Pollute a marker (client + server); find a gadget → DOM XSS / RCE / bypass
- [ ] **[Command Injection](Command_Injection.md)** — OS command execution
  - [ ] Test shell metacharacters and OOB confirmation on exec-like features
- [ ] **[SSTI](SSTI.md)** — template-engine injection → RCE
  - [ ] Inject polyglot probes; identify engine; attempt sandboxed escape
- [ ] **[XXE](XXE.md)** — XML external entities, file read, SSRF
  - [ ] Test XML/SVG/DOCX parsers for entity expansion and OOB
- [ ] **[LDAP Injection](LDAP_Injection.md)** — directory-query injection
  - [ ] Test auth filters and search fields with LDAP metacharacters
- [ ] **[Path Traversal](Path_Traversal.md)** — directory traversal / file read
  - [ ] Test file/download/template params with traversal + encoding tricks
- [ ] **[File Upload](File_Upload.md)** — unrestricted upload → XSS/RCE
  - [ ] Test extension/content-type/magic-byte bypasses and upload-path access

---

## Phase 7 — Server-Side Request & Resource Abuse

- [ ] **[SSRF](SSRF.md)** — internal access, cloud metadata, blind SSRF
  - [ ] Test URL/webhook/import fields; attempt cloud-metadata and OOB
- [ ] **[Resource Exhaustion](Resource_Exhaustion.md)** — algorithmic / memory amplification (non-volumetric)
  - [ ] Test expensive operations, large payloads, and amplification vectors in scope

---

## Phase 8 — Business Logic & Workflow

- [ ] **[Business Logic](Business_Logic.md)** — workflow and state-machine abuse
  - [ ] Map multi-step flows; skip/replay/reorder steps
- [ ] **[Payment Logic](Payment_Logic.md)** — price/quantity/currency manipulation *(test mode only)*
  - [ ] Test negative/zero/rounding/currency tampering against server totals
- [ ] **[Coupon Logic](Coupon_Logic.md)** — stacking, replay, race
  - [ ] Test coupon reuse, stacking, and parallel application
- [ ] **[Race Conditions](Race_Conditions.md)** — limit-overrun via timing windows
  - [ ] Single-packet / last-byte-sync parallel requests on limited actions
- [ ] **[Review / Comment Abuse](Review_Comment_Abuse.md)** — integrity of user-generated content
  - [ ] Test review eligibility, ownership, and rating manipulation

---

## Phase 9 — Client-Side

- [ ] **[XSS](XSS.md)** — reflected, stored, DOM, blind
  - [ ] Test every input/context; use DOM Invader and blind-XSS callbacks
- [ ] **[DOM Clobbering](DOM_Clobbering.md)** — `id`/`name` shadowing of JS globals
  - [ ] When `<script>` is filtered, clobber a config/flag into a sink (script-less XSS)
- [ ] **[Client-Side Path Traversal](Client_Side_Path_Traversal.md)** — CSPT / CSPT2CSRF
  - [ ] Inject `../` into front-end-built request paths; chain GET→POST for CSRF
- [ ] **[Clickjacking](Clickjacking.md)** — UI redress on sensitive actions
  - [ ] Check `frame-ancestors`/XFO per sensitive page; PoC a framed state change
- [ ] **[Open Redirect](Open_Redirect.md)** — redirect-param abuse (chains with OAuth/SSRF)
  - [ ] Test redirect/return/next params with bypass encodings

---

## Phase 10 — API & Modern Web

- [ ] **[API Testing](API_Testing.md)** — REST method/verb/version flaws
  - [ ] Test undocumented endpoints, verbs, versions, and object-level auth
- [ ] **[GraphQL](GraphQL.md)** — introspection, batching, nested auth
  - [ ] Test introspection, alias/batching abuse, and field-level authorization
- [ ] **[WebSocket Security](WebSocket.md)** — CSWSH, per-message authz, injection
  - [ ] Test handshake origin/CSRF (CSWSH), cross-user messages, and message injection
- [ ] **[Web LLM Attacks](Web_LLM_Attacks.md)** — prompt injection, tool abuse, data exfil
  - [ ] Test prompt injection, indirect injection, and excessive agency/tool access

---

## Phase 11 — Information Disclosure

- [ ] **[Information Disclosure](Information_Disclosure.md)** — sensitive files, headers, over-fetch
  - [ ] Check error verbosity, sensitive paths, JS secrets, and API over-fetch

---

## Phase 12 — Reporting

- [ ] Reproduce each finding from a clean session with minimal steps
- [ ] Capture evidence (requests/responses, screenshots, PoC) — avoid destructive payloads
- [ ] Assess real impact and build chains where findings combine (see each file's *Chaining Opportunities*)
- [ ] Rate severity (CVSS / program VRT) and write clear remediation guidance
- [ ] Submit within program rules; retest after fixes

---

*Part of [Bugnitive](../README.md). Detailed methodology lives in this folder; automation in [`recon/`](../recon/README.md); Claude/AI skills in [`skills/`](../skills/README.md).*
