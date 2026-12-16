---
name: bb-protopollution
description: Hunt prototype pollution (client and server-side) — injecting __proto__/constructor.prototype via query/JSON/form merge sinks, then finding a gadget to escalate to DOM XSS, Node RCE, auth bypass, or DoS. Covers no-key server detectors (Express json-spaces), DOM Invader, and gadget catalogs. Use whenever the user mentions prototype pollution, __proto__, constructor.prototype, Object.prototype, polluted property, deep-merge/lodash merge, or client-side PP to DOM XSS.
---

# Prototype Pollution Hunter

Two-part bug: a **source** (you can set `Object.prototype.x`) + a **gadget** (app code reads `x` and does something dangerous). Prove both. Non-destructive first: pollute a harmless marker and read it back before chasing impact.

## Client-side source
- Query/fragment/JSON into a merge/clone:
```
?__proto__[polluted]=yes
?constructor[prototype][polluted]=yes
#__proto__[polluted]=yes
```
- Verify in console: `Object.prototype.polluted`. Use Burp **DOM Invader → Prototype pollution** to auto-find sources and gadgets.

## Server-side source (no-key detectors)
```json
{"__proto__":{"json spaces":10}}     // Express pretty-prints subsequent JSON responses
{"__proto__":{"status":510}}         // status/behaviour oracle on the next response
```
- After polluting, hit an UNRELATED endpoint and confirm the marker property is present → proves global `Object.prototype` modification.

## Gadgets (escalation)
- **Client → DOM XSS**: pollute a property a script-loader/sanitizer reads — e.g. `Object.prototype.src`, `.template`, `.innerHTML`, `.sanitize` → attacker script/HTML.
- **Server → RCE (Node)**: `child_process` options (`shell`, `NODE_OPTIONS`, `env`), template compile options. EJS classic: `{"__proto__":{"outputFunctionName":"x;process.mainModule.require('child_process').execSync('id');x"}}`.
- **Auth bypass**: pollute a default `isAdmin`/`role` the app reads when the field is absent.
- **DoS**: pollute a property used in a hot path / serialization.

## Filter / WAF bypass
- If `__proto__` is filtered: `constructor[prototype][x]` / `{"constructor":{"prototype":{"x":1}}}`.
- Encoding (`%5f%5fproto%5f%5f`), double-encode, key-splitting `__pro__proto__to__`, duplicate JSON keys (last wins).
- Bracket vs dot notation; content-type swap (JSON↔form↔multipart) to reach a different parser; unicode/fullwidth lookalikes.

## Workflow
1. Find merge/clone sinks (settings import, profile update, JSON APIs; grep JS for `merge`/`extend`/`deepmerge`/`set(`).
2. Set a marker via `__proto__`/`constructor` route; confirm global pollution.
3. Hunt a gadget matching the environment (client script-loader / Node exec / default flag).
4. PoC the full chain → concrete effect.

## Tooling
- DOM Invader (client), `ppmap`/`pphack`, Server-Side PP BApp, `nuclei` for library-version CVEs (lodash/jQuery).

## Verdict + evidence
- Deliverable: source → gadget → effect (XSS popup / command output / privilege flip), with console read-back of the marker on an unrelated object.
- Severity: P1 for server RCE / client ATO-grade XSS; P2–P3 with a weaker gadget; source-without-gadget is often informational.
- Remediation: `Object.freeze(Object.prototype)`, guard `__proto__`/`constructor`/`prototype` keys, use `Map`/null-proto objects, patch the merge library.
