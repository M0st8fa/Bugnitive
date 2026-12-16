# Prototype Pollution

## Overview
Prototype pollution lets an attacker inject properties into `Object.prototype` (or another object's prototype), so the polluted property appears on **every** object in the application. On the client it escalates to DOM XSS; on the server (Node.js) it escalates to privilege bypass, DoS, or RCE via a "gadget".

---

## Why It Happens
- Recursive merge / clone / `extend` functions that copy attacker keys without blocklisting `__proto__`, `constructor`, `prototype`
- Parsing user input into object paths (`a[b][c]=1`, `obj.a.b=1`) — query strings, JSON, form bodies
- Vulnerable or outdated libraries (lodash `merge`, jQuery `$.extend(true,...)`, `set`/`defaultsDeep` helpers)
- Trusting `JSON.parse` output straight into a deep-merge
- A pollution sink exists but is only dangerous once a matching **gadget** (code that reads the polluted property) is found

---

## Testing Mindset
- Pollution is a two-part bug: a **source** (you can set `Object.prototype.x`) + a **gadget** (app reads `x` and does something dangerous). Prove both.
- Client-side gadgets commonly reach HTML sinks (`innerHTML`, script `src`, `srcdoc`) → DOM XSS.
- Server-side gadgets reach `child_process` options, template config, or request-handling logic → RCE / bypass / DoS.
- Non-destructive proof: pollute a harmless marker (`Object.prototype.polluted = 'yes'`) and read it back before chasing impact.

---

## Where To Test
- URL query string and hash: `?__proto__[test]=1`, `#__proto__[test]=1`
- JSON request bodies merged server-side: `{"__proto__":{"test":"x"}}`
- Form bodies / nested params: `a[__proto__][test]=1`
- Config/profile/settings endpoints that deep-merge user input
- Client JS that parses `location.search` / `location.hash` into objects
- WebSocket / postMessage payloads merged into state
- Any "import settings" / "bulk update" / JSON upload feature

---

## Testing Methodology

### Step 1 — Find a Client-Side Source
- Load the page, then in DevTools console check: `Object.prototype.polluted`
- Try query/hash injections and re-check:
```
?__proto__[polluted]=yes
?constructor[prototype][polluted]=yes
#__proto__[polluted]=yes
```
- Use **DOM Invader** (Burp's browser) → enable "Prototype pollution" to auto-find sources and gadgets.

### Step 2 — Find a Server-Side Source
- Send JSON with a polluted key and a detectable side effect:
```json
{"__proto__":{"json spaces":10}}
```
(Express pretty-prints JSON responses when `json spaces` is polluted — a classic no-key detector.)
- Status-code / timing oracle:
```json
{"__proto__":{"status":510}}
```
Then watch for the next response taking the polluted status/behaviour.

### Step 3 — Confirm Pollution Is Global
- After polluting, request an **unrelated** endpoint and confirm the marker property is present — this proves `Object.prototype` (not just one object) was modified.

### Step 4 — Hunt a Gadget (Client → DOM XSS)
- Common client gadgets: a library reads `config.src`, `options.template`, `*.innerHTML`, `*.sanitize`, script-loader `src`.
- Example (many script-loaders): pollute `Object.prototype.src` → an injected `<script src>` loads your JS.
```
?__proto__[src]=data:,alert(document.domain)//
```

### Step 5 — Hunt a Gadget (Server → RCE/DoS)
- Node gadgets: `child_process.spawn` options (`shell`, `NODE_OPTIONS`, `env`), template engines (`pug`/`handlebars` compile options), `require` cache, EJS `outputFunctionName`.
- EJS RCE classic:
```json
{"__proto__":{"outputFunctionName":"x;process.mainModule.require('child_process').execSync('id');x"}}
```
- DoS gadget: pollute a property used in a hot loop / response pipeline.

---

## Filter / WAF / Validation Bypass

Blocklists that strip `__proto__` are routinely bypassed by reaching the prototype a different way, or by hiding the key from the parser.

- **`constructor.prototype` route**: if `__proto__` is filtered, use `constructor[prototype][x]` / `{"constructor":{"prototype":{"x":1}}}`.
- **Encoding / casing**: URL-encode (`%5f%5fproto%5f%5f`), double-encode, or mixed forms the filter misses but the parser decodes.
- **Key-splitting / duplicate keys**: `__pro__proto__to__` against filters that strip one literal `__proto__`; duplicate JSON keys where the parser keeps the last.
- **Array/bracket notation**: `a[__proto__][x]` vs `a.__proto__.x` — filters often cover only one notation.
- **Fat-dot / unicode**: fullwidth or lookalike characters the filter doesn't normalize but the merge routine does.
- **Content-type swap**: switch JSON↔form↔multipart so the pollution reaches a different, unguarded parser.
- **Gadget-level evasion**: once a source works, apply the *sink's* own bypass (XSS encoding in a `src`/`innerHTML` gadget).

---

## Practical Test Cases
- `?__proto__[polluted]=yes` then console `Object.prototype.polluted`
- `?constructor[prototype][polluted]=yes` (filter bypass)
- JSON `{"__proto__":{"json spaces":10}}` → pretty-printed response (server source)
- `#__proto__[src]=data:,alert(1)//` on SPAs using a polluting script-loader
- EJS `outputFunctionName` gadget on a merge endpoint (RCE)
- Pollute then hit an unrelated endpoint to prove global scope

---

## Burp Suite Testing
- **DOM Invader** → Prototype pollution toggle: auto-detects sources and suggests gadgets.
- **Intruder**: fuzz param names with `__proto__[x]`, `constructor[prototype][x]` variants.
- **Server-Side Prototype Pollution scanner** (BApp) for the no-key JSON techniques.
- Repeater: send the JSON polluter, then a second unrelated request to confirm persistence.

---

## Automation Ideas
- `ppmap` / `pphack` — client-side prototype pollution scanners against URL lists.
- DOM Invader for source→gadget discovery.
- `nuclei` DAST / dedicated templates for known library CVEs (lodash/jQuery versions).
- Grep JS bundles for `merge`, `extend`, `deepmerge`, `set(`, `defaultsDeep`, and missing `__proto__` guards.

---

## Common Developer Mistakes
- Deep-merging user JSON with a vulnerable/old lodash or custom recursive merge
- Blocklisting only the literal `__proto__` string (misses `constructor.prototype`)
- Using `{}` object maps for user-controlled keys instead of `Map` / `Object.create(null)`
- Not freezing `Object.prototype` where feasible

---

## Real Bug Bounty Scenarios
- **Client PP → DOM XSS**: query-string pollution of `Object.prototype.src` makes a script-loader fetch attacker JS in the app origin.
- **Server PP → RCE**: settings-import endpoint deep-merges JSON; EJS `outputFunctionName` gadget yields command execution.
- **Server PP → auth bypass**: polluting a default `isAdmin`/`role` property that a later check reads when the request omits it.
- **PP → DoS**: polluting a property used in every response serialization crashes or hangs the worker.

---

## Chaining Opportunities
- **PP + DOM XSS**: the most common escalation (gadget → HTML/script sink).
- **PP + CSP bypass**: gadget that controls a nonce/trusted source.
- **PP + SSRF/RCE**: server gadget into `child_process`/`http` options.
- **PP + mass assignment**: default-property pollution flips privilege flags.

---

## Reporting Notes
- **Impact**: show the full chain — source → gadget → concrete effect (XSS popup, command output, privilege flip).
- **Evidence**: console read-back of the polluted marker on an unrelated object + the gadget firing.
- **Severity**: P1 for server RCE / client ATO-grade XSS; P2–P3 for pollution with a weaker gadget; note that source-without-gadget is often informational.
- **Remediation**: `Object.freeze(Object.prototype)`, guard keys (`__proto__`/`constructor`/`prototype`), use `Map`/null-proto objects, patch the merge library.

---

## References
- [PortSwigger — Prototype pollution](https://portswigger.net/web-security/prototype-pollution)
- [PortSwigger — Client-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/client-side)
- [MDN — JavaScript prototype pollution](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Prototype_pollution)
- [PayloadsAllTheThings — Prototype Pollution](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Prototype%20Pollution)
