---
name: bb-smuggling
description: Hunt HTTP request smuggling / desync — classic CL.TE, TE.CL, TE.TE obfuscation, plus the 2025 "HTTP/1.1 Must Die" primitives (CL.0, 0.CL, Expect-based desync, header permutation of Content-Length/Host/Max-Forwards/Range/Expect, and HTTP/2→HTTP/1.1 downgrade reintroduction). Use whenever the user mentions request smuggling, desync, CL.TE/TE.CL, front-end/back-end parser discrepancy, connection poisoning, CDN/proxy desync, HTTP/2 downgrade, or capturing another user's request.
---

# HTTP Request Smuggling / Desync Hunter

Smuggling is a parser-discrepancy bug: two hops (front-end/CDN and back-end) disagree on where one request ends and the next begins. Confirm with a **differential** (timing or captured prefix), never a single odd response — retries and load balancing produce false positives.

## Safety first
- Smuggling can affect OTHER users' requests. Test on low-traffic endpoints, keep poison windows tiny, use unique canary paths, and never leave a poisoned socket live. Note this discipline in the report.

## Classic probes
- **CL.TE** — front-end uses `Content-Length`, back-end uses `Transfer-Encoding`.
- **TE.CL** — the inverse.
- **TE.TE** — both support TE, but one is tricked by obfuscation: leading space/tab (`Transfer-Encoding:·chunked`), `x-chunked`, duplicate TE headers, `\r`-only line endings, header casing.
- Confirm with HTTP Request Smuggler (Burp) "smuggle probe" + a timing differential.

## 2025 primitives ("HTTP/1.1 Must Die", Kettle)
- **CL.0** — back-end ignores the body entirely (static files, redirects, some error paths), so your body becomes the next request on the connection. High hit-rate on endpoints that don't read a body.
- **0.CL** — front-end treats the request as bodyless (length 0) while the back-end reads a `Content-Length` body; the inverse of CL.0.
- **Expect-based desync** — add `Expect: 100-continue`; it changes how one hop frames the body, producing a CL.0/0.CL split some servers miss.
- **Header permutation discovery** — systematically permute parsing-relevant headers (`Content-Length`, `Host`, `Transfer-Encoding`, `Max-Forwards`, `Range`, `Expect`) and classify each response: hidden / visible / ignored / blocked / discrepancy. A discrepancy between hops is the bug.
- **HTTP/2 downgrade** — servers/CDNs that advertise H2 but downgrade to HTTP/1.1 upstream re-expose smuggling (H2.CL / H2.TE). Confirmed at CDN scale (Akamai/Cloudflare/Netlify) in the 2025 research.

## Tooling
- **HTTP Request Smuggler v3.0** (Burp BApp) — automates CL.0/0.CL/Expect + permutation detection.
- **HTTP Hacker** extension — low-level HTTP manipulation and connection reuse.
- Turbo Intruder for single-connection / single-packet sequencing.

## Filter / WAF bypass
- TE obfuscation (space/tab/casing/dup/`x-chunked`), bare `\n` vs `\r\n`, header folding.
- Encoded/duplicate `Content-Length`; `Transfer-Encoding` smuggled via H2 pseudo-header/value CRLF on downgrade.
- CL.0 on endpoints the WAF considers "safe" (static/redirect) that still share a back-end connection.

## Workflow
1. Identify front-end (CDN/proxy) and whether HTTP/2 is advertised vs downgraded.
2. Run classic CL.TE/TE.CL/TE.TE probes with a timing differential.
3. Run 2025 probes: CL.0 and 0.CL on body-ignoring endpoints; add `Expect`; permute headers.
4. Confirm with a differential (timing OR a captured prefix), twice, on a quiet endpoint.
5. Escalate carefully: prefix a victim request to capture it, or poison a cache/redirect — minimal, non-destructive PoC.

## Verdict + evidence
- Deliverable: the exact two requests, the differential proof (timing numbers or captured benign prefix), and the hop topology.
- Severity: P1 for confirmed victim-request capture / auth bypass / cache poisoning at scale; P2 for a confirmed desync without a full exploit.
- Remediation to cite: normalize/ reject ambiguous framing; prefer end-to-end HTTP/2 upstream (per the 2025 research), not per-implementation patching.
