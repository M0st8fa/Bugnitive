# Bugnitive

> Think like an attacker. Hunt like a machine.

**Bugnitive** is a unified **web application** bug-bounty toolkit that brings three things together in one place: a complete, bypass-aware testing **methodology**, a one-command **recon automation** framework, and a library of **Claude / AI skills** for evidence-driven hunting. It is built for authorized security testing — bug-bounty programs, signed engagements, labs, and your own systems.

👉 **Landing page:** https://m0st8fa.github.io/Bugnitive/

[![X / Twitter](https://img.shields.io/badge/X-@m0stafax065-111111?logo=x&logoColor=white)](https://x.com/m0stafax065)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Mostafa%20Waleed-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/mostafa-waleed99/)

---

## Components

### 📘 `methodology/` — Testing playbooks
45 vulnerability playbooks (XSS, SQLi, NoSQLi, SSRF, IDOR, Access Control, OAuth, JWT, GraphQL, Business/Payment Logic, Request Smuggling, Cache Poisoning, Prototype Pollution, CRLF, Clickjacking, WebSocket, DOM Clobbering, Client-Side Path Traversal, Web LLM attacks, and more), each with a dedicated **filter / WAF / validation bypass** section, practical test cases, Burp workflow, automation ideas, real scenarios, chaining opportunities, and reporting notes. Start with **[`methodology/MASTER_CHECKLIST.md`](methodology/MASTER_CHECKLIST.md)** — a phase-by-phase checklist that links to every playbook.

### 🛰️ `recon/` — Recon automation
`recon.sh` + `setup.sh` automate subdomain enumeration, live-host probing, endpoint/JS mining, and attack-surface mapping, sorting results into categories ready to feed into the methodology. See [`recon/README.md`](recon/README.md).

### 🤖 `skills/` — Claude / AI skills
A modular, self-improving library of **Claude Code skills** for recon, vulnerability hunting, chaining, and reporting — every active-testing skill gates on authorization and scope and uses non-destructive proof only. See [`skills/README.md`](skills/README.md).

---

## How to use it during an engagement

1. **Confirm scope.** Read the program rules. Only test assets you are explicitly authorized to test.
2. **Recon.** Run `recon/recon.sh` against the in-scope root(s) to build your attack surface (subdomains, live hosts, endpoints, JS secrets).
3. **Plan from the checklist.** Open [`methodology/MASTER_CHECKLIST.md`](methodology/MASTER_CHECKLIST.md) and walk the phases (Recon → Config/Infra → Auth → Session → Access Control → Injection → Server-Side → Business Logic → Client-Side → API → Disclosure → Reporting).
4. **Test each category.** For every relevant category, open its playbook for test cases *and* bypass techniques when a WAF or filter blocks the obvious payloads.
5. **Hunt with skills (optional).** Use the `skills/` library with Claude Code to run evidence-driven, scope-gated playbooks and generate reports.
6. **Report.** Reproduce cleanly, capture non-destructive PoC, assess impact (including chains), rate severity, and submit per program rules.

> **Scope note:** Bugnitive is **web-application only** — it contains no mobile (Android/iOS) methodology or checklists.

---

## Releases

Downloadable bundles are published as GitHub Releases (see the [landing page](https://m0st8fa.github.io/Bugnitive/) buttons):

| Bundle | Tag | Asset |
| --- | --- | --- |
| Methodology | `methodology-v1.0` | `methodology.zip` |
| Recon Script | `recon-v1.0` | `recon.zip` |
| Claude / AI Skills | `skills-v1.0` | `skills.zip` |

---

## ⚠️ Disclaimer — authorized testing only

This toolkit is intended for **authorized security testing only**. Only use it against targets you have explicit permission to test — either through a bug-bounty program scope or a signed authorization agreement. Unauthorized scanning and testing is illegal in most jurisdictions. The authors are not responsible for misuse.

Always read and respect the program's scope, exclusions, rate limits, and testing rules before running any automated tooling. Every active-testing skill and playbook assumes authorization and uses **non-destructive proof** only.

---

## License

[MIT](LICENSE).
