# Subdomain Takeover

## Overview
Subdomain takeover occurs when a DNS record (CNAME or A) points to a third-party service that has been deprovisioned or never claimed, allowing an attacker to register that service and host content on the target's subdomain.

---

## Why It Happens
- Subdomain CNAME points to a third-party (GitHub Pages, Heroku, S3, Fastly, etc.) that was deleted
- DNS record left behind after the service was decommissioned
- Third-party services allow claiming unclaimed namespaces
- A record pointing to an IP that was released and is now available

---

## Testing Mindset
- High-value because you control content on a trusted subdomain (e.g., `careers.target.com`)
- Cookie scope: depending on cookie configuration, you may access cookies set for `.target.com`
- Impact: phishing (trusted subdomain), XSS (same-site cookie access), credential harvesting
- CNAME chains — follow every hop

---

## Where To Test
- All discovered subdomains (this pairs with Recon)
- Focus: CNAME records pointing to third-party services
- Common vulnerable services: GitHub Pages, Heroku, AWS S3, Azure, Shopify, Fastly, Pantheon, WP Engine, Zendesk, Surge.sh, Readme.io

---

## Testing Methodology

### Step 1 — Find Dangling CNAMEs
```bash
# For each subdomain, check DNS
dig CNAME sub.target.com

# Signs of vulnerability:
# - CNAME points to *.github.io, *.heroku.com, *.s3.amazonaws.com, etc.
# - The destination returns a "404 Not Found", "No Such Bucket", "There's nothing here" page
# - NXDOMAIN on the CNAME destination
```

### Step 2 — Identify the Service
Common services and their takeover indicators:
| Service | CNAME pattern | Error indicator |
|---------|--------------|-----------------|
| GitHub Pages | `*.github.io` | "There isn't a GitHub Pages site here" |
| Heroku | `*.herokudns.com` | "No such app" |
| AWS S3 | `*.s3.amazonaws.com` | "NoSuchBucket" |
| Azure | `*.azurewebsites.net` | "404 Web Site not found" |
| Fastly | `*.fastly.net` | "Fastly error: unknown domain" |
| Shopify | `*.myshopify.com` | "Sorry, this shop is currently unavailable" |
| Zendesk | `*.zendesk.com` | "Help Center Closed" |
| Surge.sh | `*.surge.sh` | "project not found" |
| Pantheon | `*.pantheonsite.io` | "404 error unknown site" |
| Ghost | `*.ghost.io` | "404 — Page not found" |

### Step 3 — Confirm Vulnerability
```bash
# Check if the third-party service endpoint returns an error
curl -s https://sub.target.com | grep -i "not found\|no such\|doesn't exist\|unclaimed"

# Check NXDOMAIN on the CNAME target
dig target-of-cname.github.io
# NXDOMAIN = definitely claimable
```

### Step 4 — Claim the Service
**GitHub Pages:**
1. Create a GitHub repository named `{username}.github.io` or use `CNAME` file
2. Add the subdomain to the GitHub Pages settings
3. Push content to the `gh-pages` or `main` branch

**AWS S3:**
1. Create a bucket with the *exact* bucket name matching the CNAME target
2. Enable static website hosting
3. Upload content

**Heroku:**
1. Create a Heroku app with the matching subdomain name
2. Add custom domain

**Other services:** follow service-specific documentation to claim the name.

### Step 5 — Demonstrate Impact (Without Abusing)
Appropriate PoC content:
```html
<html>
<body>
  <h1>Subdomain Takeover PoC</h1>
  <p>This page is hosted by a security researcher to demonstrate 
     subdomain takeover on: SUB.TARGET.COM</p>
  <p>Reference: [your contact info or program handle]</p>
</body>
</html>
```

**Do NOT:**
- Host phishing pages
- Attempt to steal cookies
- Host malicious content
- Attempt to read other users' cookies

---

## Filter / WAF / Validation Bypass

Takeover detection and claiming can be frustrated by provider checks; these are the common work-arounds (for confirming impact on in-scope assets only).

- **Fingerprint evasion**: a custom 404 or a CDN in front can hide the "unclaimed" page — query the CNAME target directly, check `NXDOMAIN`, and compare provider-specific error bodies rather than the fronted response.
- **Provider domain-verification**: some services require a verification `TXT`/`CNAME`; a *dangling* record that already points at the service often skips re-verification — test claimability without abusing it.
- **Second-level & wildcard records**: `*.target.com` CNAMEs, MX, and NS records are takeover vectors beyond plain A/CNAME.
- **Case / trailing-dot DNS quirks**: resolvers may treat `sub.target.com.` differently — confirm the live record, not a cached one.
- **Scope discipline**: only claim/PoC on assets explicitly in scope, prove control with a benign marker file, and never serve content to real users.

---

## Practical Test Cases

- `dig CNAME sub.target.com` — CNAME to third-party?
- `curl https://sub.target.com` — "No such app" / "NoSuchBucket" / "404"?
- `dig A sub.target.com` — A record pointing to released IP?
- Check each subdomain discovered in recon against the takeover indicator list
- Check wildcard DNS: does `*.target.com` resolve? What does it point to?

---

## Automation Ideas

```bash
# nuclei — best for subdomain takeover detection
nuclei -l subdomains.txt -t takeovers/

# subjack
subjack -w subdomains.txt -t 100 -timeout 30 -ssl -c fingerprints.json

# subzy
subzy run --targets subdomains.txt

# tko-subs
tko-subs -domains subdomains.txt -data providers-data.csv
```

---

## Common Developer Mistakes

- Removing a service (Heroku app, GitHub Pages, S3 bucket) without removing the DNS record
- DNS cleanup not part of the service decommission checklist
- Using `CNAME` records for ephemeral resources (staging/feature branches)
- Wildcard DNS pointing to a service that allows claiming subdomains

---

## Real Bug Bounty Scenarios

- **GitHub Pages**: `docs.target.com` CNAME → `target.github.io` → no pages repo exists → register `target.github.io` → control content on `docs.target.com`
- **S3 bucket**: `assets.target.com` CNAME → `assets-target.s3.amazonaws.com` → bucket deleted → create bucket with same name → serve arbitrary content on `assets.target.com`
- **Heroku**: `staging.target.com` → `target-staging.herokudns.com` → app deleted → register Heroku app → control `staging.target.com`

---

## Chaining Opportunities

- **Subdomain Takeover + Phishing**: trusted subdomain = highly convincing phishing page
- **Subdomain Takeover + Cookie Theft**: if cookies are set for `.target.com`, a takeover on `sub.target.com` may allow reading them (depends on HttpOnly and SameSite)
- **Subdomain Takeover + CORS**: if API trusts `*.target.com`, a taken-over subdomain can make credentialed requests to the API
- **Subdomain Takeover + CSP Bypass**: if the CSP includes `*.target.com`, hosting malicious JS on a taken-over subdomain bypasses the CSP

---

## Reporting Notes

- **Impact**: content hosting on trusted subdomain, potential cookie access, CSP bypass
- **Evidence**: screenshot showing your PoC page served on `sub.target.com`; DNS records showing dangling CNAME
- **Include**: the exact subdomain, the CNAME target, the service, and your PoC URL
- **Severity**: P2 for full takeover of significant subdomain; P3 for non-significant subdomain; escalate if cookies are in scope
