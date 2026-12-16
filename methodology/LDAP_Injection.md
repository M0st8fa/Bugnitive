# LDAP Injection

## Overview
LDAP injection occurs when user input is placed into an LDAP query (directory lookup, authentication, or authorization filter) without sanitization, letting an attacker alter the filter logic to bypass authentication, escalate privileges, or extract directory data.

---

## Why It Happens
- LDAP filters built by string concatenation with user input
- Enterprise apps use LDAP/Active Directory for SSO, authentication, and authorization
- Infrastructure tools (SiteMinder, load balancers) pass LDAP decision flags through the app layer
- Special LDAP metacharacters (`*`, `(`, `)`, `&`, `|`, `\`) not escaped

---

## Testing Mindset
- LDAP injection is niche but high-impact — it shows up in corporate/enterprise logins, SSO portals, and "search the directory" features
- The wildcard `*` is the fastest signal: it matches everything
- Parameters tied to usernames, emails, group membership, or `cn`/`dn`/`ou` are prime targets
- Blind by nature — compare authentication success/failure and result counts, not error messages

---

## Where To Test
- Login forms backed by LDAP/Active Directory
- SSO / enterprise portals
- "Search user / search directory" features
- Address-book / people-finder lookups
- Group membership checks
- Admin user-management consoles
- Any parameter carrying `cn`, `dn`, `ou`, `uid`, `mail`, or a username/email

---

## Testing Methodology

### Step 1 — Identify LDAP-Backed Parameters
- Look for username/email/group parameters in enterprise login and directory search
- Response wording like "directory", "LDAP", "AD", "distinguished name" is a hint
- Parameters named or valued with `cn=`, `dn=`, `ou=`, `uid=`

### Step 2 — Probe with LDAP Metacharacters
Inject one at a time and watch for behavior changes or errors:
```
*
(
)
|
&
\
*)(&
*))%00
```
A broken/err response or an all-results response indicates the input reaches an LDAP filter.

### Step 3 — Authentication Bypass
Classic filter is `(&(uid=USER)(password=PASS))`. Inject to neutralize the password check:
```
Username: *)(uid=*))(|(uid=*
Username: admin)(&)
Username: admin)(!(&(1=0
Username: *)(|(objectclass=*
Password: anything
```
- `*` as username → matches the first/any directory entry
- `admin)(&)` → injects an always-true `(&)` filter

### Step 4 — Wildcard Data Extraction (Blind)
Treat `*` like a blind-boolean oracle to enumerate values character by character:
```
mail=a*     → does a result come back?
mail=ad*    → narrow down
mail=admin* → confirm
```
Enumerate usernames, emails, and attribute values by prefix matching.

### Step 5 — Attribute / Privilege Filter Abuse
- If authorization uses an LDAP group filter, inject to widen it:
```
(|(group=admins)(group=*))
```
- Add `(|...)` OR clauses to include groups you shouldn't match
- Flip membership logic to escalate access rights

### Step 6 — Confirm Impact
- Authentication bypass: logged in without valid credentials
- Data exposure: directory entries returned that you shouldn't see
- Privilege escalation: access granted via a widened group filter

---

## Practical Test Cases

- Login username `*` with any password → logs in?
- Username `*)(uid=*))(|(uid=*` → auth bypass?
- Username `admin)(&)` → always-true filter?
- Search `mail=a*`, `mail=b*` ... → enumerate addresses?
- Inject `)` alone → LDAP error / filter break?
- Group param `(|(group=*))` → widened access?
- `%00` null injection after a valid value to truncate the filter

---

## Burp Suite Testing

- **Repeater**: inject metacharacters, compare auth success/failure and result counts
- **Intruder**: wildcard-enumerate attribute values (cluster-bomb over prefixes)
- **Comparer**: diff responses between a true (`*`) and false (specific-miss) condition
- **Logger**: catch LDAP error strings in responses

---

## Automation Ideas

- Custom Python to prefix-enumerate attributes via wildcard oracle
- Payload list: `SecLists/Fuzzing/LDAP.Fuzzing.txt`
- Nuclei: LDAP injection templates where available
- `ffuf` to fuzz the parameter with an LDAP metacharacter wordlist

---

## Common Developer Mistakes

- Building filters by concatenation: `"(uid=" + user + ")"`
- Not escaping `*`, `(`, `)`, `\`, `NUL` per RFC 4515
- Using the raw username in both the bind DN and the search filter
- Trusting group-membership filter strings assembled from request data

---

## Real Bug Bounty Scenarios

- **Auth bypass on enterprise login**: `*)(uid=*))(|(uid=*` as the username neutralizes the password clause → logs in as the first directory user
- **Directory enumeration**: a people-search box passes input straight into an LDAP filter; wildcard prefixing extracts the full employee email list
- **Privilege escalation**: an authorization check `(&(uid=USER)(group=X))` is widened with an injected `(|(group=*))`, granting admin-group access

---

## Chaining Opportunities

- **LDAP Injection → Authentication Bypass → full app access**
- **LDAP Injection + Information Disclosure** (directory/employee enumeration)
- **LDAP Injection → Privilege Escalation** via group-filter abuse
- **LDAP enumeration + Password Spray** (harvest valid usernames, then spray)

---

## Reporting Notes
- **Impact**: authentication bypass, directory data exposure, privilege escalation
- **Evidence**: show login succeeding with an injected username; show enumerated directory entries; include the before/after of the filter behavior
- **Severity**: P1 for authentication bypass or privilege escalation; P2 for directory enumeration

---

## References
- [OWASP LDAP Injection](https://owasp.org/www-community/attacks/LDAP_Injection)
- [PayloadsAllTheThings — LDAP Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/LDAP%20Injection)
