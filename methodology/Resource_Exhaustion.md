# CWE-400: Uncontrolled Resource Consumption

## Overview
Resource exhaustion vulnerabilities allow attackers to consume excessive server resources — CPU, memory, disk, network, or external service quotas — without triggering rate limits, causing service degradation or denial of service.

---

## Why It Happens
- No cost-aware rate limiting on expensive operations
- Expensive operations (PDF gen, image processing, search) treated the same as cheap ones
- Recursive or deeply nested data structures not bounded
- Bulk operations without per-request limits
- Missing pagination limits allow fetching unbounded datasets
- Async job queues can be flooded

---

## Testing Mindset
- Ask: "What is the server-side cost of this operation?"
- High-cost operations: image processing, PDF generation, search with complex filters, report generation, data export, recursive queries, compression
- Your goal is to *confirm* the vulnerability, not actually DoS the target
- Always test at low scale first — 5 requests, not 500
- Check for documentation on rate limits before testing

---

## Safe Testing Rules
- Never send more than 5-10 requests to confirm a potential DoS vulnerability
- Use small payloads to demonstrate the *class* of vulnerability, not to cause actual harm
- Test during off-peak hours if possible
- Stop immediately if you see server degradation
- Report based on evidence of the vulnerability class, not a successful attack

---

## Where To Test
- Search endpoints with complex filter options
- Report and data export endpoints
- PDF / invoice / document generation
- Image resizing / thumbnail generation
- Import endpoints (CSV, XML, JSON)
- Batch API operations
- GraphQL with no depth/complexity limit
- Regex-based input validation
- ZIP/archive handling
- Email sending
- Webhook delivery queues

---

## Testing Methodology

### Step 1 — Identify Expensive Operations
Look for endpoints that:
- Generate files (PDFs, exports, reports)
- Process images or media
- Search across large datasets
- Parse complex user input (XML, JSON, CSV)
- Send external requests (email, SMS, webhooks)
- Run background jobs

### Step 2 — Test Search/Filter Complexity
```json
// Wildcard-heavy search (expensive on full-text search engines)
{"query": "*"}
{"query": "a* OR b* OR c* OR d*"}
{"filter": {"name": {"$regex": ".*"}}}

// Very wide date ranges
{"dateFrom": "1900-01-01", "dateTo": "2099-12-31"}

// Many simultaneous filters
{"filters": {"field1": "a", "field2": "b", ..., "field50": "z"}}
```
Measure response time. If significantly longer than a simple query → confirmed.

### Step 3 — Test Deeply Nested Payloads
```json
// Deeply nested JSON (parser exhaustion)
{"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": "value"}}}}}}}}}}

// Large array
{"items": [1, 2, 3, ... 100000]}

// Nested XML (XXE or parser bomb)
<?xml version="1.0"?>
<!DOCTYPE bomb [<!ENTITY a "aaaaaaaaaaaaaaaaaa...">]>
<root>&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;</root>
```

### Step 4 — Test ZIP/Compression Bomb
For file upload endpoints accepting ZIP or compressed files:
- Create a small ZIP containing a file that expands to gigabytes
- Upload and check if the server extracts without size validation

```bash
# Create a modest test file (not a real bomb — just enough to prove extraction)
python3 -c "print('A' * 1000000)" > test.txt
zip test.zip test.txt
# Report based on missing extraction limits, not actual explosion
```

### Step 5 — Test Report/Export Generation
- Trigger report generation with maximum date range
- Trigger multiple report generations simultaneously (3-5 requests)
- Request export of entire dataset (all users, all orders, all records)
- Check: is there any queue limit? Max concurrent jobs per user?

```bash
# Confirm: 3 parallel export requests
for i in 1 2 3; do
  curl -s -X POST https://target.com/api/reports/generate \
    -H "Cookie: session=YOUR" \
    -d '{"dateFrom":"2000-01-01","dateTo":"2099-01-01"}' &
done
```

### Step 6 — Test Image Processing
For image upload features:
- Upload a very large image (50MB+ if allowed)
- Upload an image with extreme dimensions (e.g., 50000×50000 pixel 1-bit PNG — tiny file, huge to decode)
- Upload the same large image multiple times rapidly

```python
# Create a deceptively large-to-decode PNG
from PIL import Image
img = Image.new('RGB', (50000, 50000))
img.save('large_decode.png')
```

### Step 7 — Test GraphQL Complexity
```graphql
# Deeply nested query (10+ levels)
query {
  user {
    friends {
      friends {
        friends {
          friends {
            friends {
              friends { id email name }
            }
          }
        }
      }
    }
  }
}

# Large aliased batch
{
  a1: user(id: "1") { email }
  a2: user(id: "2") { email }
  ... (repeat 500 times)
}
```

### Step 8 — Test Pagination Abuse
```
GET /api/users?limit=999999999
GET /api/orders?page_size=100000
GET /api/search?per_page=99999
```
Does the API enforce a maximum page size server-side?

### Step 9 — Test Regex-Based Validation (ReDoS)
If you can find server-side regex validation, test catastrophic backtracking:
```
# Classic ReDoS pattern input (if the regex is something like ^(a+)+$)
Input: "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"
```
If validation takes exponentially longer with increasing input length → ReDoS.

---

## Practical Test Cases (Safe)

- `{"query": "*"}` on search — response time vs normal query?
- Date range: `"from": "2000-01-01"` on report — longer response time?
- `?limit=999999` on paginated endpoint — bounded or returns all records?
- Upload a 20MB image — processing timeout?
- 5 parallel report generation requests — queue backed up?
- GraphQL 10-level deep nested query — timeout or error?
- `{"items": [<1000 item IDs>]}` on bulk operation — processed?
- JSON with 100 levels of nesting — parser handles it?

---

## Burp Suite Testing

- **Repeater**: send modified queries, measure response time via Burp's timer
- **Intruder**: time-parallel requests to expensive endpoints
- **Logger**: track response times for expensive operations

---

## Automation Ideas

- Custom Python `asyncio` script for controlled parallel requests
- `hey` or `wrk` for HTTP benchmarking (use sparingly, only to confirm)
- Burp active scanner may flag some missing pagination limits

---

## Common Developer Mistakes

- No server-side maximum for pagination `limit` / `per_page` parameters
- Search queries executed without timeout
- Report generation without background job queue (runs synchronously, blocks thread)
- Image processing without dimension or size limits
- ZIP extraction without size or file count limits
- GraphQL without query depth or complexity analysis

---

## Real Bug Bounty Scenarios

- **Pagination**: `?per_page=999999` on user list endpoint — returns all 2M users in one request, server takes 45 seconds
- **Report range**: `dateFrom=1900-01-01` triggers full-table scan, response time 60+ seconds vs 0.3s for normal range
- **Image bomb**: upload 50000×50000 1-bit PNG (file size: 300KB but 2.5GB to decode) → image processor runs out of memory
- **GraphQL depth**: 15-level nested friends query → resolver runs 2^15 database queries → server OOM
- **Parallel exports**: 5 simultaneous CSV exports of full dataset → worker pool exhausted, legitimate requests queued

---

## Chaining Opportunities

- **Resource Exhaustion + DoS**: business disruption
- **Slow queries + Timing attacks**: infer data existence by query time differences
- **File extraction + Path traversal**: Zip Slip on extraction
- **ReDoS + Input validation bypass**: make validation timeout, bypass filter

---

## Reporting Notes

- **Impact**: service availability, resource cost increase, denial of service to other users
- **Evidence**: response time comparison (normal vs. expensive request); do NOT cause actual outages
- **Safe PoC**: show the request and response time that demonstrates the issue; note you tested with minimal volume
- **Severity**: P2 for confirmed DoS without auth; P3 for authenticated-only resource exhaustion; escalate if it can cause financial cost (SMS/email spam, compute cost)
