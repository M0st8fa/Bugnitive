# Race Conditions

## Overview
Race conditions occur when an application performs a sequence of operations that must be atomic, but a window exists between the check and the use of a resource, allowing concurrent requests to exploit the gap.

---

## Why It Happens
- Check-then-act patterns without locking (TOCTOU: time-of-check to time-of-use)
- Database operations that are not wrapped in transactions
- Counters incremented non-atomically
- Idempotency not enforced on state-changing operations
- Horizontal scaling makes per-server locks ineffective

---

## Testing Mindset
- Look for any "one-time" action: one coupon per user, one free trial, limited seat counts
- Any action that involves reading a value and then writing a modified version is suspect
- Rate limiting implemented *before* the resource check is exploitable
- Think: "What if 50 requests hit this simultaneously?"

---

## Where To Test
- Coupon / discount code redemption
- Free trial activation
- Referral code claiming
- Vote / like / reaction endpoints
- Limited inventory purchase (flash sales, limited seats)
- Account balance transfers
- Reward point redemption
- Password reset token consumption
- Email/phone verification token use
- Subscription seat limits (Jira agent seats, etc.)
- File deduplication logic
- Two-factor authentication token use

---

## Testing Methodology

### Step 1 — Identify the Target Operation
- Find an endpoint with a one-time constraint or limited resource
- Confirm the constraint works with a single sequential request

### Step 2 — Establish Baseline
- Execute the action once legitimately to understand normal flow
- Note what changes in the database/response (balance, count, flag)

### Step 3 — Send Parallel Requests (Last-Byte Sync Technique)
- In Burp: set up all requests in Repeater tabs with identical payloads
- Use **Send group in parallel** (Burp Suite 2023+) — hold all TCP streams open, send all final bytes simultaneously
- This minimizes network jitter and maximizes the race window

### Step 4 — Turbo Intruder for Precision Timing
```python
# Turbo Intruder script for race conditions
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                          concurrentConnections=50,
                          requestsPerConnection=1,
                          pipeline=False)
    for i in range(50):
        engine.queue(target.req)

def handleResponse(req, interesting):
    if req.status == 200:
        table.add(req)
```

### Step 5 — Analyze Results
- Any request that returns a "success" response beyond the expected one = race win
- Look for: double credit, double redemption, bypassed seat limit
- Check application state after the race (balance, usage count, record in DB)

### Step 6 — Multi-Endpoint Race
- Race conditions between two different endpoints that share state
- Example: delete account while simultaneously purchasing — does the purchase go through?
- Example: change email while simultaneously sending password reset

---

## Filter / WAF / Validation Bypass

The limit or lock you need to bypass is a timing window — defeat it by collapsing request arrival time, not by changing payloads.

- **Single-packet attack (HTTP/2)**: send all requests in one TCP packet (Turbo Intruder `engine=Engine.BURP2`, or Burp "Send group in parallel") to nullify network jitter.
- **Last-byte sync (HTTP/1.1)**: withhold the final byte of each request, then release together.
- **Multi-endpoint races**: pair a state-check and a state-change on different endpoints to widen the window.
- **Session/limit scoping gaps**: run parallel requests across multiple sessions, IPs, or tokens if the lock is keyed too narrowly.
- **Idempotency-key reuse**: replay the same key concurrently if the de-dupe check and the commit aren't atomic.
- **Warm-up & proxy pinning**: pre-open connections and disable connection reuse variance so all requests hit the same back-end worker.

---

## Practical Test Cases

- Apply coupon code 50 times simultaneously — more than one redemption?
- Claim free trial from two accounts with same email simultaneously
- Transfer all balance to account A and account B simultaneously
- Upvote the same post 50 times simultaneously — does vote count increase by more than 1?
- Register the same username from 50 parallel requests — which session ends up with it?
- Use a one-time password reset link from 5 parallel requests — does more than one succeed?
- Redeem a gift card from 10 simultaneous requests
- Book the last available seat from 20 simultaneous requests — is only one booking created?
- Jira/project management: add more agents than the license seat limit via parallel requests

---

## Burp Suite Testing

- **Repeater → Send group in parallel**: group identical requests, send simultaneously (requires HTTP/2 for best results)
- **Turbo Intruder**: `examples/race-single-packet-attack.py` — most precise tool for race conditions
- **Logger**: monitor all concurrent requests and their response times/codes
- Single-packet attack: HTTP/2 multiplexing sends multiple requests in one TCP packet — eliminates network jitter entirely

```
# HTTP/2 single-packet attack in Turbo Intruder
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                          concurrentConnections=1,
                          requestsPerConnection=50,
                          pipeline=True)
    for i in range(50):
        engine.queue(target.req)
```

---

## Automation Ideas

- Turbo Intruder (Burp extension) — primary tool
- `ffuf` with `-rate` flag for simple parallel testing
- Python `asyncio` + `aiohttp` for custom parallel request scripts
- `siege` or `ab` (Apache Bench) for bulk concurrent requests

---

## Common Developer Mistakes

- Using `SELECT ... WHERE used = false` then `UPDATE ... SET used = true` without a transaction + lock
- Rate limit check before decrement: "check if count > 0" then separately "count - 1"
- Application-level semaphores that don't work across multiple server instances
- Relying on timestamps for uniqueness (two requests same millisecond)

---

## Real Bug Bounty Scenarios

- **Coupon double redemption**: Turbo Intruder sending 50 parallel redemption requests — 3 succeed, $150 in credits for one $50 coupon
- **Jira agent seat limit bypass**: send 10 simultaneous "add agent" requests when 1 seat remains — all 10 succeed, creating 10 agents on a 1-seat license
- **Free trial double activation**: 20 parallel `/activate-trial` requests — two accounts created with trial status
- **Gift card race**: redeem the same gift card code from 5 IPs simultaneously — credited to multiple accounts

---

## Chaining Opportunities

- **Race Condition + Business Logic**: exploit a business rule that should be one-time
- **Race Condition + IDOR**: two users simultaneously claim the same resource
- **Race Condition + Payment**: charge once but fulfill twice

---

## Reporting Notes

- **Impact**: financial loss, resource exhaustion, constraint bypass
- **Evidence**: screenshots of multiple successful responses to identical requests; show resulting state (balance doubled, seat count exceeded)
- **Proof of Concept**: Turbo Intruder script + full request/response log
- **Severity**: P1 if financial; P2 if premium access bypass; P3 if minor

---

## References

- [PortSwigger Race Conditions Research](https://portswigger.net/research/smashing-the-state-machine)
- [Turbo Intruder](https://github.com/PortSwigger/turbo-intruder)
