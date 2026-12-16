# Review, Rating & Comment Abuse

## Overview
User-generated content features — reviews, ratings, comments, threads — frequently skip server-side validation of ownership, eligibility, uniqueness, and input sanitization, enabling impersonation, fake "verified" status, rating manipulation, and injection.

---

## Why It Happens
- "Verified purchase / verified reviewer" status derived from a client-supplied flag
- One-review-per-user / one-rating-per-user enforced only in the UI
- Rating bounds (1–5) validated client-side only
- Author identity taken from the request body instead of the session
- Comment/review fields treated as trusted text → XSS, SQLi, CSRF

---

## Testing Mindset
- Every "verified" badge is a flag somewhere — try to set it yourself
- "One per user" is a uniqueness constraint — test reuse and race conditions
- Any field displayed to other users is a stored-XSS candidate
- Author/owner fields are impersonation candidates
- Rating scales are numeric inputs — push them out of bounds

---

## Where To Test
- Product reviews and ratings
- Star-rating / score submission
- Comment threads, replies
- Q&A sections
- Forum posts
- Testimonials
- Review helpfulness / upvote endpoints
- Review image/file attachments

---

## Testing Methodology

### Step 1 — Verified Reviewer / Verified Purchase Bypass
- Submit a review for a product you never purchased → accepted?
- Look for a `verified: true`, `verifiedPurchase: true`, `isVerified: 1` field in the review request → set it yourself (Mass Assignment)
- Submit via the API directly, bypassing the UI's purchase check

### Step 2 — Rating Scale Bypass
- Submit ratings outside the valid range: `0`, `6`, `-1`, `9999`, `0.5`, `null`
- Negative rating to drag down a competitor's average; oversized rating to inflate your own
- Check whether the average/aggregate is recalculated with the out-of-bounds value

### Step 3 — Uniqueness / Multiple Submissions
- Submit multiple reviews or ratings as the same user for the same product
- If limited to one, test a **race condition** (parallel submissions) to create several
- Rate the same product repeatedly to skew its aggregate score

### Step 4 — Author Impersonation
- Change the `author`, `userId`, `username`, `displayName` field to another user's value
- Post a review/comment that appears to come from another user (or an admin/official account)
- Check if "official response" / "seller reply" badges can be forged via a field

### Step 5 — Input Sanitization (Injection)
Review and comment fields are classic injection sinks:
- Stored XSS: `<img src=x onerror=alert(document.domain)>` in review body / title / nickname
- SQLi: `'`, `" OR 1=1--` in the review text or rating field
- SSTI: `{{7*7}}` if reviews are rendered via a template
- Markdown/HTML injection in rich-text review editors

### Step 6 — CSRF on Review/Comment
- These endpoints are often missing CSRF tokens
- Build a CSRF PoC that posts a review/comment on the victim's behalf
- Impact: reputation manipulation, spam posted as the victim

### Step 7 — File Upload on Reviews
- Review attachment fields often skip the main upload validation
- Test arbitrary extensions, SVG XSS, oversized files (see File_Upload.md)

### Step 8 — Comment Thread Abuse
- Post unlimited comments (no rate limit → spam/DoS)
- If "one comment per user" is enforced, test race conditions
- Impersonate a verified/privileged commenter by tampering role/author params

---

## Practical Test Cases

- Review a product without buying it → accepted?
- `verifiedPurchase: false` → `true` in the review request
- Rating value `0`, `6`, `-1`, `9999`
- Submit 20 ratings in parallel for one product (race)
- Change `author`/`userId` to another user → impersonation?
- `<img src=x onerror=alert(document.domain)>` in review title/body/nickname
- `' OR 1=1--` in review text or search-by-review
- CSRF PoC posting a comment as the victim (no token)
- Upload `.svg` with XSS as a review image
- Post unlimited comments on one thread
- Forge a "seller response" / "official" badge via a body field

---

## Burp Suite Testing

- **Repeater**: tamper author, verified, and rating fields; replay review submissions
- **Turbo Intruder**: race condition on one-per-user rating/comment constraints
- **Intruder**: fuzz rating field with boundary values
- **Match & Replace**: flip `verified` flags in responses that render the badge

---

## Automation Ideas

- Turbo Intruder for race conditions on uniqueness-constrained endpoints
- XSS payload list fuzzed across review/comment fields (dalfox on the parameter)
- Number-boundary wordlist on the rating field

---

## Common Developer Mistakes

- Deriving "verified purchase" from a request field instead of checking order history server-side
- Validating rating bounds only in JavaScript
- Taking review author from the body rather than the authenticated session
- Not sanitizing/encoding review text on output (stored XSS)
- No CSRF token on review/comment endpoints
- No uniqueness lock → race condition creates duplicates

---

## Real Bug Bounty Scenarios

- **Fake verified review**: review submission accepts `verifiedPurchase: true`; setting it on a product never bought posts a trusted-looking fake review
- **Rating scale bypass**: rating endpoint accepts `rating: 9999` → single submission destroys a product's average score
- **Review impersonation**: `author_id` in the body is trusted → post a defamatory review attributed to another real user
- **Stored XSS in review**: review title rendered unescaped on the product page → `onerror` payload fires for every visitor, including admins moderating reviews
- **Comment race**: "one helpful vote per user" bypassed with parallel requests → inflate a review's helpfulness ranking

---

## Chaining Opportunities

- **Review Abuse + Stored XSS → admin session theft** (moderator views the review)
- **Review Abuse + CSRF → content posted as victim**
- **Rating Abuse + Race Condition → aggregate manipulation**
- **Verified-flag bypass + Mass Assignment**
- **Review file upload + File Upload bugs → SVG XSS / RCE**

---

## Reporting Notes
- **Impact**: reputation/rating manipulation, impersonation, stored XSS (high if admin-visible), spam/DoS
- **Evidence**: show the fake/verified review live on the product page; for XSS show execution; for impersonation show the victim's name on your content
- **Severity**: P2 for stored XSS or impersonation of real users; P3 for rating manipulation; P3–P4 for unlimited comments/spam
