# ShopShield Phase 3 Hardening Report

**Course:** CY-351 Web Application Security  
**Project:** ShopShield e-commerce platform  
**Team:** Ahmad Faraz, Lead (231341); Abdullah Tarar (231335); Husnain Khan (231319)  
**Submission state:** `hardened` branch  
**Date:** 8 December 2026

## 1. Executive summary

Phase 3 converts the Phase 2 vulnerable ShopShield training application into a working hardened version. The same core authentication, product, review, order, upload, and administration routes remain available so that the earlier proof-of-concept attacks can be replayed. Controls were added at the request boundary, in the data-access layer, in the browser rendering path, and in business-logic transactions. The regression suite contains twelve tests, and all twelve passed in the final verification run; Python compilation also completed successfully.

The most important outcome is that the former cross-account order access, role escalation, SQL injection, stored XSS, CSRF, administrative authorization, path traversal, coupon replay, and negative-quantity attacks now fail with explicit errors. CORS reflection and credential guessing are reduced through an origin allowlist and a five-attempt, sixty-second login window. Residual risks are documented rather than hidden.

## 2. Scope and verification method

The hardened build is a local Flask and Flask-SQLAlchemy application with seeded customer, seller, and administrator accounts. Verification used the `tests/test_phase3_hardening.py` suite, direct API requests through Flask's test client, static inspection of the template's DOM rendering, and a live demonstration sequence recorded in `docs/Phase3_Test_Results.md`. No real payment data or public network was used.

## 3. Code-level remediation record

| ID | Code-level change | Why it was made |
|---|---|---|
| VULN-01 | Generate a random secret by default; clear the session on login; mark sessions permanent; set HttpOnly, SameSite=Lax, one-hour lifetime, and optional Secure cookies. | Limits fixation, script access, cross-site sending, and stale session exposure. |
| VULN-02 | `/api/orders/<id>` now permits only an administrator, the owning seller, or the owning customer. | Enforces object ownership instead of trusting the numeric identifier. |
| VULN-03 | Registration ignores role and approval fields; profile uses an email-only allowlist. | Prevents client-controlled privilege changes and mass assignment. |
| VULN-04 | Search uses SQLAlchemy `ilike` with escaped wildcard characters; no SQL string concatenation is used. | Keeps search input as data and removes injection syntax. |
| VULN-05 | Review bodies are HTML-escaped before storage and the UI renders authors and bodies through DOM text nodes. | Provides defense in depth against stored script execution. |
| VULN-06 | A per-session CSRF token is issued by `/api/csrf` and checked with constant-time comparison on API state changes. | Prevents a third-party page from silently submitting authenticated actions. |
| VULN-07 | CORS allows only `http://127.0.0.1:5000` and `http://localhost:5000`; arbitrary Origin reflection was removed. | Prevents credentialed cross-origin reads from untrusted sites. |
| VULN-08 | Admin endpoints use explicit role decorators; uploads use `secure_filename`, extension allowlisting, canonical path checks, and no absolute path disclosure. | Protects function authorization and the filesystem boundary. |
| VULN-09 | Login attempts are counted per remote address and email; the sixth attempt in a sixty-second window returns 429. | Slows automated password guessing while keeping an understandable recovery window. |
| VULN-10 | Quantity must be positive and within stock; coupon redemption is stored with a unique customer/code constraint and discount is capped. | Preserves inventory and prevents coupon replay or negative totals. |

Security response headers are also added: CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and HTTPS-only HSTS when the request is secure.

## 4. Regression and attack outcomes

| Attack path | Expected hardened outcome | Result |
|---|---|---|
| Read another customer's order | 403 Not authorized | Blocked |
| Register with `role=admin` | 201 response still contains `customer` | Blocked |
| Patch profile with `role=admin` | 400 allowlist error | Blocked |
| Search with quote/comment payload | Empty/normal result, no SQL error | Blocked |
| Review with an event-handler payload | Encoded body and safe DOM text | Blocked |
| POST without CSRF token | 400 CSRF token required | Blocked |
| Request from untrusted Origin | No CORS allow headers | Blocked |
| Customer calls admin approval | 403 Insufficient role | Blocked |
| Upload `../file.txt` | 400 unsafe filename | Blocked |
| Six invalid login attempts | Sixth request returns 429 | Reduced |
| Reuse WELCOME500 | Second request returns 409 | Blocked |
| Negative order quantity | 400 validation error | Blocked |

## 5. Trade-off analysis

### 5.1 CSRF protection versus API usability

Requiring a token on every authenticated state-changing request is safer than relying on a browser cookie alone, but it adds a request to a simple client and complicates API integrations. The local UI obtains the token automatically after login. A production integration should expose a documented token bootstrap flow and rotate tokens on session renewal; the residual risk is that a client which fails to refresh its token will receive a deliberate 400.

### 5.2 CORS allowlisting versus third-party integration

Reflection made any origin convenient but unsafe when credentials were included. The hardened build allows only two local origins, which can reject a legitimate staging frontend until it is explicitly onboarded. This is an intentional security/usability trade-off: new origins must be reviewed and added through configuration rather than accepted from a request header.

### 5.3 Upload restrictions versus product functionality

An extension allowlist and traversal rejection reduce filesystem abuse but prevent arbitrary seller documents and do not replace malware scanning. The lab accepts only text, PDF, and common image types; production would add content-type sniffing, antivirus scanning, object storage, size quotas, and an asynchronous review queue.

### 5.4 Rate limiting versus accessibility and distributed scale

Five attempts per minute slows guessing but may inconvenience a user who mistypes a password or shares an address behind NAT. The in-memory limiter is clear and reproducible for the lab, but it is per process; a production deployment needs a shared Redis counter, account recovery, monitoring, and carefully tuned thresholds.

### 5.5 Plain-text reviews versus rich content

Encoding review text is robust and easy to audit, but it removes formatted user content. Supporting rich text would require a small, maintained HTML sanitizer and a stricter CSP. The hardened build chooses plain text for predictable safety.

## 6. Mandatory CP mapping table

| CP control area | Phase 3 implementation | Verification | Residual risk |
|---|---|---|---|
| CP-01 Authentication and session management | Password hashing, session rotation, cookie flags, CSRF token lifecycle, login throttling | Login, cookie, CSRF, and rate-limit tests | In-memory limiter is not shared across workers; local HTTP is not TLS. |
| CP-02 Authorization and object ownership | Role decorator; owner/admin/seller checks for orders; profile field allowlist | BOLA, mass assignment, admin boundary, seller status tests | Role policy must be reviewed as new endpoints are added. |
| CP-03 Injection and input handling | ORM parameterization, escaped search wildcards, HTML encoding, numeric validation | Search, review, quantity, and coupon tests | Future endpoints could reintroduce unsafe sinks without code review. |
| CP-04 Browser and API security | CORS allowlist, CSP, security headers, CSRF enforcement | CORS and template inspection plus direct API calls | CSP still permits inline scripts for this single-file teaching UI. |
| CP-05 File handling and abuse controls | Canonical upload path, safe filename, extension allowlist, size cap | Traversal and safe-upload test | No antivirus/content scanning in the local lab. |
| CP-06 Business logic and data integrity | Stock bounds, positive quantities, one-time coupon record, capped discount | Order and coupon replay tests | Payment is synthetic and database transactions need production monitoring. |

## 7. Residual risk and next phase

The build is appropriate for a private demonstration, not a production deployment. Before release, move secrets to a managed secret store, enforce HTTPS, replace in-memory throttling with a distributed service, add database migrations and backups, introduce object storage and malware scanning for uploads, remove inline JavaScript so CSP can be tightened, add structured monitoring, and perform an independent dynamic assessment against the hardened deployment.

## 8. Submission record

The Phase 3 submission consists of the runnable `hardened` branch, the test suite and test-results matrix, this report in Markdown and Word/PDF form, and a ZIP containing the source, documentation, configuration examples, and reproducible tests. The vulnerable branch remains available only as the controlled baseline needed to reproduce the Phase 2 findings.
